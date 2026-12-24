import { BlobChunkAccumulator } from './blobAccumulator';
import { formatBytes } from './format';
import { extractExtension, sanitizeRelativePath } from './sanitize';
import {
  FileBridgeError,
  MAX_FILE_SIZE_BYTES,
  MAX_FOLDER_FILES,
  MAX_ZIP_INSPECT_ENTRIES,
  MAX_ZIP_UNCOMPRESSED_BYTES,
  type FolderEntryInput,
} from './types';

const LOCAL_FILE_HEADER_SIG = 0x04034b50;
const CENTRAL_DIR_HEADER_SIG = 0x02014b50;
const EOCD_SIG = 0x06054b50;

const ZIP_VERSION_NEEDED = 20; // 2.0 (Deflate + folders)
const ZIP_VERSION_MADE_BY = (3 << 8) | 20; // UNIX (3) + 2.0
const ZIP_FLAG_ENCRYPTED = 0x0001;
const ZIP_FLAG_UTF8 = 0x0800;
const ZIP_METHOD_STORE = 0;
const ZIP_METHOD_DEFLATE = 8;

const MIN_BYTES_FOR_DEFLATE = 64;
const MAX_DEFLATE_ENTRY_BYTES = 32 * 1024 * 1024; // Stream Store zero-copy above 32 MiB
const STREAM_CRC_CHUNK_BYTES = 4 * 1024 * 1024; // 4 MiB streaming CRC-32 window
const MAX_EOCD_SEARCH_BYTES = 65_557; // 22-byte EOCD + 65535 max comment

const ALREADY_COMPRESSED_EXTENSIONS = new Set([
  '.zip',
  '.gz',
  '.bz2',
  '.xz',
  '.7z',
  '.rar',
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.gif',
  '.avif',
  '.mp4',
  '.mkv',
  '.mov',
  '.webm',
  '.avi',
  '.mp3',
  '.m4a',
  '.ogg',
  '.flac',
  '.aac',
  '.pdf',
  '.woff',
  '.woff2',
]);

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8');
const LATIN1_DECODER = new TextDecoder('iso-8859-1');

const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let bit = 0; bit < 8; bit += 1) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

export function crc32Update(crc: number, bytes: Uint8Array): number {
  let c = crc >>> 0;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    c = CRC32_TABLE[(c ^ bytes[i]!) & 0xff]! ^ (c >>> 8);
  }
  return c >>> 0;
}

export function crc32Finalize(crc: number): number {
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Standard IEEE 802.3 CRC-32 checksum (matches PKZIP specification).
 */
export function crc32(bytes: Uint8Array): number {
  return crc32Finalize(crc32Update(0xffffffff, bytes));
}

async function computeBlobCrc32Streaming(
  blob: Blob,
  isCancelled?: () => boolean,
): Promise<number> {
  let crc = 0xffffffff;
  let offset = 0;
  while (offset < blob.size) {
    if (isCancelled?.()) {
      throw new FileBridgeError('CANCELLED', 'Operation cancelled by user.');
    }
    const end = Math.min(offset + STREAM_CRC_CHUNK_BYTES, blob.size);
    const chunk = new Uint8Array(await blob.slice(offset, end).arrayBuffer());
    crc = crc32Update(crc, chunk);
    offset = end;
  }
  return crc32Finalize(crc);
}

function toDosDateTime(timestampMs?: number): { dosTime: number; dosDate: number } {
  const date =
    typeof timestampMs === 'number' && Number.isFinite(timestampMs) && timestampMs > 0
      ? new Date(timestampMs)
      : new Date();
  let year = date.getFullYear();
  if (year < 1980) year = 1980;
  if (year > 2107) year = 2107;
  const month = date.getMonth() + 1;
  const day = date.getDate();
  const hours = date.getHours();
  const minutes = date.getMinutes();
  const seconds = Math.floor(date.getSeconds() / 2);

  const dosTime = (hours << 11) | (minutes << 5) | seconds;
  const dosDate = ((year - 1980) << 9) | (month << 5) | day;
  return { dosTime: dosTime & 0xffff, dosDate: dosDate & 0xffff };
}

function concatBytes(chunks: Uint8Array[], totalLength: number): Uint8Array {
  const out = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function deflateRaw(bytes: Uint8Array): Promise<Uint8Array | null> {
  if (typeof CompressionStream === 'undefined') {
    return null;
  }
  try {
    const cs = new CompressionStream('deflate-raw');
    const writer = cs.writable.getWriter();
    const reader = cs.readable.getReader();

    const writeTask = (async () => {
      await writer.write(bytes as BufferSource);
      await writer.close();
    })();

    const readTask = (async () => {
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          chunks.push(value);
          total += value.byteLength;
        }
      }
      return concatBytes(chunks, total);
    })();

    const [, compressed] = await Promise.all([writeTask, readTask]);
    return compressed;
  } catch {
    return null;
  }
}

async function inflateRawWithLimit(compressed: Uint8Array, maxBytes: number): Promise<Uint8Array> {
  if (typeof DecompressionStream === 'undefined') {
    throw new FileBridgeError(
      'UNSUPPORTED_BROWSER',
      'This browser cannot decompress Deflate ZIP entries directly. Download the .zip file to extract it locally.',
    );
  }

  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  let limitError: FileBridgeError | null = null;

  const writeTask = (async () => {
    try {
      await writer.write(compressed as BufferSource);
      await writer.close();
    } catch {
      // Ignore abort errors triggered when the reader rejects an oversized zip-bomb stream
    }
  })();

  const readTask = (async () => {
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          total += value.byteLength;
          if (total > maxBytes) {
            limitError = new FileBridgeError(
              'FILE_TOO_LARGE',
              `ZIP entry exceeds its declared or allowed uncompressed size (${maxBytes} bytes). Extraction aborted.`,
            );
            await reader.cancel();
            throw limitError;
          }
          chunks.push(value);
        }
      }
      return concatBytes(chunks, total);
    } catch (err) {
      if (limitError) throw limitError;
      throw err;
    }
  })();

  const [, result] = await Promise.all([writeTask, readTask]);
  return result;
}

/**
 * Checks whether the first bytes match a standard PKZIP local file header or empty EOCD.
 */
export function isZipMagicBytes(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 4) return false;
  return (
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    ((bytes[2] === 0x03 && bytes[3] === 0x04) || (bytes[2] === 0x05 && bytes[3] === 0x06))
  );
}

function deduplicateSafePath(rawSafePath: string, isDirectory: boolean, used: Set<string>): string {
  const key = isDirectory ? `${rawSafePath}/` : rawSafePath;
  if (!used.has(key)) {
    used.add(key);
    return key;
  }

  const slashIdx = rawSafePath.lastIndexOf('/');
  const parent = slashIdx >= 0 ? rawSafePath.slice(0, slashIdx + 1) : '';
  const base = slashIdx >= 0 ? rawSafePath.slice(slashIdx + 1) : rawSafePath;
  const ext = isDirectory ? '' : extractExtension(base);
  const stem = ext ? base.slice(0, base.length - ext.length) : base;

  let counter = 2;
  while (counter < 100_000) {
    const candidate = `${parent}${stem}-${counter}${ext}${isDirectory ? '/' : ''}`;
    if (!used.has(candidate)) {
      used.add(candidate);
      return candidate;
    }
    counter += 1;
  }
  return `${key}-${Date.now()}`;
}

export interface CreateZipOptions {
  compress?: boolean;
  maxTotalBytes?: number;
  onProgress?: (
    processedBytes: number,
    totalBytes: number,
    completedCount: number,
    totalEntries: number,
  ) => void;
  isCancelled?: () => boolean;
}

export interface CreatedZipArchive {
  blob: Blob;
  fileCount: number;
  directoryCount: number;
  rawTotalBytes: number;
  archiveSizeBytes: number;
}

/**
 * Packs a list of folder entries (files and optional empty directories) into a standard
 * UTF-8 PKZIP archive (`method 0` Store or `method 8` Deflate when strictly smaller).
 * Runs purely in memory/Web Worker with zero external dependencies.
 */
export async function createZipArchive(
  entries: FolderEntryInput[],
  options: CreateZipOptions = {},
): Promise<CreatedZipArchive> {
  const { compress = true, maxTotalBytes = MAX_FILE_SIZE_BYTES, onProgress, isCancelled } = options;

  if (entries.length === 0) {
    throw new FileBridgeError('EMPTY_INPUT', 'Selected folder contains no files or subdirectories.');
  }

  let fileCount = 0;
  let directoryCount = 0;
  let rawTotalBytes = 0;

  for (const entry of entries) {
    if (entry.isDirectory || !entry.file) {
      directoryCount += 1;
    } else {
      fileCount += 1;
      rawTotalBytes += entry.file.size;
    }
  }

  if (fileCount > MAX_FOLDER_FILES) {
    throw new FileBridgeError(
      'FILE_TOO_LARGE',
      `Selected folder contains ${fileCount.toLocaleString('en-US')} files, exceeding the ${MAX_FOLDER_FILES.toLocaleString('en-US')}-file limit.`,
    );
  }

  if (rawTotalBytes > maxTotalBytes) {
    throw new FileBridgeError(
      'FILE_TOO_LARGE',
      `Selected folder exceeds the ${formatBytes(maxTotalBytes)} limit (${formatBytes(rawTotalBytes)} total).`,
    );
  }

  const usedPaths = new Set<string>();
  const bodyAcc = new BlobChunkAccumulator();
  const centralParts: Uint8Array[] = [];
  let currentOffset = 0;
  let centralDirSize = 0;
  let processedBytes = 0;
  let entryCount = 0;
  let writtenFiles = 0;
  let writtenDirs = 0;

  for (let i = 0; i < entries.length; i += 1) {
    if (isCancelled?.()) {
      bodyAcc.clear();
      throw new FileBridgeError('CANCELLED', 'Operation cancelled by user.');
    }

    const entry = entries[i]!;
    const isDir = Boolean(entry.isDirectory || !entry.file);
    const sanitized = sanitizeRelativePath(entry.relativePath);
    if (!sanitized) {
      continue;
    }

    const zipEntryName = deduplicateSafePath(sanitized.safePath, isDir, usedPaths);
    const nameBytes = UTF8_ENCODER.encode(zipEntryName);
    const { dosTime, dosDate } = toDosDateTime(entry.lastModified);

    let method = ZIP_METHOD_STORE;
    let crc = 0;
    let uncompressedSize = 0;
    let compressedSize = 0;
    let payloadBytes: Uint8Array | null = null;
    let payloadBlob: Blob | null = null;

    if (!isDir && entry.file) {
      const fileBlob = entry.file;
      uncompressedSize = fileBlob.size;
      const ext = extractExtension(sanitized.safePath);
      const skipDeflate =
        !compress ||
        uncompressedSize < MIN_BYTES_FOR_DEFLATE ||
        uncompressedSize > MAX_DEFLATE_ENTRY_BYTES ||
        ALREADY_COMPRESSED_EXTENSIONS.has(ext);

      if (skipDeflate) {
        // Zero-copy Store path: stream CRC-32 in 4 MiB slices and attach original Blob directly
        crc = await computeBlobCrc32Streaming(fileBlob, isCancelled);
        compressedSize = uncompressedSize;
        payloadBlob = uncompressedSize > 0 ? fileBlob : null;
      } else {
        const rawBytes = new Uint8Array(await fileBlob.arrayBuffer());
        if (isCancelled?.()) {
          bodyAcc.clear();
          throw new FileBridgeError('CANCELLED', 'Operation cancelled by user.');
        }
        crc = crc32(rawBytes);
        const deflated = await deflateRaw(rawBytes);
        if (deflated && deflated.byteLength < uncompressedSize) {
          method = ZIP_METHOD_DEFLATE;
          payloadBytes = deflated;
          compressedSize = deflated.byteLength;
        } else {
          payloadBytes = rawBytes;
          compressedSize = uncompressedSize;
        }
      }

      processedBytes += uncompressedSize;
      writtenFiles += 1;
    } else {
      writtenDirs += 1;
    }

    const localHeaderOffset = currentOffset;

    // 30-byte Local File Header
    const lfh = new Uint8Array(30 + nameBytes.byteLength);
    const lfhView = new DataView(lfh.buffer);
    lfhView.setUint32(0, LOCAL_FILE_HEADER_SIG, true);
    lfhView.setUint16(4, ZIP_VERSION_NEEDED, true);
    lfhView.setUint16(6, ZIP_FLAG_UTF8, true);
    lfhView.setUint16(8, method, true);
    lfhView.setUint16(10, dosTime, true);
    lfhView.setUint16(12, dosDate, true);
    lfhView.setUint32(14, crc, true);
    lfhView.setUint32(18, compressedSize, true);
    lfhView.setUint32(22, uncompressedSize, true);
    lfhView.setUint16(26, nameBytes.byteLength, true);
    lfhView.setUint16(28, 0, true); // extra length
    lfh.set(nameBytes, 30);

    bodyAcc.pushBytes(lfh);
    currentOffset += lfh.byteLength;

    if (payloadBlob) {
      bodyAcc.pushBlob(payloadBlob);
      currentOffset += compressedSize;
    } else if (payloadBytes && payloadBytes.byteLength > 0) {
      bodyAcc.pushBytes(payloadBytes);
      currentOffset += compressedSize;
    }

    // 46-byte Central Directory File Header
    const cdh = new Uint8Array(46 + nameBytes.byteLength);
    const cdhView = new DataView(cdh.buffer);
    cdhView.setUint32(0, CENTRAL_DIR_HEADER_SIG, true);
    cdhView.setUint16(4, ZIP_VERSION_MADE_BY, true);
    cdhView.setUint16(6, ZIP_VERSION_NEEDED, true);
    cdhView.setUint16(8, ZIP_FLAG_UTF8, true);
    cdhView.setUint16(10, method, true);
    cdhView.setUint16(12, dosTime, true);
    cdhView.setUint16(14, dosDate, true);
    cdhView.setUint32(16, crc, true);
    cdhView.setUint32(20, compressedSize, true);
    cdhView.setUint32(24, uncompressedSize, true);
    cdhView.setUint16(28, nameBytes.byteLength, true);
    cdhView.setUint16(30, 0, true); // extra length
    cdhView.setUint16(32, 0, true); // comment length
    cdhView.setUint16(34, 0, true); // disk number start
    cdhView.setUint16(36, 0, true); // internal attrs
    // External attrs: POSIX perms (dir 040755 + DOS dir bit 0x10; file 100644)
    const externalAttrs = isDir ? ((0o040755 << 16) | 0x10) >>> 0 : (0o100644 << 16) >>> 0;
    cdhView.setUint32(38, externalAttrs, true);
    cdhView.setUint32(42, localHeaderOffset, true);
    cdh.set(nameBytes, 46);

    centralParts.push(cdh);
    centralDirSize += cdh.byteLength;
    entryCount += 1;

    onProgress?.(processedBytes, rawTotalBytes, i + 1, entries.length);
  }

  // 22-byte End of Central Directory Record
  const eocd = new Uint8Array(22);
  const eocdView = new DataView(eocd.buffer);
  eocdView.setUint32(0, EOCD_SIG, true);
  eocdView.setUint16(4, 0, true); // disk number
  eocdView.setUint16(6, 0, true); // disk with CD
  eocdView.setUint16(8, entryCount, true);
  eocdView.setUint16(10, entryCount, true);
  eocdView.setUint32(12, centralDirSize, true);
  eocdView.setUint32(16, currentOffset, true);
  eocdView.setUint16(20, 0, true); // comment length

  const blob = new Blob(
    [bodyAcc.toBlob('application/octet-stream'), ...(centralParts as BlobPart[]), eocd as BlobPart],
    { type: 'application/zip' },
  );

  if (blob.size > maxTotalBytes) {
    throw new FileBridgeError(
      'FILE_TOO_LARGE',
      `Resulting ZIP archive exceeds the ${formatBytes(maxTotalBytes)} limit (${formatBytes(blob.size)}).`,
    );
  }

  return {
    blob,
    fileCount: writtenFiles,
    directoryCount: writtenDirs,
    rawTotalBytes,
    archiveSizeBytes: blob.size,
  };
}

export interface ZipEntryInfo {
  index: number;
  rawName: string;
  safePath: string;
  isDirectory: boolean;
  method: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
  isEncrypted: boolean;
  supported: boolean;
  wasSanitized: boolean;
}

export interface ZipArchiveInspection {
  isValidZip: boolean;
  entries: ZipEntryInfo[];
  fileCount: number;
  directoryCount: number;
  totalUncompressedBytes: number;
  archiveSizeBytes: number;
  hasUnsupportedEntries: boolean;
  hasUnsafePathsSanitized: boolean;
  errorReason?: string;
}

function emptyInspection(archiveSizeBytes: number, errorReason: string): ZipArchiveInspection {
  return {
    isValidZip: false,
    entries: [],
    fileCount: 0,
    directoryCount: 0,
    totalUncompressedBytes: 0,
    archiveSizeBytes,
    hasUnsupportedEntries: false,
    hasUnsafePathsSanitized: false,
    errorReason,
  };
}

/**
 * Safely parses a standard PKZIP Central Directory without decompressing any payload bytes.
 * Enforces Zip Slip path sanitization, entry count caps, ZIP64 sentinel rejection, and
 * uncompressed total byte bounds against Zip Bombs.
 */
export async function inspectZipArchive(
  zipBlob: Blob,
  maxUncompressedBytes: number = MAX_ZIP_UNCOMPRESSED_BYTES,
): Promise<ZipArchiveInspection> {
  const archiveSize = zipBlob.size;
  if (archiveSize < 22) {
    return emptyInspection(archiveSize, 'Not a valid ZIP archive (too small).');
  }

  const tailSize = Math.min(archiveSize, MAX_EOCD_SEARCH_BYTES);
  const tailStart = archiveSize - tailSize;
  const tailBytes = new Uint8Array(await zipBlob.slice(tailStart, archiveSize).arrayBuffer());
  const tailView = new DataView(tailBytes.buffer, tailBytes.byteOffset, tailBytes.byteLength);

  let eocdOffsetInTail = -1;
  for (let pos = tailBytes.byteLength - 22; pos >= 0; pos -= 1) {
    if (tailView.getUint32(pos, true) === EOCD_SIG) {
      const commentLen = tailView.getUint16(pos + 20, true);
      if (pos + 22 + commentLen === tailBytes.byteLength) {
        eocdOffsetInTail = pos;
        break;
      }
    }
  }

  if (eocdOffsetInTail === -1) {
    return emptyInspection(archiveSize, 'Missing valid ZIP End of Central Directory marker.');
  }

  const diskNum = tailView.getUint16(eocdOffsetInTail + 4, true);
  const cdDisk = tailView.getUint16(eocdOffsetInTail + 6, true);
  const entryCountDisk = tailView.getUint16(eocdOffsetInTail + 8, true);
  const entryCountTotal = tailView.getUint16(eocdOffsetInTail + 10, true);
  const cdSize = tailView.getUint32(eocdOffsetInTail + 12, true);
  const cdOffset = tailView.getUint32(eocdOffsetInTail + 16, true);

  if (
    entryCountTotal === 0xffff ||
    entryCountDisk === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    return emptyInspection(
      archiveSize,
      'ZIP64 archives are not supported for in-browser inspection. Download the .zip file directly.',
    );
  }

  if (diskNum !== 0 || cdDisk !== 0 || entryCountDisk !== entryCountTotal) {
    return emptyInspection(
      archiveSize,
      'Multi-disk ZIP archives are not supported for in-browser inspection.',
    );
  }

  if (entryCountTotal > MAX_ZIP_INSPECT_ENTRIES) {
    return emptyInspection(
      archiveSize,
      `Archive contains more than ${MAX_ZIP_INSPECT_ENTRIES.toLocaleString('en-US')} entries. Download the .zip file directly.`,
    );
  }

  if (cdOffset + cdSize > archiveSize) {
    return emptyInspection(archiveSize, 'Corrupted ZIP Central Directory offset or size.');
  }

  const cdBytes = new Uint8Array(await zipBlob.slice(cdOffset, cdOffset + cdSize).arrayBuffer());
  const cdView = new DataView(cdBytes.buffer, cdBytes.byteOffset, cdBytes.byteLength);

  const entries: ZipEntryInfo[] = [];
  let cursor = 0;
  let fileCount = 0;
  let directoryCount = 0;
  let totalUncompressedBytes = 0;
  let hasUnsupportedEntries = false;
  let hasUnsafePathsSanitized = false;

  for (let i = 0; i < entryCountTotal; i += 1) {
    if (cursor + 46 > cdBytes.byteLength) {
      return emptyInspection(archiveSize, 'Truncated ZIP Central Directory entry.');
    }
    if (cdView.getUint32(cursor, true) !== CENTRAL_DIR_HEADER_SIG) {
      return emptyInspection(archiveSize, 'Invalid ZIP Central Directory entry signature.');
    }

    const flags = cdView.getUint16(cursor + 8, true);
    const method = cdView.getUint16(cursor + 10, true);
    const entryCrc = cdView.getUint32(cursor + 16, true);
    const compressedSize = cdView.getUint32(cursor + 20, true);
    const uncompressedSize = cdView.getUint32(cursor + 24, true);
    const nameLen = cdView.getUint16(cursor + 28, true);
    const extraLen = cdView.getUint16(cursor + 30, true);
    const commentLen = cdView.getUint16(cursor + 32, true);
    const externalAttrs = cdView.getUint32(cursor + 38, true);
    const localHeaderOffset = cdView.getUint32(cursor + 42, true);

    const recordEnd = cursor + 46 + nameLen + extraLen + commentLen;
    if (recordEnd > cdBytes.byteLength) {
      return emptyInspection(archiveSize, 'Truncated ZIP Central Directory record.');
    }

    const nameBytes = cdBytes.subarray(cursor + 46, cursor + 46 + nameLen);
    const isUtf8 = (flags & ZIP_FLAG_UTF8) !== 0;
    const rawName = (isUtf8 ? UTF8_DECODER : LATIN1_DECODER).decode(nameBytes);
    const isDirectory =
      rawName.endsWith('/') || rawName.endsWith('\\') || (externalAttrs & 0x10) !== 0;

    const sanitized = sanitizeRelativePath(rawName);
    if (!sanitized) {
      hasUnsafePathsSanitized = true;
      cursor = recordEnd;
      continue;
    }
    if (sanitized.wasSanitized) {
      hasUnsafePathsSanitized = true;
    }

    const isEncrypted = (flags & ZIP_FLAG_ENCRYPTED) !== 0;
    const supported =
      !isEncrypted && (method === ZIP_METHOD_STORE || method === ZIP_METHOD_DEFLATE);
    if (!supported) {
      hasUnsupportedEntries = true;
    }

    if (isDirectory) {
      directoryCount += 1;
    } else {
      fileCount += 1;
      totalUncompressedBytes += uncompressedSize;
    }

    entries.push({
      index: i,
      rawName,
      safePath: sanitized.safePath,
      isDirectory,
      method,
      crc32: entryCrc,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
      isEncrypted,
      supported,
      wasSanitized: sanitized.wasSanitized,
    });

    cursor = recordEnd;
  }

  let errorReason: string | undefined;
  if (totalUncompressedBytes > maxUncompressedBytes) {
    hasUnsupportedEntries = true;
    errorReason = `Archive uncompressed size exceeds ${formatBytes(maxUncompressedBytes)} safety limit for in-browser extraction. Download the .zip file directly.`;
  }

  return {
    isValidZip: true,
    entries,
    fileCount,
    directoryCount,
    totalUncompressedBytes,
    archiveSizeBytes: archiveSize,
    hasUnsupportedEntries,
    hasUnsafePathsSanitized,
    ...(errorReason ? { errorReason } : {}),
  };
}

/**
 * Extracts and verifies a single file entry from a ZIP Blob.
 * Enforces bounded streaming inflation and strict IEEE 802.3 CRC-32 validation.
 */
export async function extractZipEntry(
  zipBlob: Blob,
  entry: ZipEntryInfo,
  maxUncompressedBytes: number = MAX_ZIP_UNCOMPRESSED_BYTES,
): Promise<Uint8Array> {
  if (entry.isDirectory) {
    throw new FileBridgeError('UNKNOWN_ERROR', 'Cannot extract a directory entry as a file.');
  }
  if (entry.isEncrypted) {
    throw new FileBridgeError(
      'UNSUPPORTED_ENCODING',
      `Entry "${entry.safePath}" uses ZIP-level encryption. Download the .zip file to extract it locally.`,
    );
  }
  if (!entry.supported || (entry.method !== ZIP_METHOD_STORE && entry.method !== ZIP_METHOD_DEFLATE)) {
    throw new FileBridgeError(
      'UNSUPPORTED_ENCODING',
      `Entry "${entry.safePath}" uses unsupported compression method (${entry.method}). Download the .zip file to extract it locally.`,
    );
  }
  if (entry.uncompressedSize > maxUncompressedBytes) {
    throw new FileBridgeError(
      'FILE_TOO_LARGE',
      `Entry "${entry.safePath}" exceeds the ${formatBytes(maxUncompressedBytes)} in-browser extraction limit.`,
    );
  }
  if (entry.localHeaderOffset + 30 > zipBlob.size) {
    throw new FileBridgeError('MALFORMED_PACKAGE', 'Corrupted ZIP local file header offset.');
  }

  const lfhBytes = new Uint8Array(
    await zipBlob.slice(entry.localHeaderOffset, entry.localHeaderOffset + 30).arrayBuffer(),
  );
  const lfhView = new DataView(lfhBytes.buffer, lfhBytes.byteOffset, lfhBytes.byteLength);
  if (lfhView.getUint32(0, true) !== LOCAL_FILE_HEADER_SIG) {
    throw new FileBridgeError('MALFORMED_PACKAGE', 'Invalid ZIP local file header signature.');
  }

  const localNameLen = lfhView.getUint16(26, true);
  const localExtraLen = lfhView.getUint16(28, true);
  const dataStart = entry.localHeaderOffset + 30 + localNameLen + localExtraLen;
  const dataEnd = dataStart + entry.compressedSize;

  if (dataEnd > zipBlob.size) {
    throw new FileBridgeError('MALFORMED_PACKAGE', `ZIP entry "${entry.safePath}" is truncated.`);
  }

  const compressedBytes = new Uint8Array(await zipBlob.slice(dataStart, dataEnd).arrayBuffer());
  let plainBytes: Uint8Array;

  if (entry.method === ZIP_METHOD_STORE) {
    if (compressedBytes.byteLength !== entry.uncompressedSize) {
      throw new FileBridgeError(
        'SIZE_MISMATCH',
        `ZIP entry "${entry.safePath}" size mismatch (${compressedBytes.byteLength} vs ${entry.uncompressedSize} bytes).`,
      );
    }
    plainBytes = compressedBytes;
  } else {
    plainBytes = await inflateRawWithLimit(compressedBytes, entry.uncompressedSize);
    if (plainBytes.byteLength !== entry.uncompressedSize) {
      throw new FileBridgeError(
        'SIZE_MISMATCH',
        `Decompressed ZIP entry "${entry.safePath}" size mismatch (${plainBytes.byteLength} vs ${entry.uncompressedSize} bytes).`,
      );
    }
  }

  const actualCrc = crc32(plainBytes);
  if (actualCrc !== entry.crc32) {
    throw new FileBridgeError(
      'CHECKSUM_MISMATCH',
      `CRC-32 integrity check failed for "${entry.safePath}". The archive entry appears corrupted.`,
    );
  }

  return plainBytes;
}
