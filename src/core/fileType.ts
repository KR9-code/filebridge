import { Base64StreamDecoder } from './base64';

export interface DetectedFileType {
  mimeType: string;
  extension: string;
  label: string;
  detected: boolean;
}

const UNKNOWN_BINARY: DetectedFileType = {
  mimeType: 'application/octet-stream',
  extension: '.bin',
  label: 'Binary Data',
  detected: false,
};

const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const ASCII_DECODER = new TextDecoder('latin1');

function startsWithBytes(bytes: Uint8Array, sig: readonly number[], offset = 0): boolean {
  if (bytes.byteLength < offset + sig.length) return false;
  for (let i = 0; i < sig.length; i += 1) {
    if (bytes[offset + i] !== sig[i]) return false;
  }
  return true;
}

function startsWithAscii(bytes: Uint8Array, text: string, offset = 0): boolean {
  if (bytes.byteLength < offset + text.length) return false;
  for (let i = 0; i < text.length; i += 1) {
    if (bytes[offset + i] !== text.charCodeAt(i)) return false;
  }
  return true;
}

function readUint32LE(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset]! |
      (bytes[offset + 1]! << 8) |
      (bytes[offset + 2]! << 16) |
      (bytes[offset + 3]! << 24)) >>>
    0
  );
}

/**
 * Returns true if the buffer contains ASCII control bytes typical of binary data
 * (NUL and control chars excluding tab 0x09, LF 0x0A, CR 0x0D).
 */
export function hasBinaryControlBytes(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i]!;
    if (b <= 0x08 || b === 0x0b || b === 0x0c || (b >= 0x0e && b <= 0x1f)) {
      return true;
    }
  }
  return false;
}

function tryDecodeUtf8Text(bytes: Uint8Array, isPartialPrefix: boolean): string | null {
  if (bytes.byteLength === 0) return null;
  if (hasBinaryControlBytes(bytes)) return null;

  try {
    return UTF8_FATAL_DECODER.decode(bytes);
  } catch {
    if (!isPartialPrefix || bytes.byteLength <= 3) return null;
    // A truncated prefix can end mid multi-byte UTF-8 sequence; retry trimming 1..3 trailing bytes
    for (let trim = 1; trim <= 3; trim += 1) {
      try {
        return UTF8_FATAL_DECODER.decode(bytes.subarray(0, bytes.byteLength - trim));
      } catch {
        // Keep trimming
      }
    }
    return null;
  }
}

function detectZipSubtype(bytes: Uint8Array): DetectedFileType {
  // Inspect up to first 64 KiB for well-known ZIP container entry names
  const probeLen = Math.min(bytes.byteLength, 65_536);
  const latin = ASCII_DECODER.decode(bytes.subarray(0, probeLen));

  if (latin.includes('mimetypeapplication/epub+zip')) {
    return { mimeType: 'application/epub+zip', extension: '.epub', label: 'EPUB eBook', detected: true };
  }
  if (latin.includes('word/')) {
    return {
      mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      extension: '.docx',
      label: 'Word Document',
      detected: true,
    };
  }
  if (latin.includes('xl/')) {
    return {
      mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      extension: '.xlsx',
      label: 'Excel Workbook',
      detected: true,
    };
  }
  if (latin.includes('ppt/')) {
    return {
      mimeType: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
      extension: '.pptx',
      label: 'PowerPoint Deck',
      detected: true,
    };
  }
  if (latin.includes('AndroidManifest.xml')) {
    return {
      mimeType: 'application/vnd.android.package-archive',
      extension: '.apk',
      label: 'Android Package',
      detected: true,
    };
  }
  if (latin.includes('META-INF/MANIFEST.MF')) {
    return {
      mimeType: 'application/java-archive',
      extension: '.jar',
      label: 'JAR Archive',
      detected: true,
    };
  }

  return { mimeType: 'application/zip', extension: '.zip', label: 'ZIP Archive', detected: true };
}

function looksLikePeExecutable(bytes: Uint8Array): boolean {
  if (!startsWithBytes(bytes, [0x4d, 0x5a]) || bytes.byteLength < 64) {
    return false;
  }
  const peOffset = readUint32LE(bytes, 0x3c);
  if (peOffset >= 0x40 && peOffset + 4 <= bytes.byteLength) {
    if (startsWithBytes(bytes, [0x50, 0x45, 0x00, 0x00], peOffset)) {
      return true;
    }
  }
  // If sample is truncated before e_lfanew target, require binary NUL bytes so plain text "MZ..." isn't misclassified
  const probeLen = Math.min(bytes.byteLength, 256);
  for (let i = 2; i < probeLen; i += 1) {
    if (bytes[i] === 0x00) return true;
  }
  return false;
}

export interface DetectFileTypeOptions {
  isPartialPrefix?: boolean;
  /** Set true when bytes beyond `bytes` are known to contain binary control bytes */
  fullDataHasBinaryBytes?: boolean;
}

/**
 * Inspects file magic bytes (and UTF-8 text heuristics as fallback) to infer
 * the most likely extension and MIME type for headerless raw Base64 data.
 */
export function detectFileType(
  bytes: Uint8Array,
  options: DetectFileTypeOptions = {},
): DetectedFileType {
  const { isPartialPrefix = false, fullDataHasBinaryBytes = false } = options;
  const len = bytes.byteLength;
  if (len === 0) {
    return UNKNOWN_BINARY;
  }

  // --- Binary Magic Byte Signatures ---

  // PDF
  if (startsWithAscii(bytes, '%PDF-')) {
    return { mimeType: 'application/pdf', extension: '.pdf', label: 'PDF Document', detected: true };
  }

  // PNG
  if (startsWithBytes(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return { mimeType: 'image/png', extension: '.png', label: 'PNG Image', detected: true };
  }

  // JPEG
  if (startsWithBytes(bytes, [0xff, 0xd8, 0xff])) {
    return { mimeType: 'image/jpeg', extension: '.jpg', label: 'JPEG Image', detected: true };
  }

  // GIF
  if (startsWithAscii(bytes, 'GIF87a') || startsWithAscii(bytes, 'GIF89a')) {
    return { mimeType: 'image/gif', extension: '.gif', label: 'GIF Image', detected: true };
  }

  // RIFF containers (WebP, WAV, AVI)
  if (len >= 12 && startsWithAscii(bytes, 'RIFF', 0)) {
    if (startsWithAscii(bytes, 'WEBP', 8)) {
      return { mimeType: 'image/webp', extension: '.webp', label: 'WebP Image', detected: true };
    }
    if (startsWithAscii(bytes, 'WAVE', 8)) {
      return { mimeType: 'audio/wav', extension: '.wav', label: 'WAV Audio', detected: true };
    }
    if (startsWithAscii(bytes, 'AVI ', 8)) {
      return { mimeType: 'video/x-msvideo', extension: '.avi', label: 'AVI Video', detected: true };
    }
  }

  // BMP (guard against plain text starting with "BM" by checking reserved header bytes [6..9] === 0)
  if (
    len >= 14 &&
    startsWithBytes(bytes, [0x42, 0x4d]) &&
    bytes[6] === 0 &&
    bytes[7] === 0 &&
    bytes[8] === 0 &&
    bytes[9] === 0
  ) {
    return { mimeType: 'image/bmp', extension: '.bmp', label: 'BMP Image', detected: true };
  }

  // ICO
  if (len >= 6 && startsWithBytes(bytes, [0x00, 0x00, 0x01, 0x00]) && (bytes[4]! > 0 || bytes[5]! > 0)) {
    return { mimeType: 'image/x-icon', extension: '.ico', label: 'ICO Icon', detected: true };
  }

  // TIFF
  if (
    startsWithBytes(bytes, [0x49, 0x49, 0x2a, 0x00]) ||
    startsWithBytes(bytes, [0x4d, 0x4d, 0x00, 0x2a])
  ) {
    return { mimeType: 'image/tiff', extension: '.tiff', label: 'TIFF Image', detected: true };
  }

  // ZIP & Office/EPUB/APK/JAR containers
  if (
    startsWithBytes(bytes, [0x50, 0x4b, 0x03, 0x04]) ||
    startsWithBytes(bytes, [0x50, 0x4b, 0x05, 0x06]) ||
    startsWithBytes(bytes, [0x50, 0x4b, 0x07, 0x08])
  ) {
    return detectZipSubtype(bytes);
  }

  // GZIP
  if (startsWithBytes(bytes, [0x1f, 0x8b, 0x08])) {
    return { mimeType: 'application/gzip', extension: '.gz', label: 'GZIP Archive', detected: true };
  }

  // 7-Zip
  if (startsWithBytes(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) {
    return { mimeType: 'application/x-7z-compressed', extension: '.7z', label: '7-Zip Archive', detected: true };
  }

  // RAR
  if (startsWithBytes(bytes, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) {
    return { mimeType: 'application/vnd.rar', extension: '.rar', label: 'RAR Archive', detected: true };
  }

  // BZIP2
  if (len >= 4 && startsWithAscii(bytes, 'BZh') && bytes[3]! >= 0x31 && bytes[3]! <= 0x39) {
    return { mimeType: 'application/x-bzip2', extension: '.bz2', label: 'BZIP2 Archive', detected: true };
  }

  // XZ
  if (startsWithBytes(bytes, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) {
    return { mimeType: 'application/x-xz', extension: '.xz', label: 'XZ Archive', detected: true };
  }

  // TAR (ustar signature at byte offset 257)
  if (len >= 262 && startsWithAscii(bytes, 'ustar', 257)) {
    return { mimeType: 'application/x-tar', extension: '.tar', label: 'TAR Archive', detected: true };
  }

  // ISO BMFF (MP4 / M4A / MOV / AVIF / HEIC)
  if (len >= 12 && startsWithAscii(bytes, 'ftyp', 4)) {
    const brand = ASCII_DECODER.decode(bytes.subarray(8, 12));
    if (brand === 'M4A ') {
      return { mimeType: 'audio/mp4', extension: '.m4a', label: 'M4A Audio', detected: true };
    }
    if (brand === 'qt  ') {
      return { mimeType: 'video/quicktime', extension: '.mov', label: 'QuickTime Video', detected: true };
    }
    if (brand === 'avif' || brand === 'avis') {
      return { mimeType: 'image/avif', extension: '.avif', label: 'AVIF Image', detected: true };
    }
    if (brand === 'heic' || brand === 'heix' || brand === 'mif1') {
      return { mimeType: 'image/heic', extension: '.heic', label: 'HEIC Image', detected: true };
    }
    return { mimeType: 'video/mp4', extension: '.mp4', label: 'MP4 Video', detected: true };
  }

  // EBML (WebM / MKV)
  if (startsWithBytes(bytes, [0x1a, 0x45, 0xdf, 0xa3])) {
    const probe = ASCII_DECODER.decode(bytes.subarray(0, Math.min(len, 64))).toLowerCase();
    if (probe.includes('webm')) {
      return { mimeType: 'video/webm', extension: '.webm', label: 'WebM Video', detected: true };
    }
    return { mimeType: 'video/x-matroska', extension: '.mkv', label: 'MKV Video', detected: true };
  }

  // MP3 (ID3 tag or MPEG frame sync)
  if (
    startsWithAscii(bytes, 'ID3') ||
    startsWithBytes(bytes, [0xff, 0xfb]) ||
    startsWithBytes(bytes, [0xff, 0xf3]) ||
    startsWithBytes(bytes, [0xff, 0xf2])
  ) {
    return { mimeType: 'audio/mpeg', extension: '.mp3', label: 'MP3 Audio', detected: true };
  }

  // OGG
  if (startsWithAscii(bytes, 'OggS')) {
    return { mimeType: 'audio/ogg', extension: '.ogg', label: 'OGG Audio', detected: true };
  }

  // FLAC
  if (startsWithAscii(bytes, 'fLaC')) {
    return { mimeType: 'audio/flac', extension: '.flac', label: 'FLAC Audio', detected: true };
  }

  // WebAssembly
  if (startsWithBytes(bytes, [0x00, 0x61, 0x73, 0x6d])) {
    return { mimeType: 'application/wasm', extension: '.wasm', label: 'WebAssembly', detected: true };
  }

  // SQLite 3 database
  if (startsWithAscii(bytes, 'SQLite format 3\0')) {
    return { mimeType: 'application/x-sqlite3', extension: '.sqlite', label: 'SQLite Database', detected: true };
  }

  // Linux ELF executable/library
  if (startsWithBytes(bytes, [0x7f, 0x45, 0x4c, 0x46])) {
    return { mimeType: 'application/x-elf', extension: '.elf', label: 'ELF Binary', detected: true };
  }

  // Windows PE executable (MZ)
  if (looksLikePeExecutable(bytes)) {
    return { mimeType: 'application/vnd.microsoft.portable-executable', extension: '.exe', label: 'Windows Executable', detected: true };
  }

  // Legacy Microsoft Office OLE2 compound document
  if (startsWithBytes(bytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) {
    return { mimeType: 'application/msword', extension: '.doc', label: 'Office Document (OLE2)', detected: true };
  }

  // WOFF / WOFF2 fonts
  if (startsWithAscii(bytes, 'wOFF')) {
    return { mimeType: 'font/woff', extension: '.woff', label: 'WOFF Font', detected: true };
  }
  if (startsWithAscii(bytes, 'wOF2')) {
    return { mimeType: 'font/woff2', extension: '.woff2', label: 'WOFF2 Font', detected: true };
  }

  // RTF
  if (startsWithAscii(bytes, '{\\rtf')) {
    return { mimeType: 'application/rtf', extension: '.rtf', label: 'RTF Document', detected: true };
  }

  // PostScript
  if (startsWithAscii(bytes, '%!PS-Adobe-')) {
    return { mimeType: 'application/postscript', extension: '.ps', label: 'PostScript', detected: true };
  }

  // --- Text-based Format Detection ---
  if (fullDataHasBinaryBytes) {
    return UNKNOWN_BINARY;
  }

  const text = tryDecodeUtf8Text(bytes, isPartialPrefix);
  if (text === null) {
    return UNKNOWN_BINARY;
  }

  // Strip optional UTF-8 BOM
  const trimmed = text.replace(/^\uFEFF/, '').trimStart();
  const headLower = trimmed.slice(0, 512).toLowerCase();

  // SVG
  if (headLower.startsWith('<svg') || (headLower.startsWith('<?xml') && headLower.includes('<svg'))) {
    return { mimeType: 'image/svg+xml', extension: '.svg', label: 'SVG Vector Image', detected: true };
  }

  // HTML
  if (headLower.startsWith('<!doctype html') || headLower.startsWith('<html')) {
    return { mimeType: 'text/html', extension: '.html', label: 'HTML Document', detected: true };
  }

  // XML
  if (headLower.startsWith('<?xml')) {
    return { mimeType: 'application/xml', extension: '.xml', label: 'XML Document', detected: true };
  }

  // JSON
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    if (!isPartialPrefix && bytes.byteLength <= 512 * 1024) {
      try {
        JSON.parse(trimmed);
        return { mimeType: 'application/json', extension: '.json', label: 'JSON Data', detected: true };
      } catch {
        // Fall through to plain text
      }
    } else if (/^\{\s*"[^"]+"\s*:/.test(trimmed) || /^\[\s*(?:\{|\[|"|-?\d|true|false|null)/.test(trimmed)) {
      return { mimeType: 'application/json', extension: '.json', label: 'JSON Data', detected: true };
    }
  }

  return { mimeType: 'text/plain', extension: '.txt', label: 'Plain Text', detected: true };
}

/**
 * Safely decodes the leading prefix of a raw Base64 / Base64URL string
 * (up to 1024 non-whitespace chars) to preview the likely file type live.
 */
export function detectFileTypeFromBase64Sample(sampleText: string): DetectedFileType | null {
  let compact = '';
  let truncated = false;

  for (let i = 0; i < sampleText.length; i += 1) {
    const code = sampleText.charCodeAt(i);
    if (code === 32 || code === 9 || code === 10 || code === 13) continue;
    compact += sampleText[i]!;
    if (compact.length >= 1024) {
      truncated = i < sampleText.length - 1;
      break;
    }
  }

  if (compact.length < 2) return null;

  // When truncated, trim down to a multiple of 4 so padding validation never fires mid-stream
  const decodeSlice = truncated ? compact.slice(0, compact.length - (compact.length % 4)) : compact;
  if (decodeSlice.length === 0) return null;

  try {
    const decoder = new Base64StreamDecoder();
    const head = decoder.pushString(decodeSlice);
    const tail = truncated ? new Uint8Array(0) : decoder.finish({ allowEmpty: true });

    let bytes: Uint8Array;
    if (tail.byteLength === 0) {
      bytes = head;
    } else if (head.byteLength === 0) {
      bytes = tail;
    } else {
      bytes = new Uint8Array(head.byteLength + tail.byteLength);
      bytes.set(head, 0);
      bytes.set(tail, head.byteLength);
    }

    if (bytes.byteLength === 0) return null;
    return detectFileType(bytes, { isPartialPrefix: truncated });
  } catch {
    return null;
  }
}
