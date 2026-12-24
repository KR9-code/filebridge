import { formatBytes } from '../core/format';
import { sanitizeFolderName, sanitizeRelativePath } from '../core/sanitize';
import {
  EXTENDED_MAX_FILE_SIZE_BYTES,
  FileBridgeError,
  MAX_FILE_SIZE_BYTES,
  MAX_FOLDER_FILES,
  type FolderEntryInput,
} from '../core/types';
import { extractZipEntry, type ZipArchiveInspection } from '../core/zipArchive';

export interface SelectedFolderBundle {
  folderName: string;
  archiveFilename: string;
  entries: FolderEntryInput[];
  fileCount: number;
  directoryCount: number;
  totalBytes: number;
}

interface WebkitFileSystemEntry {
  readonly isFile: boolean;
  readonly isDirectory: boolean;
  readonly name: string;
  readonly fullPath: string;
}

interface WebkitFileSystemFileEntry extends WebkitFileSystemEntry {
  file: (success: (file: File) => void, error?: (err: DOMException) => void) => void;
}

interface WebkitFileSystemDirectoryReader {
  readEntries: (
    success: (entries: WebkitFileSystemEntry[]) => void,
    error?: (err: DOMException) => void,
  ) => void;
}

interface WebkitFileSystemDirectoryEntry extends WebkitFileSystemEntry {
  createReader: () => WebkitFileSystemDirectoryReader;
}

interface DirectoryHandleLike {
  getDirectoryHandle: (name: string, opts?: { create?: boolean }) => Promise<DirectoryHandleLike>;
  getFileHandle: (name: string, opts?: { create?: boolean }) => Promise<{
    createWritable: () => Promise<{
      write: (data: BufferSource | Blob | string) => Promise<void>;
      close: () => Promise<void>;
    }>;
  }>;
}

type WindowWithDirectoryPicker = Window & {
  showDirectoryPicker?: (options?: { mode?: 'read' | 'readwrite' }) => Promise<DirectoryHandleLike>;
};

/**
 * Converts a FileList or File[] from `<input webkitdirectory>` or multi-file selection
 * into a sanitized `SelectedFolderBundle`.
 */
export function collectFolderFromFileList(files: FileList | File[]): SelectedFolderBundle {
  const list = Array.from(files);
  const entries: FolderEntryInput[] = [];
  let fileCount = 0;
  let totalBytes = 0;
  let commonRoot: string | null = null;
  let allShareRoot = list.length > 0;

  for (const file of list) {
    const rawRel = (file as File & { webkitRelativePath?: string }).webkitRelativePath || '';
    const relNormalized = rawRel.replace(/\\/g, '/').replace(/^\/+/, '');
    const slashIdx = relNormalized.indexOf('/');
    if (slashIdx > 0) {
      const rootCandidate = relNormalized.slice(0, slashIdx);
      if (commonRoot === null) {
        commonRoot = rootCandidate;
      } else if (commonRoot !== rootCandidate) {
        allShareRoot = false;
      }
    } else {
      allShareRoot = false;
    }

    const sanitized = sanitizeRelativePath(relNormalized || file.name);
    if (!sanitized) continue;

    entries.push({
      relativePath: sanitized.safePath,
      file,
      isDirectory: false,
      lastModified: file.lastModified,
    });
    fileCount += 1;
    totalBytes += file.size;
  }

  const folderName = sanitizeFolderName(
    allShareRoot && commonRoot ? commonRoot : 'selected-files',
    'folder',
  );

  return {
    folderName,
    archiveFilename: `${folderName}.zip`,
    entries,
    fileCount,
    directoryCount: 0,
    totalBytes,
  };
}

function readEntryFile(entry: WebkitFileSystemFileEntry): Promise<File> {
  return new Promise<File>((resolve, reject) => {
    entry.file(resolve, (err) => reject(err ?? new Error(`Failed to read "${entry.name}".`)));
  });
}

function readAllDirectoryEntries(
  dirEntry: WebkitFileSystemDirectoryEntry,
): Promise<WebkitFileSystemEntry[]> {
  const reader = dirEntry.createReader();
  const collected: WebkitFileSystemEntry[] = [];

  return new Promise<WebkitFileSystemEntry[]>((resolve, reject) => {
    const readBatch = () => {
      // Chrome returns at most 100 entries per readEntries() call; loop until empty
      reader.readEntries(
        (batch) => {
          if (batch.length === 0) {
            resolve(collected);
            return;
          }
          collected.push(...batch);
          readBatch();
        },
        (err) => reject(err ?? new Error(`Failed to list directory "${dirEntry.name}".`)),
      );
    };
    readBatch();
  });
}

export type DroppedSelection =
  | { kind: 'single-file'; file: File }
  | { kind: 'folder'; folder: SelectedFolderBundle }
  | { kind: 'empty' };

/**
 * Inspects a drag-and-drop DataTransfer payload.
 * - Single regular file -> `{ kind: 'single-file', file }` (existing behavior unchanged).
 * - Dropped directory (including empty subfolders) or multiple files -> `{ kind: 'folder', folder }`.
 */
export async function collectDroppedSelection(
  dataTransfer: DataTransfer,
  allowExtendedSize = false,
): Promise<DroppedSelection> {
  const maxBytesLimit = allowExtendedSize ? EXTENDED_MAX_FILE_SIZE_BYTES : MAX_FILE_SIZE_BYTES;
  const items = Array.from(dataTransfer.items ?? []);
  const fsEntries: WebkitFileSystemEntry[] = [];
  let hasEntryApi = false;

  for (const item of items) {
    if (item.kind !== 'file') continue;
    const withEntry = item as DataTransferItem & {
      webkitGetAsEntry?: () => WebkitFileSystemEntry | null;
    };
    if (typeof withEntry.webkitGetAsEntry === 'function') {
      hasEntryApi = true;
      const entry = withEntry.webkitGetAsEntry();
      if (entry) fsEntries.push(entry);
    }
  }

  if (!hasEntryApi || fsEntries.length === 0) {
    const fallbackFiles = Array.from(dataTransfer.files ?? []);
    if (fallbackFiles.length === 0) return { kind: 'empty' };
    if (fallbackFiles.length === 1) return { kind: 'single-file', file: fallbackFiles[0]! };
    return { kind: 'folder', folder: collectFolderFromFileList(fallbackFiles) };
  }

  // Single regular file keeps existing single-file workflow untouched
  if (fsEntries.length === 1 && fsEntries[0]!.isFile) {
    const file = await readEntryFile(fsEntries[0]! as WebkitFileSystemFileEntry);
    return { kind: 'single-file', file };
  }

  const collectedEntries: FolderEntryInput[] = [];
  let fileCount = 0;
  let directoryCount = 0;
  let totalBytes = 0;

  const assertBounds = (): void => {
    if (fileCount > MAX_FOLDER_FILES) {
      throw new FileBridgeError(
        'FILE_TOO_LARGE',
        `Dropped folder contains more than ${MAX_FOLDER_FILES.toLocaleString('en-US')} files.`,
      );
    }
    if (totalBytes > maxBytesLimit) {
      throw new FileBridgeError(
        'FILE_TOO_LARGE',
        `Dropped folder exceeds the ${formatBytes(maxBytesLimit)} limit.${
          allowExtendedSize
            ? ''
            : ` Enable Extended Large-File Mode (up to ${formatBytes(EXTENDED_MAX_FILE_SIZE_BYTES)}) in Advanced Settings if needed.`
        }`,
      );
    }
  };

  const walkEntry = async (entry: WebkitFileSystemEntry, prefix: string): Promise<void> => {
    const rawRel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const sanitized = sanitizeRelativePath(rawRel);
    if (!sanitized) return;

    if (entry.isFile) {
      const file = await readEntryFile(entry as WebkitFileSystemFileEntry);
      fileCount += 1;
      totalBytes += file.size;
      assertBounds();
      collectedEntries.push({
        relativePath: sanitized.safePath,
        file,
        isDirectory: false,
        lastModified: file.lastModified,
      });
      return;
    }

    if (entry.isDirectory) {
      const children = await readAllDirectoryEntries(entry as WebkitFileSystemDirectoryEntry);
      if (children.length === 0) {
        directoryCount += 1;
        collectedEntries.push({
          relativePath: sanitized.safePath,
          isDirectory: true,
        });
        return;
      }
      for (const child of children) {
        await walkEntry(child, sanitized.safePath);
      }
    }
  };

  for (const rootEntry of fsEntries) {
    await walkEntry(rootEntry, '');
  }

  const folderName = sanitizeFolderName(
    fsEntries.length === 1 && fsEntries[0]!.isDirectory ? fsEntries[0]!.name : 'selected-files',
    'folder',
  );

  return {
    kind: 'folder',
    folder: {
      folderName,
      archiveFilename: `${folderName}.zip`,
      entries: collectedEntries,
      fileCount,
      directoryCount,
      totalBytes,
    },
  };
}

/**
 * Returns true in Chromium browsers that support direct folder extraction via File System Access API.
 */
export function hasDirectoryPickerSupport(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof (window as WindowWithDirectoryPicker).showDirectoryPicker === 'function'
  );
}

/**
 * Extracts a verified ZIP archive directly into a user-chosen local folder.
 * Uses only sanitized relative path segments (`entry.safePath`) and checks CRC-32 per file.
 */
export async function extractZipToDirectory(
  zipBlob: Blob,
  inspection: ZipArchiveInspection,
  onProgress?: (done: number, total: number, currentPath: string) => void,
  maxUncompressedBytes?: number,
): Promise<{ extractedFiles: number; createdDirs: number; cancelled: boolean }> {
  const picker = (window as WindowWithDirectoryPicker).showDirectoryPicker;
  if (typeof picker !== 'function') {
    throw new FileBridgeError(
      'UNSUPPORTED_BROWSER',
      'Direct folder extraction is not supported in this browser. Download the .zip file and extract it normally.',
    );
  }

  let rootDir: DirectoryHandleLike;
  try {
    rootDir = await picker({ mode: 'readwrite' });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      return { extractedFiles: 0, createdDirs: 0, cancelled: true };
    }
    throw new FileBridgeError(
      'DOWNLOAD_ERROR',
      'Could not open the selected destination folder for writing.',
    );
  }

  const totalEntries = inspection.entries.length;
  const createdDirPaths = new Set<string>();
  let extractedFiles = 0;

  const ensureDir = async (segments: string[]): Promise<DirectoryHandleLike> => {
    let dir = rootDir;
    let built = '';
    for (const seg of segments) {
      built = built ? `${built}/${seg}` : seg;
      dir = await dir.getDirectoryHandle(seg, { create: true });
      createdDirPaths.add(built);
    }
    return dir;
  };

  for (let i = 0; i < totalEntries; i += 1) {
    const entry = inspection.entries[i]!;
    const segments = entry.safePath.split('/').filter(Boolean);
    if (segments.length === 0) continue;

    if (entry.isDirectory) {
      await ensureDir(segments);
      onProgress?.(i + 1, totalEntries, `${entry.safePath}/`);
      continue;
    }

    const plainBytes = await extractZipEntry(zipBlob, entry, maxUncompressedBytes);
    const parentSegments = segments.slice(0, -1);
    const filename = segments[segments.length - 1]!;
    const parentDir = parentSegments.length > 0 ? await ensureDir(parentSegments) : rootDir;

    const fileHandle = await parentDir.getFileHandle(filename, { create: true });
    const writable = await fileHandle.createWritable();
    await writable.write(plainBytes as BufferSource);
    await writable.close();

    extractedFiles += 1;
    onProgress?.(i + 1, totalEntries, entry.safePath);
  }

  return {
    extractedFiles,
    createdDirs: createdDirPaths.size,
    cancelled: false,
  };
}
