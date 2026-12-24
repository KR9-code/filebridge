import { formatBytes } from '../core/format';
import {
  EXTENDED_MAX_ENCODED_INPUT_BYTES,
  EXTENDED_MAX_FILE_SIZE_BYTES,
  FileBridgeError,
  LARGE_FILE_WARNING_BYTES,
  MAX_ENCODED_INPUT_BYTES,
  MAX_FILE_SIZE_BYTES,
  MAX_FOLDER_FILES,
} from '../core/types';
import type { SelectedFolderBundle } from './folderService';

export interface BrowserCapabilityReport {
  supported: boolean;
  missing: string[];
  hasWebWorkers: boolean;
  hasServiceWorker: boolean;
  hasClipboardApi: boolean;
  hasWebCrypto: boolean;
  hasWebAssembly: boolean;
}

export function checkBrowserCapabilities(): BrowserCapabilityReport {
  const missing: string[] = [];

  if (typeof Blob === 'undefined') missing.push('Blob API');
  if (typeof TextEncoder === 'undefined') missing.push('TextEncoder');
  if (typeof TextDecoder === 'undefined') missing.push('TextDecoder');
  if (typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
    missing.push('URL.createObjectURL');
  }
  if (
    typeof Blob !== 'undefined' &&
    typeof Blob.prototype.arrayBuffer !== 'function' &&
    typeof FileReader === 'undefined'
  ) {
    missing.push('Blob reading API');
  }

  return {
    supported: missing.length === 0,
    missing,
    hasWebWorkers: typeof Worker !== 'undefined',
    hasServiceWorker: typeof navigator !== 'undefined' && 'serviceWorker' in navigator,
    hasClipboardApi:
      typeof navigator !== 'undefined' &&
      Boolean(navigator.clipboard && typeof navigator.clipboard.writeText === 'function'),
    hasWebCrypto:
      typeof globalThis.crypto !== 'undefined' &&
      typeof globalThis.crypto.subtle !== 'undefined' &&
      typeof globalThis.crypto.getRandomValues === 'function',
    hasWebAssembly:
      typeof WebAssembly === 'object' && typeof WebAssembly.instantiate === 'function',
  };
}

export interface FileValidationResult {
  valid: boolean;
  warning?: string;
  error?: FileBridgeError;
  /** True when the file exceeds the default limit but fits inside Extended Large-File Mode. */
  canUnlockExtended?: boolean;
}

export function validateFileForEncode(
  file: File,
  allowExtendedSize = false,
): FileValidationResult {
  const limit = allowExtendedSize ? EXTENDED_MAX_FILE_SIZE_BYTES : MAX_FILE_SIZE_BYTES;
  if (file.size > limit) {
    const canUnlock = !allowExtendedSize && file.size <= EXTENDED_MAX_FILE_SIZE_BYTES;
    return {
      valid: false,
      canUnlockExtended: canUnlock,
      error: new FileBridgeError(
        'FILE_TOO_LARGE',
        canUnlock
          ? `This file is ${formatBytes(file.size)}, which exceeds the default tested limit of ${formatBytes(MAX_FILE_SIZE_BYTES)}. Enable Extended Large-File Mode (up to ${formatBytes(EXTENDED_MAX_FILE_SIZE_BYTES)}) in Advanced Settings to process it on a 64-bit desktop browser.`
          : `This file is ${formatBytes(file.size)}, which exceeds the maximum browser limit of ${formatBytes(limit)}.`,
      ),
    };
  }

  if (file.size > LARGE_FILE_WARNING_BYTES) {
    return {
      valid: true,
      warning: `Large file (${formatBytes(file.size)}). Encoding streams in a background worker in 16 MB Blob batches and outputs as a downloadable .txt file with a truncated preview.`,
    };
  }

  if (file.size === 0) {
    return {
      valid: true,
      warning: 'Zero-byte file selected. FileBridge Package mode will preserve its filename and verify its empty SHA-256 hash.',
    };
  }

  return { valid: true };
}

export function validateFolderForEncode(
  folder: SelectedFolderBundle,
  allowExtendedSize = false,
): FileValidationResult {
  if (folder.fileCount === 0 && folder.directoryCount === 0) {
    return {
      valid: false,
      error: new FileBridgeError(
        'EMPTY_INPUT',
        'Selected folder contains no files or subdirectories to transfer.',
      ),
    };
  }

  if (folder.fileCount > MAX_FOLDER_FILES) {
    return {
      valid: false,
      error: new FileBridgeError(
        'FILE_TOO_LARGE',
        `This folder contains ${folder.fileCount.toLocaleString('en-US')} files, which exceeds the ${MAX_FOLDER_FILES.toLocaleString('en-US')}-file browser limit.`,
      ),
    };
  }

  const limit = allowExtendedSize ? EXTENDED_MAX_FILE_SIZE_BYTES : MAX_FILE_SIZE_BYTES;
  if (folder.totalBytes > limit) {
    const canUnlock = !allowExtendedSize && folder.totalBytes <= EXTENDED_MAX_FILE_SIZE_BYTES;
    return {
      valid: false,
      canUnlockExtended: canUnlock,
      error: new FileBridgeError(
        'FILE_TOO_LARGE',
        canUnlock
          ? `This folder totals ${formatBytes(folder.totalBytes)}, which exceeds the default tested limit of ${formatBytes(MAX_FILE_SIZE_BYTES)}. Enable Extended Large-File Mode (up to ${formatBytes(EXTENDED_MAX_FILE_SIZE_BYTES)}) in Advanced Settings to process it on a 64-bit desktop browser.`
          : `This folder totals ${formatBytes(folder.totalBytes)}, which exceeds the maximum browser limit of ${formatBytes(limit)}.`,
      ),
    };
  }

  if (folder.fileCount === 0 && folder.directoryCount > 0) {
    return {
      valid: true,
      warning:
        'This folder contains only empty subdirectories. FileBridge will preserve the folder structure inside the archive.',
    };
  }

  if (folder.totalBytes > LARGE_FILE_WARNING_BYTES) {
    return {
      valid: true,
      warning: `Large folder (${formatBytes(folder.totalBytes)} across ${folder.fileCount.toLocaleString('en-US')} files). Packing and encoding stream in a background worker and output as a downloadable .txt file with a truncated preview.`,
    };
  }

  return { valid: true };
}

export function validateTextFileForDecode(
  file: File,
  allowExtendedSize = false,
): FileValidationResult {
  if (file.size === 0) {
    return {
      valid: false,
      error: new FileBridgeError('EMPTY_INPUT', 'The selected text file is empty.'),
    };
  }

  const limit = allowExtendedSize ? EXTENDED_MAX_ENCODED_INPUT_BYTES : MAX_ENCODED_INPUT_BYTES;
  if (file.size > limit) {
    const canUnlock = !allowExtendedSize && file.size <= EXTENDED_MAX_ENCODED_INPUT_BYTES;
    return {
      valid: false,
      canUnlockExtended: canUnlock,
      error: new FileBridgeError(
        'INPUT_TOO_LARGE',
        canUnlock
          ? `This text file is ${formatBytes(file.size)}, which exceeds the default tested limit of ${formatBytes(MAX_ENCODED_INPUT_BYTES)}. Enable Extended Large-File Mode (up to ${formatBytes(EXTENDED_MAX_ENCODED_INPUT_BYTES)}) in Advanced Settings to decode it on a 64-bit desktop browser.`
          : `This text file is ${formatBytes(file.size)}, which exceeds the maximum input limit of ${formatBytes(limit)}.`,
      ),
    };
  }

  if (file.size > LARGE_FILE_WARNING_BYTES) {
    return {
      valid: true,
      warning: `Large encoded file (${formatBytes(file.size)}). Processing streams in a background worker in 16 MB Blob batches without freezing the page.`,
    };
  }

  return { valid: true };
}
