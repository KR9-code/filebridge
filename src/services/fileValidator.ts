import { formatBytes } from '../core/format';
import {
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
}

export function validateFileForEncode(file: File): FileValidationResult {
  if (file.size > MAX_FILE_SIZE_BYTES) {
    return {
      valid: false,
      error: new FileBridgeError(
        'FILE_TOO_LARGE',
        `This file is ${formatBytes(file.size)}, which exceeds the tested browser limit of ${formatBytes(MAX_FILE_SIZE_BYTES)}.`,
      ),
    };
  }

  if (file.size > LARGE_FILE_WARNING_BYTES) {
    return {
      valid: true,
      warning: `Large file (${formatBytes(file.size)}). Encoding runs in a background worker and outputs as a downloadable .txt file with a truncated preview.`,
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

export function validateFolderForEncode(folder: SelectedFolderBundle): FileValidationResult {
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

  if (folder.totalBytes > MAX_FILE_SIZE_BYTES) {
    return {
      valid: false,
      error: new FileBridgeError(
        'FILE_TOO_LARGE',
        `This folder totals ${formatBytes(folder.totalBytes)}, which exceeds the tested browser limit of ${formatBytes(MAX_FILE_SIZE_BYTES)}.`,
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
      warning: `Large folder (${formatBytes(folder.totalBytes)} across ${folder.fileCount.toLocaleString('en-US')} files). Packing and encoding run in a background worker and output as a downloadable .txt file with a truncated preview.`,
    };
  }

  return { valid: true };
}

export function validateTextFileForDecode(file: File): FileValidationResult {
  if (file.size === 0) {
    return {
      valid: false,
      error: new FileBridgeError('EMPTY_INPUT', 'The selected text file is empty.'),
    };
  }

  if (file.size > MAX_ENCODED_INPUT_BYTES) {
    return {
      valid: false,
      error: new FileBridgeError(
        'INPUT_TOO_LARGE',
        `This text file is ${formatBytes(file.size)}, which exceeds the tested input limit of ${formatBytes(MAX_ENCODED_INPUT_BYTES)}.`,
      ),
    };
  }

  if (file.size > LARGE_FILE_WARNING_BYTES) {
    return {
      valid: true,
      warning: `Large encoded file (${formatBytes(file.size)}). Processing will stream in a background worker without freezing the page.`,
    };
  }

  return { valid: true };
}
