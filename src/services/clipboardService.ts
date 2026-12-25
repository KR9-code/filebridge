import { formatBytes } from '../core/format';
import {
  CLIPBOARD_LEGACY_FALLBACK_LIMIT_BYTES,
  CLIPBOARD_SOFT_LIMIT_BYTES,
  FileBridgeError,
  PASTE_AS_FILE_THRESHOLD_BYTES,
} from '../core/types';

export type ClipboardReadResult =
  | { kind: 'text'; text: string }
  | { kind: 'file'; file: File };

export async function copyTextToClipboard(text: string): Promise<void> {
  if (!text) {
    throw new FileBridgeError('CLIPBOARD_ERROR', 'There is no text to copy.');
  }

  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fall through to legacy execCommand fallback
    }
  }

  // Fallback for restricted HTTP or non-focused contexts
  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', 'true');
    textarea.style.position = 'fixed';
    textarea.style.top = '-9999px';
    textarea.style.left = '-9999px';
    textarea.style.opacity = '0';

    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();

    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);

    if (!ok) {
      throw new Error('execCommand returned false');
    }
  } catch {
    throw new FileBridgeError(
      'CLIPBOARD_ERROR',
      'Clipboard access was blocked by the browser. Use Download .txt instead.',
    );
  }
}

export async function copyBlobToClipboard(blob: Blob): Promise<void> {
  if (blob.size > CLIPBOARD_SOFT_LIMIT_BYTES) {
    throw new FileBridgeError(
      'CLIPBOARD_ERROR',
      `Output is ${formatBytes(blob.size)}, which exceeds the ${formatBytes(CLIPBOARD_SOFT_LIMIT_BYTES)} browser clipboard limit. Use Download .txt instead.`,
    );
  }

  // Primary path: write Blob directly via ClipboardItem (avoids giant V8 string allocations)
  if (
    typeof navigator !== 'undefined' &&
    navigator.clipboard &&
    typeof navigator.clipboard.write === 'function' &&
    typeof ClipboardItem !== 'undefined'
  ) {
    try {
      const plainBlob =
        blob.type === 'text/plain' ? blob : blob.slice(0, blob.size, 'text/plain');
      await navigator.clipboard.write([new ClipboardItem({ 'text/plain': plainBlob })]);
      return;
    } catch {
      // Fall through to writeText fallback
    }
  }

  // Fallback 1: async writeText
  if (
    typeof navigator !== 'undefined' &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === 'function'
  ) {
    try {
      const text = await blob.text();
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fall through to legacy execCommand only if small enough
    }
  }

  // Fallback 2: legacy execCommand('copy') — cap at 10 MiB to avoid freezing the DOM
  if (blob.size <= CLIPBOARD_LEGACY_FALLBACK_LIMIT_BYTES) {
    const text = await blob.text();
    await copyTextToClipboard(text);
    return;
  }

  throw new FileBridgeError(
    'CLIPBOARD_ERROR',
    `Browser clipboard could not copy ${formatBytes(blob.size)} on this device. Use Download .txt instead.`,
  );
}

/**
 * Reads plain text from the clipboard. Large payloads (> 64 KiB) are returned
 * directly as a streaming `File` object so the textarea DOM never freezes.
 */
export async function readFromClipboard(): Promise<ClipboardReadResult> {
  if (typeof navigator === 'undefined' || !navigator.clipboard) {
    throw new FileBridgeError(
      'CLIPBOARD_ERROR',
      'Clipboard read is not supported in this browser. Click in the text box and press Ctrl+V (or Cmd+V) to paste.',
    );
  }

  if (typeof navigator.clipboard.read === 'function') {
    try {
      const items = await navigator.clipboard.read();
      for (const item of items) {
        if (item.types.includes('text/plain')) {
          const blob = await item.getType('text/plain');
          if (blob.size === 0) {
            throw new FileBridgeError('EMPTY_INPUT', 'Clipboard is empty.');
          }
          if (blob.size > PASTE_AS_FILE_THRESHOLD_BYTES) {
            return {
              kind: 'file',
              file: new File([blob], 'clipboard-paste.txt', {
                type: 'text/plain;charset=utf-8',
              }),
            };
          }
          return { kind: 'text', text: await blob.text() };
        }
      }
      throw new FileBridgeError('EMPTY_INPUT', 'Clipboard does not contain plain text.');
    } catch (err) {
      if (err instanceof FileBridgeError) throw err;
      // Fall through to readText fallback
    }
  }

  if (typeof navigator.clipboard.readText === 'function') {
    try {
      const text = await navigator.clipboard.readText();
      if (!text) {
        throw new FileBridgeError('EMPTY_INPUT', 'Clipboard is empty.');
      }
      if (text.length > PASTE_AS_FILE_THRESHOLD_BYTES) {
        return {
          kind: 'file',
          file: new File([text], 'clipboard-paste.txt', {
            type: 'text/plain;charset=utf-8',
          }),
        };
      }
      return { kind: 'text', text };
    } catch (err) {
      if (err instanceof FileBridgeError) throw err;
    }
  }

  throw new FileBridgeError(
    'CLIPBOARD_ERROR',
    'Clipboard access was blocked by the browser. Click inside the text box and press Ctrl+V (or Cmd+V) to paste instead.',
  );
}
