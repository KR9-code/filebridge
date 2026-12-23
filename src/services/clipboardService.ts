import { formatBytes } from '../core/format';
import { CLIPBOARD_SOFT_LIMIT_BYTES, FileBridgeError } from '../core/types';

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
      `Output is ${formatBytes(blob.size)}, which exceeds the ${formatBytes(CLIPBOARD_SOFT_LIMIT_BYTES)} clipboard limit. Use Download .txt instead.`,
    );
  }

  const text = await blob.text();
  await copyTextToClipboard(text);
}
