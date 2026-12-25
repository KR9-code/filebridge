import { sanitizeFilename } from '../core/sanitize';
import { FileBridgeError } from '../core/types';

const activeUrls = new Set<string>();
const timers = new Map<string, ReturnType<typeof setTimeout>>();

/**
 * Triggers a safe local browser file download from an in-memory Blob.
 * Always sanitizes the filename, forces attachment download via `<a download>`,
 * and revokes temporary object URLs automatically to release memory.
 */
export function triggerBlobDownload(blob: Blob, filename: string): string {
  const safeName = sanitizeFilename(filename, 'download.bin');

  let objectUrl: string;
  try {
    objectUrl = URL.createObjectURL(blob);
  } catch {
    throw new FileBridgeError(
      'DOWNLOAD_ERROR',
      'Unable to prepare file download in this browser. Free some memory and try again.',
    );
  }

  try {
    activeUrls.add(objectUrl);

    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = safeName;
    anchor.rel = 'noopener noreferrer';
    anchor.style.display = 'none';

    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);

    const timer = setTimeout(() => {
      revokeObjectUrl(objectUrl);
    }, 10 * 60_000);
    timers.set(objectUrl, timer);

    return safeName;
  } catch {
    revokeObjectUrl(objectUrl);
    throw new FileBridgeError(
      'DOWNLOAD_ERROR',
      'Browser failed to start the file download.',
    );
  }
}

export function revokeObjectUrl(url: string): void {
  const timer = timers.get(url);
  if (timer) {
    clearTimeout(timer);
    timers.delete(url);
  }
  if (activeUrls.delete(url)) {
    try {
      URL.revokeObjectURL(url);
    } catch {
      // Ignore cleanup errors
    }
  }
}

export function revokeAllObjectUrls(): void {
  for (const url of Array.from(activeUrls)) {
    revokeObjectUrl(url);
  }
}
