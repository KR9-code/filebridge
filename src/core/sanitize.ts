const WINDOWS_RESERVED_NAMES = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$/i;

// Control characters (U+0000..U+001F, U+007F..U+009F) and Unicode bidi override chars
const UNSAFE_CHARS_REGEX =
  // eslint-disable-next-line no-control-regex
  /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

const ILLEGAL_FILENAME_CHARS_REGEX = /[<>:"/\\|?*]/g;

const MAX_FILENAME_LENGTH = 200;
const MAX_RELATIVE_PATH_LENGTH = 512;
const MAX_RELATIVE_PATH_DEPTH = 32;

const MIME_REGEX = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i;

const MIME_TO_EXTENSION: Record<string, string> = {
  'application/pdf': '.pdf',
  'application/zip': '.zip',
  'application/x-zip-compressed': '.zip',
  'application/gzip': '.gz',
  'application/x-tar': '.tar',
  'application/x-7z-compressed': '.7z',
  'application/x-rar-compressed': '.rar',
  'application/json': '.json',
  'application/xml': '.xml',
  'application/wasm': '.wasm',
  'application/octet-stream': '.bin',
  'application/msword': '.doc',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': '.docx',
  'application/vnd.ms-excel': '.xls',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': '.xlsx',
  'application/vnd.ms-powerpoint': '.ppt',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation': '.pptx',
  'image/png': '.png',
  'image/jpeg': '.jpg',
  'image/gif': '.gif',
  'image/webp': '.webp',
  'image/svg+xml': '.svg',
  'image/bmp': '.bmp',
  'image/x-icon': '.ico',
  'image/tiff': '.tiff',
  'audio/mpeg': '.mp3',
  'audio/wav': '.wav',
  'audio/ogg': '.ogg',
  'audio/flac': '.flac',
  'audio/mp4': '.m4a',
  'video/mp4': '.mp4',
  'video/webm': '.webm',
  'video/quicktime': '.mov',
  'video/x-matroska': '.mkv',
  'text/plain': '.txt',
  'text/csv': '.csv',
  'text/html': '.html',
  'text/css': '.css',
  'text/javascript': '.js',
  'text/markdown': '.md',
  'text/xml': '.xml',
};

/**
 * Safely sanitizes untrusted filenames from imported packages or user input.
 * - Normalizes Unicode to NFC so valid international filenames stay intact.
 * - Strips path traversal prefixes, control characters, and bidi overrides.
 * - Replaces OS-illegal characters and guards Windows reserved device names.
 * - Limits length to 200 characters while preserving file extension.
 */
export function sanitizeFilename(raw: unknown, fallback = 'reconstructed-file.bin'): string {
  if (typeof raw !== 'string') return fallback;

  let cleaned = raw.normalize('NFC').replace(UNSAFE_CHARS_REGEX, '');

  // Strip directory traversal components (both POSIX and Windows separators)
  const segments = cleaned.split(/[/\\]+/).filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
  cleaned = segments.length > 0 ? segments[segments.length - 1]! : '';

  // Replace filesystem-reserved characters
  cleaned = cleaned.replace(ILLEGAL_FILENAME_CHARS_REGEX, '_');

  // Trim trailing dots/spaces (Windows issue) and leading spaces
  cleaned = cleaned.replace(/^[\s.]+/, '').replace(/[\s.]+$/, '').trim();

  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return fallback;
  }

  // Guard Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
  if (WINDOWS_RESERVED_NAMES.test(cleaned)) {
    cleaned = `_${cleaned}`;
  }

  // Cap length while preserving extension when possible
  if (cleaned.length > MAX_FILENAME_LENGTH) {
    const ext = extractExtension(cleaned);
    if (ext && ext.length < 32) {
      const stemMax = MAX_FILENAME_LENGTH - ext.length;
      cleaned = cleaned.slice(0, Math.max(1, stemMax)).trimEnd() + ext;
    } else {
      cleaned = cleaned.slice(0, MAX_FILENAME_LENGTH).trimEnd();
    }
  }

  return cleaned || fallback;
}

/**
 * Safely sanitizes an untrusted relative folder path (from ZIP archives or folder uploads).
 * - Rejects excessive depth (> 32 segments), empty paths, and paths > 512 chars.
 * - Normalizes Unicode NFC, strips control/bidi characters, replaces `\` with `/`.
 * - Strips Windows drive prefixes (e.g. `C:`) and traversal segments (`.` / `..`).
 * - Sanitizes each path segment with `sanitizeFilename` (guards Windows reserved names).
 * Returns `null` when nothing safe remains or the path exceeds structural bounds.
 */
export function sanitizeRelativePath(
  raw: unknown,
): { safePath: string; wasSanitized: boolean } | null {
  if (typeof raw !== 'string') return null;

  let wasSanitized = false;
  let normalized = raw.normalize('NFC');

  const withoutUnsafe = normalized.replace(UNSAFE_CHARS_REGEX, '');
  if (withoutUnsafe !== normalized) {
    wasSanitized = true;
    normalized = withoutUnsafe;
  }

  if (normalized.includes('\\')) {
    wasSanitized = true;
    normalized = normalized.replace(/\\/g, '/');
  }

  if (/^[a-zA-Z]:/.test(normalized)) {
    wasSanitized = true;
    normalized = normalized.replace(/^[a-zA-Z]:/, '');
  }

  if (normalized.startsWith('/')) {
    wasSanitized = true;
  }

  const rawParts = normalized.split('/');
  const safeSegments: string[] = [];

  for (const part of rawParts) {
    if (part === '') {
      continue;
    }
    if (part === '.' || part === '..') {
      wasSanitized = true;
      continue;
    }
    const cleanSeg = sanitizeFilename(part, '');
    if (!cleanSeg) {
      wasSanitized = true;
      continue;
    }
    if (cleanSeg !== part.normalize('NFC')) {
      wasSanitized = true;
    }
    safeSegments.push(cleanSeg);
  }

  if (safeSegments.length === 0 || safeSegments.length > MAX_RELATIVE_PATH_DEPTH) {
    return null;
  }

  const safePath = safeSegments.join('/');
  if (safePath.length > MAX_RELATIVE_PATH_LENGTH) {
    return null;
  }

  return { safePath, wasSanitized };
}

/**
 * Sanitizes a folder name used as the root archive filename (without `.zip.zip`).
 */
export function sanitizeFolderName(raw: unknown, fallback = 'folder'): string {
  const cleaned = sanitizeFilename(raw, fallback);
  const stripped = cleaned.replace(/\.zip$/i, '').replace(/[\s.]+$/, '').trim();
  return stripped || fallback;
}

/**
 * Validates and normalizes MIME type strings (RFC 6838 subset).
 */
export function sanitizeMimeType(raw: unknown): string {
  if (typeof raw !== 'string') return 'application/octet-stream';
  const base = raw.split(';')[0]?.trim().toLowerCase() ?? '';
  if (!base || base.length > 127 || !MIME_REGEX.test(base)) {
    return 'application/octet-stream';
  }
  return base;
}

/**
 * Extracts lowercase extension including leading dot (e.g. ".pdf"), or "" if none.
 */
export function extractExtension(filename: string): string {
  const safeName = filename.trim();
  const lastDot = safeName.lastIndexOf('.');
  if (lastDot <= 0 || lastDot === safeName.length - 1) {
    return '';
  }
  return safeName.slice(lastDot).toLowerCase();
}

/**
 * Suggests a file extension from a sanitized MIME type.
 */
export function suggestExtensionFromMime(mimeType: string): string {
  const clean = sanitizeMimeType(mimeType);
  return MIME_TO_EXTENSION[clean] ?? '.bin';
}

/**
 * Validates and normalizes a user-provided SHA-256 hex digest.
 */
export function normalizeSha256Input(raw: string): string | null {
  const stripped = raw.replace(/\s+/g, '').toLowerCase();
  if (!stripped) return null;
  if (!/^[0-9a-f]{64}$/.test(stripped)) {
    return null;
  }
  return stripped;
}

/**
 * Checks whether a string looks like a valid 64-char hex SHA-256 digest.
 */
export function isValidSha256Hex(raw: unknown): raw is string {
  return typeof raw === 'string' && /^[0-9a-fA-F]{64}$/.test(raw);
}
