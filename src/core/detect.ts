import { parseDataUriPrefix } from './base64';
import { formatKdfSummary } from './crypto';
import {
  parseEncryptedPackageHeader,
  startsWithEncryptedPackageMarker,
} from './encryptedFormat';
import { detectFileTypeFromBase64Sample } from './fileType';
import { parsePackageHeader, startsWithPackageMarker } from './packageFormat';
import { sanitizeMimeType, suggestExtensionFromMime } from './sanitize';
import { FileBridgeError, type DetectedInput } from './types';

const SAMPLE_BASE64_CHARS_REGEX = /^[A-Za-z0-9+/=_\-\s]+$/;
const TRUNCATED_PREVIEW_REGEX = /\[\s*Preview truncated\b/i;

export const TRUNCATED_PREVIEW_ERROR_MESSAGE =
  'This input is a truncated preview, not the full encoded file. Large files cannot be copied from the preview box — click "Download .txt" on the File → Text tab, then use "Import .txt" here.';

/**
 * Detects whether pasted text contains FileBridge's own truncated preview placeholder
 * (including legacy outputs that showed a closing footer after the notice).
 */
export function containsTruncatedPreviewNotice(text: string): boolean {
  return TRUNCATED_PREVIEW_REGEX.test(text);
}

/**
 * Fast, non-blocking format detection from a header sample of up to 16–32 KB.
 * Never attempts to decode the full payload during live typing.
 */
export function detectInputFormat(sampleText: string): DetectedInput {
  if (!sampleText || sampleText.trim().length === 0) {
    return {
      kind: 'empty',
      label: 'Waiting for input',
      requiresXorKey: false,
      requiresPassword: false,
    };
  }

  if (containsTruncatedPreviewNotice(sampleText)) {
    return {
      kind: 'invalid',
      label: 'Truncated preview pasted',
      requiresXorKey: false,
      requiresPassword: false,
      errorCode: 'MALFORMED_PACKAGE',
      errorMessage: TRUNCATED_PREVIEW_ERROR_MESSAGE,
    };
  }

  // 1. Check Encrypted FileBridge Package armor FIRST (since it starts with "FILEBRIDGE/")
  if (startsWithEncryptedPackageMarker(sampleText)) {
    try {
      const parsed = parseEncryptedPackageHeader(sampleText);
      const kdfSummary = formatKdfSummary(parsed.header.kdf, parsed.header.kdfParams);
      return {
        kind: 'filebridge-encrypted',
        label: `Encrypted FileBridge Package v${parsed.header.version} (AES-256-GCM)`,
        requiresXorKey: false,
        requiresPassword: true,
        packageVersion: parsed.header.version,
        encryptedHeader: parsed.header,
        kdfSummary,
      };
    } catch (err) {
      const fbErr =
        err instanceof FileBridgeError
          ? err
          : new FileBridgeError('MALFORMED_PACKAGE', String(err));
      return {
        kind: 'invalid',
        label: 'Invalid Encrypted Package',
        requiresXorKey: false,
        requiresPassword: false,
        errorCode: fbErr.code,
        errorMessage: fbErr.message,
      };
    }
  }

  // 2. Check plain FileBridge Package armor
  if (startsWithPackageMarker(sampleText)) {
    try {
      const parsed = parsePackageHeader(sampleText);
      const isXor = parsed.metadata.encoding === 'xor+base64';
      return {
        kind: 'filebridge-package',
        label: isXor
          ? `FileBridge Package v${parsed.metadata.version} (XOR + Base64)`
          : `FileBridge Package v${parsed.metadata.version} (Base64)`,
        requiresXorKey: isXor,
        requiresPassword: false,
        packageVersion: parsed.metadata.version,
        metadata: parsed.metadata,
        sanitizedFilename: parsed.sanitizedFilename,
        sanitizedMimeType: parsed.sanitizedMimeType,
      };
    } catch (err) {
      const fbErr =
        err instanceof FileBridgeError
          ? err
          : new FileBridgeError('MALFORMED_PACKAGE', String(err));
      return {
        kind: 'invalid',
        label: 'Invalid FileBridge Package',
        requiresXorKey: false,
        requiresPassword: false,
        errorCode: fbErr.code,
        errorMessage: fbErr.message,
      };
    }
  }

  // 3. Check Data URI prefix
  const dataUri = parseDataUriPrefix(sampleText);
  if (dataUri) {
    if (!dataUri.isBase64) {
      return {
        kind: 'invalid',
        label: 'Unsupported Data URI',
        requiresXorKey: false,
        requiresPassword: false,
        errorCode: 'UNSUPPORTED_DATA_URI',
        errorMessage:
          'Data URI must include ";base64," to be decoded as a binary file.',
      };
    }
    let mimeType = sanitizeMimeType(dataUri.mimeType);
    let ext = suggestExtensionFromMime(mimeType);
    let detectedFileTypeLabel: string | undefined;

    if (mimeType === 'application/octet-stream') {
      const sniffed = detectFileTypeFromBase64Sample(
        sampleText.slice(dataUri.payloadCharOffset),
      );
      if (sniffed && sniffed.detected) {
        mimeType = sniffed.mimeType;
        ext = sniffed.extension;
        detectedFileTypeLabel = sniffed.label;
      }
    }

    return {
      kind: 'data-uri',
      label: detectedFileTypeLabel
        ? `Base64 Data URI · ${detectedFileTypeLabel} (${ext})`
        : `Base64 Data URI (${mimeType})`,
      requiresXorKey: false,
      requiresPassword: false,
      mimeType,
      suggestedFilename: `decoded-file${ext}`,
      detectedFileTypeLabel,
    };
  }

  // 4. Check sample characters for raw Base64 / Base64URL
  const probe = sampleText.slice(0, 4096);
  if (!SAMPLE_BASE64_CHARS_REGEX.test(probe)) {
    return {
      kind: 'invalid',
      label: 'Unrecognized text format',
      requiresXorKey: false,
      requiresPassword: false,
      errorCode: 'INVALID_BASE64',
      errorMessage:
        'Input contains characters that are not valid Base64, Base64URL, Data URI, or FileBridge Package text.',
    };
  }

  const compact = probe.replace(/\s+/g, '');
  const hasUrlChars = compact.includes('-') || compact.includes('_');
  const hasStdChars = compact.includes('+') || compact.includes('/');

  if (hasUrlChars && hasStdChars) {
    return {
      kind: 'invalid',
      label: 'Mixed Base64 alphabets',
      requiresXorKey: false,
      requiresPassword: false,
      errorCode: 'INVALID_BASE64',
      errorMessage:
        'Input mixes standard Base64 (+, /) and Base64URL (-, _) characters.',
    };
  }

  const baseLabel = hasUrlChars ? 'Raw Base64URL' : 'Raw Base64';
  const sniffed = detectFileTypeFromBase64Sample(sampleText);
  if (sniffed && sniffed.detected) {
    return {
      kind: 'raw-base64',
      label: `${baseLabel} · ${sniffed.label} (${sniffed.extension})`,
      requiresXorKey: false,
      requiresPassword: false,
      mimeType: sniffed.mimeType,
      suggestedFilename: `decoded-file${sniffed.extension}`,
      detectedFileTypeLabel: sniffed.label,
    };
  }

  return {
    kind: 'raw-base64',
    label: baseLabel,
    requiresXorKey: false,
    requiresPassword: false,
    mimeType: 'application/octet-stream',
    suggestedFilename: 'decoded-file.bin',
  };
}
