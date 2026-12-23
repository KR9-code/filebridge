import { decodeBase64, encodeBase64 } from './base64';
import { isValidSha256Hex, sanitizeFilename, sanitizeMimeType } from './sanitize';
import {
  FileBridgeError,
  PACKAGE_FORMAT_VERSION,
  PACKAGE_IDENTIFIER,
  XOR_ALGORITHM_ID,
  type FileBridgePackageMetadataV1,
} from './types';

export const PACKAGE_BEGIN = '-----BEGIN FILEBRIDGE PACKAGE-----';
export const PAYLOAD_BEGIN = '-----BEGIN PAYLOAD-----';
export const PAYLOAD_END = '-----END PAYLOAD-----';
export const PACKAGE_END = '-----END FILEBRIDGE PACKAGE-----';

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

const FORBIDDEN_SECRET_KEYS = new Set(['key', 'xorKey', 'password', 'secret', 'passphrase']);

const STRICT_BASE64URL_REGEX = /^[A-Za-z0-9_-]+$/;

export interface ParsedPackageHeader {
  metadata: FileBridgePackageMetadataV1;
  sanitizedFilename: string;
  sanitizedMimeType: string;
  /** Character index inside `headText` immediately after the PAYLOAD_BEGIN line break */
  payloadStartCharIndex: number;
}

/**
 * Builds the ASCII armor header for a FILEBRIDGE/1 package.
 * Metadata is strictly validated to ensure secrets (like XOR keys) are never embedded.
 */
export function buildPackageHeader(meta: FileBridgePackageMetadataV1): string {
  const safeMeta: FileBridgePackageMetadataV1 = {
    format: 'filebridge',
    version: PACKAGE_FORMAT_VERSION,
    filename: meta.filename,
    mimeType: sanitizeMimeType(meta.mimeType),
    size: meta.size,
    encoding: meta.encoding,
    sha256: meta.sha256.toLowerCase(),
    ...(meta.encoding === 'xor+base64'
      ? { xor: { algorithm: XOR_ALGORITHM_ID } }
      : {}),
    ...(meta.createdAt ? { createdAt: meta.createdAt } : {}),
  };

  for (const k of Object.keys(safeMeta)) {
    if (FORBIDDEN_SECRET_KEYS.has(k)) {
      throw new FileBridgeError('CORRUPTED_METADATA', `Refused to embed forbidden field '${k}' in package metadata.`);
    }
  }

  const jsonBytes = UTF8_ENCODER.encode(JSON.stringify(safeMeta));
  const encodedMeta = encodeBase64(jsonBytes, { urlSafe: true, pad: false });

  return [
    PACKAGE_BEGIN,
    PACKAGE_IDENTIFIER,
    `Meta: ${encodedMeta}`,
    PAYLOAD_BEGIN,
    '',
  ].join('\n');
}

export function buildPackageFooter(hasPayloadBytes: boolean): string {
  const prefix = hasPayloadBytes ? '\n' : '';
  return `${prefix}${PAYLOAD_END}\n${PACKAGE_END}\n`;
}

/**
 * Fast check determining whether input begins with a FileBridge package marker.
 */
export function startsWithPackageMarker(sampleText: string): boolean {
  const trimmed = sampleText.trimStart();
  return (
    trimmed.startsWith(PACKAGE_BEGIN) ||
    /^FILEBRIDGE\/\d+/i.test(trimmed)
  );
}

/**
 * Parses and strictly validates the FILEBRIDGE/1 package header.
 */
export function parsePackageHeader(headText: string): ParsedPackageHeader {
  const leadingWs = headText.length - headText.trimStart().length;
  const body = headText.slice(leadingWs);

  if (!body.startsWith(PACKAGE_BEGIN)) {
    // Check if user pasted a bare FILEBRIDGE/N header without BEGIN marker
    const bareMatch = /^FILEBRIDGE\/(\d+)/i.exec(body);
    if (bareMatch) {
      const versionNum = Number.parseInt(bareMatch[1]!, 10);
      if (versionNum !== PACKAGE_FORMAT_VERSION) {
        throw new FileBridgeError(
          'UNSUPPORTED_PACKAGE_VERSION',
          `Unsupported FileBridge package version FILEBRIDGE/${versionNum}. This version supports FILEBRIDGE/1.`,
        );
      }
    }
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      `Malformed FileBridge package: missing "${PACKAGE_BEGIN}" header.`,
    );
  }

  // Locate PAYLOAD_BEGIN marker in the header region
  const lines: Array<{ text: string; endIndex: number }> = [];
  let cursor = 0;
  let foundPayloadBegin = false;

  while (cursor < body.length && lines.length < 32) {
    let nlIdx = body.indexOf('\n', cursor);
    let nextCursor: number;
    let lineEnd: number;

    if (nlIdx === -1) {
      lineEnd = body.length;
      nextCursor = body.length;
    } else {
      lineEnd = nlIdx > cursor && body[nlIdx - 1] === '\r' ? nlIdx - 1 : nlIdx;
      nextCursor = nlIdx + 1;
    }

    const lineText = body.slice(cursor, lineEnd).trim();
    lines.push({ text: lineText, endIndex: nextCursor });
    cursor = nextCursor;

    if (lineText === PAYLOAD_BEGIN) {
      foundPayloadBegin = true;
      break;
    }
  }

  if (!foundPayloadBegin) {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      `Malformed FileBridge package: missing "${PAYLOAD_BEGIN}" marker.`,
    );
  }

  const versionLine = lines[1]?.text ?? '';
  const versionMatch = /^FILEBRIDGE\/(0|[1-9]\d*)$/.exec(versionLine);
  if (!versionMatch) {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      `Malformed FileBridge package: expected format identifier "${PACKAGE_IDENTIFIER}", found "${versionLine || '(empty)'}".`,
    );
  }

  const parsedVersion = Number.parseInt(versionMatch[1]!, 10);
  if (parsedVersion !== PACKAGE_FORMAT_VERSION) {
    throw new FileBridgeError(
      'UNSUPPORTED_PACKAGE_VERSION',
      `Unsupported FileBridge package version FILEBRIDGE/${parsedVersion}. This version supports FILEBRIDGE/1 only.`,
      { version: parsedVersion },
    );
  }

  const metaLine = lines.slice(2, -1).find((l) => l.text.startsWith('Meta:'));
  if (!metaLine) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Malformed FileBridge package: missing "Meta:" header line.',
    );
  }

  const encodedMeta = metaLine.text.slice('Meta:'.length).trim();
  if (!encodedMeta || !STRICT_BASE64URL_REGEX.test(encodedMeta)) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Malformed FileBridge package: metadata header must be unpadded Base64URL.',
    );
  }

  let metaBytes: Uint8Array;
  try {
    metaBytes = decodeBase64(encodedMeta, { acceptDataUri: false, allowEmpty: false }).bytes;
  } catch {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Package metadata header is corrupted (invalid Base64URL encoding).',
    );
  }

  let jsonText: string;
  try {
    jsonText = UTF8_DECODER.decode(metaBytes);
  } catch {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Package metadata header is corrupted (invalid UTF-8 bytes).',
    );
  }

  let rawObj: unknown;
  try {
    rawObj = JSON.parse(jsonText);
  } catch {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Package metadata header is corrupted (invalid JSON).',
    );
  }

  const validated = validateMetadataV1(rawObj);
  const payloadStartCharIndex = leadingWs + cursor;

  return {
    metadata: validated,
    sanitizedFilename: sanitizeFilename(validated.filename),
    sanitizedMimeType: sanitizeMimeType(validated.mimeType),
    payloadStartCharIndex,
  };
}

function validateMetadataV1(raw: unknown): FileBridgePackageMetadataV1 {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Package metadata must be a JSON object.');
  }

  const obj = raw as Record<string, unknown>;

  if (obj.format !== 'filebridge') {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Invalid package metadata: format must be "filebridge".');
  }

  if (obj.version !== PACKAGE_FORMAT_VERSION) {
    throw new FileBridgeError(
      'UNSUPPORTED_PACKAGE_VERSION',
      `Unsupported metadata version ${String(obj.version)}. Expected version ${PACKAGE_FORMAT_VERSION}.`,
    );
  }

  if (typeof obj.filename !== 'string') {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Invalid package metadata: filename must be a string.');
  }

  if (typeof obj.mimeType !== 'string') {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Invalid package metadata: mimeType must be a string.');
  }

  if (typeof obj.size !== 'number' || !Number.isSafeInteger(obj.size) || obj.size < 0) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Invalid package metadata: size must be a non-negative integer.',
    );
  }

  const encoding = obj.encoding;
  if (encoding !== 'base64' && encoding !== 'xor+base64') {
    throw new FileBridgeError(
      'UNSUPPORTED_ENCODING',
      `Unsupported package encoding "${String(encoding)}". Supported encodings: "base64", "xor+base64".`,
    );
  }

  if (!isValidSha256Hex(obj.sha256)) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Invalid package metadata: sha256 must be a 64-character hexadecimal digest.',
    );
  }

  let xorMeta: FileBridgePackageMetadataV1['xor'];
  if (encoding === 'xor+base64') {
    const rawXor = obj.xor;
    if (!rawXor || typeof rawXor !== 'object' || Array.isArray(rawXor)) {
      throw new FileBridgeError(
        'CORRUPTED_METADATA',
        'Invalid package metadata: missing XOR algorithm descriptor for xor+base64 package.',
      );
    }
    const xorObj = rawXor as Record<string, unknown>;
    if (xorObj.algorithm !== XOR_ALGORITHM_ID) {
      throw new FileBridgeError(
        'UNSUPPORTED_ENCODING',
        `Unsupported XOR algorithm "${String(xorObj.algorithm)}". Expected "${XOR_ALGORITHM_ID}".`,
      );
    }
    xorMeta = { algorithm: XOR_ALGORITHM_ID };
  }

  const createdAt = typeof obj.createdAt === 'string' ? obj.createdAt : undefined;

  return {
    format: 'filebridge',
    version: PACKAGE_FORMAT_VERSION,
    filename: obj.filename,
    mimeType: obj.mimeType,
    size: obj.size,
    encoding,
    sha256: obj.sha256.toLowerCase(),
    ...(xorMeta ? { xor: xorMeta } : {}),
    ...(createdAt ? { createdAt } : {}),
  };
}

/**
 * Validates that a package's closing footer contains both PAYLOAD_END and PACKAGE_END markers
 * in the proper order.
 */
export function validatePackageFooter(tailText: string): { payloadEndIndex: number } {
  const payloadEndIdx = tailText.indexOf(PAYLOAD_END);
  if (payloadEndIdx === -1) {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      `Truncated or malformed FileBridge package: missing "${PAYLOAD_END}" marker.`,
    );
  }

  const afterPayloadEnd = tailText.slice(payloadEndIdx + PAYLOAD_END.length);
  const pkgEndIdx = afterPayloadEnd.indexOf(PACKAGE_END);
  if (pkgEndIdx === -1) {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      `Truncated or malformed FileBridge package: missing "${PACKAGE_END}" marker.`,
    );
  }

  const trailing = afterPayloadEnd.slice(pkgEndIdx + PACKAGE_END.length).trim();
  if (trailing.length > 0) {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      'Malformed FileBridge package: unexpected extra content after package footer.',
    );
  }

  return { payloadEndIndex: payloadEndIdx };
}
