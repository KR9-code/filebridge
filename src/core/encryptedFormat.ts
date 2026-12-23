import { decodeBase64, encodeBase64 } from './base64';
import { validateKdfParams } from './crypto';
import {
  ENCRYPTED_PACKAGE_FORMAT_VERSION,
  ENCRYPTED_PACKAGE_IDENTIFIER,
  FileBridgeError,
  GCM_NONCE_PREFIX_BYTES,
  GCM_TAG_BITS,
  GCM_TAG_BYTES,
  SALT_BYTES,
  TRANSFER_ID_BYTES,
  type EncryptedEnvelopeHeaderV1,
  type KdfAlgorithm,
} from './types';

export const ENC_PACKAGE_BEGIN = '-----BEGIN FILEBRIDGE ENCRYPTED PACKAGE-----';
export const ENC_PAYLOAD_BEGIN = '-----BEGIN ENCRYPTED PAYLOAD-----';
export const ENC_PAYLOAD_END = '-----END ENCRYPTED PAYLOAD-----';
export const ENC_PACKAGE_END = '-----END FILEBRIDGE ENCRYPTED PACKAGE-----';

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

// Outer envelope must NEVER expose file metadata or secrets
const FORBIDDEN_ENVELOPE_KEYS = new Set([
  'filename',
  'originalFilename',
  'extension',
  'mimeType',
  'size',
  'sha256',
  'password',
  'key',
  'xorKey',
  'secret',
  'passphrase',
]);

export const MIN_CHUNK_SIZE_BYTES = 1024;
export const MAX_CHUNK_SIZE_BYTES = 4 * 1024 * 1024; // 4 MiB max per frame (caps peak memory)
export const MAX_TOTAL_CHUNKS = 100_000;
const STRICT_BASE64URL_REGEX = /^[A-Za-z0-9_-]+$/;

export interface BuiltEncryptedHeader {
  headerText: string;
  canonicalHeaderBytes: Uint8Array;
}

export interface ParsedEncryptedHeader {
  header: EncryptedEnvelopeHeaderV1;
  /** Exact UTF-8 JSON bytes decoded from `Meta:` — passed directly into AES-GCM AAD */
  rawHeaderBytes: Uint8Array;
  saltBytes: Uint8Array;
  noncePrefixBytes: Uint8Array;
  transferIdBytes: Uint8Array;
  payloadStartCharIndex: number;
}

export function startsWithEncryptedPackageMarker(sampleText: string): boolean {
  const trimmed = sampleText.trimStart();
  return (
    trimmed.startsWith(ENC_PACKAGE_BEGIN) ||
    /^FILEBRIDGE\/ENC\/\d+/i.test(trimmed)
  );
}

export function buildEncryptedPackageHeader(
  header: EncryptedEnvelopeHeaderV1,
): BuiltEncryptedHeader {
  // Defensive invariant check: ensure outer envelope never carries plaintext file metadata or secrets
  for (const key of Object.keys(header)) {
    if (FORBIDDEN_ENVELOPE_KEYS.has(key)) {
      throw new FileBridgeError(
        'CORRUPTED_METADATA',
        `Refused to include forbidden plaintext field "${key}" in encrypted envelope.`,
      );
    }
  }

  const validatedKdf = validateKdfParams(header.kdf, header.kdfParams);
  const canonical: EncryptedEnvelopeHeaderV1 = {
    format: 'filebridge-enc',
    version: ENCRYPTED_PACKAGE_FORMAT_VERSION,
    transferId: header.transferId,
    cipher: 'AES-256-GCM',
    tagBits: GCM_TAG_BITS,
    kdf: header.kdf,
    kdfParams: validatedKdf,
    salt: header.salt,
    nonceScheme: 'prefix64-be32-index',
    noncePrefix: header.noncePrefix,
    chunkSize: header.chunkSize,
    totalChunks: header.totalChunks,
  };

  const canonicalHeaderBytes = UTF8_ENCODER.encode(JSON.stringify(canonical));
  const encodedMeta = encodeBase64(canonicalHeaderBytes, { urlSafe: true, pad: false });

  const headerText = [
    ENC_PACKAGE_BEGIN,
    ENCRYPTED_PACKAGE_IDENTIFIER,
    `Meta: ${encodedMeta}`,
    ENC_PAYLOAD_BEGIN,
    '',
  ].join('\n');

  return { headerText, canonicalHeaderBytes };
}

export function buildEncryptedPackageFooter(): string {
  return `\n${ENC_PAYLOAD_END}\n${ENC_PACKAGE_END}\n`;
}

function decodeExactBase64UrlField(
  raw: unknown,
  expectedBytes: number,
  fieldName: string,
): Uint8Array {
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      `Invalid encrypted package metadata: "${fieldName}" must be a non-empty Base64URL string.`,
    );
  }
  let bytes: Uint8Array;
  try {
    bytes = decodeBase64(raw, { acceptDataUri: false, allowEmpty: false }).bytes;
  } catch {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      `Invalid encrypted package metadata: "${fieldName}" is not valid Base64URL.`,
    );
  }
  if (bytes.byteLength !== expectedBytes) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      `Invalid encrypted package metadata: "${fieldName}" must decode to exactly ${expectedBytes} bytes.`,
    );
  }
  return bytes;
}

export function parseEncryptedPackageHeader(headText: string): ParsedEncryptedHeader {
  const leadingWs = headText.length - headText.trimStart().length;
  const body = headText.slice(leadingWs);

  if (!body.startsWith(ENC_PACKAGE_BEGIN)) {
    const bareMatch = /^FILEBRIDGE\/ENC\/(\d+)/i.exec(body);
    if (bareMatch) {
      const versionNum = Number.parseInt(bareMatch[1]!, 10);
      if (versionNum !== ENCRYPTED_PACKAGE_FORMAT_VERSION) {
        throw new FileBridgeError(
          'UNSUPPORTED_PACKAGE_VERSION',
          `Unsupported encrypted package version FILEBRIDGE/ENC/${versionNum}. This version supports FILEBRIDGE/ENC/1.`,
        );
      }
    }
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      `Malformed encrypted FileBridge package: missing "${ENC_PACKAGE_BEGIN}" header.`,
    );
  }

  const lines: Array<{ text: string; endIndex: number }> = [];
  let cursor = 0;
  let foundPayloadBegin = false;

  while (cursor < body.length && lines.length < 32) {
    const nlIdx = body.indexOf('\n', cursor);
    let lineEnd: number;
    let nextCursor: number;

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

    if (lineText === ENC_PAYLOAD_BEGIN) {
      foundPayloadBegin = true;
      break;
    }
  }

  if (!foundPayloadBegin) {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      `Malformed encrypted FileBridge package: missing "${ENC_PAYLOAD_BEGIN}" marker.`,
    );
  }

  const versionLine = lines[1]?.text ?? '';
  const versionMatch = /^FILEBRIDGE\/ENC\/(0|[1-9]\d*)$/.exec(versionLine);
  if (!versionMatch) {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      `Malformed encrypted package: expected "${ENCRYPTED_PACKAGE_IDENTIFIER}", found "${versionLine || '(empty)'}".`,
    );
  }

  const parsedVersion = Number.parseInt(versionMatch[1]!, 10);
  if (parsedVersion !== ENCRYPTED_PACKAGE_FORMAT_VERSION) {
    throw new FileBridgeError(
      'UNSUPPORTED_PACKAGE_VERSION',
      `Unsupported encrypted package version FILEBRIDGE/ENC/${parsedVersion}. This version supports FILEBRIDGE/ENC/1 only.`,
      { version: parsedVersion },
    );
  }

  const metaLine = lines.slice(2, -1).find((l) => l.text.startsWith('Meta:'));
  if (!metaLine) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Malformed encrypted package: missing "Meta:" header line.',
    );
  }

  const encodedMeta = metaLine.text.slice('Meta:'.length).trim();
  if (!encodedMeta || !STRICT_BASE64URL_REGEX.test(encodedMeta)) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Malformed encrypted package: metadata header must be unpadded Base64URL.',
    );
  }

  let rawHeaderBytes: Uint8Array;
  try {
    rawHeaderBytes = decodeBase64(encodedMeta, { acceptDataUri: false, allowEmpty: false }).bytes;
  } catch {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Encrypted package metadata header is corrupted (invalid Base64URL encoding).',
    );
  }

  let jsonText: string;
  try {
    jsonText = UTF8_DECODER.decode(rawHeaderBytes);
  } catch {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Encrypted package metadata header is corrupted (invalid UTF-8).',
    );
  }

  let rawObj: unknown;
  try {
    rawObj = JSON.parse(jsonText);
  } catch {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Encrypted package metadata header is corrupted (invalid JSON).',
    );
  }

  if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Encrypted metadata must be a JSON object.');
  }

  const obj = rawObj as Record<string, unknown>;

  if (obj.format !== 'filebridge-enc') {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      'Invalid encrypted metadata: format must be "filebridge-enc".',
    );
  }

  if (obj.version !== ENCRYPTED_PACKAGE_FORMAT_VERSION) {
    throw new FileBridgeError(
      'UNSUPPORTED_PACKAGE_VERSION',
      `Unsupported encrypted metadata version ${String(obj.version)}. Expected 1.`,
    );
  }

  if (obj.cipher !== 'AES-256-GCM') {
    throw new FileBridgeError(
      'UNSUPPORTED_ENCODING',
      `Unsupported cipher "${String(obj.cipher)}". Expected "AES-256-GCM".`,
    );
  }

  if (obj.tagBits !== GCM_TAG_BITS) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      `Unsupported GCM tagBits "${String(obj.tagBits)}". Expected 128.`,
    );
  }

  if (obj.nonceScheme !== 'prefix64-be32-index') {
    throw new FileBridgeError(
      'UNSUPPORTED_ENCODING',
      `Unsupported nonce scheme "${String(obj.nonceScheme)}".`,
    );
  }

  const kdf = obj.kdf;
  if (kdf !== 'argon2id' && kdf !== 'pbkdf2-sha256') {
    throw new FileBridgeError(
      'UNSUPPORTED_KDF',
      `Unsupported key derivation algorithm "${String(kdf)}".`,
    );
  }

  const kdfParams = validateKdfParams(kdf as KdfAlgorithm, obj.kdfParams);
  const transferIdBytes = decodeExactBase64UrlField(obj.transferId, TRANSFER_ID_BYTES, 'transferId');
  const saltBytes = decodeExactBase64UrlField(obj.salt, SALT_BYTES, 'salt');
  const noncePrefixBytes = decodeExactBase64UrlField(
    obj.noncePrefix,
    GCM_NONCE_PREFIX_BYTES,
    'noncePrefix',
  );

  const chunkSize = obj.chunkSize;
  if (
    typeof chunkSize !== 'number' ||
    !Number.isSafeInteger(chunkSize) ||
    chunkSize < MIN_CHUNK_SIZE_BYTES ||
    chunkSize > MAX_CHUNK_SIZE_BYTES
  ) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      `Invalid encrypted metadata: chunkSize must be between ${MIN_CHUNK_SIZE_BYTES} and ${MAX_CHUNK_SIZE_BYTES}.`,
    );
  }

  const totalChunks = obj.totalChunks;
  if (
    typeof totalChunks !== 'number' ||
    !Number.isSafeInteger(totalChunks) ||
    totalChunks < 1 ||
    totalChunks > MAX_TOTAL_CHUNKS
  ) {
    throw new FileBridgeError(
      'CORRUPTED_METADATA',
      `Invalid encrypted metadata: totalChunks must be between 1 and ${MAX_TOTAL_CHUNKS}.`,
    );
  }

  const header: EncryptedEnvelopeHeaderV1 = {
    format: 'filebridge-enc',
    version: ENCRYPTED_PACKAGE_FORMAT_VERSION,
    transferId: obj.transferId as string,
    cipher: 'AES-256-GCM',
    tagBits: GCM_TAG_BITS,
    kdf: kdf as KdfAlgorithm,
    kdfParams,
    salt: obj.salt as string,
    nonceScheme: 'prefix64-be32-index',
    noncePrefix: obj.noncePrefix as string,
    chunkSize,
    totalChunks,
  };

  return {
    header,
    rawHeaderBytes,
    saltBytes,
    noncePrefixBytes,
    transferIdBytes,
    payloadStartCharIndex: leadingWs + cursor,
  };
}

export function validateEncryptedPackageFooter(tailText: string): { payloadEndIndex: number } {
  const payloadEndIdx = tailText.indexOf(ENC_PAYLOAD_END);
  if (payloadEndIdx === -1) {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      `Truncated or malformed encrypted package: missing "${ENC_PAYLOAD_END}" marker.`,
    );
  }

  const afterPayloadEnd = tailText.slice(payloadEndIdx + ENC_PAYLOAD_END.length);
  const pkgEndIdx = afterPayloadEnd.indexOf(ENC_PACKAGE_END);
  if (pkgEndIdx === -1) {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      `Truncated or malformed encrypted package: missing "${ENC_PACKAGE_END}" marker.`,
    );
  }

  const trailing = afterPayloadEnd.slice(pkgEndIdx + ENC_PACKAGE_END.length).trim();
  if (trailing.length > 0) {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      'Malformed encrypted package: unexpected extra content after closing footer.',
    );
  }

  return { payloadEndIndex: payloadEndIdx };
}

/**
 * Frames a single AES-GCM ciphertext+tag chunk with a 4-byte big-endian length prefix.
 */
export function frameEncryptedChunk(ciphertextWithTag: Uint8Array): Uint8Array {
  const len = ciphertextWithTag.byteLength;
  const framed = new Uint8Array(4 + len);
  framed[0] = (len >>> 24) & 0xff;
  framed[1] = (len >>> 16) & 0xff;
  framed[2] = (len >>> 8) & 0xff;
  framed[3] = len & 0xff;
  framed.set(ciphertextWithTag, 4);
  return framed;
}

/**
 * O(N) streaming parser for length-prefixed encrypted chunks:
 *   [uint32be length][ciphertext + 16-byte GCM tag]
 * Queues incoming slices without quadratic buffer reallocation, allocates each
 * frame buffer once when complete, and enforces strict frame bounds.
 */
export class EncryptedFrameStreamParser {
  private readonly maxFrameBytes: number;
  private chunks: Uint8Array[] = [];
  private headIdx = 0;
  private headOffset = 0;
  private queuedBytes = 0;

  constructor(maxPlaintextChunkBytes: number) {
    // Allow room for the final encrypted manifest chunk even when chunkSize is small
    this.maxFrameBytes = Math.max(maxPlaintextChunkBytes, 65_536) + GCM_TAG_BYTES;
  }

  private compactQueue(): void {
    if (this.headIdx >= this.chunks.length) {
      this.chunks.length = 0;
      this.headIdx = 0;
      this.headOffset = 0;
    } else if (this.headIdx >= 1024 && this.headIdx * 2 >= this.chunks.length) {
      this.chunks = this.chunks.slice(this.headIdx);
      this.headIdx = 0;
    }
  }

  private peekUint32BE(): number {
    let value = 0;
    let chunkIdx = this.headIdx;
    let off = this.headOffset;

    for (let i = 0; i < 4; i += 1) {
      while (off >= this.chunks[chunkIdx]!.byteLength) {
        chunkIdx += 1;
        off = 0;
      }
      value = (value << 8) | this.chunks[chunkIdx]![off]!;
      off += 1;
    }
    return value >>> 0;
  }

  private readExact(length: number): Uint8Array {
    const out = new Uint8Array(length);
    let written = 0;

    while (written < length) {
      const head = this.chunks[this.headIdx]!;
      const available = head.byteLength - this.headOffset;
      const take = Math.min(available, length - written);

      out.set(head.subarray(this.headOffset, this.headOffset + take), written);
      written += take;
      this.headOffset += take;
      this.queuedBytes -= take;

      if (this.headOffset >= head.byteLength) {
        this.headIdx += 1;
        this.headOffset = 0;
      }
    }

    this.compactQueue();
    return out;
  }

  private discardExact(length: number): void {
    let remaining = length;
    while (remaining > 0) {
      const head = this.chunks[this.headIdx]!;
      const available = head.byteLength - this.headOffset;
      const drop = Math.min(available, remaining);
      remaining -= drop;
      this.headOffset += drop;
      this.queuedBytes -= drop;

      if (this.headOffset >= head.byteLength) {
        this.headIdx += 1;
        this.headOffset = 0;
      }
    }

    this.compactQueue();
  }

  public push(bytes: Uint8Array): Uint8Array[] {
    if (bytes.byteLength === 0) return [];

    this.chunks.push(bytes);
    this.queuedBytes += bytes.byteLength;

    const frames: Uint8Array[] = [];

    while (this.queuedBytes >= 4) {
      const frameLen = this.peekUint32BE();

      if (frameLen < GCM_TAG_BYTES || frameLen > this.maxFrameBytes) {
        throw new FileBridgeError(
          'CHUNK_INTEGRITY_ERROR',
          `Corrupted encrypted chunk framing: invalid frame length (${frameLen} bytes).`,
        );
      }

      if (this.queuedBytes < 4 + frameLen) {
        break;
      }

      this.discardExact(4);
      frames.push(this.readExact(frameLen));
    }

    return frames;
  }

  public finish(): void {
    if (this.queuedBytes > 0) {
      throw new FileBridgeError(
        'CHUNK_INTEGRITY_ERROR',
        `Truncated encrypted payload: ${this.queuedBytes} incomplete trailing byte(s) remain.`,
      );
    }
  }
}

/**
 * Helper to split a raw binary framed payload into individual ciphertext+tag frames.
 * Used by interoperability/security tests.
 */
export function splitEncryptedFrames(
  binaryPayload: Uint8Array,
  maxPlaintextChunkBytes = MAX_CHUNK_SIZE_BYTES,
): Uint8Array[] {
  const parser = new EncryptedFrameStreamParser(maxPlaintextChunkBytes);
  const frames = parser.push(binaryPayload);
  parser.finish();
  return frames;
}

/**
 * Helper to join individual ciphertext+tag frames back into a framed binary payload.
 */
export function joinEncryptedFrames(frames: Uint8Array[]): Uint8Array {
  const framed = frames.map((f) => frameEncryptedChunk(f));
  const totalLen = framed.reduce((sum, f) => sum + f.byteLength, 0);
  const out = new Uint8Array(totalLen);
  let off = 0;
  for (const f of framed) {
    out.set(f, off);
    off += f.byteLength;
  }
  return out;
}
