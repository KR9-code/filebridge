import {
  Base64StreamDecoder,
  Base64StreamEncoder,
  encodeBase64,
  encodeBase64ToBytes,
  parseDataUriPrefix,
} from './base64';
import { BlobChunkAccumulator } from './blobAccumulator';
import {
  DEFAULT_KDF_PROFILE,
  assertWebCryptoAvailable,
  buildChunkAad,
  decryptChunkAesGcm,
  deriveAesGcmKey,
  deriveChunkNonce,
  encryptChunkAesGcm,
  formatKdfSummary,
  generateRandomBytes,
  resolveKdfConfig,
} from './crypto';
import {
  ENC_PAYLOAD_END,
  EncryptedFrameStreamParser,
  buildEncryptedPackageFooter,
  buildEncryptedPackageHeader,
  frameEncryptedChunk,
  parseEncryptedPackageHeader,
  startsWithEncryptedPackageMarker,
  validateEncryptedPackageFooter,
} from './encryptedFormat';
import {
  TRUNCATED_PREVIEW_ERROR_MESSAGE,
  containsTruncatedPreviewNotice,
} from './detect';
import { detectFileType, hasBinaryControlBytes } from './fileType';
import {
  PAYLOAD_END,
  buildPackageFooter,
  buildPackageHeader,
  parsePackageHeader,
  startsWithPackageMarker,
  validatePackageFooter,
} from './packageFormat';
import { formatBytes } from './format';
import { Sha256Hasher } from './sha256';
import {
  extractExtension,
  isValidSha256Hex,
  normalizeSha256Input,
  sanitizeFilename,
  sanitizeFolderName,
  sanitizeMimeType,
  suggestExtensionFromMime,
} from './sanitize';
import { createZipArchive } from './zipArchive';
import {
  DECODE_CHUNK_BYTES,
  ENCODE_CHUNK_BYTES,
  ENCRYPTED_CHUNK_BYTES,
  ENCRYPTED_PACKAGE_FORMAT_VERSION,
  EXTENDED_MAX_ENCODED_INPUT_BYTES,
  EXTENDED_MAX_FILE_SIZE_BYTES,
  FileBridgeError,
  GCM_NONCE_PREFIX_BYTES,
  GCM_TAG_BITS,
  MAX_ENCODED_INPUT_BYTES,
  MAX_FILE_SIZE_BYTES,
  PACKAGE_FORMAT_VERSION,
  SALT_BYTES,
  TEXT_PREVIEW_LIMIT_CHARS,
  TRANSFER_ID_BYTES,
  type DecodeOptions,
  type DecodeResult,
  type EncodeOptions,
  type EncodeResult,
  type EncodingAlgorithm,
  type FileBridgePackageMetadataV1,
  type IntegrityStatus,
  type ProgressUpdate,
} from './types';
import { encodeXorKey, xorTransformInPlace } from './xor';

const UTF8_ENCODER = new TextEncoder();
const ASCII_DECODER = new TextDecoder('ascii');
const UTF8_DECODER = new TextDecoder('utf-8');
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });

function getMaxFileLimit(allowExtended?: boolean): number {
  return allowExtended ? EXTENDED_MAX_FILE_SIZE_BYTES : MAX_FILE_SIZE_BYTES;
}

function getMaxEncodedLimit(allowExtended?: boolean): number {
  return allowExtended ? EXTENDED_MAX_ENCODED_INPUT_BYTES : MAX_ENCODED_INPUT_BYTES;
}

function bytesToHexPrefix(bytes: Uint8Array, byteCount = 4): string {
  const count = Math.min(bytes.byteLength, byteCount);
  let hex = '';
  for (let i = 0; i < count; i += 1) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

async function buildPreviewText(
  outputBlob: Blob,
): Promise<{ previewText: string; isPreviewTruncated: boolean; totalChars: number }> {
  const outputSizeBytes = outputBlob.size;
  if (outputSizeBytes <= TEXT_PREVIEW_LIMIT_CHARS) {
    const previewText = await outputBlob.text();
    return { previewText, isPreviewTruncated: false, totalChars: previewText.length };
  }

  // Head-only preview: NEVER append the closing footer on a truncated preview so it
  // cannot be mistaken for a complete package if someone copies the textarea.
  const headLen = Math.min(outputSizeBytes, 8_000);
  const headText = UTF8_DECODER.decode(await readBlobChunk(outputBlob, 0, headLen));
  const previewText = `${headText}\n\n... [Preview truncated: showing first ${headLen.toLocaleString('en-US')} of ${outputSizeBytes.toLocaleString('en-US')} bytes. Do NOT copy this preview - click Download .txt to save the complete file.] ...`;
  return { previewText, isPreviewTruncated: true, totalChars: outputSizeBytes };
}

function isBase64OrWhitespaceByte(code: number): boolean {
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    (code >= 48 && code <= 57) || // 0-9
    code === 43 || // '+'
    code === 47 || // '/'
    code === 45 || // '-'
    code === 95 || // '_'
    code === 61 || // '='
    code === 32 || // ' '
    code === 9 || // '\t'
    code === 10 || // '\n'
    code === 13 // '\r'
  );
}

/**
 * Provides clear positional diagnostics when a payload chunk fails Base64 decoding,
 * explicitly detecting pasted FileBridge truncated previews before blaming a single character.
 */
function diagnoseInvalidPayloadChunk(chunkBytes: Uint8Array, originalError: unknown): never {
  const chunkText = UTF8_DECODER.decode(chunkBytes);
  if (containsTruncatedPreviewNotice(chunkText)) {
    throw new FileBridgeError('MALFORMED_PACKAGE', TRUNCATED_PREVIEW_ERROR_MESSAGE);
  }

  for (let i = 0; i < chunkBytes.byteLength; i += 1) {
    const code = chunkBytes[i]!;
    if (!isBase64OrWhitespaceByte(code)) {
      if (code > 127) {
        const badChar = UTF8_DECODER.decode(
          chunkBytes.subarray(i, Math.min(i + 4, chunkBytes.byteLength)),
        );
        throw new FileBridgeError(
          'INVALID_BASE64',
          `Invalid non-Base64 character '${badChar.charAt(0)}' found in payload.`,
        );
      }
      break;
    }
  }

  throw originalError;
}

function validateInnerEncryptedManifest(raw: unknown): FileBridgePackageMetadataV1 {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Decrypted inner manifest is not a JSON object.');
  }
  const obj = raw as Record<string, unknown>;
  if (obj.format !== 'filebridge' || obj.version !== PACKAGE_FORMAT_VERSION) {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Decrypted inner manifest format or version is invalid.');
  }
  if (typeof obj.filename !== 'string' || typeof obj.mimeType !== 'string') {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Decrypted inner manifest is missing filename or mimeType.');
  }
  if (typeof obj.size !== 'number' || !Number.isSafeInteger(obj.size) || obj.size < 0) {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Decrypted inner manifest has an invalid size.');
  }
  if (obj.encoding !== 'aes-256-gcm') {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Decrypted inner manifest has an unexpected encoding.');
  }
  if (!isValidSha256Hex(obj.sha256)) {
    throw new FileBridgeError('CORRUPTED_METADATA', 'Decrypted inner manifest has an invalid SHA-256 checksum.');
  }

  return {
    format: 'filebridge',
    version: PACKAGE_FORMAT_VERSION,
    filename: obj.filename,
    mimeType: obj.mimeType,
    size: obj.size,
    encoding: 'aes-256-gcm',
    sha256: obj.sha256.toLowerCase(),
    ...(typeof obj.createdAt === 'string' ? { createdAt: obj.createdAt } : {}),
  };
}

/**
 * Encrypts the ENTIRE FileBridge package (all file chunks + inner metadata manifest)
 * into a versioned FILEBRIDGE/ENC/1 envelope using AES-256-GCM with unique 96-bit
 * nonces per chunk and full envelope metadata bound as Additional Authenticated Data.
 */
async function encodeEncryptedPackageEngine(
  options: EncodeOptions,
  callbacks: EngineCallbacks = {},
): Promise<EncodeResult> {
  const startTime = performance.now();
  const {
    file,
    filename,
    mimeType,
    lineWrap = true,
    password,
    kdfProfile = DEFAULT_KDF_PROFILE,
    customKdfParams,
  } = options;
  const { onProgress, isCancelled } = callbacks;

  assertWebCryptoAvailable();

  const maxFileLimit = getMaxFileLimit(options.allowExtendedSize);
  const totalSize = file.size;
  if (totalSize > maxFileLimit) {
    throw new FileBridgeError(
      'FILE_TOO_LARGE',
      `File exceeds the ${formatBytes(maxFileLimit)} limit (${formatBytes(totalSize)} selected).${
        options.allowExtendedSize
          ? ''
          : ` Enable Extended Large-File Mode (up to ${formatBytes(EXTENDED_MAX_FILE_SIZE_BYTES)}) in Advanced Settings if needed.`
      }`,
    );
  }

  if (!password || password.length === 0) {
    throw new FileBridgeError('PASSWORD_EMPTY', 'Password cannot be empty for encrypted packages.');
  }

  const sanitizedFilename = sanitizeFilename(filename, 'file.bin');
  const sanitizedMimeType = sanitizeMimeType(mimeType);
  const { kdf, params: kdfParams } = resolveKdfConfig(kdfProfile, customKdfParams);
  const kdfSummary = formatKdfSummary(kdf, kdfParams);

  const saltBytes = generateRandomBytes(SALT_BYTES);
  const transferIdBytes = generateRandomBytes(TRANSFER_ID_BYTES);
  const noncePrefixBytes = generateRandomBytes(GCM_NONCE_PREFIX_BYTES);

  const chunkSize = ENCRYPTED_CHUNK_BYTES;
  const dataChunkCount = totalSize === 0 ? 0 : Math.ceil(totalSize / chunkSize);
  const totalChunks = dataChunkCount + 1; // +1 for final encrypted inner manifest chunk

  const { headerText, canonicalHeaderBytes } = buildEncryptedPackageHeader({
    format: 'filebridge-enc',
    version: ENCRYPTED_PACKAGE_FORMAT_VERSION,
    transferId: encodeBase64(transferIdBytes, { urlSafe: true, pad: false }),
    cipher: 'AES-256-GCM',
    tagBits: GCM_TAG_BITS,
    kdf,
    kdfParams,
    salt: encodeBase64(saltBytes, { urlSafe: true, pad: false }),
    nonceScheme: 'prefix64-be32-index',
    noncePrefix: encodeBase64(noncePrefixBytes, { urlSafe: true, pad: false }),
    chunkSize,
    totalChunks,
  });

  assertNotCancelled(isCancelled);
  onProgress?.(
    makeProgress('deriving-key', 0, totalSize, `Deriving encryption key via ${kdfSummary}…`),
  );

  const aesKey = await deriveAesGcmKey(password, saltBytes, kdf, kdfParams, ['encrypt']);
  assertNotCancelled(isCancelled);

  const hasher = new Sha256Hasher();
  const b64Encoder = new Base64StreamEncoder({ lineWrap: lineWrap ? 76 : 0 });
  const outputAcc = new BlobChunkAccumulator();

  outputAcc.pushBytes(UTF8_ENCODER.encode(headerText));

  const pushFramed = (ciphertextWithTag: Uint8Array): void => {
    const framed = frameEncryptedChunk(ciphertextWithTag);
    const encoded = b64Encoder.pushBytes(framed);
    if (encoded.byteLength > 0) {
      outputAcc.pushBytes(encoded);
    }
  };

  let outputBlob: Blob;
  let sha256: string;

  try {
    let offset = 0;
    for (let chunkIndex = 0; chunkIndex < dataChunkCount; chunkIndex += 1) {
      assertNotCancelled(isCancelled);

      const end = Math.min(offset + chunkSize, totalSize);
      const plaintextChunk = await readBlobChunk(file, offset, end);

      try {
        assertNotCancelled(isCancelled);
        hasher.update(plaintextChunk);

        const nonce = deriveChunkNonce(noncePrefixBytes, chunkIndex);
        const aad = buildChunkAad(
          canonicalHeaderBytes,
          transferIdBytes,
          chunkIndex,
          totalChunks,
          0,
        );
        const ciphertextWithTag = await encryptChunkAesGcm(aesKey, nonce, plaintextChunk, aad);
        pushFramed(ciphertextWithTag);
      } finally {
        plaintextChunk.fill(0);
      }

      offset = end;
      onProgress?.(
        makeProgress(
          'encrypting',
          offset,
          totalSize,
          `Encrypting chunk ${chunkIndex + 1} of ${dataChunkCount} (AES-256-GCM)…`,
        ),
      );
    }

    assertNotCancelled(isCancelled);
    onProgress?.(makeProgress('finalizing', totalSize, totalSize, 'Encrypting package metadata…'));

    // Encrypt the inner FileBridge metadata manifest as the final authenticated chunk (kind = 1)
    sha256 = hasher.digestHex();
    const innerManifest: FileBridgePackageMetadataV1 = {
      format: 'filebridge',
      version: PACKAGE_FORMAT_VERSION,
      filename: sanitizedFilename,
      mimeType: sanitizedMimeType,
      size: totalSize,
      encoding: 'aes-256-gcm',
      sha256,
      createdAt: new Date().toISOString(),
    };

    const manifestBytes = UTF8_ENCODER.encode(JSON.stringify(innerManifest));
    try {
      const manifestNonce = deriveChunkNonce(noncePrefixBytes, dataChunkCount);
      const manifestAad = buildChunkAad(
        canonicalHeaderBytes,
        transferIdBytes,
        dataChunkCount,
        totalChunks,
        1,
      );
      const encryptedManifest = await encryptChunkAesGcm(
        aesKey,
        manifestNonce,
        manifestBytes,
        manifestAad,
      );
      pushFramed(encryptedManifest);
    } finally {
      manifestBytes.fill(0);
    }

    const finalB64 = b64Encoder.finish();
    if (finalB64.byteLength > 0) {
      outputAcc.pushBytes(finalB64);
    }

    outputAcc.pushBytes(UTF8_ENCODER.encode(buildEncryptedPackageFooter()));
    outputBlob = outputAcc.toBlob('text/plain;charset=utf-8');
  } catch (err) {
    outputAcc.clear();
    throw err;
  }

  const { previewText, isPreviewTruncated, totalChars } = await buildPreviewText(outputBlob);

  // Use random transfer ID prefix so even the exported .txt filename leaks zero original metadata
  const suggestedTxtFilename = `filebridge-encrypted-${bytesToHexPrefix(transferIdBytes, 4)}.txt`;

  onProgress?.(makeProgress('finalizing', totalSize, totalSize, 'Encryption complete.'));

  return {
    blob: outputBlob,
    previewText,
    isPreviewTruncated,
    totalChars,
    outputSizeBytes: outputBlob.size,
    outputFormat: 'encrypted',
    encoding: 'aes-256-gcm',
    originalFilename: filename,
    sanitizedFilename,
    mimeType: sanitizedMimeType,
    originalSizeBytes: totalSize,
    sha256,
    suggestedTxtFilename,
    durationMs: performance.now() - startTime,
    lineWrapped: lineWrap,
    isEncrypted: true,
    kdfSummary,
    totalChunks,
  };
}

/**
 * Authenticates and decrypts a FILEBRIDGE/ENC/1 package chunk-by-chunk.
 * Plaintext Blob is ONLY assembled after every chunk authenticates and the
 * decrypted inner manifest SHA-256 + byte size match.
 */
async function decodeEncryptedPackageEngine(
  inputBlob: Blob,
  headText: string,
  totalInputBytes: number,
  options: DecodeOptions,
  callbacks: EngineCallbacks = {},
  startTime: number,
): Promise<DecodeResult> {
  const { password } = options;
  const { onProgress, isCancelled } = callbacks;

  assertWebCryptoAvailable();

  const parsed = parseEncryptedPackageHeader(headText);
  const { header, rawHeaderBytes, saltBytes, noncePrefixBytes, transferIdBytes } = parsed;
  const kdfSummary = formatKdfSummary(header.kdf, header.kdfParams);

  const payloadStartByte = UTF8_ENCODER.encode(
    headText.slice(0, parsed.payloadStartCharIndex),
  ).byteLength;

  const tailLen = Math.min(totalInputBytes - payloadStartByte, 4096);
  const tailStartByte = totalInputBytes - tailLen;
  const tailBytes = await readBlobChunk(inputBlob, tailStartByte, totalInputBytes);
  let tailText: string;
  try {
    tailText = UTF8_FATAL_DECODER.decode(tailBytes);
  } catch {
    throw new FileBridgeError(
      'MALFORMED_PACKAGE',
      'Malformed encrypted package footer: invalid UTF-8 bytes.',
    );
  }

  const { payloadEndIndex } = validateEncryptedPackageFooter(tailText);
  const tailPrefixBytes = UTF8_ENCODER.encode(tailText.slice(0, payloadEndIndex)).byteLength;
  const payloadEndByte = tailStartByte + tailPrefixBytes;

  if (payloadEndByte <= payloadStartByte) {
    throw new FileBridgeError('MALFORMED_PACKAGE', 'Malformed encrypted FileBridge package: empty or invalid payload.');
  }

  // Fast pre-KDF payload sanity check so obviously corrupted non-Base64 text fails before running Argon2id
  const probeLen = Math.min(payloadEndByte - payloadStartByte, 64);
  const probeBytes = await readBlobChunk(inputBlob, payloadStartByte, payloadStartByte + probeLen);
  const probeText = UTF8_DECODER.decode(probeBytes);
  if (containsTruncatedPreviewNotice(probeText)) {
    throw new FileBridgeError('MALFORMED_PACKAGE', TRUNCATED_PREVIEW_ERROR_MESSAGE);
  }
  if (!/^[A-Za-z0-9+/=\s]+$/.test(probeText)) {
    throw new FileBridgeError(
      'INVALID_BASE64',
      'Encrypted payload contains invalid Base64 characters.',
    );
  }

  if (!password || password.length === 0) {
    throw new FileBridgeError(
      'PASSWORD_REQUIRED',
      'This package is encrypted with AES-256-GCM. Enter the password to decrypt it.',
    );
  }

  const payloadTotalBytes = Math.max(0, payloadEndByte - payloadStartByte);

  assertNotCancelled(isCancelled);
  onProgress?.(
    makeProgress('deriving-key', 0, payloadTotalBytes, `Deriving decryption key via ${kdfSummary}…`),
  );

  const aesKey = await deriveAesGcmKey(password, saltBytes, header.kdf, header.kdfParams, ['decrypt']);
  assertNotCancelled(isCancelled);

  const b64Decoder = new Base64StreamDecoder();
  const frameParser = new EncryptedFrameStreamParser(header.chunkSize);
  const hasher = new Sha256Hasher();
  const plaintextAcc = new BlobChunkAccumulator({ zeroOnFlush: true });
  let reconstructedSizeBytes = 0;
  let processedChunks = 0;
  let decryptedManifestBytes: Uint8Array | null = null;

  const clearPlaintextBuffers = (): void => {
    plaintextAcc.clear();
    if (decryptedManifestBytes) {
      decryptedManifestBytes.fill(0);
      decryptedManifestBytes = null;
    }
  };

  const processFrame = async (frameCiphertext: Uint8Array): Promise<void> => {
    assertNotCancelled(isCancelled);

    const chunkIndex = processedChunks;
    if (chunkIndex >= header.totalChunks) {
      throw new FileBridgeError(
        'CHUNK_INTEGRITY_ERROR',
        'Encrypted package contains unexpected extra or duplicated chunks.',
      );
    }

    const chunkKind: 0 | 1 = chunkIndex === header.totalChunks - 1 ? 1 : 0;
    const nonce = deriveChunkNonce(noncePrefixBytes, chunkIndex);
    const aad = buildChunkAad(
      rawHeaderBytes,
      transferIdBytes,
      chunkIndex,
      header.totalChunks,
      chunkKind,
    );

    let plain: Uint8Array;
    try {
      plain = await decryptChunkAesGcm(aesKey, nonce, frameCiphertext, aad);
    } catch {
      clearPlaintextBuffers();
      if (chunkIndex === 0) {
        throw new FileBridgeError(
          'DECRYPTION_FAILED',
          'Decryption failed: incorrect password, or the encrypted package header or data was modified.',
        );
      }
      throw new FileBridgeError(
        'CHUNK_INTEGRITY_ERROR',
        `Decryption failed: encrypted chunk ${chunkIndex + 1} of ${header.totalChunks} failed authentication (corrupted, modified, reordered, or duplicated chunk).`,
      );
    }

    processedChunks += 1;

    if (chunkKind === 0 && plain.byteLength > header.chunkSize) {
      plain.fill(0);
      clearPlaintextBuffers();
      throw new FileBridgeError(
        'CHUNK_INTEGRITY_ERROR',
        `Decrypted data chunk ${chunkIndex + 1} exceeds declared chunkSize (${header.chunkSize} bytes).`,
      );
    }
    if (chunkKind === 1 && plain.byteLength > 65_536) {
      plain.fill(0);
      clearPlaintextBuffers();
      throw new FileBridgeError(
        'CHUNK_INTEGRITY_ERROR',
        'Decrypted metadata manifest exceeds maximum allowed size.',
      );
    }

    if (chunkKind === 0) {
      hasher.update(plain);
      plaintextAcc.pushBytes(plain);
      reconstructedSizeBytes += plain.byteLength;
    } else {
      decryptedManifestBytes = plain;
    }
  };

  try {
    let offset = payloadStartByte;
    while (offset < payloadEndByte) {
      assertNotCancelled(isCancelled);

      const end = Math.min(offset + DECODE_CHUNK_BYTES, payloadEndByte);
      const chunkBytes = await readBlobChunk(inputBlob, offset, end);

      assertNotCancelled(isCancelled);

      if (chunkBytes.byteLength >= ENC_PAYLOAD_END.length) {
        const probe = ASCII_DECODER.decode(chunkBytes);
        if (probe.includes(ENC_PAYLOAD_END)) {
          throw new FileBridgeError(
            'MALFORMED_PACKAGE',
            'Malformed encrypted package: unexpected end marker inside payload.',
          );
        }
      }

      let decodedBytes: Uint8Array;
      try {
        decodedBytes = b64Decoder.pushBytes(chunkBytes);
      } catch (err) {
        diagnoseInvalidPayloadChunk(chunkBytes, err);
      }
      const frames = frameParser.push(decodedBytes);
      for (const frame of frames) {
        await processFrame(frame);
      }

      offset = end;
      onProgress?.(
        makeProgress(
          'decrypting',
          offset - payloadStartByte,
          payloadTotalBytes,
          `Decrypting and authenticating chunk ${processedChunks} of ${header.totalChunks}…`,
        ),
      );
    }

    assertNotCancelled(isCancelled);

    const b64Tail = b64Decoder.finish({ allowEmpty: false });
    const tailFrames = frameParser.push(b64Tail);
    for (const frame of tailFrames) {
      await processFrame(frame);
    }
    frameParser.finish();

    if (processedChunks !== header.totalChunks || decryptedManifestBytes === null) {
      clearPlaintextBuffers();
      throw new FileBridgeError(
        'CHUNK_INTEGRITY_ERROR',
        `Encrypted package is incomplete: expected ${header.totalChunks} authenticated chunk(s), received ${processedChunks}.`,
      );
    }

    onProgress?.(
      makeProgress('verifying', payloadTotalBytes, payloadTotalBytes, 'Verifying decrypted SHA-256 checksum…'),
    );

    let innerMeta: FileBridgePackageMetadataV1;
    try {
      const manifestJson = UTF8_FATAL_DECODER.decode(decryptedManifestBytes);
      innerMeta = validateInnerEncryptedManifest(JSON.parse(manifestJson));
    } catch (err) {
      clearPlaintextBuffers();
      if (err instanceof FileBridgeError) throw err;
      throw new FileBridgeError(
        'CORRUPTED_METADATA',
        'Decrypted package metadata is corrupted or invalid.',
      );
    } finally {
      if (decryptedManifestBytes) {
        (decryptedManifestBytes as Uint8Array).fill(0);
      }
    }

    const sanitizedFilename = sanitizeFilename(innerMeta.filename);
    const sanitizedMimeType = sanitizeMimeType(innerMeta.mimeType);
    const actualSha256 = hasher.digestHex();
    const sizeMismatch = reconstructedSizeBytes !== innerMeta.size;
    const hashMismatch = actualSha256 !== innerMeta.sha256;

    if (sizeMismatch || hashMismatch) {
      clearPlaintextBuffers();
      return {
        blob: null,
        sourceFormat: 'filebridge-encrypted',
        encoding: 'aes-256-gcm',
        filename: sanitizedFilename,
        originalFilename: innerMeta.filename,
        extension: extractExtension(sanitizedFilename),
        mimeType: sanitizedMimeType,
        reconstructedSizeBytes,
        expectedSizeBytes: innerMeta.size,
        sha256: actualSha256,
        expectedSha256: innerMeta.sha256,
        integrityStatus: 'failed',
        integrityMessage: sizeMismatch
          ? 'Integrity verification failed after decryption: reconstructed file size does not match the encrypted manifest.'
          : 'Integrity verification failed after decryption: SHA-256 checksum does not match the encrypted manifest.',
        warning: 'Download is blocked to prevent saving a corrupted file.',
        packageVersion: header.version,
        durationMs: performance.now() - startTime,
        isEncrypted: true,
        kdfSummary,
        totalChunks: header.totalChunks,
      };
    }

    // Assemble plaintext Blob ONLY after every chunk authenticated AND inner SHA-256 verified.
    // Then immediately clear accumulator references and wipe any residual JS-heap plaintext.
    const outputBlob = plaintextAcc.toBlob('application/octet-stream');
    clearPlaintextBuffers();

    return {
      blob: outputBlob,
      sourceFormat: 'filebridge-encrypted',
      encoding: 'aes-256-gcm',
      filename: sanitizedFilename,
      originalFilename: innerMeta.filename,
      extension: extractExtension(sanitizedFilename),
      mimeType: sanitizedMimeType,
      reconstructedSizeBytes,
      expectedSizeBytes: innerMeta.size,
      sha256: actualSha256,
      expectedSha256: innerMeta.sha256,
      integrityStatus: 'verified',
      integrityMessage: `Authenticated decryption & integrity verified: all ${header.totalChunks} AES-256-GCM chunks, file size, and SHA-256 checksum match byte-for-byte.`,
      packageVersion: header.version,
      durationMs: performance.now() - startTime,
      isEncrypted: true,
      kdfSummary,
      totalChunks: header.totalChunks,
    };
  } catch (err) {
    clearPlaintextBuffers();
    throw err;
  }
}

export interface EngineCallbacks {
  onProgress?: (progress: ProgressUpdate) => void;
  isCancelled?: () => boolean;
}

function assertNotCancelled(isCancelled?: () => boolean): void {
  if (isCancelled?.()) {
    throw new FileBridgeError('CANCELLED', 'Operation cancelled by user.');
  }
}

function makeProgress(
  phase: ProgressUpdate['phase'],
  processedBytes: number,
  totalBytes: number,
  message: string,
): ProgressUpdate {
  const safeTotal = totalBytes > 0 ? totalBytes : 1;
  const percent =
    totalBytes === 0
      ? 100
      : Math.max(0, Math.min(100, Math.round((processedBytes / safeTotal) * 100)));
  return { phase, processedBytes, totalBytes, percent, message };
}

/**
 * Checks whether a UTF-8 byte boundary ends safely so decoding multi-byte chars
 * at chunk borders never splits a code point (for ASCII/Base64 this is always safe).
 */
async function readBlobChunk(blob: Blob, start: number, end: number): Promise<Uint8Array> {
  try {
    const buffer = await blob.slice(start, end).arrayBuffer();
    return new Uint8Array(buffer);
  } catch (err) {
    const name = err instanceof Error ? err.name : '';
    const msg = err instanceof Error ? err.message : '';
    if (name === 'NotReadableError' || /could not be read/i.test(msg)) {
      throw new FileBridgeError(
        'FILE_TOO_LARGE',
        'Browser storage or memory limit reached while reading this large file. Click Clear (or open a fresh tab) to free browser Blob storage, or transfer smaller files.',
      );
    }
    throw err;
  }
}

/**
 * Streams a file (or packs `folderEntries` into a standard UTF-8 ZIP archive first)
 * into Raw Base64, FILEBRIDGE/1 Package, or FILEBRIDGE/ENC/1 Encrypted Package.
 */
export async function encodeFileEngine(
  options: EncodeOptions,
  callbacks: EngineCallbacks = {},
): Promise<EncodeResult> {
  if (options.folderEntries && options.folderEntries.length > 0) {
    const startTime = performance.now();
    const { onProgress, isCancelled } = callbacks;
    const folderName = sanitizeFolderName(options.filename, 'folder');

    onProgress?.(
      makeProgress(
        'archiving',
        0,
        0,
        `Packing folder "${folderName}" into a portable .zip archive…`,
      ),
    );

    const archive = await createZipArchive(options.folderEntries, {
      compress: true,
      maxTotalBytes: getMaxFileLimit(options.allowExtendedSize),
      isCancelled,
      onProgress: (processedBytes, totalBytes, completedCount, totalEntries) => {
        onProgress?.(
          makeProgress(
            'archiving',
            processedBytes,
            totalBytes,
            `Packing folder (${completedCount}/${totalEntries} item${totalEntries === 1 ? '' : 's'})…`,
          ),
        );
      },
    });

    const effectiveOptions: EncodeOptions = {
      ...options,
      file: archive.blob,
      filename: `${folderName}.zip`,
      mimeType: 'application/zip',
      folderEntries: undefined,
    };

    const result =
      effectiveOptions.outputFormat === 'encrypted'
        ? await encodeEncryptedPackageEngine(effectiveOptions, callbacks)
        : await encodeStandardOrXorEngine(effectiveOptions, callbacks);

    return {
      ...result,
      durationMs: performance.now() - startTime,
      isFolderArchive: true,
      folderFileCount: archive.fileCount,
      folderDirectoryCount: archive.directoryCount,
      folderRawSizeBytes: archive.rawTotalBytes,
    };
  }

  if (options.outputFormat === 'encrypted') {
    return encodeEncryptedPackageEngine(options, callbacks);
  }

  return encodeStandardOrXorEngine(options, callbacks);
}

/**
 * Streams a file into either Raw Base64 or a FileBridge/1 Package Blob,
 * calculating SHA-256 of the original bytes incrementally and applying
 * optional repeating-key UTF-8 XOR without copying the entire file into RAM.
 */
async function encodeStandardOrXorEngine(
  options: EncodeOptions,
  callbacks: EngineCallbacks = {},
): Promise<EncodeResult> {
  const startTime = performance.now();
  const {
    file,
    filename,
    mimeType,
    outputFormat,
    useXor,
    xorKey,
    lineWrap = true,
  } = options;
  const { onProgress, isCancelled } = callbacks;

  const maxFileLimit = getMaxFileLimit(options.allowExtendedSize);
  const totalSize = file.size;
  if (totalSize > maxFileLimit) {
    throw new FileBridgeError(
      'FILE_TOO_LARGE',
      `File exceeds the ${formatBytes(maxFileLimit)} limit (${formatBytes(totalSize)} selected).${
        options.allowExtendedSize
          ? ''
          : ` Enable Extended Large-File Mode (up to ${formatBytes(EXTENDED_MAX_FILE_SIZE_BYTES)}) in Advanced Settings if needed.`
      }`,
    );
  }

  let keyBytes: Uint8Array | null = null;
  if (useXor) {
    keyBytes = encodeXorKey(xorKey ?? '');
  }

  const sanitizedFilename = sanitizeFilename(filename, 'file.bin');
  const sanitizedMimeType = sanitizeMimeType(mimeType);
  const encoding: EncodingAlgorithm = useXor ? 'xor+base64' : 'base64';
  const hasher = new Sha256Hasher();
  const payloadAcc = new BlobChunkAccumulator();
  let payloadByteCount = 0;

  try {
    assertNotCancelled(isCancelled);

    if (totalSize === 0) {
      onProgress?.(makeProgress('encoding', 0, 0, 'Processing zero-byte file…'));
    } else {
      let offset = 0;
      while (offset < totalSize) {
        assertNotCancelled(isCancelled);

        const end = Math.min(offset + ENCODE_CHUNK_BYTES, totalSize);
        const chunk = await readBlobChunk(file, offset, end);

        assertNotCancelled(isCancelled);

        // Hash ORIGINAL plaintext bytes BEFORE XOR transformation
        hasher.update(chunk);

        if (keyBytes) {
          xorTransformInPlace(chunk, keyBytes, offset);
        }

        // Because ENCODE_CHUNK_BYTES is a multiple of 3 and 57, every non-final chunk
        // encodes cleanly without mid-stream padding or broken 76-char lines.
        const isLastChunk = end >= totalSize;
        const encodedBytes = encodeBase64ToBytes(chunk, {
          urlSafe: false,
          pad: true,
          lineWrap: lineWrap ? 76 : 0,
        });

        payloadAcc.pushBytes(encodedBytes);
        payloadByteCount += encodedBytes.byteLength;

        // Add newline separator between wrapped non-final chunks so line lengths stay exact 76 chars
        if (lineWrap && !isLastChunk && encodedBytes.byteLength > 0) {
          payloadAcc.pushBytes(new Uint8Array([10]));
          payloadByteCount += 1;
        }

        offset = end;
        onProgress?.(
          makeProgress(
            'encoding',
            offset,
            totalSize,
            useXor ? 'Applying XOR + Base64 encoding…' : 'Encoding to Base64…',
          ),
        );
      }
    }

    assertNotCancelled(isCancelled);
    onProgress?.(makeProgress('finalizing', totalSize, totalSize, 'Finalizing output…'));

    const sha256 = hasher.digestHex();
    let outputBlob: Blob;

    if (outputFormat === 'package') {
      const header = buildPackageHeader({
        format: 'filebridge',
        version: PACKAGE_FORMAT_VERSION,
        filename: sanitizedFilename,
        mimeType: sanitizedMimeType,
        size: totalSize,
        encoding,
        sha256,
        ...(useXor ? { xor: { algorithm: 'repeating-utf8-xor-v1' as const } } : {}),
        createdAt: new Date().toISOString(),
      });
      const footer = buildPackageFooter(payloadByteCount > 0);
      outputBlob = new Blob(
        [
          UTF8_ENCODER.encode(header),
          payloadAcc.toBlob('application/octet-stream'),
          UTF8_ENCODER.encode(footer),
        ],
        { type: 'text/plain;charset=utf-8' },
      );
    } else {
      outputBlob = payloadAcc.toBlob('text/plain;charset=utf-8');
    }

    const outputSizeBytes = outputBlob.size;
    const { previewText, isPreviewTruncated, totalChars } = await buildPreviewText(outputBlob);

    const baseName = sanitizedFilename.replace(/\.[^.]+$/, '') || sanitizedFilename;
    const suffix = outputFormat === 'package' ? '.filebridge.txt' : '.base64.txt';
    const suggestedTxtFilename = sanitizeFilename(`${baseName}${suffix}`, 'encoded.txt');

    onProgress?.(makeProgress('finalizing', totalSize, totalSize, 'Conversion complete.'));

    return {
      blob: outputBlob,
      previewText,
      isPreviewTruncated,
      totalChars,
      outputSizeBytes,
      outputFormat,
      encoding,
      originalFilename: filename,
      sanitizedFilename,
      mimeType: sanitizedMimeType,
      originalSizeBytes: totalSize,
      sha256,
      suggestedTxtFilename,
      durationMs: performance.now() - startTime,
      lineWrapped: lineWrap,
    };
  } finally {
    if (keyBytes) {
      keyBytes.fill(0);
    }
  }
}

/**
 * Decodes Raw Base64, Base64URL, Data URI, or FILEBRIDGE/1 Package text back into
 * exact binary bytes, verifying size and SHA-256 checksum when available.
 */
export async function decodeTextEngine(
  options: DecodeOptions,
  callbacks: EngineCallbacks = {},
): Promise<DecodeResult> {
  const startTime = performance.now();
  const { input, xorKey, manualFilename, expectedSha256 } = options;
  const { onProgress, isCancelled } = callbacks;

  const rawInputBlob: Blob =
    typeof input === 'string'
      ? new Blob([UTF8_ENCODER.encode(input)], { type: 'text/plain;charset=utf-8' })
      : input;

  if (rawInputBlob.size === 0) {
    throw new FileBridgeError('EMPTY_INPUT', 'Paste encoded text or upload a .txt file to decode.');
  }

  // Strip optional leading UTF-8 BOM (0xEF 0xBB 0xBF) written by some Windows editors
  let effectiveBlob = rawInputBlob;
  if (rawInputBlob.size >= 3) {
    const bom = await readBlobChunk(rawInputBlob, 0, 3);
    if (bom[0] === 0xef && bom[1] === 0xbb && bom[2] === 0xbf) {
      effectiveBlob = rawInputBlob.slice(3);
    }
  }

  const totalInputBytes = effectiveBlob.size;
  if (totalInputBytes === 0) {
    throw new FileBridgeError('EMPTY_INPUT', 'Paste encoded text or upload a .txt file to decode.');
  }

  const maxEncodedLimit = getMaxEncodedLimit(options.allowExtendedSize);
  if (totalInputBytes > maxEncodedLimit) {
    throw new FileBridgeError(
      'INPUT_TOO_LARGE',
      `Encoded input exceeds the ${formatBytes(maxEncodedLimit)} limit (${formatBytes(totalInputBytes)} provided).${
        options.allowExtendedSize
          ? ''
          : ` Enable Extended Large-File Mode (up to ${formatBytes(EXTENDED_MAX_ENCODED_INPUT_BYTES)} text) in Advanced Settings if needed.`
      }`,
    );
  }

  // Read small head sample to detect format without loading huge input into a JS string
  const headSampleLen = Math.min(totalInputBytes, 32 * 1024);
  const headBytes = await readBlobChunk(effectiveBlob, 0, headSampleLen);
  let headText: string;
  try {
    headText = UTF8_FATAL_DECODER.decode(headBytes);
  } catch {
    throw new FileBridgeError(
      'INVALID_BASE64',
      'Input contains invalid UTF-8 bytes and cannot be decoded as text.',
    );
  }

  if (headText.trim().length === 0 && totalInputBytes <= headSampleLen) {
    throw new FileBridgeError('EMPTY_INPUT', 'Input contains only whitespace and no encoded data.');
  }

  if (containsTruncatedPreviewNotice(headText)) {
    throw new FileBridgeError('MALFORMED_PACKAGE', TRUNCATED_PREVIEW_ERROR_MESSAGE);
  }

  // Handle encrypted FILEBRIDGE/ENC/1 packages first (must precede plain FILEBRIDGE/ check)
  if (startsWithEncryptedPackageMarker(headText)) {
    return decodeEncryptedPackageEngine(
      effectiveBlob,
      headText,
      totalInputBytes,
      options,
      callbacks,
      startTime,
    );
  }

  let sourceFormat: DecodeResult['sourceFormat'] = 'raw-base64';
  let encoding: EncodingAlgorithm = 'base64';
  let payloadStartByte = 0;
  let payloadEndByte = totalInputBytes;
  let filename = sanitizeFilename(manualFilename, 'decoded-file.bin');
  let originalFilename: string | undefined;
  let mimeType = 'application/octet-stream';
  let expectedSizeBytes: number | undefined;
  let expectedHash: string | undefined;
  let packageVersion: number | undefined;
  let usesXor = false;

  // Validate optional user-supplied expected hash for raw Base64
  if (expectedSha256 && expectedSha256.trim().length > 0) {
    const normalized = normalizeSha256Input(expectedSha256);
    if (!normalized) {
      throw new FileBridgeError(
        'INVALID_BASE64',
        'Expected SHA-256 checksum must be exactly 64 hexadecimal characters.',
      );
    }
    expectedHash = normalized;
  }

  if (startsWithPackageMarker(headText)) {
    const parsed = parsePackageHeader(headText);
    sourceFormat = 'filebridge-package';
    encoding = parsed.metadata.encoding;
    usesXor = encoding === 'xor+base64';
    packageVersion = parsed.metadata.version;
    originalFilename = parsed.metadata.filename;
    filename = parsed.sanitizedFilename;
    mimeType = parsed.sanitizedMimeType;
    expectedSizeBytes = parsed.metadata.size;
    expectedHash = parsed.metadata.sha256;

    // Convert character index of payload start to exact UTF-8 byte offset
    payloadStartByte = UTF8_ENCODER.encode(
      headText.slice(0, parsed.payloadStartCharIndex),
    ).byteLength;

    // Inspect tail slice to locate and validate footer markers
    const tailLen = Math.min(totalInputBytes - payloadStartByte, 4096);
    const tailStartByte = totalInputBytes - tailLen;
    const tailBytes = await readBlobChunk(effectiveBlob, tailStartByte, totalInputBytes);
    let tailText: string;
    try {
      tailText = UTF8_FATAL_DECODER.decode(tailBytes);
    } catch {
      throw new FileBridgeError(
        'MALFORMED_PACKAGE',
        'Malformed FileBridge package footer: invalid UTF-8 bytes.',
      );
    }

    const { payloadEndIndex } = validatePackageFooter(tailText);
    const tailPrefixBytes = UTF8_ENCODER.encode(tailText.slice(0, payloadEndIndex)).byteLength;
    payloadEndByte = tailStartByte + tailPrefixBytes;

    // Guard against stray PAYLOAD_END inside header/body ordering edge cases
    if (payloadEndByte < payloadStartByte) {
      throw new FileBridgeError('MALFORMED_PACKAGE', 'Malformed FileBridge package envelope.');
    }

    if (usesXor && (!xorKey || xorKey.length === 0)) {
      throw new FileBridgeError(
        'XOR_KEY_REQUIRED',
        'This FileBridge package was encoded with XOR + Base64. Enter the exact key used during encoding.',
      );
    }
  } else {
    // Check Data URI prefix
    const dataUri = parseDataUriPrefix(headText);
    if (dataUri) {
      if (!dataUri.isBase64) {
        throw new FileBridgeError(
          'UNSUPPORTED_DATA_URI',
          'Data URI does not specify ";base64,". Only Base64-encoded Data URIs are supported.',
        );
      }
      sourceFormat = 'data-uri';
      mimeType = sanitizeMimeType(dataUri.mimeType);
      payloadStartByte = UTF8_ENCODER.encode(
        headText.slice(0, dataUri.payloadCharOffset),
      ).byteLength;

      if (!manualFilename || manualFilename.trim().length === 0) {
        filename = sanitizeFilename(`decoded-file${suggestExtensionFromMime(mimeType)}`);
      }
    }

    if (xorKey && xorKey.length > 0) {
      usesXor = true;
      encoding = 'xor+base64';
    }
  }

  let keyBytes: Uint8Array | null = null;
  if (usesXor) {
    keyBytes = encodeXorKey(xorKey ?? '');
  }

  const decoder = new Base64StreamDecoder();
  const hasher = new Sha256Hasher();
  const outputAcc = new BlobChunkAccumulator({ zeroOnFlush: usesXor });
  const sniffCap = 65_536;
  const sniffPrefix = new Uint8Array(sniffCap);
  let sniffWritten = 0;
  let reconstructedSizeBytes = 0;
  let fullDataHasBinaryBytes = false;
  const payloadTotalBytes = Math.max(0, payloadEndByte - payloadStartByte);
  const hasManualFilename = Boolean(manualFilename && manualFilename.trim().length > 0);
  const shouldSniffType =
    sourceFormat === 'raw-base64' ||
    (sourceFormat === 'data-uri' && mimeType === 'application/octet-stream');

  try {
    let offset = payloadStartByte;
    while (offset < payloadEndByte) {
      assertNotCancelled(isCancelled);

      const end = Math.min(offset + DECODE_CHUNK_BYTES, payloadEndByte);
      const chunkBytes = await readBlobChunk(effectiveBlob, offset, end);

      assertNotCancelled(isCancelled);

      // Check for unexpected extra armor markers embedded inside a package payload
      if (sourceFormat === 'filebridge-package' && chunkBytes.byteLength >= PAYLOAD_END.length) {
        const probe = ASCII_DECODER.decode(chunkBytes);
        if (probe.includes(PAYLOAD_END)) {
          throw new FileBridgeError(
            'MALFORMED_PACKAGE',
            'Malformed FileBridge package: unexpected payload end marker inside payload.',
          );
        }
      }

      let decoded: Uint8Array;
      try {
        decoded = decoder.pushBytes(chunkBytes);
      } catch (err) {
        diagnoseInvalidPayloadChunk(chunkBytes, err);
      }
      if (decoded.byteLength > 0) {
        if (keyBytes) {
          xorTransformInPlace(decoded, keyBytes, reconstructedSizeBytes);
        }
        if (shouldSniffType) {
          if (sniffWritten < sniffCap) {
            const copyLen = Math.min(decoded.byteLength, sniffCap - sniffWritten);
            sniffPrefix.set(decoded.subarray(0, copyLen), sniffWritten);
            sniffWritten += copyLen;
          }
          if (!fullDataHasBinaryBytes && hasBinaryControlBytes(decoded)) {
            fullDataHasBinaryBytes = true;
          }
        }
        hasher.update(decoded);
        outputAcc.pushBytes(decoded);
        reconstructedSizeBytes += decoded.byteLength;
      }

      offset = end;
      onProgress?.(
        makeProgress(
          'decoding',
          offset - payloadStartByte,
          payloadTotalBytes,
          usesXor ? 'Decoding Base64 and reversing XOR…' : 'Decoding Base64 payload…',
        ),
      );
    }

    assertNotCancelled(isCancelled);

    const allowEmptyPayload = sourceFormat === 'filebridge-package' || sourceFormat === 'data-uri';
    const tailDecoded = decoder.finish({ allowEmpty: allowEmptyPayload });
    if (tailDecoded.byteLength > 0) {
      if (keyBytes) {
        xorTransformInPlace(tailDecoded, keyBytes, reconstructedSizeBytes);
      }
      if (shouldSniffType) {
        if (sniffWritten < sniffCap) {
          const copyLen = Math.min(tailDecoded.byteLength, sniffCap - sniffWritten);
          sniffPrefix.set(tailDecoded.subarray(0, copyLen), sniffWritten);
          sniffWritten += copyLen;
        }
        if (!fullDataHasBinaryBytes && hasBinaryControlBytes(tailDecoded)) {
          fullDataHasBinaryBytes = true;
        }
      }
      hasher.update(tailDecoded);
      outputAcc.pushBytes(tailDecoded);
      reconstructedSizeBytes += tailDecoded.byteLength;
    }

    // Auto-detect real file type & extension from decoded bytes for headerless raw Base64
    // (and generic octet-stream Data URIs), including after XOR reversal.
    if (shouldSniffType && reconstructedSizeBytes > 0) {
      const sampleBytes = sniffPrefix.subarray(0, sniffWritten);
      const detected = detectFileType(sampleBytes, {
        isPartialPrefix: reconstructedSizeBytes > sniffWritten,
        fullDataHasBinaryBytes,
      });

      if (detected.detected) {
        if (mimeType === 'application/octet-stream') {
          mimeType = detected.mimeType;
        }
        if (!hasManualFilename) {
          filename = sanitizeFilename(`decoded-file${detected.extension}`);
        }
      }
    }

    onProgress?.(
      makeProgress('verifying', payloadTotalBytes, payloadTotalBytes, 'Verifying SHA-256 integrity…'),
    );

    const actualSha256 = hasher.digestHex();
    let integrityStatus: IntegrityStatus = 'unverified';
    let integrityMessage: string;
    let warning: string | undefined;

    const sizeMismatch =
      expectedSizeBytes !== undefined && reconstructedSizeBytes !== expectedSizeBytes;
    const hashMismatch = expectedHash !== undefined && actualSha256 !== expectedHash;

    if (expectedHash !== undefined || expectedSizeBytes !== undefined) {
      if (sizeMismatch || hashMismatch) {
        integrityStatus = 'failed';
        if (usesXor) {
          integrityMessage =
            'Integrity verification failed: reconstructed bytes do not match the package SHA-256 checksum. This most likely means the XOR key is incorrect or the package text was modified.';
        } else if (hashMismatch && sizeMismatch) {
          integrityMessage =
            'Integrity verification failed: both the file size and SHA-256 checksum do not match the expected package metadata.';
        } else if (sizeMismatch) {
          integrityMessage =
            'Integrity verification failed: reconstructed file size does not match the expected package metadata.';
        } else {
          integrityMessage =
            'Integrity verification failed: SHA-256 checksum mismatch. The encoded text appears corrupted or modified.';
        }
        warning =
          'Download is blocked to prevent saving a corrupted or improperly decoded file.';
      } else {
        integrityStatus = 'verified';
        integrityMessage =
          sourceFormat === 'filebridge-package'
            ? 'Integrity verified: SHA-256 checksum and file size match the original file byte-for-byte.'
            : 'Integrity verified: SHA-256 checksum matches your expected digest.';
      }
    } else {
      integrityStatus = 'unverified';
      integrityMessage =
        sourceFormat === 'data-uri'
          ? 'No embedded checksum: Data URIs do not include a SHA-256 hash. Verify manually if you have the original digest.'
          : 'No embedded checksum: Raw Base64 does not carry metadata or a SHA-256 hash. You can enter an expected checksum in Advanced Settings to verify.';
    }

    // Never expose a corrupted payload as a downloadable Blob when integrity fails
    let blob: Blob | null;
    if (integrityStatus === 'failed') {
      outputAcc.clear();
      blob = null;
    } else {
      blob = outputAcc.toBlob('application/octet-stream');
    }

    const extension = extractExtension(filename);

    return {
      blob,
      sourceFormat,
      encoding,
      filename,
      originalFilename,
      extension,
      mimeType,
      reconstructedSizeBytes,
      expectedSizeBytes,
      sha256: actualSha256,
      expectedSha256: expectedHash,
      integrityStatus,
      integrityMessage,
      warning,
      packageVersion,
      durationMs: performance.now() - startTime,
    };
  } catch (err) {
    outputAcc.clear();
    throw err;
  } finally {
    if (keyBytes) {
      keyBytes.fill(0);
    }
  }
}
