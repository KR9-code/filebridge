import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { decodeBase64, encodeBase64 } from '../../src/core/base64';
import {
  buildChunkAad,
  deriveAesGcmKey,
  deriveChunkNonce,
  encryptChunkAesGcm,
  generateRandomBytes,
  resolveKdfConfig,
  validateKdfParams,
} from '../../src/core/crypto';
import { detectInputFormat } from '../../src/core/detect';
import {
  ENC_PAYLOAD_BEGIN,
  ENC_PAYLOAD_END,
  EncryptedFrameStreamParser,
  buildEncryptedPackageFooter,
  buildEncryptedPackageHeader,
  frameEncryptedChunk,
  joinEncryptedFrames,
  parseEncryptedPackageHeader,
  splitEncryptedFrames,
} from '../../src/core/encryptedFormat';
import { decodeTextEngine, encodeFileEngine } from '../../src/core/engine';
import { evaluatePasswordStrength } from '../../src/core/passwordStrength';
import {
  ENCRYPTED_PACKAGE_FORMAT_VERSION,
  FileBridgeError,
  GCM_NONCE_PREFIX_BYTES,
  GCM_TAG_BITS,
  PACKAGE_FORMAT_VERSION,
  SALT_BYTES,
  TRANSFER_ID_BYTES,
  type ProgressUpdate,
} from '../../src/core/types';

function assertBytesEqual(actual: Uint8Array, expected: Uint8Array): void {
  expect(actual.byteLength).toBe(expected.byteLength);
  expect(Buffer.from(actual).equals(Buffer.from(expected))).toBe(true);
}

async function blobToBytes(blob: Blob): Promise<Uint8Array> {
  return new Uint8Array(await blob.arrayBuffer());
}

function replacePayload(pkgText: string, newBinaryPayload: Uint8Array): string {
  const beginIdx = pkgText.indexOf(ENC_PAYLOAD_BEGIN);
  const endIdx = pkgText.indexOf(ENC_PAYLOAD_END);
  const head = pkgText.slice(0, beginIdx + ENC_PAYLOAD_BEGIN.length + 1);
  const tail = pkgText.slice(endIdx);
  return `${head}${encodeBase64(newBinaryPayload, { lineWrap: 76 })}\n${tail}`;
}

function extractBinaryPayload(pkgText: string): Uint8Array {
  const beginIdx = pkgText.indexOf(ENC_PAYLOAD_BEGIN) + ENC_PAYLOAD_BEGIN.length;
  const endIdx = pkgText.indexOf(ENC_PAYLOAD_END);
  return decodeBase64(pkgText.slice(beginIdx, endIdx), { acceptDataUri: false }).bytes;
}

function rewriteHeaderMeta(
  pkgText: string,
  mutator: (obj: Record<string, unknown>) => void,
): string {
  const metaLineMatch = /^Meta:\s*(\S+)$/m.exec(pkgText);
  if (!metaLineMatch) throw new Error('Missing Meta line');
  const raw = decodeBase64(metaLineMatch[1]!, { acceptDataUri: false }).bytes;
  const obj = JSON.parse(new TextDecoder().decode(raw)) as Record<string, unknown>;
  mutator(obj);
  const encoded = encodeBase64(new TextEncoder().encode(JSON.stringify(obj)), {
    urlSafe: true,
    pad: false,
  });
  return pkgText.replace(metaLineMatch[0], `Meta: ${encoded}`);
}

const TEST_PASSWORD = 'Correct-Horse-Battery-Staple-2026!';
const FAST_ARGON2 = { memoryKiB: 19_456, iterations: 2, parallelism: 1, hashLength: 32 as const };

describe('Encrypted FileBridge Package (FILEBRIDGE/ENC/1 · AES-256-GCM + Argon2id)', () => {
  it('evaluates password strength guidance accurately', () => {
    expect(evaluatePasswordStrength('').score).toBe(0);
    expect(evaluatePasswordStrength('password123').label).toBe('Weak');
    expect(evaluatePasswordStrength('abc').label).toBe('Weak');
    expect(evaluatePasswordStrength('correct horse battery staple 99!').score).toBeGreaterThanOrEqual(3);
  });

  it('derives strictly unique 96-bit nonces per chunk index', () => {
    const prefix = generateRandomBytes(GCM_NONCE_PREFIX_BYTES);
    const seen = new Set<string>();
    for (let i = 0; i < 64; i += 1) {
      const nonce = deriveChunkNonce(prefix, i);
      expect(nonce.byteLength).toBe(12);
      const hex = Buffer.from(nonce).toString('hex');
      expect(seen.has(hex)).toBe(false);
      seen.add(hex);
    }
  });

  it('round-trips PDF, ZIP, arbitrary binary, zero-byte, and Unicode filenames with zero metadata leakage', async () => {
    const pdfBytes = new TextEncoder().encode('%PDF-1.7\nConfidential Contract\n%%EOF\n');
    const zipBytes = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0xff, 0x50, 0x4b, 0x05, 0x06]);
    const binBytes = new Uint8Array(4096);
    for (let i = 0; i < binBytes.length; i += 1) binBytes[i] = (i * 73 + 19) & 0xff;

    const cases = [
      { name: 'secret-contract.pdf', mime: 'application/pdf', bytes: pdfBytes },
      { name: 'backup-archive.zip', mime: 'application/zip', bytes: zipBytes },
      { name: 'raw-firmware.bin', mime: 'application/octet-stream', bytes: binBytes },
      { name: 'empty-secret.txt', mime: 'text/plain', bytes: new Uint8Array(0) },
      { name: '日本語_résumé_🚀_ملف.pdf', mime: 'application/pdf', bytes: pdfBytes },
    ];

    for (const tc of cases) {
      const expectedSha = createHash('sha256').update(tc.bytes).digest('hex');
      const encoded = await encodeFileEngine({
        file: new Blob([tc.bytes as BlobPart], { type: tc.mime }),
        filename: tc.name,
        mimeType: tc.mime,
        outputFormat: 'encrypted',
        useXor: false,
        password: TEST_PASSWORD,
        kdfProfile: 'argon2id-low-memory',
      });

      expect(encoded.isEncrypted).toBe(true);
      expect(encoded.suggestedTxtFilename).toMatch(/^filebridge-encrypted-[0-9a-f]{8}\.txt$/);
      expect(encoded.suggestedTxtFilename).not.toContain(tc.name);

      const pkgText = await encoded.blob.text();
      // Confirm NO secret, filename, MIME type, or SHA-256 leaks in outer envelope or ciphertext text
      expect(pkgText).toContain('FILEBRIDGE/ENC/1');
      expect(pkgText).not.toContain(TEST_PASSWORD);
      expect(pkgText).not.toContain(tc.name);
      expect(pkgText).not.toContain(expectedSha);

      const detected = detectInputFormat(pkgText);
      expect(detected.kind).toBe('filebridge-encrypted');
      expect(detected.requiresPassword).toBe(true);
      expect(detected.sanitizedFilename).toBeUndefined();

      // Confirm Meta: JSON itself exposes zero file metadata
      const parsedHeader = parseEncryptedPackageHeader(pkgText);
      const metaJson = JSON.stringify(parsedHeader.header);
      expect(metaJson).not.toContain('filename');
      expect(metaJson).not.toContain('mimeType');
      expect(metaJson).not.toContain('sha256');
      expect(metaJson).not.toContain('size');

      // Decrypt & verify byte-for-byte
      const decoded = await decodeTextEngine({ input: pkgText, password: TEST_PASSWORD });
      expect(decoded.sourceFormat).toBe('filebridge-encrypted');
      expect(decoded.isEncrypted).toBe(true);
      expect(decoded.integrityStatus).toBe('verified');
      expect(decoded.filename).toBe(tc.name);
      expect(decoded.mimeType).toBe(tc.mime);
      expect(decoded.reconstructedSizeBytes).toBe(tc.bytes.byteLength);
      expect(decoded.sha256).toBe(expectedSha);
      expect(decoded.blob).not.toBeNull();
      assertBytesEqual(await blobToBytes(decoded.blob!), tc.bytes);
    }
  });

  it('produces unique salt, transferId, noncePrefix, and ciphertext on repeated encryptions', async () => {
    const bytes = new TextEncoder().encode('Identical payload encrypted twice!');
    const run = async () => {
      const enc = await encodeFileEngine({
        file: new Blob([bytes], { type: 'text/plain' }),
        filename: 'same.txt',
        mimeType: 'text/plain',
        outputFormat: 'encrypted',
        useXor: false,
        password: TEST_PASSWORD,
        kdfProfile: 'argon2id-low-memory',
      });
      return enc.blob.text();
    };

    const pkg1 = await run();
    const pkg2 = await run();
    expect(pkg1).not.toBe(pkg2);

    const h1 = parseEncryptedPackageHeader(pkg1).header;
    const h2 = parseEncryptedPackageHeader(pkg2).header;
    expect(h1.salt).not.toBe(h2.salt);
    expect(h1.transferId).not.toBe(h2.transferId);
    expect(h1.noncePrefix).not.toBe(h2.noncePrefix);
    expect(Buffer.from(extractBinaryPayload(pkg1)).equals(Buffer.from(extractBinaryPayload(pkg2)))).toBe(
      false,
    );
  });

  it('rejects missing password, wrong password, tampered ciphertext, and tampered AAD metadata', async () => {
    const bytes = new TextEncoder().encode('Sensitive payload protected by AES-256-GCM');
    const encoded = await encodeFileEngine({
      file: new Blob([bytes], { type: 'text/plain' }),
      filename: 'top-secret.txt',
      mimeType: 'text/plain',
      outputFormat: 'encrypted',
      useXor: false,
      password: TEST_PASSWORD,
      kdfProfile: 'argon2id-low-memory',
    });
    const pkgText = await encoded.blob.text();

    // Missing password
    await expect(decodeTextEngine({ input: pkgText })).rejects.toMatchObject({
      code: 'PASSWORD_REQUIRED',
    });

    // Wrong password
    await expect(
      decodeTextEngine({ input: pkgText, password: 'Wrong-Password-123!' }),
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });

    // Modified ciphertext bit-flip in chunk 0 (data) -> DECRYPTION_FAILED
    const binPayload = extractBinaryPayload(pkgText);
    const flippedChunk0 = binPayload.slice();
    flippedChunk0[4] = flippedChunk0[4]! ^ 0x01;
    await expect(
      decodeTextEngine({ input: replacePayload(pkgText, flippedChunk0), password: TEST_PASSWORD }),
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });

    // Modified ciphertext bit-flip in final chunk (manifest) -> CHUNK_INTEGRITY_ERROR
    const flippedManifest = binPayload.slice();
    flippedManifest[flippedManifest.length - 1] = flippedManifest[flippedManifest.length - 1]! ^ 0x01;
    await expect(
      decodeTextEngine({ input: replacePayload(pkgText, flippedManifest), password: TEST_PASSWORD }),
    ).rejects.toMatchObject({ code: 'CHUNK_INTEGRITY_ERROR' });

    // Modified authentication metadata (extra field injected into Meta: JSON)
    const tamperedExtraField = rewriteHeaderMeta(pkgText, (obj) => {
      obj.injected = 'tampered';
    });
    await expect(
      decodeTextEngine({ input: tamperedExtraField, password: TEST_PASSWORD }),
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });

    // Modified transferId (valid format, different ID)
    const tamperedTransferId = rewriteHeaderMeta(pkgText, (obj) => {
      obj.transferId = encodeBase64(generateRandomBytes(TRANSFER_ID_BYTES), {
        urlSafe: true,
        pad: false,
      });
    });
    await expect(
      decodeTextEngine({ input: tamperedTransferId, password: TEST_PASSWORD }),
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });

    // Modified KDF parameter (iterations 2 -> 3)
    const tamperedKdf = rewriteHeaderMeta(pkgText, (obj) => {
      (obj.kdfParams as Record<string, unknown>).iterations = 3;
    });
    await expect(
      decodeTextEngine({ input: tamperedKdf, password: TEST_PASSWORD }),
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });

    // Modified noncePrefix
    const tamperedNonce = rewriteHeaderMeta(pkgText, (obj) => {
      obj.noncePrefix = encodeBase64(generateRandomBytes(GCM_NONCE_PREFIX_BYTES), {
        urlSafe: true,
        pad: false,
      });
    });
    await expect(
      decodeTextEngine({ input: tamperedNonce, password: TEST_PASSWORD }),
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });

    // Modified chunkSize
    const tamperedChunkSize = rewriteHeaderMeta(pkgText, (obj) => {
      obj.chunkSize = 512 * 1024;
    });
    await expect(
      decodeTextEngine({ input: tamperedChunkSize, password: TEST_PASSWORD }),
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });

    // Modified cipher
    const tamperedCipher = rewriteHeaderMeta(pkgText, (obj) => {
      obj.cipher = 'AES-128-CBC';
    });
    await expect(
      decodeTextEngine({ input: tamperedCipher, password: TEST_PASSWORD }),
    ).rejects.toMatchObject({ code: 'UNSUPPORTED_ENCODING' });

    // Out-of-bounds DoS/downgrade KDF params must be rejected immediately before key derivation
    expect(() =>
      validateKdfParams('argon2id', { memoryKiB: 16, iterations: 1, parallelism: 1, hashLength: 32 }),
    ).toThrow(FileBridgeError);
    // Below OWASP combined work factor curve (7 MiB * 1 < 35 MiB-passes)
    expect(() =>
      validateKdfParams('argon2id', { memoryKiB: 7168, iterations: 1, parallelism: 1, hashLength: 32 }),
    ).toThrow(FileBridgeError);
    // Excessive combined work factor DoS (256 MiB * 20 > 512 MiB-passes)
    expect(() =>
      validateKdfParams('argon2id', {
        memoryKiB: 262_144,
        iterations: 20,
        parallelism: 1,
        hashLength: 32,
      }),
    ).toThrow(FileBridgeError);
    expect(() =>
      validateKdfParams('argon2id', {
        memoryKiB: 10_000_000,
        iterations: 2,
        parallelism: 1,
        hashLength: 32,
      }),
    ).toThrow(FileBridgeError);
    expect(() =>
      validateKdfParams('pbkdf2-sha256', { iterations: 1000, hash: 'SHA-256', keyLength: 32 }),
    ).toThrow(FileBridgeError);
    expect(() =>
      validateKdfParams('pbkdf2-sha256', { iterations: 3_000_000, hash: 'SHA-256', keyLength: 32 }),
    ).toThrow(FileBridgeError);
    // New encryptions with PBKDF2 must enforce >= 600,000 iterations
    expect(() => resolveKdfConfig('pbkdf2-compat', { iterations: 300_000 })).toThrow(FileBridgeError);

    // Non-canonical version header ("01") and non-Base64URL Meta must be rejected
    const nonCanonicalVer = pkgText.replace('FILEBRIDGE/ENC/1', 'FILEBRIDGE/ENC/01');
    expect(() => parseEncryptedPackageHeader(nonCanonicalVer)).toThrow(FileBridgeError);
    const paddedMeta = pkgText.replace(/^Meta:\s*(\S+)$/m, 'Meta: $1=');
    expect(() => parseEncryptedPackageHeader(paddedMeta)).toThrow(FileBridgeError);
  });

  it('detects missing, reordered, duplicated, and truncated chunks across multi-chunk encrypted packages', async () => {
    // 2.5 MiB -> 3 data chunks + 1 manifest chunk = 4 authenticated chunks
    const bytes = new Uint8Array(Math.floor(2.5 * 1024 * 1024));
    for (let i = 0; i < bytes.length; i += 256) bytes[i] = (i >>> 8) & 0xff;

    const encoded = await encodeFileEngine({
      file: new Blob([bytes], { type: 'application/octet-stream' }),
      filename: 'multi-chunk.bin',
      mimeType: 'application/octet-stream',
      outputFormat: 'encrypted',
      useXor: false,
      password: TEST_PASSWORD,
      kdfProfile: 'argon2id-low-memory',
    });

    expect(encoded.totalChunks).toBe(4);
    const pkgText = await encoded.blob.text();
    const binPayload = extractBinaryPayload(pkgText);
    const frames = splitEncryptedFrames(binPayload);
    expect(frames.length).toBe(4);

    // 1. Missing chunk (drop chunk 1)
    const missingFrames = [frames[0]!, frames[2]!, frames[3]!];
    await expect(
      decodeTextEngine({
        input: replacePayload(pkgText, joinEncryptedFrames(missingFrames)),
        password: TEST_PASSWORD,
      }),
    ).rejects.toMatchObject({ code: 'CHUNK_INTEGRITY_ERROR' });

    // 2. Reordered chunks (swap chunk 0 and chunk 1)
    const reorderedFrames = [frames[1]!, frames[0]!, frames[2]!, frames[3]!];
    await expect(
      decodeTextEngine({
        input: replacePayload(pkgText, joinEncryptedFrames(reorderedFrames)),
        password: TEST_PASSWORD,
      }),
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });

    // 3. Reordered inner chunks (swap chunk 1 and chunk 2)
    const innerReordered = [frames[0]!, frames[2]!, frames[1]!, frames[3]!];
    await expect(
      decodeTextEngine({
        input: replacePayload(pkgText, joinEncryptedFrames(innerReordered)),
        password: TEST_PASSWORD,
      }),
    ).rejects.toMatchObject({ code: 'CHUNK_INTEGRITY_ERROR' });

    // 4. Duplicated chunk (duplicate chunk 0)
    const duplicatedFrames = [frames[0]!, frames[0]!, frames[1]!, frames[2]!, frames[3]!];
    await expect(
      decodeTextEngine({
        input: replacePayload(pkgText, joinEncryptedFrames(duplicatedFrames)),
        password: TEST_PASSWORD,
      }),
    ).rejects.toMatchObject({ code: 'CHUNK_INTEGRITY_ERROR' });

    // 5. Truncated trailing bytes
    const truncated = binPayload.slice(0, binPayload.length - 20);
    await expect(
      decodeTextEngine({
        input: replacePayload(pkgText, truncated),
        password: TEST_PASSWORD,
      }),
    ).rejects.toMatchObject({ code: 'CHUNK_INTEGRITY_ERROR' });

    // 6. Corrupted chunk tag inside chunk 2
    const corruptedFrames = frames.map((f) => f.slice());
    const targetFrame = corruptedFrames[2]!;
    targetFrame[targetFrame.length - 1] = targetFrame[targetFrame.length - 1]! ^ 0xff;
    await expect(
      decodeTextEngine({
        input: replacePayload(pkgText, joinEncryptedFrames(corruptedFrames)),
        password: TEST_PASSWORD,
      }),
    ).rejects.toMatchObject({ code: 'CHUNK_INTEGRITY_ERROR' });

    // 7. O(N) EncryptedFrameStreamParser handles arbitrary tiny & large slice splits identically
    for (const sliceSize of [1, 3, 7, 13, 1024, 65_536]) {
      const parser = new EncryptedFrameStreamParser(1024 * 1024);
      const parsed: Uint8Array[] = [];
      for (let off = 0; off < binPayload.byteLength; off += sliceSize) {
        parsed.push(...parser.push(binPayload.subarray(off, Math.min(off + sliceSize, binPayload.byteLength))));
      }
      parser.finish();
      expect(parsed.length).toBe(frames.length);
      for (let i = 0; i < frames.length; i += 1) {
        assertBytesEqual(parsed[i]!, frames[i]!);
      }
    }
  });

  it('supports PBKDF2-HMAC-SHA256 (600,000 iterations) compatibility fallback', async () => {
    const bytes = new TextEncoder().encode('PBKDF2 compatibility test payload');
    const encoded = await encodeFileEngine({
      file: new Blob([bytes], { type: 'text/plain' }),
      filename: 'pbkdf2.txt',
      mimeType: 'text/plain',
      outputFormat: 'encrypted',
      useXor: false,
      password: TEST_PASSWORD,
      kdfProfile: 'pbkdf2-compat',
    });

    expect(encoded.kdfSummary).toContain('PBKDF2-HMAC-SHA256');
    const pkgText = await encoded.blob.text();

    await expect(
      decodeTextEngine({ input: pkgText, password: 'wrong' }),
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });

    const decoded = await decodeTextEngine({ input: pkgText, password: TEST_PASSWORD });
    expect(decoded.integrityStatus).toBe('verified');
    expect(decoded.filename).toBe('pbkdf2.txt');
    assertBytesEqual(await blobToBytes(decoded.blob!), bytes);
  });

  it('verifies inner SHA-256 checksum even when AES-GCM tags are valid', async () => {
    // Construct a genuinely encrypted FILEBRIDGE/ENC/1 package whose inner manifest carries a wrong SHA-256
    const data = new TextEncoder().encode('hello authenticated world');
    const salt = generateRandomBytes(SALT_BYTES);
    const transferId = generateRandomBytes(TRANSFER_ID_BYTES);
    const noncePrefix = generateRandomBytes(GCM_NONCE_PREFIX_BYTES);

    const { headerText, canonicalHeaderBytes } = buildEncryptedPackageHeader({
      format: 'filebridge-enc',
      version: ENCRYPTED_PACKAGE_FORMAT_VERSION,
      transferId: encodeBase64(transferId, { urlSafe: true, pad: false }),
      cipher: 'AES-256-GCM',
      tagBits: GCM_TAG_BITS,
      kdf: 'argon2id',
      kdfParams: FAST_ARGON2,
      salt: encodeBase64(salt, { urlSafe: true, pad: false }),
      nonceScheme: 'prefix64-be32-index',
      noncePrefix: encodeBase64(noncePrefix, { urlSafe: true, pad: false }),
      chunkSize: 1024 * 1024,
      totalChunks: 2,
    });

    const key = await deriveAesGcmKey(TEST_PASSWORD, salt, 'argon2id', FAST_ARGON2, ['encrypt']);
    const c0 = await encryptChunkAesGcm(
      key,
      deriveChunkNonce(noncePrefix, 0),
      data,
      buildChunkAad(canonicalHeaderBytes, transferId, 0, 2, 0),
    );
    const badManifest = new TextEncoder().encode(
      JSON.stringify({
        format: 'filebridge',
        version: PACKAGE_FORMAT_VERSION,
        filename: 'spoofed-hash.txt',
        mimeType: 'text/plain',
        size: data.byteLength,
        encoding: 'aes-256-gcm',
        sha256: '0'.repeat(64),
      }),
    );
    const c1 = await encryptChunkAesGcm(
      key,
      deriveChunkNonce(noncePrefix, 1),
      badManifest,
      buildChunkAad(canonicalHeaderBytes, transferId, 1, 2, 1),
    );

    const combined = new Uint8Array(4 + c0.length + 4 + c1.length);
    const f0 = frameEncryptedChunk(c0);
    const f1 = frameEncryptedChunk(c1);
    combined.set(f0, 0);
    combined.set(f1, f0.length);

    const craftedPkg = `${headerText}${encodeBase64(combined, { lineWrap: 76 })}${buildEncryptedPackageFooter()}`;
    const decoded = await decodeTextEngine({ input: craftedPkg, password: TEST_PASSWORD });
    expect(decoded.integrityStatus).toBe('failed');
    expect(decoded.blob).toBeNull();
  });

  it('encrypts and decrypts a 12 MiB file across 13 chunks with Argon2id (64 MiB default) and supports cancellation', async () => {
    const size = 12 * 1024 * 1024;
    const largeBytes = new Uint8Array(size);
    for (let i = 0; i < size; i += 4096) {
      largeBytes[i] = (i >>> 12) & 0xff;
      largeBytes[i + 1] = 0xc0;
      largeBytes[i + 2] = 0xde;
    }

    const encProgress: ProgressUpdate[] = [];
    const t0 = performance.now();
    const encoded = await encodeFileEngine(
      {
        file: new Blob([largeBytes], { type: 'application/octet-stream' }),
        filename: 'benchmark-12mb.bin',
        mimeType: 'application/octet-stream',
        outputFormat: 'encrypted',
        useXor: false,
        password: TEST_PASSWORD,
        kdfProfile: 'argon2id-standard',
      },
      { onProgress: (p) => encProgress.push(p) },
    );
    const encMs = performance.now() - t0;

    expect(encoded.totalChunks).toBe(13); // 12 data chunks + 1 manifest chunk
    expect(encProgress.some((p) => p.phase === 'deriving-key')).toBe(true);
    expect(encProgress.some((p) => p.phase === 'encrypting')).toBe(true);

    const t1 = performance.now();
    const decoded = await decodeTextEngine({
      input: encoded.blob,
      password: TEST_PASSWORD,
    });
    const decMs = performance.now() - t1;

    expect(decoded.integrityStatus).toBe('verified');
    expect(decoded.totalChunks).toBe(13);
    expect(decoded.blob).not.toBeNull();
    assertBytesEqual(await blobToBytes(decoded.blob!), largeBytes);

    // Emit benchmark summary to test output log for documentation
    console.info(
      `[BENCHMARK Node] 12 MiB Argon2id(64MiB,t=3,p=1)+AES-256-GCM: encrypt=${encMs.toFixed(0)}ms, decrypt=${decMs.toFixed(0)}ms, textSize=${encoded.outputSizeBytes}B`,
    );

    // Cancellation mid-stream throws CANCELLED cleanly
    let checks = 0;
    await expect(
      encodeFileEngine(
        {
          file: new Blob([largeBytes], { type: 'application/octet-stream' }),
          filename: 'cancel-enc.bin',
          mimeType: 'application/octet-stream',
          outputFormat: 'encrypted',
          useXor: false,
          password: TEST_PASSWORD,
          kdfProfile: 'argon2id-low-memory',
        },
        {
          isCancelled: () => {
            checks += 1;
            return checks >= 5;
          },
        },
      ),
    ).rejects.toSatisfy((err: unknown) => err instanceof FileBridgeError && err.code === 'CANCELLED');
  });
});
