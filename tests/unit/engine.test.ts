import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { encodeBase64 } from '../../src/core/base64';
import { detectInputFormat } from '../../src/core/detect';
import { decodeTextEngine, encodeFileEngine } from '../../src/core/engine';
import { FileBridgeError, type ProgressUpdate } from '../../src/core/types';

function makePdfFixture(): Uint8Array {
  return new TextEncoder().encode(
    '%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
      '2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n' +
      'trailer << /Root 1 0 R >>\n%%EOF\n',
  );
}

function makePngFixture(): Uint8Array {
  // Valid minimal PNG header + IHDR + IDAT + IEND bytes including high binary bytes
  return new Uint8Array([
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0,
    0, 0, 31, 21, 196, 137, 0, 0, 0, 10, 73, 68, 65, 84, 120, 156, 99, 0, 1, 0, 0, 5, 0, 1, 13, 10,
    45, 180, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
  ]);
}

function makeZipFixture(): Uint8Array {
  // Realistic PKZIP local file header + payload + EOCD signature
  const name = new TextEncoder().encode('hello.txt');
  const content = new TextEncoder().encode('FileBridge ZIP payload\x00\xFF');
  const out = new Uint8Array(30 + name.length + content.length + 22);
  out[0] = 0x50;
  out[1] = 0x4b;
  out[2] = 0x03;
  out[3] = 0x04;
  out[26] = name.length;
  out.set(name, 30);
  out.set(content, 30 + name.length);
  const eocd = 30 + name.length + content.length;
  out[eocd] = 0x50;
  out[eocd + 1] = 0x4b;
  out[eocd + 2] = 0x05;
  out[eocd + 3] = 0x06;
  return out;
}

function makeAllBytesBinaryFixture(length = 8192): Uint8Array {
  const bytes = new Uint8Array(length);
  let state = 0x12345678;
  for (let i = 0; i < length; i += 1) {
    if (i < 256) {
      bytes[i] = i;
    } else {
      state = (state * 1664525 + 1013904223) >>> 0;
      bytes[i] = state & 0xff;
    }
  }
  return bytes;
}

async function blobToBytes(blob: Blob): Promise<Uint8Array> {
  return new Uint8Array(await blob.arrayBuffer());
}

/**
 * Compares two byte arrays byte-for-byte safely across jsdom/Node realms
 * and in O(n) native speed even for multi-megabyte files.
 */
function assertBytesEqual(actual: Uint8Array, expected: Uint8Array): void {
  expect(actual.byteLength).toBe(expected.byteLength);
  expect(Buffer.from(actual).equals(Buffer.from(expected))).toBe(true);
}

describe('FileBridge conversion engine (byte-for-byte verification)', () => {
  it('round-trips PDF, PNG, ZIP, and arbitrary binary files in package mode', async () => {
    const cases = [
      { name: 'contract.pdf', mime: 'application/pdf', bytes: makePdfFixture() },
      { name: 'diagram.png', mime: 'image/png', bytes: makePngFixture() },
      { name: 'archive.zip', mime: 'application/zip', bytes: makeZipFixture() },
      { name: 'firmware.bin', mime: 'application/octet-stream', bytes: makeAllBytesBinaryFixture() },
    ];

    for (const tc of cases) {
      const expectedSha = createHash('sha256').update(tc.bytes).digest('hex');
      const encoded = await encodeFileEngine({
        file: new Blob([tc.bytes as BlobPart], { type: tc.mime }),
        filename: tc.name,
        mimeType: tc.mime,
        outputFormat: 'package',
        useXor: false,
      });

      expect(encoded.sha256).toBe(expectedSha);
      const pkgText = await encoded.blob.text();

      const decoded = await decodeTextEngine({ input: pkgText });
      expect(decoded.integrityStatus).toBe('verified');
      expect(decoded.filename).toBe(tc.name);
      expect(decoded.mimeType).toBe(tc.mime);
      expect(decoded.reconstructedSizeBytes).toBe(tc.bytes.byteLength);
      expect(decoded.sha256).toBe(expectedSha);
      expect(decoded.blob).not.toBeNull();
      assertBytesEqual(await blobToBytes(decoded.blob!), tc.bytes);
    }
  });

  it('round-trips zero-byte files cleanly', async () => {
    const empty = new Uint8Array(0);
    const encoded = await encodeFileEngine({
      file: new Blob([empty], { type: 'text/plain' }),
      filename: 'empty.txt',
      mimeType: 'text/plain',
      outputFormat: 'package',
      useXor: false,
    });

    const pkgText = await encoded.blob.text();
    const decoded = await decodeTextEngine({ input: pkgText });
    expect(decoded.integrityStatus).toBe('verified');
    expect(decoded.filename).toBe('empty.txt');
    expect(decoded.reconstructedSizeBytes).toBe(0);
    expect(decoded.sha256).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(decoded.blob).not.toBeNull();
    expect((await blobToBytes(decoded.blob!)).byteLength).toBe(0);
  });

  it('preserves Unicode filenames in package round trips', async () => {
    const unicodeName = '日本語_résumé_🚀_ملف.pdf';
    const bytes = makePdfFixture();

    const encoded = await encodeFileEngine({
      file: new Blob([bytes as BlobPart], { type: 'application/pdf' }),
      filename: unicodeName,
      mimeType: 'application/pdf',
      outputFormat: 'package',
      useXor: false,
    });

    const pkgText = await encoded.blob.text();
    const detected = detectInputFormat(pkgText);
    expect(detected.kind).toBe('filebridge-package');
    expect(detected.sanitizedFilename).toBe(unicodeName);

    const decoded = await decodeTextEngine({ input: pkgText });
    expect(decoded.integrityStatus).toBe('verified');
    expect(decoded.filename).toBe(unicodeName);
    assertBytesEqual(await blobToBytes(decoded.blob!), bytes);
  });

  it('round-trips XOR + Base64 and never leaks the XOR key into the package', async () => {
    const secretKey = 'TransferKey-🔑-2026!';
    const bytes = makeAllBytesBinaryFixture(4096);

    const encoded = await encodeFileEngine({
      file: new Blob([bytes as BlobPart], { type: 'application/octet-stream' }),
      filename: 'secret.dat',
      mimeType: 'application/octet-stream',
      outputFormat: 'package',
      useXor: true,
      xorKey: secretKey,
    });

    const pkgText = await encoded.blob.text();
    expect(pkgText).not.toContain(secretKey);

    // Missing XOR key must throw XOR_KEY_REQUIRED
    await expect(decodeTextEngine({ input: pkgText })).rejects.toMatchObject({
      code: 'XOR_KEY_REQUIRED',
    });

    // Wrong XOR key must FAIL integrity verification and block download blob
    const wrongDecoded = await decodeTextEngine({
      input: pkgText,
      xorKey: 'WrongKey-1234',
    });
    expect(wrongDecoded.integrityStatus).toBe('failed');
    expect(wrongDecoded.blob).toBeNull();
    expect(wrongDecoded.integrityMessage.toLowerCase()).toContain('xor key');

    // Correct XOR key verifies byte-for-byte
    const okDecoded = await decodeTextEngine({
      input: pkgText,
      xorKey: secretKey,
    });
    expect(okDecoded.integrityStatus).toBe('verified');
    expect(okDecoded.blob).not.toBeNull();
    assertBytesEqual(await blobToBytes(okDecoded.blob!), bytes);
  });

  it('detects a tampered payload via SHA-256 and blocks download', async () => {
    const bytes = makePdfFixture();
    const encoded = await encodeFileEngine({
      file: new Blob([bytes as BlobPart], { type: 'application/pdf' }),
      filename: 'signed.pdf',
      mimeType: 'application/pdf',
      outputFormat: 'package',
      useXor: false,
    });

    const pkgText = await encoded.blob.text();
    const marker = '-----BEGIN PAYLOAD-----\n';
    const idx = pkgText.indexOf(marker) + marker.length;
    const origChar = pkgText[idx]!;
    const flippedChar = origChar === 'A' ? 'B' : 'A';
    const tampered = pkgText.slice(0, idx) + flippedChar + pkgText.slice(idx + 1);

    const decoded = await decodeTextEngine({ input: tampered });
    expect(decoded.integrityStatus).toBe('failed');
    expect(decoded.blob).toBeNull();
    expect(decoded.sha256).not.toBe(decoded.expectedSha256);
  });

  it('decodes raw Base64 with manual filename, line-wrapped Base64, and Data URIs', async () => {
    const bytes = makePngFixture();

    // Raw Base64 with manual filename
    const rawEncoded = await encodeFileEngine({
      file: new Blob([bytes as BlobPart], { type: 'image/png' }),
      filename: 'ignored.png',
      mimeType: 'image/png',
      outputFormat: 'raw',
      useXor: false,
      lineWrap: true,
    });

    const rawText = (await rawEncoded.blob.text()).replace(/\n/g, '\r\n');
    const decodedRaw = await decodeTextEngine({
      input: rawText,
      manualFilename: 'manual-output.png',
    });
    expect(decodedRaw.sourceFormat).toBe('raw-base64');
    expect(decodedRaw.integrityStatus).toBe('unverified');
    expect(decodedRaw.filename).toBe('manual-output.png');
    assertBytesEqual(await blobToBytes(decodedRaw.blob!), bytes);

    // Optional expected SHA-256 verification on raw Base64
    const decodedVerified = await decodeTextEngine({
      input: rawText,
      manualFilename: 'manual-output.png',
      expectedSha256: rawEncoded.sha256,
    });
    expect(decodedVerified.integrityStatus).toBe('verified');

    // Data URI
    const dataUri = `data:image/png;base64,${encodeBase64(bytes)}`;
    const decodedUri = await decodeTextEngine({ input: dataUri });
    expect(decodedUri.sourceFormat).toBe('data-uri');
    expect(decodedUri.mimeType).toBe('image/png');
    expect(decodedUri.filename).toBe('decoded-file.png');
    assertBytesEqual(await blobToBytes(decodedUri.blob!), bytes);
  });

  it('auto-detects file extensions (.pdf, .png, .zip, .txt, .json) for raw Base64 and raw XOR + Base64', async () => {
    const autoCases = [
      { bytes: makePdfFixture(), ext: '.pdf', mime: 'application/pdf' },
      { bytes: makePngFixture(), ext: '.png', mime: 'image/png' },
      { bytes: makeZipFixture(), ext: '.zip', mime: 'application/zip' },
      { bytes: new TextEncoder().encode('Hello from FileBridge plain text!'), ext: '.txt', mime: 'text/plain' },
      { bytes: new TextEncoder().encode('{"tool":"FileBridge","offline":true}'), ext: '.json', mime: 'application/json' },
    ];

    for (const tc of autoCases) {
      const b64 = encodeBase64(tc.bytes);
      const decoded = await decodeTextEngine({ input: b64 });
      expect(decoded.extension).toBe(tc.ext);
      expect(decoded.filename).toBe(`decoded-file${tc.ext}`);
      expect(decoded.mimeType).toBe(tc.mime);
      assertBytesEqual(await blobToBytes(decoded.blob!), tc.bytes);
    }

    // Raw XOR + Base64 should detect .pdf AFTER XOR reversal
    const pdfBytes = makePdfFixture();
    const xorRaw = await encodeFileEngine({
      file: new Blob([pdfBytes as BlobPart], { type: 'application/pdf' }),
      filename: 'secret.pdf',
      mimeType: 'application/pdf',
      outputFormat: 'raw',
      useXor: true,
      xorKey: 'detect-after-xor',
    });
    const decodedXor = await decodeTextEngine({
      input: await xorRaw.blob.text(),
      xorKey: 'detect-after-xor',
    });
    expect(decodedXor.extension).toBe('.pdf');
    expect(decodedXor.filename).toBe('decoded-file.pdf');
    assertBytesEqual(await blobToBytes(decodedXor.blob!), pdfBytes);
  });

  it('handles multi-megabyte binary files (12 MiB) across multiple chunks and supports cancellation', async () => {
    const size = 12 * 1024 * 1024; // 12 MiB
    const largeBytes = new Uint8Array(size);
    for (let i = 0; i < size; i += 4096) {
      largeBytes[i] = (i >>> 12) & 0xff;
      largeBytes[i + 1] = 0xde;
      largeBytes[i + 2] = 0xad;
      largeBytes[i + 3] = 0xbe;
    }

    const encodeProgress: ProgressUpdate[] = [];
    const encoded = await encodeFileEngine(
      {
        file: new Blob([largeBytes], { type: 'application/octet-stream' }),
        filename: 'large-12mb.bin',
        mimeType: 'application/octet-stream',
        outputFormat: 'package',
        useXor: false,
      },
      { onProgress: (p) => encodeProgress.push(p) },
    );

    expect(encodeProgress.length).toBeGreaterThan(3);
    expect(encoded.isPreviewTruncated).toBe(true);

    const decoded = await decodeTextEngine({ input: encoded.blob });
    expect(decoded.integrityStatus).toBe('verified');
    expect(decoded.reconstructedSizeBytes).toBe(size);
    expect(decoded.sha256).toBe(encoded.sha256);
    expect(decoded.blob).not.toBeNull();
    assertBytesEqual(await blobToBytes(decoded.blob!), largeBytes);

    // Cancellation mid-stream throws CANCELLED cleanly
    let count = 0;
    await expect(
      encodeFileEngine(
        {
          file: new Blob([largeBytes], { type: 'application/octet-stream' }),
          filename: 'cancel.bin',
          mimeType: 'application/octet-stream',
          outputFormat: 'package',
          useXor: false,
        },
        {
          isCancelled: () => {
            count += 1;
            return count >= 3;
          },
        },
      ),
    ).rejects.toSatisfy((err: unknown) => err instanceof FileBridgeError && err.code === 'CANCELLED');
  });

  it('prevents truncated previews from impersonating full packages and strips UTF-8 BOMs', async () => {
    // 1. Large enough to exceed TEXT_PREVIEW_LIMIT_CHARS (200,000 chars)
    const size = 200 * 1024;
    const data = new Uint8Array(size);
    for (let i = 0; i < size; i += 1) data[i] = (i * 37 + 13) & 0xff;

    const encoded = await encodeFileEngine({
      file: new Blob([data], { type: 'application/x-msdownload' }),
      filename: 'Antigravity-x64.exe',
      mimeType: 'application/x-msdownload',
      outputFormat: 'package',
      useXor: false,
    });

    expect(encoded.isPreviewTruncated).toBe(true);
    expect(encoded.previewText).toContain('Preview truncated');
    expect(encoded.previewText).not.toContain('—');
    expect(encoded.previewText).not.toContain('-----END PAYLOAD-----');
    expect(encoded.previewText).not.toContain('-----END FILEBRIDGE PACKAGE-----');

    // Decoding the new truncated preview fails with helpful MALFORMED_PACKAGE message
    await expect(decodeTextEngine({ input: encoded.previewText })).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof FileBridgeError &&
        err.code === 'MALFORMED_PACKAGE' &&
        /truncated preview/i.test(err.message) &&
        /Download \.txt/i.test(err.message) &&
        !err.message.includes("character '—'"),
    );

    // 2. Exact repro of legacy truncated preview (with em-dash + real closing footer)
    const fullText = await encoded.blob.text();
    const headPart = fullText.slice(0, 120_000);
    const tailPart = fullText.slice(fullText.length - 40_000);
    const legacyTruncated = `${headPart}\n\n... [Preview truncated — full 264,741,248 bytes available via Download .txt] ...\n\n${tailPart}`;

    const detectedLegacy = detectInputFormat(legacyTruncated);
    expect(detectedLegacy.kind).toBe('invalid');
    expect(detectedLegacy.errorCode).toBe('MALFORMED_PACKAGE');
    expect(detectedLegacy.errorMessage).toMatch(/truncated preview/i);

    await expect(decodeTextEngine({ input: legacyTruncated })).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof FileBridgeError &&
        err.code === 'MALFORMED_PACKAGE' &&
        /truncated preview/i.test(err.message) &&
        /Download \.txt/i.test(err.message) &&
        !err.message.includes("character '—'"),
    );

    // 3. UTF-8 BOM-prefixed FILEBRIDGE/1 package and raw Base64 decode cleanly byte-for-byte
    const smallBytes = makePdfFixture();
    const smallEnc = await encodeFileEngine({
      file: new Blob([smallBytes as BlobPart], { type: 'application/pdf' }),
      filename: 'bom.pdf',
      mimeType: 'application/pdf',
      outputFormat: 'package',
      useXor: false,
    });
    const bom = new Uint8Array([0xef, 0xbb, 0xbf]);
    const bomPkg = new Blob([bom, smallEnc.blob], { type: 'text/plain;charset=utf-8' });
    const bomDecoded = await decodeTextEngine({ input: bomPkg });
    expect(bomDecoded.integrityStatus).toBe('verified');
    expect(bomDecoded.filename).toBe('bom.pdf');
    assertBytesEqual(await blobToBytes(bomDecoded.blob!), smallBytes);

    const bomRaw = new Blob([bom, encodeBase64(smallBytes)], { type: 'text/plain;charset=utf-8' });
    const bomRawDecoded = await decodeTextEngine({ input: bomRaw });
    expect(bomRawDecoded.extension).toBe('.pdf');
    assertBytesEqual(await blobToBytes(bomRawDecoded.blob!), smallBytes);
  });
});
