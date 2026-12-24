import { describe, expect, it } from 'vitest';
import { BlobChunkAccumulator } from '../../src/core/blobAccumulator';
import { decodeTextEngine, encodeFileEngine } from '../../src/core/engine';
import { sanitizeFolderName, sanitizeRelativePath } from '../../src/core/sanitize';
import {
  EXTENDED_MAX_ENCODED_INPUT_BYTES,
  EXTENDED_MAX_FILE_SIZE_BYTES,
  FileBridgeError,
  MAX_ENCODED_INPUT_BYTES,
  MAX_FILE_SIZE_BYTES,
  MAX_ZIP_UNCOMPRESSED_BYTES,
} from '../../src/core/types';
import {
  crc32,
  createZipArchive,
  extractZipEntry,
  inspectZipArchive,
  isZipMagicBytes,
} from '../../src/core/zipArchive';
import { validateFileForEncode, validateTextFileForDecode } from '../../src/services/fileValidator';

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder('utf-8');

function expectBytesEqual(actual: Uint8Array, expected: Uint8Array): void {
  expect(Buffer.from(actual).equals(Buffer.from(expected))).toBe(true);
}

/**
 * Helper to craft a raw minimal single-entry Stored ZIP with an arbitrary entry path
 * and optional tampered fields for security testing (Zip Slip / Zip Bomb / CRC).
 */
function craftRawStoredZip(
  entryName: string,
  payload: Uint8Array,
  overrideUncompressedSize?: number,
): Blob {
  const nameBytes = UTF8_ENC.encode(entryName);
  const entryCrc = crc32(payload);
  const compSize = payload.byteLength;
  const uncompSize = overrideUncompressedSize ?? payload.byteLength;

  const lfh = new Uint8Array(30 + nameBytes.byteLength);
  const lfhView = new DataView(lfh.buffer);
  lfhView.setUint32(0, 0x04034b50, true);
  lfhView.setUint16(4, 20, true);
  lfhView.setUint16(6, 0x0800, true);
  lfhView.setUint16(8, 0, true); // Store
  lfhView.setUint32(14, entryCrc, true);
  lfhView.setUint32(18, compSize, true);
  lfhView.setUint32(22, uncompSize, true);
  lfhView.setUint16(26, nameBytes.byteLength, true);
  lfh.set(nameBytes, 30);

  const cdhOffset = lfh.byteLength + payload.byteLength;
  const cdh = new Uint8Array(46 + nameBytes.byteLength);
  const cdhView = new DataView(cdh.buffer);
  cdhView.setUint32(0, 0x02014b50, true);
  cdhView.setUint16(4, 20, true);
  cdhView.setUint16(6, 20, true);
  cdhView.setUint16(8, 0x0800, true);
  cdhView.setUint16(10, 0, true);
  cdhView.setUint32(16, entryCrc, true);
  cdhView.setUint32(20, compSize, true);
  cdhView.setUint32(24, uncompSize, true);
  cdhView.setUint16(28, nameBytes.byteLength, true);
  cdhView.setUint32(42, 0, true);
  cdh.set(nameBytes, 46);

  const eocd = new Uint8Array(22);
  const eocdView = new DataView(eocd.buffer);
  eocdView.setUint32(0, 0x06054b50, true);
  eocdView.setUint16(8, 1, true);
  eocdView.setUint16(10, 1, true);
  eocdView.setUint32(12, cdh.byteLength, true);
  eocdView.setUint32(16, cdhOffset, true);

  return new Blob([lfh, payload as BlobPart, cdh, eocd], { type: 'application/zip' });
}

describe('Folder ZIP archive codec & security defenses', () => {
  it('computes standard IEEE 802.3 CRC-32 check vector', () => {
    expect(crc32(UTF8_ENC.encode('123456789'))).toBe(0xcbf43926);
    expect(crc32(new Uint8Array(0))).toBe(0x00000000);
  });

  it('sanitizes relative folder paths against Zip Slip, drives, bidi, and reserved names', () => {
    expect(sanitizeRelativePath('../../etc/passwd')).toEqual({
      safePath: 'etc/passwd',
      wasSanitized: true,
    });
    expect(sanitizeRelativePath('C:\\Windows\\System32\\cmd.exe')).toEqual({
      safePath: 'Windows/System32/cmd.exe',
      wasSanitized: true,
    });
    expect(sanitizeRelativePath('\\\\server\\share\\file.txt')).toEqual({
      safePath: 'server/share/file.txt',
      wasSanitized: true,
    });
    expect(sanitizeRelativePath('folder/CON.txt')).toEqual({
      safePath: 'folder/_CON.txt',
      wasSanitized: true,
    });
    expect(sanitizeRelativePath('docs/bad\u0000\u202ename.pdf')).toEqual({
      safePath: 'docs/badname.pdf',
      wasSanitized: true,
    });
    expect(sanitizeRelativePath('../..')).toBeNull();
    expect(sanitizeRelativePath('')).toBeNull();
    expect(sanitizeRelativePath('a/'.repeat(35) + 'leaf.txt')).toBeNull();
    expect(sanitizeRelativePath('日本語/サブ/résumé_🚀.txt')).toEqual({
      safePath: '日本語/サブ/résumé_🚀.txt',
      wasSanitized: false,
    });
    expect(sanitizeFolderName('my-project.zip')).toBe('my-project');
    expect(sanitizeFolderName('../secret_dir')).toBe('secret_dir');
  });

  it('packs and extracts nested folders with Deflate, Store, binary, zero-byte, empty dir, and Unicode paths byte-for-byte', async () => {
    const compressibleText = UTF8_ENC.encode('FileBridge folder transfer! '.repeat(250));
    const pseudoRandom = new Uint8Array(1024);
    let seed = 0x12345678;
    for (let i = 0; i < pseudoRandom.length; i += 1) {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      pseudoRandom[i] = (seed >>> 24) & 0xff;
    }
    const pngBytes = new Uint8Array([
      137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1,
    ]);
    const pdfBytes = UTF8_ENC.encode('%PDF-1.7\nNested folder PDF\n%%EOF\n');
    const unicodeBytes = UTF8_ENC.encode('こんにちは 🚀');
    const zeroBytes = new Uint8Array(0);

    const archive = await createZipArchive([
      { relativePath: 'my-folder/notes.txt', file: new Blob([compressibleText]) },
      { relativePath: 'my-folder/random.bin', file: new Blob([pseudoRandom]) },
      { relativePath: 'my-folder/assets/logo.png', file: new Blob([pngBytes]) },
      { relativePath: 'my-folder/docs/report.pdf', file: new Blob([pdfBytes]) },
      { relativePath: 'my-folder/日本語/résumé_🚀.txt', file: new Blob([unicodeBytes]) },
      { relativePath: 'my-folder/empty.dat', file: new Blob([zeroBytes]) },
      { relativePath: 'my-folder/empty-subfolder', isDirectory: true },
    ]);

    expect(archive.fileCount).toBe(6);
    expect(archive.directoryCount).toBe(1);
    const header = new Uint8Array(await archive.blob.slice(0, 4).arrayBuffer());
    expect(isZipMagicBytes(header)).toBe(true);

    const inspection = await inspectZipArchive(archive.blob);
    expect(inspection.isValidZip).toBe(true);
    expect(inspection.fileCount).toBe(6);
    expect(inspection.directoryCount).toBe(1);
    expect(inspection.hasUnsafePathsSanitized).toBe(false);
    expect(inspection.hasUnsupportedEntries).toBe(false);

    const byPath = new Map(inspection.entries.map((e) => [e.safePath, e]));
    expect(byPath.get('my-folder/empty-subfolder')?.isDirectory).toBe(true);

    // Compressible text should use Deflate (method 8) and shrink meaningfully
    const notesEntry = byPath.get('my-folder/notes.txt')!;
    expect(notesEntry.method).toBe(8);
    expect(notesEntry.compressedSize).toBeLessThan(notesEntry.uncompressedSize);
    expectBytesEqual(await extractZipEntry(archive.blob, notesEntry), compressibleText);

    // Incompressible random bytes should stay Stored (method 0)
    const randEntry = byPath.get('my-folder/random.bin')!;
    expect(randEntry.method).toBe(0);
    expectBytesEqual(await extractZipEntry(archive.blob, randEntry), pseudoRandom);

    expectBytesEqual(await extractZipEntry(archive.blob, byPath.get('my-folder/assets/logo.png')!), pngBytes);
    expectBytesEqual(await extractZipEntry(archive.blob, byPath.get('my-folder/docs/report.pdf')!), pdfBytes);
    expectBytesEqual(
      await extractZipEntry(archive.blob, byPath.get('my-folder/日本語/résumé_🚀.txt')!),
      unicodeBytes,
    );
    expectBytesEqual(await extractZipEntry(archive.blob, byPath.get('my-folder/empty.dat')!), zeroBytes);
  });

  it('detects CRC-32 corruption, sanitizes Zip Slip paths, and blocks oversized zip-bomb entries', async () => {
    const payload = UTF8_ENC.encode('integrity-check-payload');
    const validZip = await createZipArchive([
      { relativePath: 'safe/file.txt', file: new Blob([payload]) },
    ]);

    // Flip 1 byte in the stored file payload inside the ZIP
    const corruptedBytes = new Uint8Array(await validZip.blob.arrayBuffer());
    const localNameLen = new DataView(corruptedBytes.buffer).getUint16(26, true);
    const dataOffset = 30 + localNameLen;
    corruptedBytes[dataOffset] = corruptedBytes[dataOffset]! ^ 0xff;
    const corruptedBlob = new Blob([corruptedBytes], { type: 'application/zip' });

    const corrInsp = await inspectZipArchive(corruptedBlob);
    expect(corrInsp.isValidZip).toBe(true);
    await expect(extractZipEntry(corruptedBlob, corrInsp.entries[0]!)).rejects.toMatchObject({
      code: 'CHECKSUM_MISMATCH',
    });

    // Zip Slip traversal entry
    const slipZip = craftRawStoredZip('../../evil/pwn.sh', UTF8_ENC.encode('echo test'));
    const slipInsp = await inspectZipArchive(slipZip);
    expect(slipInsp.isValidZip).toBe(true);
    expect(slipInsp.hasUnsafePathsSanitized).toBe(true);
    expect(slipInsp.entries[0]!.safePath).toBe('evil/pwn.sh');

    // Oversized / Zip Bomb uncompressed size claim
    const bombZip = craftRawStoredZip(
      'huge.bin',
      UTF8_ENC.encode('tiny'),
      MAX_ZIP_UNCOMPRESSED_BYTES + 1024,
    );
    const bombInsp = await inspectZipArchive(bombZip);
    expect(bombInsp.isValidZip).toBe(true);
    expect(bombInsp.hasUnsupportedEntries).toBe(true);
    expect(bombInsp.errorReason).toMatch(/512 MB/i);
    await expect(extractZipEntry(bombZip, bombInsp.entries[0]!)).rejects.toBeInstanceOf(
      FileBridgeError,
    );
  });

  it('spools BlobChunkAccumulator batches, zeroes buffers on flush, and uses zero-copy Store for compressed media extensions', async () => {
    const acc = new BlobChunkAccumulator({ flushBytes: 10, zeroOnFlush: true });
    const c1 = new Uint8Array([1, 2, 3, 4, 5, 6]);
    const c2 = new Uint8Array([7, 8, 9, 10, 11, 12]);
    acc.pushBytes(c1);
    // Not flushed yet (6 < 10)
    expect(Array.from(c1)).toEqual([1, 2, 3, 4, 5, 6]);
    acc.pushBytes(c2);
    // Flushed at 12 >= 10, so raw heap buffers must be zeroed
    expect(Array.from(c1)).toEqual([0, 0, 0, 0, 0, 0]);
    expect(Array.from(c2)).toEqual([0, 0, 0, 0, 0, 0]);
    const out = acc.toBlob('application/octet-stream');
    expectBytesEqual(
      new Uint8Array(await out.arrayBuffer()),
      new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
    );

    // Compressible bytes with .mp4 extension should use zero-copy Store (method 0)
    const fakeMp4 = UTF8_ENC.encode('AAAA'.repeat(200));
    const mp4Zip = await createZipArchive([
      { relativePath: 'clip.mp4', file: new Blob([fakeMp4]) },
    ]);
    const mp4Insp = await inspectZipArchive(mp4Zip.blob);
    expect(mp4Insp.entries[0]!.method).toBe(0);
    expectBytesEqual(await extractZipEntry(mp4Zip.blob, mp4Insp.entries[0]!), fakeMp4);

    // Extended size limit validator behavior (mock File size safely with Object.defineProperty)
    const makeSizedFile = (name: string, size: number) => {
      const f = new File([], name);
      Object.defineProperty(f, 'size', { value: size });
      return f;
    };

    expect(validateFileForEncode(makeSizedFile('big-200mb.bin', 200 * 1024 * 1024)).valid).toBe(true);
    expect(validateFileForEncode(makeSizedFile('at-512mb.bin', MAX_FILE_SIZE_BYTES)).valid).toBe(true);
    const overDefault = validateFileForEncode(makeSizedFile('at-640mb.bin', 640 * 1024 * 1024));
    expect(overDefault.valid).toBe(false);
    expect(overDefault.canUnlockExtended).toBe(true);
    expect(validateFileForEncode(makeSizedFile('at-640mb.bin', 640 * 1024 * 1024), true).valid).toBe(true);
    expect(
      validateFileForEncode(makeSizedFile('too-huge.bin', EXTENDED_MAX_FILE_SIZE_BYTES + 1), true).valid,
    ).toBe(false);

    expect(validateTextFileForDecode(makeSizedFile('enc.txt', MAX_ENCODED_INPUT_BYTES)).valid).toBe(true);
    const overDefaultTxt = validateTextFileForDecode(makeSizedFile('enc-900mb.txt', 900 * 1024 * 1024));
    expect(overDefaultTxt.valid).toBe(false);
    expect(overDefaultTxt.canUnlockExtended).toBe(true);
    expect(validateTextFileForDecode(makeSizedFile('enc-900mb.txt', 900 * 1024 * 1024), true).valid).toBe(true);
    expect(
      validateTextFileForDecode(
        makeSizedFile('enc-huge.txt', EXTENDED_MAX_ENCODED_INPUT_BYTES + 1),
        true,
      ).valid,
    ).toBe(false);
  });

  it('round-trips a folder through FILEBRIDGE/1 and encrypted FILEBRIDGE/ENC/1 hiding all paths', async () => {
    const fileA = UTF8_ENC.encode('Alpha file inside nested folder.');
    const fileB = new Uint8Array([0x00, 0xff, 0x10, 0x20, 0xde, 0xad, 0xbe, 0xef]);
    const entries = [
      { relativePath: 'SecretVault/docs/alpha.txt', file: new Blob([fileA]) },
      { relativePath: 'SecretVault/keys/binary.dat', file: new Blob([fileB]) },
    ];

    // 1. Plain FILEBRIDGE/1 round trip
    const plainEnc = await encodeFileEngine({
      file: new Blob([]),
      filename: 'SecretVault',
      mimeType: 'application/zip',
      folderEntries: entries,
      outputFormat: 'package',
      useXor: false,
    });
    expect(plainEnc.isFolderArchive).toBe(true);
    expect(plainEnc.sanitizedFilename).toBe('SecretVault.zip');
    expect(plainEnc.mimeType).toBe('application/zip');

    const plainDec = await decodeTextEngine({ input: plainEnc.blob });
    expect(plainDec.integrityStatus).toBe('verified');
    expect(plainDec.filename).toBe('SecretVault.zip');
    const plainInsp = await inspectZipArchive(plainDec.blob!);
    expect(plainInsp.fileCount).toBe(2);
    expect(UTF8_DEC.decode(await extractZipEntry(plainDec.blob!, plainInsp.entries[0]!))).toBe(
      'Alpha file inside nested folder.',
    );
    expectBytesEqual(await extractZipEntry(plainDec.blob!, plainInsp.entries[1]!), fileB);

    // 2. Encrypted FILEBRIDGE/ENC/1 round trip (hides folder name & all nested paths)
    const encRes = await encodeFileEngine({
      file: new Blob([]),
      filename: 'SecretVault',
      mimeType: 'application/zip',
      folderEntries: entries,
      outputFormat: 'encrypted',
      useXor: false,
      password: 'Folder-Passphrase-2026!',
      kdfProfile: 'argon2id-low-memory',
    });
    const encText = await encRes.blob.text();
    expect(encText).toContain('FILEBRIDGE/ENC/1');
    expect(encText).not.toContain('SecretVault');
    expect(encText).not.toContain('alpha.txt');
    expect(encText).not.toContain('binary.dat');
    expect(encText).not.toContain('Folder-Passphrase-2026!');

    // Wrong password rejected
    await expect(
      decodeTextEngine({ input: encRes.blob, password: 'WrongPassword!' }),
    ).rejects.toMatchObject({ code: 'DECRYPTION_FAILED' });

    // Correct password decrypts & extracts every nested file byte-for-byte
    const decRes = await decodeTextEngine({
      input: encRes.blob,
      password: 'Folder-Passphrase-2026!',
    });
    expect(decRes.integrityStatus).toBe('verified');
    expect(decRes.filename).toBe('SecretVault.zip');
    const decInsp = await inspectZipArchive(decRes.blob!);
    expect(decInsp.fileCount).toBe(2);
    expectBytesEqual(await extractZipEntry(decRes.blob!, decInsp.entries[0]!), fileA);
    expectBytesEqual(await extractZipEntry(decRes.blob!, decInsp.entries[1]!), fileB);
  });
});
