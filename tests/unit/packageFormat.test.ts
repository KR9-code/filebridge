import { describe, expect, it } from 'vitest';
import { encodeBase64 } from '../../src/core/base64';
import {
  PACKAGE_BEGIN,
  PACKAGE_END,
  PAYLOAD_BEGIN,
  PAYLOAD_END,
  buildPackageFooter,
  buildPackageHeader,
  parsePackageHeader,
  validatePackageFooter,
} from '../../src/core/packageFormat';
import { FileBridgeError, XOR_ALGORITHM_ID } from '../../src/core/types';

const VALID_HASH = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';

describe('FILEBRIDGE/1 package format', () => {
  it('builds and parses standard and XOR metadata headers round-trip', () => {
    const header = buildPackageHeader({
      format: 'filebridge',
      version: 1,
      filename: 'report_2026_日本語.pdf',
      mimeType: 'application/pdf',
      size: 12345,
      encoding: 'xor+base64',
      sha256: VALID_HASH,
      xor: { algorithm: XOR_ALGORITHM_ID },
    });

    expect(header).toContain(PACKAGE_BEGIN);
    expect(header).toContain('FILEBRIDGE/1');
    expect(header).toContain(PAYLOAD_BEGIN);

    const parsed = parsePackageHeader(header + 'YWJj\n' + PAYLOAD_END + '\n' + PACKAGE_END);
    expect(parsed.metadata.version).toBe(1);
    expect(parsed.metadata.filename).toBe('report_2026_日本語.pdf');
    expect(parsed.metadata.mimeType).toBe('application/pdf');
    expect(parsed.metadata.size).toBe(12345);
    expect(parsed.metadata.encoding).toBe('xor+base64');
    expect(parsed.metadata.xor?.algorithm).toBe(XOR_ALGORITHM_ID);
    expect(parsed.metadata.sha256).toBe(VALID_HASH);
  });

  it('rejects unsupported package versions clearly', () => {
    const v2 = [
      PACKAGE_BEGIN,
      'FILEBRIDGE/2',
      'Meta: eyJmb3JtYXQiOiJmaWxlYnJpZGdlIn0',
      PAYLOAD_BEGIN,
      'YWJj',
      PAYLOAD_END,
      PACKAGE_END,
    ].join('\n');

    expect(() => parsePackageHeader(v2)).toThrow(FileBridgeError);
    try {
      parsePackageHeader(v2);
    } catch (err) {
      expect((err as FileBridgeError).code).toBe('UNSUPPORTED_PACKAGE_VERSION');
    }
  });

  it('rejects corrupted Base64URL metadata, bad JSON, missing fields, and invalid SHA-256', () => {
    const badMetaHeader = [
      PACKAGE_BEGIN,
      'FILEBRIDGE/1',
      'Meta: !!!not-base64!!!',
      PAYLOAD_BEGIN,
      'YWJj',
    ].join('\n');

    expect(() => parsePackageHeader(badMetaHeader)).toThrow(FileBridgeError);

    const missingHashMeta = encodeBase64(
      new TextEncoder().encode(
        JSON.stringify({
          format: 'filebridge',
          version: 1,
          filename: 'a.bin',
          mimeType: 'application/octet-stream',
          size: 3,
          encoding: 'base64',
          sha256: 'not-a-hash',
        }),
      ),
      { urlSafe: true, pad: false },
    );

    const badHashPkg = [
      PACKAGE_BEGIN,
      'FILEBRIDGE/1',
      `Meta: ${missingHashMeta}`,
      PAYLOAD_BEGIN,
      'YWJj',
    ].join('\n');

    try {
      parsePackageHeader(badHashPkg);
      expect.unreachable('Should have thrown');
    } catch (err) {
      expect((err as FileBridgeError).code).toBe('CORRUPTED_METADATA');
    }
  });

  it('validates closing footer and rejects truncated packages', () => {
    const footer = buildPackageFooter(true);
    expect(() => validatePackageFooter(footer)).not.toThrow();
    expect(() => validatePackageFooter('YWJj')).toThrow(FileBridgeError);
    expect(() => validatePackageFooter(`${PAYLOAD_END}\n`)).toThrow(FileBridgeError);
  });
});
