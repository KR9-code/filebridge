import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { Sha256Hasher, sha256Hex } from '../../src/core/sha256';

describe('SHA-256 (FIPS 180-4 incremental)', () => {
  it('matches known FIPS 180-4 test vectors', () => {
    const enc = new TextEncoder();
    expect(sha256Hex(new Uint8Array(0))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(sha256Hex(enc.encode('abc'))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(
      sha256Hex(
        enc.encode('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
      ),
    ).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
  });

  it('matches Node crypto across block boundary sizes (55, 56, 63, 64, 65, 119, 128)', () => {
    const sizes = [1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 1024, 65537];
    for (const size of sizes) {
      const data = new Uint8Array(size);
      for (let i = 0; i < size; i += 1) {
        data[i] = (i * 131 + 17) & 0xff;
      }
      const expected = createHash('sha256').update(data).digest('hex');
      expect(sha256Hex(data)).toBe(expected);
    }
  });

  it('produces identical hash for incremental chunk updates of arbitrary sizes', () => {
    const data = new Uint8Array(100_000);
    for (let i = 0; i < data.length; i += 1) {
      data[i] = (i * 37 + 91) & 0xff;
    }
    const expected = createHash('sha256').update(data).digest('hex');

    const hasher = new Sha256Hasher();
    const stepSizes = [1, 7, 64, 63, 129, 4096, 17, 10000];
    let offset = 0;
    let stepIdx = 0;
    while (offset < data.length) {
      const step = stepSizes[stepIdx % stepSizes.length]!;
      const end = Math.min(offset + step, data.length);
      hasher.update(data.subarray(offset, end));
      offset = end;
      stepIdx += 1;
    }

    expect(hasher.digestHex()).toBe(expected);
    // Repeated digest() calls are idempotent
    expect(hasher.digestHex()).toBe(expected);
  });

  it('matches the 1,000,000 "a" FIPS vector', () => {
    const hasher = new Sha256Hasher();
    const chunk = new Uint8Array(1000).fill(0x61); // 'a'
    for (let i = 0; i < 1000; i += 1) {
      hasher.update(chunk);
    }
    expect(hasher.digestHex()).toBe(
      'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
    );
  });
});
