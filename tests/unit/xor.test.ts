import { describe, expect, it } from 'vitest';
import { FileBridgeError } from '../../src/core/types';
import { encodeXorKey, xorTransform, xorTransformInPlace } from '../../src/core/xor';

describe('Repeating-key UTF-8 XOR transform', () => {
  it('encodes ASCII and Unicode keys deterministically via UTF-8', () => {
    const ascii = encodeXorKey('secret');
    expect(Array.from(ascii)).toEqual([115, 101, 99, 114, 101, 116]);

    const unicode = encodeXorKey('🔑-clé-日本語');
    expect(unicode.byteLength).toBeGreaterThan(10);
    expect(encodeXorKey('🔑-clé-日本語')).toEqual(unicode);
  });

  it('rejects empty keys', () => {
    expect(() => encodeXorKey('')).toThrow(FileBridgeError);
    try {
      encodeXorKey('');
    } catch (err) {
      expect(err).toBeInstanceOf(FileBridgeError);
      expect((err as FileBridgeError).code).toBe('XOR_KEY_EMPTY');
    }
  });

  it('is self-inverse for arbitrary binary bytes', () => {
    const key = encodeXorKey('my-key-🔑');
    const original = new Uint8Array(256);
    for (let i = 0; i < 256; i += 1) original[i] = i;

    const obfuscated = xorTransform(original, key);
    expect(obfuscated).not.toEqual(original);

    const restored = xorTransform(obfuscated, key);
    expect(restored).toEqual(original);
  });

  it('produces identical output when chunked with byteOffset', () => {
    const key = encodeXorKey('offset-test-key!');
    const original = new Uint8Array(500);
    for (let i = 0; i < original.length; i += 1) original[i] = (i * 29) & 0xff;

    const singlePass = xorTransform(original, key);

    const chunked = original.slice();
    const chunkSizes = [1, 3, 7, 13, 19, 64, 128];
    let offset = 0;
    let idx = 0;
    while (offset < chunked.length) {
      const size = chunkSizes[idx % chunkSizes.length]!;
      const end = Math.min(offset + size, chunked.length);
      xorTransformInPlace(chunked.subarray(offset, end), key, offset);
      offset = end;
      idx += 1;
    }

    expect(chunked).toEqual(singlePass);
  });
});
