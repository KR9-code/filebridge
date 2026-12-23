import { describe, expect, it } from 'vitest';
import { Base64StreamDecoder, decodeBase64, encodeBase64 } from '../../src/core/base64';
import { FileBridgeError } from '../../src/core/types';

describe('Base64 & Base64URL codec', () => {
  it('round-trips all 256 byte values with standard Base64 and Base64URL', () => {
    const allBytes = new Uint8Array(256);
    for (let i = 0; i < 256; i += 1) allBytes[i] = i;

    const std = encodeBase64(allBytes);
    expect(decodeBase64(std).bytes).toEqual(allBytes);

    const url = encodeBase64(allBytes, { urlSafe: true, pad: false });
    expect(url).not.toMatch(/[+/=]/);
    expect(decodeBase64(url).bytes).toEqual(allBytes);

    const urlPadded = encodeBase64(allBytes, { urlSafe: true, pad: true });
    expect(decodeBase64(urlPadded).bytes).toEqual(allBytes);
  });

  it('round-trips lengths 0..64 accurately including padding edge cases', () => {
    for (let len = 1; len <= 64; len += 1) {
      const data = new Uint8Array(len);
      for (let i = 0; i < len; i += 1) data[i] = (i * 53 + len) & 0xff;
      const encoded = encodeBase64(data);
      expect(encoded.length % 4).toBe(0);
      expect(decodeBase64(encoded).bytes).toEqual(data);
    }
    expect(encodeBase64(new Uint8Array(0))).toBe('');
    expect(decodeBase64('', { allowEmpty: true }).bytes).toEqual(new Uint8Array(0));
  });

  it('ignores whitespace and line breaks (LF, CRLF, spaces, tabs)', () => {
    const sample = new Uint8Array(120);
    for (let i = 0; i < sample.length; i += 1) sample[i] = i * 2;
    const wrapped = encodeBase64(sample, { lineWrap: 76 }).replace(/\n/g, '\r\n');
    expect(decodeBase64(`  \t\n${wrapped}\r\n  `).bytes).toEqual(sample);
  });

  it('decodes valid Base64 Data URIs and extracts MIME type', () => {
    const bytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);
    const uri = `data:application/pdf;base64,${encodeBase64(bytes)}`;
    const res = decodeBase64(uri);
    expect(res.isDataUri).toBe(true);
    expect(res.mimeType).toBe('application/pdf');
    expect(res.bytes).toEqual(bytes);
  });

  it('rejects non-Base64 Data URIs', () => {
    expect(() => decodeBase64('data:text/plain;charset=utf-8,Hello%20World')).toThrow(FileBridgeError);
    try {
      decodeBase64('data:text/plain,hello');
    } catch (err) {
      expect((err as FileBridgeError).code).toBe('UNSUPPORTED_DATA_URI');
    }
  });

  it('strictly rejects invalid characters, bad padding, mixed alphabets, and non-zero unused bits', () => {
    const badInputs: Array<{ input: string; expectedCode: string }> = [
      { input: '!!!invalid!!!', expectedCode: 'INVALID_BASE64' },
      { input: 'SGVsbG8=!', expectedCode: 'INVALID_BASE64' },
      { input: 'éééé', expectedCode: 'INVALID_BASE64' },
      { input: 'ab+cd-ef', expectedCode: 'INVALID_BASE64' },
      { input: 'A', expectedCode: 'INVALID_PADDING' },
      { input: '====', expectedCode: 'INVALID_PADDING' },
      { input: 'AA===', expectedCode: 'INVALID_PADDING' },
      { input: 'SGVs=bG8=', expectedCode: 'INVALID_PADDING' },
      { input: 'SGVsbG8==', expectedCode: 'INVALID_PADDING' },
      { input: 'AB==', expectedCode: 'INVALID_PADDING' }, // non-zero unused 4 bits
      { input: 'AAB=', expectedCode: 'INVALID_PADDING' }, // non-zero unused 2 bits
      { input: '+++++', expectedCode: 'INVALID_PADDING' },
      { input: 'ab+cdef', expectedCode: 'INVALID_PADDING' }, // unpadded standard (+/)
    ];

    for (const { input, expectedCode } of badInputs) {
      let caught: FileBridgeError | null = null;
      try {
        decodeBase64(input);
      } catch (err) {
        caught = err as FileBridgeError;
      }
      expect(caught, `Expected error for input "${input}"`).toBeInstanceOf(FileBridgeError);
      expect(caught?.code, `Wrong code for "${input}"`).toBe(expectedCode);
    }
  });

  it('streams chunks of any size (1, 2, 3, 5, 7 bytes) identically', () => {
    const original = new Uint8Array(1024);
    for (let i = 0; i < original.length; i += 1) original[i] = (i * 97 + 11) & 0xff;
    const encoded = new TextEncoder().encode(encodeBase64(original, { lineWrap: 76 }));

    for (const chunkSize of [1, 2, 3, 5, 7, 19]) {
      const decoder = new Base64StreamDecoder();
      const parts: Uint8Array[] = [];
      for (let i = 0; i < encoded.length; i += chunkSize) {
        const piece = decoder.pushBytes(encoded.subarray(i, i + chunkSize));
        if (piece.length > 0) parts.push(piece);
      }
      const tail = decoder.finish();
      if (tail.length > 0) parts.push(tail);

      const totalLen = parts.reduce((sum, p) => sum + p.length, 0);
      const out = new Uint8Array(totalLen);
      let off = 0;
      for (const p of parts) {
        out.set(p, off);
        off += p.length;
      }
      expect(out).toEqual(original);
    }
  });
});
