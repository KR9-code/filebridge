/**
 * Pure TypeScript FIPS 180-4 incremental SHA-256 implementation.
 * Zero DOM/WebCrypto dependency so it works identically in browsers,
 * Web Workers, non-HTTPS contexts, and Node/jsdom tests, while handling
 * arbitrary multi-hundred-MiB files via streaming chunk updates.
 */

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const HEX_CHARS = '0123456789abcdef';

export class Sha256Hasher {
  private readonly state = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  private readonly block = new Uint8Array(64);
  private readonly w = new Uint32Array(64);
  private blockLen = 0;
  private totalBytes = 0;
  private finalized = false;
  private cachedDigest: Uint8Array | null = null;

  public update(data: Uint8Array): this {
    if (this.finalized) {
      throw new Error('Cannot update Sha256Hasher after digest() has been called.');
    }

    const len = data.byteLength;
    if (len === 0) return this;

    this.totalBytes += len;
    let offset = 0;

    if (this.blockLen > 0) {
      const needed = 64 - this.blockLen;
      const toCopy = len < needed ? len : needed;
      this.block.set(data.subarray(0, toCopy), this.blockLen);
      this.blockLen += toCopy;
      offset += toCopy;

      if (this.blockLen === 64) {
        this.compress(this.block, 0);
        this.blockLen = 0;
      }
    }

    while (offset + 64 <= len) {
      this.compress(data, offset);
      offset += 64;
    }

    if (offset < len) {
      this.block.set(data.subarray(offset), 0);
      this.blockLen = len - offset;
    }

    return this;
  }

  public digest(): Uint8Array {
    if (this.cachedDigest) {
      return this.cachedDigest.slice();
    }

    this.finalized = true;

    // Pad message: append 0x80, then zeros until length % 64 === 56
    this.block[this.blockLen++] = 0x80;

    if (this.blockLen > 56) {
      this.block.fill(0, this.blockLen, 64);
      this.compress(this.block, 0);
      this.blockLen = 0;
    }

    this.block.fill(0, this.blockLen, 56);

    // 64-bit big-endian bit length (safe well beyond 512 MiB; up to ~2^50 bytes)
    const highBits = Math.floor(this.totalBytes / 0x20000000) >>> 0;
    const lowBits = (this.totalBytes << 3) >>> 0;

    this.block[56] = (highBits >>> 24) & 0xff;
    this.block[57] = (highBits >>> 16) & 0xff;
    this.block[58] = (highBits >>> 8) & 0xff;
    this.block[59] = highBits & 0xff;
    this.block[60] = (lowBits >>> 24) & 0xff;
    this.block[61] = (lowBits >>> 16) & 0xff;
    this.block[62] = (lowBits >>> 8) & 0xff;
    this.block[63] = lowBits & 0xff;

    this.compress(this.block, 0);

    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i += 1) {
      const val = this.state[i]!;
      const o = i * 4;
      out[o] = (val >>> 24) & 0xff;
      out[o + 1] = (val >>> 16) & 0xff;
      out[o + 2] = (val >>> 8) & 0xff;
      out[o + 3] = val & 0xff;
    }

    this.cachedDigest = out;
    return out.slice();
  }

  public digestHex(): string {
    const bytes = this.digest();
    let hex = '';
    for (let i = 0; i < 32; i += 1) {
      const b = bytes[i]!;
      hex += HEX_CHARS[b >>> 4]! + HEX_CHARS[b & 0x0f]!;
    }
    return hex;
  }

  private compress(buf: Uint8Array, offset: number): void {
    const w = this.w;

    for (let i = 0; i < 16; i += 1) {
      const idx = offset + i * 4;
      w[i] =
        ((buf[idx]! << 24) |
          (buf[idx + 1]! << 16) |
          (buf[idx + 2]! << 8) |
          buf[idx + 3]!) >>>
        0;
    }

    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15]!;
      const w2 = w[i - 2]!;
      const s0 =
        (((w15 >>> 7) | (w15 << 25)) ^
          ((w15 >>> 18) | (w15 << 14)) ^
          (w15 >>> 3)) >>>
        0;
      const s1 =
        (((w2 >>> 17) | (w2 << 15)) ^
          ((w2 >>> 19) | (w2 << 13)) ^
          (w2 >>> 10)) >>>
        0;
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = this.state[0]!;
    let b = this.state[1]!;
    let c = this.state[2]!;
    let d = this.state[3]!;
    let e = this.state[4]!;
    let f = this.state[5]!;
    let g = this.state[6]!;
    let h = this.state[7]!;

    for (let i = 0; i < 64; i += 1) {
      const S1 =
        (((e >>> 6) | (e << 26)) ^
          ((e >>> 11) | (e << 21)) ^
          ((e >>> 25) | (e << 7))) >>>
        0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + K[i]! + w[i]!) >>> 0;
      const S0 =
        (((a >>> 2) | (a << 30)) ^
          ((a >>> 13) | (a << 19)) ^
          ((a >>> 22) | (a << 10))) >>>
        0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    this.state[0] = (this.state[0]! + a) >>> 0;
    this.state[1] = (this.state[1]! + b) >>> 0;
    this.state[2] = (this.state[2]! + c) >>> 0;
    this.state[3] = (this.state[3]! + d) >>> 0;
    this.state[4] = (this.state[4]! + e) >>> 0;
    this.state[5] = (this.state[5]! + f) >>> 0;
    this.state[6] = (this.state[6]! + g) >>> 0;
    this.state[7] = (this.state[7]! + h) >>> 0;
  }
}

export function sha256Hex(data: Uint8Array): string {
  return new Sha256Hasher().update(data).digestHex();
}
