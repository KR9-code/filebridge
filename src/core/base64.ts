import { FileBridgeError } from './types';

const STD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const STD_CODES = new Uint8Array(64);
const URL_CODES = new Uint8Array(64);
for (let i = 0; i < 64; i += 1) {
  STD_CODES[i] = STD_ALPHABET.charCodeAt(i);
  URL_CODES[i] = URL_ALPHABET.charCodeAt(i);
}

// -1 = invalid, -2 = ASCII whitespace, -3 = padding '=', 0..63 = Base64 sextet value
const DECODE_TABLE = new Int8Array(256).fill(-1);
for (let i = 0; i < 64; i += 1) {
  DECODE_TABLE[STD_ALPHABET.charCodeAt(i)] = i;
}
DECODE_TABLE[45] = 62; // '-' (Base64URL)
DECODE_TABLE[95] = 63; // '_' (Base64URL)
DECODE_TABLE[61] = -3; // '='
DECODE_TABLE[32] = -2; // ' '
DECODE_TABLE[9] = -2; // '\t'
DECODE_TABLE[10] = -2; // '\n'
DECODE_TABLE[13] = -2; // '\r'

const ASCII_DECODER = new TextDecoder('ascii');
const ASCII_ENCODER = new TextEncoder();

export interface Base64EncodeOptions {
  urlSafe?: boolean;
  pad?: boolean;
  lineWrap?: number;
}

/**
 * Encodes arbitrary binary bytes directly into ASCII Base64 bytes.
 * Never touches `btoa` or UTF-8 conversion of binary payloads, so all
 * byte values 0x00..0xFF are preserved identically.
 */
export function encodeBase64ToBytes(
  bytes: Uint8Array,
  options: Base64EncodeOptions = {},
): Uint8Array {
  const { urlSafe = false, pad = !urlSafe, lineWrap = 0 } = options;
  const len = bytes.byteLength;
  if (len === 0) return new Uint8Array(0);

  const table = urlSafe ? URL_CODES : STD_CODES;
  const fullTriplets = Math.floor(len / 3);
  const rem = len % 3;

  let rawCharLen = fullTriplets * 4;
  if (rem === 1) {
    rawCharLen += pad ? 4 : 2;
  } else if (rem === 2) {
    rawCharLen += pad ? 4 : 3;
  }

  const lineBreaks = lineWrap > 0 ? Math.floor((rawCharLen - 1) / lineWrap) : 0;
  const out = new Uint8Array(rawCharLen + lineBreaks);

  let outIdx = 0;
  let col = 0;

  const writeByte = (code: number): void => {
    if (lineWrap > 0 && col === lineWrap) {
      out[outIdx++] = 10; // '\n'
      col = 0;
    }
    out[outIdx++] = code;
    col += 1;
  };

  let inIdx = 0;
  for (let i = 0; i < fullTriplets; i += 1) {
    const n = (bytes[inIdx]! << 16) | (bytes[inIdx + 1]! << 8) | bytes[inIdx + 2]!;
    inIdx += 3;
    writeByte(table[(n >>> 18) & 63]!);
    writeByte(table[(n >>> 12) & 63]!);
    writeByte(table[(n >>> 6) & 63]!);
    writeByte(table[n & 63]!);
  }

  if (rem === 1) {
    const n = bytes[inIdx]! << 16;
    writeByte(table[(n >>> 18) & 63]!);
    writeByte(table[(n >>> 12) & 63]!);
    if (pad) {
      writeByte(61); // '='
      writeByte(61); // '='
    }
  } else if (rem === 2) {
    const n = (bytes[inIdx]! << 16) | (bytes[inIdx + 1]! << 8);
    writeByte(table[(n >>> 18) & 63]!);
    writeByte(table[(n >>> 12) & 63]!);
    writeByte(table[(n >>> 6) & 63]!);
    if (pad) {
      writeByte(61); // '='
    }
  }

  return out;
}

export function encodeBase64(bytes: Uint8Array, options: Base64EncodeOptions = {}): string {
  const encoded = encodeBase64ToBytes(bytes, options);
  return ASCII_DECODER.decode(encoded);
}

/**
 * Streaming binary-safe standard Base64 encoder.
 * Buffers 0..2 carry bytes across pushBytes() calls so arbitrarily framed
 * encrypted chunks encode cleanly with exact 76-char line wrapping and zero
 * mid-stream '=' padding.
 */
export class Base64StreamEncoder {
  private readonly lineWrap: number;
  private readonly table: Uint8Array;
  private readonly pad: boolean;
  private carry = new Uint8Array(2);
  private carryLen = 0;
  private col = 0;
  private finished = false;

  constructor(options: Base64EncodeOptions = {}) {
    const { urlSafe = false, pad = !urlSafe, lineWrap = 76 } = options;
    this.lineWrap = lineWrap;
    this.table = urlSafe ? URL_CODES : STD_CODES;
    this.pad = pad;
  }

  public pushBytes(chunk: Uint8Array): Uint8Array {
    if (this.finished) {
      throw new Error('Cannot push bytes after Base64StreamEncoder.finish().');
    }
    if (chunk.byteLength === 0) return new Uint8Array(0);

    const totalLen = this.carryLen + chunk.byteLength;
    const fullTriplets = Math.floor(totalLen / 3);
    const newCarryLen = totalLen % 3;

    if (fullTriplets === 0) {
      this.carry.set(chunk, this.carryLen);
      this.carryLen = newCarryLen;
      return new Uint8Array(0);
    }

    const rawCharLen = fullTriplets * 4;
    const lineBreaks =
      this.lineWrap > 0
        ? Math.floor((this.col + rawCharLen - 1) / this.lineWrap)
        : 0;
    const out = new Uint8Array(rawCharLen + lineBreaks);
    let outIdx = 0;

    const writeByte = (code: number): void => {
      if (this.lineWrap > 0 && this.col === this.lineWrap) {
        out[outIdx++] = 10; // '\n'
        this.col = 0;
      }
      out[outIdx++] = code;
      this.col += 1;
    };

    const byteAt = (idx: number): number =>
      idx < this.carryLen ? this.carry[idx]! : chunk[idx - this.carryLen]!;

    const consumeEnd = fullTriplets * 3;
    for (let i = 0; i < consumeEnd; i += 3) {
      const n = (byteAt(i) << 16) | (byteAt(i + 1) << 8) | byteAt(i + 2);
      writeByte(this.table[(n >>> 18) & 63]!);
      writeByte(this.table[(n >>> 12) & 63]!);
      writeByte(this.table[(n >>> 6) & 63]!);
      writeByte(this.table[n & 63]!);
    }

    for (let j = 0; j < newCarryLen; j += 1) {
      this.carry[j] = byteAt(consumeEnd + j);
    }
    this.carryLen = newCarryLen;

    return outIdx === out.byteLength ? out : out.subarray(0, outIdx);
  }

  public finish(): Uint8Array {
    if (this.finished) return new Uint8Array(0);
    this.finished = true;

    if (this.carryLen === 0) return new Uint8Array(0);

    const out = new Uint8Array(5); // up to 1 newline + 4 padded chars
    let outIdx = 0;
    const writeByte = (code: number): void => {
      if (this.lineWrap > 0 && this.col === this.lineWrap) {
        out[outIdx++] = 10; // '\n'
        this.col = 0;
      }
      out[outIdx++] = code;
      this.col += 1;
    };

    if (this.carryLen === 1) {
      const n = this.carry[0]! << 16;
      writeByte(this.table[(n >>> 18) & 63]!);
      writeByte(this.table[(n >>> 12) & 63]!);
      if (this.pad) {
        writeByte(61);
        writeByte(61);
      }
    } else {
      const n = (this.carry[0]! << 16) | (this.carry[1]! << 8);
      writeByte(this.table[(n >>> 18) & 63]!);
      writeByte(this.table[(n >>> 12) & 63]!);
      writeByte(this.table[(n >>> 6) & 63]!);
      if (this.pad) {
        writeByte(61);
      }
    }

    this.carry.fill(0);
    this.carryLen = 0;
    return out.subarray(0, outIdx);
  }
}

export interface DataUriPrefixInfo {
  isDataUri: boolean;
  isBase64: boolean;
  mimeType: string;
  /** Offset in characters (and ASCII bytes, since prefix must be ASCII/checked carefully) */
  payloadCharOffset: number;
}

/**
 * Safely inspects the beginning of text for a Data URI prefix without running
 * backtracking regexes over multi-megabyte inputs.
 */
export function parseDataUriPrefix(headText: string): DataUriPrefixInfo | null {
  const trimmedStart = headText.match(/^\s*/)?.[0].length ?? 0;
  const slice = headText.slice(trimmedStart, trimmedStart + 512);
  if (!/^data:/i.test(slice)) {
    return null;
  }

  const commaIdx = slice.indexOf(',');
  if (commaIdx === -1) {
    return {
      isDataUri: true,
      isBase64: false,
      mimeType: '',
      payloadCharOffset: trimmedStart,
    };
  }

  const meta = slice.slice(5, commaIdx);
  const parts = meta.split(';').map((p) => p.trim());
  const lastPart = parts[parts.length - 1] ?? '';
  const isBase64 = lastPart.toLowerCase() === 'base64';

  let mimeType = 'text/plain';
  if (parts.length > 0 && parts[0] && parts[0].toLowerCase() !== 'base64') {
    mimeType = parts[0];
  } else if (isBase64 && parts.length === 1) {
    mimeType = 'application/octet-stream';
  }

  return {
    isDataUri: true,
    isBase64,
    mimeType,
    payloadCharOffset: trimmedStart + commaIdx + 1,
  };
}

/**
 * Streaming strict Base64 / Base64URL decoder.
 * - Ignores ASCII whitespace (space, tab, LF, CR).
 * - Supports standard (+, /) and Base64URL (-, _), rejecting mixed alphabets.
 * - Strictly validates padding and non-zero trailing unused bits.
 */
export class Base64StreamDecoder {
  private alphabet: 'unknown' | 'standard' | 'url' = 'unknown';
  private q0 = 0;
  private q1 = 0;
  private q2 = 0;
  private q3 = 0;
  private qLen = 0; // 0..3 buffered characters in current 4-char quantum
  private padSeen = false;
  private padCount = 0;
  private totalNonWsChars = 0;
  private finished = false;

  public pushBytes(bytes: Uint8Array): Uint8Array {
    if (this.finished) {
      throw new FileBridgeError('INVALID_BASE64', 'Cannot push more data after finish().');
    }

    const len = bytes.byteLength;
    if (len === 0) return new Uint8Array(0);

    // Upper bound on decoded output bytes from this chunk
    const maxOut = Math.floor(((len + this.qLen) * 3) / 4) + 3;
    const out = new Uint8Array(maxOut);
    let outIdx = 0;

    for (let i = 0; i < len; i += 1) {
      const code = bytes[i]!;
      const val = DECODE_TABLE[code]!;

      if (val === -2) {
        // ASCII whitespace
        continue;
      }

      if (val === -1) {
        const display =
          code >= 0x20 && code <= 0x7e
            ? `'${String.fromCharCode(code)}'`
            : `byte 0x${code.toString(16).toUpperCase().padStart(2, '0')}`;
        throw new FileBridgeError(
          'INVALID_BASE64',
          `Invalid Base64 character ${display} encountered near payload character ${this.totalNonWsChars + 1}.`,
        );
      }

      if (val === -3) {
        // Padding '='
        if (this.qLen === 0 || this.qLen === 1) {
          throw new FileBridgeError(
            'INVALID_PADDING',
            `Invalid Base64 padding '=' at unexpected position ${this.totalNonWsChars + 1}.`,
          );
        }
        this.padSeen = true;
        this.padCount += 1;
        if (this.padCount > 2) {
          throw new FileBridgeError(
            'INVALID_PADDING',
            'Invalid Base64 padding: more than two "=" characters found.',
          );
        }
        if (this.qLen === 2) {
          this.q2 = -3;
          this.qLen = 3;
        } else {
          this.q3 = -3;
          this.qLen = 4;
          outIdx = this.flushQuantum(out, outIdx);
        }
        this.totalNonWsChars += 1;
        continue;
      }

      // Data character after padding is strictly forbidden
      if (this.padSeen) {
        throw new FileBridgeError(
          'INVALID_PADDING',
          'Invalid Base64 padding: unexpected data character after "=" padding.',
        );
      }

      // Detect and reject mixed standard (+, /) and URL-safe (-, _) alphabets
      if (code === 43 || code === 47) {
        if (this.alphabet === 'url') {
          throw new FileBridgeError(
            'INVALID_BASE64',
            'Mixed Base64 and Base64URL alphabets detected in the same payload.',
          );
        }
        this.alphabet = 'standard';
      } else if (code === 45 || code === 95) {
        if (this.alphabet === 'standard') {
          throw new FileBridgeError(
            'INVALID_BASE64',
            'Mixed Base64 and Base64URL alphabets detected in the same payload.',
          );
        }
        this.alphabet = 'url';
      }

      this.totalNonWsChars += 1;

      if (this.qLen === 0) {
        this.q0 = val;
        this.qLen = 1;
      } else if (this.qLen === 1) {
        this.q1 = val;
        this.qLen = 2;
      } else if (this.qLen === 2) {
        this.q2 = val;
        this.qLen = 3;
      } else {
        this.q3 = val;
        this.qLen = 4;
        outIdx = this.flushQuantum(out, outIdx);
      }
    }

    return outIdx === maxOut ? out : out.slice(0, outIdx);
  }

  public pushString(text: string): Uint8Array {
    // Reject non-ASCII characters directly without silently substituting bytes
    for (let i = 0; i < text.length; i += 1) {
      const code = text.charCodeAt(i);
      if (code > 127) {
        const ch = text[i] ?? '';
        throw new FileBridgeError(
          'INVALID_BASE64',
          `Invalid non-ASCII character '${ch}' (U+${code.toString(16).toUpperCase().padStart(4, '0')}) found in Base64 payload.`,
        );
      }
    }
    return this.pushBytes(ASCII_ENCODER.encode(text));
  }

  public finish(options: { allowEmpty?: boolean } = {}): Uint8Array {
    if (this.finished) {
      return new Uint8Array(0);
    }
    this.finished = true;

    const { allowEmpty = false } = options;

    if (this.totalNonWsChars === 0) {
      if (allowEmpty) return new Uint8Array(0);
      throw new FileBridgeError('EMPTY_INPUT', 'Input contains no Base64 data to decode.');
    }

    if (this.qLen === 0) {
      return new Uint8Array(0);
    }

    if (this.qLen === 1) {
      throw new FileBridgeError(
        'INVALID_PADDING',
        'Invalid Base64 length: truncated final quantum (length mod 4 equals 1).',
      );
    }

    // If '=' was seen, the final quantum MUST have completed to 4 characters
    if (this.padSeen) {
      throw new FileBridgeError(
        'INVALID_PADDING',
        'Invalid Base64 padding: incomplete padded final block.',
      );
    }

    // Allow unpadded Base64URL (or ambiguous unpadded text without +/), reject unpadded standard (+/)
    if (this.alphabet === 'standard') {
      throw new FileBridgeError(
        'INVALID_PADDING',
        'Invalid Base64 padding: standard Base64 input must be padded to a multiple of 4 characters.',
      );
    }

    if (this.qLen === 2) {
      const n = (this.q0 << 18) | (this.q1 << 12);
      return new Uint8Array([(n >>> 16) & 0xff]);
    }

    // this.qLen === 3
    const n = (this.q0 << 18) | (this.q1 << 12) | (this.q2 << 6);
    return new Uint8Array([(n >>> 16) & 0xff, (n >>> 8) & 0xff]);
  }

  private flushQuantum(out: Uint8Array, outIdx: number): number {
    this.qLen = 0;

    if (this.q2 === -3 && this.q3 === -3) {
      // 'XX==' -> 1 byte, check 4 trailing padding bits are zero
      if ((this.q1 & 0x0f) !== 0) {
        throw new FileBridgeError(
          'INVALID_PADDING',
          'Invalid Base64 padding: non-zero unused bits before "==" padding.',
        );
      }
      const n = (this.q0 << 18) | (this.q1 << 12);
      out[outIdx++] = (n >>> 16) & 0xff;
      return outIdx;
    }

    if (this.q3 === -3) {
      // 'XXX=' -> 2 bytes, check 2 trailing padding bits are zero
      if ((this.q2 & 0x03) !== 0) {
        throw new FileBridgeError(
          'INVALID_PADDING',
          'Invalid Base64 padding: non-zero unused bits before "=" padding.',
        );
      }
      const n = (this.q0 << 18) | (this.q1 << 12) | (this.q2 << 6);
      out[outIdx++] = (n >>> 16) & 0xff;
      out[outIdx++] = (n >>> 8) & 0xff;
      return outIdx;
    }

    // Full 4 data chars -> 3 bytes
    const n = (this.q0 << 18) | (this.q1 << 12) | (this.q2 << 6) | this.q3;
    out[outIdx++] = (n >>> 16) & 0xff;
    out[outIdx++] = (n >>> 8) & 0xff;
    out[outIdx++] = n & 0xff;
    return outIdx;
  }
}

export interface DecodeBase64Options {
  allowEmpty?: boolean;
  acceptDataUri?: boolean;
}

export function decodeBase64(
  input: string,
  options: DecodeBase64Options = {},
): { bytes: Uint8Array; mimeType?: string; isDataUri: boolean } {
  const { allowEmpty = false, acceptDataUri = true } = options;

  let payload = input;
  let mimeType: string | undefined;
  let isDataUri = false;

  if (acceptDataUri) {
    const prefix = parseDataUriPrefix(input);
    if (prefix) {
      if (!prefix.isBase64) {
        throw new FileBridgeError(
          'UNSUPPORTED_DATA_URI',
          'Data URI does not specify ";base64,". Only Base64-encoded Data URIs are supported.',
        );
      }
      isDataUri = true;
      mimeType = prefix.mimeType;
      payload = input.slice(prefix.payloadCharOffset);
    }
  }

  const decoder = new Base64StreamDecoder();
  const part1 = decoder.pushString(payload);
  const part2 = decoder.finish({ allowEmpty: allowEmpty || isDataUri });

  if (part2.byteLength === 0) {
    return { bytes: part1, mimeType, isDataUri };
  }
  if (part1.byteLength === 0) {
    return { bytes: part2, mimeType, isDataUri };
  }

  const combined = new Uint8Array(part1.byteLength + part2.byteLength);
  combined.set(part1, 0);
  combined.set(part2, part1.byteLength);
  return { bytes: combined, mimeType, isDataUri };
}
