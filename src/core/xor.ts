import { FileBridgeError } from './types';

const utf8Encoder = new TextEncoder();

/**
 * Converts a user-supplied XOR key into deterministic UTF-8 bytes.
 * Never trims whitespace so user keys are honored verbatim.
 *
 * NOTE: Repeating-key XOR is reversible obfuscation ONLY, not cryptographic encryption.
 */
export function encodeXorKey(key: string): Uint8Array {
  if (typeof key !== 'string' || key.length === 0) {
    throw new FileBridgeError(
      'XOR_KEY_EMPTY',
      'XOR key cannot be empty. Enter a key or disable XOR + Base64 mode.',
    );
  }
  const bytes = utf8Encoder.encode(key);
  if (bytes.byteLength === 0) {
    throw new FileBridgeError('XOR_KEY_EMPTY', 'XOR key cannot be empty.');
  }
  return bytes;
}

/**
 * Applies repeating-key XOR in place starting at the specified global byte offset.
 * Using `byteOffset` guarantees chunked streaming produces byte-identical output
 * to transforming the entire file in a single buffer.
 */
export function xorTransformInPlace(
  data: Uint8Array,
  keyBytes: Uint8Array,
  byteOffset = 0,
): Uint8Array {
  const keyLen = keyBytes.byteLength;
  if (keyLen === 0) {
    throw new FileBridgeError('XOR_KEY_EMPTY', 'XOR key cannot be empty.');
  }

  let k = byteOffset % keyLen;
  if (k < 0) k += keyLen;

  for (let i = 0; i < data.byteLength; i += 1) {
    data[i] = data[i]! ^ keyBytes[k]!;
    k += 1;
    if (k === keyLen) k = 0;
  }

  return data;
}

/**
 * Non-mutating wrapper returning a new transformed Uint8Array.
 */
export function xorTransform(
  data: Uint8Array,
  keyBytes: Uint8Array,
  byteOffset = 0,
): Uint8Array {
  const copy = data.slice();
  return xorTransformInPlace(copy, keyBytes, byteOffset);
}
