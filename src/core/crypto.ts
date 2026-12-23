import { argon2id } from 'hash-wasm';
import {
  ENCRYPTED_PACKAGE_IDENTIFIER,
  FileBridgeError,
  GCM_NONCE_BYTES,
  GCM_NONCE_PREFIX_BYTES,
  GCM_TAG_BITS,
  type Argon2idParams,
  type KdfAlgorithm,
  type KdfProfileId,
  type Pbkdf2Params,
} from './types';

export interface KdfProfileDefinition {
  id: KdfProfileId;
  kdf: KdfAlgorithm;
  label: string;
  description: string;
  params: Argon2idParams | Pbkdf2Params;
}

/**
 * Documented KDF profiles aligned with OWASP Password Storage Cheat Sheet
 * and RFC 9106 recommendations:
 * - argon2id-standard: 64 MiB, t=3, p=1 (default; exceeds OWASP minimums & balances desktop speed)
 * - argon2id-low-memory: 19 MiB, t=2, p=1 (OWASP baseline for mobile / low-RAM browsers)
 * - argon2id-high: 128 MiB, t=3, p=1 (stronger memory hardness for high-RAM desktops)
 * - pbkdf2-compat: 600,000 iterations HMAC-SHA-256 (OWASP 2023+ compatibility fallback)
 */
export const KDF_PROFILES: Record<KdfProfileId, KdfProfileDefinition> = {
  'argon2id-standard': {
    id: 'argon2id-standard',
    kdf: 'argon2id',
    label: 'Argon2id — Standard (64 MiB, 3 passes)',
    description: 'Recommended default. Memory-hard protection aligned with RFC 9106 & OWASP.',
    params: {
      memoryKiB: 65_536,
      iterations: 3,
      parallelism: 1,
      hashLength: 32,
    },
  },
  'argon2id-low-memory': {
    id: 'argon2id-low-memory',
    kdf: 'argon2id',
    label: 'Argon2id — Low Memory (19 MiB, 2 passes)',
    description: 'OWASP minimum Argon2id baseline for older phones or memory-constrained browsers.',
    params: {
      memoryKiB: 19_456,
      iterations: 2,
      parallelism: 1,
      hashLength: 32,
    },
  },
  'argon2id-high': {
    id: 'argon2id-high',
    kdf: 'argon2id',
    label: 'Argon2id — High (128 MiB, 3 passes)',
    description: 'Maximum memory hardness for desktop devices with plenty of RAM.',
    params: {
      memoryKiB: 131_072,
      iterations: 3,
      parallelism: 1,
      hashLength: 32,
    },
  },
  'pbkdf2-compat': {
    id: 'pbkdf2-compat',
    kdf: 'pbkdf2-sha256',
    label: 'PBKDF2-HMAC-SHA256 (600,000 iterations)',
    description: 'Compatibility fallback using native Web Crypto only (when WASM is unavailable).',
    params: {
      iterations: 600_000,
      hash: 'SHA-256',
      keyLength: 32,
    },
  },
};

export const DEFAULT_KDF_PROFILE: KdfProfileId = 'argon2id-standard';

// Strict anti-downgrade & anti-DoS bounds enforced during BOTH encryption and decryption.
// Argon2id enforces a combined work-product budget (memoryKiB * iterations) matching
// the OWASP minimum curve (7 MiB*5 = 35 MiB-passes, 19 MiB*2 = 38 MiB-passes, 46 MiB*1)
// while capping total work at 512 MiB-passes to prevent browser-tab DoS.
export const ARGON2ID_BOUNDS = {
  minMemoryKiB: 7_168, // OWASP lowest table bound (7 MiB)
  maxMemoryKiB: 262_144, // 256 MiB browser safety cap
  minIterations: 1,
  maxIterations: 20,
  minParallelism: 1,
  maxParallelism: 4,
  minWorkProduct: 35_840, // 35 MiB-passes (matches OWASP minimum table)
  maxWorkProduct: 524_288, // 512 MiB-passes (e.g. 128 MiB*4 or 256 MiB*2)
} as const;

export const PBKDF2_BOUNDS = {
  minIterations: 200_000, // Minimum accepted for decrypting imported packages
  minEncodeIterations: 600_000, // OWASP 2023+ minimum enforced for new encryptions
  maxIterations: 2_000_000, // Anti-DoS CPU ceiling
} as const;

const UTF8_ENCODER = new TextEncoder();
const AAD_DOMAIN_TAG = UTF8_ENCODER.encode(`${ENCRYPTED_PACKAGE_IDENTIFIER}\0`);

/**
 * Provides an ArrayBuffer view suitable for Web Crypto BufferSource parameters.
 * If a temporary copy had to be allocated (e.g., for a subarray view), it is
 * zeroed immediately inside `finally` so sensitive key/password bytes never linger.
 */
async function withZeroedBuffer<T>(
  view: Uint8Array,
  fn: (buf: ArrayBuffer) => Promise<T>,
): Promise<T> {
  if (
    view.buffer instanceof ArrayBuffer &&
    view.byteOffset === 0 &&
    view.byteLength === view.buffer.byteLength
  ) {
    return fn(view.buffer);
  }
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  try {
    return await fn(copy.buffer);
  } finally {
    copy.fill(0);
  }
}

export function assertWebCryptoAvailable(): SubtleCrypto {
  if (
    typeof globalThis.crypto === 'undefined' ||
    typeof globalThis.crypto.getRandomValues !== 'function' ||
    typeof globalThis.crypto.subtle === 'undefined'
  ) {
    throw new FileBridgeError(
      'CRYPTO_UNAVAILABLE',
      'Web Crypto API is unavailable in this browser context. Encrypted mode requires a modern browser on HTTPS or localhost.',
    );
  }
  return globalThis.crypto.subtle;
}

export function isWebAssemblyAvailable(): boolean {
  return typeof WebAssembly === 'object' && typeof WebAssembly.instantiate === 'function';
}

export function generateRandomBytes(length: number): Uint8Array {
  assertWebCryptoAvailable();
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function formatKdfSummary(
  kdf: KdfAlgorithm,
  params: Argon2idParams | Pbkdf2Params,
): string {
  if (kdf === 'argon2id') {
    const p = params as Argon2idParams;
    const mib = Math.round(p.memoryKiB / 1024);
    return `Argon2id (${mib} MiB, t=${p.iterations}, p=${p.parallelism})`;
  }
  const p = params as Pbkdf2Params;
  return `PBKDF2-HMAC-SHA256 (${p.iterations.toLocaleString('en-US')} iterations)`;
}

export function validateKdfParams(
  kdf: KdfAlgorithm,
  rawParams: unknown,
): Argon2idParams | Pbkdf2Params {
  if (!rawParams || typeof rawParams !== 'object' || Array.isArray(rawParams)) {
    throw new FileBridgeError('INVALID_KDF_PARAMS', 'Encrypted package KDF parameters must be an object.');
  }

  const p = rawParams as Record<string, unknown>;

  if (kdf === 'argon2id') {
    const memoryKiB = p.memoryKiB;
    const iterations = p.iterations;
    const parallelism = p.parallelism;
    const hashLength = p.hashLength;

    if (
      typeof memoryKiB !== 'number' ||
      !Number.isSafeInteger(memoryKiB) ||
      memoryKiB < ARGON2ID_BOUNDS.minMemoryKiB ||
      memoryKiB > ARGON2ID_BOUNDS.maxMemoryKiB
    ) {
      throw new FileBridgeError(
        'INVALID_KDF_PARAMS',
        `Argon2id memoryKiB must be an integer between ${ARGON2ID_BOUNDS.minMemoryKiB} and ${ARGON2ID_BOUNDS.maxMemoryKiB}.`,
      );
    }
    if (
      typeof iterations !== 'number' ||
      !Number.isSafeInteger(iterations) ||
      iterations < ARGON2ID_BOUNDS.minIterations ||
      iterations > ARGON2ID_BOUNDS.maxIterations
    ) {
      throw new FileBridgeError(
        'INVALID_KDF_PARAMS',
        `Argon2id iterations must be an integer between ${ARGON2ID_BOUNDS.minIterations} and ${ARGON2ID_BOUNDS.maxIterations}.`,
      );
    }
    if (
      typeof parallelism !== 'number' ||
      !Number.isSafeInteger(parallelism) ||
      parallelism < ARGON2ID_BOUNDS.minParallelism ||
      parallelism > ARGON2ID_BOUNDS.maxParallelism
    ) {
      throw new FileBridgeError(
        'INVALID_KDF_PARAMS',
        `Argon2id parallelism must be an integer between ${ARGON2ID_BOUNDS.minParallelism} and ${ARGON2ID_BOUNDS.maxParallelism}.`,
      );
    }
    if (hashLength !== 32) {
      throw new FileBridgeError('INVALID_KDF_PARAMS', 'Argon2id hashLength must be 32 bytes (256 bits).');
    }

    const workProduct = memoryKiB * iterations;
    if (workProduct < ARGON2ID_BOUNDS.minWorkProduct) {
      throw new FileBridgeError(
        'INVALID_KDF_PARAMS',
        `Argon2id parameters (${Math.round(memoryKiB / 1024)} MiB × ${iterations} pass${iterations === 1 ? '' : 'es'}) are below the OWASP minimum work factor.`,
      );
    }
    if (workProduct > ARGON2ID_BOUNDS.maxWorkProduct) {
      throw new FileBridgeError(
        'INVALID_KDF_PARAMS',
        `Argon2id parameters (${Math.round(memoryKiB / 1024)} MiB × ${iterations} passes) exceed the safe browser resource budget.`,
      );
    }

    return { memoryKiB, iterations, parallelism, hashLength: 32 };
  }

  if (kdf === 'pbkdf2-sha256') {
    const iterations = p.iterations;
    const hash = p.hash;
    const keyLength = p.keyLength;

    if (
      typeof iterations !== 'number' ||
      !Number.isSafeInteger(iterations) ||
      iterations < PBKDF2_BOUNDS.minIterations ||
      iterations > PBKDF2_BOUNDS.maxIterations
    ) {
      throw new FileBridgeError(
        'INVALID_KDF_PARAMS',
        `PBKDF2 iterations must be an integer between ${PBKDF2_BOUNDS.minIterations.toLocaleString('en-US')} and ${PBKDF2_BOUNDS.maxIterations.toLocaleString('en-US')}.`,
      );
    }
    if (hash !== 'SHA-256') {
      throw new FileBridgeError('INVALID_KDF_PARAMS', 'PBKDF2 hash algorithm must be "SHA-256".');
    }
    if (keyLength !== 32) {
      throw new FileBridgeError('INVALID_KDF_PARAMS', 'PBKDF2 keyLength must be 32 bytes (256 bits).');
    }

    return { iterations, hash: 'SHA-256', keyLength: 32 };
  }

  throw new FileBridgeError('UNSUPPORTED_KDF', `Unsupported key derivation algorithm "${String(kdf)}".`);
}

export function resolveKdfConfig(
  profileId: KdfProfileId = DEFAULT_KDF_PROFILE,
  overrides?: Partial<Argon2idParams | Pbkdf2Params>,
): { kdf: KdfAlgorithm; params: Argon2idParams | Pbkdf2Params } {
  const profile = KDF_PROFILES[profileId] ?? KDF_PROFILES[DEFAULT_KDF_PROFILE];
  const merged = overrides ? { ...profile.params, ...overrides } : { ...profile.params };
  const validated = validateKdfParams(profile.kdf, merged);
  if (
    profile.kdf === 'pbkdf2-sha256' &&
    (validated as Pbkdf2Params).iterations < PBKDF2_BOUNDS.minEncodeIterations
  ) {
    throw new FileBridgeError(
      'INVALID_KDF_PARAMS',
      `New PBKDF2 encryptions require at least ${PBKDF2_BOUNDS.minEncodeIterations.toLocaleString('en-US')} iterations.`,
    );
  }
  return { kdf: profile.kdf, params: validated };
}

/**
 * Derives a non-extractable 256-bit AES-GCM CryptoKey from a user password and 16-byte salt.
 * Zeroes temporary UTF-8 password and raw derived-key buffers in `finally`.
 */
export async function deriveAesGcmKey(
  password: string,
  salt: Uint8Array,
  kdf: KdfAlgorithm,
  kdfParams: Argon2idParams | Pbkdf2Params,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  if (typeof password !== 'string' || password.length === 0) {
    throw new FileBridgeError('PASSWORD_EMPTY', 'Password cannot be empty.');
  }

  const subtle = assertWebCryptoAvailable();
  const validatedParams = validateKdfParams(kdf, kdfParams);
  const passwordBytes = UTF8_ENCODER.encode(password);

  try {
    if (kdf === 'argon2id') {
      if (!isWebAssemblyAvailable()) {
        throw new FileBridgeError(
          'CRYPTO_UNAVAILABLE',
          'WebAssembly is unavailable in this browser. Switch to the PBKDF2-HMAC-SHA256 fallback in Advanced Settings.',
        );
      }

      const p = validatedParams as Argon2idParams;
      let rawKey: Uint8Array | null = null;
      try {
        rawKey = await argon2id({
          password: passwordBytes,
          salt,
          memorySize: p.memoryKiB,
          iterations: p.iterations,
          parallelism: p.parallelism,
          hashLength: p.hashLength,
          outputType: 'binary',
        });

        return await withZeroedBuffer(rawKey, (keyBuf) =>
          subtle.importKey('raw', keyBuf, { name: 'AES-GCM', length: 256 }, false, usages),
        );
      } finally {
        if (rawKey) {
          rawKey.fill(0);
        }
      }
    }

    // PBKDF2-HMAC-SHA256 via native Web Crypto (raw key never leaves CryptoKey)
    const p = validatedParams as Pbkdf2Params;
    const baseKey = await withZeroedBuffer(passwordBytes, (pwBuf) =>
      subtle.importKey('raw', pwBuf, 'PBKDF2', false, ['deriveKey']),
    );

    return await withZeroedBuffer(salt, (saltBuf) =>
      subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: saltBuf,
          iterations: p.iterations,
          hash: 'SHA-256',
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        usages,
      ),
    );
  } finally {
    passwordBytes.fill(0);
  }
}

/**
 * Derives a strictly unique 96-bit AES-GCM nonce for a chunk (NIST SP 800-38D §8.2.1):
 *   nonce = 8-byte random prefix || 4-byte big-endian chunkIndex
 * Guarantees zero nonce reuse across up to 2^32 chunks under the same transfer key.
 */
export function deriveChunkNonce(noncePrefix: Uint8Array, chunkIndex: number): Uint8Array {
  if (noncePrefix.byteLength !== GCM_NONCE_PREFIX_BYTES) {
    throw new FileBridgeError('MALFORMED_PACKAGE', 'Invalid AES-GCM nonce prefix length.');
  }
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new FileBridgeError('CHUNK_INTEGRITY_ERROR', 'Chunk index is out of valid 32-bit range.');
  }

  const nonce = new Uint8Array(GCM_NONCE_BYTES);
  nonce.set(noncePrefix, 0);
  nonce[8] = (chunkIndex >>> 24) & 0xff;
  nonce[9] = (chunkIndex >>> 16) & 0xff;
  nonce[10] = (chunkIndex >>> 8) & 0xff;
  nonce[11] = chunkIndex & 0xff;
  return nonce;
}

/**
 * Builds canonical binary Additional Authenticated Data (AAD) binding:
 * - Format domain tag ("FILEBRIDGE/ENC/1\0")
 * - Exact outer envelope metadata JSON bytes (all KDF params, salt, noncePrefix, cipher, version, chunkSize, totalChunks)
 * - Transfer ID bytes (16B)
 * - Chunk index (uint32 BE)
 * - Total chunk count (uint32 BE)
 * - Chunk kind (uint8: 0 = file data chunk, 1 = encrypted inner manifest chunk)
 */
export function buildChunkAad(
  headerBytes: Uint8Array,
  transferIdBytes: Uint8Array,
  chunkIndex: number,
  totalChunks: number,
  chunkKind: 0 | 1,
): Uint8Array {
  const totalLen =
    AAD_DOMAIN_TAG.byteLength +
    4 +
    headerBytes.byteLength +
    transferIdBytes.byteLength +
    4 +
    4 +
    1;

  const aad = new Uint8Array(totalLen);
  let off = 0;

  aad.set(AAD_DOMAIN_TAG, off);
  off += AAD_DOMAIN_TAG.byteLength;

  // Header length (uint32 BE) prevents ambiguity/boundary shifting
  aad[off++] = (headerBytes.byteLength >>> 24) & 0xff;
  aad[off++] = (headerBytes.byteLength >>> 16) & 0xff;
  aad[off++] = (headerBytes.byteLength >>> 8) & 0xff;
  aad[off++] = headerBytes.byteLength & 0xff;

  aad.set(headerBytes, off);
  off += headerBytes.byteLength;

  aad.set(transferIdBytes, off);
  off += transferIdBytes.byteLength;

  aad[off++] = (chunkIndex >>> 24) & 0xff;
  aad[off++] = (chunkIndex >>> 16) & 0xff;
  aad[off++] = (chunkIndex >>> 8) & 0xff;
  aad[off++] = chunkIndex & 0xff;

  aad[off++] = (totalChunks >>> 24) & 0xff;
  aad[off++] = (totalChunks >>> 16) & 0xff;
  aad[off++] = (totalChunks >>> 8) & 0xff;
  aad[off++] = totalChunks & 0xff;

  aad[off] = chunkKind;
  return aad;
}

export async function encryptChunkAesGcm(
  key: CryptoKey,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const subtle = assertWebCryptoAvailable();
  return withZeroedBuffer(nonce, (ivBuf) =>
    withZeroedBuffer(aad, (aadBuf) =>
      withZeroedBuffer(plaintext, async (plainBuf) => {
        const cipherBuffer = await subtle.encrypt(
          {
            name: 'AES-GCM',
            iv: ivBuf,
            additionalData: aadBuf,
            tagLength: GCM_TAG_BITS,
          },
          key,
          plainBuf,
        );
        return new Uint8Array(cipherBuffer);
      }),
    ),
  );
}

export async function decryptChunkAesGcm(
  key: CryptoKey,
  nonce: Uint8Array,
  ciphertextWithTag: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const subtle = assertWebCryptoAvailable();
  return withZeroedBuffer(nonce, (ivBuf) =>
    withZeroedBuffer(aad, (aadBuf) =>
      withZeroedBuffer(ciphertextWithTag, async (cipherBuf) => {
        const plainBuffer = await subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: ivBuf,
            additionalData: aadBuf,
            tagLength: GCM_TAG_BITS,
          },
          key,
          cipherBuf,
        );
        return new Uint8Array(plainBuffer);
      }),
    ),
  );
}
