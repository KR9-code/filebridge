export const MAX_FILE_SIZE_BYTES = 512 * 1024 * 1024; // 512 MiB default tested binary limit
export const MAX_ENCODED_INPUT_BYTES = 720 * 1024 * 1024; // 720 MiB default tested encoded text limit
export const EXTENDED_MAX_FILE_SIZE_BYTES = 768 * 1024 * 1024; // 768 MiB optional extended limit
export const EXTENDED_MAX_ENCODED_INPUT_BYTES = 1080 * 1024 * 1024; // 1080 MiB (~1.05 GiB) optional extended text limit
export const MAX_FOLDER_FILES = 2_000; // Max files packed into a single folder archive
export const MAX_ZIP_INSPECT_ENTRIES = 5_000; // Max Central Directory entries inspected
export const MAX_ZIP_UNCOMPRESSED_BYTES = MAX_FILE_SIZE_BYTES; // Default zip-bomb safety cap
export const EXTENDED_MAX_ZIP_UNCOMPRESSED_BYTES = EXTENDED_MAX_FILE_SIZE_BYTES; // Extended zip-bomb safety cap
export const LARGE_FILE_WARNING_BYTES = 50 * 1024 * 1024; // 50 MiB soft warning threshold
export const TEXT_PREVIEW_LIMIT_CHARS = 200_000; // 200K chars preview cap in editor
export const TEXT_INPUT_PREVIEW_LIMIT_BYTES = 256 * 1024; // 256 KiB preview cap for loaded .txt files
export const CLIPBOARD_SOFT_LIMIT_BYTES = 500 * 1024 * 1024; // 500 MiB Blob ClipboardItem limit (~370 MiB binary)
export const CLIPBOARD_LEGACY_FALLBACK_LIMIT_BYTES = 10 * 1024 * 1024; // 10 MiB cap for legacy execCommand fallback
export const PASTE_AS_FILE_THRESHOLD_BYTES = 64 * 1024; // 64 KiB threshold to stream pasted text as a File

// 57 * 27648 = 1,575,936 bytes: exact multiple of 3 (no mid-stream '=' padding)
// AND exact multiple of 57 (every chunk produces complete 76-char Base64 lines).
export const ENCODE_CHUNK_BYTES = 57 * 27648;
export const DECODE_CHUNK_BYTES = 2 * 1024 * 1024; // 2 MiB text streaming chunk

export const PACKAGE_FORMAT_VERSION = 1 as const;
export const PACKAGE_IDENTIFIER = 'FILEBRIDGE/1' as const;
export const XOR_ALGORITHM_ID = 'repeating-utf8-xor-v1' as const;

export const ENCRYPTED_PACKAGE_FORMAT_VERSION = 1 as const;
export const ENCRYPTED_PACKAGE_IDENTIFIER = 'FILEBRIDGE/ENC/1' as const;
export const ENCRYPTED_CHUNK_BYTES = 1024 * 1024; // 1 MiB plaintext per AES-GCM chunk
export const GCM_NONCE_BYTES = 12;
export const GCM_NONCE_PREFIX_BYTES = 8;
export const GCM_TAG_BYTES = 16;
export const GCM_TAG_BITS = 128 as const;
export const SALT_BYTES = 16;
export const TRANSFER_ID_BYTES = 16;

export type OutputFormat = 'package' | 'raw' | 'encrypted';
export type EncodingAlgorithm = 'base64' | 'xor+base64' | 'aes-256-gcm';
export type IntegrityStatus = 'verified' | 'failed' | 'unverified';

export type KdfAlgorithm = 'argon2id' | 'pbkdf2-sha256';
export type KdfProfileId =
  | 'argon2id-standard'
  | 'argon2id-low-memory'
  | 'argon2id-high'
  | 'pbkdf2-compat';

export interface Argon2idParams {
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  hashLength: 32;
}

export interface Pbkdf2Params {
  iterations: number;
  hash: 'SHA-256';
  keyLength: 32;
}

/**
 * Unencrypted outer envelope for FILEBRIDGE/ENC/1 packages.
 * Contains ONLY cryptographic parameters required to derive the key and
 * authenticate/decrypt chunks — NEVER original filename, extension, MIME type,
 * file size, SHA-256 checksum, password, or derived key.
 */
export interface EncryptedEnvelopeHeaderV1 {
  format: 'filebridge-enc';
  version: 1;
  transferId: string; // unpadded base64url(16 random bytes)
  cipher: 'AES-256-GCM';
  tagBits: 128;
  kdf: KdfAlgorithm;
  kdfParams: Argon2idParams | Pbkdf2Params;
  salt: string; // unpadded base64url(16 random bytes)
  nonceScheme: 'prefix64-be32-index';
  noncePrefix: string; // unpadded base64url(8 random bytes)
  chunkSize: number; // plaintext bytes per data chunk
  totalChunks: number; // dataChunkCount + 1 (final chunk = encrypted inner manifest)
}

export type ErrorCode =
  | 'EMPTY_INPUT'
  | 'INVALID_BASE64'
  | 'INVALID_PADDING'
  | 'UNSUPPORTED_PACKAGE_VERSION'
  | 'MALFORMED_PACKAGE'
  | 'CORRUPTED_METADATA'
  | 'UNSUPPORTED_ENCODING'
  | 'XOR_KEY_EMPTY'
  | 'XOR_KEY_REQUIRED'
  | 'PASSWORD_EMPTY'
  | 'PASSWORD_REQUIRED'
  | 'DECRYPTION_FAILED'
  | 'CRYPTO_UNAVAILABLE'
  | 'UNSUPPORTED_KDF'
  | 'INVALID_KDF_PARAMS'
  | 'CHUNK_INTEGRITY_ERROR'
  | 'CHECKSUM_MISMATCH'
  | 'SIZE_MISMATCH'
  | 'FILE_TOO_LARGE'
  | 'INPUT_TOO_LARGE'
  | 'UNSUPPORTED_DATA_URI'
  | 'CANCELLED'
  | 'UNSUPPORTED_BROWSER'
  | 'CLIPBOARD_ERROR'
  | 'DOWNLOAD_ERROR'
  | 'UNKNOWN_ERROR';

export class FileBridgeError extends Error {
  public readonly code: ErrorCode;
  public readonly details?: Record<string, string | number | boolean>;

  constructor(
    code: ErrorCode,
    message: string,
    details?: Record<string, string | number | boolean>,
  ) {
    super(message);
    this.name = 'FileBridgeError';
    this.code = code;
    this.details = details;
  }
}

export interface FileBridgeXorMetadata {
  algorithm: typeof XOR_ALGORITHM_ID;
}

export interface FileBridgePackageMetadataV1 {
  format: 'filebridge';
  version: 1;
  filename: string;
  mimeType: string;
  size: number;
  encoding: EncodingAlgorithm;
  sha256: string;
  xor?: FileBridgeXorMetadata;
  createdAt?: string;
}

export interface FolderEntryInput {
  relativePath: string;
  file?: Blob;
  isDirectory?: boolean;
  lastModified?: number;
}

export interface ProgressUpdate {
  phase:
    | 'reading'
    | 'archiving'
    | 'deriving-key'
    | 'encoding'
    | 'encrypting'
    | 'decoding'
    | 'decrypting'
    | 'verifying'
    | 'finalizing';
  processedBytes: number;
  totalBytes: number;
  percent: number;
  message: string;
}

export interface EncodeOptions {
  file: Blob;
  filename: string;
  mimeType: string;
  outputFormat: OutputFormat;
  useXor: boolean;
  xorKey?: string;
  lineWrap?: boolean;
  password?: string;
  kdfProfile?: KdfProfileId;
  /** Optional explicit KDF parameter overrides (validated strictly against safe bounds). */
  customKdfParams?: Partial<Argon2idParams | Pbkdf2Params>;
  /** When provided, packs these folder entries into a standard UTF-8 ZIP archive before encoding. */
  folderEntries?: FolderEntryInput[];
  /** Opt-in extended large-file limit (up to 768 MiB binary / 1080 MiB encoded text). */
  allowExtendedSize?: boolean;
}

export interface EncodeResult {
  blob: Blob;
  previewText: string;
  isPreviewTruncated: boolean;
  totalChars: number;
  outputSizeBytes: number;
  outputFormat: OutputFormat;
  encoding: EncodingAlgorithm;
  originalFilename: string;
  sanitizedFilename: string;
  mimeType: string;
  originalSizeBytes: number;
  sha256: string;
  suggestedTxtFilename: string;
  durationMs: number;
  lineWrapped: boolean;
  isEncrypted?: boolean;
  kdfSummary?: string;
  totalChunks?: number;
  isFolderArchive?: boolean;
  folderFileCount?: number;
  folderDirectoryCount?: number;
  folderRawSizeBytes?: number;
}

export interface DecodeOptions {
  input: string | Blob;
  xorKey?: string;
  password?: string;
  manualFilename?: string;
  expectedSha256?: string;
  /** Opt-in extended large-file limit (up to 1080 MiB encoded text). */
  allowExtendedSize?: boolean;
}

export interface DecodeResult {
  blob: Blob | null;
  sourceFormat: 'filebridge-encrypted' | 'filebridge-package' | 'data-uri' | 'raw-base64';
  encoding: EncodingAlgorithm;
  filename: string;
  originalFilename?: string;
  extension: string;
  mimeType: string;
  reconstructedSizeBytes: number;
  expectedSizeBytes?: number;
  sha256: string;
  expectedSha256?: string;
  integrityStatus: IntegrityStatus;
  integrityMessage: string;
  warning?: string;
  packageVersion?: number;
  durationMs: number;
  isEncrypted?: boolean;
  kdfSummary?: string;
  totalChunks?: number;
}

export interface DetectedInput {
  kind: 'empty' | 'filebridge-encrypted' | 'filebridge-package' | 'data-uri' | 'raw-base64' | 'invalid';
  label: string;
  requiresXorKey: boolean;
  requiresPassword: boolean;
  packageVersion?: number;
  metadata?: FileBridgePackageMetadataV1;
  encryptedHeader?: EncryptedEnvelopeHeaderV1;
  kdfSummary?: string;
  sanitizedFilename?: string;
  sanitizedMimeType?: string;
  mimeType?: string;
  suggestedFilename?: string;
  detectedFileTypeLabel?: string;
  errorCode?: ErrorCode;
  errorMessage?: string;
}
