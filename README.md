# FileBridge

**FileBridge** is a privacy-first, offline-capable Progressive Web App (PWA) that converts any binary file into transferable text and reconstructs the original file byte-for-byte in the browser.

No accounts. No registration. No backend. No uploads. No tracking or analytics.

---

## Why FileBridge Exists

When two computers cannot directly exchange files (no shared network, blocked USB drives, restricted file-sharing services), you can still transfer text through chat, email, notes, clipboards, or remote consoles:

1. On **Computer A**, drop a file into FileBridge and convert it to text.
2. Copy the text or download it as a `.txt` file.
3. Transfer that text through any available channel.
4. On **Computer B**, open FileBridge, paste or import the text, decode it, and download the reconstructed file.

> **Important:** FileBridge does **not** create a network connection between computers. You still move the generated text through an available channel.

---

## Live App & HTTPS Hosting

- **Live HTTPS app (Cloudflare Pages):** https://fbridge.pages.dev/
- **Mirror (GitHub Pages):** https://kr9-code.github.io/filebridge/
- **Source code:** https://github.com/KR9-code/filebridge

The hosted build runs over **enforced HTTPS** with a strict Content Security Policy (`default-src 'self'`, `connect-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`), `Referrer-Policy: no-referrer`, zero backend, and zero file uploads. Every operation executes locally in your browser and is cached by the service worker for offline use.

### Optional Cloudflare Pages (`*.pages.dev`) deployment

A preconfigured [`public/_headers`](public/_headers) file is included for Cloudflare Pages and Netlify deployments, setting:

- `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
- `Content-Security-Policy` (including `frame-ancestors 'none'` and `upgrade-insecure-requests`)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy`
- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Resource-Policy: same-origin`

To deploy to Cloudflare Pages, connect the `KR9-code/filebridge` repository with build command `npm run build` and output directory `dist`.

---

## Prerequisites & Setup

To run or build FileBridge from source, you need **Node.js 20+** and `npm`.

```bash
npm install
```

### Development server

```bash
npm run dev
```

### Type-checking

```bash
npm run typecheck
```

### Production build

```bash
npm run build
```

Built files are emitted to `dist/` along with a Workbox service worker (`dist/sw.js`) that precaches all HTML, JS, CSS, worker bundles, manifest, and icon assets.

### Preview production build locally

```bash
npm run preview
```

### Run automated tests

```bash
# Unit & UI integration tests (Vitest + Testing Library)
npm test

# Production build end-to-end tests in real Chrome (Playwright)
npm run test:e2e
```

---

## Using FileBridge

### Workspace A: File or Folder → Text

1. Drag and drop any file **or nested folder**, or click **Choose File** / **Choose Folder**. (No file-type restriction; PDF, images, audio, video, ZIP, executables, documents, unknown binaries, zero-byte files, and multi-level folders including empty subdirectories are all supported.)
2. Folders are automatically packed locally in the Web Worker into a standard UTF-8 `.zip` archive (adaptive `deflate-raw` compression via native `CompressionStream`, falling back to `Store` when already compressed).
3. Review the detected filename (or `<folder>.zip` + folder contents preview), extension, MIME type, and size.
4. Choose a transfer mode:
   - **Standard Base64** — plain Base64 text for maximum compatibility with external Base64 tools.
   - **FileBridge Package** — preserves original filename, MIME type, byte size, and SHA-256 checksum (`FILEBRIDGE/1`, unencrypted).
   - **Encrypted Package** — password-protects the **entire** file/folder archive and metadata (including the folder name and every nested path) using **AES-256-GCM** + **Argon2id** (`FILEBRIDGE/ENC/1`).
5. *(Optional)* Open **Advanced Settings**:
   - In **Encrypted Package** mode, choose a KDF profile (`Argon2id` 64 MiB default / 19 MiB low-memory / 128 MiB high / `PBKDF2-HMAC-SHA256` 600,000 iterations).
   - In non-encrypted modes, optionally enable **XOR + Base64 mode** (obfuscation only, NOT encryption).
   - Toggle 76-character line wrapping.
6. Click **Convert to Text** / **Convert Folder to Text** (or **Encrypt & Convert to Text** / **Encrypt Folder to Text**).
7. Use **Copy** (supports outputs up to **500 MiB** via Blob `ClipboardItem`, e.g. ~370 MB binary files — even `Ctrl+A` → `Ctrl+C` inside a truncated preview copies the full payload!) or **Download .txt** (for encrypted packages, downloads as `filebridge-encrypted-<id>.txt` so even the `.txt` filename does not reveal the original filename or folder name).

### Workspace B: Text → File / Folder

1. Paste encoded text into the editor **or** drag/drop/import a `.txt` file.
2. FileBridge automatically inspects the header and detects:
   - `FILEBRIDGE/ENC/1` encrypted package (AES-256-GCM + Argon2id / PBKDF2)
   - `FILEBRIDGE/1` package (Base64 or XOR + Base64)
   - Base64 Data URI (`data:<mime>;base64,...`)
   - Raw Base64 or Base64URL (with automatic magic-byte file extension detection)
3. If the package is **encrypted** (`FILEBRIDGE/ENC/1`), enter the password (original filename, MIME type, size, and SHA-256 stay hidden inside the ciphertext until authenticated decryption succeeds).
   If the package uses **XOR + Base64**, enter the exact key used during encoding.
4. For **Raw Base64** or **Data URI**, FileBridge auto-detects common extensions (`.pdf`, `.txt`, `.png`, `.jpg`, `.zip`, `.docx`, `.json`, `.mp4`, etc.) and lets you edit the filename manually. Optionally paste an expected SHA-256 digest in Advanced Settings.
5. Click **Decode** (or **Decrypt & Reconstruct File**).
6. Review the integrity status:
   - **Integrity Verified** — reconstructed bytes match the SHA-256 hash and file size byte-for-byte.
   - **Integrity Verification Failed** — checksum or size mismatch (wrong XOR key or corrupted text). Download is blocked so corrupted files are never silently saved.
   - **Decoded (No Embedded Checksum)** — raw Base64/Data URI contains no embedded hash; computed SHA-256 is displayed for manual verification.
7. Click **Download** to save the reconstructed binary file (or `.zip` archive). For verified `.zip` / folder archives, FileBridge also displays an **Archive / Folder Contents** preview with:
   - **Per-file Download** buttons (with IEEE 802.3 CRC-32 verification per extracted entry).
   - **Extract Folder to Disk…** button in Chromium browsers supporting the File System Access API (`showDirectoryPicker`), recreating nested folders safely with Zip Slip path sanitization and Zip Bomb uncompressed-size limits.

---

## Transfer Modes Compared

| Feature | Raw Base64 | FileBridge Package (`FILEBRIDGE/1`) | Encrypted Package (`FILEBRIDGE/ENC/1`) |
| --- | --- | --- | --- |
| Confidentiality | None | None | **AES-256-GCM** (256-bit key, 128-bit tag) |
| Key derivation | N/A | N/A (or non-secure XOR) | **Argon2id** (default) / PBKDF2-SHA256 |
| Protects filename, MIME, size & SHA-256 | No | No (visible in header) | **Yes** (sealed inside final encrypted chunk) |
| Tamper / chunk-reorder detection | No | SHA-256 integrity check | **Authenticated GCM per chunk + AAD + SHA-256** |
| External Base64 tool compatibility | Yes | Requires FileBridge/1 decoder | Requires FileBridge/ENC/1 decoder |
| Zero-byte file support | Ambiguous | Yes (`size: 0`) | Yes (1 encrypted manifest chunk) |
| Auto-detects file extension on decode | Yes (magic bytes) | N/A (exact name preserved) | N/A (exact name restored after decrypt) |

---

## `FILEBRIDGE/ENC/1` Encrypted Package Specification

### Envelope Structure

```text
-----BEGIN FILEBRIDGE ENCRYPTED PACKAGE-----
FILEBRIDGE/ENC/1
Meta: <base64url-unpadded-utf8-json>
-----BEGIN ENCRYPTED PAYLOAD-----
<base64-wrapped-binary-framed-ciphertext-chunks>
-----END ENCRYPTED PAYLOAD-----
-----END FILEBRIDGE ENCRYPTED PACKAGE-----
```

### Outer Metadata JSON Schema (`Meta:`)

Contains **only** public cryptographic parameters required to derive the key and verify chunks. Original filename, extension, MIME type, file size, SHA-256, password, and derived key are **never** included.

```json
{
  "format": "filebridge-enc",
  "version": 1,
  "transferId": "<base64url(16 random bytes)>",
  "cipher": "AES-256-GCM",
  "tagBits": 128,
  "kdf": "argon2id",
  "kdfParams": {
    "memoryKiB": 65536,
    "iterations": 3,
    "parallelism": 1,
    "hashLength": 32
  },
  "salt": "<base64url(16 random bytes)>",
  "nonceScheme": "prefix64-be32-index",
  "noncePrefix": "<base64url(8 random bytes)>",
  "chunkSize": 1048576,
  "totalChunks": 2
}
```

### Key Derivation Profiles (OWASP & RFC 9106)

| Profile | Algorithm | Parameters | Intended Use |
| --- | --- | --- | --- |
| `argon2id-standard` *(default)* | Argon2id | `m=65536 KiB` (64 MiB), `t=3`, `p=1`, `len=32` | Desktop/laptop recommended default |
| `argon2id-low-memory` | Argon2id | `m=19456 KiB` (19 MiB), `t=2`, `p=1`, `len=32` | OWASP minimum baseline for mobile/low-RAM |
| `argon2id-high` | Argon2id | `m=131072 KiB` (128 MiB), `t=3`, `p=1`, `len=32` | High-RAM desktops |
| `pbkdf2-compat` | PBKDF2-HMAC-SHA256 | `iterations=600000`, `hash=SHA-256`, `len=32` | Fallback when WebAssembly is unavailable |

Decoders enforce strict anti-downgrade / anti-DoS bounds:
- **Argon2id:** `memoryKiB` ∈ `[7168, 262144]`, `iterations` ∈ `[1, 20]`, `parallelism` ∈ `[1, 4]`, `hashLength === 32`, **and** combined work-product `memoryKiB × iterations` ∈ `[35840, 524288]` (matches the OWASP minimum curve such as `7 MiB×5`, `19 MiB×2`, `46 MiB×1`, and caps work at 512 MiB-passes).
- **PBKDF2-HMAC-SHA256:** `iterations` ∈ `[200000, 2000000]` on decode (`>= 600000` enforced on new encryptions).
- **Chunk framing:** `chunkSize` ∈ `[1024, 4194304]` (4 MiB max), `totalChunks` ∈ `[1, 100000]`.
- **Canonical envelope:** strict `FILEBRIDGE/ENC/1` identifier (no leading zeros) and strict unpadded Base64URL `Meta:` field.

### Chunk Framing, Nonce Derivation & AAD

- **Binary payload stream:** Concatenation of `totalChunks` length-prefixed frames:
  ```text
  [uint32be frameLength][ciphertext || 16-byte GCM authentication tag]
  ```
- **Chunk layout:** Chunks `0 .. totalChunks - 2` are encrypted file data (`chunkSize` = 1 MiB plaintext each; 0 chunks for a zero-byte file). Chunk `totalChunks - 1` is the encrypted inner `FILEBRIDGE/1` manifest JSON (`format: "filebridge"`, `version: 1`, `encoding: "aes-256-gcm"`, `filename`, `mimeType`, `size`, `sha256`, `createdAt`).
- **Unique 96-bit nonce per chunk (NIST SP 800-38D §8.2.1):**
  ```text
  nonce = noncePrefix (8 random bytes) || uint32be(chunkIndex) (4 bytes)
  ```
  Every transfer generates a fresh CSPRNG 16-byte `salt`, 16-byte `transferId`, and 8-byte `noncePrefix`. A nonce is never reused under the same derived key.
- **Additional Authenticated Data (AAD) per chunk:**
  ```text
  AAD = ASCII("FILEBRIDGE/ENC/1\0")
     || uint32be(length(rawHeaderBytes))
     || rawHeaderBytes          // exact UTF-8 JSON bytes decoded from Meta:
     || transferIdBytes (16B)
     || uint32be(chunkIndex)
     || uint32be(totalChunks)
     || uint8(chunkKind)        // 0 = data chunk, 1 = encrypted inner manifest
  ```
  Any modification to envelope parameters, `transferId`, `salt`, `noncePrefix`, `kdfParams`, `chunkSize`, `totalChunks`, ciphertext, tags, or chunk ordering/duplication/omission causes immediate AES-GCM authentication failure.
- **Plaintext release invariant:** Decrypted chunks are held privately and verified against the inner manifest's `size` and `sha256` before constructing a downloadable `Blob`. On any error or mismatch, temporary plaintext buffers are zeroed and download is blocked.

### Measured Benchmarks (12 MiB File · 13 Authenticated Chunks)

| Environment | Profile | Encrypt | Decrypt | UI Responsiveness |
| --- | --- | --- | --- | --- |
| Node.js v22.24.0 | Argon2id (64 MiB, t=3, p=1) + AES-256-GCM | ~230 ms | ~327 ms | N/A |
| Chrome (Web Worker) | Argon2id (64 MiB, t=3, p=1) + AES-256-GCM | ~507 ms | ~343 ms | 118 rAF ticks / 500 ms |

*(Measured on this workstation; lower-powered or mobile devices will take longer — use the 19 MiB Argon2id profile if needed.)*

### Security Model & Limitations

- **If you lose the password, FileBridge cannot recover your file.** There is no backdoor, escrow, or recovery key.
- **Share passwords out-of-band** through a separate trusted channel from the encrypted text.
- **Endpoint security:** Local browser encryption protects confidentiality in transit and at rest, but **cannot** protect against malware, keyloggers, or a compromised computer.
- **Zero-knowledge & offline:** `hash-wasm` (inline WASM Argon2id) and native Web Crypto AES-256-GCM are bundled locally with zero CDN or network dependencies. A strict Content-Security-Policy (`default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`) is embedded in `index.html`.
- **Memory & worker lifecycle:** Sensitive password bytes, raw derived key bytes, decrypted manifest bytes, and raw plaintext chunks are zeroed promptly in `finally`/cleanup paths. Encrypted Web Worker instances are terminated immediately after each encrypted job finishes to release Argon2id WASM linear memory and residual state. (Note: immutable JavaScript/DOM `<input>` strings cannot be guaranteed wiped in browser memory.)
- **Audit status:** FileBridge has undergone internal static code review and automated cryptographic regression testing, **not** an independent third-party security audit or certification.

### Security Concepts at a Glance

| Concept | What It Provides | What It Does **Not** Provide |
| --- | --- | --- |
| **Encoding** (Base64 / Base64URL) | Represents arbitrary binary bytes as safe plain text | No confidentiality, no secrecy, no tamper detection |
| **XOR + Base64** | Simple reversible obfuscation for casual screening | **Not encryption** — trivial to reverse/crack |
| **SHA-256 Checksum** (`FILEBRIDGE/1`) | Detects accidental corruption & verifies byte-for-byte integrity | **Not cryptographic authenticity** — an attacker modifying both file and header can recompute SHA-256 |
| **Password Encryption** (`FILEBRIDGE/ENC/1`) | Confidentiality (AES-256-GCM) + authenticated integrity per chunk + sealed metadata + Argon2id memory-hard KDF | **No password recovery** if forgotten; cannot defend against a compromised endpoint |

---

## `FILEBRIDGE/1` Package Format Specification

Any developer can implement an interoperable encoder or decoder using the specification below.

### Envelope Structure

A `FILEBRIDGE/1` package is plain UTF-8 text using ASCII armor delimiters and LF (`\n`) line endings (decoders should also accept CRLF `\r\n`):

```text
-----BEGIN FILEBRIDGE PACKAGE-----
FILEBRIDGE/1
Meta: <base64url-unpadded-utf8-json>
-----BEGIN PAYLOAD-----
<base64-payload-optionally-wrapped-at-76-chars>
-----END PAYLOAD-----
-----END FILEBRIDGE PACKAGE-----
```

- For zero-byte files, the payload between `-----BEGIN PAYLOAD-----` and `-----END PAYLOAD-----` is empty (no blank payload line required).
- The `Meta:` value is standard UTF-8 JSON encoded with **unpadded Base64URL** (RFC 4648 §5, alphabet `A-Za-z0-9-_`, no `=` padding).

### Metadata JSON Schema (`version: 1`)

```json
{
  "format": "filebridge",
  "version": 1,
  "filename": "report.pdf",
  "mimeType": "application/pdf",
  "size": 12345,
  "encoding": "base64",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "createdAt": "2026-12-23T00:00:00.000Z"
}
```

Required fields:

| Field | Type | Description |
| --- | --- | --- |
| `format` | `"filebridge"` | Constant format marker. |
| `version` | `1` | Integer package version (`FILEBRIDGE/1`). Reject unknown versions. |
| `filename` | `string` | Original filename (must be sanitized before saving to disk). |
| `mimeType` | `string` | MIME type string (validate against `type/subtype`). |
| `size` | `number` | Non-negative integer byte length of the **original** plaintext file. |
| `encoding` | `"base64" \| "xor+base64"` | Payload encoding method. |
| `sha256` | `string` | Lowercase 64-char hex SHA-256 digest of the **original** plaintext bytes. |

Optional fields:

| Field | Type | Description |
| --- | --- | --- |
| `xor` | `{ "algorithm": "repeating-utf8-xor-v1" }` | Required when `encoding` is `"xor+base64"`. |
| `createdAt` | `string` | Optional ISO-8601 timestamp. |

**Security rule:** Never embed XOR keys, passwords, or passphrases inside `Meta:`.

### Encoding Algorithm

1. Compute `sha256` over the **original raw binary bytes** (before XOR).
2. If `encoding` is `"xor+base64"`, convert the user key to UTF-8 bytes (`keyBytes`, must be non-empty) and transform every byte at zero-based index `i`:
   ```text
   transformed[i] = original[i] XOR keyBytes[i mod length(keyBytes)]
   ```
3. Encode the resulting bytes with standard padded Base64 (RFC 4648 §4). Line wrapping at 76 characters with `\n` is optional and recommended.
4. Emit header, payload, and footer markers.

### Decoding Algorithm

1. Parse and validate `-----BEGIN FILEBRIDGE PACKAGE-----`, `FILEBRIDGE/<n>` (`n === 1`), `Meta:`, and `-----BEGIN PAYLOAD-----`.
2. Decode `Meta:` (unpadded Base64URL → UTF-8 → JSON) and validate all required fields and types.
3. Validate closing `-----END PAYLOAD-----` and `-----END FILEBRIDGE PACKAGE-----` markers.
4. Decode the Base64 payload (ignoring ASCII whitespace ` `, `\t`, `\r`, `\n`; rejecting non-Base64 characters, mixed alphabets, and invalid padding).
5. If `encoding` is `"xor+base64"`, prompt for the key, encode as UTF-8 bytes, and apply the identical repeating-key XOR transform.
6. Compute SHA-256 of the reconstructed bytes and verify both `reconstructedSize === metadata.size` and `computedSha256 === metadata.sha256`.
7. Sanitize `metadata.filename` before offering the file for download. If verification fails, **block** normal download and report the failure clearly.

---

## About XOR + Base64 Mode (Not Encryption)

- **Base64 is encoding, not encryption.** Anyone can decode Base64 instantly.
- **XOR is reversible obfuscation, not secure encryption.** Repeating-key XOR is trivial to break with known-plaintext or frequency analysis.
- Do **not** rely on FileBridge's XOR mode to protect confidential, regulated, or high-security secrets. Use dedicated audited cryptographic software (e.g., `age`, GPG, or encrypted archives like AES-256) before encoding if you need true confidentiality.

---

## Offline / PWA Functionality

- FileBridge ships with a Web App Manifest and Workbox Service Worker that caches the entire production app (HTML, JS, CSS, Web Worker bundle, manifest, and icons).
- **Initial load required:** You must load (or install) the production build of FileBridge at least once while online so your browser can populate its offline cache.
- Once cached, the header badge displays **Offline Ready** and the app continues to load and perform all conversions without any internet connection.
- Zero external fonts, CDNs, or runtime API calls are used.

---

## File-Size Limits & Performance

| Limit | Value | Reason |
| --- | --- | --- |
| Default tested binary file / folder limit | **512 MiB** | Verified end-to-end in real Chrome for both `FILEBRIDGE/1` and `FILEBRIDGE/ENC/1` (~692 MiB text output). |
| Default tested encoded text input | **720 MiB** | Accommodates a 512 MiB file encoded as Base64/encrypted text with line wrapping and armor. |
| Extended Large-File Mode *(opt-in, experimental)* | **768 MiB** binary / **1080 MiB** (~1.05 GiB) text | Available in **Advanced Settings** (or 1-click unlock when selecting a file above 512 MiB). Recommended in a fresh tab on 64-bit desktop browsers with sufficient RAM and free temp disk space. |
| Large-file notice | **50 MiB** | Displays a notice recommending `.txt` download over clipboard copy. |
| Text editor preview cap | **200,000 chars** | Prevents DOM freezes when encoding/decoding large files. Full content is always preserved in the downloadable Blob. |
| Clipboard copy / paste cap | **500 MiB** encoded text (~370 MiB binary) | Uses Blob `ClipboardItem` writes/reads and streaming `onPaste` → `File` interception (inputs > 64 KiB never freeze the textarea). Above 500 MiB, Chrome throws `DataError` — use **Download .txt** / **Import .txt**. |

### Blob-Spooling Architecture

All encoding, XOR transformation, incremental SHA-256 hashing, folder ZIP packing (with streaming CRC-32 and zero-copy `Store` for files > 32 MiB or already-compressed extensions like `.mp4`, `.zip`, `.png`, `.jpg`, and `.pdf`), and decoding run inside a dedicated **Web Worker**.

Instead of accumulating giant chunk arrays in the JavaScript heap, output bytes are spooled into immutable `Blob` parts every **16 MiB** via `BlobChunkAccumulator` (zeroing raw heap buffers immediately after flushing in encrypted and XOR paths). That keeps the V8 JS heap around **6–8 MiB** even during 512–768 MiB transfers.

### Empirical Large-File Chrome Benchmarks

Measured in real Chrome with a fresh tab per transfer:

| Size | Mode | Encoded `.txt` | Encode | Decode | V8 JS Heap | Result |
| --- | --- | --- | --- | --- | --- | --- |
| **200 MiB** | `FILEBRIDGE/1` | 270.2 MiB | 2.40 s | 3.40 s | 8 MiB | SHA-256 match (`rAF=119`) |
| **200 MiB** | `FILEBRIDGE/ENC/1` | 270.2 MiB | 2.88 s | 3.35 s | 7 MiB | SHA-256 match (`rAF=121`) |
| **512 MiB** | `FILEBRIDGE/1` | 691.6 MiB | 5.45 s | 7.93 s | 7 MiB | SHA-256 match (`rAF=121`) |
| **512 MiB** | `FILEBRIDGE/ENC/1` | 691.7 MiB | 8.03 s | 11.07 s | 6 MiB | SHA-256 match |
| **768 MiB** | `FILEBRIDGE/ENC/1` | 1037.5 MiB | 9.98 s | 13.46 s | 6 MiB | SHA-256 match *(768 MiB plain decode can hit Blob quota)* |
| **1,024 MiB** | Both | — | `NotReadableError` | — | — | Exceeds Chrome's ~2 GiB per-origin Blob backing store quota |

> **Why > 768 MiB is capped:** At 1 GiB, holding the input file + ~1.35× Base64 output + reconstructed output simultaneously exhausts Chrome's per-origin Blob backing store quota (~2 GiB), causing `NotReadableError`. Clearing prior outputs or opening a fresh tab releases Blob storage before another large transfer.

---

## Privacy & Security

- **100% local execution:** Files, encoded text, and XOR keys never leave your device.
- **No data persistence:** File contents, filenames, encoded payloads, and XOR keys are never stored in `localStorage`, `sessionStorage`, `IndexedDB`, or cookies. (Only the `'dark' | 'light'` UI theme preference is saved in `localStorage`.)
- **Filename & MIME sanitization:** Imported filenames are Unicode-NFC normalized with directory traversal segments (`../`, `C:\`), control characters, bidi override characters, illegal filesystem characters, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1–9`, `LPT1–9`) neutralized.
- **Safe reconstruction:** Decoded files are never executed, evaluated, rendered as HTML, or auto-opened. Download blobs use `application/octet-stream` and explicit `<a download>`.
- **Zero unsafe DOM injection:** React escapes all rendered strings safely; `dangerouslySetInnerHTML` is never used.

---

## Architecture Overview

```text
src/
├── core/                  # Pure TS, zero DOM dependencies
│   ├── types.ts           # Constants, error codes, shared interfaces
│   ├── sha256.ts          # Incremental FIPS 180-4 SHA-256 hasher
│   ├── xor.ts             # Deterministic UTF-8 repeating-key XOR
│   ├── base64.ts          # Streaming Base64/Base64URL & Data URI codec
│   ├── fileType.ts        # Magic-byte & content extension auto-detection
│   ├── sanitize.ts        # Filename, MIME type & checksum sanitization
│   ├── passwordStrength.ts# Local password strength evaluator
│   ├── crypto.ts          # Argon2id/PBKDF2 KDF, nonce, AAD & AES-256-GCM
│   ├── packageFormat.ts   # FILEBRIDGE/1 armor header/footer & validation
│   ├── encryptedFormat.ts # FILEBRIDGE/ENC/1 envelope & O(N) chunk framing
│   ├── detect.ts          # Fast header-only input format detection
│   ├── format.ts          # Human-readable bytes, counts & durations
│   └── engine.ts          # Chunked streaming encode & decode engine
├── workers/
│   ├── protocol.ts        # Typed worker messages
│   └── codec.worker.ts    # Dedicated Web Worker host
├── services/
│   ├── workerClient.ts    # Worker manager (WASM termination, cancel & fallback)
│   ├── downloadManager.ts # Safe Blob downloads with URL revocation
│   ├── clipboardService.ts# Clipboard write + legacy fallback
│   └── fileValidator.ts   # Capability checks & file-size validation
├── hooks/
│   ├── useTheme.ts        # Dark/light theme preference
│   ├── useToast.ts        # Accessible toast notification queue
│   └── usePwaStatus.ts    # SW registration, online/offline & install prompt
├── components/            # Modular, accessible React UI components
└── styles/                # CSS design tokens & responsive styles
```
