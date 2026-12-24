export const FLUSH_BATCH_BYTES = 16 * 1024 * 1024; // 16 MiB batch flush to Blob store

export interface BlobChunkAccumulatorOptions {
  /** Number of pending JS-heap bytes before flushing into an immutable Blob slice. */
  flushBytes?: number;
  /** Zero out pending Uint8Array buffers immediately after flushing into a Blob (defense-in-depth). */
  zeroOnFlush?: boolean;
}

/**
 * Keeps V8 JS heap memory bounded when encoding, decoding, encrypting, decrypting,
 * or packing large files by periodically flushing raw `Uint8Array` chunks into
 * browser-managed `Blob` slices (which Chromium/Firefox can page to disk backing).
 */
export class BlobChunkAccumulator {
  private readonly flushBytes: number;
  private readonly zeroOnFlush: boolean;
  private pending: Uint8Array[] = [];
  private pendingBytes = 0;
  private blobs: Blob[] = [];

  constructor(options: BlobChunkAccumulatorOptions = {}) {
    this.flushBytes = options.flushBytes ?? FLUSH_BATCH_BYTES;
    this.zeroOnFlush = Boolean(options.zeroOnFlush);
  }

  public pushBytes(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return;
    this.pending.push(chunk);
    this.pendingBytes += chunk.byteLength;
    if (this.pendingBytes >= this.flushBytes) {
      this.flush();
    }
  }

  public pushBlob(blob: Blob): void {
    if (blob.size === 0) return;
    if (this.pending.length > 0) {
      this.flush();
    }
    this.blobs.push(blob);
  }

  public flush(): void {
    if (this.pending.length === 0) return;
    const batchBlob = new Blob(this.pending as BlobPart[]);
    this.blobs.push(batchBlob);
    if (this.zeroOnFlush) {
      for (const buf of this.pending) {
        buf.fill(0);
      }
    }
    this.pending.length = 0;
    this.pendingBytes = 0;
  }

  public toBlob(mimeType: string): Blob {
    this.flush();
    const out = new Blob(this.blobs, { type: mimeType });
    this.blobs.length = 0;
    return out;
  }

  public clear(): void {
    if (this.zeroOnFlush) {
      for (const buf of this.pending) {
        buf.fill(0);
      }
    }
    this.pending.length = 0;
    this.pendingBytes = 0;
    this.blobs.length = 0;
  }
}
