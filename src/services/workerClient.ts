import { decodeTextEngine, encodeFileEngine } from '../core/engine';
import {
  FileBridgeError,
  type DecodeOptions,
  type DecodeResult,
  type EncodeOptions,
  type EncodeResult,
  type ProgressUpdate,
} from '../core/types';
import type { WorkerRequest, WorkerResponse } from '../workers/protocol';

interface PendingJob<T> {
  jobId: number;
  resolve: (value: T) => void;
  reject: (reason: unknown) => void;
  onProgress?: (progress: ProgressUpdate) => void;
  cancelFallback?: () => void;
  /** Terminate worker after completion to reclaim Argon2id WASM linear memory & residual state */
  terminateAfterDone: boolean;
}

/**
 * Manages a dedicated Web Worker for heavy encode/decode jobs so the UI stays
 * responsive even for tens of megabytes. Falls back cleanly to direct async
 * engine execution when Web Workers are unavailable (e.g. restricted browsers/jsdom).
 */
class CodecWorkerClient {
  private worker: Worker | null = null;
  private workerSupported: boolean | null = null;
  private nextJobId = 1;
  private activeJob: PendingJob<unknown> | null = null;

  private ensureWorker(): Worker | null {
    if (this.workerSupported === false) return null;
    if (this.worker) return this.worker;

    if (typeof Worker === 'undefined') {
      this.workerSupported = false;
      return null;
    }

    try {
      const worker = new Worker(new URL('../workers/codec.worker.ts', import.meta.url), {
        type: 'module',
      });

      worker.addEventListener('message', (event: MessageEvent<WorkerResponse>) => {
        this.handleMessage(event.data);
      });

      worker.addEventListener('error', (event) => {
        const job = this.activeJob;
        this.terminateWorker();
        if (job) {
          this.activeJob = null;
          job.reject(
            new FileBridgeError(
              'UNKNOWN_ERROR',
              event.message || 'Background worker encountered an error. Please try again.',
            ),
          );
        }
      });

      worker.addEventListener('messageerror', () => {
        const job = this.activeJob;
        this.terminateWorker();
        if (job) {
          this.activeJob = null;
          job.reject(
            new FileBridgeError(
              'UNKNOWN_ERROR',
              'Background worker message could not be deserialized. Please try again.',
            ),
          );
        }
      });

      this.worker = worker;
      this.workerSupported = true;
      return worker;
    } catch {
      this.workerSupported = false;
      return null;
    }
  }

  private terminateWorker(): void {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
  }

  private handleMessage(msg: WorkerResponse): void {
    const job = this.activeJob;
    if (!job || job.jobId !== msg.jobId) return;

    if (msg.type === 'progress') {
      job.onProgress?.(msg.progress);
      return;
    }

    this.activeJob = null;

    if (msg.type === 'encode_done') {
      if (job.terminateAfterDone || msg.result.isEncrypted) {
        this.terminateWorker();
      }
      job.resolve(msg.result);
    } else if (msg.type === 'decode_done') {
      if (job.terminateAfterDone || msg.result.isEncrypted) {
        this.terminateWorker();
      }
      job.resolve(msg.result);
    } else {
      if (job.terminateAfterDone) {
        this.terminateWorker();
      }
      job.reject(new FileBridgeError(msg.code, msg.message));
    }
  }

  public cancelActiveJob(): void {
    const job = this.activeJob;
    if (!job) return;
    this.activeJob = null;

    if (job.cancelFallback) {
      job.cancelFallback();
    } else if (this.worker) {
      const cancelMsg: WorkerRequest = { type: 'cancel', jobId: job.jobId };
      this.worker.postMessage(cancelMsg);
      // Terminate immediately so large synchronous loops abort cleanly and free memory
      this.terminateWorker();
    }

    job.reject(new FileBridgeError('CANCELLED', 'Operation cancelled by user.'));
  }

  public encode(
    options: EncodeOptions,
    onProgress?: (progress: ProgressUpdate) => void,
  ): Promise<EncodeResult> {
    if (this.activeJob) {
      this.cancelActiveJob();
    }

    const jobId = this.nextJobId++;
    const terminateAfterDone = options.outputFormat === 'encrypted';
    const worker = this.ensureWorker();

    if (worker) {
      return new Promise<EncodeResult>((resolve, reject) => {
        this.activeJob = {
          jobId,
          resolve: resolve as (value: unknown) => void,
          reject,
          onProgress,
          terminateAfterDone,
        };
        const msg: WorkerRequest = { type: 'encode', jobId, options };
        worker.postMessage(msg);
      });
    }

    // Fallback when Worker API is unavailable
    let cancelled = false;
    return new Promise<EncodeResult>((resolve, reject) => {
      this.activeJob = {
        jobId,
        resolve: resolve as (value: unknown) => void,
        reject,
        onProgress,
        terminateAfterDone,
        cancelFallback: () => {
          cancelled = true;
        },
      };

      void encodeFileEngine(options, {
        onProgress,
        isCancelled: () => cancelled,
      }).then(
        (result) => {
          if (this.activeJob?.jobId === jobId) {
            this.activeJob = null;
            resolve(result);
          }
        },
        (err) => {
          if (this.activeJob?.jobId === jobId) {
            this.activeJob = null;
            reject(err);
          }
        },
      );
    });
  }

  public decode(
    options: DecodeOptions,
    onProgress?: (progress: ProgressUpdate) => void,
  ): Promise<DecodeResult> {
    if (this.activeJob) {
      this.cancelActiveJob();
    }

    const jobId = this.nextJobId++;
    const terminateAfterDone = Boolean(options.password && options.password.length > 0);
    const worker = this.ensureWorker();

    if (worker) {
      return new Promise<DecodeResult>((resolve, reject) => {
        this.activeJob = {
          jobId,
          resolve: resolve as (value: unknown) => void,
          reject,
          onProgress,
          terminateAfterDone,
        };
        const msg: WorkerRequest = { type: 'decode', jobId, options };
        worker.postMessage(msg);
      });
    }

    let cancelled = false;
    return new Promise<DecodeResult>((resolve, reject) => {
      this.activeJob = {
        jobId,
        resolve: resolve as (value: unknown) => void,
        reject,
        onProgress,
        terminateAfterDone,
        cancelFallback: () => {
          cancelled = true;
        },
      };

      void decodeTextEngine(options, {
        onProgress,
        isCancelled: () => cancelled,
      }).then(
        (result) => {
          if (this.activeJob?.jobId === jobId) {
            this.activeJob = null;
            resolve(result);
          }
        },
        (err) => {
          if (this.activeJob?.jobId === jobId) {
            this.activeJob = null;
            reject(err);
          }
        },
      );
    });
  }

  /** Terminates any idle worker to immediately free WASM memory and residual state. */
  public resetWorker(): void {
    if (!this.activeJob) {
      this.terminateWorker();
    }
  }

  public dispose(): void {
    this.cancelActiveJob();
    this.terminateWorker();
  }
}

export const codecClient = new CodecWorkerClient();
