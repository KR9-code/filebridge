/// <reference lib="webworker" />

import { decodeTextEngine, encodeFileEngine } from '../core/engine';
import { FileBridgeError, type ProgressUpdate } from '../core/types';
import type { WorkerRequest, WorkerResponse } from './protocol';

const ctx: DedicatedWorkerGlobalScope = self as unknown as DedicatedWorkerGlobalScope;

const cancelledJobs = new Set<number>();

function post(message: WorkerResponse): void {
  ctx.postMessage(message);
}

function makeThrottledReporter(jobId: number): (progress: ProgressUpdate) => void {
  let lastSentAt = 0;
  return (progress: ProgressUpdate) => {
    const now = performance.now();
    if (progress.percent === 100 || progress.phase === 'finalizing' || now - lastSentAt >= 60) {
      lastSentAt = now;
      post({ type: 'progress', jobId, progress });
    }
  };
}

ctx.addEventListener('message', (event: MessageEvent<WorkerRequest>) => {
  const data = event.data;

  if (data.type === 'cancel') {
    cancelledJobs.add(data.jobId);
    return;
  }

  const { jobId } = data;
  const isCancelled = () => cancelledJobs.has(jobId);
  const onProgress = makeThrottledReporter(jobId);

  const run = async (): Promise<void> => {
    try {
      if (data.type === 'encode') {
        const result = await encodeFileEngine(data.options, { onProgress, isCancelled });
        post({ type: 'encode_done', jobId, result });
      } else {
        const result = await decodeTextEngine(data.options, { onProgress, isCancelled });
        post({ type: 'decode_done', jobId, result });
      }
    } catch (err) {
      if (err instanceof FileBridgeError) {
        post({ type: 'error', jobId, code: err.code, message: err.message });
      } else {
        const message = err instanceof Error ? err.message : 'An unexpected processing error occurred.';
        post({ type: 'error', jobId, code: 'UNKNOWN_ERROR', message });
      }
    } finally {
      cancelledJobs.delete(jobId);
    }
  };

  void run();
});
