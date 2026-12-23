import type {
  DecodeOptions,
  DecodeResult,
  EncodeOptions,
  EncodeResult,
  ErrorCode,
  ProgressUpdate,
} from '../core/types';

export type WorkerRequest =
  | {
      type: 'encode';
      jobId: number;
      options: EncodeOptions;
    }
  | {
      type: 'decode';
      jobId: number;
      options: DecodeOptions;
    }
  | {
      type: 'cancel';
      jobId: number;
    };

export type WorkerResponse =
  | {
      type: 'progress';
      jobId: number;
      progress: ProgressUpdate;
    }
  | {
      type: 'encode_done';
      jobId: number;
      result: EncodeResult;
    }
  | {
      type: 'decode_done';
      jobId: number;
      result: DecodeResult;
    }
  | {
      type: 'error';
      jobId: number;
      code: ErrorCode;
      message: string;
    };
