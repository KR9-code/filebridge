import { formatBytes } from '../core/format';
import type { ProgressUpdate } from '../core/types';
import { XIcon } from './Icons';

interface ProgressBannerProps {
  progress: ProgressUpdate;
  onCancel: () => void;
}

export function ProgressBanner({ progress, onCancel }: ProgressBannerProps) {
  return (
    <div className="progress-card" role="status" aria-live="polite">
      <div className="progress-top">
        <span>{progress.message}</span>
        <button
          type="button"
          className="btn btn--ghost btn--sm"
          onClick={onCancel}
        >
          <XIcon size={14} />
          <span>Cancel</span>
        </button>
      </div>
      <div
        className="progress-track"
        role="progressbar"
        aria-valuenow={progress.percent}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={progress.message}
      >
        <div className="progress-fill" style={{ width: `${progress.percent}%` }} />
      </div>
      <div className="progress-meta">
        <span>
          {formatBytes(progress.processedBytes)} / {formatBytes(progress.totalBytes)}
        </span>
        <span>{progress.percent}%</span>
      </div>
    </div>
  );
}
