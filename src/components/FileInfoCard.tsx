import { formatBytes, formatNumber } from '../core/format';
import { CheckIcon, CopyIcon, FileIcon, FolderIcon } from './Icons';

interface FileInfoCardProps {
  filename: string;
  extension: string;
  mimeType: string;
  sizeBytes: number;
  encodingLabel?: string;
  sha256?: string;
  sha256Label?: string;
  onCopyHash?: () => void;
  hashCopied?: boolean;
  action?: React.ReactNode;
  isFolder?: boolean;
  itemSummary?: string;
}

export function FileInfoCard({
  filename,
  extension,
  mimeType,
  sizeBytes,
  encodingLabel,
  sha256,
  sha256Label = 'SHA-256',
  onCopyHash,
  hashCopied = false,
  action,
  isFolder = false,
  itemSummary,
}: FileInfoCardProps) {
  return (
    <div className="file-card" data-testid="file-info-card">
      <div className="file-card-top">
        <div className="file-card-title-group">
          <div className="file-badge-icon">
            {isFolder ? <FolderIcon size={18} /> : <FileIcon size={18} />}
          </div>
          <div style={{ minWidth: 0 }}>
            <div className="file-name" title={filename}>
              {filename}
            </div>
            <div className="field-hint">
              {itemSummary ? `${itemSummary} · ` : ''}
              {formatBytes(sizeBytes)} ({formatNumber(sizeBytes)} bytes)
            </div>
          </div>
        </div>
        {action}
      </div>

      <div className="file-meta-grid">
        <div className="meta-item">
          <span className="meta-label">Extension</span>
          <span className="meta-value">{extension || '(none)'}</span>
        </div>
        <div className="meta-item">
          <span className="meta-label">MIME Type</span>
          <span className="meta-value">{mimeType || 'application/octet-stream'}</span>
        </div>
        <div className="meta-item">
          <span className="meta-label">File Size</span>
          <span className="meta-value">{formatBytes(sizeBytes)}</span>
        </div>
        {encodingLabel && (
          <div className="meta-item">
            <span className="meta-label">Encoding</span>
            <span className="meta-value">{encodingLabel}</span>
          </div>
        )}
      </div>

      {sha256 && (
        <div className="hash-row">
          <div style={{ minWidth: 0 }}>
            <span className="meta-label" style={{ marginRight: 8 }}>
              {sha256Label}
            </span>
            <span className="hash-text" data-testid="file-sha256">
              {sha256}
            </span>
          </div>
          {onCopyHash && (
            <button
              type="button"
              className="btn btn--ghost btn--sm"
              onClick={onCopyHash}
              aria-label={`Copy ${sha256Label} checksum`}
            >
              {hashCopied ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
              <span>{hashCopied ? 'Copied' : 'Copy'}</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
}
