import { useEffect, useMemo, useRef, useState } from 'react';
import { DEFAULT_KDF_PROFILE, KDF_PROFILES } from '../core/crypto';
import { formatBytes, formatDuration, formatNumber } from '../core/format';
import { evaluatePasswordStrength } from '../core/passwordStrength';
import { extractExtension } from '../core/sanitize';
import {
  CLIPBOARD_SOFT_LIMIT_BYTES,
  EXTENDED_MAX_FILE_SIZE_BYTES,
  FileBridgeError,
  MAX_FILE_SIZE_BYTES,
  type EncodeResult,
  type KdfProfileId,
  type OutputFormat,
  type ProgressUpdate,
} from '../core/types';
import { copyBlobToClipboard, copyTextToClipboard } from '../services/clipboardService';
import { revokeAllObjectUrls, triggerBlobDownload } from '../services/downloadManager';
import { validateFileForEncode, validateFolderForEncode } from '../services/fileValidator';
import {
  collectDroppedSelection,
  collectFolderFromFileList,
  type SelectedFolderBundle,
} from '../services/folderService';
import { codecClient } from '../services/workerClient';
import type { ToastTone } from '../hooks/useToast';
import { FileInfoCard } from './FileInfoCard';
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckIcon,
  ChevronDownIcon,
  CopyIcon,
  DownloadIcon,
  EyeIcon,
  EyeOffIcon,
  FileIcon,
  FolderIcon,
  InfoIcon,
  LockIcon,
  TrashIcon,
  UploadIcon,
  XCircleIcon,
} from './Icons';
import { ProgressBanner } from './ProgressBanner';

interface FileToTextWorkspaceProps {
  onToast: (tone: ToastTone, message: string) => void;
}

const FOLDER_PREVIEW_LIMIT = 50;

export function FileToTextWorkspace({ onToast }: FileToTextWorkspaceProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [selectedFolder, setSelectedFolder] = useState<SelectedFolderBundle | null>(null);
  const [folderPreviewExpanded, setFolderPreviewExpanded] = useState(false);
  const [fileWarning, setFileWarning] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [outputFormat, setOutputFormat] = useState<OutputFormat>('package');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [useXor, setUseXor] = useState(false);
  const [xorKey, setXorKey] = useState('');
  const [showXorKey, setShowXorKey] = useState(false);
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [kdfProfile, setKdfProfile] = useState<KdfProfileId>(DEFAULT_KDF_PROFILE);
  const [lineWrap, setLineWrap] = useState(true);
  const [allowExtendedSize, setAllowExtendedSize] = useState(false);
  const [pendingLargeSource, setPendingLargeSource] = useState<
    | { kind: 'file'; file: File }
    | { kind: 'folder'; folder: SelectedFolderBundle }
    | null
  >(null);

  const passwordStrength = useMemo(() => evaluatePasswordStrength(password), [password]);
  const passwordsMismatch =
    outputFormat === 'encrypted' && confirmPassword.length > 0 && password !== confirmPassword;

  const [isProcessing, setIsProcessing] = useState(false);
  const [progress, setProgress] = useState<ProgressUpdate | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<EncodeResult | null>(null);
  const [isCopying, setIsCopying] = useState(false);
  const [copiedTarget, setCopiedTarget] = useState<'output' | 'hash' | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const input = folderInputRef.current;
    if (input) {
      input.setAttribute('webkitdirectory', '');
      input.setAttribute('directory', '');
    }
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const flashCopied = (target: 'output' | 'hash') => {
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    setCopiedTarget(target);
    copyTimerRef.current = setTimeout(() => setCopiedTarget(null), 1800);
  };

  const handleSelectedFile = (file: File | null | undefined, extendedOverride = allowExtendedSize) => {
    if (!file) return;

    const validation = validateFileForEncode(file, extendedOverride);
    if (!validation.valid && validation.error) {
      setError(validation.error.message);
      setPendingLargeSource(validation.canUnlockExtended ? { kind: 'file', file } : null);
      setSelectedFile(null);
      setSelectedFolder(null);
      setFileWarning(null);
      setResult(null);
      onToast('error', validation.error.message);
      return;
    }

    setPendingLargeSource(null);
    setSelectedFolder(null);
    setFolderPreviewExpanded(false);
    setSelectedFile(file);
    setFileWarning(validation.warning ?? null);
    setError(null);
    setResult(null);
    onToast('info', `Selected "${file.name}" (${formatBytes(file.size)}).`);
  };

  const handleSelectedFolder = (
    folder: SelectedFolderBundle | null | undefined,
    extendedOverride = allowExtendedSize,
  ) => {
    if (!folder) return;

    const validation = validateFolderForEncode(folder, extendedOverride);
    if (!validation.valid && validation.error) {
      setError(validation.error.message);
      setPendingLargeSource(validation.canUnlockExtended ? { kind: 'folder', folder } : null);
      setSelectedFolder(null);
      setSelectedFile(null);
      setFileWarning(null);
      setResult(null);
      onToast('error', validation.error.message);
      return;
    }

    setPendingLargeSource(null);
    setSelectedFile(null);
    setSelectedFolder(folder);
    setFolderPreviewExpanded(false);
    setFileWarning(validation.warning ?? null);
    setError(null);
    setResult(null);
    onToast(
      'info',
      `Selected folder "${folder.folderName}" (${folder.fileCount} file${folder.fileCount === 1 ? '' : 's'}, ${formatBytes(folder.totalBytes)}).`,
    );
  };

  const handleEnableExtendedAndAccept = () => {
    setAllowExtendedSize(true);
    const pending = pendingLargeSource;
    setPendingLargeSource(null);
    if (!pending) return;
    if (pending.kind === 'file') {
      handleSelectedFile(pending.file, true);
    } else {
      handleSelectedFolder(pending.folder, true);
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    handleSelectedFile(file);
    // Reset value so re-selecting the exact same file fires onChange again
    e.target.value = '';
  };

  const handleFolderInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (files && files.length > 0) {
      const folder = collectFolderFromFileList(files);
      handleSelectedFolder(folder);
    }
    e.target.value = '';
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);

    void collectDroppedSelection(e.dataTransfer, allowExtendedSize).then(
      (selection) => {
        if (selection.kind === 'single-file') {
          handleSelectedFile(selection.file);
        } else if (selection.kind === 'folder') {
          handleSelectedFolder(selection.folder);
        }
      },
      (err) => {
        const message =
          err instanceof FileBridgeError
            ? err.message
            : 'Unable to read the dropped file or folder.';
        setError(message);
        onToast('error', message);
      },
    );
  };

  const hasSelection = selectedFile !== null || selectedFolder !== null;

  const handleConvert = async () => {
    if (!selectedFile && !selectedFolder) {
      setError('Select or drop a file or folder first.');
      onToast('warning', 'Select a file or folder to convert.');
      return;
    }

    if (outputFormat === 'encrypted') {
      if (password.length === 0) {
        const msg = 'Enter a password to encrypt this FileBridge package.';
        setError(msg);
        onToast('error', msg);
        return;
      }
      if (password !== confirmPassword) {
        const msg = 'Passwords do not match. Re-enter both password fields identically.';
        setError(msg);
        onToast('error', msg);
        return;
      }
    } else if (useXor && xorKey.length === 0) {
      const msg = 'XOR key cannot be empty. Enter a key or turn off XOR + Base64 mode.';
      setError(msg);
      setAdvancedOpen(true);
      onToast('error', msg);
      return;
    }

    setError(null);
    setResult(null);
    setIsProcessing(true);
    const totalInputBytes = selectedFolder ? selectedFolder.totalBytes : selectedFile!.size;
    setProgress({
      phase: selectedFolder
        ? 'archiving'
        : outputFormat === 'encrypted'
          ? 'deriving-key'
          : 'reading',
      processedBytes: 0,
      totalBytes: totalInputBytes,
      percent: 0,
      message: selectedFolder
        ? `Preparing folder "${selectedFolder.folderName}"…`
        : outputFormat === 'encrypted'
          ? 'Preparing password-based encryption…'
          : 'Starting local conversion…',
    });

    try {
      const encodeResult = await codecClient.encode(
        selectedFolder
          ? {
              file: new Blob([]),
              filename: selectedFolder.folderName,
              mimeType: 'application/zip',
              folderEntries: selectedFolder.entries,
              outputFormat,
              useXor: outputFormat !== 'encrypted' && useXor,
              xorKey: outputFormat !== 'encrypted' && useXor ? xorKey : undefined,
              lineWrap,
              password: outputFormat === 'encrypted' ? password : undefined,
              kdfProfile: outputFormat === 'encrypted' ? kdfProfile : undefined,
              allowExtendedSize,
            }
          : {
              file: selectedFile!,
              filename: selectedFile!.name,
              mimeType: selectedFile!.type || 'application/octet-stream',
              outputFormat,
              useXor: outputFormat !== 'encrypted' && useXor,
              xorKey: outputFormat !== 'encrypted' && useXor ? xorKey : undefined,
              lineWrap,
              password: outputFormat === 'encrypted' ? password : undefined,
              kdfProfile: outputFormat === 'encrypted' ? kdfProfile : undefined,
              allowExtendedSize,
            },
        (update) => setProgress(update),
      );

      setResult(encodeResult);
      if (encodeResult.isEncrypted) {
        // Clear password fields immediately after successful encryption (defense-in-depth)
        setPassword('');
        setConfirmPassword('');
      }
      onToast(
        'success',
        encodeResult.isEncrypted
          ? `Encrypted package ready (${formatDuration(encodeResult.durationMs)}).`
          : `Converted "${encodeResult.sanitizedFilename}" in ${formatDuration(encodeResult.durationMs)}.`,
      );
    } catch (err) {
      if (err instanceof FileBridgeError && err.code === 'CANCELLED') {
        onToast('info', 'Conversion cancelled.');
      } else {
        const message =
          err instanceof FileBridgeError
            ? err.message
            : 'Unable to convert file. Please check available browser memory and try again.';
        setError(message);
        onToast('error', message);
      }
    } finally {
      setIsProcessing(false);
      setProgress(null);
    }
  };

  const handleCancel = () => {
    codecClient.cancelActiveJob();
  };

  const handleCopyOutput = async () => {
    if (!result || isCopying) return;
    setIsCopying(true);
    try {
      await copyBlobToClipboard(result.blob);
      flashCopied('output');
      onToast(
        'success',
        `Copied full ${formatBytes(result.outputSizeBytes)} encoded text to clipboard.`,
      );
    } catch (err) {
      const message =
        err instanceof FileBridgeError
          ? err.message
          : 'Failed to copy text to clipboard. Use Download .txt instead.';
      onToast('error', message);
    } finally {
      setIsCopying(false);
    }
  };

  const handleCopyHash = async () => {
    if (!result) return;
    try {
      await copyTextToClipboard(result.sha256);
      flashCopied('hash');
      onToast('success', 'SHA-256 checksum copied.');
    } catch (err) {
      const message =
        err instanceof FileBridgeError ? err.message : 'Failed to copy checksum.';
      onToast('error', message);
    }
  };

  const handleDownloadTxt = () => {
    if (!result) return;
    try {
      const savedName = triggerBlobDownload(result.blob, result.suggestedTxtFilename);
      onToast('success', `Download started: ${savedName}`);
    } catch (err) {
      const message =
        err instanceof FileBridgeError ? err.message : 'Failed to start download.';
      onToast('error', message);
    }
  };

  const handleClear = () => {
    if (isProcessing) {
      codecClient.cancelActiveJob();
    } else {
      codecClient.resetWorker();
    }
    revokeAllObjectUrls();
    setSelectedFile(null);
    setSelectedFolder(null);
    setPendingLargeSource(null);
    setFolderPreviewExpanded(false);
    setFileWarning(null);
    setResult(null);
    setError(null);
    setProgress(null);
    setIsCopying(false);
    setCopiedTarget(null);
    setXorKey('');
    setPassword('');
    setConfirmPassword('');
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
    if (folderInputRef.current) {
      folderInputRef.current.value = '';
    }
  };

  const selectedExtension = selectedFile ? extractExtension(selectedFile.name) : '';
  const selectedMime = selectedFile ? selectedFile.type || 'application/octet-stream' : '';
  const folderItemSummary = selectedFolder
    ? `${formatNumber(selectedFolder.fileCount)} file${selectedFolder.fileCount === 1 ? '' : 's'}${
        selectedFolder.directoryCount > 0
          ? `, ${formatNumber(selectedFolder.directoryCount)} empty folder${
              selectedFolder.directoryCount === 1 ? '' : 's'
            }`
          : ''
      }`
    : '';
  const activeEncodingLabel =
    outputFormat === 'encrypted'
      ? 'FILEBRIDGE/ENC/1 (AES-256-GCM)'
      : useXor
        ? outputFormat === 'package'
          ? 'FILEBRIDGE/1 (XOR + Base64)'
          : 'Raw XOR + Base64'
        : outputFormat === 'package'
          ? 'FILEBRIDGE/1 (Base64)'
          : 'Raw Base64';

  const strengthTone =
    passwordStrength.score >= 4
      ? 'very-strong'
      : passwordStrength.score === 3
        ? 'strong'
        : passwordStrength.score === 2
          ? 'fair'
          : 'weak';

  return (
    <div className="panel-card" role="tabpanel" id="panel-encode" aria-labelledby="tab-encode">
      <div className="section-header">
        <div>
          <h2 className="section-title">Convert File or Folder to Text</h2>
          <p className="section-subtitle">
            Turn any binary file or nested folder into portable Base64 text or a self-describing FileBridge package.
          </p>
        </div>
        {(hasSelection || result) && (
          <button type="button" className="btn btn--ghost btn--sm" onClick={handleClear}>
            <TrashIcon size={14} />
            <span>Clear</span>
          </button>
        )}
      </div>

      {/* Hidden File & Folder Pickers */}
      <input
        ref={fileInputRef}
        type="file"
        className="sr-only"
        aria-label="Choose a file to encode"
        data-testid="encode-file-input"
        onChange={handleFileInputChange}
      />
      <input
        ref={folderInputRef}
        type="file"
        multiple
        className="sr-only"
        aria-label="Choose a folder to encode"
        data-testid="encode-folder-input"
        onChange={handleFolderInputChange}
      />

      <div
        className={`dropzone ${isDragging ? 'dropzone--dragging' : ''} ${hasSelection ? 'dropzone--compact' : ''}`}
        onClick={(e) => {
          if ((e.target as HTMLElement).closest('button')) return;
          fileInputRef.current?.click();
        }}
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
      >
        <div className="dropzone-icon">
          {selectedFolder ? <FolderIcon size={20} /> : <UploadIcon size={20} />}
        </div>
        <div style={{ flex: hasSelection ? 1 : undefined, minWidth: 0 }}>
          <p className="dropzone-title">
            {selectedFolder
              ? 'Drop another file or folder to replace'
              : selectedFile
                ? 'Drop another file or folder to replace'
                : 'Drop any file or folder here'}
          </p>
          <p className="dropzone-hint">
            Any single file, nested folder (auto-packed as .zip), zero-byte or unknown binaries — max{' '}
            {formatBytes(allowExtendedSize ? EXTENDED_MAX_FILE_SIZE_BYTES : MAX_FILE_SIZE_BYTES)}.
          </p>
        </div>
        <div className="dropzone-actions">
          <button
            type="button"
            className="btn btn--secondary btn--sm"
            onClick={(e) => {
              e.stopPropagation();
              fileInputRef.current?.click();
            }}
            data-testid="choose-file-btn"
          >
            <FileIcon size={14} />
            <span>Choose File</span>
          </button>
          <button
            type="button"
            className="btn btn--secondary btn--sm"
            onClick={(e) => {
              e.stopPropagation();
              folderInputRef.current?.click();
            }}
            data-testid="choose-folder-btn"
          >
            <FolderIcon size={14} />
            <span>Choose Folder</span>
          </button>
        </div>
      </div>

      {/* Selected file or folder metadata */}
      {selectedFile && (
        <FileInfoCard
          filename={selectedFile.name}
          extension={selectedExtension}
          mimeType={selectedMime}
          sizeBytes={selectedFile.size}
          encodingLabel={activeEncodingLabel}
        />
      )}

      {selectedFolder && (
        <>
          <FileInfoCard
            isFolder
            filename={selectedFolder.archiveFilename}
            extension=".zip"
            mimeType="application/zip"
            sizeBytes={selectedFolder.totalBytes}
            itemSummary={folderItemSummary}
            encodingLabel={activeEncodingLabel}
          />
          <div className="folder-tree-card" data-testid="folder-preview-list">
            <div className="folder-tree-header">
              <span className="folder-tree-title">
                <FolderIcon size={15} />
                <span>Folder Contents ({folderItemSummary})</span>
              </span>
              {selectedFolder.entries.length > FOLDER_PREVIEW_LIMIT && (
                <button
                  type="button"
                  className="btn btn--ghost btn--sm"
                  onClick={() => setFolderPreviewExpanded((prev) => !prev)}
                >
                  {folderPreviewExpanded
                    ? 'Show fewer'
                    : `Show all (${selectedFolder.entries.length})`}
                </button>
              )}
            </div>
            <ul className="folder-tree-list">
              {(folderPreviewExpanded
                ? selectedFolder.entries
                : selectedFolder.entries.slice(0, FOLDER_PREVIEW_LIMIT)
              ).map((entry, idx) => (
                <li key={`${entry.relativePath}-${idx}`} className="folder-tree-row">
                  <span className="folder-tree-path" title={entry.relativePath}>
                    {entry.isDirectory ? <FolderIcon size={13} /> : <FileIcon size={13} />}
                    <span>
                      {entry.relativePath}
                      {entry.isDirectory ? '/' : ''}
                    </span>
                  </span>
                  <span className="folder-tree-meta">
                    {entry.isDirectory ? 'Empty folder' : formatBytes(entry.file?.size ?? 0)}
                  </span>
                </li>
              ))}
            </ul>
            {!folderPreviewExpanded && selectedFolder.entries.length > FOLDER_PREVIEW_LIMIT && (
              <div className="field-hint">
                + {formatNumber(selectedFolder.entries.length - FOLDER_PREVIEW_LIMIT)} more items included in archive.
              </div>
            )}
          </div>
        </>
      )}

      {fileWarning && (
        <div className="callout callout--warning" role="note">
          <AlertTriangleIcon size={17} />
          <div>{fileWarning}</div>
        </div>
      )}

      {/* Output format selector */}
      <div className="field-group">
        <span className="field-label">Transfer Mode</span>
        <div className="option-grid option-grid--three" role="radiogroup" aria-label="Output format">
          <button
            type="button"
            role="radio"
            aria-checked={outputFormat === 'raw'}
            className={`option-card ${outputFormat === 'raw' ? 'option-card--selected' : ''}`}
            onClick={() => {
              setOutputFormat('raw');
              setError(null);
            }}
          >
            <span className="option-card-header">
              <span>Standard Base64</span>
            </span>
            <span className="option-card-desc">
              Raw Base64 text only — no metadata header or checksum. Maximum external tool compatibility.
            </span>
          </button>

          <button
            type="button"
            role="radio"
            aria-checked={outputFormat === 'package'}
            className={`option-card ${outputFormat === 'package' ? 'option-card--selected' : ''}`}
            onClick={() => {
              setOutputFormat('package');
              setError(null);
            }}
          >
            <span className="option-card-header">
              <span>FileBridge Package</span>
              <span className="recommended-tag">Metadata</span>
            </span>
            <span className="option-card-desc">
              Preserves filename, MIME type, byte size, and SHA-256 checksum (FILEBRIDGE/1, unencrypted).
            </span>
          </button>

          <button
            type="button"
            role="radio"
            aria-checked={outputFormat === 'encrypted'}
            className={`option-card ${outputFormat === 'encrypted' ? 'option-card--encrypted-selected' : ''}`}
            onClick={() => {
              setOutputFormat('encrypted');
              setUseXor(false);
              setXorKey('');
              setError(null);
            }}
          >
            <span className="option-card-header">
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <LockIcon size={14} />
                <span>Encrypted Package</span>
              </span>
              <span className="encrypted-tag">AES-256</span>
            </span>
            <span className="option-card-desc">
              Password-protects the entire file &amp; metadata with AES-256-GCM + Argon2id (FILEBRIDGE/ENC/1).
            </span>
          </button>
        </div>
      </div>

      {/* Password protection controls for Encrypted FileBridge Package */}
      {outputFormat === 'encrypted' && (
        <div className="password-panel" data-testid="password-protection-panel">
          <div className="password-panel-title">
            <LockIcon size={16} />
            <span>Password Protection (AES-256-GCM + Argon2id)</span>
          </div>

          <div className="callout callout--warning" role="note">
            <AlertTriangleIcon size={17} />
            <div>
              <strong>If you lose this password, FileBridge cannot recover your file.</strong>{' '}
              Share the password with the recipient over a separate trusted channel. Encryption protects confidentiality in transit, not on a compromised computer.
            </div>
          </div>

          <div className="password-grid">
            <div className="field-group">
              <label htmlFor="encode-password" className="field-label">
                Password
              </label>
              <div className="input-row">
                <input
                  id="encode-password"
                  type={showPassword ? 'text' : 'password'}
                  className="text-input text-input--mono"
                  placeholder="Enter a strong password or passphrase"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    setError(null);
                  }}
                  data-testid="encode-password-input"
                  autoComplete="off"
                  data-lpignore="true"
                  data-1p-ignore="true"
                  spellCheck={false}
                />
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOffIcon size={16} /> : <EyeIcon size={16} />}
                </button>
              </div>
            </div>

            <div className="field-group">
              <label htmlFor="encode-confirm-password" className="field-label">
                Confirm Password
              </label>
              <input
                id="encode-confirm-password"
                type={showPassword ? 'text' : 'password'}
                className="text-input text-input--mono"
                placeholder="Re-enter password"
                value={confirmPassword}
                onChange={(e) => {
                  setConfirmPassword(e.target.value);
                  setError(null);
                }}
                data-testid="encode-confirm-password-input"
                autoComplete="off"
                data-lpignore="true"
                data-1p-ignore="true"
                aria-invalid={passwordsMismatch}
                aria-describedby={passwordsMismatch ? 'password-mismatch-error' : undefined}
                spellCheck={false}
              />
              {passwordsMismatch && (
                <span
                  id="password-mismatch-error"
                  className="field-hint"
                  style={{ color: 'var(--status-error)' }}
                >
                  Passwords do not match.
                </span>
              )}
            </div>
          </div>

          <div className="strength-meter" aria-live="polite">
            <div className="strength-segments" aria-hidden="true">
              {[1, 2, 3, 4].map((level) => (
                <div
                  key={level}
                  className={`strength-segment ${
                    passwordStrength.score >= level ? `strength-segment--${strengthTone}` : ''
                  }`}
                />
              ))}
            </div>
            <div className="strength-label-row">
              <span className="field-hint">{passwordStrength.guidance}</span>
              {password.length > 0 && (
                <span className={`strength-badge strength-badge--${strengthTone}`}>
                  {passwordStrength.label}
                </span>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Advanced settings (KDF profile for encrypted mode, XOR for non-encrypted, line wrapping) */}
      <div className="advanced-box">
        <button
          type="button"
          className="advanced-toggle"
          onClick={() => setAdvancedOpen((prev) => !prev)}
          aria-expanded={advancedOpen}
        >
          <span>
            Advanced Settings
            {outputFormat === 'encrypted'
              ? ` (${kdfProfile === 'pbkdf2-compat' ? 'PBKDF2' : 'Argon2id'})`
              : useXor
                ? ' (XOR + Base64 active)'
                : ''}
          </span>
          <span
            style={{
              display: 'inline-flex',
              transform: advancedOpen ? 'rotate(180deg)' : 'rotate(0deg)',
              transition: 'transform 0.15s ease',
            }}
          >
            <ChevronDownIcon size={16} />
          </span>
        </button>

        {advancedOpen && (
          <div className="advanced-body">
            {outputFormat === 'encrypted' ? (
              <div className="field-group">
                <label htmlFor="kdf-profile" className="field-label">
                  Key Derivation Profile (KDF)
                </label>
                <select
                  id="kdf-profile"
                  className="select-input"
                  value={kdfProfile}
                  onChange={(e) => setKdfProfile(e.target.value as KdfProfileId)}
                  data-testid="kdf-profile-select"
                >
                  {(Object.keys(KDF_PROFILES) as KdfProfileId[]).map((id) => (
                    <option key={id} value={id}>
                      {KDF_PROFILES[id].label}
                    </option>
                  ))}
                </select>
                <span className="field-hint">{KDF_PROFILES[kdfProfile].description}</span>
              </div>
            ) : (
              <>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={useXor}
                    onChange={(e) => {
                      setUseXor(e.target.checked);
                      if (!e.target.checked) setXorKey('');
                      setError(null);
                    }}
                  />
                  <span>
                    <strong>Enable XOR + Base64 mode</strong>
                    <div className="field-hint">
                      Applies deterministic repeating-key UTF-8 XOR before Base64 encoding. Key is never stored or saved in the package.
                    </div>
                  </span>
                </label>

                {useXor && (
                  <>
                    <div className="callout callout--warning" role="note">
                      <AlertTriangleIcon size={17} />
                      <div>
                        <strong>Not secure encryption:</strong> XOR is reversible obfuscation only, and Base64 is plain encoding. Use <strong>Encrypted Package</strong> (AES-256-GCM) to protect sensitive files.
                      </div>
                    </div>

                    <div className="field-group">
                      <label htmlFor="encode-xor-key" className="field-label">
                        XOR Key (UTF-8)
                      </label>
                      <div className="input-row">
                        <input
                          id="encode-xor-key"
                          type={showXorKey ? 'text' : 'password'}
                          className="text-input text-input--mono"
                          placeholder="Enter key (must match when decoding)"
                          value={xorKey}
                          onChange={(e) => {
                            setXorKey(e.target.value);
                            setError(null);
                          }}
                          autoComplete="off"
                          spellCheck={false}
                        />
                        <button
                          type="button"
                          className="icon-btn"
                          onClick={() => setShowXorKey((prev) => !prev)}
                          aria-label={showXorKey ? 'Hide XOR key' : 'Show XOR key'}
                        >
                          {showXorKey ? <EyeOffIcon size={16} /> : <EyeIcon size={16} />}
                        </button>
                      </div>
                      <span className="field-hint">
                        The receiver must enter this exact key when decoding. It is never included in exported text.
                      </span>
                    </div>
                  </>
                )}
              </>
            )}

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={lineWrap}
                onChange={(e) => setLineWrap(e.target.checked)}
              />
              <span>
                <strong>Wrap lines at 76 characters</strong>
                <div className="field-hint">
                  Recommended for pasting into email, chat apps, or text editors that dislike single giant lines.
                </div>
              </span>
            </label>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={allowExtendedSize}
                onChange={(e) => {
                  const next = e.target.checked;
                  setAllowExtendedSize(next);
                  if (!next && selectedFile && selectedFile.size > MAX_FILE_SIZE_BYTES) {
                    setSelectedFile(null);
                    setResult(null);
                  }
                  if (!next && selectedFolder && selectedFolder.totalBytes > MAX_FILE_SIZE_BYTES) {
                    setSelectedFolder(null);
                    setResult(null);
                  }
                }}
                data-testid="encode-extended-size-checkbox"
              />
              <span>
                <strong>Extended Large-File Mode (up to {formatBytes(EXTENDED_MAX_FILE_SIZE_BYTES)})</strong>
                <div className="field-hint">
                  Default tested limit is {formatBytes(MAX_FILE_SIZE_BYTES)}. Experimental — recommended in a fresh tab on 64-bit desktop browsers with sufficient RAM and free temp disk space.
                </div>
              </span>
            </label>
          </div>
        )}
      </div>

      {/* Primary action */}
      <div className="btn-row">
        <button
          type="button"
          className="btn btn--primary"
          disabled={!hasSelection || isProcessing}
          onClick={() => void handleConvert()}
        >
          <span>
            {isProcessing
              ? outputFormat === 'encrypted'
                ? 'Encrypting…'
                : 'Converting…'
              : selectedFolder
                ? outputFormat === 'encrypted'
                  ? 'Encrypt Folder to Text'
                  : 'Convert Folder to Text'
                : outputFormat === 'encrypted'
                  ? 'Encrypt & Convert to Text'
                  : 'Convert to Text'}
          </span>
          <ArrowRightIcon size={16} />
        </button>

        {hasSelection && !isProcessing && (
          <button type="button" className="btn btn--secondary" onClick={handleClear}>
            <TrashIcon size={15} />
            <span>{selectedFolder ? 'Clear Folder' : 'Clear File'}</span>
          </button>
        )}
      </div>

      {/* Progress */}
      {progress && <ProgressBanner progress={progress} onCancel={handleCancel} />}

      {/* Error */}
      {error && (
        <div className="callout callout--error" role="alert">
          <XCircleIcon size={17} />
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'flex-start' }}>
            <div>{error}</div>
            {pendingLargeSource && (
              <button
                type="button"
                className="btn btn--secondary btn--sm"
                onClick={handleEnableExtendedAndAccept}
                data-testid="unlock-extended-encode-btn"
              >
                Enable Extended Mode (up to {formatBytes(EXTENDED_MAX_FILE_SIZE_BYTES)})
              </button>
            )}
          </div>
        </div>
      )}

      {/* Encoded Output */}
      {result && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div className="callout callout--success" role="status">
            <InfoIcon size={17} />
            <div>
              <div className="callout-title">
                {result.isEncrypted ? 'Encrypted package ready' : 'Conversion complete'} (
                {formatDuration(result.durationMs)})
              </div>
              <div>
                {result.isFolderArchive && typeof result.folderRawSizeBytes === 'number'
                  ? `Folder (${formatNumber(result.folderFileCount ?? 0)} file${result.folderFileCount === 1 ? '' : 's'}): ${formatBytes(result.folderRawSizeBytes)} → Archive: ${formatBytes(result.originalSizeBytes)} → Text: ${formatBytes(result.outputSizeBytes)}`
                  : `Original: ${formatBytes(result.originalSizeBytes)} → Text output: ${formatBytes(result.outputSizeBytes)}`}
                {result.kdfSummary ? ` · ${result.kdfSummary}` : ''}
                {result.totalChunks ? ` · ${result.totalChunks} auth chunk(s)` : ''}
                {' · '}SHA-256:{' '}
                <code style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
                  {result.sha256.slice(0, 16)}…
                </code>
              </div>
            </div>
          </div>

          {result.isPreviewTruncated && result.outputSizeBytes > CLIPBOARD_SOFT_LIMIT_BYTES ? (
            <div className="callout callout--warning" role="note" data-testid="large-output-warning">
              <AlertTriangleIcon size={18} />
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, width: '100%' }}>
                <div>
                  <div className="callout-title">
                    Too large to copy as text ({formatBytes(result.outputSizeBytes)}) — save as .txt file
                  </div>
                  <div>
                    Do not copy from the partial preview below (it is truncated and cannot be decoded). Click{' '}
                    <strong>{result.isEncrypted ? 'Download Encrypted .txt' : 'Download .txt'}</strong> below, transfer the{' '}
                    <code>.txt</code> file, then open the <strong>Text → File</strong> tab and click{' '}
                    <strong>Import .txt</strong>.
                  </div>
                </div>
                <div>
                  <button
                    type="button"
                    className="btn btn--primary"
                    onClick={handleDownloadTxt}
                  >
                    <DownloadIcon size={16} />
                    <span>{result.isEncrypted ? 'Download Encrypted .txt' : 'Download .txt'}</span>
                  </button>
                </div>
              </div>
            </div>
          ) : (
            result.isPreviewTruncated && (
              <div className="callout callout--info" role="note">
                <InfoIcon size={17} />
                <div>
                  Showing a partial preview to keep your browser fast. Click <strong>Copy</strong> to copy the full{' '}
                  <strong>{formatBytes(result.outputSizeBytes)}</strong> text (or{' '}
                  <strong>{result.isEncrypted ? 'Download Encrypted .txt' : 'Download .txt'}</strong>), then use{' '}
                  <strong>Paste</strong> or <code>Ctrl+V</code> on the <strong>Text → File</strong> tab.
                </div>
              </div>
            )
          )}

          <div className="editor-wrapper">
            <div className="editor-toolbar">
              <div className="editor-stats">
                {result.isPreviewTruncated && (
                  <span className="preview-only-badge">
                    {result.outputSizeBytes > CLIPBOARD_SOFT_LIMIT_BYTES
                      ? 'PARTIAL PREVIEW ONLY'
                      : 'PARTIAL PREVIEW'}
                  </span>
                )}
                <span>
                  {result.outputFormat === 'encrypted'
                    ? 'FILEBRIDGE/ENC/1 · AES-256-GCM'
                    : result.outputFormat === 'package'
                      ? 'FILEBRIDGE/1'
                      : 'RAW BASE64'}
                </span>
                <span>{formatNumber(result.totalChars)} chars</span>
                <span>{formatBytes(result.outputSizeBytes)}</span>
              </div>
              {!(result.isPreviewTruncated && result.outputSizeBytes > CLIPBOARD_SOFT_LIMIT_BYTES) && (
                <div className="btn-row" style={{ gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn--secondary btn--sm"
                    disabled={isCopying}
                    onClick={() => void handleCopyOutput()}
                    title="Copy full encoded output"
                  >
                    {copiedTarget === 'output' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
                    <span>
                      {isCopying ? 'Copying…' : copiedTarget === 'output' ? 'Copied' : 'Copy'}
                    </span>
                  </button>
                  <button
                    type="button"
                    className="btn btn--primary btn--sm"
                    onClick={handleDownloadTxt}
                  >
                    <DownloadIcon size={14} />
                    <span>{result.isEncrypted ? 'Download Encrypted .txt' : 'Download .txt'}</span>
                  </button>
                </div>
              )}
            </div>
            <textarea
              className={`editor-textarea${
                result.isPreviewTruncated && result.outputSizeBytes > CLIPBOARD_SOFT_LIMIT_BYTES
                  ? ' editor-textarea--preview'
                  : ''
              }`}
              readOnly
              value={result.previewText}
              onCopy={(e) => {
                if (!result.isPreviewTruncated) return;
                e.preventDefault();
                if (result.outputSizeBytes <= CLIPBOARD_SOFT_LIMIT_BYTES) {
                  void handleCopyOutput();
                } else {
                  const dlLabel = result.isEncrypted ? 'Download Encrypted .txt' : 'Download .txt';
                  onToast(
                    'warning',
                    `Preview is truncated and cannot be decoded. Click ${dlLabel} to save the full ${formatBytes(result.outputSizeBytes)} file, then use Import .txt on Text → File.`,
                  );
                }
              }}
              aria-label="Encoded output text"
              data-testid="encode-output-textarea"
              spellCheck={false}
            />
          </div>

          <div className="hash-row">
            <div style={{ minWidth: 0 }}>
              <span className="meta-label" style={{ marginRight: 8 }}>
                Original SHA-256
              </span>
              <span className="hash-text" data-testid="encode-sha256">
                {result.sha256}
              </span>
            </div>
            <button
              type="button"
              className="btn btn--ghost btn--sm"
              onClick={() => void handleCopyHash()}
            >
              {copiedTarget === 'hash' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
              <span>{copiedTarget === 'hash' ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
