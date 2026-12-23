import { useEffect, useMemo, useRef, useState } from 'react';
import { DEFAULT_KDF_PROFILE, KDF_PROFILES } from '../core/crypto';
import { formatBytes, formatDuration, formatNumber } from '../core/format';
import { evaluatePasswordStrength } from '../core/passwordStrength';
import { extractExtension } from '../core/sanitize';
import {
  CLIPBOARD_SOFT_LIMIT_BYTES,
  FileBridgeError,
  type EncodeResult,
  type KdfProfileId,
  type OutputFormat,
  type ProgressUpdate,
} from '../core/types';
import { copyBlobToClipboard, copyTextToClipboard } from '../services/clipboardService';
import { revokeAllObjectUrls, triggerBlobDownload } from '../services/downloadManager';
import { validateFileForEncode } from '../services/fileValidator';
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

export function FileToTextWorkspace({ onToast }: FileToTextWorkspaceProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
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

  const passwordStrength = useMemo(() => evaluatePasswordStrength(password), [password]);
  const passwordsMismatch =
    outputFormat === 'encrypted' && confirmPassword.length > 0 && password !== confirmPassword;

  const [isProcessing, setIsProcessing] = useState(false);
  const [progress, setProgress] = useState<ProgressUpdate | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<EncodeResult | null>(null);
  const [copiedTarget, setCopiedTarget] = useState<'output' | 'hash' | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const flashCopied = (target: 'output' | 'hash') => {
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    setCopiedTarget(target);
    copyTimerRef.current = setTimeout(() => setCopiedTarget(null), 1800);
  };

  const handleSelectedFile = (file: File | null | undefined) => {
    if (!file) return;

    const validation = validateFileForEncode(file);
    if (!validation.valid && validation.error) {
      setError(validation.error.message);
      setSelectedFile(null);
      setFileWarning(null);
      setResult(null);
      onToast('error', validation.error.message);
      return;
    }

    setSelectedFile(file);
    setFileWarning(validation.warning ?? null);
    setError(null);
    setResult(null);
    onToast('info', `Selected "${file.name}" (${formatBytes(file.size)}).`);
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    handleSelectedFile(file);
    // Reset value so re-selecting the exact same file fires onChange again
    e.target.value = '';
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    handleSelectedFile(file);
  };

  const handleConvert = async () => {
    if (!selectedFile) {
      setError('Select or drop a file first.');
      onToast('warning', 'Select a file to convert.');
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
    setProgress({
      phase: outputFormat === 'encrypted' ? 'deriving-key' : 'reading',
      processedBytes: 0,
      totalBytes: selectedFile.size,
      percent: 0,
      message:
        outputFormat === 'encrypted'
          ? 'Preparing password-based encryption…'
          : 'Starting local conversion…',
    });

    try {
      const encodeResult = await codecClient.encode(
        {
          file: selectedFile,
          filename: selectedFile.name,
          mimeType: selectedFile.type || 'application/octet-stream',
          outputFormat,
          useXor: outputFormat !== 'encrypted' && useXor,
          xorKey: outputFormat !== 'encrypted' && useXor ? xorKey : undefined,
          lineWrap,
          password: outputFormat === 'encrypted' ? password : undefined,
          kdfProfile: outputFormat === 'encrypted' ? kdfProfile : undefined,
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
    if (!result) return;
    try {
      await copyBlobToClipboard(result.blob);
      flashCopied('output');
      onToast('success', 'Encoded text copied to clipboard.');
    } catch (err) {
      const message =
        err instanceof FileBridgeError
          ? err.message
          : 'Failed to copy text to clipboard. Use Download .txt instead.';
      onToast('error', message);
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
    setFileWarning(null);
    setResult(null);
    setError(null);
    setProgress(null);
    setCopiedTarget(null);
    setXorKey('');
    setPassword('');
    setConfirmPassword('');
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const selectedExtension = selectedFile ? extractExtension(selectedFile.name) : '';
  const selectedMime = selectedFile ? selectedFile.type || 'application/octet-stream' : '';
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
          <h2 className="section-title">Convert File to Text</h2>
          <p className="section-subtitle">
            Turn any binary file into portable Base64 text or a self-describing FileBridge package.
          </p>
        </div>
        {(selectedFile || result) && (
          <button type="button" className="btn btn--ghost btn--sm" onClick={handleClear}>
            <TrashIcon size={14} />
            <span>Clear</span>
          </button>
        )}
      </div>

      {/* Dropzone / File Picker */}
      <input
        ref={fileInputRef}
        type="file"
        className="sr-only"
        aria-label="Choose a file to encode"
        data-testid="encode-file-input"
        onChange={handleFileInputChange}
      />

      <div
        role="button"
        tabIndex={0}
        className={`dropzone ${isDragging ? 'dropzone--dragging' : ''} ${selectedFile ? 'dropzone--compact' : ''}`}
        onClick={() => fileInputRef.current?.click()}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            fileInputRef.current?.click();
          }
        }}
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
      >
        <div className="dropzone-icon">
          <UploadIcon size={20} />
        </div>
        <div style={{ flex: selectedFile ? 1 : undefined, minWidth: 0 }}>
          <p className="dropzone-title">
            {selectedFile ? 'Drop another file or click to replace' : 'Drop any file here, or click to browse'}
          </p>
          <p className="dropzone-hint">
            PDF, images, video, audio, ZIP, executables, documents, zero-byte or unknown files — max 100 MB.
          </p>
        </div>
        {selectedFile && (
          <span className="btn btn--secondary btn--sm">Browse…</span>
        )}
      </div>

      {/* Selected file metadata */}
      {selectedFile && (
        <FileInfoCard
          filename={selectedFile.name}
          extension={selectedExtension}
          mimeType={selectedMime}
          sizeBytes={selectedFile.size}
          encodingLabel={activeEncodingLabel}
        />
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
          </div>
        )}
      </div>

      {/* Primary action */}
      <div className="btn-row">
        <button
          type="button"
          className="btn btn--primary"
          disabled={!selectedFile || isProcessing}
          onClick={() => void handleConvert()}
        >
          <span>
            {isProcessing
              ? outputFormat === 'encrypted'
                ? 'Encrypting…'
                : 'Converting…'
              : outputFormat === 'encrypted'
                ? 'Encrypt & Convert to Text'
                : 'Convert to Text'}
          </span>
          <ArrowRightIcon size={16} />
        </button>

        {selectedFile && !isProcessing && (
          <button type="button" className="btn btn--secondary" onClick={handleClear}>
            <TrashIcon size={15} />
            <span>Clear File</span>
          </button>
        )}
      </div>

      {/* Progress */}
      {progress && <ProgressBanner progress={progress} onCancel={handleCancel} />}

      {/* Error */}
      {error && (
        <div className="callout callout--error" role="alert">
          <XCircleIcon size={17} />
          <div>{error}</div>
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
                Original: {formatBytes(result.originalSizeBytes)} → Text output:{' '}
                {formatBytes(result.outputSizeBytes)}
                {result.kdfSummary ? ` · ${result.kdfSummary}` : ''}
                {result.totalChunks ? ` · ${result.totalChunks} auth chunk(s)` : ''}
                {' · '}SHA-256:{' '}
                <code style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
                  {result.sha256.slice(0, 16)}…
                </code>
              </div>
            </div>
          </div>

          {result.isPreviewTruncated && (
            <div className="callout callout--info" role="note">
              <InfoIcon size={17} />
              <div>
                Showing a partial preview to keep your browser fast. The full{' '}
                <strong>{formatBytes(result.outputSizeBytes)}</strong> output is ready via{' '}
                <strong>Download .txt</strong>.
              </div>
            </div>
          )}

          <div className="editor-wrapper">
            <div className="editor-toolbar">
              <div className="editor-stats">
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
              <div className="btn-row" style={{ gap: 6 }}>
                <button
                  type="button"
                  className="btn btn--secondary btn--sm"
                  onClick={() => void handleCopyOutput()}
                  disabled={result.isPreviewTruncated && result.outputSizeBytes > CLIPBOARD_SOFT_LIMIT_BYTES}
                  title={
                    result.outputSizeBytes > CLIPBOARD_SOFT_LIMIT_BYTES
                      ? `Output exceeds ${formatBytes(CLIPBOARD_SOFT_LIMIT_BYTES)} clipboard limit — use Download .txt`
                      : 'Copy full encoded output'
                  }
                >
                  {copiedTarget === 'output' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
                  <span>{copiedTarget === 'output' ? 'Copied' : 'Copy'}</span>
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
            </div>
            <textarea
              className="editor-textarea"
              readOnly
              value={result.previewText}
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
