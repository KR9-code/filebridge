import { useEffect, useMemo, useRef, useState } from 'react';
import {
  TRUNCATED_PREVIEW_ERROR_MESSAGE,
  containsTruncatedPreviewNotice,
  detectInputFormat,
} from '../core/detect';
import { formatBytes, formatDuration, formatNumber } from '../core/format';
import { extractExtension, sanitizeFilename } from '../core/sanitize';
import {
  EXTENDED_MAX_ENCODED_INPUT_BYTES,
  EXTENDED_MAX_ZIP_UNCOMPRESSED_BYTES,
  FileBridgeError,
  MAX_ENCODED_INPUT_BYTES,
  MAX_ZIP_UNCOMPRESSED_BYTES,
  PASTE_AS_FILE_THRESHOLD_BYTES,
  type DecodeResult,
  type ProgressUpdate,
} from '../core/types';
import {
  extractZipEntry,
  inspectZipArchive,
  isZipMagicBytes,
  type ZipArchiveInspection,
  type ZipEntryInfo,
} from '../core/zipArchive';
import { copyTextToClipboard, readFromClipboard } from '../services/clipboardService';
import { revokeAllObjectUrls, triggerBlobDownload } from '../services/downloadManager';
import { validateTextFileForDecode } from '../services/fileValidator';
import { extractZipToDirectory, hasDirectoryPickerSupport } from '../services/folderService';
import { codecClient } from '../services/workerClient';
import type { ToastTone } from '../hooks/useToast';
import { FileInfoCard } from './FileInfoCard';
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckCircleIcon,
  ChevronDownIcon,
  ClipboardIcon,
  DownloadIcon,
  EyeIcon,
  EyeOffIcon,
  FileIcon,
  FileTextIcon,
  FolderIcon,
  InfoIcon,
  KeyIcon,
  LockIcon,
  TrashIcon,
  UnlockIcon,
  XCircleIcon,
} from './Icons';
import { ProgressBanner } from './ProgressBanner';

const ZIP_PREVIEW_LIMIT = 50;

interface TextToFileWorkspaceProps {
  onToast: (tone: ToastTone, message: string) => void;
}

export function TextToFileWorkspace({ onToast }: TextToFileWorkspaceProps) {
  const txtInputRef = useRef<HTMLInputElement | null>(null);

  const [pastedText, setPastedText] = useState('');
  const [loadedFile, setLoadedFile] = useState<File | null>(null);
  const [loadedPreview, setLoadedPreview] = useState('');
  const [loadedSample, setLoadedSample] = useState('');
  const [isDragging, setIsDragging] = useState(false);

  const [xorKey, setXorKey] = useState('');
  const [showXorKey, setShowXorKey] = useState(false);
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [manualFilename, setManualFilename] = useState('');
  const [userEditedFilename, setUserEditedFilename] = useState(false);
  const [expectedSha256, setExpectedSha256] = useState('');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [allowExtendedSize, setAllowExtendedSize] = useState(false);
  const [pendingLargeTextFile, setPendingLargeTextFile] = useState<File | null>(null);

  const [isProcessing, setIsProcessing] = useState(false);
  const [progress, setProgress] = useState<ProgressUpdate | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DecodeResult | null>(null);
  const [zipInspection, setZipInspection] = useState<ZipArchiveInspection | null>(null);
  const [showAllZipEntries, setShowAllZipEntries] = useState(false);
  const [isExtractingFolder, setIsExtractingFolder] = useState(false);
  const [isPasting, setIsPasting] = useState(false);
  const [copiedHash, setCopiedHash] = useState(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  // Safely inspect reconstructed ZIP archives ONLY after authentication & SHA-256 verification succeed
  useEffect(() => {
    let cancelled = false;
    setZipInspection(null);
    setShowAllZipEntries(false);

    if (!result || !result.blob || result.integrityStatus === 'failed') {
      return;
    }

    const blob = result.blob;
    if (blob.size < 4) return;

    void (async () => {
      try {
        const header = new Uint8Array(await blob.slice(0, 4).arrayBuffer());
        if (cancelled || !isZipMagicBytes(header)) return;

        const maxZipBytes = allowExtendedSize
          ? EXTENDED_MAX_ZIP_UNCOMPRESSED_BYTES
          : MAX_ZIP_UNCOMPRESSED_BYTES;
        const inspection = await inspectZipArchive(blob, maxZipBytes);
        if (!cancelled && inspection.isValidZip) {
          setZipInspection(inspection);
        }
      } catch {
        // Leave as a regular downloadable file if inspection fails
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [result, allowExtendedSize]);

  // Detect format rapidly from header sample (never scans entire huge file).
  // Check full pastedText (not loadedPreview) for truncated preview notices.
  const detection = useMemo(() => {
    if (!loadedFile && pastedText.length > 0 && containsTruncatedPreviewNotice(pastedText)) {
      return {
        kind: 'invalid' as const,
        label: 'Truncated preview pasted',
        requiresXorKey: false,
        requiresPassword: false,
        errorCode: 'MALFORMED_PACKAGE' as const,
        errorMessage: TRUNCATED_PREVIEW_ERROR_MESSAGE,
      };
    }
    const sample = loadedFile ? loadedSample : pastedText.slice(0, 32_768);
    return detectInputFormat(sample);
  }, [loadedFile, loadedSample, pastedText]);

  // Auto-populate suggested filename from detected file type unless user edited it manually
  useEffect(() => {
    if (userEditedFilename) return;
    if (
      (detection.kind === 'raw-base64' || detection.kind === 'data-uri') &&
      detection.suggestedFilename
    ) {
      setManualFilename(detection.suggestedFilename);
    } else if (detection.kind === 'empty') {
      setManualFilename('');
    }
  }, [detection.kind, detection.suggestedFilename, userEditedFilename]);

  const handleLoadTextFile = async (
    file: File | null | undefined,
    extendedOverride = allowExtendedSize,
    sourceLabel?: 'clipboard',
  ) => {
    if (!file) return;

    const validation = validateTextFileForDecode(file, extendedOverride);
    if (!validation.valid && validation.error) {
      setError(validation.error.message);
      setPendingLargeTextFile(validation.canUnlockExtended ? file : null);
      onToast('error', validation.error.message);
      return;
    }

    setPendingLargeTextFile(null);

    try {
      const decodePreviewCap = 16 * 1024;
      const sampleEnd = Math.min(file.size, 32 * 1024);
      const previewEnd = Math.min(file.size, decodePreviewCap);
      const sampleText = await file.slice(0, sampleEnd).text();

      if (sourceLabel === 'clipboard') {
        const checkText = file.size <= 512 * 1024 ? await file.text() : sampleText;
        if (containsTruncatedPreviewNotice(checkText)) {
          setLoadedFile(null);
          setLoadedSample('');
          setLoadedPreview('');
          setError(TRUNCATED_PREVIEW_ERROR_MESSAGE);
          onToast('error', TRUNCATED_PREVIEW_ERROR_MESSAGE);
          return;
        }
      }

      const previewText = await file.slice(0, previewEnd).text();

      setLoadedFile(file);
      setLoadedSample(sampleText);
      setLoadedPreview(
        file.size > decodePreviewCap
          ? `${previewText}\n\n... [Preview truncated: showing first ${formatBytes(previewEnd)} of ${formatBytes(file.size)}. The full ${
              sourceLabel === 'clipboard' ? 'pasted payload' : '.txt file'
            } streams directly when you click Decode.] ...`
          : previewText,
      );
      setPastedText('');
      setResult(null);
      setError(null);
      onToast(
        'info',
        sourceLabel === 'clipboard'
          ? `Pasted ${formatBytes(file.size)} from clipboard — ready to decode.`
          : `Loaded "${file.name}" (${formatBytes(file.size)}).`,
      );
      if (validation.warning) {
        onToast('warning', validation.warning);
      }
    } catch {
      const msg = 'Unable to read the selected text file.';
      setError(msg);
      onToast('error', msg);
    }
  };

  const handlePasteFromClipboard = async () => {
    if (isPasting || isProcessing) return;
    setIsPasting(true);
    try {
      const clip = await readFromClipboard();
      if (clip.kind === 'file') {
        await handleLoadTextFile(clip.file, allowExtendedSize, 'clipboard');
      } else {
        if (containsTruncatedPreviewNotice(clip.text)) {
          setLoadedFile(null);
          setLoadedSample('');
          setLoadedPreview('');
          setPastedText(clip.text);
          setError(TRUNCATED_PREVIEW_ERROR_MESSAGE);
          onToast('error', TRUNCATED_PREVIEW_ERROR_MESSAGE);
          return;
        }
        setLoadedFile(null);
        setLoadedSample('');
        setLoadedPreview('');
        setPastedText(clip.text);
        setError(null);
        setResult(null);
        onToast(
          'info',
          `Pasted ${formatNumber(clip.text.length)} characters from clipboard.`,
        );
      }
    } catch (err) {
      const message =
        err instanceof FileBridgeError
          ? err.message
          : 'Unable to read clipboard. Click inside the text box and press Ctrl+V (or Cmd+V).';
      onToast('error', message);
    } finally {
      setIsPasting(false);
    }
  };

  const handleTextFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    void handleLoadTextFile(file);
    e.target.value = '';
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    void handleLoadTextFile(file);
  };

  const hasInput = loadedFile !== null || pastedText.trim().length > 0;
  const effectiveCharCount = loadedFile ? loadedFile.size : pastedText.length;

  const handleEnableExtendedAndLoad = () => {
    setAllowExtendedSize(true);
    const pending = pendingLargeTextFile;
    setPendingLargeTextFile(null);
    if (pending) {
      void handleLoadTextFile(pending, true);
    }
  };

  const handleDecode = async () => {
    if (!hasInput) {
      const msg = 'Paste encoded text or upload a .txt file first.';
      setError(msg);
      onToast('warning', msg);
      return;
    }

    if (!loadedFile && containsTruncatedPreviewNotice(pastedText)) {
      setError(TRUNCATED_PREVIEW_ERROR_MESSAGE);
      onToast('error', TRUNCATED_PREVIEW_ERROR_MESSAGE);
      return;
    }

    if (detection.kind === 'filebridge-encrypted' && password.length === 0) {
      const msg = 'Enter the password required to decrypt this encrypted FileBridge package.';
      setError(msg);
      onToast('error', msg);
      return;
    }

    if (detection.kind === 'filebridge-package' && detection.requiresXorKey && xorKey.length === 0) {
      const msg = 'Enter the XOR key required to decode this FileBridge package.';
      setError(msg);
      onToast('error', msg);
      return;
    }

    setError(null);
    setPendingLargeTextFile(null);
    setResult(null);
    setIsProcessing(true);
    setProgress({
      phase: detection.kind === 'filebridge-encrypted' ? 'deriving-key' : 'decoding',
      processedBytes: 0,
      totalBytes: loadedFile ? loadedFile.size : pastedText.length,
      percent: 0,
      message:
        detection.kind === 'filebridge-encrypted'
          ? 'Preparing authenticated decryption…'
          : 'Starting local decoding…',
    });

    try {
      const decodeResult = await codecClient.decode(
        {
          input: loadedFile ?? pastedText,
          xorKey: detection.kind !== 'filebridge-encrypted' && xorKey.length > 0 ? xorKey : undefined,
          password: detection.kind === 'filebridge-encrypted' ? password : undefined,
          manualFilename: userEditedFilename ? manualFilename.trim() || undefined : undefined,
          expectedSha256:
            detection.kind === 'filebridge-package' || detection.kind === 'filebridge-encrypted'
              ? undefined
              : expectedSha256.trim() || undefined,
          allowExtendedSize,
        },
        (update) => setProgress(update),
      );

      setResult(decodeResult);
      if (decodeResult.isEncrypted) {
        // Clear decryption password immediately once decryption finishes
        setPassword('');
      }

      if (decodeResult.integrityStatus === 'verified') {
        onToast('success', `Integrity verified — "${decodeResult.filename}" is ready to download.`);
      } else if (decodeResult.integrityStatus === 'failed') {
        onToast(
          'error',
          decodeResult.encoding === 'xor+base64'
            ? 'Integrity failed — incorrect XOR key or corrupted data.'
            : 'Integrity failed — SHA-256 checksum mismatch.',
        );
      } else {
        onToast(
          'success',
          `Decoded "${decodeResult.filename}" (${formatDuration(decodeResult.durationMs)}).`,
        );
      }
    } catch (err) {
      if (err instanceof FileBridgeError && err.code === 'CANCELLED') {
        onToast('info', 'Decoding cancelled.');
      } else {
        const message =
          err instanceof FileBridgeError
            ? err.message
            : 'Failed to decode input. Check that the encoded text is complete and valid.';
        setError(message);
        onToast('error', message);
      }
    } finally {
      setIsProcessing(false);
      setProgress(null);
    }
  };

  const handleDownloadDecoded = () => {
    if (!result || !result.blob) return;
    try {
      const savedName = triggerBlobDownload(result.blob, result.filename);
      onToast('success', `Download started: ${savedName}`);
    } catch (err) {
      const message =
        err instanceof FileBridgeError ? err.message : 'Browser download failed.';
      onToast('error', message);
    }
  };

  const handleDownloadSingleZipEntry = async (entry: ZipEntryInfo) => {
    if (!result || !result.blob || result.integrityStatus === 'failed') return;
    const maxZipBytes = allowExtendedSize
      ? EXTENDED_MAX_ZIP_UNCOMPRESSED_BYTES
      : MAX_ZIP_UNCOMPRESSED_BYTES;
    try {
      const bytes = await extractZipEntry(result.blob, entry, maxZipBytes);
      const baseName = sanitizeFilename(entry.safePath.split('/').pop() ?? entry.safePath, 'file.bin');
      const entryBlob = new Blob([bytes as BlobPart], { type: 'application/octet-stream' });
      const savedName = triggerBlobDownload(entryBlob, baseName);
      onToast('success', `Download started: ${savedName}`);
    } catch (err) {
      const message =
        err instanceof FileBridgeError ? err.message : `Failed to extract "${entry.safePath}".`;
      onToast('error', message);
    }
  };

  const handleExtractFolder = async () => {
    if (!result || !result.blob || !zipInspection || result.integrityStatus === 'failed') return;
    setIsExtractingFolder(true);
    const maxZipBytes = allowExtendedSize
      ? EXTENDED_MAX_ZIP_UNCOMPRESSED_BYTES
      : MAX_ZIP_UNCOMPRESSED_BYTES;
    try {
      const outcome = await extractZipToDirectory(
        result.blob,
        zipInspection,
        undefined,
        maxZipBytes,
      );
      if (outcome.cancelled) {
        onToast('info', 'Folder extraction cancelled.');
      } else {
        onToast(
          'success',
          `Extracted ${outcome.extractedFiles} file${outcome.extractedFiles === 1 ? '' : 's'} into your chosen folder.`,
        );
      }
    } catch (err) {
      const message =
        err instanceof FileBridgeError ? err.message : 'Folder extraction failed.';
      onToast('error', message);
    } finally {
      setIsExtractingFolder(false);
    }
  };

  const handleCopyHash = async () => {
    if (!result) return;
    try {
      await copyTextToClipboard(result.sha256);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      setCopiedHash(true);
      copyTimerRef.current = setTimeout(() => setCopiedHash(false), 1800);
      onToast('success', 'Computed SHA-256 checksum copied.');
    } catch (err) {
      const message =
        err instanceof FileBridgeError ? err.message : 'Failed to copy checksum.';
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
    setPastedText('');
    setLoadedFile(null);
    setLoadedPreview('');
    setLoadedSample('');
    setXorKey('');
    setPassword('');
    setCopiedHash(false);
    setManualFilename('');
    setUserEditedFilename(false);
    setExpectedSha256('');
    setError(null);
    setPendingLargeTextFile(null);
    setResult(null);
    setZipInspection(null);
    setShowAllZipEntries(false);
    setIsExtractingFolder(false);
    setProgress(null);
    if (txtInputRef.current) {
      txtInputRef.current.value = '';
    }
  };

  const badgeClass =
    detection.kind === 'filebridge-encrypted'
      ? 'detect-badge detect-badge--encrypted'
      : detection.kind === 'filebridge-package'
        ? 'detect-badge detect-badge--package'
        : detection.kind === 'raw-base64' || detection.kind === 'data-uri'
          ? 'detect-badge detect-badge--raw'
          : detection.kind === 'invalid'
            ? 'detect-badge detect-badge--invalid'
            : 'detect-badge';

  const isRawLike = detection.kind === 'raw-base64' || detection.kind === 'data-uri';

  return (
    <div className="panel-card" role="tabpanel" id="panel-decode" aria-labelledby="tab-decode">
      <div className="section-header">
        <div>
          <h2 className="section-title">Decode Text to File</h2>
          <p className="section-subtitle">
            Paste encoded text or import a .txt file to reconstruct the original binary file byte-for-byte.
          </p>
        </div>
        {(hasInput || result) && (
          <button type="button" className="btn btn--ghost btn--sm" onClick={handleClear}>
            <TrashIcon size={14} />
            <span>Clear</span>
          </button>
        )}
      </div>

      {/* Upload .txt file bar */}
      <input
        ref={txtInputRef}
        type="file"
        accept=".txt,text/plain,*/*"
        className="sr-only"
        aria-label="Upload encoded text file"
        data-testid="decode-file-input"
        onChange={handleTextFileChange}
      />

      <div
        role="button"
        tabIndex={0}
        className={`dropzone dropzone--compact ${isDragging ? 'dropzone--dragging' : ''}`}
        onClick={() => txtInputRef.current?.click()}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            txtInputRef.current?.click();
          }
        }}
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, minWidth: 0 }}>
          <div className="dropzone-icon" style={{ width: 38, height: 38 }}>
            <FileTextIcon size={18} />
          </div>
          <div style={{ minWidth: 0 }}>
            <p className="dropzone-title">
              {loadedFile ? loadedFile.name : 'Import a .txt file containing encoded text'}
            </p>
            <p className="dropzone-hint">
              {loadedFile
                ? `${formatBytes(loadedFile.size)} loaded — streams directly without freezing the page`
                : `Drag and drop here, or click to select a file (up to ${formatBytes(
                    allowExtendedSize ? EXTENDED_MAX_ENCODED_INPUT_BYTES : MAX_ENCODED_INPUT_BYTES,
                  )}).`}
            </p>
          </div>
        </div>
        <span className="btn btn--secondary btn--sm">
          {loadedFile ? 'Replace .txt' : 'Import .txt'}
        </span>
      </div>

      {/* Large monospace textarea (also accepts dropping a .txt file directly) */}
      <div
        className="editor-wrapper"
        onDragOver={(e) => {
          if (e.dataTransfer.types.includes('Files')) {
            e.preventDefault();
            setIsDragging(true);
          }
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={(e) => {
          if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            e.preventDefault();
            e.stopPropagation();
            setIsDragging(false);
            const file = e.dataTransfer.files[0];
            void handleLoadTextFile(file);
          }
        }}
      >
        <div className="editor-toolbar">
          <div className={badgeClass} data-testid="detect-badge">
            <span>{detection.label}</span>
          </div>
          <div className="editor-stats">
            <span>{formatNumber(effectiveCharCount)} {loadedFile ? 'bytes' : 'chars'}</span>
            <button
              type="button"
              className="btn btn--ghost btn--sm"
              disabled={isPasting || isProcessing}
              onClick={() => void handlePasteFromClipboard()}
              aria-label="Paste from clipboard"
              data-testid="decode-paste-btn"
            >
              <ClipboardIcon size={13} />
              <span>{isPasting ? 'Pasting…' : 'Paste'}</span>
            </button>
            {hasInput && (
              <button type="button" className="btn btn--ghost btn--sm" onClick={handleClear}>
                <TrashIcon size={13} />
                <span>Clear</span>
              </button>
            )}
          </div>
        </div>
        <textarea
          className="editor-textarea"
          placeholder="Paste a FILEBRIDGE/ENC/1 encrypted package, FILEBRIDGE/1 package, raw Base64, Base64URL, or Data URI here…"
          value={loadedFile ? loadedPreview : pastedText}
          readOnly={loadedFile !== null}
          onPaste={(e) => {
            const text = e.clipboardData?.getData('text/plain') ?? '';
            if (text.length === 0) return;

            if (containsTruncatedPreviewNotice(text)) {
              e.preventDefault();
              setLoadedFile(null);
              setLoadedSample('');
              setLoadedPreview('');
              setPastedText(text);
              setError(TRUNCATED_PREVIEW_ERROR_MESSAGE);
              onToast('error', TRUNCATED_PREVIEW_ERROR_MESSAGE);
              return;
            }

            if (text.length > PASTE_AS_FILE_THRESHOLD_BYTES) {
              e.preventDefault();
              const pastedFile = new File([text], 'clipboard-paste.txt', {
                type: 'text/plain;charset=utf-8',
              });
              void handleLoadTextFile(pastedFile, allowExtendedSize, 'clipboard');
              return;
            }

            if (loadedFile !== null) {
              e.preventDefault();
              setLoadedFile(null);
              setLoadedSample('');
              setLoadedPreview('');
              setPastedText(text);
              setError(null);
              setResult(null);
            }
          }}
          onCopy={(e) => {
            if (loadedFile && loadedFile.size > 16 * 1024) {
              e.preventDefault();
              onToast(
                'warning',
                'Preview is truncated — use the .txt file itself instead of copying from the preview box.',
              );
            }
          }}
          onChange={(e) => {
            setPastedText(e.target.value);
            setError(null);
            setResult(null);
          }}
          aria-label="Encoded text input"
          data-testid="decode-input-textarea"
          spellCheck={false}
        />
      </div>

      {/* Encrypted envelope summary (metadata is sealed inside ciphertext) */}
      {detection.kind === 'filebridge-encrypted' && detection.encryptedHeader && (
        <div className="envelope-card" data-testid="encrypted-envelope-card">
          <div className="envelope-card-header">
            <LockIcon size={17} />
            <span>Encrypted Package Detected (FILEBRIDGE/ENC/1)</span>
          </div>
          <div className="file-meta-grid">
            <div className="meta-item">
              <span className="meta-label">Cipher</span>
              <span className="meta-value">AES-256-GCM (128-bit tag)</span>
            </div>
            <div className="meta-item">
              <span className="meta-label">Key Derivation</span>
              <span className="meta-value">{detection.kdfSummary}</span>
            </div>
            <div className="meta-item">
              <span className="meta-label">Auth Chunks</span>
              <span className="meta-value">{detection.encryptedHeader.totalChunks}</span>
            </div>
          </div>
          <div className="field-hint" style={{ color: 'var(--text-secondary)' }}>
            Original filename, extension, MIME type, file size, and SHA-256 checksum are encrypted inside this package and stay hidden until you decrypt with the correct password.
          </div>
          <div className="field-group" style={{ marginTop: 4 }}>
            <label htmlFor="decode-package-password" className="field-label">
              Decryption Password
            </label>
            <div className="input-row">
              <input
                id="decode-package-password"
                type={showPassword ? 'text' : 'password'}
                className="text-input text-input--mono"
                placeholder="Enter password to decrypt"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !isProcessing && password.length > 0) {
                    void handleDecode();
                  }
                }}
                data-testid="decode-password-input"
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
            <span className="field-hint">
              Password is derived locally in memory and never stored or transmitted.
            </span>
          </div>
        </div>
      )}

      {/* Live detected package metadata preview */}
      {detection.kind === 'filebridge-package' && detection.metadata && (
        <FileInfoCard
          filename={detection.sanitizedFilename ?? detection.metadata.filename}
          extension={extractExtension(detection.sanitizedFilename ?? detection.metadata.filename)}
          mimeType={detection.sanitizedMimeType ?? detection.metadata.mimeType}
          sizeBytes={detection.metadata.size}
          encodingLabel={
            detection.metadata.encoding === 'xor+base64'
              ? 'FILEBRIDGE/1 (XOR + Base64)'
              : 'FILEBRIDGE/1 (Base64)'
          }
          sha256={detection.metadata.sha256}
          sha256Label="Expected SHA-256"
        />
      )}

      {/* Immediate header/format detection warning */}
      {detection.kind === 'invalid' && detection.errorMessage && (
        <div className="callout callout--error" role="alert">
          <XCircleIcon size={17} />
          <div>{detection.errorMessage}</div>
        </div>
      )}

      {/* Automatic XOR Key prompt when package requires XOR */}
      {detection.kind === 'filebridge-package' && detection.requiresXorKey && (
        <div className="callout callout--warning" role="note" style={{ flexDirection: 'column' }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
            <KeyIcon size={17} />
            <div>
              <div className="callout-title">XOR Key Required</div>
              <div>
                This package uses repeating-key UTF-8 XOR + Base64. Enter the exact key used during encoding. The key is never stored or transmitted.
              </div>
            </div>
          </div>
          <div className="input-row" style={{ width: '100%', marginTop: 6 }}>
            <input
              id="decode-package-xor-key"
              type={showXorKey ? 'text' : 'password'}
              className="text-input text-input--mono"
              placeholder="Enter XOR key"
              value={xorKey}
              onChange={(e) => {
                setXorKey(e.target.value);
                setError(null);
              }}
              aria-label="XOR key for decoding"
              data-testid="decode-xor-key-input"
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
        </div>
      )}

      {/* Manual filename input for raw Base64 / Data URI */}
      {isRawLike && (
        <div className="field-group">
          <label htmlFor="manual-filename" className="field-label">
            Output Filename &amp; Extension
          </label>
          <input
            id="manual-filename"
            type="text"
            className="text-input text-input--mono"
            placeholder="Auto-detected (e.g. document.pdf)"
            value={manualFilename}
            onChange={(e) => {
              setManualFilename(e.target.value);
              setUserEditedFilename(true);
            }}
            data-testid="manual-filename-input"
            spellCheck={false}
          />
          <span className="field-hint">
            {detection.detectedFileTypeLabel
              ? `Auto-detected ${detection.detectedFileTypeLabel} (${detection.mimeType}) from file contents. You can rename it if needed.`
              : detection.kind === 'data-uri'
                ? `Detected MIME type ${detection.mimeType}. Adjust the filename if desired.`
                : 'File type will be auto-detected on decode when recognizable (e.g., PDF, PNG, ZIP, TXT), or you can type a filename.'}
          </span>
        </div>
      )}

      {/* Advanced options (Extended Large-File Mode always available; XOR / SHA-256 for raw Base64) */}
      <div className="advanced-box">
        <button
          type="button"
          className="advanced-toggle"
          onClick={() => setAdvancedOpen((prev) => !prev)}
          aria-expanded={advancedOpen}
        >
          <span>
            {isRawLike
              ? 'Advanced Settings (Optional XOR Key / SHA-256 / Extended Limit)'
              : `Advanced Settings${allowExtendedSize ? ' (Extended Mode active)' : ''}`}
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
            {isRawLike && (
              <>
                <div className="field-group">
                  <label htmlFor="decode-raw-xor-key" className="field-label">
                    XOR Key (only if raw text was XOR-transformed)
                  </label>
                  <div className="input-row">
                    <input
                      id="decode-raw-xor-key"
                      type={showXorKey ? 'text' : 'password'}
                      className="text-input text-input--mono"
                      placeholder="Leave blank for standard Base64"
                      value={xorKey}
                      onChange={(e) => setXorKey(e.target.value)}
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
                    XOR is reversible obfuscation only — not cryptographic encryption.
                  </span>
                </div>

                <div className="field-group">
                  <label htmlFor="expected-sha256" className="field-label">
                    Expected SHA-256 Checksum (optional)
                  </label>
                  <input
                    id="expected-sha256"
                    type="text"
                    className="text-input text-input--mono"
                    placeholder="64-character hex SHA-256 digest"
                    value={expectedSha256}
                    onChange={(e) => setExpectedSha256(e.target.value)}
                    spellCheck={false}
                  />
                  <span className="field-hint">
                    Raw Base64 has no embedded hash. Paste a separately shared SHA-256 digest to verify integrity.
                  </span>
                </div>
              </>
            )}

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={allowExtendedSize}
                onChange={(e) => setAllowExtendedSize(e.target.checked)}
                data-testid="decode-extended-size-checkbox"
              />
              <span>
                <strong>
                  Extended Large-File Mode (up to {formatBytes(EXTENDED_MAX_ENCODED_INPUT_BYTES)} text)
                </strong>
                <div className="field-hint">
                  Default tested limit is {formatBytes(MAX_ENCODED_INPUT_BYTES)}. Experimental — recommended in a fresh tab on 64-bit desktop browsers with sufficient RAM and free temp disk space.
                </div>
              </span>
            </label>
          </div>
        )}
      </div>

      {/* Decode button */}
      <div className="btn-row">
        <button
          type="button"
          className="btn btn--primary"
          disabled={!hasInput || isProcessing}
          onClick={() => void handleDecode()}
        >
          <span>
            {isProcessing
              ? detection.kind === 'filebridge-encrypted'
                ? 'Decrypting…'
                : 'Decoding…'
              : detection.kind === 'filebridge-encrypted'
                ? 'Decrypt & Reconstruct File'
                : 'Decode'}
          </span>
          {detection.kind === 'filebridge-encrypted' ? (
            <UnlockIcon size={16} />
          ) : (
            <ArrowRightIcon size={16} />
          )}
        </button>

        {hasInput && !isProcessing && (
          <button type="button" className="btn btn--secondary" onClick={handleClear}>
            <TrashIcon size={15} />
            <span>Clear Input</span>
          </button>
        )}
      </div>

      {/* Progress */}
      {progress && (
        <ProgressBanner progress={progress} onCancel={() => codecClient.cancelActiveJob()} />
      )}

      {/* Error */}
      {error && (
        <div className="callout callout--error" role="alert" data-testid="decode-error">
          <XCircleIcon size={17} />
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'flex-start' }}>
            <div>{error}</div>
            {pendingLargeTextFile && (
              <button
                type="button"
                className="btn btn--secondary btn--sm"
                onClick={handleEnableExtendedAndLoad}
                data-testid="unlock-extended-decode-btn"
              >
                Enable Extended Mode (up to {formatBytes(EXTENDED_MAX_ENCODED_INPUT_BYTES)})
              </button>
            )}
          </div>
        </div>
      )}

      {/* Decoded Result */}
      {result && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {result.integrityStatus === 'verified' && (
            <div className="callout callout--success" role="status" data-testid="integrity-verified">
              <CheckCircleIcon size={18} />
              <div>
                <div className="callout-title">Integrity Verified</div>
                <div>{result.integrityMessage}</div>
              </div>
            </div>
          )}

          {result.integrityStatus === 'failed' && (
            <div className="callout callout--error" role="alert" data-testid="integrity-failed">
              <XCircleIcon size={18} />
              <div>
                <div className="callout-title">Integrity Verification Failed</div>
                <div>{result.integrityMessage}</div>
                {result.warning && (
                  <div style={{ marginTop: 4, fontWeight: 600 }}>{result.warning}</div>
                )}
                {result.expectedSha256 && (
                  <div style={{ marginTop: 6, fontFamily: 'var(--font-mono)', fontSize: '0.75rem', wordBreak: 'break-all' }}>
                    <div>Expected: {result.expectedSha256}</div>
                    <div>Computed: {result.sha256}</div>
                  </div>
                )}
              </div>
            </div>
          )}

          {result.integrityStatus === 'unverified' && (
            <div className="callout callout--info" role="status" data-testid="integrity-unverified">
              <AlertTriangleIcon size={18} />
              <div>
                <div className="callout-title">Decoded (No Embedded Checksum)</div>
                <div>{result.integrityMessage}</div>
              </div>
            </div>
          )}

          <FileInfoCard
            filename={result.filename}
            extension={result.extension}
            mimeType={result.mimeType}
            sizeBytes={result.reconstructedSizeBytes}
            encodingLabel={
              result.encoding === 'aes-256-gcm'
                ? `AES-256-GCM${result.kdfSummary ? ` · ${result.kdfSummary}` : ''}`
                : result.encoding === 'xor+base64'
                  ? 'XOR + Base64'
                  : 'Standard Base64'
            }
            sha256={result.sha256}
            sha256Label="Computed SHA-256"
            onCopyHash={() => void handleCopyHash()}
            hashCopied={copiedHash}
          />

          {zipInspection && zipInspection.isValidZip && zipInspection.entries.length > 0 && (
            <div className="folder-tree-card" data-testid="decoded-folder-contents">
              <div className="folder-tree-header">
                <span className="folder-tree-title">
                  <FolderIcon size={15} />
                  <span>
                    Archive / Folder Contents ({formatNumber(zipInspection.fileCount)} file
                    {zipInspection.fileCount === 1 ? '' : 's'}
                    {zipInspection.directoryCount > 0
                      ? `, ${formatNumber(zipInspection.directoryCount)} folder${
                          zipInspection.directoryCount === 1 ? '' : 's'
                        }`
                      : ''}
                    {' · '}
                    {formatBytes(zipInspection.totalUncompressedBytes)} uncompressed)
                  </span>
                </span>
                {zipInspection.entries.length > ZIP_PREVIEW_LIMIT && (
                  <button
                    type="button"
                    className="btn btn--ghost btn--sm"
                    onClick={() => setShowAllZipEntries((prev) => !prev)}
                  >
                    {showAllZipEntries
                      ? 'Show fewer'
                      : `Show all (${zipInspection.entries.length})`}
                  </button>
                )}
              </div>

              {zipInspection.hasUnsafePathsSanitized && (
                <div className="callout callout--warning" role="note">
                  <AlertTriangleIcon size={16} />
                  <div>
                    Some unsafe or traversal path segments inside this archive were automatically sanitized for safety.
                  </div>
                </div>
              )}

              {zipInspection.errorReason && (
                <div className="callout callout--warning" role="note">
                  <AlertTriangleIcon size={16} />
                  <div>{zipInspection.errorReason}</div>
                </div>
              )}

              <ul className="folder-tree-list">
                {(showAllZipEntries
                  ? zipInspection.entries
                  : zipInspection.entries.slice(0, ZIP_PREVIEW_LIMIT)
                ).map((entry) => (
                  <li key={`${entry.index}-${entry.safePath}`} className="folder-tree-row">
                    <span className="folder-tree-path" title={entry.safePath}>
                      {entry.isDirectory ? <FolderIcon size={13} /> : <FileIcon size={13} />}
                      <span>
                        {entry.safePath}
                        {entry.isDirectory ? '/' : ''}
                      </span>
                    </span>
                    <span className="folder-tree-meta">
                      <span>
                        {entry.isDirectory ? 'Folder' : formatBytes(entry.uncompressedSize)}
                      </span>
                      {!entry.isDirectory && entry.supported && !zipInspection.errorReason && (
                        <button
                          type="button"
                          className="btn btn--ghost btn--sm"
                          onClick={() => void handleDownloadSingleZipEntry(entry)}
                          aria-label={`Download ${entry.safePath}`}
                        >
                          <DownloadIcon size={13} />
                        </button>
                      )}
                    </span>
                  </li>
                ))}
              </ul>

              {!showAllZipEntries && zipInspection.entries.length > ZIP_PREVIEW_LIMIT && (
                <div className="field-hint">
                  + {formatNumber(zipInspection.entries.length - ZIP_PREVIEW_LIMIT)} more items inside this archive.
                </div>
              )}

              {!hasDirectoryPickerSupport() && (
                <div className="field-hint">
                  Download the <code>.zip</code> archive and unzip it locally to restore the complete folder structure.
                </div>
              )}
            </div>
          )}

          <div className="btn-row">
            <button
              type="button"
              className="btn btn--primary"
              disabled={!result.blob}
              onClick={handleDownloadDecoded}
              data-testid="download-reconstructed-btn"
            >
              <DownloadIcon size={16} />
              <span>
                {result.blob ? `Download ${result.filename}` : 'Download Blocked (Failed Check)'}
              </span>
            </button>

            {result.blob &&
              zipInspection?.isValidZip &&
              !zipInspection.hasUnsupportedEntries &&
              !zipInspection.errorReason &&
              hasDirectoryPickerSupport() && (
                <button
                  type="button"
                  className="btn btn--secondary"
                  disabled={isExtractingFolder}
                  onClick={() => void handleExtractFolder()}
                  data-testid="extract-folder-btn"
                >
                  <FolderIcon size={16} />
                  <span>{isExtractingFolder ? 'Extracting…' : 'Extract Folder to Disk…'}</span>
                </button>
              )}

            <button type="button" className="btn btn--secondary" onClick={handleClear}>
              <InfoIcon size={15} />
              <span>Decode Another</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
