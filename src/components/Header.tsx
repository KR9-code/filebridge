import { useEffect, useRef, useState } from 'react';
import type { PwaStatus } from '../hooks/usePwaStatus';
import type { ThemeMode } from '../hooks/useTheme';
import { BrandLogoIcon, DownloadIcon, MoonIcon, SunIcon } from './Icons';

interface HeaderProps {
  theme: ThemeMode;
  onToggleTheme: () => void;
  pwa: PwaStatus;
  onInstallResult?: (accepted: boolean) => void;
}

export function Header({ theme, onToggleTheme, pwa, onInstallResult }: HeaderProps) {
  const [infoOpen, setInfoOpen] = useState(false);
  const actionsRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!infoOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (actionsRef.current && !actionsRef.current.contains(e.target as Node)) {
        setInfoOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setInfoOpen(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [infoOpen]);

  const statusLabel = !pwa.isOnline
    ? 'Offline Mode'
    : pwa.isOfflineReady
      ? 'Offline Ready'
      : 'Local Only';

  const statusClass = !pwa.isOnline
    ? 'status-pill status-pill--offline'
    : pwa.isOfflineReady
      ? 'status-pill status-pill--ready'
      : 'status-pill';

  const handleInstall = async () => {
    const accepted = await pwa.installApp();
    onInstallResult?.(accepted);
  };

  return (
    <header className="app-header">
      <div className="header-top">
        <div className="brand">
          <BrandLogoIcon size={40} />
          <div>
            <h1 className="brand-title">FileBridge</h1>
            <p className="brand-tagline">
              Convert any file to transferable text and reconstruct it offline — locally in your browser.
            </p>
          </div>
        </div>

        <div className="header-actions" ref={actionsRef}>
          <button
            type="button"
            className={statusClass}
            onClick={() => setInfoOpen((prev) => !prev)}
            aria-expanded={infoOpen}
            aria-haspopup="dialog"
            title="Offline & privacy status"
          >
            <span className="status-dot" aria-hidden="true" />
            <span>{statusLabel}</span>
          </button>

          {pwa.canInstall && (
            <button
              type="button"
              className="btn btn--secondary btn--sm"
              onClick={() => void handleInstall()}
            >
              <DownloadIcon size={14} />
              <span>Install</span>
            </button>
          )}

          <button
            type="button"
            className="icon-btn"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
            title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
          >
            {theme === 'dark' ? <SunIcon size={17} /> : <MoonIcon size={17} />}
          </button>

          {infoOpen && (
            <div className="popover-card" role="dialog" aria-label="Offline and privacy details">
              <h3>Offline &amp; Local Processing</h3>
              <p>
                {pwa.isOfflineReady
                  ? 'Application assets are cached on this device. FileBridge will keep working even when you disconnect from the internet.'
                  : 'All conversions run 100% locally in your browser. After the production app is loaded and cached once (or installed), it works completely offline.'}
              </p>
              <p>
                Files, encoded payloads, passwords, and XOR keys are never uploaded, logged, or saved to browser storage.
              </p>
              <p>
                Note: FileBridge does not connect two computers directly — you still transfer the generated text through your chosen channel.
              </p>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
