import { useEffect, useMemo, useRef, useState } from 'react';
import { FileToTextWorkspace } from './components/FileToTextWorkspace';
import { Header } from './components/Header';
import { AlertTriangleIcon, ArrowRightIcon } from './components/Icons';
import { PrivacyFooter } from './components/PrivacyFooter';
import { TextToFileWorkspace } from './components/TextToFileWorkspace';
import { ToastContainer } from './components/ToastContainer';
import { usePwaStatus } from './hooks/usePwaStatus';
import { useTheme } from './hooks/useTheme';
import { useToast } from './hooks/useToast';
import { revokeAllObjectUrls } from './services/downloadManager';
import { checkBrowserCapabilities } from './services/fileValidator';
import { codecClient } from './services/workerClient';

type ActiveWorkspace = 'encode' | 'decode';

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveWorkspace>('encode');
  const encodeTabRef = useRef<HTMLButtonElement | null>(null);
  const decodeTabRef = useRef<HTMLButtonElement | null>(null);
  const { theme, toggleTheme } = useTheme();
  const { toasts, showToast, dismissToast } = useToast();
  const pwa = usePwaStatus();

  const capabilities = useMemo(() => checkBrowserCapabilities(), []);

  useEffect(() => {
    return () => {
      codecClient.dispose();
      revokeAllObjectUrls();
    };
  }, []);

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      const next: ActiveWorkspace = activeTab === 'encode' ? 'decode' : 'encode';
      setActiveTab(next);
      (next === 'encode' ? encodeTabRef.current : decodeTabRef.current)?.focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      setActiveTab('encode');
      encodeTabRef.current?.focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      setActiveTab('decode');
      decodeTabRef.current?.focus();
    }
  };

  return (
    <div className="app-shell">
      <Header
        theme={theme}
        onToggleTheme={toggleTheme}
        pwa={pwa}
        onInstallResult={(accepted) => {
          if (accepted) {
            showToast('success', 'FileBridge installed for quick offline access.');
          }
        }}
      />

      {!capabilities.supported && (
        <div className="callout callout--error" role="alert">
          <AlertTriangleIcon size={18} />
          <div>
            <div className="callout-title">Unsupported Browser Capabilities</div>
            <div>
              This browser is missing required features for local file conversion:{' '}
              {capabilities.missing.join(', ')}. Please use a modern version of Chrome, Edge, Firefox, or Safari.
            </div>
          </div>
        </div>
      )}

      <nav
        className="workspace-tabs"
        role="tablist"
        aria-label="FileBridge workspaces"
        onKeyDown={handleTabKeyDown}
      >
        <button
          ref={encodeTabRef}
          id="tab-encode"
          type="button"
          role="tab"
          tabIndex={activeTab === 'encode' ? 0 : -1}
          aria-selected={activeTab === 'encode'}
          aria-controls="panel-encode"
          className={`tab-btn ${activeTab === 'encode' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('encode')}
        >
          <span>File</span>
          <ArrowRightIcon size={15} />
          <span>Text</span>
        </button>

        <button
          ref={decodeTabRef}
          id="tab-decode"
          type="button"
          role="tab"
          tabIndex={activeTab === 'decode' ? 0 : -1}
          aria-selected={activeTab === 'decode'}
          aria-controls="panel-decode"
          className={`tab-btn ${activeTab === 'decode' ? 'tab-btn--active' : ''}`}
          onClick={() => setActiveTab('decode')}
        >
          <span>Text</span>
          <ArrowRightIcon size={15} />
          <span>File</span>
        </button>
      </nav>

      <main className="workspace-main">
        {activeTab === 'encode' ? (
          <FileToTextWorkspace onToast={showToast} />
        ) : (
          <TextToFileWorkspace onToast={showToast} />
        )}
      </main>

      <PrivacyFooter />

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
