import { useCallback, useEffect, useState } from 'react';
import { registerSW } from 'virtual:pwa-register';

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

export interface PwaStatus {
  isOnline: boolean;
  isOfflineReady: boolean;
  canInstall: boolean;
  installApp: () => Promise<boolean>;
}

export function usePwaStatus(): PwaStatus {
  const [isOnline, setIsOnline] = useState<boolean>(() =>
    typeof navigator !== 'undefined' ? navigator.onLine : true,
  );
  const [isOfflineReady, setIsOfflineReady] = useState<boolean>(false);
  const [installEvent, setInstallEvent] = useState<BeforeInstallPromptEvent | null>(null);

  useEffect(() => {
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);

    const onBeforeInstall = (e: Event) => {
      e.preventDefault();
      setInstallEvent(e as BeforeInstallPromptEvent);
    };
    window.addEventListener('beforeinstallprompt', onBeforeInstall);

    const onAppInstalled = () => {
      setInstallEvent(null);
    };
    window.addEventListener('appinstalled', onAppInstalled);

    // Check if service worker already controls this page (repeat visits & offline reloads)
    if ('serviceWorker' in navigator) {
      if (navigator.serviceWorker.controller) {
        setIsOfflineReady(true);
      }
      void navigator.serviceWorker.ready
        .then((reg) => {
          if (reg.active) {
            setIsOfflineReady(true);
          }
        })
        .catch(() => {
          // Ignore SW readiness errors in unsupported contexts
        });

      // Only register SW in production builds (vite dev serves raw modules)
      if (import.meta.env.PROD) {
        registerSW({
          immediate: true,
          onOfflineReady() {
            setIsOfflineReady(true);
          },
          onRegisterError() {
            // Keep running cleanly without SW if browser restricts registration
          },
        });
      }
    }

    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
      window.removeEventListener('appinstalled', onAppInstalled);
    };
  }, []);

  const installApp = useCallback(async (): Promise<boolean> => {
    if (!installEvent) return false;
    try {
      await installEvent.prompt();
      const choice = await installEvent.userChoice;
      setInstallEvent(null);
      return choice.outcome === 'accepted';
    } catch {
      return false;
    }
  }, [installEvent]);

  return {
    isOnline,
    isOfflineReady,
    canInstall: installEvent !== null,
    installApp,
  };
}
