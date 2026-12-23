import type { ToastItem } from '../hooks/useToast';
import { AlertTriangleIcon, CheckCircleIcon, InfoIcon, XCircleIcon, XIcon } from './Icons';

interface ToastContainerProps {
  toasts: ToastItem[];
  onDismiss: (id: number) => void;
}

export function ToastContainer({ toasts, onDismiss }: ToastContainerProps) {
  if (toasts.length === 0) return null;

  return (
    <div className="toast-container" aria-live="polite" aria-atomic="false">
      {toasts.map((toast) => (
        <div key={toast.id} className={`toast toast--${toast.tone}`} role="status">
          <div className="toast-body">
            {toast.tone === 'success' && <CheckCircleIcon size={16} />}
            {toast.tone === 'warning' && <AlertTriangleIcon size={16} />}
            {toast.tone === 'error' && <XCircleIcon size={16} />}
            {toast.tone === 'info' && <InfoIcon size={16} />}
            <span>{toast.message}</span>
          </div>
          <button
            type="button"
            className="toast-close"
            onClick={() => onDismiss(toast.id)}
            aria-label="Dismiss notification"
          >
            <XIcon size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}
