import { ShieldCheckIcon } from './Icons';

export function PrivacyFooter() {
  return (
    <footer className="privacy-footer">
      <div className="footer-row">
        <ShieldCheckIcon size={16} />
        <span>Privacy-First &amp; 100% Local Browser Processing</span>
      </div>
      <div className="footer-grid">
        <p className="footer-note">
          No accounts, no backend, no analytics, and no uploads. Files, passwords, derived keys, and ciphertext stay strictly in memory on your device and are never stored in browser storage.
        </p>
        <p className="footer-note">
          Encrypted FileBridge packages use <strong>AES-256-GCM</strong> with <strong>Argon2id</strong> (or PBKDF2-HMAC-SHA256 fallback). Lost passwords cannot be recovered; share passwords over a separate trusted channel. Encryption cannot protect a compromised computer.
        </p>
        <p className="footer-note">
          Plain Base64 is encoding, not encryption, and optional XOR is reversible obfuscation only. FileBridge must be loaded or installed once before its offline cache works.
        </p>
      </div>
    </footer>
  );
}
