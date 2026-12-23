import { describe, expect, it } from 'vitest';
import {
  extractExtension,
  normalizeSha256Input,
  sanitizeFilename,
  sanitizeMimeType,
} from '../../src/core/sanitize';

describe('Filename and MIME sanitization', () => {
  it('strips path traversal prefixes (POSIX and Windows)', () => {
    expect(sanitizeFilename('../../etc/passwd')).toBe('passwd');
    expect(sanitizeFilename('C:\\Windows\\System32\\cmd.exe')).toBe('cmd.exe');
    expect(sanitizeFilename('/var/log/../../../secret.pdf')).toBe('secret.pdf');
    expect(sanitizeFilename('../../../')).toBe('reconstructed-file.bin');
  });

  it('strips control chars and Unicode bidi override spoofing characters', () => {
    expect(sanitizeFilename('invoice\u202Efdp.exe')).toBe('invoicefdp.exe');
    expect(sanitizeFilename('bad\x00name\x1F.txt')).toBe('badname.txt');
  });

  it('guards Windows reserved device names', () => {
    expect(sanitizeFilename('CON')).toBe('_CON');
    expect(sanitizeFilename('nul.txt')).toBe('_nul.txt');
    expect(sanitizeFilename('COM1.pdf')).toBe('_COM1.pdf');
    expect(sanitizeFilename('LPT9')).toBe('_LPT9');
  });

  it('preserves valid Unicode filenames', () => {
    const unicodeName = '日本語_résumé_🚀_ملف.pdf';
    expect(sanitizeFilename(unicodeName)).toBe(unicodeName);
    expect(extractExtension(unicodeName)).toBe('.pdf');
  });

  it('validates MIME types and falls back safely', () => {
    expect(sanitizeMimeType('application/pdf')).toBe('application/pdf');
    expect(sanitizeMimeType('IMAGE/PNG; charset=binary')).toBe('image/png');
    expect(sanitizeMimeType('not-a-mime')).toBe('application/octet-stream');
    expect(sanitizeMimeType('<script>alert(1)</script>')).toBe('application/octet-stream');
    expect(sanitizeMimeType(null)).toBe('application/octet-stream');
  });

  it('normalizes valid SHA-256 digests and rejects invalid strings', () => {
    const hash = 'E3B0C442 98FC1C14 9AFBF4C8 996FB924 27AE41E4 649B934C A495991B 7852B855';
    expect(normalizeSha256Input(hash)).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(normalizeSha256Input('too-short')).toBeNull();
    expect(normalizeSha256Input('z'.repeat(64))).toBeNull();
  });
});
