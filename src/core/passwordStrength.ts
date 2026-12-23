export interface PasswordStrengthResult {
  score: 0 | 1 | 2 | 3 | 4;
  label: 'Empty' | 'Weak' | 'Fair' | 'Strong' | 'Very Strong';
  guidance: string;
}

const COMMON_WEAK_PASSWORDS = new Set([
  'password',
  'password1',
  'password123',
  '123456',
  '12345678',
  '123456789',
  '1234567890',
  'qwerty',
  'qwerty123',
  'letmein',
  'admin',
  'welcome',
  'passcode',
  'iloveyou',
  'abc123',
  'filebridge',
]);

/**
 * Pure local password strength guidance.
 * Never logs, transmits, or persists passwords.
 */
export function evaluatePasswordStrength(password: string): PasswordStrengthResult {
  if (!password || password.length === 0) {
    return {
      score: 0,
      label: 'Empty',
      guidance: 'Enter a strong password or multi-word passphrase (12+ characters recommended).',
    };
  }

  const lower = password.toLowerCase().trim();
  if (COMMON_WEAK_PASSWORDS.has(lower)) {
    return {
      score: 1,
      label: 'Weak',
      guidance: 'Avoid common passwords. Use a unique passphrase of 12+ characters.',
    };
  }

  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[^A-Za-z0-9\s]/.test(password);
  const hasSpace = /\s/.test(password.trim());
  const varietyCount = [hasLower, hasUpper, hasDigit, hasSymbol, hasSpace].filter(Boolean).length;

  // Detect heavily repeated single-character passwords like "aaaaaaaaaaaa"
  const uniqueChars = new Set(password).size;
  if (uniqueChars <= 2 && password.length < 16) {
    return {
      score: 1,
      label: 'Weak',
      guidance: 'Too few unique characters. Mix random words or diverse characters.',
    };
  }

  // Approximate character-class entropy score
  let points = 0;
  if (password.length >= 8) points += 1;
  if (password.length >= 12) points += 1;
  if (password.length >= 16) points += 1;
  if (password.length >= 22) points += 1;
  if (varietyCount >= 2) points += 1;
  if (varietyCount >= 3) points += 1;
  if (varietyCount >= 4) points += 1;

  // Penalize sequential runs like "12345" or "abcdef"
  if (/(01234|12345|23456|34567|45678|56789|abcde|bcdef|cdefg|qwerty)/i.test(password)) {
    points = Math.max(0, points - 2);
  }

  if (password.length < 8 || points <= 2) {
    return {
      score: 1,
      label: 'Weak',
      guidance:
        password.length < 8
          ? 'Too short. Aim for at least 12 characters or a 4-word random passphrase.'
          : 'Add more length and mix uppercase, numbers, or symbols.',
    };
  }

  if (points <= 3) {
    return {
      score: 2,
      label: 'Fair',
      guidance: 'Decent start. Adding a few more words or characters makes offline guessing much harder.',
    };
  }

  if (points <= 5) {
    return {
      score: 3,
      label: 'Strong',
      guidance: 'Strong password. Share it with the recipient over a separate trusted channel.',
    };
  }

  return {
    score: 4,
    label: 'Very Strong',
    guidance: 'Very strong password. Store it safely — forgotten passwords cannot be recovered.',
  };
}
