import crypto from 'node:crypto';
import { IamError } from './types';

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;
export const PASSWORD_HASH_VERSION = 'scrypt-v1' as const;

// RFC 7914 memory-hard scrypt parameters (~32 MiB RAM per derivation).
// Node v22.23.5 does not ship native crypto.argon2Sync; scrypt with N=32768, r=8, p=1
// is the strongest built-in memory-hard KDF available in standard Node.js crypto.
const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEY_LEN = 64;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;
const SALT_BYTES = 32;

const COMMON_WEAK_PASSWORDS = new Set([
  'password123!',
  'password1234!',
  'admin123456!',
  'administrator1!',
  'welcome1234!',
  'qwerty12345!',
  'letmein1234!',
  'changeme123!',
  'sovaeye1234!',
  'sovaeye@2026',
  'p@ssw0rd1234',
  '1234567890a!',
  'superadmin1!',
]);

export const USERNAME_MIN_LENGTH = 3;
export const USERNAME_MAX_LENGTH = 64;

const USERNAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

/**
 * System-reserved identifiers that cannot be claimed during initial setup.
 * Note: Intentionally does not prohibit administrator-chosen names used by
 * existing deployments; only prevents collision with OS/system/route identifiers.
 */
export const RESERVED_BOOTSTRAP_USERNAMES = new Set([
  'root',
  'system',
  'daemon',
  'nobody',
  'anonymous',
  'guest',
  'null',
  'undefined',
  'none',
  'api',
  'auth',
  'bootstrap',
  'setup',
  'login',
  'logout',
  'me',
  'self',
  'sovaeye',
  'service',
  'localhost',
]);

let cachedDummyHash: string | null = null;

function getDummyPasswordHash(): string {
  if (!cachedDummyHash) {
    cachedDummyHash = hashPassword('Dummy#ConstTime9!kL2$mN8');
  }
  return cachedDummyHash;
}

export function getUsernamePolicySummary() {
  return {
    minLength: USERNAME_MIN_LENGTH,
    maxLength: USERNAME_MAX_LENGTH,
    patternDescription:
      '3 to 64 characters, starting with a letter or number, using letters, numbers, dots, underscores, or hyphens (cannot be a reserved system name).',
  };
}

export function getPasswordPolicySummary() {
  return {
    minLength: PASSWORD_MIN_LENGTH,
    maxLength: PASSWORD_MAX_LENGTH,
    requireUppercase: true,
    requireLowercase: true,
    requireNumber: true,
    requireSymbol: true,
  };
}

export function validateUsername(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new IamError('IAM_INVALID_USERNAME', 'Username is required.', 400);
  }
  const trimmed = raw.trim();
  if (!USERNAME_PATTERN.test(trimmed)) {
    throw new IamError(
      'IAM_INVALID_USERNAME',
      'Username must be 3 to 64 characters, start with a letter or number, and contain only letters, numbers, dots, underscores, or hyphens.',
      400
    );
  }
  return trimmed;
}

export function validateBootstrapUsername(raw: unknown): string {
  const normalized = validateUsername(raw);
  if (normalized.includes('..') || /[.-]$/.test(normalized)) {
    throw new IamError(
      'IAM_INVALID_USERNAME',
      'Username cannot contain consecutive dots or end with a dot or hyphen.',
      400
    );
  }
  if (RESERVED_BOOTSTRAP_USERNAMES.has(normalized.toLowerCase())) {
    throw new IamError(
      'IAM_RESERVED_USERNAME',
      'That username is reserved by the system. Please choose a different administrator username.',
      400
    );
  }
  return normalized;
}

export interface PasswordStrengthAssessment {
  valid: boolean;
  score: 0 | 1 | 2 | 3 | 4;
  label: 'Weak' | 'Fair' | 'Good' | 'Strong';
  checks: Array<{
    id: string;
    label: string;
    passed: boolean;
  }>;
  violations: string[];
}

export function evaluatePasswordPolicy(
  rawPassword: unknown,
  context?: { username?: string | null; email?: string | null }
): PasswordStrengthAssessment {
  const password = typeof rawPassword === 'string' ? rawPassword : '';
  const lower = password.toLowerCase();
  const username = context?.username?.trim().toLowerCase();
  const emailLocal = context?.email?.trim().toLowerCase().split('@')[0];

  const hasLength =
    password.length >= PASSWORD_MIN_LENGTH && password.length <= PASSWORD_MAX_LENGTH;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[^A-Za-z0-9\s]/.test(password);
  const noEdgeSpaces = password.length > 0 && !/^\s|\s$/.test(password);
  const notCommon = password.length > 0 && !COMMON_WEAK_PASSWORDS.has(lower);
  const noUsername =
    !username || username.length < 3 || !lower.includes(username);
  const noEmail =
    !emailLocal || emailLocal.length < 3 || !lower.includes(emailLocal);

  const checks = [
    {
      id: 'length',
      label: `${PASSWORD_MIN_LENGTH}–${PASSWORD_MAX_LENGTH} characters`,
      passed: hasLength,
    },
    { id: 'uppercase', label: 'Uppercase letter (A–Z)', passed: hasUpper },
    { id: 'lowercase', label: 'Lowercase letter (a–z)', passed: hasLower },
    { id: 'number', label: 'Numeric digit (0–9)', passed: hasDigit },
    { id: 'symbol', label: 'Special symbol (!@#$%...)', passed: hasSymbol },
    {
      id: 'identity',
      label: 'Does not contain username or email',
      passed: password.length > 0 && noUsername && noEmail,
    },
  ];

  const violations: string[] = [];
  if (password.length < PASSWORD_MIN_LENGTH) {
    violations.push(`at least ${PASSWORD_MIN_LENGTH} characters`);
  }
  if (password.length > PASSWORD_MAX_LENGTH) {
    violations.push(`at most ${PASSWORD_MAX_LENGTH} characters`);
  }
  if (!hasUpper) violations.push('at least one uppercase letter');
  if (!hasLower) violations.push('at least one lowercase letter');
  if (!hasDigit) violations.push('at least one number');
  if (!hasSymbol) violations.push('at least one special symbol');
  if (password.length > 0 && !noEdgeSpaces) {
    violations.push('no leading or trailing whitespace');
  }
  if (password.length > 0 && !notCommon) {
    violations.push('not a commonly guessed password');
  }
  if (!noUsername) violations.push('must not contain the username');
  if (!noEmail) violations.push('must not contain the email address');

  const valid = password.length > 0 && violations.length === 0;
  const passedCore = [hasLength, hasUpper, hasLower, hasDigit, hasSymbol].filter(Boolean).length;

  let score: 0 | 1 | 2 | 3 | 4 = 0;
  if (!password) {
    score = 0;
  } else if (!notCommon || passedCore <= 2) {
    score = 1;
  } else if (!valid) {
    score = 2;
  } else if (password.length >= 16) {
    score = 4;
  } else {
    score = 3;
  }

  const label: PasswordStrengthAssessment['label'] =
    score <= 1 ? 'Weak' : score === 2 ? 'Fair' : score === 3 ? 'Good' : 'Strong';

  return { valid, score, label, checks, violations };
}

export function validateEmail(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string') {
    throw new IamError('IAM_INVALID_EMAIL', 'Email address must be a string.', 400);
  }
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  if (trimmed.length > 254 || !EMAIL_PATTERN.test(trimmed)) {
    throw new IamError(
      'IAM_INVALID_EMAIL',
      'Email address must be a valid email format (max 254 characters).',
      400
    );
  }
  return trimmed;
}

export function validateDisplayName(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new IamError('IAM_INVALID_DISPLAY_NAME', 'Display name is required.', 400);
  }
  const trimmed = raw.trim().replace(/\s+/g, ' ');
  if (trimmed.length < 1 || trimmed.length > 120) {
    throw new IamError(
      'IAM_INVALID_DISPLAY_NAME',
      'Display name must be between 1 and 120 characters.',
      400
    );
  }
  return trimmed;
}

export function validateRoleName(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new IamError('IAM_INVALID_ROLE_NAME', 'Role name is required.', 400);
  }
  const trimmed = raw.trim().replace(/\s+/g, ' ');
  if (trimmed.length < 2 || trimmed.length > 80) {
    throw new IamError(
      'IAM_INVALID_ROLE_NAME',
      'Role name must be between 2 and 80 characters.',
      400
    );
  }
  return trimmed;
}

export function slugifyRoleName(name: string): string {
  const slug = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64);
  if (slug.length < 2) {
    throw new IamError(
      'IAM_INVALID_ROLE_NAME',
      'Role name must include at least two alphanumeric characters.',
      400
    );
  }
  return slug;
}

export function validatePasswordStrength(
  rawPassword: unknown,
  context?: { username?: string | null; email?: string | null }
): string {
  if (typeof rawPassword !== 'string') {
    throw new IamError('IAM_WEAK_PASSWORD', 'Password is required.', 400);
  }
  const password = rawPassword;
  const failures: string[] = [];

  if (password.length < PASSWORD_MIN_LENGTH) {
    failures.push(`at least ${PASSWORD_MIN_LENGTH} characters`);
  }
  if (password.length > PASSWORD_MAX_LENGTH) {
    failures.push(`at most ${PASSWORD_MAX_LENGTH} characters`);
  }
  if (!/[A-Z]/.test(password)) {
    failures.push('at least one uppercase letter');
  }
  if (!/[a-z]/.test(password)) {
    failures.push('at least one lowercase letter');
  }
  if (!/[0-9]/.test(password)) {
    failures.push('at least one number');
  }
  if (!/[^A-Za-z0-9\s]/.test(password)) {
    failures.push('at least one special symbol');
  }
  if (/^\s|\s$/.test(password)) {
    failures.push('no leading or trailing whitespace');
  }

  const lower = password.toLowerCase();
  if (COMMON_WEAK_PASSWORDS.has(lower)) {
    failures.push('not a commonly guessed password');
  }

  const username = context?.username?.trim().toLowerCase();
  if (username && username.length >= 3 && lower.includes(username)) {
    failures.push('must not contain the username');
  }

  const emailLocal = context?.email?.trim().toLowerCase().split('@')[0];
  if (emailLocal && emailLocal.length >= 3 && lower.includes(emailLocal)) {
    failures.push('must not contain the email address');
  }

  if (failures.length > 0) {
    throw new IamError(
      'IAM_WEAK_PASSWORD',
      `Password does not meet security policy requirements: ${failures.join(', ')}.`,
      400,
      { details: { violations: failures } }
    );
  }

  return password;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(SALT_BYTES);
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEY_LEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });
  return `scrypt$N=${SCRYPT_N},r=${SCRYPT_R},p=${SCRYPT_P}$${salt.toString('hex')}$${derived.toString('hex')}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  if (!password || !storedHash) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 4 || parts[0] !== 'scrypt') {
    return false;
  }

  const paramMap = new Map<string, number>();
  for (const pair of parts[1].split(',')) {
    const [k, v] = pair.split('=');
    const num = Number(v);
    if (!k || !Number.isInteger(num) || num <= 0) return false;
    paramMap.set(k, num);
  }

  const N = paramMap.get('N');
  const r = paramMap.get('r');
  const p = paramMap.get('p');
  if (!N || !r || !p || N > 131072 || r > 16 || p > 4) {
    return false;
  }

  const saltHex = parts[2];
  const digestHex = parts[3];
  if (!/^[a-f0-9]+$/i.test(saltHex) || !/^[a-f0-9]+$/i.test(digestHex)) {
    return false;
  }

  const salt = Buffer.from(saltHex, 'hex');
  const expected = Buffer.from(digestHex, 'hex');
  if (salt.length < 16 || expected.length < 32) {
    return false;
  }

  const computed = crypto.scryptSync(password, salt, expected.length, {
    N,
    r,
    p,
    maxmem: Math.max(SCRYPT_MAXMEM, 256 * N * r),
  });

  if (computed.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(computed, expected);
}

/**
 * Executes an equivalent scrypt verification against a dummy hash when a username
 * does not exist so timing side channels do not reveal valid usernames.
 */
export function verifyDummyPasswordConstantTime(password: string): false {
  verifyPassword(password || 'dummy-constant-time-input', getDummyPasswordHash());
  return false;
}

export function generateOpaqueToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function hashTokenSha256(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}
