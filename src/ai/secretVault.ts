import crypto from 'node:crypto';

export const PROVIDER_SECRET_ENV_VAR = 'SOVAEYE_PROVIDER_SECRET_KEY' as const;
export const PROVIDER_SECRET_PREVIOUS_ENV_VAR =
  'SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS' as const;

const REQUIRED_KEY_BYTES = 32;
const GCM_IV_BYTES = 12;
const GCM_AUTH_TAG_BYTES = 16;

export class SecretVaultError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'SecretVaultError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface EncryptedSecretBlob {
  readonly version: 1;
  readonly algorithm: 'aes-256-gcm';
  readonly keyFingerprint: string;
  readonly ivHex: string;
  readonly authTagHex: string;
  readonly ciphertextHex: string;
}

export interface SecretVaultStatus {
  readonly configured: boolean;
  readonly valid: boolean;
  readonly algorithm: 'aes-256-gcm';
  readonly keySource: 'environment_variable';
  readonly envVarName: 'SOVAEYE_PROVIDER_SECRET_KEY';
  readonly externalKmsIntegrated: false;
  readonly persistentStorageEnabled: boolean;
  readonly keyFingerprint: string | null;
  readonly previousKeyConfigured: boolean;
  readonly configurationError: string | null;
}

export interface DecryptSecretResult {
  readonly plaintext: string;
  readonly usedPreviousKey: boolean;
}

interface ParsedKeyMaterial {
  readonly key: Buffer;
  readonly fingerprint: string;
}

function computeKeyFingerprint(key: Buffer): string {
  return crypto.createHash('sha256').update(key).digest('hex').slice(0, 16);
}

function parseMasterKeyMaterial(rawValue: string | undefined): {
  configured: boolean;
  material: ParsedKeyMaterial | null;
  error: string | null;
} {
  const trimmed = (rawValue ?? '').trim();
  if (!trimmed) {
    return {
      configured: false,
      material: null,
      error: `${PROVIDER_SECRET_ENV_VAR} is not set. Configure a 32-byte key (64 hex chars or 44-char base64) in the server environment to persist encrypted AI provider API keys.`,
    };
  }

  let keyBuffer: Buffer | null = null;

  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    keyBuffer = Buffer.from(trimmed, 'hex');
  } else if (/^[A-Za-z0-9+/=_-]{43,44}$/.test(trimmed)) {
    const normalizedB64 = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const decoded = Buffer.from(normalizedB64, 'base64');
    if (decoded.length === REQUIRED_KEY_BYTES) {
      const reEncoded = decoded.toString('base64').replace(/=+$/, '');
      if (reEncoded === normalizedB64.replace(/=+$/, '')) {
        keyBuffer = decoded;
      }
    }
  }

  if (!keyBuffer || keyBuffer.length !== REQUIRED_KEY_BYTES) {
    return {
      configured: true,
      material: null,
      error: `${PROVIDER_SECRET_ENV_VAR} is invalid. Expected exactly 32 bytes encoded as 64 hexadecimal characters or base64 (generate via: openssl rand -hex 32).`,
    };
  }

  return {
    configured: true,
    material: {
      key: keyBuffer,
      fingerprint: computeKeyFingerprint(keyBuffer),
    },
    error: null,
  };
}

function isValidHex(value: string, expectedBytes?: number): boolean {
  if (typeof value !== 'string' || value.length === 0 || value.length % 2 !== 0) {
    return false;
  }
  if (!/^[0-9a-fA-F]+$/.test(value)) {
    return false;
  }
  if (expectedBytes !== undefined && value.length !== expectedBytes * 2) {
    return false;
  }
  return true;
}

/**
 * Produces a non-reversible UI hint for a stored secret (prefix + last 4 chars),
 * never exposing the body or full key.
 */
export function buildMaskedSecretHint(rawSecret: string): string {
  const trimmed = (rawSecret ?? '').trim();
  if (!trimmed) return '••••';
  if (trimmed.length <= 6) return '••••';
  const tail = trimmed.slice(-4);
  if (trimmed.startsWith('sk-ant-')) return `sk-ant-••••${tail}`;
  if (trimmed.startsWith('sk-proj-')) return `sk-proj-••••${tail}`;
  if (trimmed.startsWith('sk-')) return `sk-••••${tail}`;
  if (trimmed.startsWith('xai-')) return `xai-••••${tail}`;
  if (trimmed.startsWith('AIza')) return `AIza••••${tail}`;
  return `••••${tail}`;
}

/**
 * Authenticated AES-256-GCM secret vault for AI provider API keys.
 *
 * Security invariants:
 * - Master key is supplied strictly via server environment variable (never stored in SQLite).
 * - Fails closed (HTTP 503) if `SOVAEYE_PROVIDER_SECRET_KEY` is missing or malformed.
 * - Uses a fresh 12-byte CSPRNG IV per encryption and binds AAD context (provider ID + type).
 * - Supports zero-downtime key rotation via `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`.
 * - Does not claim external KMS integration (`externalKmsIntegrated: false`).
 */
export class ProviderSecretVault {
  private readonly envGetter: () => Record<string, string | undefined>;

  constructor(envGetter: () => Record<string, string | undefined> = () => process.env) {
    this.envGetter = envGetter;
  }

  private resolveKeys(): {
    primary: ReturnType<typeof parseMasterKeyMaterial>;
    previous: ReturnType<typeof parseMasterKeyMaterial>;
  } {
    const env = this.envGetter();
    return {
      primary: parseMasterKeyMaterial(env[PROVIDER_SECRET_ENV_VAR]),
      previous: parseMasterKeyMaterial(env[PROVIDER_SECRET_PREVIOUS_ENV_VAR]),
    };
  }

  getStatus(): SecretVaultStatus {
    const { primary, previous } = this.resolveKeys();
    const valid = Boolean(primary.material);
    return {
      configured: primary.configured,
      valid,
      algorithm: 'aes-256-gcm',
      keySource: 'environment_variable',
      envVarName: PROVIDER_SECRET_ENV_VAR,
      externalKmsIntegrated: false,
      persistentStorageEnabled: valid,
      keyFingerprint: primary.material?.fingerprint ?? null,
      previousKeyConfigured: Boolean(previous.material),
      configurationError: primary.error,
    };
  }

  encryptSecret(plaintext: string, aadContext: string): EncryptedSecretBlob {
    if (typeof plaintext !== 'string' || plaintext.trim().length === 0) {
      throw new SecretVaultError(
        'SECRET_VALUE_INVALID',
        400,
        'Secret value must be a non-empty string.'
      );
    }
    if (typeof aadContext !== 'string' || aadContext.trim().length === 0) {
      throw new SecretVaultError(
        'SECRET_AAD_INVALID',
        400,
        'Associated authenticated data (AAD) context is required for secret encryption.'
      );
    }

    const { primary } = this.resolveKeys();
    if (!primary.material) {
      throw new SecretVaultError(
        primary.configured
          ? 'SECRET_ENCRYPTION_KEY_INVALID'
          : 'SECRET_ENCRYPTION_KEY_MISSING',
        503,
        primary.error ??
          `Server encryption key ${PROVIDER_SECRET_ENV_VAR} is missing or invalid; plaintext storage is prohibited.`
      );
    }

    const iv = crypto.randomBytes(GCM_IV_BYTES);
    const cipher = crypto.createCipheriv('aes-256-gcm', primary.material.key, iv, {
      authTagLength: GCM_AUTH_TAG_BYTES,
    });
    cipher.setAAD(Buffer.from(aadContext, 'utf8'));

    const encrypted = Buffer.concat([
      cipher.update(plaintext, 'utf8'),
      cipher.final(),
    ]);
    const authTag = cipher.getAuthTag();

    return {
      version: 1,
      algorithm: 'aes-256-gcm',
      keyFingerprint: primary.material.fingerprint,
      ivHex: iv.toString('hex'),
      authTagHex: authTag.toString('hex'),
      ciphertextHex: encrypted.toString('hex'),
    };
  }

  decryptSecret(
    blob: EncryptedSecretBlob,
    aadContext: string
  ): DecryptSecretResult {
    if (
      !blob ||
      blob.algorithm !== 'aes-256-gcm' ||
      !isValidHex(blob.ivHex, GCM_IV_BYTES) ||
      !isValidHex(blob.authTagHex, GCM_AUTH_TAG_BYTES) ||
      !isValidHex(blob.ciphertextHex)
    ) {
      throw new SecretVaultError(
        'SECRET_DECRYPTION_FAILED',
        500,
        'Stored encrypted credential payload is malformed and cannot be authenticated.'
      );
    }

    if (typeof aadContext !== 'string' || aadContext.trim().length === 0) {
      throw new SecretVaultError(
        'SECRET_DECRYPTION_FAILED',
        500,
        'Missing associated authenticated data (AAD) context for credential decryption.'
      );
    }

    const { primary, previous } = this.resolveKeys();
    if (!primary.material && !previous.material) {
      throw new SecretVaultError(
        primary.configured
          ? 'SECRET_ENCRYPTION_KEY_INVALID'
          : 'SECRET_ENCRYPTION_KEY_MISSING',
        503,
        primary.error ??
          `Server encryption key ${PROVIDER_SECRET_ENV_VAR} is missing or invalid; stored credentials cannot be decrypted.`
      );
    }

    const iv = Buffer.from(blob.ivHex, 'hex');
    const authTag = Buffer.from(blob.authTagHex, 'hex');
    const ciphertext = Buffer.from(blob.ciphertextHex, 'hex');
    const aad = Buffer.from(aadContext, 'utf8');

    const tryDecrypt = (key: Buffer): string | null => {
      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, {
          authTagLength: GCM_AUTH_TAG_BYTES,
        });
        decipher.setAAD(aad);
        decipher.setAuthTag(authTag);
        const decrypted = Buffer.concat([
          decipher.update(ciphertext),
          decipher.final(),
        ]);
        return decrypted.toString('utf8');
      } catch {
        return null;
      }
    };

    if (primary.material) {
      const plaintext = tryDecrypt(primary.material.key);
      if (plaintext !== null) {
        return { plaintext, usedPreviousKey: false };
      }
    }

    if (previous.material) {
      const plaintext = tryDecrypt(previous.material.key);
      if (plaintext !== null) {
        return { plaintext, usedPreviousKey: true };
      }
    }

    throw new SecretVaultError(
      'SECRET_DECRYPTION_FAILED',
      500,
      'Failed to authenticate and decrypt stored AI provider credential (tampered payload, AAD mismatch, or unconfigured rotation key).'
    );
  }
}
