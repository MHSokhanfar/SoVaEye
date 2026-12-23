import { randomUUID } from 'crypto';
import type {
  ConnectionMethod,
  CredentialCategory,
  CredentialStorageBackend,
  InfrastructureAuthorization,
  InfrastructureCredentialReference,
  PlatformFamilyId,
  ResolvedCredentialSecret,
} from './types.ts';
import { validateInfrastructureAuthorization } from './authorization.ts';
import type { OperationalDatabase } from '../ops/database.ts';

export const IMPLEMENTED_CREDENTIAL_CATEGORIES = new Set<CredentialCategory>([
  'ssh_password',
  'ssh_private_key',
  'windows_integrated',
  'windows_username_password',
  'api_token',
  'api_key',
  'oauth2_client_credentials',
  'certificate',
  'none',
]);

export const ALL_CREDENTIAL_CATEGORIES = new Set<CredentialCategory>([
  'ssh_password',
  'ssh_private_key',
  'windows_integrated',
  'windows_username_password',
  'api_token',
  'api_key',
  'oauth2_client_credentials',
  'certificate',
  'none',
]);

const SENSITIVE_KEY_PATTERN =
  /(secret|password|passwd|pwd|token|api[_-]?key|private[_-]?key|authorization|cookie|credential|client_secret|bearer|session[_-]?key|splunk[_-]?session|x[_-]?api[_-]?key|pem[_-]?key)/i;

// Known read-only policy/kernel metadata keys whose names contain substrings like
// "cookie" or "password" (e.g., net.ipv4.tcp_syncookies, numeric emptyPasswordAccountCount)
// and never hold secret material.
const SAFE_NON_SECRET_METADATA_KEYS = new Set([
  'net.ipv4.tcp_syncookies',
  'emptyPasswordAccountCount',
  'secretLeakDetected',
  'secretLeakRedacted',
  // Windows read-only account policy & BitLocker protector metadata keys (never hold secrets)
  'minimumPasswordLength',
  'passwordHistorySize',
  'passwordComplexity',
  'maxPasswordAgeDays',
  'minPasswordAgeDays',
  'clearTextPassword',
  'passwordRequired',
  'passwordNeverExpires',
  'userMayChangePassword',
  'passwordLastSet',
  'hasRecoveryPasswordProtector',
  'recoveryPasswordBackedUpToAd',
  // Windows read-only LSA / WDigest / Credential Guard policy metadata keys (never hold credentials)
  'useLogonCredential',
  'wdigestUseLogonCredential',
  'credentialGuardConfigured',
  'credentialGuardRunning',
  'credentialGuardSupported',
  'credentialGuardStatus',
  'credentialGuardPolicy',
  'credentialGuardMode',
  // Active Directory read-only policy metadata keys (never hold secrets or hashes)
  'minPasswordLength',
  'passwordHistoryCount',
  'passwordComplexityEnabled',
  'reversibleEncryptionEnabled',
  'passwordNotRequired',
  'pwdAgeDays',
  'pwdLastSet',
  'passwordLastSetDays',
  'passwordAgeDays',
  'maxKrbtgtAgeDays',
  'passwordNeverExpiresEnabledCount',
  'privilegedPasswordNeverExpiresCount',
  'passwordNeverExpiresServiceCount',
  'passwordlessEnabled',
  'ldapEnforceChannelBinding',
  'channelBindingPolicy',
  'legacyGppCpasswordDetected',
  'gppCpasswordScanPerformed',
  'gppCpasswordDetected',
  'gppCpasswordDetectedCount',
  'gppCpasswordAffectedGpos',
  'passwordNeverExpiresUsersCount',
  'nonGmsaPasswordNeverExpiresCount',
  'tokenLifetimeBounded',
  'excludedUsersCount',
  'excludedGroupsCount',
  'excludedApplicationsCount',
  // VMware vCenter SSO read-only numeric password policy metadata keys (never hold credentials)
  'passwordReuseCount',
  'minSsoPasswordLength',
  // Network & Firewall read-only policy metadata keys (booleans/algorithm labels only; never hold secrets or hashes)
  'passwordHashAlgorithm',
  'enableSecretConfigured',
  'enableSecretAlgorithm',
  'servicePasswordEncryptionEnabled',
  'sharedKeyConfigured',
  'ntpAuthenticationEnabled',
  // Containers & Kubernetes read-only configuration/RBAC metadata keys (booleans/mode labels only; never hold Secret values or SA tokens)
  'authorizationModes',
  'tokenAuthFileEnabled',
  'grantsSecretRead',
  'grantsClusterWideSecretRead',
  'automountServiceAccountToken',
  'secretsRewrittenAfterConfigChange',
  // Cloud & Microsoft 365 read-only metadata keys (booleans/counts/days only; never hold tokens, keys, or secrets)
  'rootAccessKeysActiveCount',
  'activeStaticAccessKeysCount',
  'staleAccessKeysCount',
  'unusedAccessKeysCount',
  'maxObservedAccessKeyAgeDays',
  'accessKeyAgeDays',
  'accessKeyLastUsedDays',
  'accessKeyRotationPolicyDays',
  'longLivedServiceAccountKeyCount',
  'staticKeysWithoutFederationCount',
  'customerManagedKeyEnabled',
  'kmsKeyRotationEnabled',
  'keyManagementType',
  'keyVaultPurgeProtectionEnabled',
  'keyVaultSoftDeleteEnabled',
  'tokenProtectionPolicyConfigured',
  'sharedKeyAccessDisabled',
  'allowSharedKeyAccess',
  // Storage & Backup read-only metadata keys (booleans/counts/days/labels only; never hold keys, tokens, or secrets)
  'keyRotationEnabled',
  'keyRotationPolicyDays',
  'lastKeyRotationAgeDays',
  'keyAccessSeparatedFromVolumeAdmins',
  'keyMaterialExcluded',
  'customerManagedKeyRequired',
  'customerManagedKeyEnabled',
  'externalKmsConfigured',
  'keyVaultOrKmipHaEnabled',
  'passwordAuthDisabled',
  'mfaRequiredForAdmins',
  'breakGlassMfaExemptCount',
  'dedicatedBackupCredentialsIsolatedFromProdAd',
  'smbEncryptionEnabled',
  'smbSigningRequired',
  'anonymousAccessAllowed',
  'guestAccessEnabled',
  'publicManagementInterfaceExposed',
]);

// Structured container metadata keys whose nested fields are still recursively inspected
// and redacted by SENSITIVE_KEY_PATTERN. Exempt ONLY when their value is null or an object/array;
// raw string values placed directly under these keys are still redacted as secrets.
const SAFE_STRUCTURED_CONTAINER_KEYS = new Set([
  'passwordPolicy',
  'passwordSettingsObjects',
]);

const ENV_VAR_NAME_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;
const HEADER_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9-]{1,63}$/;

export class CredentialManagerError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'CredentialManagerError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface CreateCredentialReferenceInput {
  readonly label: string;
  readonly category: CredentialCategory;
  readonly storageBackend: CredentialStorageBackend;
  readonly envVarName?: string;
  readonly secretValue?: string;
  readonly username?: string;
  readonly headerName?: string;
  readonly allowedPlatforms: readonly PlatformFamilyId[];
}

interface StoredCredentialEntry {
  reference: InfrastructureCredentialReference;
  ephemeralSecret: string | null;
}

/**
 * Recursively scrubs credential-like keys and known secret values from any
 * arbitrary object before logging, storing evidence, or emitting API responses.
 */
export function redactSecretsInObject<T>(
  input: T,
  knownSecrets: readonly string[] = [],
  depth = 0
): T {
  if (depth > 12 || input === null || input === undefined) {
    return input;
  }

  if (typeof input === 'string') {
    return redactSecretString(input, knownSecrets) as unknown as T;
  }

  if (Array.isArray(input)) {
    return input.map((item) => redactSecretsInObject(item, knownSecrets, depth + 1)) as unknown as T;
  }

  if (typeof input === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      const isSafeStructuredContainer =
        SAFE_STRUCTURED_CONTAINER_KEYS.has(k) && (v === null || typeof v === 'object');
      if (
        SENSITIVE_KEY_PATTERN.test(k) &&
        !SAFE_NON_SECRET_METADATA_KEYS.has(k) &&
        !isSafeStructuredContainer
      ) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = redactSecretsInObject(v, knownSecrets, depth + 1);
      }
    }
    return out as T;
  }

  return input;
}

export function redactSecretString(
  raw: string,
  knownSecrets: readonly string[] = []
): string {
  let clean = raw;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) {
      clean = clean.split(secret).join('[REDACTED]');
      if (secret.includes('\n')) {
        for (const line of secret.split(/\r?\n/)) {
          const trimmed = line.trim();
          if (trimmed.length >= 12 && !trimmed.startsWith('-----')) {
            clean = clean.split(trimmed).join('[REDACTED]');
          }
        }
      }
    }
  }
  clean = clean.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gi,
    '[REDACTED_PRIVATE_KEY]'
  );
  clean = clean.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/gi,
    '[REDACTED_PRIVATE_KEY]'
  );
  clean = clean.replace(
    /\b\d{6}(?:-\d{6}){7}\b/g,
    '[REDACTED_BITLOCKER_RECOVERY_KEY]'
  );
  clean = clean.replace(
    /\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b/g,
    '[REDACTED_NTLM_HASH]'
  );
  clean = clean.replace(
    /(\b(?:https?|ftp|sftp|syslog|tcp|tls):\/\/)([^/\s:@]+):([^/\s@]+)@/gi,
    '$1[REDACTED]:[REDACTED]@'
  );
  // Splunk XML <sessionKey>...</sessionKey> responses
  clean = clean.replace(
    /(<sessionKey>\s*)([^<\s]+)(\s*<\/sessionKey>)/gi,
    '$1[REDACTED_SPLUNK_SESSION_KEY]$3'
  );
  // Quoted JSON or header Authorization: Bearer <token> (mixed-case safe)
  clean = clean.replace(
    /(["']?\bAuthorization["']?\s*[:=]\s*["']?\s*Bearer\s+)([^\s,;'"`<>}\]]+)/gi,
    '$1[REDACTED_BEARER_TOKEN]'
  );
  // Quoted JSON or header Authorization: Splunk <token> (mixed-case safe, preserves HEC marker)
  clean = clean.replace(
    /(["']?\bAuthorization["']?\s*[:=]\s*["']?\s*Splunk\s+)([^\s,;'"`<>}\]]+)/gi,
    '$1[REDACTED_SPLUNK_HEC_TOKEN]'
  );
  clean = clean.replace(
    /(\bSplunk\s+)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
    '$1[REDACTED_SPLUNK_HEC_TOKEN]'
  );
  clean = clean.replace(
    /(\bSplunk\s+)(?!\d{4}-\d{2}-\d{2})(?=[A-Za-z0-9._~+/^=-]*\d)[A-Za-z0-9._~+/^=-]{12,}\b/gi,
    '$1[REDACTED_SPLUNK_HEC_TOKEN]'
  );
  clean = clean.replace(
    /(["']?\b(?:splunk[_-]?hec[_-]?token|hec[_-]?token|splunk[_-]?token)["']?\s*[:=]\s*["']?)([^\s,;'"`<>}\]]+)/gi,
    '$1[REDACTED_SPLUNK_HEC_TOKEN]'
  );
  // Splunk session keys (JSON, form-encoded, cookie, or header)
  clean = clean.replace(
    /(["']?\b(?:splunk[_-]?session[_-]?key|session[_-]?key|sessionKey|splunkd_8089)["']?\s*[:=]\s*["']?)([^\s,;'"`<>}\]]{6,})/gi,
    '$1[REDACTED_SPLUNK_SESSION_KEY]'
  );
  // Splunk ES / API tokens in JSON, headers, or key-value diagnostics
  clean = clean.replace(
    /(["']?\b(?:splunk[_-]?es[_-]?token|es[_-]?api[_-]?token|es[_-]?token|x[_-]?splunk[_-]?token|x[_-]?api[_-]?key|api[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token)["']?\s*[:=]\s*["']?)([^\s,;'"`<>}\]]{6,})/gi,
    '$1[REDACTED_API_TOKEN]'
  );
  // Generic Bearer tokens anywhere in text
  clean = clean.replace(/(\bBearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, '$1[REDACTED]');
  // Standalone JWTs (e.g., Splunk Auth Tokens echoed without Bearer prefix)
  clean = clean.replace(
    /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])/g,
    '[REDACTED_JWT]'
  );
  clean = clean.replace(
    /(\bBasic\s+)(?!(?:authentication|credentials?|settings?|configuration|hardening|posture|disabled|enabled|digest)\b)[A-Za-z0-9+/=]{8,}/gi,
    '$1[REDACTED]'
  );
  clean = clean.replace(
    /(["']?\b(?:password|passwd|token|api[_-]?key|secret)["']?\s*[:=]\s*["']?)([^\s,;'"`<>}\]]+)/gi,
    '$1[REDACTED]'
  );
  clean = clean.replace(/\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{12,}\b/g, '[REDACTED_API_KEY]');
  clean = clean.replace(/\bxai-[A-Za-z0-9_-]{12,}\b/g, '[REDACTED_API_KEY]');
  clean = clean.replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_API_KEY]');
  clean = clean.replace(
    /https:\/\/hooks\.slack(?:-gov)?\.com\/services\/[A-Za-z0-9/_-]+/gi,
    '[REDACTED_SLACK_WEBHOOK_URL]'
  );
  return clean;
}

/**
 * Server-side Credential Reference Manager.
 *
 * Lifecycle and security guarantees:
 * - Never serializes secret values into reference metadata or API responses.
 * - Supports server-side environment variable references (`environment_variable`)
 *   and ephemeral in-memory secrets (`ephemeral_memory`) that clear on restart.
 * - Never writes secrets to disk or browser storage and does not claim persistent
 *   encrypted KMS storage when none is provisioned.
 * - Requires explicit authorization validation before resolving any secret value.
 */
export class CredentialManager {
  private readonly store = new Map<string, StoredCredentialEntry>();
  private readonly db: OperationalDatabase | null;

  constructor(options: { db?: OperationalDatabase } = {}) {
    this.db = options.db ?? null;
    if (this.db && this.db.isOpen()) {
      this.hydrateFromDatabase();
    }
  }

  private hydrateFromDatabase(): void {
    if (!this.db || !this.db.isOpen()) return;
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT id, label, category, storage_backend, env_var_name, header_name, username,
                allowed_platforms_json, created_at, updated_at, rotated_at
         FROM credential_references`
      )
      .all() as Array<{
      id: string;
      label: string;
      category: CredentialCategory;
      storage_backend: 'environment_variable' | 'none';
      env_var_name: string | null;
      header_name: string | null;
      username: string | null;
      allowed_platforms_json: string;
      created_at: string;
      updated_at: string;
      rotated_at: string | null;
    }>;

    for (const row of rows) {
      let allowedPlatforms: PlatformFamilyId[] = [];
      try {
        allowedPlatforms = JSON.parse(row.allowed_platforms_json) as PlatformFamilyId[];
      } catch {
        allowedPlatforms = [];
      }
      const envVarName = row.env_var_name ?? undefined;
      const storageBackend: CredentialStorageBackend =
        row.storage_backend === 'environment_variable'
          ? 'environment_variable'
          : 'ephemeral_memory';
      const hasSecretConfigured =
        row.category === 'none'
          ? true
          : Boolean(envVarName && process.env[envVarName] && process.env[envVarName]!.trim());

      const reference: InfrastructureCredentialReference = {
        id: row.id,
        label: row.label,
        category: row.category,
        storageBackend,
        ...(envVarName ? { envVarName } : {}),
        ...(row.header_name ? { headerName: row.header_name } : {}),
        ...(row.username ? { username: row.username } : {}),
        allowedPlatforms,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        ...(row.rotated_at ? { rotatedAt: row.rotated_at } : {}),
        hasSecretConfigured,
      };
      this.store.set(row.id, { reference, ephemeralSecret: null });
    }
  }

  private persistMetadataReference(ref: InfrastructureCredentialReference): void {
    if (!this.db || !this.db.isOpen()) return;
    // STRICT SECURITY INVARIANT: Never persist ephemeral_memory secrets or references
    // carrying raw secret material to disk. Only persist non-secret env_var or 'none' metadata.
    if (ref.category !== 'none' && ref.storageBackend !== 'environment_variable') {
      return;
    }
    const dbBackend =
      ref.category === 'none' && ref.storageBackend !== 'environment_variable'
        ? 'none'
        : 'environment_variable';
    this.db
      .getConnection()
      .prepare(
        `INSERT INTO credential_references (
           id, label, category, storage_backend, env_var_name, header_name, username,
           allowed_platforms_json, created_at, updated_at, rotated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           label = excluded.label,
           category = excluded.category,
           storage_backend = excluded.storage_backend,
           env_var_name = excluded.env_var_name,
           header_name = excluded.header_name,
           username = excluded.username,
           allowed_platforms_json = excluded.allowed_platforms_json,
           updated_at = excluded.updated_at,
           rotated_at = excluded.rotated_at`
      )
      .run(
        ref.id,
        ref.label,
        ref.category,
        dbBackend,
        ref.envVarName ?? null,
        ref.headerName ?? null,
        ref.username ?? null,
        JSON.stringify(ref.allowedPlatforms),
        ref.createdAt,
        ref.updatedAt,
        ref.rotatedAt ?? null
      );
  }

  createReference(input: CreateCredentialReferenceInput): InfrastructureCredentialReference {
    const label = String(input.label ?? '').trim();
    if (!label || label.length > 80) {
      throw new CredentialManagerError(
        'INVALID_CREDENTIAL_LABEL',
        400,
        'Credential label must be between 1 and 80 characters.'
      );
    }

    if (!ALL_CREDENTIAL_CATEGORIES.has(input.category)) {
      throw new CredentialManagerError(
        'UNSUPPORTED_CREDENTIAL_CATEGORY',
        400,
        `Unsupported credential category '${String(input.category)}'.`
      );
    }

    if (
      !Array.isArray(input.allowedPlatforms) ||
      input.allowedPlatforms.length === 0
    ) {
      throw new CredentialManagerError(
        'INVALID_CREDENTIAL_SCOPE',
        400,
        'Credential reference must specify at least one allowed platform family.'
      );
    }

    if (
      input.storageBackend !== 'ephemeral_memory' &&
      input.storageBackend !== 'environment_variable'
    ) {
      throw new CredentialManagerError(
        'INVALID_STORAGE_BACKEND',
        400,
        "Credential storageBackend must be 'ephemeral_memory' or 'environment_variable'."
      );
    }

    let envVarName: string | undefined;
    let ephemeralSecret: string | null = null;
    let hasSecretConfigured = false;

    if (input.category === 'none') {
      hasSecretConfigured = true;
    } else if (input.storageBackend === 'environment_variable') {
      const cleanedEnv = String(input.envVarName ?? '').trim();
      if (!ENV_VAR_NAME_PATTERN.test(cleanedEnv)) {
        throw new CredentialManagerError(
          'INVALID_ENV_VAR_NAME',
          400,
          'Environment variable reference must match /^[A-Z][A-Z0-9_]{1,63}$/.'
        );
      }
      envVarName = cleanedEnv;
      hasSecretConfigured = Boolean(process.env[cleanedEnv] && process.env[cleanedEnv]!.trim());
    } else {
      const secret = String(input.secretValue ?? '');
      if (!secret.trim()) {
        throw new CredentialManagerError(
          'SECRET_REQUIRED',
          400,
          'An ephemeral credential value is required when using ephemeral_memory storage.'
        );
      }
      if (secret.length > 8192) {
        throw new CredentialManagerError(
          'SECRET_TOO_LARGE',
          400,
          'Credential value exceeds maximum allowed size.'
        );
      }
      ephemeralSecret = secret;
      hasSecretConfigured = true;
    }

    const headerName = input.headerName ? String(input.headerName).trim() : undefined;
    if (headerName && !HEADER_NAME_PATTERN.test(headerName)) {
      throw new CredentialManagerError(
        'INVALID_HEADER_NAME',
        400,
        'Credential HTTP header name contains invalid characters.'
      );
    }

    const username = input.username ? String(input.username).trim().slice(0, 128) : undefined;
    const now = new Date().toISOString();
    const id = `cred_${randomUUID().replace(/-/g, '').slice(0, 16)}`;

    const reference: InfrastructureCredentialReference = {
      id,
      label,
      category: input.category,
      storageBackend: input.storageBackend,
      ...(envVarName ? { envVarName } : {}),
      ...(headerName ? { headerName } : {}),
      ...(username ? { username } : {}),
      allowedPlatforms: Array.from(new Set(input.allowedPlatforms)),
      createdAt: now,
      updatedAt: now,
      hasSecretConfigured,
    };

    this.store.set(id, { reference, ephemeralSecret });
    this.persistMetadataReference(reference);
    return this.sanitizeReference(reference);
  }

  listReferences(): InfrastructureCredentialReference[] {
    return Array.from(this.store.values()).map((entry) =>
      this.sanitizeReference(this.refreshEnvPresence(entry))
    );
  }

  getReference(id: string): InfrastructureCredentialReference | undefined {
    const entry = this.store.get(id);
    if (!entry) return undefined;
    return this.sanitizeReference(this.refreshEnvPresence(entry));
  }

  rotateSecret(id: string, newSecretValue: string): InfrastructureCredentialReference {
    const entry = this.store.get(id);
    if (!entry) {
      throw new CredentialManagerError(
        'CREDENTIAL_NOT_FOUND',
        404,
        'Credential reference was not found.'
      );
    }
    if (entry.reference.storageBackend !== 'ephemeral_memory') {
      throw new CredentialManagerError(
        'ROTATION_UNSUPPORTED',
        400,
        'Environment-backed credentials must be rotated in the server environment configuration.'
      );
    }
    if (!newSecretValue || !newSecretValue.trim()) {
      throw new CredentialManagerError(
        'SECRET_REQUIRED',
        400,
        'New credential secret value is required for rotation.'
      );
    }
    const now = new Date().toISOString();
    entry.ephemeralSecret = newSecretValue;
    entry.reference = {
      ...entry.reference,
      updatedAt: now,
      rotatedAt: now,
      hasSecretConfigured: true,
    };
    return this.sanitizeReference(entry.reference);
  }

  deleteReference(id: string): boolean {
    const entry = this.store.get(id);
    if (!entry) return false;
    entry.ephemeralSecret = null;
    if (this.db && this.db.isOpen()) {
      this.db
        .getConnection()
        .prepare('DELETE FROM credential_references WHERE id = ?')
        .run(id);
    }
    return this.store.delete(id);
  }

  /**
   * Resolves a credential secret strictly for server-side transport usage ONLY
   * after verifying explicit InfrastructureAuthorization and platform scope.
   */
  resolveForAuthorizedUse(
    id: string,
    authorization: InfrastructureAuthorization,
    request: {
      readonly targetHost: string;
      readonly platformFamily: PlatformFamilyId;
      readonly connectionMethod: ConnectionMethod;
      readonly operation: string;
    }
  ): ResolvedCredentialSecret {
    const authCheck = validateInfrastructureAuthorization(authorization, request);
    if (!authCheck.valid) {
      throw new CredentialManagerError(
        authCheck.code || 'AUTHORIZATION_REQUIRED',
        403,
        authCheck.errors.join(' ')
      );
    }

    const entry = this.store.get(id);
    if (!entry) {
      throw new CredentialManagerError(
        'CREDENTIAL_NOT_FOUND',
        404,
        'Referenced credential does not exist.'
      );
    }

    if (!entry.reference.allowedPlatforms.includes(request.platformFamily)) {
      throw new CredentialManagerError(
        'CREDENTIAL_PLATFORM_SCOPE_MISMATCH',
        403,
        'Referenced credential is not permitted for the requested platform family.'
      );
    }

    if (entry.reference.category === 'none') {
      return {
        referenceId: entry.reference.id,
        category: 'none',
        secretValue: '',
      };
    }

    let secretValue = '';
    if (entry.reference.storageBackend === 'environment_variable') {
      const envName = entry.reference.envVarName;
      secretValue = envName ? String(process.env[envName] ?? '') : '';
      if (!secretValue.trim()) {
        throw new CredentialManagerError(
          'CREDENTIAL_SECRET_UNAVAILABLE',
          400,
          'Referenced server environment credential is not configured.'
        );
      }
    } else {
      secretValue = entry.ephemeralSecret ?? '';
      if (!secretValue.trim()) {
        throw new CredentialManagerError(
          'CREDENTIAL_SECRET_UNAVAILABLE',
          400,
          'Referenced ephemeral credential is no longer available in server memory.'
        );
      }
    }

    return {
      referenceId: entry.reference.id,
      category: entry.reference.category,
      username: entry.reference.username,
      headerName: entry.reference.headerName,
      secretValue,
    };
  }

  private refreshEnvPresence(entry: StoredCredentialEntry): InfrastructureCredentialReference {
    if (entry.reference.storageBackend === 'environment_variable' && entry.reference.envVarName) {
      const configured = Boolean(
        process.env[entry.reference.envVarName] &&
          process.env[entry.reference.envVarName]!.trim()
      );
      if (configured !== entry.reference.hasSecretConfigured) {
        entry.reference = {
          ...entry.reference,
          hasSecretConfigured: configured,
        };
      }
    }
    return entry.reference;
  }

  private sanitizeReference(
    ref: InfrastructureCredentialReference
  ): InfrastructureCredentialReference {
    return {
      id: ref.id,
      label: ref.label,
      category: ref.category,
      storageBackend: ref.storageBackend,
      ...(ref.envVarName ? { envVarName: ref.envVarName } : {}),
      ...(ref.headerName ? { headerName: ref.headerName } : {}),
      ...(ref.username ? { username: ref.username } : {}),
      allowedPlatforms: [...ref.allowedPlatforms],
      createdAt: ref.createdAt,
      updatedAt: ref.updatedAt,
      ...(ref.rotatedAt ? { rotatedAt: ref.rotatedAt } : {}),
      hasSecretConfigured: ref.hasSecretConfigured,
    };
  }
}
