import type { ProviderSecretVault } from '../../../ai/secretVault.ts';
import type { OperationalDatabase } from '../../../ops/database.ts';
import type { SplunkEsDestinationScope } from './splunkEsSecurity.ts';
import {
  SPLUNK_ES_AUTHENTICATION_TYPES,
  SplunkEsError,
  type SplunkEsAuthenticationType,
  type SplunkEsDeploymentType,
  type SplunkEsVersionFamily,
} from './types.ts';

const MIN_TOKEN_LENGTH = 16;
const MAX_TOKEN_LENGTH = 4096;
const PRINTABLE_ASCII_NO_SPACE_PATTERN = /^[\x21-\x7E]+$/;
const SAFE_ES_INTEGRATION_ID_PATTERN = /^splkes_[a-f0-9]{16,64}$/i;

export interface ResolvedSplunkEsTransportConfig {
  readonly id: string;
  readonly name: string;
  readonly enabled: boolean;
  readonly endpointUrl: string;
  readonly endpointHost: string;
  readonly endpointPort: number;
  readonly destinationScope: SplunkEsDestinationScope;
  readonly deploymentType: SplunkEsDeploymentType;
  readonly configuredVersionFamily: SplunkEsVersionFamily;
  readonly authenticationType: SplunkEsAuthenticationType;
  readonly customCaEnabled: boolean;
}

export interface ResolvedSplunkEsCredential {
  readonly authenticationType: SplunkEsAuthenticationType;
  readonly token: string;
  readonly keyVersion: number;
  readonly usedPreviousKey: boolean;
}

/**
 * Abstraction used by `SplunkEsRestClient` to resolve ES transport metadata and
 * decrypt ES REST authentication tokens on demand without exposing credentials
 * to CRUD read paths, logs, or audit records.
 */
export interface SplunkEsCredentialResolver {
  resolveTransportConfig(integrationId: string): ResolvedSplunkEsTransportConfig | null;
  decryptCredential(integrationId: string): ResolvedSplunkEsCredential | null;
}

/**
 * Validates and normalizes an ES authentication type.
 * Only approved token-based schemes (`bearer_token`, `splunk_token`) are permitted.
 * Username/password authentication is explicitly prohibited in Stage E3-C.
 */
export function validateSplunkEsAuthenticationType(
  raw: unknown
): SplunkEsAuthenticationType {
  if (raw === undefined || raw === null) {
    return 'bearer_token';
  }
  if (typeof raw !== 'string') {
    throw new SplunkEsError(
      'SPLUNK_ES_AUTH_TYPE_UNSUPPORTED',
      400,
      `Splunk ES authentication type must be one of: ${SPLUNK_ES_AUTHENTICATION_TYPES.join(', ')}.`
    );
  }
  const normalized = raw.trim().toLowerCase();
  if (
    !(SPLUNK_ES_AUTHENTICATION_TYPES as readonly string[]).includes(normalized)
  ) {
    throw new SplunkEsError(
      'SPLUNK_ES_AUTH_TYPE_UNSUPPORTED',
      400,
      `Unsupported Splunk ES authentication type. Only token-based schemes (${SPLUNK_ES_AUTHENTICATION_TYPES.join(', ')}) are permitted; username/password storage is prohibited.`
    );
  }
  return normalized as SplunkEsAuthenticationType;
}

/**
 * Strictly validates an ES Bearer/Splunk authentication token before encryption.
 * Rejects empty strings, whitespace, control chars, accidentally pasted auth prefixes,
 * PEM private keys, and tokens outside bounded length limits (16..4096 chars).
 */
export function validateSplunkEsAuthToken(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new SplunkEsError(
      'SPLUNK_ES_CREDENTIAL_REQUIRED',
      400,
      'A Splunk ES authentication token string is required.'
    );
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new SplunkEsError(
      'SPLUNK_ES_CREDENTIAL_REQUIRED',
      400,
      'Splunk ES authentication token cannot be empty.'
    );
  }
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i.test(trimmed)) {
    throw new SplunkEsError(
      'SPLUNK_ES_CREDENTIAL_INVALID',
      400,
      'PEM private keys cannot be supplied as a Splunk ES authentication token.'
    );
  }
  if (/^(?:bearer|splunk|basic)\s+/i.test(trimmed)) {
    throw new SplunkEsError(
      'SPLUNK_ES_CREDENTIAL_INVALID',
      400,
      'Provide the raw Splunk ES token without an Authorization scheme prefix ("Bearer" or "Splunk").'
    );
  }
  if (trimmed.length < MIN_TOKEN_LENGTH || trimmed.length > MAX_TOKEN_LENGTH) {
    throw new SplunkEsError(
      'SPLUNK_ES_CREDENTIAL_INVALID',
      400,
      `Splunk ES authentication token must be between ${MIN_TOKEN_LENGTH} and ${MAX_TOKEN_LENGTH} characters.`
    );
  }
  if (!PRINTABLE_ASCII_NO_SPACE_PATTERN.test(trimmed)) {
    throw new SplunkEsError(
      'SPLUNK_ES_CREDENTIAL_INVALID',
      400,
      'Splunk ES authentication token contains whitespace, control characters, or non-ASCII bytes.'
    );
  }
  return trimmed;
}

/**
 * Non-reversible masked hint for safe display and audit correlation.
 * Reveals only the last 4 characters and never leaks token prefixes or structure.
 */
export function maskSplunkEsToken(rawToken: string): string {
  const trimmed = (rawToken ?? '').trim();
  if (trimmed.length < 8) return '••••';
  return `••••${trimmed.slice(-4)}`;
}

/**
 * Distinct per-integration AAD context for Splunk ES credentials.
 *
 * Security isolation:
 * - Cryptographically separated from Splunk HEC AAD (`splunk_integration:<id>:hec_token`),
 *   AI provider AAD, and Slack webhook AAD.
 * - Binds both the unique ES integration ID and the authentication type so swapping
 *   ciphertext between HEC and ES, between two ES records, or across auth schemes
 *   fails AES-256-GCM authentication unconditionally.
 */
export function buildSplunkEsSecretAad(
  integrationId: string,
  authenticationType: SplunkEsAuthenticationType
): string {
  const cleaned = (integrationId ?? '').trim();
  if (!SAFE_ES_INTEGRATION_ID_PATTERN.test(cleaned)) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_ID',
      400,
      'Invalid Splunk ES integration identifier for credential AAD binding.'
    );
  }
  const validatedAuthType = validateSplunkEsAuthenticationType(authenticationType);
  return `splunk_es_integration:${cleaned}:auth:${validatedAuthType}:v1`;
}

/**
 * Constructs the outbound HTTP `Authorization` header value for a decrypted ES token.
 * Must NEVER be logged, returned in responses, or persisted.
 */
export function buildSplunkEsAuthorizationHeader(
  authenticationType: SplunkEsAuthenticationType,
  token: string
): string {
  const scheme = authenticationType === 'splunk_token' ? 'Splunk' : 'Bearer';
  return `${scheme} ${token}`;
}

interface RawSplunkEsTransportRow {
  id: string;
  name: string;
  enabled: number;
  deployment_type: string;
  configured_version_family: string;
  endpoint_url: string;
  endpoint_host: string;
  endpoint_port: number;
  destination_scope: string;
  authentication_type: string;
  encrypted_credentials: string;
  credential_iv: string;
  credential_auth_tag: string;
  credential_key_version: number;
  credential_key_fingerprint: string;
  custom_ca_enabled: number;
}

/**
 * SQLite + ProviderSecretVault credential resolver for Stage E3-C Splunk ES integrations.
 *
 * Security invariants:
 * - Reads exclusively from `splunk_es_integrations` (never `splunk_integrations`).
 * - Parameterized SQL queries only (`WHERE id = ?`).
 * - Separates non-secret metadata lookup from on-demand credential decryption.
 * - Decrypts with `ProviderSecretVault` (AES-256-GCM) bound to `buildSplunkEsSecretAad(id, authType)`.
 * - Never caches or logs decrypted tokens.
 */
export class SqliteSplunkEsCredentialResolver implements SplunkEsCredentialResolver {
  private readonly db: OperationalDatabase;
  private readonly vault: ProviderSecretVault;

  constructor(db: OperationalDatabase, vault: ProviderSecretVault) {
    this.db = db;
    this.vault = vault;
  }

  resolveTransportConfig(
    integrationId: string
  ): ResolvedSplunkEsTransportConfig | null {
    const cleaned = (integrationId ?? '').trim();
    if (!cleaned || !this.db.isOpen()) return null;

    const row = this.db
      .getConnection()
      .prepare(
        `SELECT id, name, enabled, deployment_type, configured_version_family,
                endpoint_url, endpoint_host, endpoint_port, destination_scope,
                authentication_type, custom_ca_enabled
         FROM splunk_es_integrations
         WHERE id = ?`
      )
      .get(cleaned) as unknown as RawSplunkEsTransportRow | undefined;

    if (!row) return null;

    return {
      id: row.id,
      name: row.name,
      enabled: Boolean(row.enabled),
      endpointUrl: row.endpoint_url,
      endpointHost: row.endpoint_host,
      endpointPort: Number(row.endpoint_port),
      destinationScope: row.destination_scope as SplunkEsDestinationScope,
      deploymentType: (row.deployment_type || 'unknown') as SplunkEsDeploymentType,
      configuredVersionFamily: (row.configured_version_family ||
        'unknown') as SplunkEsVersionFamily,
      authenticationType: validateSplunkEsAuthenticationType(
        row.authentication_type
      ),
      customCaEnabled: Boolean(row.custom_ca_enabled),
    };
  }

  decryptCredential(integrationId: string): ResolvedSplunkEsCredential | null {
    const cleaned = (integrationId ?? '').trim();
    if (!cleaned || !this.db.isOpen()) return null;

    const row = this.db
      .getConnection()
      .prepare(
        `SELECT id, authentication_type, encrypted_credentials, credential_iv,
                credential_auth_tag, credential_key_version, credential_key_fingerprint
         FROM splunk_es_integrations
         WHERE id = ?`
      )
      .get(cleaned) as unknown as RawSplunkEsTransportRow | undefined;

    if (!row) return null;

    const authType = validateSplunkEsAuthenticationType(row.authentication_type);
    const decrypted = this.vault.decryptSecret(
      {
        version: 1,
        algorithm: 'aes-256-gcm',
        keyFingerprint: row.credential_key_fingerprint ?? '',
        ivHex: row.credential_iv ?? '',
        authTagHex: row.credential_auth_tag ?? '',
        ciphertextHex: row.encrypted_credentials ?? '',
      },
      buildSplunkEsSecretAad(row.id, authType)
    );

    return {
      authenticationType: authType,
      token: decrypted.plaintext,
      keyVersion: Number(row.credential_key_version ?? 1),
      usedPreviousKey: decrypted.usedPreviousKey,
    };
  }
}
