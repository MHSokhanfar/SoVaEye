import { randomUUID } from 'node:crypto';
import type { ProviderSecretVault } from '../../../ai/secretVault.ts';
import type { OperationalDatabase } from '../../../ops/database.ts';
import { scrubSplunkSecrets } from '../splunkSecurity.ts';
import {
  SqliteSplunkEsCredentialResolver,
  buildSplunkEsSecretAad,
  maskSplunkEsToken,
  validateSplunkEsAuthToken,
  validateSplunkEsAuthenticationType,
  type ResolvedSplunkEsCredential,
  type ResolvedSplunkEsTransportConfig,
  type SplunkEsCredentialResolver,
} from './splunkEsCredentialResolver.ts';
import {
  loadSplunkEsTrustedNetworkPolicy,
  validateSplunkEsBaseEndpointUrl,
  type SplunkEsDestinationScope,
  type SplunkEsTrustedNetworkPolicy,
} from './splunkEsSecurity.ts';
import {
  SPLUNK_ES_ADAPTER_IDS,
  SPLUNK_ES_DEPLOYMENT_TYPES,
  SPLUNK_ES_VERSION_FAMILIES,
  SplunkEsError,
  type CreateSplunkEsIntegrationInput,
  type RotateSplunkEsCredentialInput,
  type SplunkEsAdapterId,
  type SplunkEsAuthenticationType,
  type SplunkEsCapabilityResult,
  type SplunkEsConnectionOutcome,
  type SplunkEsConnectionStatus,
  type SplunkEsDeploymentType,
  type SplunkEsDetectionConfidence,
  type SplunkEsIntegrationRecord,
  type SplunkEsVersionFamily,
  type UpdateSplunkEsIntegrationInput,
} from './types.ts';

interface RawSplunkEsPublicRow {
  id: string;
  name: string;
  description: string | null;
  enabled: number;
  deployment_type: string;
  configured_version_family: string;
  endpoint_url: string;
  endpoint_host: string;
  endpoint_port: number;
  destination_scope: string;
  authentication_type: string;
  credential_key_version: number;
  credential_key_fingerprint: string;
  credential_masked_hint: string;
  credential_updated_at: string;
  custom_ca_enabled: number;
  connection_status: string;
  detected_product: string | null;
  detected_splunk_version: string | null;
  detected_version: string | null;
  detected_version_family: string;
  detection_confidence: string;
  detected_deployment_type: string;
  detected_adapter: string | null;
  detected_capabilities_json: string | null;
  detection_evidence_json: string | null;
  last_connection_test_at: string | null;
  last_successful_connection_at: string | null;
  last_test_latency_ms: number | null;
  last_error_code: string | null;
  last_error_message: string | null;
  last_error_at: string | null;
  created_by: string | null;
  updated_by: string | null;
  created_at: string;
  updated_at: string;
}

/**
 * Explicit public-only SELECT projection. NEVER includes `encrypted_credentials`,
 * `credential_iv`, or `credential_auth_tag`.
 */
const PUBLIC_ES_SELECT_COLUMNS = `
  id, name, description, enabled,
  deployment_type, configured_version_family,
  endpoint_url, endpoint_host, endpoint_port, destination_scope,
  authentication_type,
  credential_key_version, credential_key_fingerprint,
  credential_masked_hint, credential_updated_at,
  custom_ca_enabled,
  connection_status,
  detected_product, detected_splunk_version, detected_version,
  detected_version_family, detection_confidence,
  detected_deployment_type, detected_adapter,
  detected_capabilities_json, detection_evidence_json,
  last_connection_test_at, last_successful_connection_at, last_test_latency_ms,
  last_error_code, last_error_message, last_error_at,
  created_by, updated_by, created_at, updated_at
`;

function validateEsName(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new SplunkEsError(
      'SPLUNK_ES_NAME_REQUIRED',
      400,
      'Splunk ES integration name is required.'
    );
  }
  const cleaned = raw.replace(/[\r\n\0]+/g, ' ').trim();
  if (!cleaned) {
    throw new SplunkEsError(
      'SPLUNK_ES_NAME_REQUIRED',
      400,
      'Splunk ES integration name is required.'
    );
  }
  if (cleaned.length > 120) {
    throw new SplunkEsError(
      'SPLUNK_ES_NAME_INVALID',
      400,
      'Splunk ES integration name must not exceed 120 characters.'
    );
  }
  return cleaned;
}

function validateEsDescription(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string') {
    throw new SplunkEsError(
      'SPLUNK_ES_DESCRIPTION_INVALID',
      400,
      'Splunk ES integration description must be a string.'
    );
  }
  const cleaned = raw.replace(/[\r\n\0]+/g, ' ').trim();
  if (!cleaned) return null;
  if (cleaned.length > 400) {
    throw new SplunkEsError(
      'SPLUNK_ES_DESCRIPTION_INVALID',
      400,
      'Splunk ES integration description must not exceed 400 characters.'
    );
  }
  return cleaned;
}

function validateDeploymentType(raw: unknown): SplunkEsDeploymentType {
  if (raw === undefined || raw === null) return 'unknown';
  if (typeof raw !== 'string') {
    throw new SplunkEsError(
      'SPLUNK_ES_DEPLOYMENT_TYPE_INVALID',
      400,
      `Deployment type must be one of: ${SPLUNK_ES_DEPLOYMENT_TYPES.join(', ')}.`
    );
  }
  const normalized = raw.trim().toLowerCase();
  if (!(SPLUNK_ES_DEPLOYMENT_TYPES as readonly string[]).includes(normalized)) {
    throw new SplunkEsError(
      'SPLUNK_ES_DEPLOYMENT_TYPE_INVALID',
      400,
      `Unsupported deployment type. Allowed values: ${SPLUNK_ES_DEPLOYMENT_TYPES.join(', ')}.`
    );
  }
  return normalized as SplunkEsDeploymentType;
}

function validateVersionFamily(raw: unknown): SplunkEsVersionFamily {
  if (raw === undefined || raw === null) return 'unknown';
  if (typeof raw !== 'string') {
    throw new SplunkEsError(
      'SPLUNK_ES_VERSION_FAMILY_INVALID',
      400,
      `Configured version family must be one of: ${SPLUNK_ES_VERSION_FAMILIES.join(', ')}.`
    );
  }
  const normalized = raw.trim().toLowerCase();
  if (!(SPLUNK_ES_VERSION_FAMILIES as readonly string[]).includes(normalized)) {
    throw new SplunkEsError(
      'SPLUNK_ES_VERSION_FAMILY_INVALID',
      400,
      `Unsupported configured version family. Allowed values: ${SPLUNK_ES_VERSION_FAMILIES.join(', ')}.`
    );
  }
  return normalized as SplunkEsVersionFamily;
}

function validateCustomCaEnabled(raw: unknown): boolean {
  if (raw === undefined || raw === null) return false;
  if (typeof raw !== 'boolean') {
    throw new SplunkEsError(
      'SPLUNK_ES_CUSTOM_CA_FLAG_INVALID',
      400,
      'customCaEnabled must be a boolean; CA certificate paths are strictly server-managed.'
    );
  }
  return raw;
}

function parseJsonArraySafe<T>(raw: string | null): T[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

function mapPublicRow(row: RawSplunkEsPublicRow): SplunkEsIntegrationRecord {
  const adapterVal =
    row.detected_adapter &&
    (SPLUNK_ES_ADAPTER_IDS as readonly string[]).includes(row.detected_adapter)
      ? (row.detected_adapter as SplunkEsAdapterId)
      : null;

  return {
    id: row.id,
    name: row.name,
    description: row.description ?? null,
    enabled: Boolean(row.enabled),
    deploymentType: (row.deployment_type || 'unknown') as SplunkEsDeploymentType,
    configuredVersionFamily: (row.configured_version_family ||
      'unknown') as SplunkEsVersionFamily,
    endpointUrl: row.endpoint_url,
    endpointHost: row.endpoint_host,
    endpointPort: Number(row.endpoint_port),
    destinationScope: row.destination_scope as SplunkEsDestinationScope,
    authenticationType: (row.authentication_type ||
      'bearer_token') as SplunkEsAuthenticationType,
    hasCredentials: true,
    credentialKeyVersion: Number(row.credential_key_version ?? 1),
    credentialKeyFingerprint: row.credential_key_fingerprint,
    credentialMaskedHint: row.credential_masked_hint,
    credentialUpdatedAt: row.credential_updated_at,
    customCaEnabled: Boolean(row.custom_ca_enabled),
    connectionStatus: (row.connection_status ||
      'untested') as SplunkEsConnectionStatus,
    detectedProduct: row.detected_product ?? null,
    detectedSplunkVersion: row.detected_splunk_version ?? null,
    detectedVersion: row.detected_version ?? null,
    detectedVersionFamily: (row.detected_version_family ||
      'unknown') as SplunkEsVersionFamily,
    detectionConfidence: (row.detection_confidence ||
      'none') as SplunkEsDetectionConfidence,
    detectedDeploymentType: (row.detected_deployment_type ||
      'unknown') as SplunkEsDeploymentType,
    detectedAdapter: adapterVal,
    detectedCapabilities: parseJsonArraySafe<SplunkEsCapabilityResult>(
      row.detected_capabilities_json
    ),
    detectionEvidence: parseJsonArraySafe<string>(row.detection_evidence_json),
    lastConnectionTestAt: row.last_connection_test_at ?? null,
    lastSuccessfulConnectionAt: row.last_successful_connection_at ?? null,
    lastTestLatencyMs:
      typeof row.last_test_latency_ms === 'number'
        ? row.last_test_latency_ms
        : null,
    lastErrorCode: row.last_error_code ?? null,
    lastErrorMessage: row.last_error_message ?? null,
    lastErrorAt: row.last_error_at ?? null,
    createdBy: row.created_by ?? null,
    updatedBy: row.updated_by ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export interface SplunkEsRepositoryOptions {
  readonly db: OperationalDatabase;
  readonly vault: ProviderSecretVault;
  readonly envProvider?: () => Record<string, string | undefined>;
  readonly networkPolicy?: SplunkEsTrustedNetworkPolicy;
}

export interface PersistSplunkEsConnectionTestInput {
  readonly connectionStatus: SplunkEsConnectionOutcome;
  readonly detectedProduct: string | null;
  readonly detectedSplunkVersion: string | null;
  readonly detectedVersion: string | null;
  readonly detectedVersionFamily: SplunkEsVersionFamily;
  readonly detectionConfidence: SplunkEsDetectionConfidence;
  readonly detectedDeploymentType: SplunkEsDeploymentType;
  readonly detectedAdapter: SplunkEsAdapterId;
  readonly detectedCapabilities: readonly SplunkEsCapabilityResult[];
  readonly detectionEvidence: readonly string[];
  readonly testedAt: string;
  readonly latencyMs: number;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
}

/**
 * Persistent SQLite repository for Stage E3-C Splunk Enterprise Security integrations.
 *
 * Security invariants:
 * - Stored in dedicated Migration v10 table `splunk_es_integrations` (strictly isolated
 *   from `splunk_integrations` HEC records).
 * - Encrypts ES auth tokens with `ProviderSecretVault` (AES-256-GCM) bound to
 *   `buildSplunkEsSecretAad(id, authenticationType)`.
 * - Validates endpoint URLs against E3-B server-managed `SplunkEsTrustedNetworkPolicy`.
 * - Never stores plaintext tokens, CA filesystem paths, arbitrary TLS options, or raw error bodies.
 */
export class SplunkEsRepository implements SplunkEsCredentialResolver {
  private readonly db: OperationalDatabase;
  private readonly vault: ProviderSecretVault;
  private readonly envProvider: () => Record<string, string | undefined>;
  private readonly fixedNetworkPolicy?: SplunkEsTrustedNetworkPolicy;
  private readonly credentialResolver: SqliteSplunkEsCredentialResolver;

  constructor(options: SplunkEsRepositoryOptions) {
    this.db = options.db;
    this.vault = options.vault;
    this.envProvider = options.envProvider ?? (() => process.env);
    this.fixedNetworkPolicy = options.networkPolicy;
    this.credentialResolver = new SqliteSplunkEsCredentialResolver(
      options.db,
      options.vault
    );
  }

  getTrustedNetworkPolicy(): SplunkEsTrustedNetworkPolicy {
    return (
      this.fixedNetworkPolicy ??
      loadSplunkEsTrustedNetworkPolicy(this.envProvider())
    );
  }

  create(
    input: CreateSplunkEsIntegrationInput,
    actorId: string | null = null
  ): SplunkEsIntegrationRecord {
    const name = validateEsName(input?.name);
    const description = validateEsDescription(input?.description);
    const enabled = input?.enabled === undefined ? true : Boolean(input.enabled);
    const deploymentType = validateDeploymentType(input?.deploymentType);
    const configuredVersionFamily = validateVersionFamily(
      input?.configuredVersionFamily
    );
    const authenticationType = validateSplunkEsAuthenticationType(
      input?.authenticationType
    );
    const customCaEnabled = validateCustomCaEnabled(input?.customCaEnabled);

    const trustedPolicy = this.getTrustedNetworkPolicy();
    const validatedEndpoint = validateSplunkEsBaseEndpointUrl(
      input?.endpointUrl,
      trustedPolicy
    );

    const validatedToken = validateSplunkEsAuthToken(input?.credentialToken);
    const maskedHint = maskSplunkEsToken(validatedToken);

    const id = `splkes_${randomUUID().replace(/-/g, '')}`;
    const aad = buildSplunkEsSecretAad(id, authenticationType);
    const encrypted = this.vault.encryptSecret(validatedToken, aad);
    const now = new Date().toISOString();

    try {
      this.db
        .getConnection()
        .prepare(
          `INSERT INTO splunk_es_integrations (
            id, name, description, enabled,
            deployment_type, configured_version_family,
            endpoint_url, endpoint_host, endpoint_port, destination_scope,
            authentication_type,
            encrypted_credentials, credential_iv, credential_auth_tag,
            credential_key_version, credential_key_fingerprint,
            credential_masked_hint, credential_updated_at,
            custom_ca_enabled,
            connection_status,
            detected_version_family, detection_confidence, detected_deployment_type,
            created_by, updated_by, created_at, updated_at
          ) VALUES (
            ?, ?, ?, ?,
            ?, ?,
            ?, ?, ?, ?,
            ?,
            ?, ?, ?,
            ?, ?,
            ?, ?,
            ?,
            'untested',
            'unknown', 'none', 'unknown',
            ?, ?, ?, ?
          )`
        )
        .run(
          id,
          name,
          description,
          enabled ? 1 : 0,
          deploymentType,
          configuredVersionFamily,
          validatedEndpoint.baseUrl,
          validatedEndpoint.hostname,
          validatedEndpoint.port,
          validatedEndpoint.destinationScope,
          authenticationType,
          encrypted.ciphertextHex,
          encrypted.ivHex,
          encrypted.authTagHex,
          encrypted.version,
          encrypted.keyFingerprint,
          maskedHint,
          now,
          customCaEnabled ? 1 : 0,
          actorId ?? null,
          actorId ?? null,
          now,
          now
        );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/UNIQUE constraint failed/i.test(msg)) {
        throw new SplunkEsError(
          'SPLUNK_ES_NAME_CONFLICT',
          409,
          `A Splunk ES integration named "${name}" already exists.`
        );
      }
      throw err;
    }

    const created = this.getById(id);
    if (!created) {
      throw new SplunkEsError(
        'SPLUNK_ES_PERSISTENCE_FAILED',
        500,
        'Failed to read back newly created Splunk ES integration.'
      );
    }
    return created;
  }

  list(): SplunkEsIntegrationRecord[] {
    if (!this.db.isOpen()) return [];
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT ${PUBLIC_ES_SELECT_COLUMNS}
         FROM splunk_es_integrations
         ORDER BY created_at DESC, rowid DESC`
      )
      .all() as unknown as RawSplunkEsPublicRow[];
    return rows.map(mapPublicRow);
  }

  getById(id: string): SplunkEsIntegrationRecord | null {
    const cleaned = (id ?? '').trim();
    if (!cleaned || !this.db.isOpen()) return null;
    const row = this.db
      .getConnection()
      .prepare(
        `SELECT ${PUBLIC_ES_SELECT_COLUMNS}
         FROM splunk_es_integrations
         WHERE id = ?`
      )
      .get(cleaned) as unknown as RawSplunkEsPublicRow | undefined;
    return row ? mapPublicRow(row) : null;
  }

  update(
    id: string,
    input: UpdateSplunkEsIntegrationInput,
    actorId: string | null = null
  ): {
    readonly record: SplunkEsIntegrationRecord;
    readonly credentialRotated: boolean;
    readonly endpointChanged: boolean;
    readonly enabledChanged: boolean;
  } {
    const existing = this.getById(id);
    if (!existing) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${id}" was not found.`,
        { category: 'not_found' }
      );
    }

    const name =
      input.name !== undefined ? validateEsName(input.name) : existing.name;
    const description =
      input.description !== undefined
        ? validateEsDescription(input.description)
        : existing.description;
    const enabled =
      input.enabled !== undefined ? Boolean(input.enabled) : existing.enabled;
    const enabledChanged = enabled !== existing.enabled;
    const deploymentType =
      input.deploymentType !== undefined
        ? validateDeploymentType(input.deploymentType)
        : existing.deploymentType;
    const configuredVersionFamily =
      input.configuredVersionFamily !== undefined
        ? validateVersionFamily(input.configuredVersionFamily)
        : existing.configuredVersionFamily;
    const customCaEnabled =
      input.customCaEnabled !== undefined
        ? validateCustomCaEnabled(input.customCaEnabled)
        : existing.customCaEnabled;

    const authenticationType =
      input.authenticationType !== undefined
        ? validateSplunkEsAuthenticationType(input.authenticationType)
        : existing.authenticationType;
    const authTypeChanged = authenticationType !== existing.authenticationType;

    let endpointUrl = existing.endpointUrl;
    let endpointHost = existing.endpointHost;
    let endpointPort = existing.endpointPort;
    let destinationScope = existing.destinationScope;
    let endpointChanged = false;

    if (input.endpointUrl !== undefined) {
      const trustedPolicy = this.getTrustedNetworkPolicy();
      const validated = validateSplunkEsBaseEndpointUrl(
        input.endpointUrl,
        trustedPolicy
      );
      endpointChanged = validated.baseUrl !== existing.endpointUrl;
      endpointUrl = validated.baseUrl;
      endpointHost = validated.hostname;
      endpointPort = validated.port;
      destinationScope = validated.destinationScope;
    }

    let shouldRotateCredential = false;
    if (input.credentialToken !== undefined && input.credentialToken !== null) {
      if (typeof input.credentialToken !== 'string') {
        throw new SplunkEsError(
          'SPLUNK_ES_CREDENTIAL_INVALID',
          400,
          'Splunk ES credential token must be a string when provided.'
        );
      }
      if (input.credentialToken.trim().length > 0) {
        shouldRotateCredential = true;
      }
    }

    // Changing authenticationType alters the AAD context, so either supply a new token
    // or re-encrypt the existing decrypted token under the new AAD atomically.
    const connectivityConfigChanged =
      endpointChanged ||
      shouldRotateCredential ||
      authTypeChanged ||
      customCaEnabled !== existing.customCaEnabled;

    const now = new Date().toISOString();

    try {
      if (shouldRotateCredential || authTypeChanged) {
        let tokenToEncrypt: string;
        if (shouldRotateCredential) {
          tokenToEncrypt = validateSplunkEsAuthToken(input.credentialToken);
        } else {
          const decrypted = this.credentialResolver.decryptCredential(existing.id);
          if (!decrypted) {
            throw new SplunkEsError(
              'SPLUNK_ES_CREDENTIAL_UNAVAILABLE',
              500,
              'Unable to re-bind stored Splunk ES credential to updated authentication scheme.'
            );
          }
          tokenToEncrypt = decrypted.token;
        }
        const maskedHint = maskSplunkEsToken(tokenToEncrypt);
        const aad = buildSplunkEsSecretAad(existing.id, authenticationType);
        const encrypted = this.vault.encryptSecret(tokenToEncrypt, aad);

        this.db
          .getConnection()
          .prepare(
            `UPDATE splunk_es_integrations
             SET name = ?,
                 description = ?,
                 enabled = ?,
                 deployment_type = ?,
                 configured_version_family = ?,
                 endpoint_url = ?,
                 endpoint_host = ?,
                 endpoint_port = ?,
                 destination_scope = ?,
                 authentication_type = ?,
                 encrypted_credentials = ?,
                 credential_iv = ?,
                 credential_auth_tag = ?,
                 credential_key_version = ?,
                 credential_key_fingerprint = ?,
                 credential_masked_hint = ?,
                 credential_updated_at = ?,
                 custom_ca_enabled = ?,
                 connection_status = 'untested',
                 detected_product = NULL,
                 detected_splunk_version = NULL,
                 detected_version = NULL,
                 detected_version_family = 'unknown',
                 detection_confidence = 'none',
                 detected_deployment_type = 'unknown',
                 detected_adapter = NULL,
                 detected_capabilities_json = NULL,
                 detection_evidence_json = NULL,
                 last_error_code = NULL,
                 last_error_message = NULL,
                 last_error_at = NULL,
                 updated_by = ?,
                 updated_at = ?
             WHERE id = ?`
          )
          .run(
            name,
            description,
            enabled ? 1 : 0,
            deploymentType,
            configuredVersionFamily,
            endpointUrl,
            endpointHost,
            endpointPort,
            destinationScope,
            authenticationType,
            encrypted.ciphertextHex,
            encrypted.ivHex,
            encrypted.authTagHex,
            encrypted.version,
            encrypted.keyFingerprint,
            maskedHint,
            now,
            customCaEnabled ? 1 : 0,
            actorId ?? null,
            now,
            existing.id
          );
      } else if (connectivityConfigChanged) {
        this.db
          .getConnection()
          .prepare(
            `UPDATE splunk_es_integrations
             SET name = ?,
                 description = ?,
                 enabled = ?,
                 deployment_type = ?,
                 configured_version_family = ?,
                 endpoint_url = ?,
                 endpoint_host = ?,
                 endpoint_port = ?,
                 destination_scope = ?,
                 custom_ca_enabled = ?,
                 connection_status = 'untested',
                 detected_product = NULL,
                 detected_splunk_version = NULL,
                 detected_version = NULL,
                 detected_version_family = 'unknown',
                 detection_confidence = 'none',
                 detected_deployment_type = 'unknown',
                 detected_adapter = NULL,
                 detected_capabilities_json = NULL,
                 detection_evidence_json = NULL,
                 last_error_code = NULL,
                 last_error_message = NULL,
                 last_error_at = NULL,
                 updated_by = ?,
                 updated_at = ?
             WHERE id = ?`
          )
          .run(
            name,
            description,
            enabled ? 1 : 0,
            deploymentType,
            configuredVersionFamily,
            endpointUrl,
            endpointHost,
            endpointPort,
            destinationScope,
            customCaEnabled ? 1 : 0,
            actorId ?? null,
            now,
            existing.id
          );
      } else {
        this.db
          .getConnection()
          .prepare(
            `UPDATE splunk_es_integrations
             SET name = ?,
                 description = ?,
                 enabled = ?,
                 deployment_type = ?,
                 configured_version_family = ?,
                 updated_by = ?,
                 updated_at = ?
             WHERE id = ?`
          )
          .run(
            name,
            description,
            enabled ? 1 : 0,
            deploymentType,
            configuredVersionFamily,
            actorId ?? null,
            now,
            existing.id
          );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/UNIQUE constraint failed/i.test(msg)) {
        throw new SplunkEsError(
          'SPLUNK_ES_NAME_CONFLICT',
          409,
          `A Splunk ES integration named "${name}" already exists.`
        );
      }
      throw err;
    }

    const updated = this.getById(existing.id);
    if (!updated) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${id}" was not found after update.`,
        { category: 'not_found' }
      );
    }

    return {
      record: updated,
      credentialRotated: shouldRotateCredential,
      endpointChanged,
      enabledChanged,
    };
  }

  rotateCredential(
    id: string,
    input: RotateSplunkEsCredentialInput,
    actorId: string | null = null
  ): {
    readonly record: SplunkEsIntegrationRecord;
    readonly previousMaskedHint: string;
    readonly previousKeyFingerprint: string;
  } {
    const existing = this.getById(id);
    if (!existing) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${id}" was not found.`,
        { category: 'not_found' }
      );
    }

    const validatedToken = validateSplunkEsAuthToken(input?.credentialToken);
    const authenticationType =
      input?.authenticationType !== undefined
        ? validateSplunkEsAuthenticationType(input.authenticationType)
        : existing.authenticationType;
    const maskedHint = maskSplunkEsToken(validatedToken);
    const aad = buildSplunkEsSecretAad(existing.id, authenticationType);
    const encrypted = this.vault.encryptSecret(validatedToken, aad);
    const now = new Date().toISOString();

    this.db
      .getConnection()
      .prepare(
        `UPDATE splunk_es_integrations
         SET authentication_type = ?,
             encrypted_credentials = ?,
             credential_iv = ?,
             credential_auth_tag = ?,
             credential_key_version = ?,
             credential_key_fingerprint = ?,
             credential_masked_hint = ?,
             credential_updated_at = ?,
             connection_status = 'untested',
             last_error_code = NULL,
             last_error_message = NULL,
             last_error_at = NULL,
             updated_by = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        authenticationType,
        encrypted.ciphertextHex,
        encrypted.ivHex,
        encrypted.authTagHex,
        encrypted.version,
        encrypted.keyFingerprint,
        maskedHint,
        now,
        actorId ?? null,
        now,
        existing.id
      );

    const updated = this.getById(existing.id);
    if (!updated) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${id}" was not found after credential rotation.`,
        { category: 'not_found' }
      );
    }

    return {
      record: updated,
      previousMaskedHint: existing.credentialMaskedHint,
      previousKeyFingerprint: existing.credentialKeyFingerprint,
    };
  }

  setEnabled(
    id: string,
    enabled: boolean,
    actorId: string | null = null
  ): SplunkEsIntegrationRecord {
    const existing = this.getById(id);
    if (!existing) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${id}" was not found.`,
        { category: 'not_found' }
      );
    }
    const now = new Date().toISOString();
    this.db
      .getConnection()
      .prepare(
        `UPDATE splunk_es_integrations
         SET enabled = ?, updated_by = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(enabled ? 1 : 0, actorId ?? null, now, existing.id);

    const updated = this.getById(existing.id);
    if (!updated) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${id}" was not found.`,
        { category: 'not_found' }
      );
    }
    return updated;
  }

  delete(id: string): SplunkEsIntegrationRecord {
    const existing = this.getById(id);
    if (!existing) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${id}" was not found.`,
        { category: 'not_found' }
      );
    }
    this.db
      .getConnection()
      .prepare('DELETE FROM splunk_es_integrations WHERE id = ?')
      .run(existing.id);
    return existing;
  }

  recordConnectionTestResult(
    id: string,
    result: PersistSplunkEsConnectionTestInput
  ): void {
    if (!this.db.isOpen()) return;
    const isSuccess =
      result.connectionStatus === 'connected' ||
      result.connectionStatus === 'partially_detected';
    const sanitizedMessage = result.errorMessage
      ? scrubSplunkSecrets(result.errorMessage).slice(0, 300)
      : null;
    const sanitizedErrorCode = result.errorCode
      ? String(result.errorCode).replace(/[^A-Z0-9_]/gi, '_').slice(0, 80)
      : null;
    const sanitizedEvidence = result.detectionEvidence.map((item) =>
      scrubSplunkSecrets(item).slice(0, 240)
    );

    this.db
      .getConnection()
      .prepare(
        `UPDATE splunk_es_integrations
         SET connection_status = ?,
             detected_product = ?,
             detected_splunk_version = ?,
             detected_version = ?,
             detected_version_family = ?,
             detection_confidence = ?,
             detected_deployment_type = ?,
             detected_adapter = ?,
             detected_capabilities_json = ?,
             detection_evidence_json = ?,
             last_connection_test_at = ?,
             last_successful_connection_at = CASE WHEN ? = 1 THEN ? ELSE last_successful_connection_at END,
             last_test_latency_ms = ?,
             last_error_code = ?,
             last_error_message = ?,
             last_error_at = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        result.connectionStatus,
        result.detectedProduct ? result.detectedProduct.slice(0, 120) : null,
        result.detectedSplunkVersion
          ? result.detectedSplunkVersion.slice(0, 64)
          : null,
        result.detectedVersion ? result.detectedVersion.slice(0, 64) : null,
        result.detectedVersionFamily,
        result.detectionConfidence,
        result.detectedDeploymentType,
        result.detectedAdapter,
        JSON.stringify(result.detectedCapabilities),
        JSON.stringify(sanitizedEvidence),
        result.testedAt,
        isSuccess ? 1 : 0,
        result.testedAt,
        Math.max(0, Math.round(result.latencyMs)),
        sanitizedErrorCode,
        sanitizedMessage,
        sanitizedErrorCode ? result.testedAt : null,
        result.testedAt,
        id
      );
  }

  // ---- SplunkEsCredentialResolver delegation ----

  resolveTransportConfig(
    integrationId: string
  ): ResolvedSplunkEsTransportConfig | null {
    return this.credentialResolver.resolveTransportConfig(integrationId);
  }

  decryptCredential(integrationId: string): ResolvedSplunkEsCredential | null {
    return this.credentialResolver.decryptCredential(integrationId);
  }
}
