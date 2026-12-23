import { randomUUID } from 'node:crypto';
import type { ProviderSecretVault } from '../../ai/secretVault.ts';
import type { OperationalDatabase } from '../../ops/database.ts';
import type { DeliveryEventSeverity } from '../delivery/types.ts';
import type {
  ResolvedSplunkIntegrationConfig,
  SplunkCredentialResolver,
} from './splunkCredentialResolver.ts';
import {
  isVerifiedSplunkEvent,
  validateSplunkMinSeverity,
  validateSplunkSubscriptions,
} from './splunkEventCatalog.ts';
import {
  buildSplunkSecretAad,
  loadSplunkTrustedNetworkPolicy,
  maskSplunkHecToken,
  scrubSplunkSecrets,
  validateSplunkHecEndpointUrl,
  validateSplunkHecToken,
  type SplunkTrustedNetworkPolicy,
} from './splunkSecurity.ts';
import {
  CIM_MAPPING_PROFILES,
  DEFAULT_CIM_MAPPING_PROFILE,
  isSupportedCimMappingProfile,
  resolveCimMappingProfile,
  type CimMappingProfileId,
} from './cim/index.ts';
import {
  SPLUNK_HEC_PROVIDER_TYPE,
  SplunkIntegrationError,
  type CreateSplunkIntegrationInput,
  type SplunkConnectionTestStatus,
  type SplunkDestinationScope,
  type SplunkEventType,
  type SplunkIntegrationRecord,
  type UpdateSplunkIntegrationInput,
} from './types.ts';

interface RawSplunkIntegrationRow {
  id: string;
  name: string;
  description: string | null;
  enabled: number;
  hec_endpoint_url: string;
  hec_endpoint_host: string;
  destination_scope: string;
  hec_token_ciphertext?: string;
  hec_token_iv?: string;
  hec_token_auth_tag?: string;
  hec_token_key_fingerprint: string;
  hec_token_masked_hint: string;
  hec_token_updated_at: string;
  target_index: string | null;
  default_source: string;
  default_sourcetype_prefix: string;
  host_override: string | null;
  subscriptions_json: string;
  min_severity: string;
  indexer_ack_enabled: number;
  cim_mapping_profile?: string | null;
  cim_profile_updated_at?: string | null;
  last_test_status: string;
  last_tested_at: string | null;
  last_test_http_status: number | null;
  last_test_hec_code: number | null;
  last_test_latency_ms: number | null;
  last_test_error: string | null;
  last_delivery_at: string | null;
  created_at: string;
  updated_at: string;
  created_by: string | null;
}

const PUBLIC_SELECT_COLUMNS = `
  id, name, description, enabled,
  hec_endpoint_url, hec_endpoint_host, destination_scope,
  hec_token_key_fingerprint, hec_token_masked_hint, hec_token_updated_at,
  target_index, default_source, default_sourcetype_prefix, host_override,
  subscriptions_json, min_severity, indexer_ack_enabled,
  cim_mapping_profile, cim_profile_updated_at,
  last_test_status, last_tested_at, last_test_http_status, last_test_hec_code,
  last_test_latency_ms, last_test_error, last_delivery_at,
  created_at, updated_at, created_by
`;

const SAFE_INDEX_PATTERN = /^[a-z0-9][a-z0-9_-]{0,79}$/;
const SAFE_SOURCE_PATTERN = /^[a-zA-Z0-9._:/-]{1,128}$/;
const SAFE_SOURCETYPE_PREFIX_PATTERN = /^[a-z0-9][a-z0-9:_-]{0,63}$/;
const SAFE_HOST_PATTERN = /^[a-zA-Z0-9._-]{1,253}$/;

function validateIntegrationName(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new SplunkIntegrationError(
      'SPLUNK_NAME_REQUIRED',
      400,
      'Splunk integration name is required.'
    );
  }
  const cleaned = raw.replace(/[\r\n\0]+/g, ' ').trim();
  if (!cleaned) {
    throw new SplunkIntegrationError(
      'SPLUNK_NAME_REQUIRED',
      400,
      'Splunk integration name is required.'
    );
  }
  if (cleaned.length > 120) {
    throw new SplunkIntegrationError(
      'SPLUNK_NAME_INVALID',
      400,
      'Splunk integration name must not exceed 120 characters.'
    );
  }
  return cleaned;
}

function validateDescription(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string') {
    throw new SplunkIntegrationError(
      'SPLUNK_DESCRIPTION_INVALID',
      400,
      'Splunk integration description must be a string.'
    );
  }
  const cleaned = raw.replace(/[\r\n\0]+/g, ' ').trim();
  if (!cleaned) return null;
  if (cleaned.length > 400) {
    throw new SplunkIntegrationError(
      'SPLUNK_DESCRIPTION_INVALID',
      400,
      'Splunk integration description must not exceed 400 characters.'
    );
  }
  return cleaned;
}

function validateOptionalTargetIndex(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string') {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_INDEX',
      400,
      'Splunk target index must be a string.'
    );
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!SAFE_INDEX_PATTERN.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_INDEX',
      400,
      'Splunk target index must use lowercase letters, digits, underscores, or hyphens (1–80 characters).'
    );
  }
  return trimmed;
}

function validateDefaultSource(raw: unknown): string {
  if (raw === undefined || raw === null) return 'sovaeye';
  if (typeof raw !== 'string') {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_SOURCE',
      400,
      'Splunk default source must be a string.'
    );
  }
  const trimmed = raw.trim();
  if (!trimmed) return 'sovaeye';
  if (!SAFE_SOURCE_PATTERN.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_SOURCE',
      400,
      'Splunk default source must be 1–128 characters using letters, numbers, dots, underscores, colons, slashes, or hyphens.'
    );
  }
  return trimmed;
}

function validateDefaultSourcetypePrefix(raw: unknown): string {
  if (raw === undefined || raw === null) return 'sovaeye:security';
  if (typeof raw !== 'string') {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_SOURCETYPE_PREFIX',
      400,
      'Splunk default sourcetype prefix must be a string.'
    );
  }
  const trimmed = raw.trim();
  if (!trimmed) return 'sovaeye:security';
  if (!SAFE_SOURCETYPE_PREFIX_PATTERN.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_SOURCETYPE_PREFIX',
      400,
      'Splunk sourcetype prefix must start with a lowercase letter or digit and use lowercase letters, digits, colons, underscores, or hyphens (1–64 characters).'
    );
  }
  return trimmed;
}

function validateOptionalHostOverride(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string') {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_HOST_OVERRIDE',
      400,
      'Splunk host override must be a string.'
    );
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!SAFE_HOST_PATTERN.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_HOST_OVERRIDE',
      400,
      'Splunk host override must be 1–253 safe hostname characters.'
    );
  }
  return trimmed;
}

function assertUseAckDisabled(input: {
  readonly indexerAckEnabled?: unknown;
  readonly useACK?: unknown;
}): void {
  if (
    input.indexerAckEnabled === true ||
    input.indexerAckEnabled === 1 ||
    input.indexerAckEnabled === '1' ||
    input.indexerAckEnabled === 'true' ||
    input.useACK === true ||
    input.useACK === 1 ||
    input.useACK === '1' ||
    input.useACK === 'true'
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_USE_ACK_UNSUPPORTED',
      400,
      'Splunk HEC indexer acknowledgment (useACK=1) is not supported in this release; only useACK=0 is permitted.'
    );
  }
  if (
    input.indexerAckEnabled !== undefined &&
    input.indexerAckEnabled !== false &&
    input.indexerAckEnabled !== 0 &&
    input.indexerAckEnabled !== null
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_USE_ACK_UNSUPPORTED',
      400,
      'indexerAckEnabled must be false (useACK=0).'
    );
  }
  if (
    input.useACK !== undefined &&
    input.useACK !== false &&
    input.useACK !== 0 &&
    input.useACK !== null
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_USE_ACK_UNSUPPORTED',
      400,
      'useACK must be 0 or false.'
    );
  }
}

/**
 * Strictly validates an explicitly supplied CIM mapping profile identifier for
 * administrative write operations. Unlike read-time fallback resolution, missing,
 * null, empty, non-string, or unknown values are rejected fail-closed with HTTP 400.
 */
export function validateExplicitCimMappingProfile(
  raw: unknown
): CimMappingProfileId {
  if (typeof raw !== 'string') {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_CIM_PROFILE',
      400,
      `CIM mapping profile is required and must be one of: ${CIM_MAPPING_PROFILES.join(', ')}.`
    );
  }
  const trimmed = raw.trim();
  if (!trimmed || !isSupportedCimMappingProfile(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_CIM_PROFILE',
      400,
      `Unsupported CIM mapping profile. Supported profiles are: ${CIM_MAPPING_PROFILES.join(', ')}.`
    );
  }
  return trimmed;
}

/**
 * Strict fail-closed parser used for operational event fan-out eligibility.
 * Returns `null` (ineligible) whenever stored `subscriptions_json` is empty,
 * malformed JSON, not an array, or contains any unknown/non-string event entry.
 */
export function parseStrictStoredSubscriptions(
  rawJson: string
): SplunkEventType[] | null {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!Array.isArray(parsed) || parsed.length === 0) {
      return null;
    }
    const unique: SplunkEventType[] = [];
    for (const item of parsed) {
      if (typeof item !== 'string') {
        return null;
      }
      const trimmed = item.trim();
      if (!trimmed || !isVerifiedSplunkEvent(trimmed)) {
        return null;
      }
      if (!unique.includes(trimmed)) {
        unique.push(trimmed);
      }
    }
    return unique.length > 0 ? unique : null;
  } catch {
    return null;
  }
}

function parseStoredSubscriptions(rawJson: string): SplunkEventType[] {
  const strict = parseStrictStoredSubscriptions(rawJson);
  return strict ?? [];
}

function mapPublicRow(row: RawSplunkIntegrationRow): SplunkIntegrationRecord {
  return {
    id: row.id,
    providerType: SPLUNK_HEC_PROVIDER_TYPE,
    name: row.name,
    description: row.description ?? null,
    enabled: Boolean(row.enabled),
    hecEndpointUrl: row.hec_endpoint_url,
    hecEndpointHost: row.hec_endpoint_host,
    destinationScope: row.destination_scope as SplunkDestinationScope,
    hasHecToken: true,
    hecTokenMaskedHint: row.hec_token_masked_hint,
    hecTokenKeyFingerprint: row.hec_token_key_fingerprint,
    hecTokenUpdatedAt: row.hec_token_updated_at,
    targetIndex: row.target_index ?? null,
    defaultSource: row.default_source || 'sovaeye',
    defaultSourcetypePrefix: row.default_sourcetype_prefix || 'sovaeye:security',
    hostOverride: row.host_override ?? null,
    subscriptions: parseStoredSubscriptions(row.subscriptions_json),
    minSeverity: (row.min_severity || 'low') as DeliveryEventSeverity,
    indexerAckEnabled: Boolean(row.indexer_ack_enabled),
    cimMappingProfile: resolveCimMappingProfile(row.cim_mapping_profile),
    cimProfileUpdatedAt: row.cim_profile_updated_at ?? null,
    lastTestStatus: (row.last_test_status || 'untested') as SplunkConnectionTestStatus,
    lastTestedAt: row.last_tested_at ?? null,
    lastTestHttpStatus:
      typeof row.last_test_http_status === 'number'
        ? row.last_test_http_status
        : null,
    lastTestHecCode:
      typeof row.last_test_hec_code === 'number' ? row.last_test_hec_code : null,
    lastTestLatencyMs:
      typeof row.last_test_latency_ms === 'number' ? row.last_test_latency_ms : null,
    lastTestError: row.last_test_error ?? null,
    lastDeliveryAt: row.last_delivery_at ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    createdBy: row.created_by ?? null,
  };
}

export interface SplunkIntegrationRepositoryOptions {
  readonly db: OperationalDatabase;
  readonly vault: ProviderSecretVault;
  readonly envProvider?: () => Record<string, string | undefined>;
  readonly networkPolicy?: SplunkTrustedNetworkPolicy;
}

/**
 * Persistent SQLite repository for Enterprise Splunk HEC integrations (Stage 8O-C Phase D).
 *
 * Security invariants:
 * - Parameterized SQL queries exclusively against Migration v6 `splunk_integrations`.
 * - Encrypts every HEC token with AES-256-GCM via `ProviderSecretVault` using
 *   per-integration AAD (`splunk_integration:<id>:hec_token`); fails closed (HTTP 503)
 *   when `SOVAEYE_PROVIDER_SECRET_KEY` is missing or invalid.
 * - Derives `destinationScope` exclusively from server-side trusted policy via Phase B
 *   `validateSplunkHecEndpointUrl()`; ignores/rejects any client-supplied network policy.
 * - Enforces `useACK=0` (`indexer_ack_enabled = 0`); rejects `useACK=1`.
 * - Public read methods NEVER select or return `hec_token_ciphertext`, `hec_token_iv`,
 *   `hec_token_auth_tag`, or plaintext HEC tokens.
 */
export class SplunkIntegrationRepository implements SplunkCredentialResolver {
  private readonly db: OperationalDatabase;
  private readonly vault: ProviderSecretVault;
  private readonly envProvider: () => Record<string, string | undefined>;
  private readonly fixedNetworkPolicy?: SplunkTrustedNetworkPolicy;

  constructor(options: SplunkIntegrationRepositoryOptions) {
    this.db = options.db;
    this.vault = options.vault;
    this.envProvider = options.envProvider ?? (() => process.env);
    this.fixedNetworkPolicy = options.networkPolicy;
  }

  getTrustedNetworkPolicy(): SplunkTrustedNetworkPolicy {
    return (
      this.fixedNetworkPolicy ??
      loadSplunkTrustedNetworkPolicy(this.envProvider())
    );
  }

  create(
    input: CreateSplunkIntegrationInput,
    actorId: string | null = null
  ): SplunkIntegrationRecord {
    assertUseAckDisabled(input ?? {});
    const name = validateIntegrationName(input?.name);
    const description = validateDescription(input?.description);
    const enabled = input?.enabled === undefined ? true : Boolean(input.enabled);

    const trustedPolicy = this.getTrustedNetworkPolicy();
    const validatedEndpoint = validateSplunkHecEndpointUrl(
      input?.hecEndpointUrl,
      trustedPolicy
    );
    const validatedToken = validateSplunkHecToken(input?.hecToken);
    const maskedHint = maskSplunkHecToken(validatedToken);

    const targetIndex = validateOptionalTargetIndex(input?.targetIndex);
    const defaultSource = validateDefaultSource(input?.defaultSource);
    const defaultSourcetypePrefix = validateDefaultSourcetypePrefix(
      input?.defaultSourcetypePrefix
    );
    const hostOverride = validateOptionalHostOverride(input?.hostOverride);
    const subscriptions =
      input?.subscriptions === undefined
        ? []
        : validateSplunkSubscriptions(input.subscriptions);
    const minSeverity = validateSplunkMinSeverity(input?.minSeverity);
    const cimMappingProfile: CimMappingProfileId =
      input?.cimMappingProfile !== undefined
        ? validateExplicitCimMappingProfile(input.cimMappingProfile)
        : DEFAULT_CIM_MAPPING_PROFILE;

    // Must match parseSplunkLogicalDestination regex: /^splk_[a-f0-9]{16,64}$/i
    const id = `splk_${randomUUID().replace(/-/g, '')}`;
    const aad = buildSplunkSecretAad(id);
    // Encrypts via existing AES-256-GCM ProviderSecretVault; throws SecretVaultError (503) if unconfigured.
    const encrypted = this.vault.encryptSecret(validatedToken, aad);
    const now = new Date().toISOString();
    const cimProfileUpdatedAt =
      input?.cimMappingProfile !== undefined ? now : null;

    this.db
      .getConnection()
      .prepare(
        `INSERT INTO splunk_integrations (
          id, name, description, enabled,
          hec_endpoint_url, hec_endpoint_host, destination_scope,
          hec_token_ciphertext, hec_token_iv, hec_token_auth_tag,
          hec_token_key_fingerprint, hec_token_masked_hint, hec_token_updated_at,
          target_index, default_source, default_sourcetype_prefix, host_override,
          subscriptions_json, min_severity, indexer_ack_enabled,
          cim_mapping_profile, cim_profile_updated_at,
          last_test_status, last_tested_at, last_test_http_status, last_test_hec_code,
          last_test_latency_ms, last_test_error, last_delivery_at,
          created_at, updated_at, created_by
        ) VALUES (
          ?, ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?, ?,
          ?, ?, 0,
          ?, ?,
          'untested', NULL, NULL, NULL,
          NULL, NULL, NULL,
          ?, ?, ?
        )`
      )
      .run(
        id,
        name,
        description,
        enabled ? 1 : 0,
        validatedEndpoint.canonicalUrl,
        validatedEndpoint.hostname,
        validatedEndpoint.destinationScope,
        encrypted.ciphertextHex,
        encrypted.ivHex,
        encrypted.authTagHex,
        encrypted.keyFingerprint,
        maskedHint,
        now,
        targetIndex,
        defaultSource,
        defaultSourcetypePrefix,
        hostOverride,
        JSON.stringify(subscriptions),
        minSeverity,
        cimMappingProfile,
        cimProfileUpdatedAt,
        now,
        now,
        actorId ?? null
      );

    const created = this.getById(id);
    if (!created) {
      throw new SplunkIntegrationError(
        'SPLUNK_PERSISTENCE_FAILED',
        500,
        'Failed to read back newly created Splunk integration.'
      );
    }
    return created;
  }

  list(): SplunkIntegrationRecord[] {
    if (!this.db.isOpen()) return [];
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT ${PUBLIC_SELECT_COLUMNS}
         FROM splunk_integrations
         ORDER BY created_at DESC, rowid DESC`
      )
      .all() as unknown as RawSplunkIntegrationRow[];
    return rows.map(mapPublicRow);
  }

  getById(id: string): SplunkIntegrationRecord | null {
    const cleaned = (id ?? '').trim();
    if (!cleaned || !this.db.isOpen()) return null;
    const row = this.db
      .getConnection()
      .prepare(
        `SELECT ${PUBLIC_SELECT_COLUMNS}
         FROM splunk_integrations
         WHERE id = ?`
      )
      .get(cleaned) as unknown as RawSplunkIntegrationRow | undefined;
    return row ? mapPublicRow(row) : null;
  }

  update(
    id: string,
    input: UpdateSplunkIntegrationInput
  ): {
    readonly record: SplunkIntegrationRecord;
    readonly tokenRotated: boolean;
    readonly endpointChanged: boolean;
    readonly previousCimMappingProfile: CimMappingProfileId;
    readonly cimProfileChanged: boolean;
  } {
    assertUseAckDisabled(input ?? {});
    const existing = this.getById(id);
    if (!existing) {
      throw new SplunkIntegrationError(
        'SPLUNK_INTEGRATION_NOT_FOUND',
        404,
        `Splunk integration "${id}" was not found.`
      );
    }

    const name =
      input.name !== undefined
        ? validateIntegrationName(input.name)
        : existing.name;
    const description =
      input.description !== undefined
        ? validateDescription(input.description)
        : existing.description;
    const enabled =
      input.enabled !== undefined ? Boolean(input.enabled) : existing.enabled;

    let hecEndpointUrl = existing.hecEndpointUrl;
    let hecEndpointHost = existing.hecEndpointHost;
    let destinationScope = existing.destinationScope;
    let endpointChanged = false;

    if (input.hecEndpointUrl !== undefined) {
      const trustedPolicy = this.getTrustedNetworkPolicy();
      const validated = validateSplunkHecEndpointUrl(
        input.hecEndpointUrl,
        trustedPolicy
      );
      endpointChanged = validated.canonicalUrl !== existing.hecEndpointUrl;
      hecEndpointUrl = validated.canonicalUrl;
      hecEndpointHost = validated.hostname;
      destinationScope = validated.destinationScope;
    }

    const targetIndex =
      input.targetIndex !== undefined
        ? validateOptionalTargetIndex(input.targetIndex)
        : existing.targetIndex;
    const defaultSource =
      input.defaultSource !== undefined
        ? validateDefaultSource(input.defaultSource)
        : existing.defaultSource;
    const defaultSourcetypePrefix =
      input.defaultSourcetypePrefix !== undefined
        ? validateDefaultSourcetypePrefix(input.defaultSourcetypePrefix)
        : existing.defaultSourcetypePrefix;
    const hostOverride =
      input.hostOverride !== undefined
        ? validateOptionalHostOverride(input.hostOverride)
        : existing.hostOverride;
    const subscriptions =
      input.subscriptions !== undefined
        ? validateSplunkSubscriptions(input.subscriptions)
        : [...existing.subscriptions];
    const minSeverity =
      input.minSeverity !== undefined
        ? validateSplunkMinSeverity(input.minSeverity)
        : existing.minSeverity;
    const cimMappingProfile: CimMappingProfileId =
      input.cimMappingProfile !== undefined
        ? validateExplicitCimMappingProfile(input.cimMappingProfile)
        : existing.cimMappingProfile;
    const cimProfileChanged = cimMappingProfile !== existing.cimMappingProfile;

    // Distinguish omitted/empty (preserve existing encrypted token) vs explicit non-empty token rotation.
    // Non-string non-null values are rejected cleanly.
    let shouldRotateToken = false;
    if (input.hecToken !== undefined && input.hecToken !== null) {
      if (typeof input.hecToken !== 'string') {
        throw new SplunkIntegrationError(
          'SPLUNK_HEC_TOKEN_INVALID',
          400,
          'Splunk HEC token must be a string when provided.'
        );
      }
      if (input.hecToken.trim().length > 0) {
        shouldRotateToken = true;
      }
    }

    const configAffectingConnectivityChanged =
      endpointChanged ||
      shouldRotateToken ||
      targetIndex !== existing.targetIndex ||
      defaultSource !== existing.defaultSource ||
      hostOverride !== existing.hostOverride;

    const now = new Date().toISOString();
    const cimProfileUpdatedAt = cimProfileChanged
      ? now
      : existing.cimProfileUpdatedAt;

    if (shouldRotateToken) {
      const validatedToken = validateSplunkHecToken(input.hecToken);
      const maskedHint = maskSplunkHecToken(validatedToken);
      const encrypted = this.vault.encryptSecret(
        validatedToken,
        buildSplunkSecretAad(existing.id)
      );

      this.db
        .getConnection()
        .prepare(
          `UPDATE splunk_integrations
           SET name = ?,
               description = ?,
               enabled = ?,
               hec_endpoint_url = ?,
               hec_endpoint_host = ?,
               destination_scope = ?,
               hec_token_ciphertext = ?,
               hec_token_iv = ?,
               hec_token_auth_tag = ?,
               hec_token_key_fingerprint = ?,
               hec_token_masked_hint = ?,
               hec_token_updated_at = ?,
               target_index = ?,
               default_source = ?,
               default_sourcetype_prefix = ?,
               host_override = ?,
               subscriptions_json = ?,
               min_severity = ?,
               indexer_ack_enabled = 0,
               cim_mapping_profile = ?,
               cim_profile_updated_at = ?,
               last_test_status = 'untested',
               last_tested_at = NULL,
               last_test_http_status = NULL,
               last_test_hec_code = NULL,
               last_test_latency_ms = NULL,
               last_test_error = NULL,
               updated_at = ?
           WHERE id = ?`
        )
        .run(
          name,
          description,
          enabled ? 1 : 0,
          hecEndpointUrl,
          hecEndpointHost,
          destinationScope,
          encrypted.ciphertextHex,
          encrypted.ivHex,
          encrypted.authTagHex,
          encrypted.keyFingerprint,
          maskedHint,
          now,
          targetIndex,
          defaultSource,
          defaultSourcetypePrefix,
          hostOverride,
          JSON.stringify(subscriptions),
          minSeverity,
          cimMappingProfile,
          cimProfileUpdatedAt,
          now,
          existing.id
        );
    } else if (configAffectingConnectivityChanged) {
      this.db
        .getConnection()
        .prepare(
          `UPDATE splunk_integrations
           SET name = ?,
               description = ?,
               enabled = ?,
               hec_endpoint_url = ?,
               hec_endpoint_host = ?,
               destination_scope = ?,
               target_index = ?,
               default_source = ?,
               default_sourcetype_prefix = ?,
               host_override = ?,
               subscriptions_json = ?,
               min_severity = ?,
               indexer_ack_enabled = 0,
               cim_mapping_profile = ?,
               cim_profile_updated_at = ?,
               last_test_status = 'untested',
               last_tested_at = NULL,
               last_test_http_status = NULL,
               last_test_hec_code = NULL,
               last_test_latency_ms = NULL,
               last_test_error = NULL,
               updated_at = ?
           WHERE id = ?`
        )
        .run(
          name,
          description,
          enabled ? 1 : 0,
          hecEndpointUrl,
          hecEndpointHost,
          destinationScope,
          targetIndex,
          defaultSource,
          defaultSourcetypePrefix,
          hostOverride,
          JSON.stringify(subscriptions),
          minSeverity,
          cimMappingProfile,
          cimProfileUpdatedAt,
          now,
          existing.id
        );
    } else {
      this.db
        .getConnection()
        .prepare(
          `UPDATE splunk_integrations
           SET name = ?,
               description = ?,
               enabled = ?,
               default_sourcetype_prefix = ?,
               subscriptions_json = ?,
               min_severity = ?,
               indexer_ack_enabled = 0,
               cim_mapping_profile = ?,
               cim_profile_updated_at = ?,
               updated_at = ?
           WHERE id = ?`
        )
        .run(
          name,
          description,
          enabled ? 1 : 0,
          defaultSourcetypePrefix,
          JSON.stringify(subscriptions),
          minSeverity,
          cimMappingProfile,
          cimProfileUpdatedAt,
          now,
          existing.id
        );
    }

    const updated = this.getById(existing.id);
    if (!updated) {
      throw new SplunkIntegrationError(
        'SPLUNK_INTEGRATION_NOT_FOUND',
        404,
        `Splunk integration "${id}" was not found after update.`
      );
    }

    return {
      record: updated,
      tokenRotated: shouldRotateToken,
      endpointChanged,
      previousCimMappingProfile: existing.cimMappingProfile,
      cimProfileChanged,
    };
  }

  /**
   * Atomically updates a single Splunk integration's CIM mapping profile without
   * modifying encrypted HEC token columns, endpoint settings, or other integrations.
   *
   * Rejects missing, empty, non-string, or unsupported profiles fail-closed (HTTP 400).
   */
  updateCimMappingProfile(
    id: string,
    rawProfile: unknown
  ): {
    readonly record: SplunkIntegrationRecord;
    readonly previousProfile: CimMappingProfileId;
    readonly profile: CimMappingProfileId;
    readonly changed: boolean;
    readonly updatedAt: string;
  } {
    const validatedProfile = validateExplicitCimMappingProfile(rawProfile);
    const cleanedId = (id ?? '').trim();
    if (!cleanedId) {
      throw new SplunkIntegrationError(
        'SPLUNK_INTEGRATION_NOT_FOUND',
        404,
        'Splunk integration ID is required.'
      );
    }

    return this.db.runInTransaction(() => {
      const existing = this.getById(cleanedId);
      if (!existing) {
        throw new SplunkIntegrationError(
          'SPLUNK_INTEGRATION_NOT_FOUND',
          404,
          `Splunk integration "${cleanedId}" was not found.`
        );
      }

      const previousProfile = existing.cimMappingProfile;
      const changed = previousProfile !== validatedProfile;
      const now = new Date().toISOString();

      this.db
        .getConnection()
        .prepare(
          `UPDATE splunk_integrations
           SET cim_mapping_profile = ?,
               cim_profile_updated_at = ?,
               updated_at = ?
           WHERE id = ?`
        )
        .run(validatedProfile, now, now, existing.id);

      const updated = this.getById(existing.id);
      if (!updated) {
        throw new SplunkIntegrationError(
          'SPLUNK_INTEGRATION_NOT_FOUND',
          404,
          `Splunk integration "${cleanedId}" was not found after CIM profile update.`
        );
      }

      return {
        record: updated,
        previousProfile,
        profile: updated.cimMappingProfile,
        changed,
        updatedAt: now,
      };
    });
  }

  setEnabled(id: string, enabled: boolean): SplunkIntegrationRecord {
    const existing = this.getById(id);
    if (!existing) {
      throw new SplunkIntegrationError(
        'SPLUNK_INTEGRATION_NOT_FOUND',
        404,
        `Splunk integration "${id}" was not found.`
      );
    }
    const now = new Date().toISOString();
    this.db
      .getConnection()
      .prepare(
        `UPDATE splunk_integrations
         SET enabled = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(enabled ? 1 : 0, now, existing.id);

    const updated = this.getById(existing.id);
    if (!updated) {
      throw new SplunkIntegrationError(
        'SPLUNK_INTEGRATION_NOT_FOUND',
        404,
        `Splunk integration "${id}" was not found.`
      );
    }
    return updated;
  }

  /**
   * Updates an integration's subscribed operational event types and optional minimum
   * severity threshold for finding events, taking effect immediately on subsequent fan-out.
   */
  updateSubscriptions(
    id: string,
    subscriptions: readonly string[],
    minSeverity?: string
  ): SplunkIntegrationRecord {
    const existing = this.getById(id);
    if (!existing) {
      throw new SplunkIntegrationError(
        'SPLUNK_INTEGRATION_NOT_FOUND',
        404,
        `Splunk integration "${id}" was not found.`
      );
    }

    const validatedSubs = validateSplunkSubscriptions(subscriptions);
    const validatedMinSev =
      minSeverity !== undefined
        ? validateSplunkMinSeverity(minSeverity)
        : existing.minSeverity;
    const now = new Date().toISOString();

    this.db
      .getConnection()
      .prepare(
        `UPDATE splunk_integrations
         SET subscriptions_json = ?, min_severity = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(JSON.stringify(validatedSubs), validatedMinSev, now, existing.id);

    const updated = this.getById(existing.id);
    if (!updated) {
      throw new SplunkIntegrationError(
        'SPLUNK_INTEGRATION_NOT_FOUND',
        404,
        `Splunk integration "${id}" was not found.`
      );
    }
    return updated;
  }

  /**
   * Reads live enabled Splunk integrations from SQLite that are explicitly subscribed
   * to `eventType`. Fails closed: disabled integrations, empty subscriptions, corrupted
   * JSON, or rows containing unknown/invalid event entries are never returned.
   */
  listEnabledForEvent(eventType: SplunkEventType): SplunkIntegrationRecord[] {
    if (!this.db.isOpen() || !isVerifiedSplunkEvent(eventType)) {
      return [];
    }
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT ${PUBLIC_SELECT_COLUMNS}
         FROM splunk_integrations
         WHERE enabled = 1 AND indexer_ack_enabled = 0
         ORDER BY created_at ASC, rowid ASC`
      )
      .all() as unknown as RawSplunkIntegrationRow[];

    const eligible: SplunkIntegrationRecord[] = [];
    for (const row of rows) {
      const strictSubs = parseStrictStoredSubscriptions(row.subscriptions_json);
      if (!strictSubs) {
        continue;
      }
      if (!strictSubs.includes(eventType)) {
        continue;
      }
      eligible.push(mapPublicRow(row));
    }
    return eligible;
  }

  delete(id: string): SplunkIntegrationRecord {
    const existing = this.getById(id);
    if (!existing) {
      throw new SplunkIntegrationError(
        'SPLUNK_INTEGRATION_NOT_FOUND',
        404,
        `Splunk integration "${id}" was not found.`
      );
    }
    this.db
      .getConnection()
      .prepare('DELETE FROM splunk_integrations WHERE id = ?')
      .run(existing.id);
    return existing;
  }

  recordTestResult(
    id: string,
    params: {
      readonly status: SplunkConnectionTestStatus;
      readonly testedAt: string;
      readonly httpStatus: number | null;
      readonly hecCode: number | null;
      readonly latencyMs: number;
      readonly errorMessage: string | null;
    }
  ): void {
    if (!this.db.isOpen()) return;
    const sanitizedError = params.errorMessage
      ? scrubSplunkSecrets(params.errorMessage).slice(0, 400)
      : null;
    this.db
      .getConnection()
      .prepare(
        `UPDATE splunk_integrations
         SET last_test_status = ?,
             last_tested_at = ?,
             last_test_http_status = ?,
             last_test_hec_code = ?,
             last_test_latency_ms = ?,
             last_test_error = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        params.status,
        params.testedAt,
        params.httpStatus,
        params.hecCode,
        Math.max(0, Math.round(params.latencyMs)),
        sanitizedError,
        params.testedAt,
        id
      );
  }

  // ---- SplunkCredentialResolver implementation ----

  resolveIntegrationConfig(
    integrationId: string
  ): ResolvedSplunkIntegrationConfig | null {
    const cleaned = (integrationId ?? '').trim();
    if (!cleaned || !this.db.isOpen()) return null;

    const row = this.db
      .getConnection()
      .prepare(
        `SELECT id, name, enabled, hec_endpoint_url, hec_endpoint_host,
                destination_scope, target_index, default_source, host_override,
                indexer_ack_enabled, cim_mapping_profile
         FROM splunk_integrations
         WHERE id = ?`
      )
      .get(cleaned) as unknown as RawSplunkIntegrationRow | undefined;

    if (!row) return null;

    return {
      id: row.id,
      name: row.name,
      enabled: Boolean(row.enabled),
      hecEndpointUrl: row.hec_endpoint_url,
      hecEndpointHost: row.hec_endpoint_host,
      destinationScope: row.destination_scope,
      targetIndex: row.target_index ?? null,
      defaultSource: row.default_source || 'sovaeye',
      hostOverride: row.host_override ?? null,
      indexerAckEnabled: Boolean(row.indexer_ack_enabled),
      cimMappingProfile: row.cim_mapping_profile ?? DEFAULT_CIM_MAPPING_PROFILE,
    };
  }

  decryptHecToken(integrationId: string): string | null {
    const cleaned = (integrationId ?? '').trim();
    if (!cleaned || !this.db.isOpen()) return null;

    const row = this.db
      .getConnection()
      .prepare(
        `SELECT id, hec_token_ciphertext, hec_token_iv, hec_token_auth_tag,
                hec_token_key_fingerprint
         FROM splunk_integrations
         WHERE id = ?`
      )
      .get(cleaned) as unknown as RawSplunkIntegrationRow | undefined;

    if (!row) return null;

    const decrypted = this.vault.decryptSecret(
      {
        version: 1,
        algorithm: 'aes-256-gcm',
        keyFingerprint: row.hec_token_key_fingerprint ?? '',
        ivHex: row.hec_token_iv ?? '',
        authTagHex: row.hec_token_auth_tag ?? '',
        ciphertextHex: row.hec_token_ciphertext ?? '',
      },
      buildSplunkSecretAad(row.id)
    );

    return decrypted.plaintext;
  }

  markDeliverySucceeded(integrationId: string, deliveredAtIso: string): void {
    const cleaned = (integrationId ?? '').trim();
    if (!cleaned || !this.db.isOpen()) return;
    try {
      this.db
        .getConnection()
        .prepare(
          `UPDATE splunk_integrations
           SET last_delivery_at = ?, updated_at = ?
           WHERE id = ?`
        )
        .run(deliveredAtIso, deliveredAtIso, cleaned);
    } catch {
      // Non-fatal metadata update if integration was deleted concurrently
    }
  }
}
