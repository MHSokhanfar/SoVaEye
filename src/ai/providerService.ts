import { randomUUID } from 'node:crypto';
import type { OperationalDatabase } from '../ops/database.ts';
import type { AuditLogService } from '../ops/auditLog.ts';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
} from '../network/safeHttpClient.ts';
import {
  AI_PROVIDER_DEFINITIONS,
  isManagedAiProviderType,
  type ManagedAiProviderType,
} from './providerCatalog.ts';
import {
  buildMaskedSecretHint,
  ProviderSecretVault,
  SecretVaultError,
  type EncryptedSecretBlob,
  type SecretVaultStatus,
} from './secretVault.ts';
import {
  testAiProviderConnectivity,
  validateProviderBaseUrl,
  type ProviderConnectionStatus,
  type ProviderConnectivityChecks,
  type ProviderConnectivityResult,
} from './providerClient.ts';
import {
  inspectAiRuntimeResolution,
  type AiRuntimeResolutionStatus,
} from './providerRuntime.ts';

export interface ProviderOptionalParameters {
  readonly temperature?: number | null;
  readonly topP?: number | null;
}

export interface ManagedAiProviderPublicView {
  readonly id: string;
  readonly name: string;
  readonly providerType: ManagedAiProviderType;
  readonly baseUrl: string;
  readonly model: string;
  readonly customModelId: string | null;
  readonly timeoutMs: number;
  readonly maxOutputTokens: number;
  readonly parameters: ProviderOptionalParameters;
  readonly enabled: boolean;
  readonly isDefault: boolean;
  readonly hasApiKey: boolean;
  readonly apiKeyMaskedHint: string | null;
  readonly apiKeyFingerprint: string | null;
  readonly apiKeyUpdatedAt: string | null;
  readonly healthStatus: ProviderConnectionStatus;
  readonly lastChecks: ProviderConnectivityChecks | null;
  readonly lastTestedAt: string | null;
  readonly lastSuccessAt: string | null;
  readonly lastErrorCode: string | null;
  readonly lastErrorMessage: string | null;
  readonly lastLatencyMs: number | null;
  readonly discoveredModels: readonly string[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface CreateAiProviderInput {
  readonly name: string;
  readonly providerType: ManagedAiProviderType;
  readonly baseUrl?: string;
  readonly model: string;
  readonly customModelId?: string | null;
  readonly apiKey?: string | null;
  readonly timeoutMs?: number;
  readonly maxOutputTokens?: number;
  readonly parameters?: ProviderOptionalParameters;
  readonly enabled?: boolean;
  readonly isDefault?: boolean;
}

export interface UpdateAiProviderInput {
  readonly name?: string;
  readonly baseUrl?: string;
  readonly model?: string;
  readonly customModelId?: string | null;
  readonly apiKey?: string | null;
  readonly clearApiKey?: boolean;
  readonly timeoutMs?: number;
  readonly maxOutputTokens?: number;
  readonly parameters?: ProviderOptionalParameters;
  readonly enabled?: boolean;
}

export class ProviderValidationError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'ProviderValidationError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

interface ProviderDbRow {
  id: string;
  name: string;
  provider_type: ManagedAiProviderType;
  base_url: string;
  model: string;
  custom_model_id: string | null;
  timeout_ms: number;
  max_output_tokens: number;
  parameters_json: string;
  enabled: number;
  is_default: number;
  api_key_ciphertext: string | null;
  api_key_iv: string | null;
  api_key_auth_tag: string | null;
  api_key_fingerprint: string | null;
  api_key_masked_hint: string | null;
  api_key_updated_at: string | null;
  health_status: ProviderConnectionStatus;
  last_checks_json: string | null;
  last_tested_at: string | null;
  last_success_at: string | null;
  last_error_code: string | null;
  last_error_message: string | null;
  last_latency_ms: number | null;
  discovered_models_json: string;
  created_at: string;
  updated_at: string;
}

export interface AiProviderServiceOptions {
  readonly db: OperationalDatabase;
  readonly auditLog: AuditLogService;
  readonly vault?: ProviderSecretVault;
  readonly env?: Record<string, string | undefined>;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  readonly allowLoopbackTestFixture?: boolean;
}

function parseJsonSafe<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function buildAadContext(id: string, providerType: ManagedAiProviderType): string {
  return `sovaeye:ai_provider:v1:${id}:${providerType}`;
}

function sanitizeOptionalParameters(
  providerType: ManagedAiProviderType,
  raw: ProviderOptionalParameters | undefined
): ProviderOptionalParameters {
  const def = AI_PROVIDER_DEFINITIONS[providerType];
  const out: { temperature?: number | null; topP?: number | null } = {};

  if (raw && typeof raw === 'object') {
    if (def.supportsTemperature && raw.temperature !== undefined && raw.temperature !== null) {
      const t = Number(raw.temperature);
      if (!Number.isFinite(t) || t < 0 || t > 2) {
        throw new ProviderValidationError(
          'INVALID_TEMPERATURE',
          400,
          'Temperature must be a number between 0 and 2.'
        );
      }
      out.temperature = Math.round(t * 100) / 100;
    }

    if (def.supportsTopP && raw.topP !== undefined && raw.topP !== null) {
      const p = Number(raw.topP);
      if (!Number.isFinite(p) || p <= 0 || p > 1) {
        throw new ProviderValidationError(
          'INVALID_TOP_P',
          400,
          'topP must be a number greater than 0 and at most 1.'
        );
      }
      out.topP = Math.round(p * 100) / 100;
    }
  }
  return out;
}

function validateModelString(raw: string): string {
  const clean = String(raw ?? '').trim();
  if (!clean || clean.length > 120 || !/^[A-Za-z0-9._:/-]+$/.test(clean)) {
    throw new ProviderValidationError(
      'INVALID_MODEL',
      400,
      'Model identifier must be 1–120 characters using letters, numbers, dots, dashes, colons, or slashes.'
    );
  }
  return clean;
}

function validateProviderName(raw: string): string {
  const clean = String(raw ?? '').trim();
  if (clean.length < 2 || clean.length > 80) {
    throw new ProviderValidationError(
      'INVALID_PROVIDER_NAME',
      400,
      'Provider name must be between 2 and 80 characters.'
    );
  }
  return clean;
}

function validateTimeoutMs(raw: unknown, fallback: number): number {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 2_000 || n > 60_000) {
    throw new ProviderValidationError(
      'INVALID_TIMEOUT',
      400,
      'Request timeout must be an integer between 2000 ms and 60000 ms.'
    );
  }
  return n;
}

function validateMaxOutputTokens(raw: unknown, fallback: number): number {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 64 || n > 128_000) {
    throw new ProviderValidationError(
      'INVALID_MAX_TOKENS',
      400,
      'Maximum output tokens must be an integer between 64 and 128000.'
    );
  }
  return n;
}

function toPublicView(row: ProviderDbRow): ManagedAiProviderPublicView {
  return {
    id: row.id,
    name: row.name,
    providerType: row.provider_type,
    baseUrl: row.base_url,
    model: row.model,
    customModelId: row.custom_model_id,
    timeoutMs: Number(row.timeout_ms),
    maxOutputTokens: Number(row.max_output_tokens),
    parameters: parseJsonSafe<ProviderOptionalParameters>(row.parameters_json, {}),
    enabled: Boolean(row.enabled),
    isDefault: Boolean(row.is_default),
    hasApiKey: Boolean(row.api_key_ciphertext && row.api_key_iv && row.api_key_auth_tag),
    apiKeyMaskedHint: row.api_key_masked_hint,
    apiKeyFingerprint: row.api_key_fingerprint,
    apiKeyUpdatedAt: row.api_key_updated_at,
    healthStatus: row.health_status,
    lastChecks: parseJsonSafe<ProviderConnectivityChecks | null>(row.last_checks_json, null),
    lastTestedAt: row.last_tested_at,
    lastSuccessAt: row.last_success_at,
    lastErrorCode: row.last_error_code,
    lastErrorMessage: row.last_error_message,
    lastLatencyMs: row.last_latency_ms !== null ? Number(row.last_latency_ms) : null,
    discoveredModels: parseJsonSafe<string[]>(row.discovered_models_json, []),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Authoritative server-side manager for external & local AI providers.
 *
 * Security invariants:
 * - Never stores plaintext API keys in SQLite; requires valid AES-256-GCM master key.
 * - Never returns decrypted API keys in any method or error response.
 * - Never allows a disabled or failed provider to silently become the default provider.
 * - Audits all configuration mutations and connectivity tests without secret payloads.
 */
export class AiProviderService {
  private readonly db: OperationalDatabase;
  private readonly auditLog: AuditLogService;
  private readonly vault: ProviderSecretVault;
  private readonly envGetter: () => Record<string, string | undefined>;
  private readonly dnsResolver?: DnsResolverAdapter;
  private readonly transport?: PinnedTransportAdapter;
  private readonly allowLoopbackTestFixture: boolean;

  constructor(options: AiProviderServiceOptions) {
    this.db = options.db;
    this.auditLog = options.auditLog;
    this.envGetter = options.env ? () => options.env! : () => process.env;
    this.vault = options.vault ?? new ProviderSecretVault(this.envGetter);
    this.dnsResolver = options.dnsResolver;
    this.transport = options.transport;
    this.allowLoopbackTestFixture = Boolean(options.allowLoopbackTestFixture);
  }

  getVaultStatus(): SecretVaultStatus {
    return this.vault.getStatus();
  }

  listProviders(): ManagedAiProviderPublicView[] {
    if (!this.db.isOpen()) return [];
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT * FROM ai_providers
         ORDER BY is_default DESC, enabled DESC, updated_at DESC`
      )
      .all() as unknown as ProviderDbRow[];
    return rows.map(toPublicView);
  }

  getProvider(providerId: string): ManagedAiProviderPublicView | null {
    const row = this.getProviderRow(providerId);
    return row ? toPublicView(row) : null;
  }

  private getProviderRow(providerId: string): ProviderDbRow | null {
    if (!this.db.isOpen()) return null;
    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM ai_providers WHERE id = ?')
      .get(providerId) as unknown as ProviderDbRow | undefined;
    return row ?? null;
  }

  createProvider(
    input: CreateAiProviderInput,
    actorId: string,
    correlationId?: string
  ): ManagedAiProviderPublicView {
    if (!isManagedAiProviderType(input.providerType)) {
      throw new ProviderValidationError(
        'INVALID_PROVIDER_TYPE',
        400,
        'Provider type must be one of: openai, anthropic, xai, gemini, ollama.'
      );
    }

    const def = AI_PROVIDER_DEFINITIONS[input.providerType];
    const name = validateProviderName(input.name);
    const customModelId = input.customModelId?.trim()
      ? validateModelString(input.customModelId)
      : null;
    const model = customModelId ?? validateModelString(input.model || def.defaultModel);
    const timeoutMs = validateTimeoutMs(input.timeoutMs, def.defaultTimeoutMs);
    const maxOutputTokens = validateMaxOutputTokens(
      input.maxOutputTokens,
      def.defaultMaxOutputTokens
    );
    const parameters = sanitizeOptionalParameters(input.providerType, input.parameters);
    const enabled = input.enabled !== false;

    const rawBaseUrl = input.baseUrl?.trim() || def.defaultBaseUrl;
    const endpointValidation = validateProviderBaseUrl(
      input.providerType,
      rawBaseUrl,
      this.envGetter(),
      this.allowLoopbackTestFixture
    );
    if (!endpointValidation.valid || !endpointValidation.normalizedBaseUrl) {
      throw new ProviderValidationError(
        endpointValidation.errorCode ?? 'INVALID_ENDPOINT_URL',
        400,
        endpointValidation.errorMessage ?? 'Invalid provider base URL.'
      );
    }

    const id = `aip_${randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const nowIso = new Date().toISOString();

    let encryptedBlob: EncryptedSecretBlob | null = null;
    let maskedHint: string | null = null;
    let apiKeyUpdatedAt: string | null = null;

    const rawApiKey = typeof input.apiKey === 'string' ? input.apiKey.trim() : '';
    if (rawApiKey.length > 0) {
      if (rawApiKey.length > 512) {
        throw new ProviderValidationError(
          'API_KEY_TOO_LONG',
          400,
          'API key exceeds maximum allowed length (512 characters).'
        );
      }
      encryptedBlob = this.vault.encryptSecret(
        rawApiKey,
        buildAadContext(id, input.providerType)
      );
      maskedHint = buildMaskedSecretHint(rawApiKey);
      apiKeyUpdatedAt = nowIso;
    }

    // Never allow a disabled provider to be created as default
    const wantsDefault = Boolean(input.isDefault);
    if (wantsDefault && !enabled) {
      throw new ProviderValidationError(
        'DISABLED_PROVIDER_CANNOT_BE_DEFAULT',
        409,
        'A disabled provider cannot be set as the default provider.'
      );
    }

    this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      if (wantsDefault) {
        conn.prepare('UPDATE ai_providers SET is_default = 0 WHERE is_default = 1').run();
      }
      conn
        .prepare(
          `INSERT INTO ai_providers (
             id, name, provider_type, base_url, model, custom_model_id,
             timeout_ms, max_output_tokens, parameters_json,
             enabled, is_default,
             api_key_ciphertext, api_key_iv, api_key_auth_tag,
             api_key_fingerprint, api_key_masked_hint, api_key_updated_at,
             health_status, last_checks_json, last_tested_at, last_success_at,
             last_error_code, last_error_message, last_latency_ms,
             discovered_models_json, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          id,
          name,
          input.providerType,
          endpointValidation.normalizedBaseUrl!,
          model,
          customModelId,
          timeoutMs,
          maxOutputTokens,
          JSON.stringify(parameters),
          enabled ? 1 : 0,
          wantsDefault ? 1 : 0,
          encryptedBlob?.ciphertextHex ?? null,
          encryptedBlob?.ivHex ?? null,
          encryptedBlob?.authTagHex ?? null,
          encryptedBlob?.keyFingerprint ?? null,
          maskedHint,
          apiKeyUpdatedAt,
          'untested',
          null,
          null,
          null,
          null,
          null,
          null,
          '[]',
          nowIso,
          nowIso
        );
    });

    this.auditLog.record({
      actorId,
      action: 'ai_provider.created',
      targetResource: `ai_provider:${id}`,
      outcome: 'success',
      correlationId,
      metadata: {
        providerId: id,
        providerType: input.providerType,
        name,
        model,
        enabled,
        isDefault: wantsDefault,
        hasApiKey: Boolean(encryptedBlob),
      },
    });

    return this.getProvider(id)!;
  }

  updateProvider(
    providerId: string,
    input: UpdateAiProviderInput,
    actorId: string,
    correlationId?: string
  ): ManagedAiProviderPublicView {
    const existing = this.getProviderRow(providerId);
    if (!existing) {
      throw new ProviderValidationError(
        'PROVIDER_NOT_FOUND',
        404,
        `AI provider '${providerId}' was not found.`
      );
    }

    const name = input.name !== undefined ? validateProviderName(input.name) : existing.name;
    const customModelId =
      input.customModelId !== undefined
        ? input.customModelId?.trim()
          ? validateModelString(input.customModelId)
          : null
        : existing.custom_model_id;
    const model =
      customModelId ??
      (input.model !== undefined ? validateModelString(input.model) : existing.model);
    const timeoutMs =
      input.timeoutMs !== undefined
        ? validateTimeoutMs(input.timeoutMs, existing.timeout_ms)
        : existing.timeout_ms;
    const maxOutputTokens =
      input.maxOutputTokens !== undefined
        ? validateMaxOutputTokens(input.maxOutputTokens, existing.max_output_tokens)
        : existing.max_output_tokens;
    const parameters =
      input.parameters !== undefined
        ? sanitizeOptionalParameters(existing.provider_type, input.parameters)
        : parseJsonSafe<ProviderOptionalParameters>(existing.parameters_json, {});

    let normalizedBaseUrl = existing.base_url;
    if (input.baseUrl !== undefined) {
      const endpointValidation = validateProviderBaseUrl(
        existing.provider_type,
        input.baseUrl,
        this.envGetter(),
        this.allowLoopbackTestFixture
      );
      if (!endpointValidation.valid || !endpointValidation.normalizedBaseUrl) {
        throw new ProviderValidationError(
          endpointValidation.errorCode ?? 'INVALID_ENDPOINT_URL',
          400,
          endpointValidation.errorMessage ?? 'Invalid provider base URL.'
        );
      }
      normalizedBaseUrl = endpointValidation.normalizedBaseUrl;
    }

    const enabled = input.enabled !== undefined ? Boolean(input.enabled) : Boolean(existing.enabled);
    // If disabling a default provider, clear its default flag so a disabled provider is never default
    const isDefault = enabled ? Boolean(existing.is_default) : false;

    const nowIso = new Date().toISOString();
    let apiKeyCiphertext = existing.api_key_ciphertext;
    let apiKeyIv = existing.api_key_iv;
    let apiKeyAuthTag = existing.api_key_auth_tag;
    let apiKeyFingerprint = existing.api_key_fingerprint;
    let apiKeyMaskedHint = existing.api_key_masked_hint;
    let apiKeyUpdatedAt = existing.api_key_updated_at;
    let secretChanged = false;

    const rawNewKey = typeof input.apiKey === 'string' ? input.apiKey.trim() : '';
    if (input.clearApiKey) {
      apiKeyCiphertext = null;
      apiKeyIv = null;
      apiKeyAuthTag = null;
      apiKeyFingerprint = null;
      apiKeyMaskedHint = null;
      apiKeyUpdatedAt = null;
      secretChanged = true;
    } else if (rawNewKey.length > 0) {
      if (rawNewKey.length > 512) {
        throw new ProviderValidationError(
          'API_KEY_TOO_LONG',
          400,
          'API key exceeds maximum allowed length (512 characters).'
        );
      }
      const blob = this.vault.encryptSecret(
        rawNewKey,
        buildAadContext(existing.id, existing.provider_type)
      );
      apiKeyCiphertext = blob.ciphertextHex;
      apiKeyIv = blob.ivHex;
      apiKeyAuthTag = blob.authTagHex;
      apiKeyFingerprint = blob.keyFingerprint;
      apiKeyMaskedHint = buildMaskedSecretHint(rawNewKey);
      apiKeyUpdatedAt = nowIso;
      secretChanged = true;
    }

    // Reset health status to untested if endpoint, model, or credentials changed
    const connectionConfigChanged =
      normalizedBaseUrl !== existing.base_url ||
      model !== existing.model ||
      secretChanged;

    this.db
      .getConnection()
      .prepare(
        `UPDATE ai_providers
         SET name = ?, base_url = ?, model = ?, custom_model_id = ?,
             timeout_ms = ?, max_output_tokens = ?, parameters_json = ?,
             enabled = ?, is_default = ?,
             api_key_ciphertext = ?, api_key_iv = ?, api_key_auth_tag = ?,
             api_key_fingerprint = ?, api_key_masked_hint = ?, api_key_updated_at = ?,
             health_status = ?, last_checks_json = ?, last_error_code = ?, last_error_message = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        name,
        normalizedBaseUrl,
        model,
        customModelId,
        timeoutMs,
        maxOutputTokens,
        JSON.stringify(parameters),
        enabled ? 1 : 0,
        isDefault ? 1 : 0,
        apiKeyCiphertext,
        apiKeyIv,
        apiKeyAuthTag,
        apiKeyFingerprint,
        apiKeyMaskedHint,
        apiKeyUpdatedAt,
        connectionConfigChanged ? 'untested' : existing.health_status,
        connectionConfigChanged ? null : existing.last_checks_json,
        connectionConfigChanged ? null : existing.last_error_code,
        connectionConfigChanged ? null : existing.last_error_message,
        nowIso,
        providerId
      );

    this.auditLog.record({
      actorId,
      action: 'ai_provider.updated',
      targetResource: `ai_provider:${providerId}`,
      outcome: 'success',
      correlationId,
      metadata: {
        providerId,
        providerType: existing.provider_type,
        name,
        model,
        enabled,
        isDefault,
        secretChanged,
        secretCleared: Boolean(input.clearApiKey),
      },
    });

    return this.getProvider(providerId)!;
  }

  setEnabled(
    providerId: string,
    enabled: boolean,
    actorId: string,
    correlationId?: string
  ): ManagedAiProviderPublicView {
    const existing = this.getProviderRow(providerId);
    if (!existing) {
      throw new ProviderValidationError(
        'PROVIDER_NOT_FOUND',
        404,
        `AI provider '${providerId}' was not found.`
      );
    }

    const nextDefault = enabled ? existing.is_default : 0;
    const nowIso = new Date().toISOString();
    this.db
      .getConnection()
      .prepare(
        `UPDATE ai_providers
         SET enabled = ?, is_default = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(enabled ? 1 : 0, nextDefault, nowIso, providerId);

    this.auditLog.record({
      actorId,
      action: enabled ? 'ai_provider.enabled' : 'ai_provider.disabled',
      targetResource: `ai_provider:${providerId}`,
      outcome: 'success',
      correlationId,
      metadata: {
        providerId,
        providerType: existing.provider_type,
        name: existing.name,
        enabled,
        clearedDefault: !enabled && Boolean(existing.is_default),
      },
    });

    return this.getProvider(providerId)!;
  }

  setDefaultProvider(
    providerId: string,
    actorId: string,
    correlationId?: string
  ): ManagedAiProviderPublicView {
    const existing = this.getProviderRow(providerId);
    if (!existing) {
      throw new ProviderValidationError(
        'PROVIDER_NOT_FOUND',
        404,
        `AI provider '${providerId}' was not found.`
      );
    }

    if (!existing.enabled) {
      this.auditLog.record({
        actorId,
        action: 'ai_provider.default_changed',
        targetResource: `ai_provider:${providerId}`,
        outcome: 'denied',
        correlationId,
        metadata: { reason: 'DISABLED_PROVIDER_CANNOT_BE_DEFAULT' },
      });
      throw new ProviderValidationError(
        'DISABLED_PROVIDER_CANNOT_BE_DEFAULT',
        409,
        'Cannot set a disabled provider as the default provider. Enable it first.'
      );
    }

    // A failed provider must never silently become the default provider
    const failedStatuses = new Set<ProviderConnectionStatus>([
      'invalid_credentials',
      'provider_unavailable',
      'unsupported_endpoint',
      'timeout',
      'model_unavailable',
      'config_invalid',
      'connection_failed',
    ]);
    if (failedStatuses.has(existing.health_status)) {
      this.auditLog.record({
        actorId,
        action: 'ai_provider.default_changed',
        targetResource: `ai_provider:${providerId}`,
        outcome: 'denied',
        correlationId,
        metadata: {
          reason: 'FAILED_PROVIDER_CANNOT_BE_DEFAULT',
          healthStatus: existing.health_status,
        },
      });
      throw new ProviderValidationError(
        'FAILED_PROVIDER_CANNOT_BE_DEFAULT',
        409,
        `Cannot set '${existing.name}' as default because its last connectivity test failed (${existing.health_status}). Resolve the error and run a successful connectivity test first.`
      );
    }

    const nowIso = new Date().toISOString();
    this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      conn.prepare('UPDATE ai_providers SET is_default = 0 WHERE is_default = 1').run();
      conn
        .prepare('UPDATE ai_providers SET is_default = 1, updated_at = ? WHERE id = ?')
        .run(nowIso, providerId);
    });

    this.auditLog.record({
      actorId,
      action: 'ai_provider.default_changed',
      targetResource: `ai_provider:${providerId}`,
      outcome: 'success',
      correlationId,
      metadata: {
        providerId,
        providerType: existing.provider_type,
        name: existing.name,
        healthStatus: existing.health_status,
      },
    });

    return this.getProvider(providerId)!;
  }

  deleteProvider(
    providerId: string,
    actorId: string,
    correlationId?: string
  ): boolean {
    const existing = this.getProviderRow(providerId);
    if (!existing) {
      throw new ProviderValidationError(
        'PROVIDER_NOT_FOUND',
        404,
        `AI provider '${providerId}' was not found.`
      );
    }

    this.db.getConnection().prepare('DELETE FROM ai_providers WHERE id = ?').run(providerId);

    this.auditLog.record({
      actorId,
      action: 'ai_provider.deleted',
      targetResource: `ai_provider:${providerId}`,
      outcome: 'success',
      correlationId,
      metadata: {
        providerId,
        providerType: existing.provider_type,
        name: existing.name,
        wasDefault: Boolean(existing.is_default),
      },
    });

    return true;
  }

  private decryptStoredApiKey(row: ProviderDbRow): string | null {
    if (!row.api_key_ciphertext || !row.api_key_iv || !row.api_key_auth_tag) {
      return null;
    }
    const { plaintext } = this.vault.decryptSecret(
      {
        version: 1,
        algorithm: 'aes-256-gcm',
        keyFingerprint: row.api_key_fingerprint ?? '',
        ivHex: row.api_key_iv,
        authTagHex: row.api_key_auth_tag,
        ciphertextHex: row.api_key_ciphertext,
      },
      buildAadContext(row.id, row.provider_type)
    );
    return plaintext;
  }

  async testConnection(
    providerId: string,
    actorId: string,
    correlationId?: string
  ): Promise<{ provider: ManagedAiProviderPublicView; result: ProviderConnectivityResult }> {
    const row = this.getProviderRow(providerId);
    if (!row) {
      throw new ProviderValidationError(
        'PROVIDER_NOT_FOUND',
        404,
        `AI provider '${providerId}' was not found.`
      );
    }

    if (!row.enabled) {
      this.auditLog.record({
        actorId,
        action: 'ai_provider.test_denied',
        targetResource: `ai_provider:${providerId}`,
        outcome: 'denied',
        correlationId,
        metadata: { reason: 'PROVIDER_DISABLED' },
      });
      throw new ProviderValidationError(
        'PROVIDER_DISABLED',
        409,
        `Provider '${row.name}' is disabled. Enable it before testing connectivity.`
      );
    }

    this.auditLog.record({
      actorId,
      action: 'ai_provider.test_started',
      targetResource: `ai_provider:${providerId}`,
      outcome: 'success',
      correlationId,
      metadata: {
        providerId,
        providerType: row.provider_type,
        model: row.model,
      },
    });

    let decryptedApiKey: string | null = null;
    try {
      decryptedApiKey = this.decryptStoredApiKey(row);
    } catch (err) {
      if (err instanceof SecretVaultError) {
        const nowIso = new Date().toISOString();
        const failedResult: ProviderConnectivityResult = {
          status: 'config_invalid',
          checks: {
            configurationValid: false,
            providerReachable: false,
            authenticationSuccessful: false,
            modelAvailable: null,
            testSuccessful: false,
          },
          httpStatus: null,
          latencyMs: 0,
          testedEndpoint: row.base_url,
          discoveredModels: [],
          selectedModelFound: null,
          message: err.message,
          errorCode: err.code,
          testedAt: nowIso,
        };
        this.persistTestOutcome(row, failedResult);
        this.auditLog.record({
          actorId,
          action: 'ai_provider.test_completed',
          targetResource: `ai_provider:${providerId}`,
          outcome: 'failure',
          correlationId,
          metadata: {
            providerId,
            providerType: row.provider_type,
            status: failedResult.status,
            errorCode: err.code,
          },
        });
        return {
          provider: this.getProvider(providerId)!,
          result: failedResult,
        };
      }
      throw err;
    }

    const result = await testAiProviderConnectivity({
      providerType: row.provider_type,
      baseUrl: row.base_url,
      model: row.model,
      apiKey: decryptedApiKey,
      timeoutMs: row.timeout_ms,
      env: this.envGetter(),
      dnsResolver: this.dnsResolver,
      transport: this.transport,
      allowLoopbackTestFixture: this.allowLoopbackTestFixture,
    });

    this.persistTestOutcome(row, result);

    this.auditLog.record({
      actorId,
      action: 'ai_provider.test_completed',
      targetResource: `ai_provider:${providerId}`,
      outcome: result.checks.testSuccessful ? 'success' : 'failure',
      correlationId,
      metadata: {
        providerId,
        providerType: row.provider_type,
        status: result.status,
        httpStatus: result.httpStatus,
        latencyMs: result.latencyMs,
        discoveredModelCount: result.discoveredModels.length,
        errorCode: result.errorCode,
      },
    });

    return {
      provider: this.getProvider(providerId)!,
      result,
    };
  }

  /**
   * Tests a draft provider configuration (used in Add/Edit dialog) WITHOUT storing
   * any secret in SQLite or returning the API key.
   */
  async testUnsavedConfiguration(
    input: {
      providerId?: string;
      providerType: ManagedAiProviderType;
      baseUrl?: string;
      model: string;
      apiKey?: string | null;
      timeoutMs?: number;
    },
    actorId: string,
    correlationId?: string
  ): Promise<ProviderConnectivityResult> {
    if (!isManagedAiProviderType(input.providerType)) {
      throw new ProviderValidationError(
        'INVALID_PROVIDER_TYPE',
        400,
        'Unsupported provider type.'
      );
    }

    const def = AI_PROVIDER_DEFINITIONS[input.providerType];
    const baseUrl = input.baseUrl?.trim() || def.defaultBaseUrl;
    const model = validateModelString(input.model || def.defaultModel);
    const timeoutMs = validateTimeoutMs(input.timeoutMs, def.defaultTimeoutMs);

    let apiKeyToUse = (input.apiKey ?? '').trim() || null;
    if (!apiKeyToUse && input.providerId) {
      const existing = this.getProviderRow(input.providerId);
      if (existing) {
        apiKeyToUse = this.decryptStoredApiKey(existing);
      }
    }

    this.auditLog.record({
      actorId,
      action: 'ai_provider.test_started',
      targetResource: input.providerId ? `ai_provider:${input.providerId}` : `ai_provider:draft:${input.providerType}`,
      outcome: 'success',
      correlationId,
      metadata: {
        providerType: input.providerType,
        model,
        draft: !input.providerId,
      },
    });

    const result = await testAiProviderConnectivity({
      providerType: input.providerType,
      baseUrl,
      model,
      apiKey: apiKeyToUse,
      timeoutMs,
      env: this.envGetter(),
      dnsResolver: this.dnsResolver,
      transport: this.transport,
      allowLoopbackTestFixture: this.allowLoopbackTestFixture,
    });

    this.auditLog.record({
      actorId,
      action: 'ai_provider.test_completed',
      targetResource: input.providerId ? `ai_provider:${input.providerId}` : `ai_provider:draft:${input.providerType}`,
      outcome: result.checks.testSuccessful ? 'success' : 'failure',
      correlationId,
      metadata: {
        providerType: input.providerType,
        status: result.status,
        httpStatus: result.httpStatus,
        latencyMs: result.latencyMs,
        errorCode: result.errorCode,
      },
    });

    return result;
  }

  /**
   * Re-encrypts stored provider API keys using the current primary key
   * (supports zero-downtime key rotation when `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` is set).
   */
  rotateEncryptedSecrets(
    actorId: string,
    correlationId?: string
  ): { rotatedCount: number; unchangedCount: number; failedIds: string[] } {
    const status = this.vault.getStatus();
    if (!status.persistentStorageEnabled || !status.keyFingerprint) {
      throw new SecretVaultError(
        'SECRET_ENCRYPTION_KEY_MISSING',
        503,
        status.configurationError ?? 'Master encryption key is not configured.'
      );
    }

    const rows = this.db
      .getConnection()
      .prepare(
        'SELECT * FROM ai_providers WHERE api_key_ciphertext IS NOT NULL'
      )
      .all() as unknown as ProviderDbRow[];

    let rotatedCount = 0;
    let unchangedCount = 0;
    const failedIds: string[] = [];
    const nowIso = new Date().toISOString();

    for (const row of rows) {
      if (row.api_key_fingerprint === status.keyFingerprint) {
        unchangedCount += 1;
        continue;
      }
      try {
        const plaintext = this.decryptStoredApiKey(row);
        if (!plaintext) {
          unchangedCount += 1;
          continue;
        }
        const reEncrypted = this.vault.encryptSecret(
          plaintext,
          buildAadContext(row.id, row.provider_type)
        );
        this.db
          .getConnection()
          .prepare(
            `UPDATE ai_providers
             SET api_key_ciphertext = ?, api_key_iv = ?, api_key_auth_tag = ?,
                 api_key_fingerprint = ?, api_key_updated_at = ?, updated_at = ?
             WHERE id = ?`
          )
          .run(
            reEncrypted.ciphertextHex,
            reEncrypted.ivHex,
            reEncrypted.authTagHex,
            reEncrypted.keyFingerprint,
            nowIso,
            nowIso,
            row.id
          );
        rotatedCount += 1;
      } catch {
        failedIds.push(row.id);
      }
    }

    this.auditLog.record({
      actorId,
      action: 'ai_provider.keys_rotated',
      targetResource: 'ai_provider:vault',
      outcome: failedIds.length === 0 ? 'success' : 'failure',
      correlationId,
      metadata: {
        rotatedCount,
        unchangedCount,
        failedCount: failedIds.length,
        activeKeyFingerprint: status.keyFingerprint,
      },
    });

    return { rotatedCount, unchangedCount, failedIds };
  }

  /**
   * Server-internal helper for runtime AI consumers (e.g. POST /api/ai/analyze).
   * Decrypts the stored API key in server memory ONLY; never exposed on HTTP DTOs.
   */
  resolveDecryptedCredential(providerId: string): {
    provider: ManagedAiProviderPublicView;
    apiKey: string | null;
  } {
    const row = this.getProviderRow(providerId);
    if (!row) {
      throw new ProviderValidationError(
        'PROVIDER_NOT_FOUND',
        404,
        'AI provider configuration not found.'
      );
    }
    const apiKey = this.decryptStoredApiKey(row);
    return {
      provider: toPublicView(row),
      apiKey,
    };
  }

  isLoopbackTestFixtureAllowed(): boolean {
    return this.allowLoopbackTestFixture;
  }

  getNetworkPolicySummary(): {
    cloudHttpsEnforced: true;
    tlsVerificationEnforced: true;
    redirectsDisabled: true;
    ollamaLoopbackDefault: true;
    ollamaLanAllowed: boolean;
    extraAllowedCloudHosts: string[];
  } {
    const env = this.envGetter();
    const ollamaLanAllowed =
      (env.SOVAEYE_ALLOW_LAN_OLLAMA ?? '').trim().toLowerCase() === 'true';
    const extraAllowedCloudHosts = (env.SOVAEYE_ALLOWED_AI_PROVIDER_HOSTS ?? '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    return {
      cloudHttpsEnforced: true,
      tlsVerificationEnforced: true,
      redirectsDisabled: true,
      ollamaLoopbackDefault: true,
      ollamaLanAllowed,
      extraAllowedCloudHosts,
    };
  }

  getSummary(): {
    total: number;
    enabled: number;
    healthy: number;
    failed: number;
    untested: number;
    defaultProviderId: string | null;
    defaultProviderName: string | null;
    vault: SecretVaultStatus;
  } {
    const all = this.listProviders();
    const enabled = all.filter((p) => p.enabled).length;
    const healthy = all.filter((p) => p.healthStatus === 'test_successful').length;
    const untested = all.filter((p) => p.healthStatus === 'untested').length;
    const failed = all.length - healthy - untested;
    const def = all.find((p) => p.isDefault) ?? null;

    return {
      total: all.length,
      enabled,
      healthy,
      failed,
      untested,
      defaultProviderId: def?.id ?? null,
      defaultProviderName: def?.name ?? null,
      vault: this.getVaultStatus(),
    };
  }

  getDiagnostics(): {
    summary: ReturnType<AiProviderService['getSummary']>;
    vault: SecretVaultStatus;
    networkPolicy: ReturnType<AiProviderService['getNetworkPolicySummary']>;
    providersByType: Record<
      ManagedAiProviderType,
      {
        configured: number;
        enabled: number;
        healthy: number;
        failed: number;
      }
    >;
    runtime: AiRuntimeResolutionStatus;
    verificationNotice: string;
  } {
    const all = this.listProviders();
    const providersByType: Record<
      ManagedAiProviderType,
      { configured: number; enabled: number; healthy: number; failed: number }
    > = {
      openai: { configured: 0, enabled: 0, healthy: 0, failed: 0 },
      anthropic: { configured: 0, enabled: 0, healthy: 0, failed: 0 },
      xai: { configured: 0, enabled: 0, healthy: 0, failed: 0 },
      gemini: { configured: 0, enabled: 0, healthy: 0, failed: 0 },
      ollama: { configured: 0, enabled: 0, healthy: 0, failed: 0 },
    };

    for (const p of all) {
      const bucket = providersByType[p.providerType];
      bucket.configured += 1;
      if (p.enabled) bucket.enabled += 1;
      if (p.healthStatus === 'test_successful') bucket.healthy += 1;
      else if (p.healthStatus !== 'untested') bucket.failed += 1;
    }

    const runtime = inspectAiRuntimeResolution(this, this.envGetter());

    return {
      summary: this.getSummary(),
      vault: this.getVaultStatus(),
      networkPolicy: this.getNetworkPolicySummary(),
      providersByType,
      runtime,
      verificationNotice:
        'Connectivity probes verify reachability and authentication against the configured provider endpoint. Automated repository tests validate adapters against local mock fixtures; live external vendor verification requires operator-supplied provider credentials.',
    };
  }

  private persistTestOutcome(
    row: ProviderDbRow,
    result: ProviderConnectivityResult
  ): void {
    const existingModels = parseJsonSafe<string[]>(row.discovered_models_json, []);
    const nextModels =
      result.discoveredModels.length > 0 ? result.discoveredModels : existingModels;
    const lastSuccessAt = result.checks.testSuccessful
      ? result.testedAt
      : row.last_success_at;

    this.db
      .getConnection()
      .prepare(
        `UPDATE ai_providers
         SET health_status = ?,
             last_checks_json = ?,
             last_tested_at = ?,
             last_success_at = ?,
             last_error_code = ?,
             last_error_message = ?,
             last_latency_ms = ?,
             discovered_models_json = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        result.status,
        JSON.stringify(result.checks),
        result.testedAt,
        lastSuccessAt,
        result.errorCode,
        result.checks.testSuccessful ? null : result.message,
        result.latencyMs,
        JSON.stringify(nextModels),
        result.testedAt,
        row.id
      );
  }
}
