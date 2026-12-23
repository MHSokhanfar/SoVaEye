import { randomUUID } from 'node:crypto';
import type { ProviderSecretVault } from '../../ai/secretVault.ts';
import type { OperationalDatabase } from '../../ops/database.ts';
import type { DeliveryEventSeverity } from '../delivery/types.ts';
import {
  isVerifiedSoVaEyeEvent,
  validateEventSubscriptions,
  validateMinSeverity,
} from './slackEventCatalog.ts';
import {
  buildSlackSecretAad,
  scrubSlackSecrets,
  validateOptionalAppBaseUrl,
  validateSlackWebhookUrl,
} from './slackSecurity.ts';
import type { SlackCredentialResolver } from './slackWebhookProvider.ts';
import {
  SLACK_PROVIDER_TYPE,
  SlackIntegrationError,
  type CreateSlackIntegrationInput,
  type SlackConnectionTestStatus,
  type SlackEventType,
  type SlackIntegrationRecord,
  type UpdateSlackIntegrationInput,
} from './types.ts';

interface RawSlackIntegrationRow {
  id: string;
  name: string;
  channel_label: string | null;
  enabled: number;
  webhook_url_ciphertext?: string;
  webhook_url_iv?: string;
  webhook_url_auth_tag?: string;
  webhook_url_key_fingerprint: string;
  webhook_url_masked_hint: string;
  webhook_url_updated_at: string;
  subscriptions_json: string;
  min_severity: string;
  app_base_url: string | null;
  last_test_status: string;
  last_tested_at: string | null;
  last_test_http_status: number | null;
  last_test_latency_ms: number | null;
  last_test_error: string | null;
  last_delivery_at: string | null;
  created_at: string;
  updated_at: string;
  created_by: string | null;
}

const DEFAULT_SLACK_SUBSCRIPTIONS: readonly SlackEventType[] = [
  'finding.created',
  'assessment.completed',
  'assessment.failed',
];

const PUBLIC_SELECT_COLUMNS = `
  id, name, channel_label, enabled,
  webhook_url_key_fingerprint, webhook_url_masked_hint, webhook_url_updated_at,
  subscriptions_json, min_severity, app_base_url,
  last_test_status, last_tested_at, last_test_http_status, last_test_latency_ms, last_test_error,
  last_delivery_at, created_at, updated_at, created_by
`;

function validateIntegrationName(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new SlackIntegrationError(
      'SLACK_NAME_REQUIRED',
      400,
      'Slack integration name is required.'
    );
  }
  const cleaned = raw.replace(/[\r\n\0]+/g, ' ').trim();
  if (!cleaned) {
    throw new SlackIntegrationError(
      'SLACK_NAME_REQUIRED',
      400,
      'Slack integration name is required.'
    );
  }
  if (cleaned.length > 120) {
    throw new SlackIntegrationError(
      'SLACK_NAME_INVALID',
      400,
      'Slack integration name must not exceed 120 characters.'
    );
  }
  return cleaned;
}

function validateChannelLabel(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string') {
    throw new SlackIntegrationError(
      'SLACK_CHANNEL_LABEL_INVALID',
      400,
      'Channel label must be a string.'
    );
  }
  const cleaned = raw.replace(/[\r\n\0]+/g, ' ').trim();
  if (!cleaned) return null;
  if (cleaned.length > 80) {
    throw new SlackIntegrationError(
      'SLACK_CHANNEL_LABEL_INVALID',
      400,
      'Channel label must not exceed 80 characters.'
    );
  }
  return cleaned;
}

function parseStoredSubscriptions(rawJson: string): SlackEventType[] {
  try {
    const parsed = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) return [];
    const unique: SlackEventType[] = [];
    for (const item of parsed) {
      if (
        typeof item === 'string' &&
        isVerifiedSoVaEyeEvent(item) &&
        !unique.includes(item)
      ) {
        unique.push(item);
      }
    }
    return unique;
  } catch {
    return [];
  }
}

function mapPublicRow(row: RawSlackIntegrationRow): SlackIntegrationRecord {
  return {
    id: row.id,
    providerType: SLACK_PROVIDER_TYPE,
    name: row.name,
    channelLabel: row.channel_label ?? null,
    enabled: Boolean(row.enabled),
    hasWebhookUrl: true,
    webhookUrlMaskedHint: row.webhook_url_masked_hint,
    webhookUrlKeyFingerprint: row.webhook_url_key_fingerprint,
    webhookUrlUpdatedAt: row.webhook_url_updated_at,
    subscriptions: parseStoredSubscriptions(row.subscriptions_json),
    minSeverity: (row.min_severity || 'low') as DeliveryEventSeverity,
    appBaseUrl: row.app_base_url ?? null,
    lastTestStatus: (row.last_test_status || 'untested') as SlackConnectionTestStatus,
    lastTestedAt: row.last_tested_at ?? null,
    lastTestHttpStatus:
      typeof row.last_test_http_status === 'number'
        ? row.last_test_http_status
        : null,
    lastTestLatencyMs:
      typeof row.last_test_latency_ms === 'number' ? row.last_test_latency_ms : null,
    lastTestError: row.last_test_error ?? null,
    lastDeliveryAt: row.last_delivery_at ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    createdBy: row.created_by ?? null,
  };
}

/**
 * Persistent SQLite repository for Enterprise Slack Incoming Webhook integrations.
 *
 * Security invariants:
 * - Encrypts every Slack webhook URL with AES-256-GCM via `ProviderSecretVault`
 *   using per-integration AAD (`slack_integration:<id>:slack_incoming_webhook`).
 * - Fails closed (HTTP 503 via `SecretVaultError`) when `SOVAEYE_PROVIDER_SECRET_KEY`
 *   is missing or invalid — NEVER falls back to plaintext SQLite storage.
 * - All public read methods select only non-secret metadata and masked hints.
 */
export class SlackIntegrationRepository implements SlackCredentialResolver {
  private readonly db: OperationalDatabase;
  private readonly vault: ProviderSecretVault;

  constructor(db: OperationalDatabase, vault: ProviderSecretVault) {
    this.db = db;
    this.vault = vault;
  }

  create(
    input: CreateSlackIntegrationInput,
    actorId: string | null = null
  ): SlackIntegrationRecord {
    const name = validateIntegrationName(input?.name);
    const channelLabel = validateChannelLabel(input?.channelLabel);
    const validatedUrl = validateSlackWebhookUrl(input?.webhookUrl);
    const enabled = input?.enabled === undefined ? true : Boolean(input.enabled);
    const subscriptions =
      input?.subscriptions === undefined
        ? [...DEFAULT_SLACK_SUBSCRIPTIONS]
        : validateEventSubscriptions(input.subscriptions);
    const minSeverity = validateMinSeverity(input?.minSeverity);
    const appBaseUrl = validateOptionalAppBaseUrl(input?.appBaseUrl);

    const id = `slk_${randomUUID().replace(/-/g, '')}`;
    const aad = buildSlackSecretAad(id);
    // Encrypts strictly via AES-256-GCM; throws SecretVaultError (503) if vault key missing/invalid.
    const encrypted = this.vault.encryptSecret(validatedUrl.canonicalUrl, aad);
    const now = new Date().toISOString();

    this.db
      .getConnection()
      .prepare(
        `INSERT INTO slack_integrations (
          id, name, channel_label, enabled,
          webhook_url_ciphertext, webhook_url_iv, webhook_url_auth_tag,
          webhook_url_key_fingerprint, webhook_url_masked_hint, webhook_url_updated_at,
          subscriptions_json, min_severity, app_base_url,
          last_test_status, last_tested_at, last_test_http_status, last_test_latency_ms, last_test_error,
          last_delivery_at, created_at, updated_at, created_by
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'untested', NULL, NULL, NULL, NULL, NULL, ?, ?, ?)`
      )
      .run(
        id,
        name,
        channelLabel,
        enabled ? 1 : 0,
        encrypted.ciphertextHex,
        encrypted.ivHex,
        encrypted.authTagHex,
        encrypted.keyFingerprint,
        validatedUrl.maskedHint,
        now,
        JSON.stringify(subscriptions),
        minSeverity,
        appBaseUrl,
        now,
        now,
        actorId ?? null
      );

    const created = this.getById(id);
    if (!created) {
      throw new SlackIntegrationError(
        'SLACK_PERSISTENCE_FAILED',
        500,
        'Failed to read back newly created Slack integration.'
      );
    }
    return created;
  }

  list(): SlackIntegrationRecord[] {
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT ${PUBLIC_SELECT_COLUMNS}
         FROM slack_integrations
         ORDER BY created_at DESC`
      )
      .all() as unknown as RawSlackIntegrationRow[];
    return rows.map(mapPublicRow);
  }

  getById(id: string): SlackIntegrationRecord | null {
    const cleaned = (id ?? '').trim();
    if (!cleaned) return null;
    const row = this.db
      .getConnection()
      .prepare(
        `SELECT ${PUBLIC_SELECT_COLUMNS}
         FROM slack_integrations
         WHERE id = ?`
      )
      .get(cleaned) as unknown as RawSlackIntegrationRow | undefined;
    return row ? mapPublicRow(row) : null;
  }

  resolveDecryptedWebhook(integrationId: string): {
    webhookUrl: string;
    name: string;
    channelLabel: string | null;
    appBaseUrl: string | null;
    enabled: boolean;
  } | null {
    const cleaned = (integrationId ?? '').trim();
    if (!cleaned) return null;
    const row = this.db
      .getConnection()
      .prepare(
        `SELECT id, name, channel_label, enabled, app_base_url,
                webhook_url_ciphertext, webhook_url_iv, webhook_url_auth_tag,
                webhook_url_key_fingerprint
         FROM slack_integrations
         WHERE id = ?`
      )
      .get(cleaned) as unknown as RawSlackIntegrationRow | undefined;

    if (!row) return null;

    const decrypted = this.vault.decryptSecret(
      {
        version: 1,
        algorithm: 'aes-256-gcm',
        keyFingerprint: row.webhook_url_key_fingerprint,
        ivHex: row.webhook_url_iv ?? '',
        authTagHex: row.webhook_url_auth_tag ?? '',
        ciphertextHex: row.webhook_url_ciphertext ?? '',
      },
      buildSlackSecretAad(row.id)
    );

    return {
      webhookUrl: decrypted.plaintext,
      name: row.name,
      channelLabel: row.channel_label ?? null,
      appBaseUrl: row.app_base_url ?? null,
      enabled: Boolean(row.enabled),
    };
  }

  update(
    id: string,
    input: UpdateSlackIntegrationInput
  ): { record: SlackIntegrationRecord; secretRotated: boolean } {
    const existing = this.getById(id);
    if (!existing) {
      throw new SlackIntegrationError(
        'SLACK_INTEGRATION_NOT_FOUND',
        404,
        `Slack integration "${id}" was not found.`
      );
    }

    const name =
      input.name !== undefined ? validateIntegrationName(input.name) : existing.name;
    const channelLabel =
      input.channelLabel !== undefined
        ? validateChannelLabel(input.channelLabel)
        : existing.channelLabel;
    const enabled =
      input.enabled !== undefined ? Boolean(input.enabled) : existing.enabled;
    const subscriptions =
      input.subscriptions !== undefined
        ? validateEventSubscriptions(input.subscriptions)
        : [...existing.subscriptions];
    const minSeverity =
      input.minSeverity !== undefined
        ? validateMinSeverity(input.minSeverity)
        : existing.minSeverity;
    const appBaseUrl =
      input.appBaseUrl !== undefined
        ? validateOptionalAppBaseUrl(input.appBaseUrl)
        : existing.appBaseUrl;

    const now = new Date().toISOString();
    const shouldRotateSecret =
      typeof input.webhookUrl === 'string' && input.webhookUrl.trim().length > 0;

    if (shouldRotateSecret) {
      const validatedUrl = validateSlackWebhookUrl(input.webhookUrl);
      const encrypted = this.vault.encryptSecret(
        validatedUrl.canonicalUrl,
        buildSlackSecretAad(existing.id)
      );
      this.db
        .getConnection()
        .prepare(
          `UPDATE slack_integrations
           SET name = ?,
               channel_label = ?,
               enabled = ?,
               webhook_url_ciphertext = ?,
               webhook_url_iv = ?,
               webhook_url_auth_tag = ?,
               webhook_url_key_fingerprint = ?,
               webhook_url_masked_hint = ?,
               webhook_url_updated_at = ?,
               subscriptions_json = ?,
               min_severity = ?,
               app_base_url = ?,
               last_test_status = 'untested',
               last_tested_at = NULL,
               last_test_http_status = NULL,
               last_test_latency_ms = NULL,
               last_test_error = NULL,
               updated_at = ?
           WHERE id = ?`
        )
        .run(
          name,
          channelLabel,
          enabled ? 1 : 0,
          encrypted.ciphertextHex,
          encrypted.ivHex,
          encrypted.authTagHex,
          encrypted.keyFingerprint,
          validatedUrl.maskedHint,
          now,
          JSON.stringify(subscriptions),
          minSeverity,
          appBaseUrl,
          now,
          existing.id
        );
    } else {
      this.db
        .getConnection()
        .prepare(
          `UPDATE slack_integrations
           SET name = ?,
               channel_label = ?,
               enabled = ?,
               subscriptions_json = ?,
               min_severity = ?,
               app_base_url = ?,
               updated_at = ?
           WHERE id = ?`
        )
        .run(
          name,
          channelLabel,
          enabled ? 1 : 0,
          JSON.stringify(subscriptions),
          minSeverity,
          appBaseUrl,
          now,
          existing.id
        );
    }

    const updated = this.getById(existing.id);
    if (!updated) {
      throw new SlackIntegrationError(
        'SLACK_INTEGRATION_NOT_FOUND',
        404,
        `Slack integration "${id}" was not found after update.`
      );
    }
    return { record: updated, secretRotated: shouldRotateSecret };
  }

  setEnabled(id: string, enabled: boolean): SlackIntegrationRecord {
    const existing = this.getById(id);
    if (!existing) {
      throw new SlackIntegrationError(
        'SLACK_INTEGRATION_NOT_FOUND',
        404,
        `Slack integration "${id}" was not found.`
      );
    }
    const now = new Date().toISOString();
    this.db
      .getConnection()
      .prepare(
        `UPDATE slack_integrations
         SET enabled = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(enabled ? 1 : 0, now, existing.id);

    const updated = this.getById(existing.id);
    if (!updated) {
      throw new SlackIntegrationError(
        'SLACK_INTEGRATION_NOT_FOUND',
        404,
        `Slack integration "${id}" was not found.`
      );
    }
    return updated;
  }

  updateSubscriptions(
    id: string,
    subscriptions: readonly string[],
    minSeverity?: string
  ): SlackIntegrationRecord {
    const existing = this.getById(id);
    if (!existing) {
      throw new SlackIntegrationError(
        'SLACK_INTEGRATION_NOT_FOUND',
        404,
        `Slack integration "${id}" was not found.`
      );
    }
    const validatedSubs = validateEventSubscriptions(subscriptions);
    const validatedSeverity =
      minSeverity !== undefined
        ? validateMinSeverity(minSeverity)
        : existing.minSeverity;
    const now = new Date().toISOString();

    this.db
      .getConnection()
      .prepare(
        `UPDATE slack_integrations
         SET subscriptions_json = ?, min_severity = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(JSON.stringify(validatedSubs), validatedSeverity, now, existing.id);

    const updated = this.getById(existing.id);
    if (!updated) {
      throw new SlackIntegrationError(
        'SLACK_INTEGRATION_NOT_FOUND',
        404,
        `Slack integration "${id}" was not found.`
      );
    }
    return updated;
  }

  delete(id: string): SlackIntegrationRecord {
    const existing = this.getById(id);
    if (!existing) {
      throw new SlackIntegrationError(
        'SLACK_INTEGRATION_NOT_FOUND',
        404,
        `Slack integration "${id}" was not found.`
      );
    }
    this.db
      .getConnection()
      .prepare(`DELETE FROM slack_integrations WHERE id = ?`)
      .run(existing.id);
    return existing;
  }

  recordTestResult(
    id: string,
    params: {
      status: SlackConnectionTestStatus;
      testedAt: string;
      httpStatus: number | null;
      latencyMs: number;
      errorMessage: string | null;
    }
  ): void {
    const sanitizedError = params.errorMessage
      ? scrubSlackSecrets(params.errorMessage).slice(0, 400)
      : null;
    this.db
      .getConnection()
      .prepare(
        `UPDATE slack_integrations
         SET last_test_status = ?,
             last_tested_at = ?,
             last_test_http_status = ?,
             last_test_latency_ms = ?,
             last_test_error = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        params.status,
        params.testedAt,
        params.httpStatus,
        Math.max(0, Math.round(params.latencyMs)),
        sanitizedError,
        params.testedAt,
        id
      );
  }

  markDeliverySucceeded(id: string, deliveredAtIso: string): void {
    try {
      this.db
        .getConnection()
        .prepare(
          `UPDATE slack_integrations
           SET last_delivery_at = ?, updated_at = ?
           WHERE id = ?`
        )
        .run(deliveredAtIso, deliveredAtIso, id);
    } catch {
      // Non-fatal metadata update if integration was deleted concurrently
    }
  }

  listEnabledForEvent(eventType: SlackEventType): SlackIntegrationRecord[] {
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT ${PUBLIC_SELECT_COLUMNS}
         FROM slack_integrations
         WHERE enabled = 1
         ORDER BY created_at ASC`
      )
      .all() as unknown as RawSlackIntegrationRow[];
    return rows
      .map(mapPublicRow)
      .filter((record) => record.subscriptions.includes(eventType));
  }
}
