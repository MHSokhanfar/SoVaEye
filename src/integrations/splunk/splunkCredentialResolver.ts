import type { ProviderSecretVault } from '../../ai/secretVault.ts';
import type { OperationalDatabase } from '../../ops/database.ts';
import type { CimMappingProfileId } from './cim/types.ts';
import { buildSplunkSecretAad } from './splunkSecurity.ts';
import type { SplunkDestinationScope } from './types.ts';

interface RawSplunkIntegrationTransportRow {
  id: string;
  name: string;
  enabled: number;
  hec_endpoint_url: string;
  hec_endpoint_host: string;
  destination_scope: string;
  hec_token_ciphertext: string;
  hec_token_iv: string;
  hec_token_auth_tag: string;
  hec_token_key_fingerprint: string;
  target_index: string | null;
  default_source: string;
  host_override: string | null;
  indexer_ack_enabled: number;
  cim_mapping_profile?: string | null;
}

/**
 * Non-secret Splunk integration transport metadata resolved from SQLite
 * prior to decrypting the HEC credential.
 */
export interface ResolvedSplunkIntegrationConfig {
  readonly id: string;
  readonly name: string;
  readonly enabled: boolean;
  readonly hecEndpointUrl: string;
  readonly hecEndpointHost: string;
  readonly destinationScope: SplunkDestinationScope | string;
  readonly targetIndex: string | null;
  readonly defaultSource: string;
  readonly hostOverride: string | null;
  readonly indexerAckEnabled: boolean;
  readonly cimMappingProfile?: CimMappingProfileId | string | null;
}

/**
 * Abstraction used by `SplunkHecProvider` to read integration configuration
 * from `splunk_integrations` and decrypt the HEC token on demand via
 * `ProviderSecretVault` only when an outbound request is ready to dispatch.
 */
export interface SplunkCredentialResolver {
  resolveIntegrationConfig(
    integrationId: string
  ): ResolvedSplunkIntegrationConfig | null;
  decryptHecToken(integrationId: string): string | null;
  markDeliverySucceeded?(integrationId: string, deliveredAtIso: string): void;
}

/**
 * SQLite + ProviderSecretVault resolver for Stage 8O-C Phase C Splunk HEC transport.
 *
 * Security invariants:
 * - Uses parameterized SQLite queries only (`WHERE id = ?`).
 * - Separates metadata resolution from HEC token decryption so tokens are never
 *   decrypted for disabled, misconfigured, or policy-rejected deliveries.
 * - Decrypts tokens exclusively through `ProviderSecretVault` (AES-256-GCM) with
 *   per-integration AAD (`splunk_integration:<id>:hec_token`).
 * - Never persists, logs, or caches plaintext HEC tokens.
 */
export class SqliteSplunkCredentialResolver implements SplunkCredentialResolver {
  private readonly db: OperationalDatabase;
  private readonly vault: ProviderSecretVault;

  constructor(db: OperationalDatabase, vault: ProviderSecretVault) {
    this.db = db;
    this.vault = vault;
  }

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
      .get(cleaned) as unknown as RawSplunkIntegrationTransportRow | undefined;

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
      cimMappingProfile: row.cim_mapping_profile ?? 'canonical_only',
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
      .get(cleaned) as unknown as RawSplunkIntegrationTransportRow | undefined;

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
