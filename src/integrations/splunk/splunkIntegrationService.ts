import fs from 'node:fs';
import path from 'node:path';
import type { ProviderSecretVault } from '../../ai/secretVault.ts';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import type { AuditLogService } from '../../ops/auditLog.ts';
import type { OperationalDatabase } from '../../ops/database.ts';
import type { DeliveryEngine } from '../delivery/deliveryEngine.ts';
import type {
  DeliveryLifecycleStatus,
  DeliveryListPage,
} from '../delivery/types.ts';
import {
  CIM_MAPPING_PROFILES,
  CIM_MAPPING_PROFILE_SPECS,
  DEFAULT_CIM_MAPPING_PROFILE,
} from './cim/index.ts';
import { SOVAEYE_SPLUNK_EVENT_CATALOG } from './splunkEventCatalog.ts';
import {
  SPLUNK_HEC_DELIVERY_SEMANTICS_NOTE,
  SplunkHecProvider,
} from './splunkHecProvider.ts';
import { SplunkIntegrationRepository } from './splunkIntegrationRepository.ts';
import {
  buildSplunkLogicalDestination,
  summarizeSplunkNetworkPolicy,
  type SplunkTrustedNetworkPolicy,
} from './splunkSecurity.ts';
import {
  SPLUNK_HEC_PROVIDER_TYPE,
  SplunkIntegrationError,
  type CreateSplunkIntegrationInput,
  type SplunkAdminStatusSummary,
  type SplunkCimCompatibilitySummary,
  type SplunkConnectionTestResult,
  type SplunkIntegrationRecord,
  type SplunkIntegrationsOverview,
  type SplunkNetworkPolicySummary,
  type UpdateSplunkCimProfileResult,
  type UpdateSplunkIntegrationInput,
} from './types.ts';

export interface SplunkIntegrationServiceOptions {
  readonly db: OperationalDatabase;
  readonly vault: ProviderSecretVault;
  readonly auditLog: AuditLogService;
  readonly deliveryEngine: DeliveryEngine;
  readonly envProvider?: () => Record<string, string | undefined>;
  readonly networkPolicy?: SplunkTrustedNetworkPolicy;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

export interface SplunkIntegrationDeliveryFilters {
  readonly status?: DeliveryLifecycleStatus;
  readonly createdAfter?: string;
  readonly createdBefore?: string;
  readonly limit?: number;
  readonly offset?: number;
}

/**
 * Enterprise Splunk HEC Integration Management Service (Stage 8O-C Phase D).
 *
 * Responsibilities:
 * - Administrative CRUD, enable/disable, and HEC token rotation backed by SQLite Migration v6
 *   (`splunk_integrations`) and existing AES-256-GCM `ProviderSecretVault`.
 * - Registers `SplunkHecProvider` onto the shared Stage 8O-A `DeliveryEngine`.
 * - Executes controlled HEC connectivity tests via `SplunkHecProvider.sendConnectionTest()`
 *   using Stage 7C `safeHttpRequest` without creating operational findings or silently enabling
 *   disabled integrations.
 * - Exposes strictly integration-scoped read-only delivery history (`splunk-hec://<integrationId>`).
 * - Emits secret-free structured governance audit events into `AuditLogService`.
 *
 * Phase D Scope Boundary:
 * - Does NOT wire automatic operational security-event fan-out (Phase E).
 * - Does NOT implement CIM field mapping, Splunk ES Notable Events, or `useACK=1` polling.
 */
export class SplunkIntegrationService {
  readonly repository: SplunkIntegrationRepository;
  readonly provider: SplunkHecProvider;
  private readonly vault: ProviderSecretVault;
  private readonly auditLog: AuditLogService;
  private readonly deliveryEngine: DeliveryEngine;

  constructor(options: SplunkIntegrationServiceOptions) {
    this.vault = options.vault;
    this.auditLog = options.auditLog;
    this.deliveryEngine = options.deliveryEngine;
    this.repository = new SplunkIntegrationRepository({
      db: options.db,
      vault: options.vault,
      envProvider: options.envProvider,
      networkPolicy: options.networkPolicy,
    });
    this.provider = new SplunkHecProvider({
      credentialResolver: this.repository,
      envProvider: options.envProvider,
      networkPolicy: options.networkPolicy,
      dnsResolver: options.dnsResolver,
      transport: options.transport,
    });
    this.deliveryEngine.registerProvider(this.provider);
  }

  getNetworkPolicySummary(): SplunkNetworkPolicySummary {
    try {
      return summarizeSplunkNetworkPolicy(
        this.repository.getTrustedNetworkPolicy()
      );
    } catch {
      return {
        tlsVerificationRequired: true,
        redirectsAllowed: false,
        allowedPublicHosts: [],
        allowedInternalHosts: [],
        allowedPrivateIpv4Cidrs: [],
        privateDestinationsEnabled: false,
      };
    }
  }

  getCimCompatibilitySummary(): SplunkCimCompatibilitySummary {
    const taManifestPath = path.resolve(
      process.cwd(),
      'splunk',
      'TA_SoVaEye_CIM',
      'default',
      'app.conf'
    );
    const taLocalPackageAvailable = fs.existsSync(taManifestPath);
    return {
      mappingEngineVersion: '1.0.0',
      cimSpecVersion: '5.x',
      defaultProfile: DEFAULT_CIM_MAPPING_PROFILE,
      availableProfiles: CIM_MAPPING_PROFILES.map(
        (profileId) => CIM_MAPPING_PROFILE_SPECS[profileId]
      ),
      supportedDatasets: ['Alerts'],
      supportedEventTypes: ['finding.created', 'finding.severity_changed'],
      customOnlyEventTypes: [
        'assessment.completed',
        'assessment.failed',
        'infrastructure.assessment_completed',
        'delivery.dead_lettered',
      ],
      taPackageId: 'TA_SoVaEye_CIM',
      taVersion: '1.0.0',
      taLocalPackageAvailable,
      taInstalledInSplunkStatus: 'not_verified',
      liveCimValidationStatus: 'not_verified',
      compatibilityNote:
        'Enabling cim_5x_v1 enriches finding.created and finding.severity_changed events for Splunk CIM 5.x Alerts while keeping operational events CUSTOM_ONLY. It requires TA_SoVaEye_CIM (v1.0.0) installed and configured on your Splunk Search Head. SoVaEye cannot remotely verify TA installation or live Splunk CIM Data Model ingestion.',
    };
  }

  getOverview(): SplunkIntegrationsOverview {
    return {
      integrations: this.repository.list(),
      vault: this.vault.getStatus(),
      eventCatalog: SOVAEYE_SPLUNK_EVENT_CATALOG,
      networkPolicy: this.getNetworkPolicySummary(),
      deliverySemanticsNote: SPLUNK_HEC_DELIVERY_SEMANTICS_NOTE,
      cimMetadata: this.getCimCompatibilitySummary(),
    };
  }

  listIntegrations(): SplunkIntegrationRecord[] {
    return this.repository.list();
  }

  getIntegration(id: string): SplunkIntegrationRecord {
    const record = this.repository.getById(id);
    if (!record) {
      throw new SplunkIntegrationError(
        'SPLUNK_INTEGRATION_NOT_FOUND',
        404,
        `Splunk integration "${id}" was not found.`
      );
    }
    return record;
  }

  createIntegration(
    input: CreateSplunkIntegrationInput,
    actorId: string | null = null,
    correlationId: string | null = null
  ): SplunkIntegrationRecord {
    const record = this.repository.create(input, actorId);
    this.auditLog.record({
      actorId,
      action: 'splunk_integration.created',
      targetResource: `splunk_integration:${record.id}`,
      outcome: 'success',
      correlationId,
      metadata: {
        integrationId: record.id,
        name: record.name,
        hecEndpointHost: record.hecEndpointHost,
        destinationScope: record.destinationScope,
        enabled: record.enabled,
        targetIndex: record.targetIndex,
        defaultSource: record.defaultSource,
        cimMappingProfile: record.cimMappingProfile,
        hecTokenMaskedHint: record.hecTokenMaskedHint,
        hecTokenKeyFingerprint: record.hecTokenKeyFingerprint,
        indexerAckEnabled: false,
      },
    });
    return record;
  }

  updateIntegration(
    id: string,
    input: UpdateSplunkIntegrationInput,
    actorId: string | null = null,
    correlationId: string | null = null
  ): SplunkIntegrationRecord {
    const previous = this.getIntegration(id);
    const {
      record,
      tokenRotated,
      endpointChanged,
      previousCimMappingProfile,
      cimProfileChanged,
    } = this.repository.update(id, input);

    this.auditLog.record({
      actorId,
      action: 'splunk_integration.updated',
      targetResource: `splunk_integration:${record.id}`,
      outcome: 'success',
      correlationId,
      metadata: {
        integrationId: record.id,
        name: record.name,
        hecEndpointHost: record.hecEndpointHost,
        destinationScope: record.destinationScope,
        enabled: record.enabled,
        targetIndex: record.targetIndex,
        defaultSource: record.defaultSource,
        cimMappingProfile: record.cimMappingProfile,
        hecTokenMaskedHint: record.hecTokenMaskedHint,
        tokenRotated,
        endpointChanged,
        cimProfileChanged,
      },
    });

    if (endpointChanged) {
      this.auditLog.record({
        actorId,
        action: 'splunk_integration.endpoint_changed',
        targetResource: `splunk_integration:${record.id}`,
        outcome: 'success',
        correlationId,
        metadata: {
          integrationId: record.id,
          name: record.name,
          previousEndpointHost: previous.hecEndpointHost,
          previousDestinationScope: previous.destinationScope,
          hecEndpointHost: record.hecEndpointHost,
          destinationScope: record.destinationScope,
        },
      });
    }

    if (tokenRotated) {
      this.auditLog.record({
        actorId,
        action: 'splunk_integration.token_rotated',
        targetResource: `splunk_integration:${record.id}`,
        outcome: 'success',
        correlationId,
        metadata: {
          integrationId: record.id,
          name: record.name,
          hecTokenMaskedHint: record.hecTokenMaskedHint,
          hecTokenKeyFingerprint: record.hecTokenKeyFingerprint,
        },
      });
    }

    if (cimProfileChanged) {
      this.auditLog.record({
        actorId,
        action: 'splunk.cim_profile.updated',
        targetResource: `splunk_integration:${record.id}`,
        outcome: 'success',
        correlationId,
        metadata: {
          integrationId: record.id,
          integrationName: record.name,
          previousProfile: previousCimMappingProfile,
          newProfile: record.cimMappingProfile,
          changed: true,
          updatedAt: record.cimProfileUpdatedAt ?? record.updatedAt,
        },
      });
    }

    return record;
  }

  /**
   * Updates a single Splunk integration's CIM mapping profile and writes a secret-free
   * governance audit record (`splunk.cim_profile.updated`) for both succeeded and
   * rejected update attempts.
   */
  updateCimMappingProfile(
    id: string,
    rawProfile: unknown,
    actorId: string | null = null,
    correlationId: string | null = null
  ): UpdateSplunkCimProfileResult {
    const safeId = String(id ?? '')
      .trim()
      .replace(/[^a-zA-Z0-9._:-]/g, '_')
      .slice(0, 80);

    try {
      const updated = this.repository.updateCimMappingProfile(id, rawProfile);
      this.auditLog.record({
        actorId,
        action: 'splunk.cim_profile.updated',
        targetResource: `splunk_integration:${updated.record.id}`,
        outcome: 'success',
        correlationId,
        metadata: {
          integrationId: updated.record.id,
          integrationName: updated.record.name,
          previousProfile: updated.previousProfile,
          newProfile: updated.profile,
          changed: updated.changed,
          updatedAt: updated.updatedAt,
        },
      });

      return {
        integrationId: updated.record.id,
        profile: updated.profile,
        previousProfile: updated.previousProfile,
        changed: updated.changed,
        updatedAt: updated.updatedAt,
        integration: updated.record,
      };
    } catch (err) {
      const errorCode =
        err instanceof SplunkIntegrationError
          ? err.code
          : 'SPLUNK_CIM_PROFILE_UPDATE_FAILED';
      this.auditLog.record({
        actorId,
        action: 'splunk.cim_profile.updated',
        targetResource: `splunk_integration:${safeId || 'unknown'}`,
        outcome: 'failure',
        correlationId,
        metadata: {
          integrationId: safeId || null,
          errorCode,
        },
      });
      throw err;
    }
  }

  setEnabled(
    id: string,
    enabled: boolean,
    actorId: string | null = null
  ): SplunkIntegrationRecord {
    const record = this.repository.setEnabled(id, enabled);
    this.auditLog.record({
      actorId,
      action: enabled
        ? 'splunk_integration.enabled'
        : 'splunk_integration.disabled',
      targetResource: `splunk_integration:${record.id}`,
      outcome: 'success',
      metadata: {
        integrationId: record.id,
        name: record.name,
        hecEndpointHost: record.hecEndpointHost,
        enabled: record.enabled,
      },
    });
    return record;
  }

  updateSubscriptions(
    id: string,
    subscriptions: readonly string[],
    minSeverity: string | undefined,
    actorId: string | null = null
  ): SplunkIntegrationRecord {
    const record = this.repository.updateSubscriptions(
      id,
      subscriptions,
      minSeverity
    );
    this.auditLog.record({
      actorId,
      action: 'splunk_integration.subscriptions_updated',
      targetResource: `splunk_integration:${record.id}`,
      outcome: 'success',
      metadata: {
        integrationId: record.id,
        name: record.name,
        subscriptions: record.subscriptions,
        minSeverity: record.minSeverity,
      },
    });
    return record;
  }

  deleteIntegration(
    id: string,
    actorId: string | null = null
  ): SplunkIntegrationRecord {
    const deleted = this.repository.delete(id);

    // Best-effort cancellation of queued/retry_scheduled deliveries targeting the deleted integration.
    try {
      const pending = this.deliveryEngine.listDeliveries({
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(deleted.id),
        limit: 100,
        offset: 0,
      });
      for (const item of pending.deliveries) {
        if (item.status === 'queued' || item.status === 'retry_scheduled') {
          try {
            this.deliveryEngine.cancelDelivery(item.id, actorId);
          } catch {
            // Ignore race if worker claimed concurrently
          }
        }
      }
    } catch {
      // Non-fatal cleanup
    }

    this.auditLog.record({
      actorId,
      action: 'splunk_integration.deleted',
      targetResource: `splunk_integration:${deleted.id}`,
      outcome: 'success',
      metadata: {
        integrationId: deleted.id,
        name: deleted.name,
        hecEndpointHost: deleted.hecEndpointHost,
        hecTokenMaskedHint: deleted.hecTokenMaskedHint,
      },
    });

    return deleted;
  }

  async testConnection(
    id: string,
    actorId: string | null = null
  ): Promise<SplunkConnectionTestResult> {
    const existing = this.getIntegration(id);

    this.auditLog.record({
      actorId,
      action: 'splunk_integration.connection_test_started',
      targetResource: `splunk_integration:${existing.id}`,
      outcome: 'success',
      metadata: {
        integrationId: existing.id,
        name: existing.name,
        hecEndpointHost: existing.hecEndpointHost,
        destinationScope: existing.destinationScope,
        enabled: existing.enabled,
      },
    });

    const testedAt = new Date().toISOString();
    const result = await this.provider.sendConnectionTest({
      integrationId: existing.id,
      timeoutMs: this.deliveryEngine.config.requestTimeoutMs,
      maxResponseBytes: this.deliveryEngine.config.maxResponseBytes,
    });

    this.repository.recordTestResult(existing.id, {
      status: result.testStatus,
      testedAt,
      httpStatus: result.httpStatus,
      hecCode: result.hecCode,
      latencyMs: result.durationMs,
      errorMessage: result.errorMessage,
    });

    this.auditLog.record({
      actorId,
      action: 'splunk_integration.connection_test_completed',
      targetResource: `splunk_integration:${existing.id}`,
      outcome: result.success ? 'success' : 'failure',
      metadata: {
        integrationId: existing.id,
        name: existing.name,
        hecEndpointHost: existing.hecEndpointHost,
        destinationScope: result.destinationScope ?? existing.destinationScope,
        testStatus: result.testStatus,
        httpStatus: result.httpStatus,
        hecCode: result.hecCode,
        latencyMs: result.durationMs,
        failureCategory: result.failureCategory,
      },
    });

    return {
      integrationId: existing.id,
      status: result.testStatus,
      success: result.success,
      httpStatus: result.httpStatus,
      hecCode: result.hecCode,
      latencyMs: result.durationMs,
      testedAt,
      destinationScope: result.destinationScope ?? existing.destinationScope,
      message: result.success
        ? 'Splunk HEC endpoint accepted the synthetic healthcheck event (HTTP 200, HEC code 0 under useACK=0).'
        : result.errorMessage || 'Splunk HEC connectivity test failed.',
      failureCategory: result.failureCategory,
      acknowledgmentNote: SPLUNK_HEC_DELIVERY_SEMANTICS_NOTE,
    };
  }

  /**
   * Returns read-only delivery history strictly isolated to a single Splunk integration
   * (`providerType = 'splunk_hec'` AND `destinationUrl = 'splunk-hec://<id>'`).
   */
  listDeliveriesForIntegration(
    integrationId: string,
    filters: SplunkIntegrationDeliveryFilters = {}
  ): DeliveryListPage {
    const existing = this.getIntegration(integrationId);
    return this.deliveryEngine.listDeliveries({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: buildSplunkLogicalDestination(existing.id),
      status: filters.status,
      createdAfter: filters.createdAfter,
      createdBefore: filters.createdBefore,
      limit: filters.limit,
      offset: filters.offset,
    });
  }

  getAdminStatusSummary(): SplunkAdminStatusSummary {
    const list = this.repository.list();
    const total = list.length;
    const enabled = list.filter((i) => i.enabled).length;
    const verified = list.filter(
      (i) => i.enabled && i.lastTestStatus === 'test_successful'
    ).length;
    const failed = list.filter(
      (i) =>
        i.enabled &&
        i.lastTestStatus !== 'untested' &&
        i.lastTestStatus !== 'test_successful'
    ).length;
    const untested = list.filter(
      (i) => i.enabled && i.lastTestStatus === 'untested'
    ).length;

    let status: SplunkAdminStatusSummary['status'] =
      'implemented_not_configured';
    if (total > 0) {
      if (verified > 0) {
        status = 'connected';
      } else if (failed > 0 && enabled === failed) {
        status = 'connection_failed';
      } else {
        status = 'configured';
      }
    }

    return { total, enabled, verified, failed, untested, status };
  }
}
