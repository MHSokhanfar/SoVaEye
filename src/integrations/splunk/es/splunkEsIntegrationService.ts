import type { ProviderSecretVault } from '../../../ai/secretVault.ts';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
} from '../../../network/safeHttpClient.ts';
import type { AuditLogService } from '../../../ops/auditLog.ts';
import type { OperationalDatabase } from '../../../ops/database.ts';
import { scrubSplunkSecretsInObject } from '../splunkSecurity.ts';
import { SPLUNK_ES_COMPATIBILITY_MATRIX } from './splunkEsCapabilityRegistry.ts';
import { SplunkEsConnectionTestService } from './splunkEsConnectionTest.ts';
import { SplunkEsFindingService } from './splunkEsFindingService.ts';
import { SplunkEsInvestigationMutationService } from './splunkEsInvestigationMutationService.ts';
import { SplunkEsInvestigationNotesService } from './splunkEsInvestigationNotesService.ts';
import { SplunkEsInvestigationService } from './splunkEsInvestigationService.ts';
import { SplunkEsMutationLedger } from './splunkEsMutationLedger.ts';
import { SplunkEsMutationService } from './splunkEsMutationService.ts';
import { SplunkEsNotableService } from './splunkEsNotableService.ts';
import { SplunkEsRepository } from './splunkEsRepository.ts';
import { SplunkEsRestClient } from './splunkEsRestClient.ts';
import { SplunkEsReviewStatusService } from './splunkEsReviewStatusService.ts';
import {
  summarizeSplunkEsNetworkPolicy,
  type SplunkEsNetworkPolicySummary,
  type SplunkEsTrustedNetworkPolicy,
} from './splunkEsSecurity.ts';
import {
  SplunkEsError,
  type CreateSplunkEsIntegrationInput,
  type RotateSplunkEsCredentialInput,
  type SplunkEsAdminStatusSummary,
  type SplunkEsCapabilityReport,
  type SplunkEsConnectionTestResult,
  type SplunkEsFindingDetailResponse,
  type SplunkEsFindingListQuery,
  type SplunkEsFindingListResponse,
  type SplunkEsFindingMutationInput,
  type SplunkEsIntegrationRecord,
  type SplunkEsIntegrationsOverview,
  type SplunkEsInvestigationDetailResponse,
  type SplunkEsInvestigationListQuery,
  type SplunkEsInvestigationListResponse,
  type SplunkEsInvestigationMutationDetailResponse,
  type SplunkEsInvestigationMutationInput,
  type SplunkEsInvestigationNotesQuery,
  type SplunkEsInvestigationNotesResponse,
  type SplunkEsMutationExecutionResult,
  type SplunkEsMutationListQuery,
  type SplunkEsMutationListResponse,
  type SplunkEsMutationRecord,
  type SplunkEsNotableDetailResponse,
  type SplunkEsNotableListQuery,
  type SplunkEsNotableListResponse,
  type SplunkEsNotableMutationInput,
  type SplunkEsReviewStatusListResponse,
  type UpdateSplunkEsIntegrationInput,
} from './types.ts';

const STAGE_E3D5C_BOUNDARY_NOTE =
  'Stage E3-D5C provides Splunk ES configuration, encrypted credentials, read-only connectivity/capability discovery, read-only retrieval of ES 7.x Notables/Review Statuses and ES 8.x Mission Control Findings/Investigations/Investigation Notes, and strictly controlled, idempotent, single-entity triage mutations for ES 7.x Notables and ES 8.x Mission Control Findings. Stage E3-D5C ES 8.x Mission Control Investigation triage update architecture, independent Investigation RBAC permissions, and append-only mutation event ledger are implemented and remain DEFERRED and DISABLED in production pending live Splunk ES 8.x tenant validation and explicit Product Owner authorization. Investigation creation/deletion, note creation/editing/deletion, attachments, ES 7.x legacy investigation mutations, RBA, Correlation Search deployment, and bulk mutations remain strictly out of scope.';

const DEFAULT_TEST_RATE_LIMIT_MAX = 6;
const DEFAULT_TEST_RATE_LIMIT_WINDOW_MS = 60_000;
const DEFAULT_ROTATE_RATE_LIMIT_MAX = 5;
const DEFAULT_ROTATE_RATE_LIMIT_WINDOW_MS = 60_000;
const DEFAULT_OPERATIONAL_READ_RATE_LIMIT_MAX = 30;
const DEFAULT_OPERATIONAL_READ_RATE_LIMIT_WINDOW_MS = 60_000;
const DEFAULT_MUTATION_RATE_LIMIT_MAX = 10;
const DEFAULT_MUTATION_RATE_LIMIT_WINDOW_MS = 60_000;

export interface SplunkEsIntegrationServiceOptions {
  readonly db: OperationalDatabase;
  readonly vault: ProviderSecretVault;
  readonly auditLog: AuditLogService;
  readonly envProvider?: () => Record<string, string | undefined>;
  readonly networkPolicy?: SplunkEsTrustedNetworkPolicy;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  readonly defaultTimeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly maxConcurrentPerIntegration?: number;
  readonly testRateLimitMax?: number;
  readonly testRateLimitWindowMs?: number;
  readonly rotateRateLimitMax?: number;
  readonly rotateRateLimitWindowMs?: number;
  readonly operationalReadRateLimitMax?: number;
  readonly operationalReadRateLimitWindowMs?: number;
  readonly mutationRateLimitMax?: number;
  readonly mutationRateLimitWindowMs?: number;
  readonly notablePollIntervalMs?: number;
  readonly notableMaxPollAttempts?: number;
  readonly notableTotalJobTimeoutMs?: number;
  /**
   * Fail-closed deferred-write gate for Stage E3-D5C ES 8.x investigation triage updates.
   * Defaults to `false` (disabled in production pending live ES 8.x tenant validation).
   */
  readonly allowDeferredInvestigationWriteForTesting?: boolean;
}

class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();
  private readonly maxRequests: number;
  private readonly windowMs: number;

  constructor(maxRequests: number, windowMs: number) {
    this.maxRequests = Math.max(1, maxRequests);
    this.windowMs = Math.max(1_000, windowMs);
  }

  consume(key: string, nowMs = Date.now()): { allowed: true } | { allowed: false; retryAfterSeconds: number } {
    const cutoff = nowMs - this.windowMs;
    const recent = (this.buckets.get(key) ?? []).filter((ts) => ts > cutoff);
    if (recent.length >= this.maxRequests) {
      const oldest = recent[0];
      const retryAfterMs = Math.max(1_000, oldest + this.windowMs - nowMs);
      this.buckets.set(key, recent);
      return {
        allowed: false,
        retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
      };
    }
    recent.push(nowMs);
    this.buckets.set(key, recent);
    return { allowed: true };
  }
}

/**
 * Stage E3-C Enterprise Splunk ES Integration Management Service.
 *
 * Responsibilities:
 * - Isolated ES integration CRUD backed by Migration v10 `splunk_es_integrations`.
 * - Separate AES-256-GCM credential lifecycle & rate-limited rotation.
 * - Rate-limited, read-only connection test and evidence-based version/deployment/capability discovery.
 * - Secret-free structured governance audit logging for all lifecycle and discovery events.
 */
export class SplunkEsIntegrationService {
  readonly repository: SplunkEsRepository;
  readonly restClient: SplunkEsRestClient;
  readonly connectionTester: SplunkEsConnectionTestService;
  readonly notableService: SplunkEsNotableService;
  readonly reviewStatusService: SplunkEsReviewStatusService;
  readonly findingService: SplunkEsFindingService;
  readonly investigationService: SplunkEsInvestigationService;
  readonly investigationNotesService: SplunkEsInvestigationNotesService;
  readonly mutationLedger: SplunkEsMutationLedger;
  readonly mutationService: SplunkEsMutationService;
  readonly investigationMutationService: SplunkEsInvestigationMutationService;
  private readonly vault: ProviderSecretVault;
  private readonly auditLog: AuditLogService;
  private readonly testRateLimiter: SlidingWindowRateLimiter;
  private readonly rotateRateLimiter: SlidingWindowRateLimiter;
  private readonly operationalReadRateLimiter: SlidingWindowRateLimiter;
  private readonly mutationRateLimiter: SlidingWindowRateLimiter;

  constructor(options: SplunkEsIntegrationServiceOptions) {
    this.vault = options.vault;
    this.auditLog = options.auditLog;
    this.repository = new SplunkEsRepository({
      db: options.db,
      vault: options.vault,
      envProvider: options.envProvider,
      networkPolicy: options.networkPolicy,
    });
    this.restClient = new SplunkEsRestClient({
      credentialResolver: this.repository,
      envProvider: options.envProvider,
      networkPolicy: options.networkPolicy,
      dnsResolver: options.dnsResolver,
      transport: options.transport,
      defaultTimeoutMs: options.defaultTimeoutMs,
      maxResponseBytes: options.maxResponseBytes,
      maxConcurrentPerIntegration: options.maxConcurrentPerIntegration,
    });
    this.connectionTester = new SplunkEsConnectionTestService({
      repository: this.repository,
      restClient: this.restClient,
    });
    this.notableService = new SplunkEsNotableService({
      repository: this.repository,
      restClient: this.restClient,
      pollIntervalMs: options.notablePollIntervalMs,
      maxPollAttempts: options.notableMaxPollAttempts,
      totalJobTimeoutMs: options.notableTotalJobTimeoutMs,
    });
    this.reviewStatusService = new SplunkEsReviewStatusService({
      repository: this.repository,
      restClient: this.restClient,
    });
    this.findingService = new SplunkEsFindingService({
      repository: this.repository,
      restClient: this.restClient,
    });
    this.investigationService = new SplunkEsInvestigationService({
      repository: this.repository,
      restClient: this.restClient,
    });
    this.investigationNotesService = new SplunkEsInvestigationNotesService({
      repository: this.repository,
      restClient: this.restClient,
    });
    this.mutationLedger = new SplunkEsMutationLedger(options.db);
    this.mutationService = new SplunkEsMutationService({
      repository: this.repository,
      restClient: this.restClient,
      ledger: this.mutationLedger,
      notableService: this.notableService,
      reviewStatusService: this.reviewStatusService,
      findingService: this.findingService,
      auditLog: options.auditLog,
    });
    this.investigationMutationService = new SplunkEsInvestigationMutationService({
      repository: this.repository,
      restClient: this.restClient,
      ledger: this.mutationLedger,
      investigationService: this.investigationService,
      auditLog: options.auditLog,
      allowDeferredWriteForTesting:
        options.allowDeferredInvestigationWriteForTesting === true,
    });
    this.testRateLimiter = new SlidingWindowRateLimiter(
      options.testRateLimitMax ?? DEFAULT_TEST_RATE_LIMIT_MAX,
      options.testRateLimitWindowMs ?? DEFAULT_TEST_RATE_LIMIT_WINDOW_MS
    );
    this.rotateRateLimiter = new SlidingWindowRateLimiter(
      options.rotateRateLimitMax ?? DEFAULT_ROTATE_RATE_LIMIT_MAX,
      options.rotateRateLimitWindowMs ?? DEFAULT_ROTATE_RATE_LIMIT_WINDOW_MS
    );
    this.operationalReadRateLimiter = new SlidingWindowRateLimiter(
      options.operationalReadRateLimitMax ?? DEFAULT_OPERATIONAL_READ_RATE_LIMIT_MAX,
      options.operationalReadRateLimitWindowMs ??
        DEFAULT_OPERATIONAL_READ_RATE_LIMIT_WINDOW_MS
    );
    this.mutationRateLimiter = new SlidingWindowRateLimiter(
      options.mutationRateLimitMax ?? DEFAULT_MUTATION_RATE_LIMIT_MAX,
      options.mutationRateLimitWindowMs ?? DEFAULT_MUTATION_RATE_LIMIT_WINDOW_MS
    );
  }

  private recordAudit(params: {
    readonly actorId: string | null;
    readonly action: string;
    readonly integrationId: string;
    readonly outcome: 'success' | 'failure' | 'denied';
    readonly correlationId?: string | null;
    readonly metadata: Record<string, unknown>;
  }): void {
    this.auditLog.record({
      actorId: params.actorId,
      action: params.action,
      targetResource: `splunk_es_integration:${params.integrationId}`,
      outcome: params.outcome,
      correlationId: params.correlationId ?? null,
      metadata: scrubSplunkSecretsInObject(params.metadata) as Record<
        string,
        unknown
      >,
    });
  }

  getNetworkPolicySummary(): SplunkEsNetworkPolicySummary {
    try {
      return summarizeSplunkEsNetworkPolicy(
        this.repository.getTrustedNetworkPolicy()
      );
    } catch {
      return {
        tlsVerificationRequired: true,
        redirectsAllowed: false,
        allowedPublicHosts: [],
        allowedInternalHosts: [],
        allowedPrivateIpv4Cidrs: [],
        allowedPorts: [8089, 443],
        privateDestinationsEnabled: false,
        customCaConfigured: false,
        customCaCertificateCount: 0,
        customCaFingerprintSha256: null,
      };
    }
  }

  getOverview(): SplunkEsIntegrationsOverview {
    return {
      integrations: this.repository.list(),
      vault: this.vault.getStatus(),
      networkPolicy: this.getNetworkPolicySummary(),
      compatibilityMatrix: SPLUNK_ES_COMPATIBILITY_MATRIX,
      stageBoundaryNote: STAGE_E3D5C_BOUNDARY_NOTE,
    };
  }

  listIntegrations(): SplunkEsIntegrationRecord[] {
    return this.repository.list();
  }

  getIntegration(id: string): SplunkEsIntegrationRecord {
    const record = this.repository.getById(id);
    if (!record) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${id}" was not found.`,
        { category: 'not_found' }
      );
    }
    return record;
  }

  getCapabilityReport(id: string): SplunkEsCapabilityReport {
    const record = this.getIntegration(id);
    return {
      integrationId: record.id,
      integrationName: record.name,
      enabled: record.enabled,
      connectionStatus: record.connectionStatus,
      configuredDeploymentType: record.deploymentType,
      detectedDeploymentType: record.detectedDeploymentType,
      configuredVersionFamily: record.configuredVersionFamily,
      detectedVersionFamily: record.detectedVersionFamily,
      detectedProduct: record.detectedProduct,
      detectedSplunkVersion: record.detectedSplunkVersion,
      detectedEsVersion: record.detectedVersion,
      detectionConfidence: record.detectionConfidence,
      detectedAdapter: record.detectedAdapter,
      customCaEnabled: record.customCaEnabled,
      lastConnectionTestAt: record.lastConnectionTestAt,
      lastSuccessfulConnectionAt: record.lastSuccessfulConnectionAt,
      lastErrorCode: record.lastErrorCode,
      lastErrorMessage: record.lastErrorMessage,
      capabilities: record.detectedCapabilities,
      detectionEvidence: record.detectionEvidence,
    };
  }

  createIntegration(
    input: CreateSplunkEsIntegrationInput,
    actorId: string | null = null,
    correlationId: string | null = null
  ): SplunkEsIntegrationRecord {
    const record = this.repository.create(input, actorId);
    this.recordAudit({
      actorId,
      action: 'splunk_es_integration.created',
      integrationId: record.id,
      outcome: 'success',
      correlationId,
      metadata: {
        integrationId: record.id,
        name: record.name,
        enabled: record.enabled,
        endpointHost: record.endpointHost,
        endpointPort: record.endpointPort,
        destinationScope: record.destinationScope,
        configuredDeploymentType: record.deploymentType,
        configuredVersionFamily: record.configuredVersionFamily,
        authenticationType: record.authenticationType,
        customCaEnabled: record.customCaEnabled,
        credentialMaskedHint: record.credentialMaskedHint,
        credentialKeyFingerprint: record.credentialKeyFingerprint,
      },
    });
    return record;
  }

  updateIntegration(
    id: string,
    input: UpdateSplunkEsIntegrationInput,
    actorId: string | null = null,
    correlationId: string | null = null
  ): SplunkEsIntegrationRecord {
    const previous = this.getIntegration(id);
    const hasInlineRotation =
      typeof input?.credentialToken === 'string' &&
      input.credentialToken.trim().length > 0;

    if (hasInlineRotation) {
      const rateCheck = this.rotateRateLimiter.consume(
        `rotate:${previous.id}:${actorId ?? 'system'}`
      );
      if (!rateCheck.allowed) {
        this.recordAudit({
          actorId,
          action: 'splunk_es_integration.credential_rotated',
          integrationId: previous.id,
          outcome: 'denied',
          correlationId,
          metadata: {
            integrationId: previous.id,
            reason: 'rate_limited',
            retryAfterSeconds: rateCheck.retryAfterSeconds,
          },
        });
        throw new SplunkEsError(
          'SPLUNK_ES_CREDENTIAL_ROTATION_RATE_LIMITED',
          429,
          `Credential rotation rate limit exceeded for Splunk ES integration "${previous.id}". Retry in ${rateCheck.retryAfterSeconds}s.`,
          {
            category: 'rate_limited',
            retryAfterSeconds: rateCheck.retryAfterSeconds,
          }
        );
      }
    }

    const { record, credentialRotated, endpointChanged, enabledChanged } =
      this.repository.update(id, input, actorId);

    this.recordAudit({
      actorId,
      action: 'splunk_es_integration.updated',
      integrationId: record.id,
      outcome: 'success',
      correlationId,
      metadata: {
        integrationId: record.id,
        name: record.name,
        enabled: record.enabled,
        endpointHost: record.endpointHost,
        endpointPort: record.endpointPort,
        destinationScope: record.destinationScope,
        configuredDeploymentType: record.deploymentType,
        configuredVersionFamily: record.configuredVersionFamily,
        authenticationType: record.authenticationType,
        customCaEnabled: record.customCaEnabled,
        endpointChanged,
        credentialRotated,
      },
    });

    if (credentialRotated) {
      this.recordAudit({
        actorId,
        action: 'splunk_es_integration.credential_rotated',
        integrationId: record.id,
        outcome: 'success',
        correlationId,
        metadata: {
          integrationId: record.id,
          authenticationType: record.authenticationType,
          previousMaskedHint: previous.credentialMaskedHint,
          newMaskedHint: record.credentialMaskedHint,
          credentialKeyFingerprint: record.credentialKeyFingerprint,
          viaEndpoint: 'update',
        },
      });
    }

    if (enabledChanged) {
      this.recordAudit({
        actorId,
        action: record.enabled
          ? 'splunk_es_integration.enabled'
          : 'splunk_es_integration.disabled',
        integrationId: record.id,
        outcome: 'success',
        correlationId,
        metadata: {
          integrationId: record.id,
          enabled: record.enabled,
        },
      });
    }

    return record;
  }

  rotateCredential(
    id: string,
    input: RotateSplunkEsCredentialInput,
    actorId: string | null = null,
    correlationId: string | null = null
  ): SplunkEsIntegrationRecord {
    const existing = this.getIntegration(id);
    const rateCheck = this.rotateRateLimiter.consume(
      `rotate:${existing.id}:${actorId ?? 'system'}`
    );
    if (!rateCheck.allowed) {
      this.recordAudit({
        actorId,
        action: 'splunk_es_integration.credential_rotated',
        integrationId: existing.id,
        outcome: 'denied',
        correlationId,
        metadata: {
          integrationId: existing.id,
          reason: 'rate_limited',
          retryAfterSeconds: rateCheck.retryAfterSeconds,
        },
      });
      throw new SplunkEsError(
        'SPLUNK_ES_CREDENTIAL_ROTATION_RATE_LIMITED',
        429,
        `Credential rotation rate limit exceeded for Splunk ES integration "${existing.id}". Retry in ${rateCheck.retryAfterSeconds}s.`,
        {
          category: 'rate_limited',
          retryAfterSeconds: rateCheck.retryAfterSeconds,
        }
      );
    }

    const { record, previousMaskedHint, previousKeyFingerprint } =
      this.repository.rotateCredential(id, input, actorId);

    this.recordAudit({
      actorId,
      action: 'splunk_es_integration.credential_rotated',
      integrationId: record.id,
      outcome: 'success',
      correlationId,
      metadata: {
        integrationId: record.id,
        authenticationType: record.authenticationType,
        previousMaskedHint,
        newMaskedHint: record.credentialMaskedHint,
        previousKeyFingerprint,
        newKeyFingerprint: record.credentialKeyFingerprint,
        credentialUpdatedAt: record.credentialUpdatedAt,
      },
    });

    return record;
  }

  setEnabled(
    id: string,
    enabled: boolean,
    actorId: string | null = null,
    correlationId: string | null = null
  ): SplunkEsIntegrationRecord {
    const record = this.repository.setEnabled(id, enabled, actorId);
    this.recordAudit({
      actorId,
      action: enabled
        ? 'splunk_es_integration.enabled'
        : 'splunk_es_integration.disabled',
      integrationId: record.id,
      outcome: 'success',
      correlationId,
      metadata: {
        integrationId: record.id,
        name: record.name,
        enabled: record.enabled,
      },
    });
    return record;
  }

  deleteIntegration(
    id: string,
    actorId: string | null = null,
    correlationId: string | null = null
  ): SplunkEsIntegrationRecord {
    const deleted = this.repository.delete(id);
    this.recordAudit({
      actorId,
      action: 'splunk_es_integration.deleted',
      integrationId: deleted.id,
      outcome: 'success',
      correlationId,
      metadata: {
        integrationId: deleted.id,
        name: deleted.name,
        endpointHost: deleted.endpointHost,
        endpointPort: deleted.endpointPort,
      },
    });
    return deleted;
  }

  async testConnection(
    id: string,
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsConnectionTestResult> {
    const existing = this.getIntegration(id);
    const rateCheck = this.testRateLimiter.consume(
      `test:${existing.id}:${actorId ?? 'system'}`
    );
    if (!rateCheck.allowed) {
      this.recordAudit({
        actorId,
        action: 'splunk_es_integration.connection_test.failed',
        integrationId: existing.id,
        outcome: 'denied',
        correlationId,
        metadata: {
          integrationId: existing.id,
          reason: 'rate_limited',
          retryAfterSeconds: rateCheck.retryAfterSeconds,
        },
      });
      throw new SplunkEsError(
        'SPLUNK_ES_TEST_RATE_LIMITED',
        429,
        `Connection test rate limit exceeded for Splunk ES integration "${existing.id}". Retry in ${rateCheck.retryAfterSeconds}s.`,
        {
          category: 'rate_limited',
          retryAfterSeconds: rateCheck.retryAfterSeconds,
        }
      );
    }

    this.recordAudit({
      actorId,
      action: 'splunk_es_integration.connection_test.initiated',
      integrationId: existing.id,
      outcome: 'success',
      correlationId,
      metadata: {
        integrationId: existing.id,
        name: existing.name,
        endpointHost: existing.endpointHost,
        endpointPort: existing.endpointPort,
        customCaEnabled: existing.customCaEnabled,
      },
    });

    const result = await this.connectionTester.runConnectionTest(
      existing.id,
      options
    );

    const succeeded =
      result.outcome === 'connected' || result.outcome === 'partially_detected';

    this.recordAudit({
      actorId,
      action: succeeded
        ? 'splunk_es_integration.connection_test.succeeded'
        : 'splunk_es_integration.connection_test.failed',
      integrationId: existing.id,
      outcome: succeeded ? 'success' : 'failure',
      correlationId,
      metadata: {
        integrationId: existing.id,
        outcome: result.outcome,
        adapter: result.adapter,
        cloudRestrictionsApplied: result.cloudRestrictionsApplied,
        detectedSplunkVersion: result.versionDetection.detectedSplunkVersion,
        detectedEsVersion: result.versionDetection.detectedEsVersion,
        detectedVersionFamily: result.versionDetection.versionFamily,
        detectedDeploymentType:
          result.deploymentDetection.detectedDeploymentType,
        latencyMs: result.latencyMs,
        errorCode: result.errorCode,
        errorMessage: result.errorMessage,
      },
    });

    const capabilityStatusCounts: Record<string, number> = {};
    for (const cap of result.capabilities) {
      capabilityStatusCounts[cap.status] =
        (capabilityStatusCounts[cap.status] ?? 0) + 1;
    }

    this.recordAudit({
      actorId,
      action: 'splunk_es_integration.capability_detection.completed',
      integrationId: existing.id,
      outcome: succeeded ? 'success' : 'failure',
      correlationId,
      metadata: {
        integrationId: existing.id,
        adapter: result.adapter,
        detectedVersionFamily: result.versionDetection.versionFamily,
        detectedDeploymentType:
          result.deploymentDetection.detectedDeploymentType,
        detectionConfidence: result.versionDetection.detectionConfidence,
        capabilityStatusCounts,
      },
    });

    return result;
  }

  // ==========================================================================
  // Stage E3-D2 — Audited Read-Only Operational Retrieval (ES 7.x & ES 8.x)
  // ==========================================================================

  private consumeOperationalReadBudget(
    integrationId: string,
    action: string,
    actorId: string | null,
    correlationId: string | null
  ): void {
    const rateCheck = this.operationalReadRateLimiter.consume(
      `read:${integrationId}:${actorId ?? 'system'}`
    );
    if (!rateCheck.allowed) {
      this.recordAudit({
        actorId,
        action,
        integrationId,
        outcome: 'denied',
        correlationId,
        metadata: {
          integrationId,
          reason: 'rate_limited',
          retryAfterSeconds: rateCheck.retryAfterSeconds,
        },
      });
      throw new SplunkEsError(
        'SPLUNK_ES_READ_RATE_LIMITED',
        429,
        `Operational read rate limit exceeded for Splunk ES integration "${integrationId}". Retry in ${rateCheck.retryAfterSeconds}s.`,
        {
          category: 'rate_limited',
          retryAfterSeconds: rateCheck.retryAfterSeconds,
        }
      );
    }
  }

  private async runAuditedOperationalRead<TResult>(params: {
    readonly integrationId: string;
    readonly action: string;
    readonly actorId: string | null;
    readonly correlationId: string | null;
    readonly requestSummary: Record<string, unknown>;
    readonly execute: () => Promise<TResult>;
    readonly summarizeResult: (result: TResult) => Record<string, unknown>;
  }): Promise<TResult> {
    this.consumeOperationalReadBudget(
      params.integrationId,
      params.action,
      params.actorId,
      params.correlationId
    );

    try {
      const result = await params.execute();
      this.recordAudit({
        actorId: params.actorId,
        action: params.action,
        integrationId: params.integrationId,
        outcome: 'success',
        correlationId: params.correlationId,
        metadata: {
          integrationId: params.integrationId,
          readOnly: true,
          ...params.requestSummary,
          ...params.summarizeResult(result),
        },
      });
      return result;
    } catch (err) {
      const errorCode =
        err instanceof SplunkEsError
          ? err.code
          : err instanceof Error
            ? err.name
            : 'SPLUNK_ES_READ_FAILED';
      const outcome =
        err instanceof SplunkEsError &&
        (err.statusCode === 403 || err.statusCode === 409)
          ? 'denied'
          : 'failure';

      this.recordAudit({
        actorId: params.actorId,
        action: params.action,
        integrationId: params.integrationId,
        outcome,
        correlationId: params.correlationId,
        metadata: {
          integrationId: params.integrationId,
          readOnly: true,
          ...params.requestSummary,
          errorCode,
        },
      });
      throw err;
    }
  }

  async listNotables(
    id: string,
    query: SplunkEsNotableListQuery = {},
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsNotableListResponse> {
    return this.runAuditedOperationalRead({
      integrationId: id,
      action: 'splunk_es.notables.queried',
      actorId,
      correlationId,
      requestSummary: {
        earliest: query.earliest ?? '-24h',
        latest: query.latest ?? 'now',
        count: query.count ?? 25,
        offset: query.offset ?? 0,
      },
      execute: () => this.notableService.listNotables(id, query, options),
      summarizeResult: (res) => ({
        adapter: res.meta.adapter,
        versionFamily: res.meta.versionFamily,
        deploymentType: res.meta.deploymentType,
        returnedCount: res.pagination.returned,
        latencyMs: res.meta.latencyMs,
      }),
    });
  }

  async getNotableDetail(
    id: string,
    notableId: string,
    query: { readonly earliest?: string; readonly latest?: string } = {},
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsNotableDetailResponse> {
    return this.runAuditedOperationalRead({
      integrationId: id,
      action: 'splunk_es.notable.detail_viewed',
      actorId,
      correlationId,
      requestSummary: {
        notableId: String(notableId || '').slice(0, 160),
      },
      execute: () =>
        this.notableService.getNotableDetail(id, notableId, query, options),
      summarizeResult: (res) => ({
        adapter: res.meta.adapter,
        versionFamily: res.meta.versionFamily,
        deploymentType: res.meta.deploymentType,
        notableId: res.notable.notableId,
        latencyMs: res.meta.latencyMs,
      }),
    });
  }

  async listReviewStatuses(
    id: string,
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsReviewStatusListResponse> {
    return this.runAuditedOperationalRead({
      integrationId: id,
      action: 'splunk_es.review_statuses.queried',
      actorId,
      correlationId,
      requestSummary: {},
      execute: () => this.reviewStatusService.listReviewStatuses(id, options),
      summarizeResult: (res) => ({
        adapter: res.meta.adapter,
        versionFamily: res.meta.versionFamily,
        deploymentType: res.meta.deploymentType,
        returnedCount: res.total,
        latencyMs: res.meta.latencyMs,
      }),
    });
  }

  async listFindings(
    id: string,
    query: SplunkEsFindingListQuery = {},
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsFindingListResponse> {
    return this.runAuditedOperationalRead({
      integrationId: id,
      action: 'splunk_es.findings.queried',
      actorId,
      correlationId,
      requestSummary: {
        earliest: query.earliest ?? '-24h',
        latest: query.latest ?? 'now',
        count: query.count ?? 25,
        offset: query.offset ?? 0,
      },
      execute: () => this.findingService.listFindings(id, query, options),
      summarizeResult: (res) => ({
        adapter: res.meta.adapter,
        versionFamily: res.meta.versionFamily,
        deploymentType: res.meta.deploymentType,
        returnedCount: res.pagination.returned,
        latencyMs: res.meta.latencyMs,
      }),
    });
  }

  async getFindingDetail(
    id: string,
    findingId: string,
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsFindingDetailResponse> {
    return this.runAuditedOperationalRead({
      integrationId: id,
      action: 'splunk_es.finding.detail_viewed',
      actorId,
      correlationId,
      requestSummary: {
        findingId: String(findingId || '').slice(0, 160),
      },
      execute: () => this.findingService.getFindingDetail(id, findingId, options),
      summarizeResult: (res) => ({
        adapter: res.meta.adapter,
        versionFamily: res.meta.versionFamily,
        deploymentType: res.meta.deploymentType,
        findingId: res.finding.findingId,
        latencyMs: res.meta.latencyMs,
      }),
    });
  }

  async listInvestigations(
    id: string,
    query: SplunkEsInvestigationListQuery = {},
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsInvestigationListResponse> {
    return this.runAuditedOperationalRead({
      integrationId: id,
      action: 'splunk_es.investigations.queried',
      actorId,
      correlationId,
      requestSummary: {
        earliest: query.earliest ?? '-24h',
        latest: query.latest ?? 'now',
        count: query.count ?? 25,
        offset: query.offset ?? 0,
      },
      execute: () => this.investigationService.listInvestigations(id, query, options),
      summarizeResult: (res) => ({
        adapter: res.meta.adapter,
        versionFamily: res.meta.versionFamily,
        deploymentType: res.meta.deploymentType,
        returnedCount: res.pagination.returned,
        latencyMs: res.meta.latencyMs,
      }),
    });
  }

  async getInvestigationDetail(
    id: string,
    investigationId: string,
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsInvestigationDetailResponse> {
    return this.runAuditedOperationalRead({
      integrationId: id,
      action: 'splunk_es.investigation.detail_viewed',
      actorId,
      correlationId,
      requestSummary: {
        investigationId: String(investigationId || '').slice(0, 128),
      },
      execute: () =>
        this.investigationService.getInvestigationDetail(id, investigationId, options),
      summarizeResult: (res) => ({
        adapter: res.meta.adapter,
        versionFamily: res.meta.versionFamily,
        deploymentType: res.meta.deploymentType,
        investigationId: res.investigation.investigationId,
        latencyMs: res.meta.latencyMs,
      }),
    });
  }

  /**
   * Stage E3-D5B Read-Only ES 8.x Investigation Notes Retrieval.
   * Audit invariant: logs access metadata (investigationId, counts, adapter, latency) ONLY;
   * NEVER logs raw note bodies, titles, authors, or remote payloads.
   */
  async listInvestigationNotes(
    id: string,
    investigationId: string,
    query: SplunkEsInvestigationNotesQuery = {},
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsInvestigationNotesResponse> {
    return this.runAuditedOperationalRead({
      integrationId: id,
      action: 'splunk_es.investigation_notes.queried',
      actorId,
      correlationId,
      requestSummary: {
        investigationId: String(investigationId || '').slice(0, 128),
        count: query.count ?? 25,
        offset: query.offset ?? 0,
      },
      execute: () =>
        this.investigationNotesService.listInvestigationNotes(
          id,
          investigationId,
          query,
          options
        ),
      summarizeResult: (res) => ({
        adapter: res.meta.adapter,
        versionFamily: res.meta.versionFamily,
        deploymentType: res.meta.deploymentType,
        investigationId: res.investigationId,
        returnedCount: res.pagination.returned,
        totalCount: res.pagination.total,
        latencyMs: res.meta.latencyMs,
      }),
    });
  }

  // ==========================================================================
  // Stage E3-D3 — Controlled Single Notable & Mission Control Finding Mutations
  // ==========================================================================

  private consumeMutationBudget(
    integrationId: string,
    targetType: 'notable' | 'finding' | 'investigation',
    targetId: string,
    actorId: string | null,
    correlationId: string | null
  ): void {
    const rateCheck = this.mutationRateLimiter.consume(
      `mutation:${integrationId}:${actorId ?? 'system'}`
    );
    if (!rateCheck.allowed) {
      this.recordAudit({
        actorId,
        action: 'splunk_es.mutation.rejected',
        integrationId,
        outcome: 'denied',
        correlationId,
        metadata: {
          integrationId,
          targetType,
          targetId: String(targetId || '').slice(0, 160),
          reason: 'rate_limited',
          retryAfterSeconds: rateCheck.retryAfterSeconds,
        },
      });
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_RATE_LIMITED',
        429,
        `Splunk ES mutation rate limit exceeded for integration "${integrationId}". Retry in ${rateCheck.retryAfterSeconds}s.`,
        {
          category: 'rate_limited',
          retryAfterSeconds: rateCheck.retryAfterSeconds,
        }
      );
    }
  }

  async mutateNotable(
    id: string,
    notableId: string,
    input: SplunkEsNotableMutationInput,
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsMutationExecutionResult> {
    this.consumeMutationBudget(id, 'notable', notableId, actorId, correlationId);
    return this.mutationService.mutateNotable(
      id,
      notableId,
      input,
      actorId,
      correlationId,
      options
    );
  }

  async mutateFinding(
    id: string,
    findingId: string,
    input: SplunkEsFindingMutationInput,
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsMutationExecutionResult> {
    this.consumeMutationBudget(id, 'finding', findingId, actorId, correlationId);
    return this.mutationService.mutateFinding(
      id,
      findingId,
      input,
      actorId,
      correlationId,
      options
    );
  }

  getMutation(id: string, mutationId: string): SplunkEsMutationRecord {
    return this.mutationService.getMutation(id, mutationId);
  }

  listMutations(
    id: string,
    query: SplunkEsMutationListQuery = {}
  ): SplunkEsMutationListResponse {
    return this.mutationService.listMutations(id, query);
  }

  // ==========================================================================
  // Stage E3-D5C — Controlled ES 8.x Investigation Triage Mutations (Deferred)
  // ==========================================================================

  async mutateInvestigation(
    id: string,
    investigationId: string,
    input: SplunkEsInvestigationMutationInput,
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsMutationExecutionResult> {
    this.consumeMutationBudget(
      id,
      'investigation',
      investigationId,
      actorId,
      correlationId
    );
    return this.investigationMutationService.mutateInvestigation(
      id,
      investigationId,
      input,
      actorId,
      correlationId,
      options
    );
  }

  async reconcileInvestigationMutation(
    id: string,
    investigationId: string,
    mutationId: string,
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsMutationExecutionResult> {
    this.consumeOperationalReadBudget(
      id,
      'splunk_es.investigation.mutation.reconcile',
      actorId,
      correlationId
    );
    return this.investigationMutationService.reconcileInvestigationMutation(
      id,
      investigationId,
      mutationId,
      actorId,
      correlationId,
      options
    );
  }

  listInvestigationMutations(
    id: string,
    investigationId: string,
    query: Omit<SplunkEsMutationListQuery, 'targetType' | 'targetId'> = {}
  ): SplunkEsMutationListResponse {
    return this.investigationMutationService.listInvestigationMutations(
      id,
      investigationId,
      query
    );
  }

  getInvestigationMutationDetail(
    id: string,
    investigationId: string,
    mutationId: string
  ): SplunkEsInvestigationMutationDetailResponse {
    return this.investigationMutationService.getInvestigationMutationDetail(
      id,
      investigationId,
      mutationId
    );
  }

  getAdminStatusSummary(): SplunkEsAdminStatusSummary {
    const all = this.repository.list();
    if (all.length === 0) {
      return {
        totalCount: 0,
        enabledCount: 0,
        connectedCount: 0,
        failingCount: 0,
        status: 'not_configured',
      };
    }
    const enabled = all.filter((i) => i.enabled);
    const connected = enabled.filter(
      (i) =>
        i.connectionStatus === 'connected' ||
        i.connectionStatus === 'partially_detected'
    );
    const failing = enabled.filter(
      (i) =>
        i.connectionStatus !== 'untested' &&
        i.connectionStatus !== 'connected' &&
        i.connectionStatus !== 'partially_detected'
    );

    let status: SplunkEsAdminStatusSummary['status'] = 'healthy';
    if (enabled.length === 0) {
      status = 'disabled';
    } else if (failing.length > 0) {
      status = 'degraded';
    }

    return {
      totalCount: all.length,
      enabledCount: enabled.length,
      connectedCount: connected.length,
      failingCount: failing.length,
      status,
    };
  }
}
