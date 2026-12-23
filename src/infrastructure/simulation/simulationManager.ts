import { randomUUID } from 'node:crypto';
import type { OperationalDatabase } from '../../ops/database.ts';
import type { AuditLogService } from '../../ops/auditLog.ts';
import type { Finding, ScanReport, SeverityCounts } from '../../types/sovaeye.ts';
import {
  defaultScannerRegistry,
  executeAssessmentPlan,
  prepareAssessmentPlan,
  type ValidatedHttpResponse,
} from '../../scanners/index.ts';
import { redactSecretsDeep, redactSecretsInString } from '../../scanners/modules/specSafety.ts';
import { redactSecretsInObject, redactSecretString, CredentialManager } from '../credentialManager.ts';
import { InfrastructureAdapterRegistry } from '../registry.ts';
import { InfrastructureAdapterManager } from '../adapterManager.ts';
import { createHttpsRestBaselineAdapter } from '../adapters/httpsRestBaselineAdapter.ts';
import { createOfflineEvidenceAdapter } from '../adapters/offlineEvidenceAdapter.ts';
import { createWindowsHostAuditAdapter } from '../adapters/windowsHostAuditAdapter.ts';
import { createLinuxHostAuditAdapter } from '../adapters/linuxHostAuditAdapter.ts';
import { createVmwareEsxiVcenterAdapter } from '../adapters/vmwareEsxiVcenterAdapter.ts';
import { createNetworkDeviceAuditAdapter } from '../adapters/networkDeviceAuditAdapter.ts';
import { createContainerOrchestrationAdapter } from '../adapters/containerOrchestrationAdapter.ts';
import { createCloudPostureAdapter } from '../adapters/cloudPostureAdapter.ts';
import { createStorageBackupAuditAdapter } from '../adapters/storageBackupAuditAdapter.ts';
import { createIdentityInfraAdapter } from '../adapters/identityInfraAdapter.ts';
import { createSecurityProductAdapter } from '../adapters/securityProductAdapter.ts';
import { AssessmentModuleRunner } from '../modules/runner.ts';
import { createDefaultAssessmentModuleRegistry } from '../modules/catalog.ts';
import type {
  InfrastructureAdapter,
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
  InfrastructureEvidence,
  InfrastructureFinding,
  InfrastructureOperation,
} from '../types.ts';
import {
  SIMULATION_EVIDENCE_ORIGIN,
  SIMULATION_WARNING_BANNER,
  type SimulatedAdapterExecutionRecord,
  type SimulatedEnterpriseModuleSummary,
  type SimulatedOutcomeLabel,
  type SimulatedWebScannerSummary,
  type SimulationEnvironmentProfile,
  type SimulationFaultType,
  type SimulationRunDetail,
  type SimulationRunStatus,
  type SimulationRunSummary,
  type SimulationScenarioDefinition,
  type SimulationTargetSpec,
} from './types.ts';
import { getSimulationEnvironment, listSimulationEnvironments } from './environments.ts';
import { createSeededRng, getSimulationScenario, listSimulationScenarios } from './scenarios.ts';
import {
  SIMULATED_SSH_HOST_KEY_FP,
  createSimulatedHttpTransport,
  createSimulatedLdapsSocketFactory,
  createSimulatedOfflineSnapshot,
  createSimulatedSshConnector,
  createSimulationDnsResolver,
} from './protocolSimulators.ts';
import {
  deduplicateSimulationEvidence,
  stampSimulationEvidence,
  stampSimulationInfraFindings,
  stampSimulationSoVaEyeFindings,
  validateSimulationEvidenceIntegrity,
} from './evidenceValidator.ts';

export class SimulationError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'SimulationError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface ExecuteSimulationRequest {
  readonly environmentId: string;
  readonly scenarioId?: string;
  readonly seed?: number;
  readonly targetIds?: readonly string[];
  readonly actorId: string;
  readonly correlationId: string;
  readonly idempotencyKey?: string | null;
  readonly externalSignal?: AbortSignal;
}

export interface SimulationManagerOptions {
  readonly db?: OperationalDatabase;
  readonly auditLog?: AuditLogService;
  readonly maxConcurrentRuns?: number;
  readonly maxPersistedRuns?: number;
  readonly maxEvidencePerRun?: number;
}

interface ActiveSimRun {
  readonly runId: string;
  readonly controller: AbortController;
  cancelledByOperator: boolean;
}

const DEFAULT_MAX_CONCURRENT_RUNS = 3;
const DEFAULT_MAX_PERSISTED_RUNS = 50;
const DEFAULT_MAX_EVIDENCE_PER_RUN = 500;

function computeSeverityCounts(findings: readonly Finding[]): SeverityCounts {
  const counts: SeverityCounts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  for (const f of findings) {
    if (f.severity in counts) {
      counts[f.severity] += 1;
    } else {
      counts.Informational += 1;
    }
  }
  return counts;
}

function deduplicateSoVaEyeFindings(findings: readonly Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    const key =
      f.fingerprint ||
      `${f.id}|${f.scanner_name}|${f.affected_url}|${f.title}`.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  const order: Record<string, number> = {
    Critical: 0,
    High: 1,
    Medium: 2,
    Low: 3,
    Informational: 4,
  };
  return out.sort(
    (a, b) =>
      (order[a.severity] ?? 5) - (order[b.severity] ?? 5) ||
      a.id.localeCompare(b.id)
  );
}

/**
 * Instantiates the ACTUAL authoritative adapter with isolated offline
 * protocol simulators injected at the transport boundary. Never bypasses
 * validation, scope, read-only guards, normalization, or redaction.
 */
function instantiateSimulatedAdapter(params: {
  readonly target: SimulationTargetSpec;
  readonly targetIndex: number;
  readonly faultType: SimulationFaultType;
  readonly syntheticSecret: string;
  readonly onSessionCleanup?: () => void;
}): InfrastructureAdapter {
  const dnsResolver = createSimulationDnsResolver(params.faultType, params.targetIndex);
  const connectedAddress = `93.184.216.${10 + (params.targetIndex % 200)}`;
  const transport = createSimulatedHttpTransport({
    target: params.target,
    faultType: params.faultType,
    syntheticSecret: params.syntheticSecret,
    connectedAddress,
    onSessionCleanup: params.onSessionCleanup,
  });
  const sshConnector = createSimulatedSshConnector({
    target: params.target,
    faultType: params.faultType,
    syntheticSecret: params.syntheticSecret,
  });
  const ldapsSocketFactory = createSimulatedLdapsSocketFactory({
    target: params.target,
    faultType: params.faultType,
  });

  switch (params.target.adapterId) {
    case 'https_rest_baseline':
      return createHttpsRestBaselineAdapter({ dnsResolver, transport });
    case 'offline_evidence_bundle':
      return createOfflineEvidenceAdapter();
    case 'windows_host_audit':
      return createWindowsHostAuditAdapter({ dnsResolver, transport });
    case 'linux_host_audit':
      return createLinuxHostAuditAdapter({ dnsResolver, connector: sshConnector });
    case 'vmware_esxi_vcenter':
      return createVmwareEsxiVcenterAdapter({ dnsResolver, transport });
    case 'network_device_audit':
      return createNetworkDeviceAuditAdapter({ dnsResolver, transport, sshConnector });
    case 'container_orchestration_audit':
      return createContainerOrchestrationAdapter({ dnsResolver, transport });
    case 'cloud_posture_audit':
      return createCloudPostureAdapter({ dnsResolver, transport });
    case 'storage_backup_audit':
      return createStorageBackupAuditAdapter({ dnsResolver, transport });
    case 'identity_infra_audit':
      return createIdentityInfraAdapter({
        dnsResolver,
        transport,
        ldapsSocketFactory,
      });
    case 'security_product_audit':
      return createSecurityProductAdapter({ dnsResolver, transport });
    default:
      throw new SimulationError(
        'UNKNOWN_ADAPTER',
        400,
        `Simulation target references unknown adapter '${params.target.adapterId}'.`
      );
  }
}

/**
 * Isolated Enterprise Simulation & Evidence Validation Manager.
 *
 * Strictly offline by design:
 * - Zero outbound DNS, HTTP/HTTPS, SSH, WinRM, or LDAPS traffic.
 * - Executes the REAL 11 Base Infrastructure Adapters, REAL Enterprise Assessment
 *   Modules, and REAL Web/API Scanners through isolated in-process simulators.
 * - Stamps every evidence item, finding, and report with `evidence_origin: 'simulation'`
 *   and `SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE`.
 * - NEVER touches real ConnectionProfileStore or updates real adapter vendor verification.
 */
export class EnterpriseSimulationManager {
  private readonly db: OperationalDatabase | null;
  private readonly auditLog: AuditLogService | null;
  private readonly maxConcurrentRuns: number;
  private readonly maxPersistedRuns: number;
  private readonly maxEvidencePerRun: number;
  private readonly activeRuns = new Map<string, ActiveSimRun>();
  private readonly memoryRuns = new Map<string, SimulationRunDetail>();

  constructor(options: SimulationManagerOptions = {}) {
    this.db = options.db ?? null;
    this.auditLog = options.auditLog ?? null;
    this.maxConcurrentRuns = Math.max(1, options.maxConcurrentRuns ?? DEFAULT_MAX_CONCURRENT_RUNS);
    this.maxPersistedRuns = Math.max(5, options.maxPersistedRuns ?? DEFAULT_MAX_PERSISTED_RUNS);
    this.maxEvidencePerRun = Math.max(50, options.maxEvidencePerRun ?? DEFAULT_MAX_EVIDENCE_PER_RUN);
  }

  listEnvironments(): readonly SimulationEnvironmentProfile[] {
    return listSimulationEnvironments();
  }

  getEnvironment(id: string): SimulationEnvironmentProfile | undefined {
    return getSimulationEnvironment(id);
  }

  listScenarios(): readonly SimulationScenarioDefinition[] {
    return listSimulationScenarios();
  }

  getScenario(id: string): SimulationScenarioDefinition | undefined {
    return getSimulationScenario(id);
  }

  getActiveRunCount(): number {
    return this.activeRuns.size;
  }

  getActiveCount(): number {
    return this.activeRuns.size;
  }

  getMaxConcurrent(): number {
    return this.maxConcurrentRuns;
  }

  async executeSimulation(
    request: ExecuteSimulationRequest
  ): Promise<{ readonly run: SimulationRunDetail; readonly replayed: boolean }> {
    const envId = String(request.environmentId ?? '').trim();
    const env = getSimulationEnvironment(envId);
    if (!env) {
      throw new SimulationError(
        'UNKNOWN_SIMULATION_ENVIRONMENT',
        404,
        `Simulation environment '${envId}' does not exist.`
      );
    }

    const scenarioId = String(request.scenarioId ?? 'baseline_assessment').trim() || 'baseline_assessment';
    const scenario = getSimulationScenario(scenarioId);
    if (!scenario) {
      throw new SimulationError(
        'UNKNOWN_SIMULATION_SCENARIO',
        404,
        `Simulation scenario '${scenarioId}' does not exist.`
      );
    }

    const seed =
      typeof request.seed === 'number' && Number.isFinite(request.seed)
        ? Math.floor(Math.abs(request.seed)) % 1_000_000_000
        : scenario.defaultSeed;

    const cleanIdempotencyKey =
      request.idempotencyKey && request.idempotencyKey.trim().length > 0
        ? request.idempotencyKey.trim().slice(0, 128)
        : null;

    // 1. Idempotency replay from SQLite or memory
    if (cleanIdempotencyKey) {
      const existing = this.findRunByIdempotencyKey(cleanIdempotencyKey);
      if (existing) {
        return { run: existing, replayed: true };
      }
    }

    // 2. Bounded concurrency guard
    if (this.activeRuns.size >= this.maxConcurrentRuns) {
      throw new SimulationError(
        'TOO_MANY_CONCURRENT_SIMULATIONS',
        429,
        `Maximum concurrent simulation limit (${this.maxConcurrentRuns}) reached. Retry after an active simulation finishes.`
      );
    }

    // 3. Target subset selection (strictly validated against environment inventory)
    let targets = [...env.targets];
    if (Array.isArray(request.targetIds) && request.targetIds.length > 0) {
      const allowedSet = new Set(env.targets.map((t) => t.targetId));
      const requested = request.targetIds.map((id) => String(id).trim()).filter(Boolean);
      const unknown = requested.filter((id) => !allowedSet.has(id));
      if (unknown.length > 0) {
        throw new SimulationError(
          'INVALID_SIMULATION_TARGETS',
          400,
          `Unknown synthetic target ID(s) for environment '${env.id}': ${unknown.join(', ')}`
        );
      }
      const reqSet = new Set(requested);
      targets = env.targets.filter((t) => reqSet.has(t.targetId));
    }

    const runId = `sim_${randomUUID().replace(/-/g, '').slice(0, 18)}`;
    const startedMs = Date.now();
    const startedAt = new Date(startedMs).toISOString();
    const rng = createSeededRng(seed);

    const controller = new AbortController();
    const onExternalAbort = () => controller.abort();
    if (request.externalSignal) {
      if (request.externalSignal.aborted) controller.abort();
      else request.externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }

    const activeEntry: ActiveSimRun = {
      runId,
      controller,
      cancelledByOperator: false,
    };
    this.activeRuns.set(runId, activeEntry);

    const initialSummary: SimulationRunSummary = {
      runId,
      correlationId: request.correlationId,
      idempotencyKey: cleanIdempotencyKey,
      environmentId: env.id,
      environmentName: env.name,
      scenarioId: scenario.id,
      scenarioName: scenario.name,
      seed,
      status: 'running',
      actorId: request.actorId,
      warningBanner: SIMULATION_WARNING_BANNER,
      evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
      updatesRealVendorVerification: false,
      startedAt,
      completedAt: null,
      durationMs: null,
      totalTargets: targets.length,
      totalEvidence: 0,
      totalFindings: 0,
      severityCounts: { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 },
      adapterExecutions: [],
      enterpriseModuleSummaries: [],
      webScannerSummary: null,
      evidenceIntegrity: null,
      errorCode: null,
      errorMessage: null,
    };
    this.persistRun({
      ...initialSummary,
      evidence: [],
      infrastructureFindings: [],
      soVaEyeFindings: [],
      report: null,
    });

    this.auditLog?.record({
      actorId: request.actorId,
      action: 'simulation.started',
      targetResource: `simulation:${env.id}:${scenario.id}`,
      outcome: 'success',
      correlationId: request.correlationId,
      metadata: {
        runId,
        environmentId: env.id,
        scenarioId: scenario.id,
        seed,
        targetCount: targets.length,
        evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
      },
    });

    const syntheticSecrets: string[] = [];
    const intendedAssetIds = new Set<string>();
    const allEvidenceRaw: InfrastructureEvidence[] = [];
    const allInfraFindings: InfrastructureFinding[] = [];
    const allSoVaEyeFindings: Finding[] = [];
    const adapterExecutions: SimulatedAdapterExecutionRecord[] = [];
    const enterpriseModuleSummaries: SimulatedEnterpriseModuleSummary[] = [];
    let webScannerSummary: SimulatedWebScannerSummary | null = null;
    let sessionCleanupsObserved = 0;

    try {
      const executeSingleTarget = async (
        target: SimulationTargetSpec,
        idx: number
      ): Promise<{
        exec: SimulatedAdapterExecutionRecord;
        evidence: InfrastructureEvidence[];
        infraFindings: InfrastructureFinding[];
        soVaFindings: Finding[];
        assetId: string;
      }> => {
        const targetStart = Date.now();
        const syntheticSecret = `SYNTHETIC-SIM-SECRET-${seed}-${idx}-${Math.floor(rng() * 1_000_000)}`;
        syntheticSecrets.push(syntheticSecret);

        // Fresh isolated per-target registry, credential store, and adapter manager
        // (NEVER shares state with real connectionProfiles or real adapters)
        const isolatedRegistry = new InfrastructureAdapterRegistry();
        const isolatedCreds = new CredentialManager();

        const adapter = instantiateSimulatedAdapter({
          target,
          targetIndex: idx,
          faultType: scenario.faultType,
          syntheticSecret,
          onSessionCleanup: () => {
            sessionCleanupsObserved += 1;
          },
        });
        isolatedRegistry.register(adapter);

        const isolatedManager = new InfrastructureAdapterManager({
          registry: isolatedRegistry,
          credentials: isolatedCreds,
        });

        // Register ephemeral synthetic credential strictly inside the isolated CredentialManager
        let credentialRefId: string | null = null;
        if (target.credentialCategory !== 'none') {
          const ref = isolatedCreds.createReference({
            label: `Sim ${target.targetId}`,
            category: target.credentialCategory,
            storageBackend: 'ephemeral_memory',
            username: target.syntheticUsername,
            allowedPlatforms: [target.platformFamily],
            secretValue:
              target.credentialCategory === 'ssh_private_key'
                ? `${['-----BEGIN', ' OPENSSH PRIVATE KEY-----'].join('')}\n${syntheticSecret}\n${['-----END', ' OPENSSH PRIVATE KEY-----'].join('')}`
                : syntheticSecret,
          });
          credentialRefId = ref.id;
        }

        const profileId = `simprof_${target.targetId}`;
        const assetId = `asset_${profileId}`;
        const vendorForRun =
          scenario.faultType === 'unsupported_vendor_version'
            ? 'unsupported_sim_vendor_v0'
            : target.vendor;

        const profile: InfrastructureConnectionProfile = {
          id: profileId,
          displayName: `[SIM] ${target.displayName}`,
          platformFamily: target.platformFamily,
          adapterId: target.adapterId,
          targetHost: target.targetHost,
          ...(target.basePath ? { basePath: target.basePath } : {}),
          connectionMethod: target.connectionMethod,
          port: target.port,
          ...(vendorForRun ? { vendor: vendorForRun } : {}),
          ...(target.adapterConfig ? { adapterConfig: target.adapterConfig } : {}),
          credentialRefId,
          tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
          ...(target.connectionMethod === 'ssh'
            ? {
                sshHostKeyRef: {
                  algorithm: 'ssh-ed25519',
                  fingerprintSha256: SIMULATED_SSH_HOST_KEY_FP,
                  enrolledAt: startedAt,
                  strictHostKeyChecking: true,
                },
              }
            : {}),
          connectionTimeoutMs: scenario.faultType === 'connection_timeout' ? 1000 : 4000,
          allowedOperations: [
            'validate_connection',
            'collect_readonly_metadata',
            'collect_readonly_config',
            'ingest_offline_snapshot',
          ],
          authorizationScope: target.targetHost,
          status: 'unverified',
          createdAt: startedAt,
          updatedAt: startedAt,
        };

        const authExpiresAt =
          scenario.faultType === 'expired_credentials'
            ? new Date(Date.now() - 60_000).toISOString()
            : new Date(Date.now() + 60 * 60 * 1000).toISOString();

        const authTargetScope =
          scenario.faultType === 'target_scope_mismatch'
            ? 'unauthorized-other-scope.sim.sovaeye.invalid'
            : target.targetHost;

        const authorization: InfrastructureAuthorization = {
          id: `simauth_${runId}_${target.targetId}`,
          targetScope: authTargetScope,
          platformScope: [target.platformFamily],
          allowedConnectionMethods: [target.connectionMethod],
          permittedOperations: [...profile.allowedOperations],
          expiresAt: authExpiresAt,
          authorizingIdentity: request.actorId,
          operationMode: 'read_only',
          ticketOrReference: `SIM-${runId}`,
          createdAt: startedAt,
        };

        const offlineSnapshot =
          target.connectionMethod === 'offline_snapshot'
            ? createSimulatedOfflineSnapshot({
                target,
                faultType: scenario.faultType,
                syntheticSecret,
              })
            : undefined;

        const targetAbortController = new AbortController();
        const linkAbort = () => targetAbortController.abort();
        if (controller.signal.aborted) targetAbortController.abort();
        else controller.signal.addEventListener('abort', linkAbort, { once: true });

        try {
          if (scenario.faultType === 'mid_collection_cancellation' && idx >= 1) {
            targetAbortController.abort(new Error('SIMULATED_MID_COLLECTION_CANCEL'));
          }

          // Step A: Execute REAL validateConnection via InfrastructureAdapterManager
          const valResult = await isolatedManager.validateConnection({
            profile,
            authorization,
            offlineSnapshot,
            signal: targetAbortController.signal,
          });

          if (scenario.faultType === 'mid_collection_cancellation' && idx === 0) {
            targetAbortController.abort(new Error('SIMULATED_MID_COLLECTION_CANCEL'));
          }

          const collectOp: InfrastructureOperation =
            target.connectionMethod === 'offline_snapshot'
              ? 'ingest_offline_snapshot'
              : 'collect_readonly_config';

          // Step B: Execute REAL collectEvidence via InfrastructureAdapterManager
          const colResult =
            valResult.success || scenario.faultType === 'session_expiration'
              ? await isolatedManager.executeReadOnlyCollection({
                  profile,
                  authorization,
                  operation: collectOp,
                  offlineSnapshot,
                  signal: targetAbortController.signal,
                })
              : null;

          let collectedEvidence = stampSimulationEvidence(colResult?.evidence ?? [], {
            environmentId: env.id,
            scenarioId: scenario.id,
            syntheticTargetId: target.targetId,
            simulationMode: target.simulationMode,
          });

          // Deterministic duplicate-evidence fault injection to verify deduplication engine
          if (scenario.faultType === 'duplicate_evidence' && collectedEvidence.length > 0) {
            const dupSource = collectedEvidence[0];
            collectedEvidence = [
              ...collectedEvidence,
              {
                ...dupSource,
                evidenceId: `${dupSource.evidenceId}_dup`,
              },
            ];
          }

          const infraFindings = stampSimulationInfraFindings(colResult?.findings ?? []);
          const soVaFindings = stampSimulationSoVaEyeFindings(colResult?.soVaEyeFindings ?? []);

          const cancelled =
            targetAbortController.signal.aborted ||
            valResult.code === 'ABORTED' ||
            colResult?.errorCode === 'ABORTED';

          const isUnsupported =
            valResult.executionStatus === 'unsupported' ||
            valResult.code === 'UNSUPPORTED_VENDOR' ||
            colResult?.executionStatus === 'unsupported';

          const authOutcome: SimulatedOutcomeLabel = cancelled
            ? 'cancelled'
            : isUnsupported
              ? 'unsupported'
              : valResult.success
                ? 'passed'
                : valResult.failedStage === 'authentication' ||
                    valResult.code === 'AUTHENTICATION_FAILED' ||
                    valResult.code === 'AUTHORIZATION_EXPIRED' ||
                    valResult.code === 'OUT_OF_SCOPE'
                  ? 'failed'
                  : 'skipped';

          const connOutcome: SimulatedOutcomeLabel = cancelled
            ? 'cancelled'
            : isUnsupported
              ? 'unsupported'
              : valResult.success
                ? 'passed'
                : 'failed';

          const partialErrs = colResult?.partialErrors ?? [];
          const colOutcome: SimulatedOutcomeLabel = cancelled
            ? 'cancelled'
            : isUnsupported
              ? 'unsupported'
              : !colResult
                ? 'skipped'
                : colResult.status === 'failed'
                  ? 'failed'
                  : partialErrs.length > 0 || colResult.executionStatus === 'insufficient_evidence'
                    ? 'partial'
                    : 'passed';

          const limitations = Array.from(
            new Set([
              ...(valResult.limitations ?? []),
              ...(colResult?.limitations ?? []),
              `Simulated protocol boundary (${target.simulationMode}); evidence_origin: simulation.`,
            ])
          );

          const errorCode = cancelled
            ? 'ABORTED'
            : colResult?.errorCode ??
              (!valResult.success ? valResult.code : null) ??
              (partialErrs.length > 0 ? partialErrs[0].code : null);

          const errorMessage = cancelled
            ? 'Simulation target execution was cancelled.'
            : colResult?.errorMessage ??
              (!valResult.success ? valResult.message : null) ??
              (partialErrs.length > 0 ? partialErrs[0].message : null);

          const execRecord: SimulatedAdapterExecutionRecord = {
            adapterId: target.adapterId,
            simulationEnvironmentId: env.id,
            scenarioId: scenario.id,
            syntheticTargetId: target.targetId,
            targetDisplayName: target.displayName,
            targetHost: target.targetHost,
            transportType: target.connectionMethod,
            protocolLabel: target.protocolLabel,
            simulationMode: target.simulationMode,
            authenticationOutcome: authOutcome,
            connectionOutcome: connOutcome,
            collectionOutcome: colOutcome,
            evidenceCount: collectedEvidence.length,
            findingCount: soVaFindings.length,
            resultStatus: cancelled
              ? 'cancelled'
              : isUnsupported
                ? 'unsupported'
                : colResult?.executionStatus ??
                  valResult.executionStatus ??
                  (colResult?.status === 'completed' ? 'collection_successful' : 'connection_failed'),
            errorClassification: errorCode,
            errorMessage: errorMessage
              ? redactSecretsInString(redactSecretString(errorMessage, syntheticSecrets))
              : null,
            durationMs: Math.max(0, Date.now() - targetStart),
            evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
            limitations,
            partialErrors: partialErrs,
          };

          return {
            exec: execRecord,
            evidence: collectedEvidence,
            infraFindings,
            soVaFindings,
            assetId,
          };
        } finally {
          controller.signal.removeEventListener('abort', linkAbort);
        }
      };

      // Execute targets in parallel for cross_target_evidence_isolation (and sequentially otherwise for deterministic ordering)
      const targetResults =
        scenario.faultType === 'cross_target_evidence_isolation'
          ? await Promise.all(targets.map((t, idx) => executeSingleTarget(t, idx)))
          : await (async () => {
              const out: Array<Awaited<ReturnType<typeof executeSingleTarget>>> = [];
              for (let idx = 0; idx < targets.length; idx++) {
                if (controller.signal.aborted) break;
                out.push(await executeSingleTarget(targets[idx], idx));
              }
              return out;
            })();

      for (const r of targetResults) {
        intendedAssetIds.add(r.assetId);
        adapterExecutions.push(r.exec);
        for (const ev of r.evidence) {
          if (allEvidenceRaw.length < this.maxEvidencePerRun) {
            allEvidenceRaw.push(ev);
          }
        }
        allInfraFindings.push(...r.infraFindings);
        allSoVaEyeFindings.push(...r.soVaFindings);
      }

      // Execute REAL Enterprise Assessment Modules (offline bundle evaluation) when not cancelled/out-of-scope
      if (
        !controller.signal.aborted &&
        scenario.faultType !== 'mid_collection_cancellation' &&
        scenario.faultType !== 'target_scope_mismatch' &&
        scenario.faultType !== 'expired_credentials'
      ) {
        const modRegistry = createDefaultAssessmentModuleRegistry();
        const modCreds = new CredentialManager();
        const modRunner = new AssessmentModuleRunner({
          registry: modRegistry,
          credentials: modCreds,
        });

        for (const task of env.enterpriseModuleTasks) {
          if (controller.signal.aborted) break;
          const modProfile: InfrastructureConnectionProfile = {
            id: `simmod_${task.moduleId}`,
            displayName: `[SIM Module] ${task.targetLabel}`,
            platformFamily: 'linux',
            adapterId: 'offline_evidence_bundle',
            targetHost: task.targetLabel,
            connectionMethod: 'offline_snapshot',
            credentialRefId: null,
            tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
            connectionTimeoutMs: 4000,
            allowedOperations: ['validate_connection', 'ingest_offline_snapshot'],
            authorizationScope: task.targetLabel,
            status: 'unverified',
            createdAt: startedAt,
            updatedAt: startedAt,
          };
          const modAuth: InfrastructureAuthorization = {
            id: `simmodauth_${runId}_${task.moduleId}`,
            targetScope: task.targetLabel,
            platformScope: ['linux'],
            allowedConnectionMethods: ['offline_snapshot'],
            permittedOperations: ['validate_connection', 'ingest_offline_snapshot'],
            expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
            authorizingIdentity: request.actorId,
            operationMode: 'read_only',
            ticketOrReference: `SIM-${runId}`,
            createdAt: startedAt,
          };

          const modRes = await modRunner.execute({
            moduleId: task.moduleId,
            profile: modProfile,
            authorization: modAuth,
            executionMethod: 'offline',
            offlineSnapshot: {
              filename: task.filename,
              rawContent: task.rawContent,
              sourceLabel: 'simulation_enterprise_module',
            },
            signal: controller.signal,
          });

          const stampedModEv = stampSimulationEvidence(modRes.evidence, {
            environmentId: env.id,
            scenarioId: scenario.id,
            syntheticTargetId: `mod_${task.moduleId}`,
            simulationMode: 'static_response_fixture',
          });
          intendedAssetIds.add(`asset_${modProfile.id}`);
          for (const ev of stampedModEv) {
            if (allEvidenceRaw.length < this.maxEvidencePerRun) {
              allEvidenceRaw.push(ev);
            }
          }
          const stampedModFindings = stampSimulationSoVaEyeFindings(modRes.soVaEyeFindings);
          allSoVaEyeFindings.push(...stampedModFindings);
          enterpriseModuleSummaries.push({
            moduleId: task.moduleId,
            targetLabel: task.targetLabel,
            status: modRes.status,
            findingCount: stampedModFindings.length,
            evidenceCount: stampedModEv.length,
            evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
          });
        }
      }

      // Execute REAL Web & API Scanners strictly offline for environments with a webTarget
      if (
        env.webTarget &&
        !controller.signal.aborted &&
        scenario.faultType !== 'mid_collection_cancellation' &&
        scenario.faultType !== 'target_scope_mismatch' &&
        scenario.faultType !== 'expired_credentials'
      ) {
        const wt = env.webTarget;
        const parsedWebUrl = new URL(wt.targetUrl);
        const plan = prepareAssessmentPlan(defaultScannerRegistry, {
          targetUrl: wt.targetUrl,
          profile: 'passive',
          authorizationConfirmed: true,
          apiSpecification: {
            source: 'inline',
            format: 'json',
            rawContent: wt.openApiJson,
            url: `${wt.targetUrl}/openapi.json`,
          },
        });

        const webReport = await executeAssessmentPlan({
          registry: defaultScannerRegistry,
          plan,
          signal: controller.signal,
          validatePublicTarget: async () => parsedWebUrl,
          fetchValidatedResponse: async (): Promise<ValidatedHttpResponse> => ({
            url: wt.targetUrl,
            statusCode: 200,
            headers: { ...wt.headers },
            setCookieHeaders: [],
            body: wt.htmlBody,
            contentType: wt.headers['content-type'] || 'text/html; charset=utf-8',
            fetchedAt: startedAt,
          }),
          fetchSecurityTxt: async () => ({
            checkedUrls: [`${wt.targetUrl}/.well-known/security.txt`],
            present: wt.hardened,
            url: wt.hardened ? `${wt.targetUrl}/.well-known/security.txt` : null,
            statusCode: wt.hardened ? 200 : 404,
            body: wt.hardened
              ? 'Contact: mailto:security@sim.sovaeye.invalid\nExpires: 2028-01-01T00:00:00Z\n'
              : '',
            fetchedAt: startedAt,
          }),
          fetchHttpMethods: async () => ({
            url: wt.targetUrl,
            optionsStatusCode: 200,
            allowHeader: wt.hardened ? 'GET, HEAD, OPTIONS' : 'GET, HEAD, POST, PUT, DELETE, OPTIONS',
            accessControlAllowMethods: wt.hardened ? 'GET, OPTIONS' : 'GET, POST, PUT, DELETE',
            fetchedAt: startedAt,
          }),
          inspectTlsCertificate: async () => ({
            available: true,
            hostname: parsedWebUrl.hostname,
            protocol: 'TLSv1.3',
            cipherName: 'TLS_AES_256_GCM_SHA384',
            authorized: true,
            authorizationError: null,
            subject: { CN: parsedWebUrl.hostname },
            issuer: { CN: 'SoVaEye Simulated Internal CA' },
            subjectAltName: `DNS:${parsedWebUrl.hostname}`,
            validFrom: '2026-01-01T00:00:00.000Z',
            validTo: '2027-01-01T00:00:00.000Z',
            selfSigned: false,
            chainLength: 2,
            inspectedAt: startedAt,
          }),
          inspectDnsRecords: async () => {
            const dkimRecords: Readonly<Record<string, readonly string[]>> = wt.hardened
              ? { default: ['v=DKIM1; k=rsa; p=SIMKEY'] }
              : {};
            return {
              available: true,
              domain: parsedWebUrl.hostname,
              txtRecords: wt.hardened ? ['v=spf1 -all'] : [],
              dmarcRecords: wt.hardened ? ['v=DMARC1; p=reject'] : [],
              dkimRecords,
              caaRecords: wt.hardened ? ['0 issue "sim-ca.invalid"'] : [],
              caaStatus: wt.hardened ? ('ok' as const) : ('empty' as const),
              mxRecords: [],
              inspectedAt: startedAt,
            };
          },
          fetchApiDiscovery: async () => ({
            checkedUrls: [`${wt.targetUrl}/openapi.json`],
            discoveredSpecs: [
              {
                url: `${wt.targetUrl}/openapi.json`,
                statusCode: 200,
                contentType: 'application/json',
                body: wt.openApiJson,
                headers: { 'content-type': 'application/json' },
              },
            ],
            discoveredDocsUrls: [],
            fetchedAt: startedAt,
          }),
          fetchGraphqlDiscovery: async () => ({
            checkedUrls: [`${wt.targetUrl}/graphql`],
            detectedEndpoints: [],
            observedResponses: [],
            introspectionProbeAttempted: false,
            introspectionEnabled: null,
            fetchedAt: startedAt,
          }),
        });

        const stampedWebFindings = stampSimulationSoVaEyeFindings(webReport.findings);
        allSoVaEyeFindings.push(...stampedWebFindings);
        webScannerSummary = {
          targetUrl: wt.targetUrl,
          scannersExecuted: webReport.scan_statistics.scanners_executed,
          findingCount: stampedWebFindings.length,
          evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
        };
      }

      // Deterministic Evidence Deduplication & Remapping
      const { deduplicated: deduplicatedEvidence, duplicateCount, idRemap } =
        deduplicateSimulationEvidence(allEvidenceRaw);

      const remappedInfraFindings: InfrastructureFinding[] = allInfraFindings.map((f) => ({
        ...f,
        evidenceReferences: Array.from(
          new Set(f.evidenceReferences.map((id) => idRemap.get(id) ?? id))
        ),
      }));

      const deduplicatedFindings = deduplicateSoVaEyeFindings(allSoVaEyeFindings);

      // Run Dedicated 12-Check Evidence Integrity Validator
      const evidenceIntegrity = validateSimulationEvidenceIntegrity({
        intendedAssetIds,
        evidence: deduplicatedEvidence,
        infrastructureFindings: remappedInfraFindings,
        soVaEyeFindings: deduplicatedFindings,
        adapterExecutions,
        syntheticSecretsToVerifyScrubbed: syntheticSecrets,
        duplicateEvidenceRemoved: duplicateCount,
      });

      const severityCounts = computeSeverityCounts(deduplicatedFindings);
      const completedAt = new Date().toISOString();
      const durationMs = Math.max(0, Date.now() - startedMs);

      const hasCancelled =
        controller.signal.aborted ||
        adapterExecutions.some((e) => e.resultStatus === 'cancelled');
      const hasFailures = adapterExecutions.some(
        (e) =>
          e.connectionOutcome === 'failed' ||
          e.collectionOutcome === 'failed' ||
          e.collectionOutcome === 'partial' ||
          e.resultStatus === 'unsupported'
      );

      const finalStatus: SimulationRunStatus = hasCancelled
        ? 'cancelled'
        : hasFailures
          ? 'completed_with_faults'
          : 'completed';

      const modesUsed = Array.from(
        new Set(adapterExecutions.map((e) => e.simulationMode))
      );

      const rawReport: ScanReport = {
        project: { name: 'SoVaEye', version: '1.0.0' },
        evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
        simulation_warning: SIMULATION_WARNING_BANNER,
        simulation_metadata: {
          evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
          warning_banner: SIMULATION_WARNING_BANNER,
          simulation_run_id: runId,
          environment_id: env.id,
          environment_name: env.name,
          scenario_id: scenario.id,
          scenario_name: scenario.name,
          seed,
          updates_real_vendor_verification: false,
          protocol_simulation_modes: modesUsed,
        },
        executive_summary: `[${SIMULATION_WARNING_BANNER}] Offline enterprise simulation of ${env.name} under scenario '${scenario.name}' (seed=${seed}). Evaluated ${targets.length} synthetic target(s) across ${new Set(targets.map((t) => t.adapterId)).size} Base Infrastructure Adapter(s), ${enterpriseModuleSummaries.length} Enterprise Assessment Module(s)${webScannerSummary ? `, and ${webScannerSummary.scannersExecuted.length} Web/API Scanner(s)` : ''}. Collected ${deduplicatedEvidence.length} integrity-verified simulated evidence record(s) and ${deduplicatedFindings.length} normalized finding(s). Evidence Integrity Validation: ${evidenceIntegrity.valid ? 'PASSED (12/12 checks)' : `FAILED (${evidenceIntegrity.violations.length} violation(s))`}. Simulated runs never modify real vendor verification status (Real vendor verified remains 0/11).`,
        assessment_scope: {
          target_url: `simulation://${env.id}/${scenario.id}`,
          allowed_domains: targets.map((t) => t.targetHost),
          passive_mode: true,
          scan_profile: `simulation:${scenario.id}`,
        },
        scan_configuration: {
          simulation_run_id: runId,
          environment_id: env.id,
          scenario_id: scenario.id,
          seed,
          evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
          offline_only: true,
          session_cleanups_observed: sessionCleanupsObserved,
        },
        methodology: [
          `${SIMULATION_WARNING_BANNER}`,
          'Executed real SoVaEye Base Infrastructure Adapters through isolated offline transport simulators.',
          'Enforced read-only authorization, target scope validation, SHA-256 host-key pinning, TLS validation, and secret redaction.',
          'Validated all collected evidence against the 12-point Stage 8M Evidence Integrity Suite.',
        ],
        discovered_technologies: Array.from(new Set(targets.map((t) => t.productLabel))),
        discovered_endpoints: targets.map((t) => `${t.connectionMethod}://${t.targetHost}:${t.port}`),
        recon: {
          target_url: `simulation://${env.id}`,
          hostname: `${env.id}.sim.sovaeye.invalid`,
          scheme: 'simulation',
          http_status: null,
          server_header: null,
          technologies: Array.from(new Set(targets.map((t) => t.productLabel))),
          tls_info: { simulated: true, verifyCertificates: true },
          dns_records: {},
          robots_txt: {},
          security_txt: {},
        },
        findings: deduplicatedFindings,
        scan_statistics: {
          started_at: startedAt,
          completed_at: completedAt,
          duration_seconds: Math.round((durationMs / 1000) * 1000) / 1000,
          requests_sent: targets.length,
          pages_crawled: webScannerSummary ? 1 : 0,
          endpoints_discovered: targets.length,
          scanners_executed: Array.from(
            new Set([
              ...adapterExecutions.map((e) => e.adapterId),
              ...enterpriseModuleSummaries.map((m) => m.moduleId),
              ...(webScannerSummary?.scannersExecuted ?? []),
            ])
          ),
          scanners_failed: adapterExecutions
            .filter((e) => e.connectionOutcome === 'failed' || e.collectionOutcome === 'failed')
            .map((e) => ({
              id: `${e.adapterId}:${e.syntheticTargetId}`,
              error: e.errorClassification || 'SIMULATED_FAULT',
            })),
          scanners_insufficient_evidence: adapterExecutions
            .filter(
              (e) =>
                e.resultStatus === 'insufficient_evidence' || e.collectionOutcome === 'partial'
            )
            .map((e) => `${e.adapterId}:${e.syntheticTargetId}`),
          severity_counts: severityCounts,
          ai_provider_used: null,
          ai_tokens_used: 0,
        },
        assessment_limitations: [
          `${SIMULATION_WARNING_BANNER}: All targets, credentials, protocol responses, and evidence were synthetically generated offline.`,
          'Simulated assessments never verify real customer or vendor appliances (Real vendor verified remains 0/11).',
          ...env.expectedLimitations,
          ...adapterExecutions.flatMap((e) =>
            e.errorClassification
              ? [`[${e.syntheticTargetId}/${e.adapterId}] ${e.errorClassification}: ${e.errorMessage || 'Simulated fault'}`]
              : []
          ),
        ],
      };

      const sanitizedReport = redactSecretsDeep(
        redactSecretsInObject(rawReport, syntheticSecrets),
        20
      );

      const finalRun: SimulationRunDetail = {
        runId,
        correlationId: request.correlationId,
        idempotencyKey: cleanIdempotencyKey,
        environmentId: env.id,
        environmentName: env.name,
        scenarioId: scenario.id,
        scenarioName: scenario.name,
        seed,
        status: finalStatus,
        actorId: request.actorId,
        warningBanner: SIMULATION_WARNING_BANNER,
        evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
        updatesRealVendorVerification: false,
        startedAt,
        completedAt,
        durationMs,
        totalTargets: targets.length,
        totalEvidence: deduplicatedEvidence.length,
        totalFindings: deduplicatedFindings.length,
        severityCounts: { ...severityCounts },
        adapterExecutions,
        enterpriseModuleSummaries,
        webScannerSummary,
        evidenceIntegrity,
        errorCode: hasCancelled ? 'SIMULATION_CANCELLED' : null,
        errorMessage: hasCancelled ? 'Simulation run was cancelled before full completion.' : null,
        evidence: deduplicatedEvidence,
        infrastructureFindings: remappedInfraFindings,
        soVaEyeFindings: deduplicatedFindings,
        report: sanitizedReport,
      };

      this.persistRun(finalRun);
      this.enforceRunRetentionCeiling();

      this.auditLog?.record({
        actorId: request.actorId,
        action: hasCancelled ? 'simulation.cancelled' : 'simulation.completed',
        targetResource: `simulation:${runId}`,
        outcome: hasCancelled ? 'cancelled' : 'success',
        correlationId: request.correlationId,
        metadata: {
          runId,
          environmentId: env.id,
          scenarioId: scenario.id,
          seed,
          status: finalStatus,
          durationMs,
          evidenceCount: deduplicatedEvidence.length,
          findingCount: deduplicatedFindings.length,
          evidenceIntegrityValid: evidenceIntegrity.valid,
          evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
        },
      });

      return { run: finalRun, replayed: false };
    } catch (err) {
      const completedAt = new Date().toISOString();
      const durationMs = Math.max(0, Date.now() - startedMs);
      const safeErr = redactSecretsInString(
        redactSecretString(
          err instanceof Error ? err.message : 'Simulation execution failed.',
          syntheticSecrets
        )
      ).slice(0, 300);

      const failedRun: SimulationRunDetail = {
        ...initialSummary,
        status: 'failed',
        completedAt,
        durationMs,
        errorCode: err instanceof SimulationError ? err.code : 'SIMULATION_FAILED',
        errorMessage: safeErr,
        evidence: [],
        infrastructureFindings: [],
        soVaEyeFindings: [],
        report: null,
      };
      this.persistRun(failedRun);

      this.auditLog?.record({
        actorId: request.actorId,
        action: 'simulation.failed',
        targetResource: `simulation:${runId}`,
        outcome: 'failure',
        correlationId: request.correlationId,
        metadata: {
          runId,
          environmentId: env.id,
          scenarioId: scenario.id,
          errorCode: failedRun.errorCode,
          errorMessage: safeErr,
        },
      });

      throw err;
    } finally {
      if (request.externalSignal) {
        request.externalSignal.removeEventListener('abort', onExternalAbort);
      }
      this.activeRuns.delete(runId);
    }
  }

  cancelRun(
    runId: string,
    actorId: string,
    correlationId: string
  ): { readonly cancelled: boolean; readonly status: SimulationRunStatus | 'not_found' } {
    const active = this.activeRuns.get(runId);
    if (active) {
      active.cancelledByOperator = true;
      active.controller.abort(new Error('CANCELLED_BY_OPERATOR'));
      this.auditLog?.record({
        actorId,
        action: 'simulation.cancel_requested',
        targetResource: `simulation:${runId}`,
        outcome: 'cancelled',
        correlationId,
      });
      return { cancelled: true, status: 'cancelled' };
    }
    const existing = this.getRun(runId);
    if (!existing) return { cancelled: false, status: 'not_found' };
    return { cancelled: false, status: existing.status };
  }

  listRuns(limit = 50): SimulationRunSummary[] {
    const safeLimit = Math.min(Math.max(1, Number(limit || 50)), 200);
    if (this.db && this.db.isOpen()) {
      const rows = this.db
        .getConnection()
        .prepare(
          `SELECT summary_json FROM simulation_runs ORDER BY started_at DESC, rowid DESC LIMIT ?`
        )
        .all(safeLimit) as Array<{ summary_json: string }>;
      const out: SimulationRunSummary[] = [];
      for (const row of rows) {
        try {
          out.push(JSON.parse(row.summary_json) as SimulationRunSummary);
        } catch {
          // Skip corrupted JSON row
        }
      }
      return out;
    }
    return Array.from(this.memoryRuns.values())
      .sort((a, b) => b.startedAt.localeCompare(a.startedAt))
      .slice(0, safeLimit)
      .map(({ evidence: _e, infrastructureFindings: _i, soVaEyeFindings: _s, report: _r, ...summary }) => summary);
  }

  getRun(runId: string): SimulationRunDetail | null {
    if (this.db && this.db.isOpen()) {
      const row = this.db
        .getConnection()
        .prepare(
          `SELECT summary_json, evidence_json, report_json FROM simulation_runs WHERE run_id = ?`
        )
        .get(runId) as
        | { summary_json: string; evidence_json: string; report_json: string | null }
        | undefined;
      if (!row) return null;
      try {
        const summary = JSON.parse(row.summary_json) as SimulationRunSummary;
        const evPayload = JSON.parse(row.evidence_json) as {
          evidence?: InfrastructureEvidence[];
          infrastructureFindings?: InfrastructureFinding[];
          soVaEyeFindings?: Finding[];
        };
        const report = row.report_json ? (JSON.parse(row.report_json) as ScanReport) : null;
        return {
          ...summary,
          evidence: evPayload.evidence ?? [],
          infrastructureFindings: evPayload.infrastructureFindings ?? [],
          soVaEyeFindings: evPayload.soVaEyeFindings ?? [],
          report,
        };
      } catch {
        return null;
      }
    }
    return this.memoryRuns.get(runId) ?? null;
  }

  resetSimulationState(actorId: string, correlationId: string): {
    readonly clearedRuns: number;
    readonly cancelledActiveRuns: number;
  } {
    let cancelledActiveRuns = 0;
    for (const active of this.activeRuns.values()) {
      active.cancelledByOperator = true;
      active.controller.abort(new Error('SIMULATION_RESET'));
      cancelledActiveRuns += 1;
    }
    this.activeRuns.clear();

    let clearedRuns = this.memoryRuns.size;
    this.memoryRuns.clear();

    if (this.db && this.db.isOpen()) {
      const res = this.db.getConnection().prepare('DELETE FROM simulation_runs').run();
      clearedRuns = Math.max(clearedRuns, Number(res.changes ?? 0));
    }

    this.auditLog?.record({
      actorId,
      action: 'simulation.reset',
      targetResource: 'simulation:all',
      outcome: 'success',
      correlationId,
      metadata: {
        clearedRuns,
        cancelledActiveRuns,
        evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
      },
    });

    return { clearedRuns, cancelledActiveRuns };
  }

  private findRunByIdempotencyKey(key: string): SimulationRunDetail | null {
    if (this.db && this.db.isOpen()) {
      const row = this.db
        .getConnection()
        .prepare(
          `SELECT run_id FROM simulation_runs WHERE idempotency_key = ? AND status IN ('completed', 'completed_with_faults') ORDER BY started_at DESC LIMIT 1`
        )
        .get(key) as { run_id?: string } | undefined;
      if (row?.run_id) return this.getRun(row.run_id);
      return null;
    }
    for (const run of this.memoryRuns.values()) {
      if (
        run.idempotencyKey === key &&
        (run.status === 'completed' || run.status === 'completed_with_faults')
      ) {
        return run;
      }
    }
    return null;
  }

  private persistRun(detail: SimulationRunDetail): void {
    const { evidence, infrastructureFindings, soVaEyeFindings, report, ...summary } = detail;
    this.memoryRuns.set(detail.runId, detail);

    if (this.db && this.db.isOpen()) {
      this.db
        .getConnection()
        .prepare(
          `INSERT INTO simulation_runs (
             run_id, correlation_id, idempotency_key, environment_id, scenario_id, seed,
             status, actor_id, evidence_origin, started_at, completed_at, duration_ms,
             summary_json, evidence_json, report_json, error_code, error_message
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'simulation', ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(run_id) DO UPDATE SET
             status = excluded.status,
             completed_at = excluded.completed_at,
             duration_ms = excluded.duration_ms,
             summary_json = excluded.summary_json,
             evidence_json = excluded.evidence_json,
             report_json = excluded.report_json,
             error_code = excluded.error_code,
             error_message = excluded.error_message`
        )
        .run(
          detail.runId,
          detail.correlationId,
          detail.idempotencyKey,
          detail.environmentId,
          detail.scenarioId,
          detail.seed,
          detail.status,
          detail.actorId,
          detail.startedAt,
          detail.completedAt,
          detail.durationMs,
          JSON.stringify(summary),
          JSON.stringify({ evidence, infrastructureFindings, soVaEyeFindings }),
          report ? JSON.stringify(report) : null,
          detail.errorCode,
          detail.errorMessage
        );
    }
  }

  private enforceRunRetentionCeiling(): void {
    if (this.memoryRuns.size > this.maxPersistedRuns) {
      const sorted = Array.from(this.memoryRuns.values()).sort((a, b) =>
        b.startedAt.localeCompare(a.startedAt)
      );
      for (const stale of sorted.slice(this.maxPersistedRuns)) {
        this.memoryRuns.delete(stale.runId);
      }
    }
    if (this.db && this.db.isOpen()) {
      this.db
        .getConnection()
        .prepare(
          `DELETE FROM simulation_runs
           WHERE run_id NOT IN (
             SELECT run_id FROM simulation_runs ORDER BY started_at DESC, rowid DESC LIMIT ?
           ) AND status NOT IN ('queued', 'running')`
        )
        .run(this.maxPersistedRuns);
    }
  }
}
