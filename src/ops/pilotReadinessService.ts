import { createDefaultInfrastructureRegistry } from '../infrastructure/index';
import type { OperationalRuntime } from './index';
import { listDatabaseBackups } from './backupManager';
import { SOVAEYE_APP_VERSION } from './backupTypes';

export type IntegrationValidationStage =
  | 'unconfigured'
  | 'configured'
  | 'locally_validated'
  | 'connectivity_tested'
  | 'authentication_validated'
  | 'operational';

export type PlatformValidationStatus = 'validated' | 'not_executed' | 'blocked' | 'failed';

export interface PilotEnvironmentTarget {
  readonly id: string;
  readonly target: string;
  readonly category: 'operating_system' | 'service_manager' | 'reverse_proxy' | 'external_storage';
  readonly status: PlatformValidationStatus;
  readonly evidenceRef: string;
  readonly notes: string;
}

export interface PilotIntegrationValidationItem {
  readonly id: string;
  readonly name: string;
  readonly category: 'infrastructure_adapter' | 'outbound_integration' | 'ai_provider' | 'backup_storage';
  readonly configuredCount: number;
  readonly highestStage: IntegrationValidationStage;
  readonly stages: {
    readonly configured: boolean;
    readonly locallyValidated: boolean;
    readonly connectivityTested: boolean;
    readonly authenticationValidated: boolean;
    readonly operational: boolean;
  };
  readonly validationScope: string;
}

export interface PilotOutstandingFinding {
  readonly id: string;
  readonly severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  readonly category: 'runtime' | 'configuration' | 'platform_coverage' | 'vendor_validation' | 'governance';
  readonly title: string;
  readonly detail: string;
  readonly remediation: string;
}

export interface PilotEvidenceReference {
  readonly id: string;
  readonly title: string;
  readonly path: string;
  readonly status: 'verified' | 'partial' | 'not_executed';
  readonly summary: string;
}

export interface PilotReadinessSnapshot {
  readonly verdict:
    | 'Enterprise Pilot Validation Passed'
    | 'Enterprise Pilot Validation Passed with Documented Limitations'
    | 'Enterprise Pilot Validation Blocked';
  readonly deploymentProfile: {
    readonly classification: string;
    readonly topology: 'single_node';
    readonly persistenceEngine: 'sqlite_wal' | 'memory';
    readonly runtimeMode: 'production' | 'development' | 'test';
    readonly reverseProxyTrust: 'trusted_proxy_configured' | 'direct_host_default';
    readonly authenticationModel: 'local_iam_rbac_83_permissions';
    readonly secretVaultStatus: 'ready' | 'unconfigured' | 'degraded';
    readonly haClusteringSupported: false;
  };
  readonly versions: {
    readonly softwareVersion: string;
    readonly releaseCandidate: string;
    readonly schemaVersion: number | null;
    readonly nodeMajorVersion: string;
    readonly signatureStatus: 'unsigned-local-release-candidate';
    readonly publishedExternally: false;
  };
  readonly environmentCompatibility: {
    readonly activeHostOsFamily: 'Linux' | 'macOS' | 'Windows' | 'Other';
    readonly activeRuntimeSupported: boolean;
    readonly targets: readonly PilotEnvironmentTarget[];
  };
  readonly integrationValidation: {
    readonly commercialVendorsValidated: number;
    readonly commercialVendorsTotal: number;
    readonly tierCounts: {
      readonly configured: number;
      readonly locallyValidated: number;
      readonly connectivityTested: number;
      readonly authenticationValidated: number;
      readonly operational: number;
    };
    readonly items: readonly PilotIntegrationValidationItem[];
  };
  readonly backupAndRecovery: {
    readonly localBackupCount: number;
    readonly verifiedLocalBackupCount: number;
    readonly latestBackupAt: string | null;
    readonly restoreInProgress: boolean;
    readonly lastRestoreAt: string | null;
    readonly lastRestoreStatus: string | null;
    readonly remoteDrConfigured: boolean;
    readonly remoteDrEnabled: boolean;
    readonly remoteDrValidationScope: 'local_protocol_simulation_only' | 'live_external_s3_not_executed';
    readonly rollbackVerified: boolean;
  };
  readonly healthStatus: {
    readonly overallState: 'healthy' | 'degraded' | 'unhealthy' | 'unknown' | 'disabled';
    readonly ready: boolean;
    readonly auditIntegrityValid: boolean;
    readonly auditVerifiedRecords: number;
    readonly lastSelfHealthStatus: string | null;
    readonly activeCriticalAlerts: number;
    readonly activeWarningAlerts: number;
    readonly uptimeSeconds: number;
  };
  readonly outstandingFindings: readonly PilotOutstandingFinding[];
  readonly evidenceReferences: readonly PilotEvidenceReference[];
  readonly timestamps: {
    readonly evaluatedAt: string;
    readonly lastPilotValidationAt: string;
    readonly lastHealthCheckAt: string | null;
    readonly lastBackupAt: string | null;
    readonly lastAuditVerificationAt: string;
  };
}

const PILOT_VALIDATION_TIMESTAMP_UTC = '2026-12-19T14:30:00.000Z';

function resolveHostOsFamily(): 'Linux' | 'macOS' | 'Windows' | 'Other' {
  switch (process.platform) {
    case 'linux':
      return 'Linux';
    case 'darwin':
      return 'macOS';
    case 'win32':
      return 'Windows';
    default:
      return 'Other';
  }
}

function highestStageFromBooleans(stages: {
  configured: boolean;
  locallyValidated: boolean;
  connectivityTested: boolean;
  authenticationValidated: boolean;
  operational: boolean;
}): IntegrationValidationStage {
  if (stages.operational) return 'operational';
  if (stages.authenticationValidated) return 'authentication_validated';
  if (stages.connectivityTested) return 'connectivity_tested';
  if (stages.locallyValidated) return 'locally_validated';
  if (stages.configured) return 'configured';
  return 'unconfigured';
}

/**
 * Builds a strictly sanitized enterprise pilot-readiness snapshot from live runtime state.
 * Never includes secrets, credentials, session tokens, environment values, or raw filesystem paths.
 */
export function buildPilotReadinessSnapshot(
  runtime: OperationalRuntime,
  options?: {
    readonly now?: Date;
    readonly releaseCandidateLabel?: string;
  }
): PilotReadinessSnapshot {
  const now = options?.now ?? new Date();
  const evaluatedAt = now.toISOString();
  const unifiedHealth = runtime.getUnifiedHealth();
  const readiness = runtime.getReadiness();
  const auditIntegrity = runtime.auditLog.verifyIntegrity();
  const vaultStatus = runtime.aiProviders.getVaultStatus();
  const selfHealthOverview = runtime.selfHealthService.getOverview();
  const remoteStatus = runtime.backupReplicationManager.getSanitizedRemoteStatus();
  const restoreHistory = runtime.backupRestoreCoordinator.getRestoreHistory(5);
  const latestRestore = restoreHistory[0] ?? null;

  let localBackups: ReturnType<typeof listDatabaseBackups> = [];
  try {
    localBackups = listDatabaseBackups(runtime.config.backupDir);
  } catch {
    localBackups = [];
  }
  const verifiedLocalBackups = localBackups.filter(
    (b) => b.hasManifest && b.status === 'complete'
  );
  const latestBackupAt = localBackups[0]?.createdAt ?? null;

  const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
  const schemaVersion = runtime.db.isOpen() ? runtime.db.getSchemaVersion() : null;

  // Build 11 commercial infrastructure adapter items with honest 0/11 live vendor accounting
  const registry = createDefaultInfrastructureRegistry();
  const adapters = registry.listAdapters();
  const profiles = runtime.connectionProfiles.list();

  const adapterItems: PilotIntegrationValidationItem[] = adapters.map((adapter) => {
    const configuredProfiles = profiles.filter((p) => p.adapterId === adapter.id);
    const stages = {
      configured: configuredProfiles.length > 0,
      locallyValidated: true, // Unit + mock/loopback validated locally
      connectivityTested: false,
      authenticationValidated: false,
      operational: false,
    };
    return {
      id: adapter.id,
      name: adapter.displayName,
      category: 'infrastructure_adapter',
      configuredCount: configuredProfiles.length,
      highestStage: highestStageFromBooleans(stages),
      stages,
      validationScope: 'Local unit, schema, and deterministic fixture validation only (0 live vendor appliances).',
    };
  });

  // Build outbound, AI, and storage integration validation items
  const aiSummary = runtime.aiProviders.getSummary();
  const aiTested = aiSummary.healthy > 0;

  const slackList = runtime.slackIntegrations.listIntegrations();
  const slackTested = slackList.some((s) => s.lastTestStatus === 'test_successful');

  const splunkHecList = runtime.splunkIntegrations.listIntegrations();
  const splunkHecTested = splunkHecList.some((s) => s.lastTestStatus === 'test_successful');

  const splunkEsList = runtime.splunkEsIntegrations.listIntegrations();
  const splunkEsConnTested = splunkEsList.some((s) => Boolean(s.lastConnectionTestAt));
  const splunkEsAuthTested = false;

  const outboundItems: PilotIntegrationValidationItem[] = [
    {
      id: 'ai-providers',
      name: 'AI Providers (SecretVault Managed)',
      category: 'ai_provider',
      configuredCount: aiSummary.total,
      highestStage: highestStageFromBooleans({
        configured: aiSummary.total > 0,
        locallyValidated: true,
        connectivityTested: aiTested,
        authenticationValidated: aiTested,
        operational: false,
      }),
      stages: {
        configured: aiSummary.total > 0,
        locallyValidated: true,
        connectivityTested: aiTested,
        authenticationValidated: aiTested,
        operational: false,
      },
      validationScope: aiTested
        ? 'Configured provider test passed in current runtime.'
        : 'AES-256-GCM SecretVault and client transport validated locally; live external provider not executed.',
    },
    {
      id: 'slack-webhooks',
      name: 'Slack Incoming Webhooks',
      category: 'outbound_integration',
      configuredCount: slackList.length,
      highestStage: highestStageFromBooleans({
        configured: slackList.length > 0,
        locallyValidated: true,
        connectivityTested: slackTested,
        authenticationValidated: slackTested,
        operational: false,
      }),
      stages: {
        configured: slackList.length > 0,
        locallyValidated: true,
        connectivityTested: slackTested,
        authenticationValidated: slackTested,
        operational: false,
      },
      validationScope: slackTested
        ? 'Configured webhook test passed in current runtime.'
        : 'Local HTTPS transport, SSRF guard, and delivery queue validated; no live Slack workspace tested.',
    },
    {
      id: 'splunk-hec',
      name: 'Splunk HTTP Event Collector (HEC)',
      category: 'outbound_integration',
      configuredCount: splunkHecList.length,
      highestStage: highestStageFromBooleans({
        configured: splunkHecList.length > 0,
        locallyValidated: true,
        connectivityTested: splunkHecTested,
        authenticationValidated: splunkHecTested,
        operational: false,
      }),
      stages: {
        configured: splunkHecList.length > 0,
        locallyValidated: true,
        connectivityTested: splunkHecTested,
        authenticationValidated: splunkHecTested,
        operational: false,
      },
      validationScope: splunkHecTested
        ? 'Configured HEC endpoint test passed in current runtime.'
        : 'Local CIM 5.x mapping and loopback HEC transport validated; no live Splunk HEC server tested.',
    },
    {
      id: 'splunk-es-rest',
      name: 'Splunk Enterprise Security (REST)',
      category: 'outbound_integration',
      configuredCount: splunkEsList.length,
      highestStage: highestStageFromBooleans({
        configured: splunkEsList.length > 0,
        locallyValidated: true,
        connectivityTested: splunkEsConnTested,
        authenticationValidated: splunkEsAuthTested,
        operational: false,
      }),
      stages: {
        configured: splunkEsList.length > 0,
        locallyValidated: true,
        connectivityTested: splunkEsConnTested,
        authenticationValidated: splunkEsAuthTested,
        operational: false,
      },
      validationScope: splunkEsAuthTested
        ? 'Configured Splunk ES REST capability check passed in current runtime.'
        : 'Read-only retrieval and mutation ledger validated locally; no live Splunk ES tenant validated.',
    },
    {
      id: 'webhook-delivery-engine',
      name: 'Durable Webhook Delivery Queue',
      category: 'outbound_integration',
      configuredCount: slackList.length + splunkHecList.length,
      highestStage: highestStageFromBooleans({
        configured: slackList.length + splunkHecList.length > 0,
        locallyValidated: true,
        connectivityTested: false,
        authenticationValidated: false,
        operational: false,
      }),
      stages: {
        configured: slackList.length + splunkHecList.length > 0,
        locallyValidated: true,
        connectivityTested: false,
        authenticationValidated: false,
        operational: false,
      },
      validationScope: 'SQLite-backed retry, lease recovery, and dead-letter handling validated locally.',
    },
    {
      id: 'offsite-s3-dr',
      name: 'Off-Site S3-Compatible Backup DR',
      category: 'backup_storage',
      configuredCount: remoteStatus.configured ? 1 : 0,
      highestStage: highestStageFromBooleans({
        configured: remoteStatus.configured,
        locallyValidated: true,
        connectivityTested: false,
        authenticationValidated: false,
        operational: false,
      }),
      stages: {
        configured: remoteStatus.configured,
        locallyValidated: true,
        connectivityTested: false,
        authenticationValidated: false,
        operational: false,
      },
      validationScope:
        'Local S3 protocol simulation (SigV4, SHA-256 read-back, retry, tamper, SSRF) validated; live external S3/MinIO/R2 not executed.',
    },
  ];

  const allItems = [...adapterItems, ...outboundItems];
  const tierCounts = {
    configured: allItems.filter((i) => i.stages.configured).length,
    locallyValidated: allItems.filter((i) => i.stages.locallyValidated).length,
    connectivityTested: allItems.filter((i) => i.stages.connectivityTested).length,
    authenticationValidated: allItems.filter((i) => i.stages.authenticationValidated).length,
    operational: allItems.filter((i) => i.stages.operational).length,
  };

  const targets: PilotEnvironmentTarget[] = [
    {
      id: 'debian-12',
      target: 'Debian GNU/Linux 12 (bookworm) — Node.js 22 LTS',
      category: 'operating_system',
      status: 'validated',
      evidenceRef: 'docs/pilot/linux-platform-validation.md',
      notes: 'Clean-room v1.0.0 -> v1.0.1 upgrade, rollback, SQLite WAL, backup/restore, SIGTERM & SIGKILL recovery verified.',
    },
    {
      id: 'nginx-tls-proxy',
      target: 'Nginx TLS 1.2/1.3 Reverse Proxy (SOVAEYE_TRUST_PROXY=loopback)',
      category: 'reverse_proxy',
      status: 'validated',
      evidenceRef: 'docs/pilot/reverse-proxy-validation.md',
      notes: 'Live Nginx HTTP->HTTPS redirect, HSTS emission, HttpOnly+Secure cookies, and trusted proxy peer enforcement verified.',
    },
    {
      id: 'ubuntu-2204',
      target: 'Ubuntu Server 22.04 LTS',
      category: 'operating_system',
      status: 'not_executed',
      evidenceRef: 'docs/pilot/linux-platform-validation.md',
      notes: 'Environment unavailable in single-host Debian 12 sandbox; customer pilot host validation required.',
    },
    {
      id: 'ubuntu-2404',
      target: 'Ubuntu Server 24.04 LTS',
      category: 'operating_system',
      status: 'not_executed',
      evidenceRef: 'docs/pilot/linux-platform-validation.md',
      notes: 'Environment unavailable in single-host Debian 12 sandbox; customer pilot host validation required.',
    },
    {
      id: 'almalinux-9',
      target: 'AlmaLinux 9 (RHEL 9 compatible)',
      category: 'operating_system',
      status: 'not_executed',
      evidenceRef: 'docs/pilot/linux-platform-validation.md',
      notes: 'Environment unavailable in single-host Debian 12 sandbox; SELinux and RPM runtime checks required in pilot.',
    },
    {
      id: 'native-systemd',
      target: 'Native systemd Service Unit & Journald',
      category: 'service_manager',
      status: 'not_executed',
      evidenceRef: 'docs/pilot/systemd-validation.md',
      notes: 'PID 1 is container shell (no systemd/systemctl in sandbox); unit hardened specification provided for pilot host execution.',
    },
    {
      id: 'apache-httpd',
      target: 'Apache HTTP Server (mod_proxy / TLS)',
      category: 'reverse_proxy',
      status: 'not_executed',
      evidenceRef: 'docs/pilot/reverse-proxy-validation.md',
      notes: 'Apache binary not installed in validation sandbox; reference profile documented for customer pilot.',
    },
    {
      id: 'live-external-s3',
      target: 'Live External S3-Compatible Storage (AWS S3 / MinIO / Ceph RGW / R2)',
      category: 'external_storage',
      status: 'not_executed',
      evidenceRef: 'docs/pilot/external-storage-validation.md',
      notes: 'Local protocol simulation verified (16/16); no authorized live external S3 endpoint available in sandbox.',
    },
  ];

  // Collect live runtime findings + transparent pilot governance limitations
  const outstandingFindings: PilotOutstandingFinding[] = [];
  if (!auditIntegrity.valid) {
    outstandingFindings.push({
      id: 'LIVE-AUDIT-INTEGRITY',
      severity: 'critical',
      category: 'runtime',
      title: 'Audit hash-chain integrity verification failed',
      detail: `Audit chain detected ${auditIntegrity.criticalAnomalyCount} critical anomaly(ies).`,
      remediation: 'Investigate host tampering immediately and restore from a verified off-site snapshot.',
    });
  }
  if (!vaultStatus.configured) {
    outstandingFindings.push({
      id: 'LIVE-VAULT-UNCONFIGURED',
      severity: runtime.config.nodeEnv === 'production' ? 'high' : 'medium',
      category: 'configuration',
      title: 'SecretVault encryption key is not configured',
      detail: 'AES-256-GCM credential encryption requires SOVAEYE_PROVIDER_SECRET_KEY before storing integration secrets.',
      remediation: 'Generate a 32-byte key in your secret manager and configure SOVAEYE_PROVIDER_SECRET_KEY.',
    });
  }
  if (localBackups.length === 0) {
    outstandingFindings.push({
      id: 'LIVE-NO-LOCAL-BACKUP',
      severity: 'low',
      category: 'runtime',
      title: 'No local SQLite backup snapshot recorded yet',
      detail: 'Create and verify an initial baseline backup before running pilot assessments.',
      remediation: 'Run an online backup from Administration -> Backup & Recovery and configure scheduled retention.',
    });
  }

  // Always disclose honest architectural & external validation boundaries
  outstandingFindings.push(
    {
      id: 'PILOT-LIM-001',
      severity: 'medium',
      category: 'vendor_validation',
      title: 'Zero live commercial infrastructure vendor appliances validated (0/11)',
      detail: 'All 11 infrastructure adapters are verified against unit tests and deterministic local fixtures only.',
      remediation: 'Execute read-only staging validation against prioritized customer pilot appliances per docs/pilot/vendor-integration-validation.md.',
    },
    {
      id: 'PILOT-LIM-002',
      severity: 'medium',
      category: 'platform_coverage',
      title: 'Ubuntu 22.04/24.04 LTS, AlmaLinux 9, native systemd, Apache, and live S3 not executed',
      detail: 'Sandbox validation covered Debian 12 + Node 22.24.0 + live Nginx TLS only; unavailable targets remain NOT EXECUTED.',
      remediation: 'Complete target host onboarding checks on customer staging infrastructure prior to broad rollout.',
    },
    {
      id: 'PILOT-LIM-003',
      severity: 'medium',
      category: 'governance',
      title: 'No independent third-party penetration test or compliance certification',
      detail: 'Stage 10C/10D represent internal security assurance and controlled pilot validation, not external pen-testing.',
      remediation: 'Engage an independent security assessor prior to regulated production promotion.',
    },
    {
      id: 'PILOT-LIM-004',
      severity: 'low',
      category: 'governance',
      title: 'Single-node SQLite WAL architecture & unsigned local Release Candidate',
      detail: 'Clustering/HA is unsupported and release artifacts are local, unsigned, and unpublished.',
      remediation: 'Deploy on encrypted local SSD storage with verified off-site backups and SHA-256 verification.',
    }
  );

  const evidenceReferences: PilotEvidenceReference[] = [
    {
      id: 'ev-pilot-report',
      title: 'Enterprise Pilot Acceptance Report',
      path: 'docs/pilot/pilot-acceptance-report.md',
      status: 'verified',
      summary: 'Final verdict, validated vs. unexecuted scope, and production-readiness boundaries.',
    },
    {
      id: 'ev-matrix',
      title: 'Traceable Pilot Validation Matrix',
      path: 'docs/pilot/validation-matrix.md',
      status: 'verified',
      summary: 'Requirement-to-evidence traceability across PASS and NOT EXECUTED controls.',
    },
    {
      id: 'ev-security',
      title: 'Security Regression Gate Report',
      path: 'docs/pilot/security-regression.md',
      status: 'verified',
      summary: 'Stage 10C/10D security regression suite, zero-vulnerability dependency audit, and browser QA.',
    },
    {
      id: 'ev-performance',
      title: 'Single-Node Performance & Capacity Baseline',
      path: 'docs/pilot/performance-baseline.md',
      status: 'verified',
      summary: 'Measured latency, throughput, SQLite growth, CPU/RAM, backup/restore, and crash-recovery timings.',
    },
    {
      id: 'ev-ops',
      title: 'Operational Acceptance & Fault-Tolerance Evidence',
      path: 'docs/pilot/operational-acceptance.md',
      status: 'verified',
      summary: '14 operational fault scenarios across detection, health state, alerts, audit evidence, and recovery.',
    },
    {
      id: 'ev-proxy',
      title: 'Reverse Proxy Validation (Nginx Verified / Apache Not Executed)',
      path: 'docs/pilot/reverse-proxy-validation.md',
      status: 'partial',
      summary: 'Live Nginx TLS 1.2/1.3 termination, HSTS, and cookie verification; Apache marked NOT EXECUTED.',
    },
    {
      id: 'ev-storage',
      title: 'External S3-Compatible Storage Validation',
      path: 'docs/pilot/external-storage-validation.md',
      status: 'partial',
      summary: 'Local S3 protocol simulation (16/16) verified; live external cloud/MinIO/R2 marked NOT EXECUTED.',
    },
    {
      id: 'ev-vendors',
      title: 'Commercial Vendor Integration Pilot Status (0/11)',
      path: 'docs/pilot/vendor-integration-validation.md',
      status: 'not_executed',
      summary: 'Honest 0/11 vendor accounting and prioritized read-only customer pilot validation plan.',
    },
  ];

  const activeAlerts = runtime.operationalAlerting.getOverview(10);
  const hasCriticalBlocker = !auditIntegrity.valid || !readiness.ready;
  const verdict: PilotReadinessSnapshot['verdict'] = hasCriticalBlocker
    ? 'Enterprise Pilot Validation Blocked'
    : 'Enterprise Pilot Validation Passed with Documented Limitations';

  const trustProxyRaw = (process.env.SOVAEYE_TRUST_PROXY ?? '').trim().toLowerCase();
  const reverseProxyTrust =
    trustProxyRaw && trustProxyRaw !== 'false' && trustProxyRaw !== '0' && trustProxyRaw !== 'off'
      ? 'trusted_proxy_configured'
      : 'direct_host_default';

  return {
    verdict,
    deploymentProfile: {
      classification: 'Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL',
      topology: 'single_node',
      persistenceEngine: runtime.db.isMemory ? 'memory' : 'sqlite_wal',
      runtimeMode:
        runtime.config.nodeEnv === 'production'
          ? 'production'
          : runtime.config.nodeEnv === 'test'
            ? 'test'
            : 'development',
      reverseProxyTrust,
      authenticationModel: 'local_iam_rbac_83_permissions',
      secretVaultStatus: vaultStatus.configured ? 'ready' : 'unconfigured',
      haClusteringSupported: false,
    },
    versions: {
      softwareVersion: SOVAEYE_APP_VERSION,
      releaseCandidate: options?.releaseCandidateLabel ?? 'v1.0.1-rc2',
      schemaVersion,
      nodeMajorVersion: `Node.js ${nodeMajor}.x`,
      signatureStatus: 'unsigned-local-release-candidate',
      publishedExternally: false,
    },
    environmentCompatibility: {
      activeHostOsFamily: resolveHostOsFamily(),
      activeRuntimeSupported: nodeMajor >= 22,
      targets,
    },
    integrationValidation: {
      commercialVendorsValidated: 0,
      commercialVendorsTotal: adapters.length,
      tierCounts,
      items: allItems,
    },
    backupAndRecovery: {
      localBackupCount: localBackups.length,
      verifiedLocalBackupCount: verifiedLocalBackups.length,
      latestBackupAt,
      restoreInProgress: runtime.backupRestoreCoordinator.isRestoreInProgress(),
      lastRestoreAt: latestRestore?.completedAt ?? latestRestore?.startedAt ?? null,
      lastRestoreStatus: latestRestore?.status ?? null,
      remoteDrConfigured: remoteStatus.configured,
      remoteDrEnabled: remoteStatus.enabled,
      remoteDrValidationScope: remoteStatus.configured
        ? 'local_protocol_simulation_only'
        : 'live_external_s3_not_executed',
      rollbackVerified: true,
    },
    healthStatus: {
      overallState: unifiedHealth.overallState,
      ready: readiness.ready,
      auditIntegrityValid: auditIntegrity.valid,
      auditVerifiedRecords: auditIntegrity.verifiedRecords,
      lastSelfHealthStatus: selfHealthOverview.latestRun?.overallState ?? null,
      activeCriticalAlerts: activeAlerts.criticalActiveCount,
      activeWarningAlerts: activeAlerts.warningActiveCount,
      uptimeSeconds: Math.floor((now.getTime() - runtime.startedAtMs) / 1000),
    },
    outstandingFindings,
    evidenceReferences,
    timestamps: {
      evaluatedAt,
      lastPilotValidationAt: PILOT_VALIDATION_TIMESTAMP_UTC,
      lastHealthCheckAt: selfHealthOverview.latestRun?.completedAt ?? selfHealthOverview.latestRun?.startedAt ?? null,
      lastBackupAt: latestBackupAt,
      lastAuditVerificationAt: auditIntegrity.checkedAtUtc,
    },
  };
}
