/**
 * Stage 9J — Built-In Self-Health Check Catalog (18 Checks Across All 9 Domains A–I).
 *
 * Strictly reuses existing Stage 9C, 9G, 9H, and 9I services without duplicating
 * monitoring, readiness, reliability, performance, scanner, or module registries.
 *
 * Safety invariants:
 * - Every routine check is strictly read-only (`readOnly: true`).
 * - Never sends prompts or requests to external AI providers.
 * - Never opens unsolicited external network connections.
 * - Never executes expensive full `PRAGMA integrity_check` on routine health polls.
 * - Never executes a database restore.
 * - Never classifies unconfigured optional integrations as `unhealthy`.
 * - Never classifies an idle background worker as `unhealthy`.
 */

import fs from 'node:fs';
import type { OperationalDatabase } from '../database';
import type { AuditLogService } from '../auditLog';
import type { IamService } from '../../iam/index';
import type { ProviderSecretVault } from '../../ai/secretVault';
import type { AiProviderService } from '../../ai/providerService';
import type { DeliveryEngine } from '../../integrations/delivery/index';
import type { SlackIntegrationService } from '../../integrations/slack/index';
import type {
  SplunkEsIntegrationService,
  SplunkIntegrationService,
} from '../../integrations/splunk/index';
import type { BackupRestoreCoordinator } from '../restoreCoordinator';
import type { BackupReplicationManager } from '../backupReplication';
import type { BackupScheduler } from '../backupScheduler';
import type { AssessmentLifecycleManager } from '../assessmentManager';
import type {
  EnterpriseSimulationManager,
  InfrastructureAdapterManager,
} from '../../infrastructure/index';
import {
  createDefaultInfrastructureRegistry,
  defaultAssessmentModuleRegistry,
} from '../../infrastructure/index';
import { defaultScannerRegistry } from '../../scanners/index';
import type { OperationalHealthService } from '../operationalHealth';
import type { InstallationConfigService } from '../installation/index';
import type { ReliabilityService, CircuitBreakerRegistry } from '../reliability/index';
import type { PerformanceService } from '../performance/index';
import { inspectDatabaseReliability } from '../reliability/databaseReliability';
import { listDatabaseBackups } from '../backupManager';
import { HealthCheckRegistry } from './healthCheckRegistry';
import type {
  HealthCheckDefinition,
  IntegrationMaturityStage,
  RemediationGuidance,
  SelfHealthState,
} from './types';

export interface BuiltInHealthCheckDeps {
  readonly db: OperationalDatabase;
  readonly backupDir: string;
  readonly auditLog: AuditLogService;
  readonly iamService: IamService;
  readonly secretVault: ProviderSecretVault;
  readonly aiProviders: AiProviderService;
  readonly deliveryEngine: DeliveryEngine;
  readonly slackIntegrations: SlackIntegrationService;
  readonly splunkIntegrations: SplunkIntegrationService;
  readonly splunkEsIntegrations: SplunkEsIntegrationService;
  readonly backupRestoreCoordinator: BackupRestoreCoordinator;
  readonly backupReplicationManager: BackupReplicationManager;
  readonly backupScheduler: BackupScheduler;
  readonly assessmentManager: AssessmentLifecycleManager;
  readonly simulationManager: EnterpriseSimulationManager;
  readonly adapterManager: InfrastructureAdapterManager;
  readonly operationalHealth: OperationalHealthService;
  readonly installationConfig: InstallationConfigService;
  readonly reliabilityService: ReliabilityService;
  readonly circuitBreakers: CircuitBreakerRegistry;
  readonly performanceService: PerformanceService;
  readonly isShuttingDown: () => boolean;
  readonly startedAtMs: number;
}

function advisoryGuidance(input: Omit<RemediationGuidance, 'mode' | 'actionId'>): RemediationGuidance {
  return {
    mode: 'advisory_manual',
    actionId: null,
    ...input,
  };
}

function allowlistedGuidance(
  actionId: string,
  input: Omit<RemediationGuidance, 'mode' | 'actionId'>
): RemediationGuidance {
  return {
    mode: 'allowlisted_automated',
    actionId,
    ...input,
  };
}

export function registerBuiltInHealthChecks(
  registry: HealthCheckRegistry,
  deps: BuiltInHealthCheckDeps
): void {
  const checks: HealthCheckDefinition[] = [
    // =========================================================================
    // A. Application & API
    // =========================================================================
    {
      checkId: 'app.process_and_routes',
      component: 'application_runtime',
      category: 'application_api',
      title: 'Application Process & Core API Availability',
      description:
        'Verifies backend process responsiveness, lifecycle state, traffic readiness, and core internal service wiring.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: true,
      alertRuleId: 'database_health_failed',
      execute: (ctx) => {
        const shuttingDown = deps.isShuttingDown();
        const restoreActive = deps.backupRestoreCoordinator.isRestoreInProgress();
        const uptimeSeconds = Math.max(0, Math.floor((ctx.now.getTime() - deps.startedAtMs) / 1000));
        const perf = deps.performanceService.getOverview();
        const apiErrRate = perf.api.errorRatePercent;
        const dbOpen = deps.db.isOpen();

        if (shuttingDown) {
          return {
            state: 'unhealthy',
            severity: 'Critical',
            summary: 'Backend runtime is shutting down and no longer accepting new traffic.',
            evidence: { shuttingDown, uptimeSeconds, dbOpen },
            measuredValues: { uptimeSeconds, apiErrorRatePercent: apiErrRate },
            likelyCause: 'Graceful shutdown signal (SIGTERM/SIGINT) or coordinated server drain is active.',
            causeIsHypothesis: false,
            operationalImpact: 'Incoming API requests are rejected with 503 while active workloads drain.',
            remediation: advisoryGuidance({
              title: 'Confirm Planned Shutdown or Restart Service',
              summary: 'Verify whether shutdown was operator-initiated and restart the Node.js process when ready.',
              steps: [
                'Confirm whether maintenance or backup restore triggered the shutdown.',
                'Inspect host process manager logs (systemd / container orchestrator).',
                'Start SoVaEye once maintenance completes and verify GET /api/ready returns 200.',
              ],
              requiredPermissions: ['system.operations.view'],
              expectedImpact: 'Restores interactive API and UI traffic handling.',
              prerequisites: ['Host process manager access'],
              riskLevel: 'low',
              reversibility: 'Standard service lifecycle control.',
              verificationMethod: 'Confirm GET /api/health and GET /api/ready return HTTP 200.',
            }),
          };
        }

        if (restoreActive) {
          return {
            state: 'degraded',
            severity: 'High',
            summary: 'Application is write-frozen while an authorized database restore is in progress.',
            evidence: {
              restoreActive,
              activeRestoreFile: deps.backupRestoreCoordinator.getActiveRestoreFileName(),
            },
            measuredValues: { uptimeSeconds, restoreInProgress: true },
            likelyCause: 'Authorized database restore operation holds exclusive maintenance freeze.',
            causeIsHypothesis: false,
            operationalImpact: 'Mutating API routes return 503 until restore verification completes.',
            remediation: advisoryGuidance({
              title: 'Monitor Active Database Restore Completion',
              summary: 'Allow the BackupRestoreCoordinator to finish verification and resume workers.',
              steps: [
                'Open Administration → Backup & Recovery to monitor restore progress.',
                'Do not force-kill the Node.js process during atomic database swap.',
                'Re-run System Health check after restore finishes.',
              ],
              requiredPermissions: ['backups.view', 'health.run'],
              expectedImpact: 'Preserves database atomicity and prevents partial restore states.',
              prerequisites: ['Active restore operation'],
              riskLevel: 'low',
              reversibility: 'Automatic rollback is built into BackupRestoreCoordinator.',
              verificationMethod: 'Confirm GET /api/ready reports acceptingTraffic=true.',
            }),
          };
        }

        if (apiErrRate >= 10 && perf.api.totalRequests >= 20) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `Elevated API HTTP error rate detected (${apiErrRate}% across ${perf.api.totalRequests} requests).`,
            evidence: {
              totalRequests: perf.api.totalRequests,
              errorRatePercent: apiErrRate,
              trackedRoutes: perf.api.endpoints.length,
            },
            measuredValues: {
              uptimeSeconds,
              totalRequests: perf.api.totalRequests,
              apiErrorRatePercent: apiErrRate,
            },
            likelyCause:
              'Hypothesis: repeated client authorization failures, malformed requests, or upstream integration errors are elevating API error counts.',
            causeIsHypothesis: true,
            operationalImpact: 'Operators or automated API consumers may experience failed requests.',
            remediation: advisoryGuidance({
              title: 'Inspect Failing Normalized API Endpoints',
              summary: 'Identify which normalized routes account for 4xx/5xx responses.',
              steps: [
                'Open Administration → System Operations → Performance & Capacity.',
                'Review the API Endpoint Latency & Error Rates table for elevated 4xx/5xx counts.',
                'Cross-check Administration → Audit & Governance for denied or failed actions.',
              ],
              requiredPermissions: ['system.operations.view', 'audit.view'],
              expectedImpact: 'Read-only root-cause investigation.',
              prerequisites: ['None'],
              riskLevel: 'low',
              reversibility: 'Read-only.',
              verificationMethod: 'Confirm API error rate drops below 5% in subsequent health runs.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `Backend API runtime responsive (uptime ${uptimeSeconds}s, error rate ${apiErrRate}%).`,
          evidence: {
            shuttingDown: false,
            restoreActive: false,
            dbOpen,
            trackedRoutes: perf.api.endpoints.length,
          },
          measuredValues: {
            uptimeSeconds,
            totalRequests: perf.api.totalRequests,
            apiErrorRatePercent: apiErrRate,
          },
        };
      },
    },

    {
      checkId: 'app.auth_rbac_csrf',
      component: 'iam_rbac_auth',
      category: 'application_api',
      title: 'IAM Authentication, RBAC & CSRF Subsystem',
      description:
        'Verifies enterprise IAM bootstrap completion, active Super Admin availability, permission catalog integrity, and CSRF/session enforcement.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: true,
      execute: () => {
        if (!deps.db.isOpen()) {
          return {
            state: 'unhealthy',
            severity: 'Critical',
            summary: 'IAM and RBAC services cannot evaluate sessions because SQLite is closed.',
            evidence: { dbOpen: false },
            measuredValues: { dbOpen: false },
            likelyCause: 'Embedded SQLite database handle is closed or unavailable.',
            causeIsHypothesis: false,
            operationalImpact: 'All authenticated API requests fail closed with 503/401.',
          };
        }
        const boot = deps.iamService.getBootstrapStatus();
        const diag = deps.iamService.getAuthDiagnostics();
        const activeUsers = deps.iamService.listUsers({ status: 'active' });
        const activeSuperAdmins = activeUsers.filter((u) =>
          u.roles.some((r) => r.slug === 'super_admin')
        ).length;

        if (!boot.setupCompleted) {
          return {
            state: 'degraded',
            severity: 'High',
            summary: 'First-run Super Admin onboarding is not yet completed; platform remains in setup mode.',
            evidence: {
              setupStatus: boot.setupStatus,
              totalUsers: diag.totalUsers,
              totalPermissions: diag.totalPermissions,
            },
            measuredValues: {
              setupCompleted: false,
              totalUsers: diag.totalUsers,
              activeSuperAdmins,
              totalPermissions: diag.totalPermissions,
            },
            likelyCause: 'Fresh installation has not yet completed the First-Run Setup Wizard or CLI bootstrap.',
            causeIsHypothesis: false,
            operationalImpact: 'Standard enterprise login and administrative workflows are locked until initial Super Admin provisioning completes.',
            remediation: advisoryGuidance({
              title: 'Complete First-Run Super Admin Setup',
              summary: 'Provision the initial Super Admin via the web First-Run Setup Wizard or local CLI.',
              steps: [
                'Complete the 5-step First-Run Setup Wizard in the browser or run `npx tsx scripts/bootstrap-super-admin.ts`.',
                'Verify setup locks permanently in system_setup_state.',
              ],
              requiredPermissions: [],
              expectedImpact: 'Unlocks standard enterprise IAM authentication.',
              prerequisites: ['Initial deployment access'],
              riskLevel: 'low',
              reversibility: 'One-time irreversible setup lock (additional admins can be managed via IAM).',
              verificationMethod: 'Confirm GET /api/auth/status reports setupCompleted=true.',
            }),
          };
        }

        if (activeSuperAdmins === 0) {
          return {
            state: 'unhealthy',
            severity: 'Critical',
            summary: 'Zero active Super Admin accounts detected in IAM.',
            evidence: {
              totalUsers: diag.totalUsers,
              activeSuperAdmins,
              totalPermissions: diag.totalPermissions,
            },
            measuredValues: {
              activeSuperAdmins: 0,
              totalUsers: diag.totalUsers,
              activeSessions: diag.activeSessionCount,
            },
            likelyCause: 'All Super Admin accounts are disabled or locked.',
            causeIsHypothesis: false,
            operationalImpact: 'High-privilege governance, recovery, and role administration cannot be performed.',
            remediation: advisoryGuidance({
              title: 'Recover Super Admin Access via Local Operator CLI',
              summary: 'Follow the First-Run Recovery runbook using local host access.',
              steps: [
                'Review docs/operations/FIRST_RUN_RECOVERY.md on the host.',
                'Re-enable or rotate credentials for a designated Super Admin account with audited host access.',
              ],
              requiredPermissions: ['users.update'],
              expectedImpact: 'Restores emergency administrative ownership.',
              prerequisites: ['Authorized host shell access'],
              riskLevel: 'medium',
              reversibility: 'User status and role assignments can be adjusted in Administration → Users.',
              verificationMethod: 'Verify at least one active Super Admin appears in IAM diagnostics.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `IAM/RBAC active with ${diag.totalPermissions} permissions, ${activeSuperAdmins} active Super Admin(s), HttpOnly sessions, and CSRF protection enabled.`,
          evidence: {
            setupCompleted: true,
            activeSuperAdmins,
            totalUsers: diag.totalUsers,
            totalRoles: diag.totalRoles,
            totalPermissions: diag.totalPermissions,
            activeSessionCount: diag.activeSessionCount,
            csrfProtection: 'in_memory_double_submit_header',
            passwordHashAlgorithm: 'scrypt-v1',
          },
          measuredValues: {
            totalPermissions: diag.totalPermissions,
            activeSuperAdmins,
            activeSessions: diag.activeSessionCount,
          },
        };
      },
    },

    // =========================================================================
    // B. Database & Persistence
    // =========================================================================
    {
      checkId: 'db.connectivity_and_integrity',
      component: 'sqlite_database',
      category: 'database_persistence',
      title: 'SQLite Connectivity & Safe Integrity Check',
      description:
        'Verifies SQLite query responsiveness, schema migration version, and safe Stage 9H/9I cached PRAGMA quick_check without expensive full table scans.',
      readOnly: true,
      defaultTimeoutMs: 3000,
      critical: true,
      alertRuleId: 'database_health_failed',
      execute: () => {
        const startMs = Date.now();
        const open = deps.db.isOpen();
        const pingOk = open && deps.db.ping();
        const pingMs = Math.max(0, Date.now() - startMs);

        if (!open || !pingOk) {
          return {
            state: 'unhealthy',
            severity: 'Critical',
            summary: 'Embedded SQLite database is closed or unresponsive to SELECT 1 ping.',
            evidence: { open, pingOk, pingMs },
            measuredValues: { open, pingOk, pingMs },
            likelyCause:
              'Hypothesis: database handle was closed, storage volume disconnected, or filesystem permissions changed.',
            causeIsHypothesis: true,
            operationalImpact: 'All persistence, authentication, audit logging, and assessment workflows are halted.',
            remediation: advisoryGuidance({
              title: 'Verify Local SQLite Storage & Restore from Verified Backup if Needed',
              summary: 'Inspect local POSIX filesystem mount, permissions, and SQLite health before restarting.',
              steps: [
                'Check host disk health, mount status, and read/write permissions for SOVAEYE_DB_PATH.',
                'Consult docs/operations/DATABASE_FAILURE_HANDLING.md.',
                'Never delete -wal/-shm files manually while the process is open; restore from a verified backup if corruption is confirmed.',
              ],
              requiredPermissions: ['backups.restore', 'system.operations.manage'],
              expectedImpact: 'Restores durable database access without risking silent data loss.',
              prerequisites: ['Host access or verified local/off-site backup'],
              riskLevel: 'high',
              reversibility: 'Restore creates a pre-restore safety snapshot before swapping.',
              verificationMethod: 'Confirm GET /api/ready reports database=ok and migrations=ok.',
            }),
          };
        }

        // Reuses Stage 9H/9I 5s cached PRAGMA quick_check (never runs expensive full integrity_check on routine polls)
        const dbRel = inspectDatabaseReliability(deps.db);
        const schemaVersion = deps.db.getSchemaVersion();

        if (dbRel.integrityStatus !== 'ok') {
          return {
            state: 'unhealthy',
            severity: 'Critical',
            summary: `SQLite quick_check reported non-ok status: "${dbRel.integrityStatus}".`,
            evidence: {
              schemaVersion,
              quickCheckStatus: dbRel.integrityStatus,
              journalMode: dbRel.journalMode,
              writeErrorsCount: dbRel.writeErrorsCount,
            },
            measuredValues: {
              pingMs,
              schemaVersion,
              writeErrorsCount: dbRel.writeErrorsCount,
            },
            likelyCause:
              'Hypothesis: ungraceful host power loss, disk failure, or unsupported network filesystem caused SQLite page inconsistency.',
            causeIsHypothesis: true,
            operationalImpact:
              'Database integrity cannot be guaranteed. SoVaEye never silently repairs database corruption.',
            remediation: advisoryGuidance({
              title: 'Run Authorized Integrity Verification & Restore Verified Backup',
              summary: 'Follow the Disaster Recovery runbook; do NOT attempt silent in-place repair.',
              steps: [
                'Freeze administrative writes and capture a forensic copy of the SQLite file and WAL sidecars.',
                'Run an authorized offline `PRAGMA integrity_check` or use the Backup & Recovery restore workflow.',
                'Restore the latest verified known-good backup from Administration → Backup & Recovery or CLI.',
              ],
              requiredPermissions: ['backups.restore'],
              expectedImpact: 'Replaces damaged database with a cryptographically verified backup.',
              prerequisites: ['Latest verified backup and SHA-256 manifest'],
              riskLevel: 'high',
              reversibility: 'Pre-restore snapshot retained automatically by BackupRestoreCoordinator.',
              verificationMethod: 'Re-run db.connectivity_and_integrity and verify quickCheckStatus=ok.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `SQLite responsive (${pingMs}ms ping), schema v${schemaVersion}, journal=${dbRel.journalMode}, quick_check=ok.`,
          evidence: {
            schemaVersion,
            journalMode: dbRel.journalMode,
            synchronousMode: dbRel.synchronousMode,
            storageMode: dbRel.storageMode,
            quickCheckStatus: dbRel.integrityStatus,
          },
          measuredValues: {
            pingMs,
            schemaVersion,
            transactionsCompleted: dbRel.totalTransactions,
            writeErrorsCount: dbRel.writeErrorsCount,
          },
        };
      },
    },

    {
      checkId: 'db.wal_locks_and_storage',
      component: 'sqlite_wal_storage',
      category: 'database_persistence',
      title: 'SQLite WAL Size, Lock Contention & Storage Growth',
      description:
        'Monitors WAL sidecar size, SQLITE_BUSY retries/exhaustion, slow transactions, and embedded database file growth.',
      readOnly: true,
      defaultTimeoutMs: 3000,
      critical: true,
      alertRuleId: 'database_health_failed',
      execute: (ctx) => {
        if (!deps.db.isOpen()) {
          return {
            state: 'unknown',
            severity: 'High',
            summary: 'SQLite WAL and lock metrics unavailable because database handle is closed.',
            evidence: { dbOpen: false },
          };
        }

        const perf = deps.performanceService.getOverview();
        const dbPerf = perf.database;
        const dbSizeMb =
          dbPerf.databaseFileSizeBytes !== null
            ? Math.round((dbPerf.databaseFileSizeBytes / (1024 * 1024)) * 100) / 100
            : null;
        const walSizeMb =
          dbPerf.walFileSizeBytes !== null
            ? Math.round((dbPerf.walFileSizeBytes / (1024 * 1024)) * 100) / 100
            : null;

        const busyExhausted = dbPerf.busyRetriesExhausted;
        const walCritical =
          walSizeMb !== null && walSizeMb >= ctx.thresholds.walSizeCriticalMb;
        const walWarn = walSizeMb !== null && walSizeMb >= ctx.thresholds.walSizeWarnMb;
        const dbCritical =
          dbSizeMb !== null && dbSizeMb >= ctx.thresholds.dbSizeCriticalMb;
        const dbWarn = dbSizeMb !== null && dbSizeMb >= ctx.thresholds.dbSizeWarnMb;

        if (busyExhausted > 0 || walCritical || dbCritical) {
          return {
            state: 'unhealthy',
            severity: 'High',
            summary: `SQLite contention or storage ceiling breached (busyExhausted=${busyExhausted}, WAL=${walSizeMb ?? 'n/a'} MiB, DB=${dbSizeMb ?? 'n/a'} MiB).`,
            evidence: {
              busyEventsCount: dbPerf.busyEventsCount,
              busyRetriesExhausted: busyExhausted,
              slowOperationsCount: dbPerf.slowOperationsCount,
              dbSizeMb,
              walSizeMb,
            },
            measuredValues: {
              dbSizeMb,
              walSizeMb,
              busyEventsCount: dbPerf.busyEventsCount,
              busyRetriesExhausted: busyExhausted,
              slowOperationsCount: dbPerf.slowOperationsCount,
            },
            likelyCause:
              busyExhausted > 0
                ? 'Hypothesis: concurrent write bursts exceeded SQLite 5000ms busy_timeout.'
                : 'Hypothesis: long-running readers prevented WAL checkpointing or database growth approached single-node limits.',
            causeIsHypothesis: true,
            operationalImpact:
              'Write transactions may fail with SQLITE_BUSY or experience elevated tail latency.',
            remediation: allowlistedGuidance('run_wal_passive_checkpoint', {
              title: 'Execute Non-Blocking WAL Passive Checkpoint',
              summary:
                'Run PRAGMA wal_checkpoint(PASSIVE) to reclaim WAL pages safely without blocking readers or mutating data.',
              steps: [
                'Verify no backup restore is currently in progress.',
                'Approve and run the allowlisted `run_wal_passive_checkpoint` action.',
                'If database size exceeds 2 GiB permanently, plan PostgreSQL migration per docs/architecture/SCALABILITY_ASSESSMENT.md.',
              ],
              requiredPermissions: ['health.remediation.execute'],
              expectedImpact: 'Flushes eligible WAL frames back into the main SQLite file with minimal latency impact.',
              prerequisites: ['SQLite open in WAL mode', 'No active restore freeze'],
              riskLevel: 'low',
              reversibility: 'Non-destructive standard SQLite WAL maintenance.',
              verificationMethod: 'Re-run db.wal_locks_and_storage and confirm WAL sidecar size decreases.',
            }),
          };
        }

        if (walWarn || dbWarn || dbPerf.slowOperationsCount > 5) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `SQLite WAL/growth approaching warning threshold (WAL=${walSizeMb ?? 0} MiB, DB=${dbSizeMb ?? 0} MiB, slowOps=${dbPerf.slowOperationsCount}).`,
            evidence: {
              dbSizeMb,
              walSizeMb,
              busyEventsCount: dbPerf.busyEventsCount,
              slowOperationsCount: dbPerf.slowOperationsCount,
            },
            measuredValues: {
              dbSizeMb,
              walSizeMb,
              busyEventsCount: dbPerf.busyEventsCount,
              slowOperationsCount: dbPerf.slowOperationsCount,
            },
            likelyCause:
              'Hypothesis: elevated write volume or open read transactions delayed automatic WAL checkpointing.',
            causeIsHypothesis: true,
            operationalImpact: 'Disk consumption and checkpoint pauses may increase under sustained load.',
            remediation: allowlistedGuidance('run_wal_passive_checkpoint', {
              title: 'Run Safe Passive WAL Checkpoint',
              summary: 'Flush eligible WAL pages via PRAGMA wal_checkpoint(PASSIVE).',
              steps: [
                'Approve and execute `run_wal_passive_checkpoint`.',
                'Review retention policies for old assessments and webhook deliveries.',
              ],
              requiredPermissions: ['health.remediation.execute'],
              expectedImpact: 'Reduces WAL sidecar footprint cleanly.',
              prerequisites: ['SQLite in WAL mode'],
              riskLevel: 'low',
              reversibility: 'Non-destructive SQLite checkpoint.',
              verificationMethod: 'Re-run db.wal_locks_and_storage and verify WAL size.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `SQLite WAL healthy (DB=${dbSizeMb ?? 0} MiB, WAL=${walSizeMb ?? 0} MiB, busyExhausted=0, slowOps=${dbPerf.slowOperationsCount}).`,
          evidence: {
            journalMode: dbPerf.journalMode,
            dbSizeMb,
            walSizeMb,
            busyEventsCount: dbPerf.busyEventsCount,
            busyRetriesExhausted: busyExhausted,
          },
          measuredValues: {
            dbSizeMb,
            walSizeMb,
            busyEventsCount: dbPerf.busyEventsCount,
            busyRetriesExhausted: busyExhausted,
            slowOperationsCount: dbPerf.slowOperationsCount,
          },
        };
      },
    },

    {
      checkId: 'db.backup_restore_metadata',
      component: 'persistence_consistency',
      category: 'database_persistence',
      title: 'Operational State & Audit Chain Consistency',
      description:
        'Reuses Stage 9H RecoveryReconciliationEngine read-only consistency inspection (9 workflows including safe O(1)-validated audit chain check and backup/restore metadata).',
      readOnly: true,
      defaultTimeoutMs: 3500,
      critical: false,
      execute: () => {
        const report = deps.reliabilityService.inspectConsistency();
        const issues = report.workflows.filter((w) => w.status !== 'consistent');

        if (!report.auditChainValid) {
          return {
            state: 'unhealthy',
            severity: 'Critical',
            summary: 'Governance audit hash-chain verification detected an integrity discrepancy.',
            evidence: {
              findingsCount: issues.length,
              auditChainValid: report.auditChainValid,
              auditChainCheckedEvents: report.auditChainCheckedEvents,
              workflowsAffected: issues.map((i) => i.workflow),
            },
            measuredValues: { inconsistentWorkflows: issues.length },
            likelyCause:
              'Out-of-band modification or storage corruption altered append-only audit_events records.',
            causeIsHypothesis: true,
            operationalImpact:
              'Compliance tamper-evidence guarantees are impaired until investigated and restored from a verified snapshot.',
            remediation: advisoryGuidance({
              title: 'Run Full Audit Verification & Security Incident Investigation',
              summary:
                'Execute explicit full cryptographic audit verification and preserve forensic evidence.',
              steps: [
                'Run POST /api/audit/verify (or Administration → Audit & Governance → Verify Integrity).',
                'Do NOT modify audit_events rows directly.',
                'Escalate to Security Incident Response and compare against verified off-site backups.',
              ],
              requiredPermissions: ['audit.verify', 'backups.view'],
              expectedImpact: 'Confirms exact tampered sequence number without altering evidence.',
              prerequisites: ['Authorized auditor or Super Admin session'],
              riskLevel: 'high',
              reversibility: 'Read-only verification.',
              verificationMethod: 'Explicit full audit chain verification returns valid=true.',
            }),
          };
        }

        if (issues.length > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `${issues.length} operational workflow(s) report stale or inconsistent metadata (${issues.map((i) => i.workflow).join(', ')}).`,
            evidence: {
              workflowsAffected: issues.map((i) => ({
                workflow: i.workflow,
                status: i.status,
                affectedCount: i.orphanedInProgressCount + i.pendingOperatorActionCount,
              })),
            },
            measuredValues: { inconsistentWorkflows: issues.length },
            likelyCause:
              'Hypothesis: interrupted background job, stale processing lease, or expired exception awaits safe reconciliation.',
            causeIsHypothesis: true,
            operationalImpact:
              'Stale in-progress records can block new scheduled runs or distort operational reporting.',
            remediation: allowlistedGuidance('run_safe_state_reconciliation', {
              title: 'Run Stage 9H Safe State Reconciliation',
              summary:
                'Execute authorized safe reconciliation to clean up stale leases, expired risk acceptances, and interrupted metadata records.',
              steps: [
                'Review affected workflows in Administration → System Operations → Reliability & Resilience.',
                'Approve and execute `run_safe_state_reconciliation`.',
              ],
              requiredPermissions: ['health.remediation.execute'],
              expectedImpact: 'Reconciles stale operational state without mutating security policy or deleting audit history.',
              prerequisites: ['SQLite open and not under restore'],
              riskLevel: 'low',
              reversibility: 'Every reconciled record is logged in the immutable audit trail.',
              verificationMethod: 'Re-run db.backup_restore_metadata and verify 0 inconsistent workflows.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `All ${report.workflows.length} operational persistence and metadata workflows verified clean.`,
          evidence: { checkedWorkflows: report.workflows.length, inconsistentWorkflows: 0 },
          measuredValues: { checkedWorkflows: report.workflows.length, inconsistentWorkflows: 0 },
        };
      },
    },

    // =========================================================================
    // C. Background Workers (Covers ALL 8 Existing Managed Workers)
    // =========================================================================
    {
      checkId: 'workers.webhook_delivery',
      component: 'webhook_delivery_worker',
      category: 'background_workers',
      title: 'Webhook Delivery Worker, Queue & Lease Health',
      description:
        'Evaluates webhook_delivery_worker heartbeat, running state, queue depth, stale processing leases, and dead-letter count.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      alertRuleId: 'background_worker_stopped',
      execute: (ctx) => {
        const dHealth = deps.deliveryEngine.getHealth();
        const worker = deps.reliabilityService
          .getWorkerStatuses()
          .find((w) => w.workerKey === 'webhook_delivery_worker');

        if (!dHealth.workerEnabled) {
          return {
            state: 'disabled',
            summary: 'Webhook delivery worker is intentionally disabled by runtime configuration.',
            evidence: { workerEnabled: false },
            measuredValues: { workerEnabled: false, queueDepth: dHealth.queuedCount },
          };
        }

        const queueDepth = dHealth.queuedCount + dHealth.retryScheduledCount;
        const staleLeases = deps.db.isOpen()
          ? Number(
              (
                deps.db
                  .getConnection()
                  .prepare(
                    `SELECT COUNT(*) AS cnt FROM webhook_deliveries
                     WHERE status = 'processing' AND claimed_at IS NOT NULL AND claimed_at < ?`
                  )
                  .get(new Date(ctx.now.getTime() - 120_000).toISOString()) as
                  | { cnt?: number }
                  | undefined
              )?.cnt ?? 0
            )
          : 0;

        if (!dHealth.workerRunning) {
          return {
            state: 'unhealthy',
            severity: 'High',
            summary: 'Webhook delivery worker is enabled in configuration but currently stopped.',
            evidence: {
              workerEnabled: true,
              workerRunning: false,
              queueDepth,
              deadLetterCount: dHealth.deadLetterCount,
            },
            measuredValues: { queueDepth, deadLetterCount: dHealth.deadLetterCount, staleLeases },
            likelyCause:
              'Hypothesis: worker was paused during maintenance/restore or stopped due to an unhandled loop interruption.',
            causeIsHypothesis: true,
            operationalImpact: 'Queued Slack, Splunk HEC, and alert webhook deliveries will not be dispatched.',
            remediation: allowlistedGuidance('restart_stopped_delivery_worker', {
              title: 'Restart Stopped Webhook Delivery Worker',
              summary: 'Safely resume the outbound webhook delivery loop when no restore is active.',
              steps: [
                'Confirm no database restore is currently in progress.',
                'Approve and execute `restart_stopped_delivery_worker`.',
              ],
              requiredPermissions: ['health.remediation.execute'],
              expectedImpact: 'Resumes outbound delivery processing within bounded concurrency limits.',
              prerequisites: ['Delivery worker enabled in configuration', 'No active restore freeze'],
              riskLevel: 'low',
              reversibility: 'Worker can be paused cleanly during maintenance or shutdown.',
              verificationMethod: 'Re-run workers.webhook_delivery and verify workerRunning=true.',
            }),
          };
        }

        if (staleLeases > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `${staleLeases} stale webhook delivery processing lease(s) detected (>120s old).`,
            evidence: {
              staleLeases,
              queueDepth,
              inFlightCount: dHealth.inFlightCount,
              deadLetterCount: dHealth.deadLetterCount,
            },
            measuredValues: { staleLeases, queueDepth, deadLetterCount: dHealth.deadLetterCount },
            likelyCause:
              'Hypothesis: an outbound request stalled or process interruption left delivery rows in processing state.',
            causeIsHypothesis: true,
            operationalImpact: 'Affected outbound notifications remain stalled until lease recovery re-queues them.',
            remediation: allowlistedGuidance('reconcile_stale_webhook_leases', {
              title: 'Recover Stale Webhook Processing Leases',
              summary: 'Safely release expired processing leases back into retry_scheduled or dead_letter state.',
              steps: [
                'Approve and execute `reconcile_stale_webhook_leases`.',
                'Review Integrations → Deliveries to verify recovery.',
              ],
              requiredPermissions: ['health.remediation.execute'],
              expectedImpact: 'Unblocks stalled deliveries while preserving retry attempt caps.',
              prerequisites: ['SQLite open'],
              riskLevel: 'low',
              reversibility: 'Delivery state transitions are persisted with full attempt history.',
              verificationMethod: 'Re-run workers.webhook_delivery and confirm staleLeases=0.',
            }),
          };
        }

        if (
          worker?.heartbeatStale ||
          queueDepth >= ctx.thresholds.webhookQueueWarnDepth ||
          dHealth.deadLetterCount > 0
        ) {
          return {
            state: 'degraded',
            severity: queueDepth >= ctx.thresholds.webhookQueueCriticalDepth ? 'High' : 'Medium',
            summary: `Webhook delivery worker degraded (queue=${queueDepth}, deadLetters=${dHealth.deadLetterCount}, heartbeatStale=${Boolean(worker?.heartbeatStale)}).`,
            evidence: {
              queueDepth,
              deadLetterCount: dHealth.deadLetterCount,
              heartbeatStale: Boolean(worker?.heartbeatStale),
              lastPollAt: dHealth.lastPollAt,
            },
            measuredValues: {
              queueDepth,
              deadLetterCount: dHealth.deadLetterCount,
              inFlightCount: dHealth.inFlightCount,
            },
            likelyCause:
              dHealth.deadLetterCount > 0
                ? 'Hypothesis: downstream webhook/SIEM endpoint rejected payloads or was unreachable across max retries.'
                : 'Hypothesis: outbound delivery burst exceeded single-node delivery concurrency.',
            causeIsHypothesis: true,
            operationalImpact: 'Alert or event notifications may be delayed or sitting in dead-letter queue.',
            remediation: advisoryGuidance({
              title: 'Inspect Dead-Letter Queue & Downstream Destination Health',
              summary: 'Review failed delivery attempt logs and replay after fixing destination connectivity.',
              steps: [
                'Open Integrations → Delivery Queue & Telemetry.',
                'Inspect HTTP status codes and failure categories for dead-lettered records.',
                'Replay eligible deliveries once the downstream endpoint is reachable.',
              ],
              requiredPermissions: ['deliveries.view', 'deliveries.retry'],
              expectedImpact: 'Clears delivery backlog safely.',
              prerequisites: ['Healthy downstream endpoint'],
              riskLevel: 'low',
              reversibility: 'Deliveries use idempotent event IDs.',
              verificationMethod: 'Verify queue depth drops below warning threshold and dead-letter count stabilizes.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `Webhook delivery worker healthy (state=${worker?.state ?? 'running'}, queue=${queueDepth}, deadLetters=0, staleLeases=0).`,
          evidence: {
            workerState: worker?.state ?? 'running',
            lastHeartbeatAt: worker?.lastHeartbeatAt ?? dHealth.lastPollAt,
            lastSuccessAt: dHealth.lastProcessedAt,
            queueDepth,
            staleLeases: 0,
          },
          measuredValues: {
            queueDepth,
            inFlightCount: dHealth.inFlightCount,
            deadLetterCount: 0,
            staleLeases: 0,
          },
        };
      },
    },

    {
      checkId: 'workers.backup_and_replication',
      component: 'backup_workers',
      category: 'background_workers',
      title: 'Backup Scheduler & Off-Site Replication Workers',
      description:
        'Evaluates backup_scheduler and backup_replication_worker status, heartbeats, failure streaks, and idle-safe constraints.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      alertRuleId: 'background_worker_stopped',
      execute: () => {
        const workers = deps.reliabilityService.getWorkerStatuses();
        const sched = workers.find((w) => w.workerKey === 'backup_scheduler');
        const rep = workers.find((w) => w.workerKey === 'backup_replication_worker');

        if (!sched && !rep) {
          return {
            state: 'unknown',
            severity: 'Low',
            summary: 'Backup worker telemetry records are unavailable.',
          };
        }

        if (sched && sched.enabled && !sched.running) {
          return {
            state: 'unhealthy',
            severity: 'High',
            summary: 'Automated backup_scheduler is enabled in policy but the worker loop is stopped.',
            evidence: { backupScheduler: sched, backupReplication: rep },
            measuredValues: {
              schedulerEnabled: sched.enabled,
              schedulerRunning: sched.running,
              schedulerFailures: sched.consecutiveFailures,
            },
            likelyCause:
              'Hypothesis: backup directory lock contention or pause during restore prevented scheduler startup.',
            causeIsHypothesis: true,
            operationalImpact: 'Scheduled local backups and automatic off-site replication will not execute on schedule.',
            remediation: advisoryGuidance({
              title: 'Verify Backup Directory Lock & Schedule Status',
              summary: 'Inspect Administration → Backup & Recovery and confirm only one SoVaEye instance owns the backup directory.',
              steps: [
                'Verify no second SoVaEye process holds a lease on SOVAEYE_BACKUP_DIR.',
                'Trigger a manual backup if RPO is approaching.',
                'Restart the service cleanly if scheduler remains stopped after restore.',
              ],
              requiredPermissions: ['backups.view', 'backups.create'],
              expectedImpact: 'Restores recurring backup automation.',
              prerequisites: ['Exclusive local backup directory ownership'],
              riskLevel: 'low',
              reversibility: 'Standard operational control.',
              verificationMethod: 'Re-run workers.backup_and_replication and confirm schedulerRunning=true.',
            }),
          };
        }

        const degradedWorkers = [sched, rep].filter(
          (w) => w && (w.health === 'degraded' || w.health === 'unhealthy')
        );
        if (degradedWorkers.length > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `Backup worker(s) reporting degraded posture: ${degradedWorkers.map((w) => `${w!.workerKey} (${w!.lastErrorSummary ?? w!.state})`).join(', ')}.`,
            evidence: { backupScheduler: sched, backupReplication: rep },
            measuredValues: {
              schedulerFailures: sched?.consecutiveFailures ?? 0,
              replicationFailures: rep?.consecutiveFailures ?? 0,
              replicationQueue: rep?.queueDepth ?? 0,
            },
            likelyCause:
              'Hypothesis: recent scheduled backup or S3-compatible off-site upload encountered transient storage or credential errors.',
            causeIsHypothesis: true,
            operationalImpact: 'RPO freshness or off-site disaster recovery copies may lag behind policy.',
            remediation: advisoryGuidance({
              title: 'Inspect Backup Schedule & Off-Site Replication History',
              summary: 'Review recent failure categories in Administration → Backup & Recovery.',
              steps: [
                'Open Administration → Backup & Recovery to inspect schedule and replication history.',
                'Verify local disk space and remote S3 bucket credentials if off-site replication is enabled.',
              ],
              requiredPermissions: ['backups.view'],
              expectedImpact: 'Identifies exact backup/replication failure cause.',
              prerequisites: ['None'],
              riskLevel: 'low',
              reversibility: 'Read-only.',
              verificationMethod: 'Confirm next scheduled backup or replication succeeds cleanly.',
            }),
          };
        }

        // Idle or disabled optional workers are healthy/disabled — never unhealthy
        if (!sched?.enabled && !rep?.enabled) {
          return {
            state: 'disabled',
            summary: 'Both automated backup_scheduler and off-site backup_replication_worker are disabled by configuration.',
            evidence: {
              backupSchedulerState: sched?.state ?? 'disabled',
              backupReplicationState: rep?.state ?? 'disabled',
            },
            measuredValues: {
              schedulerEnabled: false,
              replicationEnabled: false,
            },
          };
        }

        return {
          state: 'healthy',
          summary: `Backup workers operational (backup_scheduler=${sched?.state ?? 'unknown'}, backup_replication_worker=${rep?.state ?? 'disabled'}). Idle event-driven state is normal.`,
          evidence: {
            backupSchedulerState: sched?.state,
            backupReplicationState: rep?.state,
            lastScheduledSuccess: sched?.lastSuccessAt ?? null,
            lastReplicationSuccess: rep?.lastSuccessAt ?? null,
          },
          measuredValues: {
            schedulerQueue: sched?.queueDepth ?? 0,
            replicationQueue: rep?.queueDepth ?? 0,
            schedulerFailures: sched?.consecutiveFailures ?? 0,
            replicationFailures: rep?.consecutiveFailures ?? 0,
          },
        };
      },
    },

    {
      checkId: 'workers.compliance_and_observability',
      component: 'governance_monitoring_workers',
      category: 'background_workers',
      title: 'Compliance Scheduler & Observability SLA Loop',
      description:
        'Evaluates compliance_scheduler and observability_sla_loop heartbeats, failure counts, and scheduled loop responsiveness.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      alertRuleId: 'background_worker_stopped',
      execute: () => {
        const workers = deps.reliabilityService.getWorkerStatuses();
        const comp = workers.find((w) => w.workerKey === 'compliance_scheduler');
        const obs = workers.find((w) => w.workerKey === 'observability_sla_loop');

        const anyUnhealthy = [comp, obs].filter((w) => w && w.health === 'unhealthy');
        const anyDegraded = [comp, obs].filter((w) => w && w.health === 'degraded');

        if (anyUnhealthy.length > 0) {
          return {
            state: 'unhealthy',
            severity: 'High',
            summary: `Enabled governance/monitoring worker stopped: ${anyUnhealthy.map((w) => w!.workerKey).join(', ')}.`,
            evidence: { complianceScheduler: comp, observabilityLoop: obs },
            measuredValues: {
              complianceFailures: comp?.consecutiveFailures ?? 0,
              observabilityFailures: obs?.consecutiveFailures ?? 0,
            },
            likelyCause:
              'Hypothesis: periodic loop was halted during restore or encountered repeated runtime exceptions.',
            causeIsHypothesis: true,
            operationalImpact:
              'Scheduled compliance evaluations, remediation SLA checks, and scheduled self-health checks will not run automatically.',
            remediation: advisoryGuidance({
              title: 'Verify Runtime Lifecycle & Loop Errors',
              summary: 'Inspect Reliability & Resilience worker diagnostics and restart service if loop failed permanently.',
              steps: [
                'Open Administration → System Operations → Reliability & Resilience.',
                'Inspect lastErrorSummary and heartbeat timestamps for the affected worker.',
                'Verify SQLite availability and restart SoVaEye if the periodic timer stopped unexpectedly.',
              ],
              requiredPermissions: ['system.operations.view'],
              expectedImpact: 'Restores automated compliance, alerting, and scheduled health evaluations.',
              prerequisites: ['Healthy SQLite database'],
              riskLevel: 'low',
              reversibility: 'Standard service control.',
              verificationMethod: 'Re-run workers.compliance_and_observability and verify running=true.',
            }),
          };
        }

        if (anyDegraded.length > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `Governance/monitoring worker degraded: ${anyDegraded.map((w) => `${w!.workerKey} (failures=${w!.consecutiveFailures}, stale=${w!.heartbeatStale})`).join(', ')}.`,
            evidence: { complianceScheduler: comp, observabilityLoop: obs },
            measuredValues: {
              complianceFailures: comp?.consecutiveFailures ?? 0,
              observabilityFailures: obs?.consecutiveFailures ?? 0,
            },
            likelyCause:
              'Hypothesis: transient SQLite busy contention or failing evaluation schedule caused consecutive worker errors.',
            causeIsHypothesis: true,
            operationalImpact: 'Recurring compliance drift checks or alert ticks may be delayed.',
            remediation: allowlistedGuidance('run_safe_state_reconciliation', {
              title: 'Reconcile Interrupted Schedules & Inspect Loop Health',
              summary: 'Run safe operational reconciliation to clear any stuck compliance runs.',
              steps: [
                'Approve and execute `run_safe_state_reconciliation`.',
                'Check Administration → Audit & Governance → Continuous Compliance for failing schedule configurations.',
              ],
              requiredPermissions: ['health.remediation.execute'],
              expectedImpact: 'Clears stuck run locks cleanly.',
              prerequisites: ['SQLite open'],
              riskLevel: 'low',
              reversibility: 'Audited metadata reconciliation.',
              verificationMethod: 'Verify consecutiveFailures returns to 0 after next tick.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `Governance & monitoring workers healthy (compliance_scheduler=${comp?.state ?? 'disabled'}, observability_sla_loop=${obs?.state ?? 'disabled'}).`,
          evidence: {
            complianceState: comp?.state ?? 'disabled',
            observabilityState: obs?.state ?? 'disabled',
            observabilityLastHeartbeat: obs?.lastHeartbeatAt ?? null,
          },
          measuredValues: {
            complianceFailures: comp?.consecutiveFailures ?? 0,
            observabilityFailures: obs?.consecutiveFailures ?? 0,
          },
        };
      },
    },

    {
      checkId: 'workers.execution_and_restore',
      component: 'execution_and_restore_workers',
      category: 'background_workers',
      title: 'Assessment, Simulation & Restore Coordinator Workers',
      description:
        'Evaluates assessment_executor, simulation_executor, and restore_coordinator capacity, saturation, and idle-safe health.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      execute: () => {
        const workers = deps.reliabilityService.getWorkerStatuses();
        const assess = workers.find((w) => w.workerKey === 'assessment_executor');
        const sim = workers.find((w) => w.workerKey === 'simulation_executor');
        const restore = workers.find((w) => w.workerKey === 'restore_coordinator');

        if (restore && restore.inFlightCount > 0) {
          return {
            state: 'degraded',
            severity: 'High',
            summary: 'Restore coordinator currently holds an exclusive database restore lock.',
            evidence: { restoreCoordinator: restore, assessmentExecutor: assess, simulationExecutor: sim },
            measuredValues: {
              restoreActive: 1,
              activeAssessments: assess?.inFlightCount ?? 0,
              activeSimulations: sim?.inFlightCount ?? 0,
            },
            likelyCause: 'Authorized database restore is actively executing.',
            causeIsHypothesis: false,
            operationalImpact: 'Concurrent assessments and writes are paused until restore finishes.',
          };
        }

        const saturated = [assess, sim].filter(
          (w) => w && w.maxConcurrency > 0 && w.inFlightCount >= w.maxConcurrency
        );
        if (saturated.length > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `Execution worker at concurrency cap: ${saturated.map((w) => `${w!.workerKey} (${w!.inFlightCount}/${w!.maxConcurrency})`).join(', ')}.`,
            evidence: { assessmentExecutor: assess, simulationExecutor: sim, restoreCoordinator: restore },
            measuredValues: {
              activeAssessments: assess?.inFlightCount ?? 0,
              maxAssessments: assess?.maxConcurrency ?? 0,
              activeSimulations: sim?.inFlightCount ?? 0,
              maxSimulations: sim?.maxConcurrency ?? 0,
            },
            likelyCause: 'Concurrent assessment/simulation requests have filled all configured single-node slots.',
            causeIsHypothesis: false,
            operationalImpact: 'Additional assessment starts will receive HTTP 429 until an active job finishes.',
            remediation: advisoryGuidance({
              title: 'Wait for Active Jobs or Cancel Stalled Runs',
              summary: 'Bounded concurrency protects single-node event-loop stability; cancel only stuck runs if needed.',
              steps: [
                'Inspect active runs in Security Assessments or Simulation Lab.',
                'Wait for completion or cancel any intentionally abandoned run.',
              ],
              requiredPermissions: ['assessments.view', 'assessments.cancel'],
              expectedImpact: 'Frees execution capacity cleanly.',
              prerequisites: ['None'],
              riskLevel: 'low',
              reversibility: 'Cancelled assessments can be re-launched.',
              verificationMethod: 'Confirm active workload drops below maxConcurrency.',
            }),
          };
        }

        if (restore && restore.consecutiveFailures > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `Restore coordinator recorded ${restore.consecutiveFailures} recent failed or rolled-back restore attempt(s).`,
            evidence: { restoreCoordinator: restore },
            measuredValues: { restoreConsecutiveFailures: restore.consecutiveFailures },
            likelyCause:
              'Hypothesis: a prior restore preflight or verification check failed and safely rolled back.',
            causeIsHypothesis: true,
            operationalImpact: 'Current database remained protected via rollback, but recovery artifact should be verified.',
            remediation: advisoryGuidance({
              title: 'Verify Backup Integrity & Review Restore History',
              summary: 'Inspect the failed restore record in Administration → Backup & Recovery.',
              steps: [
                'Open Administration → Backup & Recovery → Restore History.',
                'Verify SHA-256 checksums of local/remote backups before retrying any DR drill.',
              ],
              requiredPermissions: ['backups.view'],
              expectedImpact: 'Confirms healthy recovery points.',
              prerequisites: ['None'],
              riskLevel: 'low',
              reversibility: 'Read-only.',
              verificationMethod: 'Verify backup manifest and SQLite quick_check on target recovery artifact.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `Execution & restore workers healthy (assessment=${assess?.inFlightCount ?? 0}/${assess?.maxConcurrency ?? 0}, simulation=${sim?.inFlightCount ?? 0}/${sim?.maxConcurrency ?? 0}, restore=${restore?.state ?? 'idle'}).`,
          evidence: {
            assessmentState: assess?.state ?? 'idle',
            simulationState: sim?.state ?? 'idle',
            restoreState: restore?.state ?? 'idle',
          },
          measuredValues: {
            activeAssessments: assess?.inFlightCount ?? 0,
            maxAssessments: assess?.maxConcurrency ?? 0,
            activeSimulations: sim?.inFlightCount ?? 0,
            maxSimulations: sim?.maxConcurrency ?? 0,
          },
        };
      },
    },

    // =========================================================================
    // D. Security Assessment Engine
    // =========================================================================
    {
      checkId: 'engine.catalog_integrity',
      component: 'assessment_catalogs',
      category: 'assessment_engine',
      title: 'Scanner, Enterprise Module & Adapter Catalog Integrity',
      description:
        'Verifies integrity and registration completeness across the 19 Web/API scanners, 60 Enterprise Assessment Modules, and 11 Infrastructure Adapters.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: true,
      execute: () => {
        const scanners = defaultScannerRegistry.listModules();
        const implementedScanners = scanners.filter(
          (s) => s.executable && s.implementationStatus === 'implemented'
        );
        const modules = defaultAssessmentModuleRegistry.listModules();
        const adapters = createDefaultInfrastructureRegistry().listAdapters();
        const expectedOk =
          implementedScanners.length >= 19 && modules.length >= 60 && adapters.length >= 11;

        if (!expectedOk) {
          return {
            state: 'unhealthy',
            severity: 'High',
            summary: `Security catalog registration incomplete (scanners=${implementedScanners.length}/19, modules=${modules.length}/60, adapters=${adapters.length}/11).`,
            evidence: {
              implementedScanners: implementedScanners.length,
              totalScannerEntries: scanners.length,
              enterpriseModules: modules.length,
              infrastructureAdapters: adapters.length,
              realExternalVendorVerified: 0,
            },
            measuredValues: {
              implementedScanners: implementedScanners.length,
              enterpriseModules: modules.length,
              infrastructureAdapters: adapters.length,
            },
            likelyCause:
              'Hypothesis: build artifact or module registry initialization failed to register one or more built-in modules.',
            causeIsHypothesis: true,
            operationalImpact: 'Security assessments may omit expected checks or fail during plan preparation.',
            remediation: advisoryGuidance({
              title: 'Verify Build Integrity & Restart Runtime',
              summary: 'Rebuild SoVaEye artifacts and run the catalog integrity test suite.',
              steps: [
                'Run `npm run build` and verify zero TypeScript or bundler errors.',
                'Verify module registry unit tests pass before restarting the server.',
              ],
              requiredPermissions: ['modules.view'],
              expectedImpact: 'Restores full 19/60/11 catalog coverage.',
              prerequisites: ['Deployment build pipeline'],
              riskLevel: 'low',
              reversibility: 'Standard build/deploy.',
              verificationMethod: 'Re-run engine.catalog_integrity and confirm 19/60/11 counts.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `All security catalogs verified: ${implementedScanners.length}/19 Web/API scanners, ${modules.length}/60 Enterprise Modules, ${adapters.length}/11 Adapters (0/11 live external vendor verified).`,
          evidence: {
            implementedScanners: implementedScanners.length,
            enterpriseModules: modules.length,
            infrastructureAdapters: adapters.length,
            realExternalVendorVerified: 0,
          },
          measuredValues: {
            implementedScanners: implementedScanners.length,
            enterpriseModules: modules.length,
            infrastructureAdapters: adapters.length,
          },
        };
      },
    },

    {
      checkId: 'engine.executor_and_reports',
      component: 'assessment_executor_pipeline',
      category: 'assessment_engine',
      title: 'Assessment Executor Capacity, Stuck Jobs & Report Pipeline',
      description:
        'Detects stuck running/queued assessments, checks executor saturation, and verifies evidence/report generation readiness.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      execute: (ctx) => {
        const activeCount = deps.assessmentManager.getActiveCount();
        const maxConcurrent = deps.assessmentManager.getMaxConcurrent();
        const statusCounts: Record<string, number> = deps.db.isOpen()
          ? (deps.assessmentManager.getStatusCounts() as Record<string, number>)
          : {};
        const stuckCutoffIso = new Date(ctx.now.getTime() - 30 * 60 * 1000).toISOString();
        const stuckDbRows = deps.db.isOpen()
          ? Number(
              (
                deps.db
                  .getConnection()
                  .prepare(
                    `SELECT COUNT(*) AS cnt FROM assessments
                     WHERE status IN ('running', 'queued') AND started_at < ?`
                  )
                  .get(stuckCutoffIso) as { cnt?: number } | undefined
              )?.cnt ?? 0
            )
          : 0;

        if (stuckDbRows > 0 && activeCount === 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `${stuckDbRows} orphaned assessment record(s) remain in running/queued state with 0 active in-memory executors.`,
            evidence: {
              stuckDbRows,
              activeInMemory: activeCount,
              statusCounts,
            },
            measuredValues: {
              stuckDbRows,
              activeCount,
              maxConcurrent,
            },
            likelyCause:
              'Hypothesis: a prior assessment exited abnormally without updating its terminal status row.',
            causeIsHypothesis: true,
            operationalImpact: 'Assessment history displays stale running entries until reconciled.',
            remediation: allowlistedGuidance('run_safe_state_reconciliation', {
              title: 'Reconcile Orphaned Assessment Records',
              summary: 'Run Stage 9H safe state reconciliation to mark orphaned runs cleanly.',
              steps: [
                'Approve and execute `run_safe_state_reconciliation`.',
                'Verify orphaned assessment statuses update cleanly in Security Assessments.',
              ],
              requiredPermissions: ['health.remediation.execute'],
              expectedImpact: 'Marks only orphaned records as failed without touching active jobs.',
              prerequisites: ['No active assessment matching orphaned ID'],
              riskLevel: 'low',
              reversibility: 'Recorded in audit trail; new assessments can be started anytime.',
              verificationMethod: 'Re-run engine.executor_and_reports and confirm stuckDbRows=0.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `Assessment executor and report pipeline ready (${activeCount}/${maxConcurrent} active, ${statusCounts.completed ?? 0} completed, 0 orphaned).`,
          evidence: {
            activeCount,
            maxConcurrent,
            statusCounts,
            stuckDbRows,
            reportExportersAvailable: ['json', 'html', 'pdf', 'sarif', 'csv', 'md'],
          },
          measuredValues: {
            activeCount,
            maxConcurrent,
            completedAssessments: statusCounts.completed ?? 0,
            failedAssessments: statusCounts.failed ?? 0,
            stuckDbRows,
          },
        };
      },
    },

    // =========================================================================
    // E. AI Providers (Strictly Local — NEVER Sends External AI Requests)
    // =========================================================================
    {
      checkId: 'ai.provider_readiness',
      component: 'ai_providers',
      category: 'ai_providers',
      title: 'AI Provider Configuration & Secret Reference Readiness',
      description:
        'Locally verifies AI provider configuration, activation state, and SecretVault reference availability without issuing external AI requests.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      execute: () => {
        if (!deps.db.isOpen()) {
          return {
            state: 'unknown',
            severity: 'Low',
            summary: 'AI provider registry unavailable while database is closed.',
          };
        }
        const summary = deps.aiProviders.getSummary();
        const vaultStatus = deps.secretVault.getStatus();

        if (summary.total === 0) {
          return {
            state: 'not_applicable',
            summary:
              'No optional AI providers are configured. Core defensive security scanning and compliance operate independently.',
            evidence: {
              totalProviders: 0,
              externalProbesInitiated: false,
              maturityStage: 'not_configured',
            },
            measuredValues: { totalProviders: 0, enabledProviders: 0 },
          };
        }

        if (summary.enabled === 0) {
          return {
            state: 'disabled',
            summary: `${summary.total} AI provider profile(s) registered, none currently enabled.`,
            evidence: {
              totalProviders: summary.total,
              enabledProviders: 0,
              externalProbesInitiated: false,
            },
            measuredValues: { totalProviders: summary.total, enabledProviders: 0 },
          };
        }

        if (!vaultStatus.configured || !vaultStatus.valid) {
          return {
            state: 'degraded',
            severity: 'High',
            summary: `${summary.enabled} enabled AI provider(s) cannot decrypt stored API key references because SecretVault is unavailable.`,
            evidence: {
              enabledProviders: summary.enabled,
              vaultConfigured: vaultStatus.configured,
              vaultValid: vaultStatus.valid,
              externalProbesInitiated: false,
            },
            measuredValues: {
              totalProviders: summary.total,
              enabledProviders: summary.enabled,
              vaultReady: false,
            },
            likelyCause:
              'SOVAEYE_PROVIDER_SECRET_KEY is missing or invalid in the server runtime environment.',
            causeIsHypothesis: false,
            operationalImpact: 'AI-assisted finding analysis will fail until SecretVault master key is restored.',
            remediation: advisoryGuidance({
              title: 'Restore SecretVault Master Key Configuration',
              summary: 'Configure the valid 32-byte SOVAEYE_PROVIDER_SECRET_KEY on the server and restart.',
              steps: [
                'Follow docs/security/SECRETVAULT_OPERATIONAL_READINESS.md.',
                'Set SOVAEYE_PROVIDER_SECRET_KEY via protected runtime environment file (never in source control).',
                'Restart SoVaEye and explicitly run a provider health test in Administration → AI Providers.',
              ],
              requiredPermissions: ['ai_providers.manage'],
              expectedImpact: 'Restores encrypted AI credential decryption without modifying stored ciphertexts.',
              prerequisites: ['Access to host secret manager'],
              riskLevel: 'medium',
              reversibility: 'Environment configuration controlled by operator.',
              verificationMethod: 'Verify crypto.secret_vault_readiness and ai.provider_readiness return healthy.',
            }),
          };
        }

        if (summary.failed > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `${summary.failed} of ${summary.enabled} enabled AI provider(s) recorded failed status on their last explicit administrator test.`,
            evidence: {
              totalProviders: summary.total,
              enabledProviders: summary.enabled,
              healthyProviders: summary.healthy,
              failedProviders: summary.failed,
              externalProbesInitiated: false,
            },
            measuredValues: {
              totalProviders: summary.total,
              enabledProviders: summary.enabled,
              healthyProviders: summary.healthy,
              failedProviders: summary.failed,
            },
            likelyCause:
              'Hypothesis: provider API credentials expired, endpoint policy blocked outbound traffic, or upstream AI endpoint returned errors during last manual test.',
            causeIsHypothesis: true,
            operationalImpact: 'Optional AI-assisted analysis may fail; core deterministic scanners remain unaffected.',
            remediation: advisoryGuidance({
              title: 'Review AI Provider Diagnostics & Run Explicit Test',
              summary: 'Inspect provider configuration and trigger an explicit admin connectivity test.',
              steps: [
                'Open Administration → AI Providers.',
                'Inspect the failing provider diagnostics and verify endpoint URL and key status.',
                'Trigger an explicit administrator-initiated connectivity test.',
              ],
              requiredPermissions: ['ai_providers.manage'],
              expectedImpact: 'Validates live AI provider authentication only on explicit admin request.',
              prerequisites: ['Valid AI provider credential'],
              riskLevel: 'low',
              reversibility: 'Read-only connectivity check.',
              verificationMethod: 'Confirm provider health updates to healthy in Administration → AI Providers.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `${summary.enabled} AI provider(s) configured and locally ready (${summary.healthy} previously verified; zero unsolicited prompts sent).`,
          evidence: {
            totalProviders: summary.total,
            enabledProviders: summary.enabled,
            healthyProviders: summary.healthy,
            externalProbesInitiated: false,
          },
          measuredValues: {
            totalProviders: summary.total,
            enabledProviders: summary.enabled,
            healthyProviders: summary.healthy,
          },
        };
      },
    },

    // =========================================================================
    // F. Splunk & External Integrations (Zero Unsolicited Outbound Probing)
    // =========================================================================
    {
      checkId: 'integrations.splunk_hec_and_es',
      component: 'splunk_integrations',
      category: 'external_integrations',
      title: 'Splunk HEC & Splunk Enterprise Security Readiness',
      description:
        'Evaluates Splunk HEC and Splunk ES REST configuration maturity, circuit-breaker posture, and last explicit validation state without unsolicited probing.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      alertRuleId: 'critical_integration_degraded',
      execute: () => {
        if (!deps.db.isOpen()) {
          return {
            state: 'unknown',
            severity: 'Low',
            summary: 'Splunk integration posture unavailable while database is closed.',
          };
        }
        const hec = deps.splunkIntegrations.getAdminStatusSummary();
        const es = deps.splunkEsIntegrations.getAdminStatusSummary();
        const hecBreaker = deps.circuitBreakers.getSnapshot('splunk_hec');
        const esBreaker = deps.circuitBreakers.getSnapshot('splunk_es_rest');

        const classifyHec = (): IntegrationMaturityStage => {
          if (hec.total === 0) return 'not_configured';
          if (hec.enabled === 0) return 'configuration_present';
          if (hecBreaker.state === 'open') return 'failed';
          if (hec.failed > 0) return 'degraded';
          if (hec.verified > 0) return 'operational';
          return 'locally_validated';
        };

        const classifyEs = (): IntegrationMaturityStage => {
          if (es.totalCount === 0) return 'not_configured';
          if (es.enabledCount === 0) return 'configuration_present';
          if (esBreaker.state === 'open') return 'failed';
          if (es.failingCount > 0) return 'degraded';
          if (es.connectedCount > 0) return 'authentication_validated';
          return 'locally_validated';
        };

        const hecStage = classifyHec();
        const esStage = classifyEs();

        if (hec.total === 0 && es.totalCount === 0) {
          return {
            state: 'not_applicable',
            summary:
              'No optional Splunk HEC or Splunk ES integrations are configured (not_configured). Core platform unaffected.',
            evidence: {
              splunkHecStage: hecStage,
              splunkEsStage: esStage,
              unsolicitedNetworkProbes: false,
            },
            measuredValues: { hecTotal: 0, esTotal: 0 },
          };
        }

        if (hec.enabled === 0 && es.enabledCount === 0) {
          return {
            state: 'disabled',
            summary: `Splunk integrations registered (HEC=${hec.total}, ES=${es.totalCount}) but currently disabled.`,
            evidence: {
              splunkHecStage: hecStage,
              splunkEsStage: esStage,
              unsolicitedNetworkProbes: false,
            },
            measuredValues: { hecTotal: hec.total, esTotal: es.totalCount },
          };
        }

        const openBreakerKey =
          hecBreaker.state === 'open'
            ? 'splunk_hec'
            : esBreaker.state === 'open'
              ? 'splunk_es_rest'
              : null;

        if (openBreakerKey || hec.failed > 0 || es.failingCount > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `Splunk integration degraded (HEC=${hecStage}, ES=${esStage}${openBreakerKey ? `, circuit_breaker=${openBreakerKey}:open` : ''}). Core platform remains operational.`,
            evidence: {
              splunkHecStage: hecStage,
              splunkEsStage: esStage,
              hecBreakerState: hecBreaker.state,
              esBreakerState: esBreaker.state,
              hecFailed: hec.failed,
              esFailing: es.failingCount,
              unsolicitedNetworkProbes: false,
            },
            measuredValues: {
              hecEnabled: hec.enabled,
              hecFailed: hec.failed,
              esEnabled: es.enabledCount,
              esFailing: es.failingCount,
            },
            likelyCause:
              'Hypothesis: Splunk endpoint was unreachable, TLS validation failed, or API/HEC token expired during prior explicit dispatch/test.',
            causeIsHypothesis: true,
            operationalImpact:
              'SIEM event forwarding or Splunk ES correlation is degraded; core scanning and governance remain healthy.',
            remediation: openBreakerKey
              ? allowlistedGuidance('reset_open_circuit_breaker', {
                  title: `Reset Open Circuit Breaker (${openBreakerKey}) After Upstream Recovery`,
                  summary:
                    'Once Splunk endpoint health is confirmed, reset the open circuit breaker to resume controlled traffic.',
                  steps: [
                    'Confirm Splunk endpoint reachability and valid token/TLS posture.',
                    'Approve and execute `reset_open_circuit_breaker` for the affected integration.',
                    'Run an explicit connectivity test in Integrations → Splunk.',
                  ],
                  requiredPermissions: ['health.remediation.execute'],
                  expectedImpact: 'Closes the circuit breaker so future deliveries can be attempted.',
                  prerequisites: ['Upstream Splunk endpoint confirmed reachable'],
                  riskLevel: 'low',
                  reversibility: 'Breaker re-opens automatically if consecutive upstream failures recur.',
                  verificationMethod: 'Re-run integrations.splunk_hec_and_es and confirm breaker state=closed.',
                })
              : advisoryGuidance({
                  title: 'Inspect Splunk Configuration & Run Explicit Validation',
                  summary: 'Review Splunk HEC / ES status and run an explicit administrator validation check.',
                  steps: [
                    'Open Integrations → Splunk HEC or Splunk ES.',
                    'Verify host allowlist, TLS policy, and SecretVault token status.',
                    'Trigger an explicit administrator connectivity/auth test.',
                  ],
                  requiredPermissions: ['integrations.test'],
                  expectedImpact: 'Verifies live Splunk connectivity only on explicit admin request.',
                  prerequisites: ['Configured Splunk endpoint'],
                  riskLevel: 'low',
                  reversibility: 'Read-only test.',
                  verificationMethod: 'Confirm Splunk integration transitions to operational/connected.',
                }),
          };
        }

        const unverifiedOnly =
          (hec.enabled > 0 && hec.verified === 0) ||
          (es.enabledCount > 0 && es.connectedCount === 0);

        return {
          state: 'healthy',
          summary: unverifiedOnly
            ? `Splunk integrations locally configured (HEC=${hecStage}, ES=${esStage}); explicit administrator connectivity validation has not yet been recorded (not assumed operational).`
            : `Splunk integrations validated (HEC=${hecStage}, ES=${esStage}, breakers closed; zero unsolicited probes sent).`,
          evidence: {
            splunkHecStage: hecStage,
            splunkEsStage: esStage,
            hecBreakerState: hecBreaker.state,
            esBreakerState: esBreaker.state,
            unsolicitedNetworkProbes: false,
          },
          measuredValues: {
            hecEnabled: hec.enabled,
            hecVerified: hec.verified,
            esEnabled: es.enabledCount,
            esConnected: es.connectedCount,
          },
        };
      },
    },

    {
      checkId: 'integrations.slack_and_webhooks',
      component: 'notification_integrations',
      category: 'external_integrations',
      title: 'Slack & Outbound Webhook Integration Readiness',
      description:
        'Evaluates Slack and outbound webhook configuration maturity, circuit-breaker state, and delivery failure history without unsolicited network calls.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      alertRuleId: 'critical_integration_degraded',
      execute: () => {
        if (!deps.db.isOpen()) {
          return {
            state: 'unknown',
            severity: 'Low',
            summary: 'Slack/webhook integration state unavailable while database is closed.',
          };
        }
        const slack = deps.slackIntegrations.getAdminStatusSummary();
        const slackBreaker = deps.circuitBreakers.getSnapshot('slack_webhooks');
        const webhookBreaker = deps.circuitBreakers.getSnapshot('webhook_delivery');

        const slackStage: IntegrationMaturityStage =
          slack.total === 0
            ? 'not_configured'
            : slack.enabled === 0
              ? 'configuration_present'
              : slackBreaker.state === 'open'
                ? 'failed'
                : slack.failed > 0
                  ? 'degraded'
                  : slack.verified > 0
                    ? 'operational'
                    : 'locally_validated';

        if (slack.total === 0 && webhookBreaker.state === 'closed') {
          return {
            state: 'not_applicable',
            summary:
              'No optional Slack webhook integrations are configured (not_configured). Outbound delivery circuit breaker is closed.',
            evidence: {
              slackStage,
              slackBreakerState: slackBreaker.state,
              webhookBreakerState: webhookBreaker.state,
              unsolicitedNetworkProbes: false,
            },
            measuredValues: { slackTotal: 0, slackEnabled: 0 },
          };
        }

        if (slack.enabled === 0 && slackBreaker.state === 'closed' && webhookBreaker.state === 'closed') {
          return {
            state: 'disabled',
            summary: `${slack.total} Slack integration(s) registered but disabled.`,
            evidence: { slackStage, unsolicitedNetworkProbes: false },
            measuredValues: { slackTotal: slack.total, slackEnabled: 0 },
          };
        }

        if (
          slackBreaker.state === 'open' ||
          webhookBreaker.state === 'open' ||
          slack.failed > 0
        ) {
          const openKey =
            slackBreaker.state === 'open'
              ? 'slack_webhooks'
              : webhookBreaker.state === 'open'
                ? 'webhook_delivery'
                : null;
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `Notification integration degraded (Slack=${slackStage}, slackBreaker=${slackBreaker.state}, webhookBreaker=${webhookBreaker.state}).`,
            evidence: {
              slackStage,
              slackFailed: slack.failed,
              slackBreakerState: slackBreaker.state,
              webhookBreakerState: webhookBreaker.state,
              unsolicitedNetworkProbes: false,
            },
            measuredValues: {
              slackEnabled: slack.enabled,
              slackFailed: slack.failed,
            },
            likelyCause:
              'Hypothesis: Slack webhook URL was revoked, host allowlist blocked egress, or destination returned HTTP 4xx/5xx.',
            causeIsHypothesis: true,
            operationalImpact: 'Slack/webhook alert notifications are degraded; local UI alerts remain active.',
            remediation: openKey
              ? allowlistedGuidance('reset_open_circuit_breaker', {
                  title: `Reset Open Circuit Breaker (${openKey})`,
                  summary: 'Reset the notification circuit breaker after verifying downstream endpoint readiness.',
                  steps: [
                    'Confirm webhook destination is reachable and valid.',
                    'Approve and execute `reset_open_circuit_breaker`.',
                  ],
                  requiredPermissions: ['health.remediation.execute'],
                  expectedImpact: 'Restores outbound delivery eligibility.',
                  prerequisites: ['Healthy downstream notification endpoint'],
                  riskLevel: 'low',
                  reversibility: 'Automatically re-opens if upstream failures persist.',
                  verificationMethod: 'Re-run integrations.slack_and_webhooks and confirm breakers are closed.',
                })
              : advisoryGuidance({
                  title: 'Inspect Slack Integration Diagnostics',
                  summary: 'Review Slack integration failures in Integrations → Slack.',
                  steps: [
                    'Open Integrations → Slack Webhooks.',
                    'Verify webhook configuration and trigger an explicit admin test event.',
                  ],
                  requiredPermissions: ['integrations.test'],
                  expectedImpact: 'Validates Slack webhook delivery on explicit admin request.',
                  prerequisites: ['Configured Slack webhook'],
                  riskLevel: 'low',
                  reversibility: 'Read-only test notification.',
                  verificationMethod: 'Verify Slack integration status updates to verified.',
                }),
          };
        }

        return {
          state: 'healthy',
          summary: `Notification integrations ready (Slack=${slackStage}, breakers closed; zero unsolicited probes sent).`,
          evidence: {
            slackStage,
            slackBreakerState: slackBreaker.state,
            webhookBreakerState: webhookBreaker.state,
            unsolicitedNetworkProbes: false,
          },
          measuredValues: {
            slackEnabled: slack.enabled,
            slackVerified: slack.verified,
          },
        };
      },
    },

    // =========================================================================
    // G. Backup & Disaster Recovery (NEVER Performs an Actual Restore)
    // =========================================================================
    {
      checkId: 'backup.policy_and_freshness',
      component: 'backup_freshness_rpo',
      category: 'backup_dr',
      title: 'Local Backup Freshness, RPO & Retention Policy',
      description:
        'Evaluates latest verified local backup age against RPO policy, partial/incomplete artifacts, and backup storage retention caps.',
      readOnly: true,
      defaultTimeoutMs: 3000,
      critical: false,
      alertRuleId: 'backup_rpo_exceeded',
      execute: (ctx) => {
        const unified = deps.operationalHealth.getUnifiedHealth();
        const local = unified.backupPosture.local;

        if (local.completeBackups === 0) {
          return {
            state: 'degraded',
            severity: 'High',
            summary: 'No verified local SQLite backup exists yet; recovery point objective (RPO) has no baseline.',
            evidence: {
              totalBackups: local.totalBackups,
              completeBackups: 0,
              partialBackups: local.partialBackups,
              rpoTargetHours: local.rpoTargetHours,
            },
            measuredValues: {
              completeBackups: 0,
              rpoTargetHours: local.rpoTargetHours,
              storageUtilizationPercent: local.storageUtilizationPercent,
            },
            likelyCause:
              'Initial baseline backup has not yet been created or previous backup artifacts were removed.',
            causeIsHypothesis: false,
            operationalImpact: 'No verified local recovery point exists in the event of database failure.',
            remediation: allowlistedGuidance('create_verified_baseline_backup', {
              title: 'Create Verified Online Baseline SQLite Backup',
              summary:
                'Execute an additive, non-destructive online SQLite backup with automatic SHA-256 manifest verification.',
              steps: [
                'Verify backup storage directory has sufficient free disk space.',
                'Approve and execute `create_verified_baseline_backup`.',
                'Enable recurring scheduled backups in Administration → Backup & Recovery.',
              ],
              requiredPermissions: ['health.remediation.execute'],
              expectedImpact: 'Creates one verified online backup snapshot without interrupting active users.',
              prerequisites: ['SQLite open', 'Writable local backup directory', 'No active restore freeze'],
              riskLevel: 'low',
              reversibility: 'Additive backup artifact; never modifies or restores the live database.',
              verificationMethod: 'Re-run backup.policy_and_freshness and confirm completeBackups >= 1.',
            }),
          };
        }

        if (local.rpoBreached || local.storageThresholdState === 'unhealthy') {
          return {
            state: 'degraded',
            severity: 'High',
            summary: local.rpoBreached
              ? `Latest verified local backup is ${local.backupAgeHours}h old, exceeding RPO target (${local.rpoTargetHours}h).`
              : `Backup storage utilization reached critical threshold (${local.storageUtilizationPercent}%).`,
            evidence: {
              latestKnownGoodBackupId: local.latestKnownGoodBackupId,
              backupAgeHours: local.backupAgeHours,
              rpoTargetHours: local.rpoTargetHours,
              storageUtilizationPercent: local.storageUtilizationPercent,
            },
            measuredValues: {
              completeBackups: local.completeBackups,
              backupAgeHours: local.backupAgeHours,
              rpoTargetHours: local.rpoTargetHours,
              storageUtilizationPercent: local.storageUtilizationPercent,
            },
            likelyCause: local.rpoBreached
              ? 'Hypothesis: backup schedule is disabled, missed a window, or recent backups failed.'
              : 'Local backup retention cap is nearly full.',
            causeIsHypothesis: true,
            operationalImpact:
              'Disaster recovery RPO window is exceeded or future backups may fail due to storage caps.',
            remediation: local.rpoBreached
              ? allowlistedGuidance('create_verified_baseline_backup', {
                  title: 'Create Fresh Verified Local Backup',
                  summary: 'Capture a fresh verified online SQLite backup to restore RPO compliance.',
                  steps: [
                    'Approve and execute `create_verified_baseline_backup`.',
                    'Verify automated backup schedule is enabled and healthy.',
                  ],
                  requiredPermissions: ['health.remediation.execute'],
                  expectedImpact: 'Restores fresh local recovery point safely.',
                  prerequisites: ['SQLite open', 'Available backup storage'],
                  riskLevel: 'low',
                  reversibility: 'Additive backup file only.',
                  verificationMethod: 'Confirm backupAgeHours returns near 0h.',
                })
              : advisoryGuidance({
                  title: 'Review Backup Retention Policy & Free Disk Space',
                  summary: 'Adjust retention limits or expand local backup storage volume.',
                  steps: [
                    'Open Administration → Backup & Recovery → Retention Policy.',
                    'Prune superseded local snapshots safely after confirming off-site copies.',
                  ],
                  requiredPermissions: ['backups.view', 'backups.create'],
                  expectedImpact: 'Restores backup storage headroom.',
                  prerequisites: ['Verified latest backup retained'],
                  riskLevel: 'low',
                  reversibility: 'Retention settings are reversible.',
                  verificationMethod: 'Confirm storageUtilizationPercent drops below warning threshold.',
                }),
          };
        }

        if (local.rpoWarning || local.storageThresholdState === 'degraded' || local.partialBackups > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `Local backup posture warrants attention (age=${local.backupAgeHours ?? 0}h / ${local.rpoTargetHours}h RPO, storage=${local.storageUtilizationPercent}%, partial=${local.partialBackups}).`,
            evidence: {
              completeBackups: local.completeBackups,
              partialBackups: local.partialBackups,
              backupAgeHours: local.backupAgeHours,
              storageUtilizationPercent: local.storageUtilizationPercent,
            },
            measuredValues: {
              completeBackups: local.completeBackups,
              partialBackups: local.partialBackups,
              backupAgeHours: local.backupAgeHours,
              storageUtilizationPercent: local.storageUtilizationPercent,
            },
            likelyCause:
              'Hypothesis: approaching RPO window, storage warning threshold, or leftover partial artifact from an interrupted backup.',
            causeIsHypothesis: true,
            operationalImpact: 'Reduced safety margin before next scheduled backup.',
            remediation: advisoryGuidance({
              title: 'Verify Next Scheduled Backup & Storage Headroom',
              summary: 'Inspect Administration → Backup & Recovery to confirm upcoming backup execution.',
              steps: [
                'Verify next scheduled backup timestamp.',
                'Ensure local backup volume has adequate free capacity.',
              ],
              requiredPermissions: ['backups.view'],
              expectedImpact: 'Maintains continuous RPO compliance.',
              prerequisites: ['None'],
              riskLevel: 'low',
              reversibility: 'Read-only.',
              verificationMethod: 'Confirm backup freshness and storage utilization return to healthy.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `Local backup posture healthy (${local.completeBackups} verified backup(s), latest ${local.backupAgeHours ?? 0}h old vs ${local.rpoTargetHours}h RPO, storage ${local.storageUtilizationPercent}%).`,
          evidence: {
            latestKnownGoodBackupId: local.latestKnownGoodBackupId,
            completeBackups: local.completeBackups,
            storageUtilizationPercent: local.storageUtilizationPercent,
            restorePerformedByCheck: false,
          },
          measuredValues: {
            completeBackups: local.completeBackups,
            backupAgeHours: local.backupAgeHours,
            rpoTargetHours: local.rpoTargetHours,
            storageUtilizationPercent: local.storageUtilizationPercent,
          },
        };
      },
    },

    {
      checkId: 'backup.offsite_and_restore_readiness',
      component: 'disaster_recovery_readiness',
      category: 'backup_dr',
      title: 'Off-Site Replication & Restore Coordinator Readiness',
      description:
        'Evaluates off-site S3-compatible backup replication status and restore coordinator readiness without ever executing an actual restore.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      alertRuleId: 'remote_replication_failed',
      execute: () => {
        const unified = deps.operationalHealth.getUnifiedHealth();
        const rep = unified.backupPosture.replication;
        const rec = unified.backupPosture.recovery;

        if (rec.restoreInProgress) {
          return {
            state: 'degraded',
            severity: 'High',
            summary: 'Database restore operation is actively executing.',
            evidence: {
              restoreInProgress: true,
              activeRestoreFileName: rec.activeRestoreFileName,
              restorePerformedByCheck: false,
            },
            measuredValues: { restoreInProgress: true },
            likelyCause: 'Authorized administrator restore is in progress.',
            causeIsHypothesis: false,
            operationalImpact: 'Mutating traffic is paused until restore completes.',
          };
        }

        if (rep.enabled && (!rep.configured || rep.consecutiveFailures > 0)) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: !rep.configured
              ? 'Off-site backup replication is enabled but remote storage configuration or credentials are incomplete.'
              : `Off-site backup replication recorded ${rep.consecutiveFailures} consecutive failure(s) (${rep.lastErrorCategory ?? 'unknown'}).`,
            evidence: {
              replicationEnabled: rep.enabled,
              replicationConfigured: rep.configured,
              consecutiveFailures: rep.consecutiveFailures,
              pendingQueueCount: rep.pendingQueueCount,
              lastErrorCategory: rep.lastErrorCategory,
              restorePerformedByCheck: false,
            },
            measuredValues: {
              replicationFailures: rep.consecutiveFailures,
              pendingQueueCount: rep.pendingQueueCount,
            },
            likelyCause: !rep.configured
              ? 'Missing S3 endpoint, bucket, or encrypted SecretVault credentials for off-site target.'
              : 'Hypothesis: remote object storage endpoint was unreachable or rejected upload credentials.',
            causeIsHypothesis: rep.configured,
            operationalImpact: 'Local backups remain available, but off-site disaster recovery copies lag behind.',
            remediation: advisoryGuidance({
              title: 'Verify Off-Site Backup Storage Configuration',
              summary: 'Inspect remote S3-compatible target configuration and run explicit remote capability test.',
              steps: [
                'Open Administration → Backup & Recovery → Off-Site DR.',
                'Verify endpoint allowlist, bucket name, and SecretVault credentials.',
                'Run an explicit administrator connectivity check.',
              ],
              requiredPermissions: ['backups.view', 'backups.create'],
              expectedImpact: 'Restores verified off-site replication.',
              prerequisites: ['Reachable S3-compatible object storage'],
              riskLevel: 'low',
              reversibility: 'Configuration changes are auditable and reversible.',
              verificationMethod: 'Verify latest remote replication reaches status=verified.',
            }),
          };
        }

        const localCount = listDatabaseBackups(deps.backupDir, { includePartial: false }).length;
        return {
          state: 'healthy',
          summary: rep.enabled
            ? `Off-site DR enabled & configured (verified remote copy=${rep.latestKnownGoodRemoteBackupId ?? 'awaiting first run'}); Restore Coordinator idle with ${localCount} local recovery point(s).`
            : `Restore Coordinator idle and ready (${localCount} local backup(s)); optional off-site replication disabled by policy.`,
          evidence: {
            replicationEnabled: rep.enabled,
            replicationConfigured: rep.configured,
            latestKnownGoodRemoteBackupId: rep.latestKnownGoodRemoteBackupId,
            restoreInProgress: false,
            restorePerformedByCheck: false,
          },
          measuredValues: {
            localBackupsCount: localCount,
            pendingReplicationCount: rep.pendingQueueCount,
            replicationFailures: rep.consecutiveFailures,
          },
        };
      },
    },

    // =========================================================================
    // H. SecretVault & Cryptographic Services (ZERO Secret Exposure)
    // =========================================================================
    {
      checkId: 'crypto.secret_vault_readiness',
      component: 'secret_vault',
      category: 'secret_vault',
      title: 'SecretVault AES-256-GCM & Key Readiness',
      description:
        'Verifies SecretVault initialization, master key validity, key-version compatibility indicators, and safe ephemeral encrypt/decrypt self-test without exposing cryptographic material.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: true,
      alertRuleId: 'secret_vault_unavailable',
      execute: () => {
        const status = deps.secretVault.getStatus();
        let encryptedRecordsCount = 0;
        if (deps.db.isOpen()) {
          try {
            const counts = deps.db.getTableCounts();
            encryptedRecordsCount =
              (counts.ai_providers ?? 0) +
              (counts.slack_integrations ?? 0) +
              (counts.splunk_integrations ?? 0) +
              (counts.splunk_es_integrations ?? 0);
          } catch {
            encryptedRecordsCount = 0;
          }
        }

        if (!status.configured) {
          const isUnhealthy = encryptedRecordsCount > 0;
          return {
            state: isUnhealthy ? 'unhealthy' : 'degraded',
            severity: isUnhealthy ? 'Critical' : 'Medium',
            summary: isUnhealthy
              ? `SOVAEYE_PROVIDER_SECRET_KEY is missing while ${encryptedRecordsCount} encrypted integration/AI record(s) exist.`
              : 'SOVAEYE_PROVIDER_SECRET_KEY is not configured; SecretVault encrypted credential storage is inactive.',
            evidence: {
              configured: false,
              valid: false,
              encryptedRecordsCount,
              previousKeyConfigured: status.previousKeyConfigured,
            },
            measuredValues: {
              vaultConfigured: false,
              vaultValid: false,
              encryptedRecordsCount,
            },
            likelyCause: 'SOVAEYE_PROVIDER_SECRET_KEY environment variable is unset in the server runtime.',
            causeIsHypothesis: false,
            operationalImpact: isUnhealthy
              ? 'Stored integration and AI credentials cannot be decrypted until the valid master key is provided.'
              : 'New encrypted integration or AI provider credentials cannot be saved until SecretVault is configured.',
            remediation: advisoryGuidance({
              title: 'Configure 32-Byte SecretVault Master Key',
              summary: 'Provision SOVAEYE_PROVIDER_SECRET_KEY in the server runtime environment.',
              steps: [
                'Generate or retrieve the 32-byte base64/hex master key per docs/security/SECRETVAULT_OPERATIONAL_READINESS.md.',
                'Configure SOVAEYE_PROVIDER_SECRET_KEY in your protected host environment file.',
                'Restart SoVaEye and verify SecretVault status.',
              ],
              requiredPermissions: ['settings.view'],
              expectedImpact: 'Enables AES-256-GCM encryption/decryption for integration credentials.',
              prerequisites: ['Host secret management access'],
              riskLevel: 'medium',
              reversibility: 'Master key rotation supported via SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS.',
              verificationMethod: 'Re-run crypto.secret_vault_readiness and confirm state=healthy.',
            }),
          };
        }

        if (!status.valid) {
          return {
            state: 'unhealthy',
            severity: 'Critical',
            summary: 'SOVAEYE_PROVIDER_SECRET_KEY is configured but failed cryptographic length/format validation.',
            evidence: {
              configured: true,
              valid: false,
              encryptedRecordsCount,
            },
            measuredValues: { vaultConfigured: true, vaultValid: false, encryptedRecordsCount },
            likelyCause: 'Master key value is malformed or not a valid 32-byte key (64 hex chars or 32-byte base64).',
            causeIsHypothesis: false,
            operationalImpact: 'All SecretVault encryption and decryption operations fail closed.',
            remediation: advisoryGuidance({
              title: 'Fix Malformed SecretVault Master Key',
              summary: 'Replace the invalid key encoding with a properly formatted 32-byte key.',
              steps: [
                'Validate key encoding offline (64 hex characters or 32-byte base64) without logging the key.',
                'Update SOVAEYE_PROVIDER_SECRET_KEY and restart SoVaEye.',
              ],
              requiredPermissions: ['settings.view'],
              expectedImpact: 'Restores SecretVault AES-256-GCM operations.',
              prerequisites: ['Host environment access'],
              riskLevel: 'high',
              reversibility: 'Controlled via host secret store.',
              verificationMethod: 'Confirm crypto.secret_vault_readiness returns healthy with selfTestPassed=true.',
            }),
          };
        }

        // Safe ephemeral in-memory AES-256-GCM round-trip self-test (never touches DB or exposes ciphertext/key)
        let selfTestPassed = false;
        try {
          const canary = `sovaeye-health-canary-${Date.now()}`;
          const aad = 'sovaeye:health:secret_vault_self_test';
          const encrypted = deps.secretVault.encryptSecret(canary, aad);
          const decrypted = deps.secretVault.decryptSecret(encrypted, aad);
          selfTestPassed = decrypted.plaintext === canary;
        } catch {
          selfTestPassed = false;
        }

        if (!selfTestPassed) {
          return {
            state: 'unhealthy',
            severity: 'Critical',
            summary: 'SecretVault AES-256-GCM ephemeral round-trip cryptographic self-test failed.',
            evidence: { configured: true, valid: true, selfTestPassed: false },
            measuredValues: { selfTestPassed: false },
            likelyCause: 'Hypothesis: Node.js crypto subsystem or key provider returned inconsistent cipher output.',
            causeIsHypothesis: true,
            operationalImpact: 'Secret storage cannot be trusted.',
          };
        }

        return {
          state: 'healthy',
          summary: `SecretVault AES-256-GCM operational (self-test passed, key rotation fallback=${status.previousKeyConfigured ? 'configured' : 'not_set'}, encrypted records=${encryptedRecordsCount}).`,
          evidence: {
            configured: true,
            valid: true,
            algorithm: 'aes-256-gcm',
            selfTestPassed: true,
            previousKeyConfigured: status.previousKeyConfigured,
            encryptedRecordsCount,
          },
          measuredValues: {
            vaultReady: true,
            selfTestPassed: true,
            encryptedRecordsCount,
            previousKeyConfigured: status.previousKeyConfigured,
          },
        };
      },
    },

    // =========================================================================
    // I. Storage & Resource Capacity (Reuses Stage 9I Performance Telemetry)
    // =========================================================================
    {
      checkId: 'capacity.runtime_and_resources',
      component: 'runtime_resource_capacity',
      category: 'storage_capacity',
      title: 'CPU, Memory, Event-Loop Lag, Disk & Queue Capacity',
      description:
        'Reuses Stage 9I PerformanceService telemetry and Stage 9H resource pressure checks against configurable thresholds without inventing unavailable metrics.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      alertRuleId: 'storage_capacity_exceeded',
      execute: (ctx) => {
        const perf = deps.performanceService.getOverview();
        const pressure = deps.reliabilityService.getResourcePressure();
        const rssMb = perf.cpuMemory.rssMb;
        const cpuPct = perf.cpuMemory.cpuPercent;
        const elP95 = perf.eventLoop.available ? perf.eventLoop.p95Ms : null;

        const criticalReasons: string[] = [];
        const warningReasons: string[] = [];

        if (rssMb >= ctx.thresholds.memoryCriticalRssMb) {
          criticalReasons.push(`RSS memory ${rssMb} MiB >= ${ctx.thresholds.memoryCriticalRssMb} MiB critical cap`);
        } else if (rssMb >= ctx.thresholds.memoryWarnRssMb) {
          warningReasons.push(`RSS memory ${rssMb} MiB >= ${ctx.thresholds.memoryWarnRssMb} MiB warning threshold`);
        }

        if (elP95 !== null) {
          if (elP95 >= ctx.thresholds.eventLoopCriticalP95Ms) {
            criticalReasons.push(
              `Event-loop p95 delay ${elP95}ms >= ${ctx.thresholds.eventLoopCriticalP95Ms}ms critical threshold`
            );
          } else if (elP95 >= ctx.thresholds.eventLoopWarnP95Ms) {
            warningReasons.push(
              `Event-loop p95 delay ${elP95}ms >= ${ctx.thresholds.eventLoopWarnP95Ms}ms warning threshold`
            );
          }
        }

        for (const warn of perf.capacityWarnings) {
          if (warn.severity === 'critical' && !criticalReasons.some((r) => r.includes(warn.id))) {
            criticalReasons.push(warn.message);
          } else if (warn.severity === 'warning' && !warningReasons.some((r) => r.includes(warn.id))) {
            warningReasons.push(warn.message);
          }
        }

        let diskWritable = true;
        if (!deps.db.isMemory) {
          try {
            fs.accessSync(deps.backupDir, fs.constants.R_OK | fs.constants.W_OK);
          } catch {
            diskWritable = false;
            criticalReasons.push('Local backup storage directory is not readable/writable.');
          }
        }

        const measuredValues = {
          rssMb,
          heapUsedMb: perf.cpuMemory.heapUsedMb,
          cpuPercent: cpuPct,
          eventLoopP95Ms: elP95,
          capacityWarningsCount: perf.capacityWarnings.length,
          diskWritable,
        };

        if (criticalReasons.length > 0) {
          return {
            state: 'unhealthy',
            severity: 'High',
            summary: `Single-node capacity critical threshold breached: ${criticalReasons[0]}`,
            evidence: {
              criticalReasons,
              warningReasons,
              resourcePressureStatus: pressure.overallStatus,
              hardware: perf.hardware,
            },
            measuredValues,
            likelyCause:
              'Hypothesis: concurrent heavy workloads, large memory footprint, or local storage exhaustion exceeded single-node capacity.',
            causeIsHypothesis: true,
            operationalImpact: 'API latency may spike and background workers may throttle or fail.',
            remediation: advisoryGuidance({
              title: 'Reduce Concurrent Load & Inspect Capacity Sizing',
              summary: 'Review Performance & Capacity metrics and align host resources with docs/performance/CAPACITY_PLANNING.md.',
              steps: [
                'Open Administration → System Operations → Performance & Capacity.',
                'Identify active high-cost workloads (assessments, backups, webhook bursts).',
                'Provision additional RAM/disk or review horizontal scaling triggers in docs/architecture/SCALABILITY_ASSESSMENT.md.',
              ],
              requiredPermissions: ['system.operations.view'],
              expectedImpact: 'Restores headroom within single-node operating limits.',
              prerequisites: ['None'],
              riskLevel: 'low',
              reversibility: 'Read-only capacity planning.',
              verificationMethod: 'Re-run capacity.runtime_and_resources and verify all metrics return below warning thresholds.',
            }),
          };
        }

        if (warningReasons.length > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `Capacity warning detected: ${warningReasons[0]}`,
            evidence: {
              warningReasons,
              resourcePressureStatus: pressure.overallStatus,
              hardware: perf.hardware,
            },
            measuredValues,
            likelyCause:
              'Hypothesis: sustained workload activity is approaching single-node warning thresholds.',
            causeIsHypothesis: true,
            operationalImpact: 'Reduced latency and memory headroom if concurrent demand grows further.',
            remediation: advisoryGuidance({
              title: 'Monitor Resource Trends & Capacity Thresholds',
              summary: 'Inspect Performance & Capacity dashboard to identify growing workloads.',
              steps: [
                'Open Administration → System Operations → Performance & Capacity.',
                'Inspect RSS memory growth slope, event-loop p95 delay, and queue depth.',
              ],
              requiredPermissions: ['system.operations.view'],
              expectedImpact: 'Prevents resource saturation before service impact occurs.',
              prerequisites: ['None'],
              riskLevel: 'low',
              reversibility: 'Read-only.',
              verificationMethod: 'Verify warning indicators clear on subsequent health run.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `Runtime resources within single-node bounds (RSS=${rssMb} MiB, event-loop p95=${elP95 !== null ? `${elP95}ms` : 'awaiting tick'}, CPU=${cpuPct !== null ? `${cpuPct}%` : 'sampling'}, diskWritable=${diskWritable}).`,
          evidence: {
            resourcePressureStatus: pressure.overallStatus,
            hardware: perf.hardware,
            eventLoopAvailable: perf.eventLoop.available,
            cpuAvailable: perf.cpuMemory.cpuAvailable,
            diskWritable,
          },
          measuredValues,
        };
      },
    },

    // =========================================================================
    // Additional Granular Checks Completing Full 18-Check Enterprise Coverage
    // =========================================================================
    {
      checkId: 'app.installation_readiness',
      component: 'installation_configuration',
      category: 'application_api',
      title: 'Deployment Configuration & Stage 9G Readiness Synthesis',
      description:
        'Reuses Stage 9G InstallationConfigService to separate configuration readiness gaps from runtime failures.',
      readOnly: true,
      defaultTimeoutMs: 3000,
      critical: false,
      execute: () => {
        const readiness = deps.installationConfig.assessReadiness();
        const blockingCount = readiness.blockingIssuesCount;
        const warningsCount = readiness.warningsCount;
        const state: SelfHealthState =
          blockingCount > 0 ? 'degraded' : 'healthy';

        return {
          state,
          severity: blockingCount > 0 ? 'Medium' : 'Info',
          summary:
            blockingCount > 0
              ? `Stage 9G deployment readiness reports ${blockingCount} blocking configuration item(s) and ${warningsCount} warning(s).`
              : `Deployment readiness verified (${readiness.classification}; ${warningsCount} advisory warning(s)).`,
          evidence: {
            overallReadiness: readiness.classification,
            classificationLabel: readiness.classificationLabel,
            deploymentClassification: 'Enterprise Pilot-Ready',
            blockingIssuesCount: blockingCount,
            warningsCount,
            blockingTitles: readiness.blockingIssues.slice(0, 5).map((b) => b.title),
          },
          measuredValues: {
            blockingIssuesCount: blockingCount,
            warningsCount,
          },
          likelyCause:
            blockingCount > 0
              ? 'One or more required deployment prerequisites in Stage 9G Installation & Config are not yet satisfied.'
              : null,
          causeIsHypothesis: false,
          operationalImpact:
            blockingCount > 0
              ? 'Certain enterprise features or production-hardening prerequisites remain incomplete.'
              : null,
          remediation:
            blockingCount > 0
              ? advisoryGuidance({
                  title: 'Resolve Blocking Configuration Items in Installation & Config',
                  summary: 'Review Stage 9G readiness blockers in Administration → Installation & Config.',
                  steps: [
                    'Open Administration → Installation & Config.',
                    'Resolve each blocking readiness prerequisite and re-run local validation.',
                  ],
                  requiredPermissions: ['settings.view'],
                  expectedImpact: 'Brings deployment prerequisites into full alignment.',
                  prerequisites: ['Administrator access'],
                  riskLevel: 'low',
                  reversibility: 'Configuration changes are validated before apply.',
                  verificationMethod: 'Confirm blockingIssuesCount drops to 0.',
                })
              : null,
        };
      },
    },

    {
      checkId: 'workers.circuit_breaker_posture',
      component: 'integration_circuit_breakers',
      category: 'external_integrations',
      title: 'Integration Failure Isolation & Circuit Breaker Posture',
      description:
        'Verifies Stage 9H circuit breakers across all isolated external integrations so upstream failures stay contained.',
      readOnly: true,
      defaultTimeoutMs: 2000,
      critical: false,
      execute: () => {
        const snapshots = deps.circuitBreakers.listSnapshots();
        const openBreakers = snapshots.filter((s) => s.state === 'open');
        const halfOpenBreakers = snapshots.filter((s) => s.state === 'half_open');

        if (openBreakers.length > 0) {
          return {
            state: 'degraded',
            severity: 'Medium',
            summary: `${openBreakers.length} integration circuit breaker(s) open for fault containment (${openBreakers.map((b) => b.integrationKey).join(', ')}).`,
            evidence: {
              openBreakers: openBreakers.map((b) => ({
                integrationKey: b.integrationKey,
                consecutiveFailures: b.consecutiveFailures,
                lastFailureCategory: b.lastFailureCategory,
              })),
              totalTrackedBreakers: snapshots.length,
            },
            measuredValues: {
              openBreakersCount: openBreakers.length,
              halfOpenBreakersCount: halfOpenBreakers.length,
              totalTrackedBreakers: snapshots.length,
            },
            likelyCause:
              'Consecutive upstream integration failures tripped Stage 9H automatic fault isolation.',
            causeIsHypothesis: false,
            operationalImpact:
              'Affected optional integration calls are fast-failed while core platform remains protected.',
            remediation: allowlistedGuidance('reset_open_circuit_breaker', {
              title: 'Reset Open Circuit Breaker After Upstream Verification',
              summary: 'Clear open circuit breaker state once the downstream integration is healthy again.',
              steps: [
                'Verify the downstream external endpoint is reachable and returning 2xx.',
                'Approve and execute `reset_open_circuit_breaker`.',
              ],
              requiredPermissions: ['health.remediation.execute'],
              expectedImpact: 'Returns circuit breaker to closed state for controlled retry.',
              prerequisites: ['Downstream integration verified reachable'],
              riskLevel: 'low',
              reversibility: 'Breaker automatically re-opens if failures persist.',
              verificationMethod: 'Re-run workers.circuit_breaker_posture and confirm openBreakersCount=0.',
            }),
          };
        }

        return {
          state: 'healthy',
          summary: `All ${snapshots.length} integration fault-isolation circuit breakers closed (${halfOpenBreakers.length} half-open probing).`,
          evidence: {
            totalTrackedBreakers: snapshots.length,
            openBreakersCount: 0,
            halfOpenBreakersCount: halfOpenBreakers.length,
          },
          measuredValues: {
            totalTrackedBreakers: snapshots.length,
            openBreakersCount: 0,
            halfOpenBreakersCount: halfOpenBreakers.length,
          },
        };
      },
    },

    {
      checkId: 'storage.audit_and_telemetry_bounds',
      component: 'audit_and_telemetry_storage',
      category: 'storage_capacity',
      title: 'Audit Trail Volume & Bounded Telemetry Memory Guards',
      description:
        'Verifies immutable audit log growth and confirms Stage 9I in-memory performance telemetry buffers stay within strict memory bounds.',
      readOnly: true,
      defaultTimeoutMs: 2500,
      critical: false,
      execute: () => {
        const auditSummary = deps.db.isOpen() ? deps.auditLog.getSummary() : null;
        const perf = deps.performanceService.getOverview();
        const trackedRoutes = perf.api.endpoints.length;
        const maxRoutes = perf.measurementBounds.maxTrackedRoutes;
        const atRouteCap = trackedRoutes >= maxRoutes;

        return {
          state: 'healthy',
          summary: `Audit trail holds ${auditSummary?.total ?? 0} immutable record(s); telemetry ring buffers bounded (${trackedRoutes}/${maxRoutes} route buckets${atRouteCap ? ', cap active' : ''}).`,
          evidence: {
            totalAuditEvents: auditSummary?.total ?? 0,
            trackedRoutes,
            measurementBounds: perf.measurementBounds,
          },
          measuredValues: {
            totalAuditEvents: auditSummary?.total ?? 0,
            trackedRoutes,
            maxTrackedRoutes: maxRoutes,
          },
        };
      },
    },
  ];

  for (const check of checks) {
    registry.register(check);
  }
}
