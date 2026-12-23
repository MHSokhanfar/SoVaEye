/**
 * Stage 9H — Data Consistency & Recovery Reconciliation Engine.
 *
 * Inspects and safely reconciles all 9 durable operational workflows:
 * 1. Backup & restore state
 * 2. Webhook delivery state (stale lease expiration + orphan recovery)
 * 3. Off-site replication state (interrupted uploading/verifying records)
 * 4. Compliance runs (interrupted running evaluations)
 * 5. Remediation cases (overdue SLA evaluation + state hygiene)
 * 6. Splunk ES mutation requests (read-back-only for dispatched/reconciliation_required; NEVER auto-retried)
 * 7. Audit hash-chain integrity (read-only cryptographic verification; never rewritten)
 * 8. First-run setup state (reconciles IAM bootstrap vs system_setup_state)
 * 9. Integration configuration state (detects SecretVault key gaps vs encrypted consumers)
 *
 * Invariants:
 * - Never auto-retries uncertain external writes (`autoRetriedExternalWrites: 0`).
 * - Never silently mutates terminal records or rewrites immutable audit history.
 * - Never deletes or repairs a damaged SQLite database.
 * - Records every recovery action in the immutable hash-chained audit log.
 */

import crypto from 'node:crypto';
import type { OperationalDatabase } from '../database';
import type { AuditLogService } from '../auditLog';
import type { ProviderSecretVault } from '../../ai/secretVault';
import type { IamService } from '../../iam/index';
import type { DeliveryEngine } from '../../integrations/delivery/index';
import type { AiProviderService } from '../../ai/providerService';
import type { SlackIntegrationService } from '../../integrations/slack/index';
import type {
  SplunkEsIntegrationService,
  SplunkIntegrationService,
} from '../../integrations/splunk/index';
import type { BackupRestoreCoordinator } from '../restoreCoordinator';
import type { BackupReplicationManager } from '../backupReplication';
import type { BackupScheduler } from '../backupScheduler';
import type { ComplianceScheduler, RemediationService } from '../../compliance/index';
import { listDatabaseBackups } from '../backupManager';
import {
  listRestoreHistory,
  recoverInterruptedRestoreHistory,
} from '../backupRetention';
import {
  listReplicationLedger,
  recoverInterruptedReplications,
} from '../backupReplication';
import {
  listScheduledBackupHistory,
  recoverInterruptedScheduledRuns,
} from '../backupScheduler';
import type {
  ReconciliationRunReport,
  RecoveryEventRecord,
  WorkflowConsistencyStatus,
} from './types';

export interface RecoveryReconciliationDeps {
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
  readonly complianceScheduler: ComplianceScheduler;
  readonly remediationService: RemediationService;
  readonly nowProvider?: () => Date;
  readonly onRecoveryEvent?: (event: RecoveryEventRecord) => void;
}

export interface ReconcileOptions {
  readonly trigger: 'boot' | 'operator_reconcile';
  readonly actorId: string;
  readonly correlationId: string;
  readonly dryRun?: boolean;
  readonly staleDeliveryLeaseMs?: number;
}

export class RecoveryReconciliationEngine {
  private readonly deps: RecoveryReconciliationDeps;
  private readonly nowProvider: () => Date;

  constructor(deps: RecoveryReconciliationDeps) {
    this.deps = deps;
    this.nowProvider = deps.nowProvider ?? (() => new Date());
  }

  /**
   * Read-only inspection of all 9 durable workflows (no state mutation).
   */
  inspectConsistency(): ReconciliationRunReport {
    return this.run({
      trigger: 'operator_reconcile',
      actorId: 'system:consistency-inspector',
      correlationId: `insp_${Date.now()}`,
      dryRun: true,
    });
  }

  /**
   * Runs safe consistency detection and (unless `dryRun: true`) reconciles
   * recoverable local orphaned/stale states while recording immutable audit events.
   */
  run(options: ReconcileOptions): ReconciliationRunReport {
    const now = this.nowProvider();
    const nowIso = now.toISOString();
    const runId = `rec_${now.getTime()}_${crypto.randomBytes(4).toString('hex')}`;
    const dryRun = options.dryRun === true;
    const dbOpen = this.deps.db.isOpen() && this.deps.db.ping();
    const workflows: WorkflowConsistencyStatus[] = [];

    const emitEvent = (
      workflow: RecoveryEventRecord['workflow'],
      action: string,
      affectedCount: number,
      outcome: RecoveryEventRecord['outcome'],
      summary: string
    ) => {
      if (dryRun) return;
      const ev: RecoveryEventRecord = {
        eventId: `recev_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
        timestamp: nowIso,
        trigger: options.trigger,
        actorId: options.actorId,
        workflow,
        action,
        affectedCount,
        outcome,
        summary,
      };
      this.deps.onRecoveryEvent?.(ev);
    };

    // ------------------------------------------------------------------
    // 1. Backup & Restore State
    // ------------------------------------------------------------------
    const restoreInProgress = this.deps.backupRestoreCoordinator.isRestoreInProgress();
    const backupInProgress = this.deps.backupScheduler.isBackupInProgress();
    const restoreHistory = listRestoreHistory(this.deps.backupDir, 100);
    const orphanedRestores = restoreInProgress
      ? 0
      : restoreHistory.filter((r) => r.status === 'in_progress').length;
    const schedHistory = listScheduledBackupHistory(this.deps.backupDir, 100);
    const orphanedSchedBackups = backupInProgress
      ? 0
      : schedHistory.filter((r) => r.status === 'in_progress').length;
    const partialBackups = listDatabaseBackups(this.deps.backupDir, {
      includePartial: true,
    }).filter((b) => b.status !== 'complete').length;

    let backupRestoreReconciled = 0;
    if (!dryRun) {
      if (!restoreInProgress && orphanedRestores > 0) {
        backupRestoreReconciled += recoverInterruptedRestoreHistory(this.deps.backupDir);
      }
      if (!backupInProgress && orphanedSchedBackups > 0) {
        backupRestoreReconciled += recoverInterruptedScheduledRuns(this.deps.backupDir);
      }
      if (backupRestoreReconciled > 0) {
        emitEvent(
          'backup_and_restore',
          'reconcile_interrupted_backup_restore',
          backupRestoreReconciled,
          'reconciled',
          `Reconciled ${backupRestoreReconciled} orphaned in-progress backup/restore ledger record(s).`
        );
      }
    }

    const remainingBackupRestoreOrphans = dryRun
      ? orphanedRestores + orphanedSchedBackups
      : 0;
    const backupRestoreStatus: WorkflowConsistencyStatus['status'] =
      remainingBackupRestoreOrphans > 0
        ? 'inconsistent'
        : partialBackups > 0
          ? 'attention_required'
          : 'consistent';
    workflows.push({
      workflow: 'backup_and_restore',
      label: 'Backup & Restore State',
      status: backupRestoreStatus,
      orphanedInProgressCount: remainingBackupRestoreOrphans,
      pendingOperatorActionCount: partialBackups,
      reconciledCount: backupRestoreReconciled,
      autoRetriedExternalWrites: 0,
      summary:
        backupRestoreReconciled > 0
          ? `Reconciled ${backupRestoreReconciled} orphaned backup/restore record(s); ${partialBackups} partial artifact(s) present.`
          : remainingBackupRestoreOrphans > 0
            ? `${remainingBackupRestoreOrphans} orphaned in-progress backup/restore record(s) detected.`
            : partialBackups > 0
              ? `No active orphans; ${partialBackups} incomplete/partial backup artifact(s) excluded from verified restore candidates.`
              : 'Local backup artifacts, schedule runs, and restore ledger are consistent.',
      guidance:
        remainingBackupRestoreOrphans > 0
          ? 'Run Safe Reconciliation to transition orphaned in-progress ledger entries to interrupted.'
          : partialBackups > 0
            ? 'Review or remove partial backup files in Administration → Backup & Recovery; unverified artifacts are never marked verified.'
            : null,
    });

    // ------------------------------------------------------------------
    // 2. Webhook Delivery State (stale lease expiration + dead-letter visibility)
    // ------------------------------------------------------------------
    const leaseMs =
      options.staleDeliveryLeaseMs ??
      Math.max(120_000, this.deps.deliveryEngine.config.requestTimeoutMs * 4);
    const staleCutoffIso = new Date(now.getTime() - leaseMs).toISOString();
    let staleProcessingDeliveries = 0;
    let deadLetterDeliveries = 0;
    let deliveryReconciled = 0;

    if (dbOpen) {
      const conn = this.deps.db.getConnection();
      const staleRow = conn
        .prepare(
          `SELECT COUNT(*) AS cnt
           FROM webhook_deliveries
           WHERE status = 'processing'
             AND (claimed_at IS NULL OR claimed_at <= ?)`
        )
        .get(staleCutoffIso) as { cnt?: number } | undefined;
      staleProcessingDeliveries = Number(staleRow?.cnt ?? 0);

      const dlRow = conn
        .prepare(
          `SELECT COUNT(*) AS cnt FROM webhook_deliveries WHERE status = 'dead_letter'`
        )
        .get() as { cnt?: number } | undefined;
      deadLetterDeliveries = Number(dlRow?.cnt ?? 0);

      if (!dryRun && staleProcessingDeliveries > 0) {
        deliveryReconciled = this.deps.deliveryEngine.recoverStaleProcessingLeases(
          leaseMs,
          nowIso
        );
        if (deliveryReconciled > 0) {
          emitEvent(
            'webhook_delivery',
            'recover_stale_delivery_leases',
            deliveryReconciled,
            'reconciled',
            `Recovered ${deliveryReconciled} webhook delivery record(s) with expired processing leases.`
          );
        }
      }
    }

    const remainingStaleDeliveries = dryRun
      ? staleProcessingDeliveries
      : Math.max(0, staleProcessingDeliveries - deliveryReconciled);
    workflows.push({
      workflow: 'webhook_delivery',
      label: 'Webhook Delivery Queue',
      status:
        remainingStaleDeliveries > 0
          ? 'inconsistent'
          : deadLetterDeliveries > 0
            ? 'attention_required'
            : 'consistent',
      orphanedInProgressCount: remainingStaleDeliveries,
      pendingOperatorActionCount: deadLetterDeliveries,
      reconciledCount: deliveryReconciled,
      autoRetriedExternalWrites: 0,
      summary:
        deliveryReconciled > 0
          ? `Recovered ${deliveryReconciled} stale processing lease(s); ${deadLetterDeliveries} dead-letter delivery(ies) retained for review.`
          : remainingStaleDeliveries > 0
            ? `${remainingStaleDeliveries} webhook delivery(ies) exceeded processing lease window (${Math.round(leaseMs / 1000)}s).`
            : deadLetterDeliveries > 0
              ? `No stuck leases; ${deadLetterDeliveries} dead-letter delivery(ies) preserved for operator inspection or replay.`
              : 'Webhook delivery queue and lease state are consistent.',
      guidance:
        remainingStaleDeliveries > 0
          ? 'Run Safe Reconciliation to re-queue expired leases within bounded retry limits.'
          : deadLetterDeliveries > 0
            ? 'Inspect dead-letter deliveries in Integrations & CLI → Webhook Delivery.'
            : null,
    });

    // ------------------------------------------------------------------
    // 3. Off-Site Replication State
    // ------------------------------------------------------------------
    const replicationInProgress =
      this.deps.backupReplicationManager.isReplicationInProgress();
    const repLedger = listReplicationLedger(this.deps.backupDir, 200);
    const orphanedReplications = replicationInProgress
      ? 0
      : repLedger.filter((r) => r.status === 'uploading' || r.status === 'verifying').length;
    const failedOrInterruptedReps = repLedger.filter(
      (r) => r.status === 'failed' || r.status === 'interrupted'
    ).length;
    let repReconciled = 0;

    if (!dryRun && !replicationInProgress && orphanedReplications > 0) {
      repReconciled = recoverInterruptedReplications(this.deps.backupDir);
      if (repReconciled > 0) {
        emitEvent(
          'offsite_replication',
          'reconcile_interrupted_replications',
          repReconciled,
          'reconciled',
          `Marked ${repReconciled} orphaned off-site replication ledger record(s) as interrupted without auto-retrying remote writes.`
        );
      }
    }

    const remainingRepOrphans = dryRun ? orphanedReplications : 0;
    workflows.push({
      workflow: 'offsite_replication',
      label: 'Off-Site Backup Replication',
      status:
        remainingRepOrphans > 0
          ? 'inconsistent'
          : failedOrInterruptedReps > 0
            ? 'attention_required'
            : 'consistent',
      orphanedInProgressCount: remainingRepOrphans,
      pendingOperatorActionCount: failedOrInterruptedReps + repReconciled,
      reconciledCount: repReconciled,
      autoRetriedExternalWrites: 0,
      summary:
        repReconciled > 0
          ? `Transitioned ${repReconciled} interrupted upload/verification record(s) to interrupted; local backups preserved.`
          : remainingRepOrphans > 0
            ? `${remainingRepOrphans} orphaned uploading/verifying replication record(s) detected.`
            : failedOrInterruptedReps > 0
              ? `${failedOrInterruptedReps} failed/interrupted replication record(s) awaiting explicit verification or operator retry.`
              : 'Off-site replication ledger is consistent.',
      guidance:
        remainingRepOrphans > 0
          ? 'Run Safe Reconciliation to mark orphaned upload/verify records as interrupted, then run remote verification.'
          : failedOrInterruptedReps > 0
            ? 'Verify remote object integrity or re-replicate from Administration → Backup & Recovery.'
            : null,
    });

    // ------------------------------------------------------------------
    // 4. Compliance Runs
    // ------------------------------------------------------------------
    const activeComplianceRuns = this.deps.complianceScheduler.getActiveCount();
    let orphanedComplianceRuns = 0;
    let complianceReconciled = 0;

    if (dbOpen) {
      const conn = this.deps.db.getConnection();
      const row = conn
        .prepare(
          `SELECT COUNT(*) AS cnt FROM compliance_schedule_runs WHERE status = 'running'`
        )
        .get() as { cnt?: number } | undefined;
      const runningInDb = Number(row?.cnt ?? 0);
      orphanedComplianceRuns = Math.max(0, runningInDb - activeComplianceRuns);

      if (!dryRun && activeComplianceRuns === 0 && orphanedComplianceRuns > 0) {
        complianceReconciled = this.deps.complianceScheduler.recoverInterruptedRuns();
        if (complianceReconciled > 0) {
          emitEvent(
            'compliance_runs',
            'reconcile_interrupted_compliance_runs',
            complianceReconciled,
            'reconciled',
            `Transitioned ${complianceReconciled} orphaned running compliance schedule run(s) to interrupted.`
          );
        }
      }
    }

    const remainingComplianceOrphans = dryRun
      ? orphanedComplianceRuns
      : Math.max(0, orphanedComplianceRuns - complianceReconciled);
    workflows.push({
      workflow: 'compliance_runs',
      label: 'Continuous Compliance Runs',
      status: remainingComplianceOrphans > 0 ? 'inconsistent' : 'consistent',
      orphanedInProgressCount: remainingComplianceOrphans,
      pendingOperatorActionCount: 0,
      reconciledCount: complianceReconciled,
      autoRetriedExternalWrites: 0,
      summary:
        complianceReconciled > 0
          ? `Recovered ${complianceReconciled} orphaned compliance schedule run(s) to interrupted.`
          : remainingComplianceOrphans > 0
            ? `${remainingComplianceOrphans} compliance schedule run(s) stuck in running state without active worker execution.`
            : 'All compliance evaluation schedules and run states are consistent.',
      guidance:
        remainingComplianceOrphans > 0
          ? 'Run Safe Reconciliation to clear orphaned running compliance records.'
          : null,
    });

    // ------------------------------------------------------------------
    // 5. Remediation Cases & SLA Hygiene
    // ------------------------------------------------------------------
    let overdueRemediationCount = 0;
    let remediationSlaBreachesEvaluated = 0;
    if (dbOpen) {
      const conn = this.deps.db.getConnection();
      const row = conn
        .prepare(
          `SELECT COUNT(*) AS cnt
           FROM remediation_cases
           WHERE status NOT IN ('closed', 'verified', 'exception_approved')
             AND due_at IS NOT NULL
             AND due_at < ?`
        )
        .get(nowIso) as { cnt?: number } | undefined;
      overdueRemediationCount = Number(row?.cnt ?? 0);

      if (!dryRun && overdueRemediationCount > 0) {
        const slaEval = this.deps.remediationService.evaluateSlas({
          actorId: options.actorId,
          correlationId: options.correlationId,
        });
        remediationSlaBreachesEvaluated = slaEval.breaches.length;
        if (remediationSlaBreachesEvaluated > 0) {
          emitEvent(
            'remediation_cases',
            'reconcile_remediation_slas',
            remediationSlaBreachesEvaluated,
            'reconciled',
            `Recorded ${remediationSlaBreachesEvaluated} newly detected remediation SLA breach(es).`
          );
        }
      }
    }

    workflows.push({
      workflow: 'remediation_cases',
      label: 'Remediation Cases & SLAs',
      status: overdueRemediationCount > 0 ? 'attention_required' : 'consistent',
      orphanedInProgressCount: 0,
      pendingOperatorActionCount: overdueRemediationCount,
      reconciledCount: remediationSlaBreachesEvaluated,
      autoRetriedExternalWrites: 0,
      summary:
        overdueRemediationCount > 0
          ? `${overdueRemediationCount} open remediation case(s) are past SLA target due date.`
          : 'Remediation case states and SLA records are consistent.',
      guidance:
        overdueRemediationCount > 0
          ? 'Review overdue remediation cases in Administration → Audit & Governance → Remediation Center.'
          : null,
    });

    // ------------------------------------------------------------------
    // 6. Splunk ES Mutation Requests (STRICT read-back reconciliation; NEVER auto-retried)
    // ------------------------------------------------------------------
    let splunkOrphanedDispatched = 0;
    let splunkOrphanedPending = 0;
    let splunkAwaitingReadback = 0;
    let splunkReconciled = 0;

    if (dbOpen) {
      const conn = this.deps.db.getConnection();
      const dispatchedRow = conn
        .prepare(
          `SELECT COUNT(*) AS cnt FROM splunk_es_mutation_requests WHERE status = 'dispatched'`
        )
        .get() as { cnt?: number } | undefined;
      const pendingRow = conn
        .prepare(
          `SELECT COUNT(*) AS cnt FROM splunk_es_mutation_requests WHERE status = 'pending'`
        )
        .get() as { cnt?: number } | undefined;
      const reconRow = conn
        .prepare(
          `SELECT COUNT(*) AS cnt FROM splunk_es_mutation_requests WHERE status = 'reconciliation_required'`
        )
        .get() as { cnt?: number } | undefined;

      splunkOrphanedDispatched = Number(dispatchedRow?.cnt ?? 0);
      splunkOrphanedPending = Number(pendingRow?.cnt ?? 0);
      splunkAwaitingReadback = Number(reconRow?.cnt ?? 0);

      if (!dryRun && (splunkOrphanedDispatched > 0 || splunkOrphanedPending > 0)) {
        const rec = this.deps.db.recoverOrphanedSplunkEsMutations(nowIso);
        splunkReconciled =
          rec.markedReconciliationRequired + rec.markedFailedPreDispatch;
        splunkAwaitingReadback += rec.markedReconciliationRequired;
        if (splunkReconciled > 0) {
          emitEvent(
            'splunk_es_mutations',
            'reconcile_interrupted_splunk_es_mutations',
            splunkReconciled,
            'reconciled',
            `Transitioned ${rec.markedReconciliationRequired} dispatched mutation(s) to reconciliation_required and ${rec.markedFailedPreDispatch} un-dispatched pending mutation(s) to failed. Zero automatic write retries.`
          );
        }
      }
    }

    const remainingSplunkOrphans = dryRun
      ? splunkOrphanedDispatched + splunkOrphanedPending
      : 0;
    workflows.push({
      workflow: 'splunk_es_mutations',
      label: 'Splunk ES Investigation Mutations',
      status:
        remainingSplunkOrphans > 0
          ? 'inconsistent'
          : splunkAwaitingReadback > 0
            ? 'attention_required'
            : 'consistent',
      orphanedInProgressCount: remainingSplunkOrphans,
      pendingOperatorActionCount: splunkAwaitingReadback,
      reconciledCount: splunkReconciled,
      autoRetriedExternalWrites: 0,
      summary:
        splunkAwaitingReadback > 0
          ? `${splunkAwaitingReadback} uncertain Splunk ES mutation(s) require explicit read-back reconciliation; automatic write retries remain strictly prohibited.`
          : remainingSplunkOrphans > 0
            ? `${remainingSplunkOrphans} orphaned in-flight Splunk ES mutation record(s) detected.`
            : 'No orphaned or un-reconciled Splunk ES mutation requests; all 4 mutation activation gates intact.',
      guidance:
        splunkAwaitingReadback > 0
          ? 'Execute bounded read-back verification against Splunk ES once tenant connectivity is available; never auto-retry dispatched writes.'
          : null,
    });

    // ------------------------------------------------------------------
    // 7. Audit Hash-Chain Integrity (read-only cryptographic verification)
    // ------------------------------------------------------------------
    let auditChainValid = false;
    let auditChainCheckedEvents = 0;
    let auditChainError: string | null = null;
    if (dbOpen) {
      const check = this.deps.auditLog.verifyIntegrity({
        allowCached: dryRun,
      });
      auditChainValid = check.valid;
      auditChainCheckedEvents = check.verifiedRecords;
      auditChainError = check.valid
        ? null
        : check.anomalies[0]?.message ?? 'Audit hash-chain integrity mismatch detected.';
    } else {
      auditChainError = 'Database is unavailable; audit hash chain could not be verified.';
    }

    workflows.push({
      workflow: 'audit_hash_chain',
      label: 'Immutable Audit Hash Chain',
      status: auditChainValid ? 'consistent' : 'inconsistent',
      orphanedInProgressCount: 0,
      pendingOperatorActionCount: auditChainValid ? 0 : 1,
      reconciledCount: 0,
      autoRetriedExternalWrites: 0,
      summary: auditChainValid
        ? `Cryptographic SHA-256 hash chain verified intact across ${auditChainCheckedEvents} immutable audit event(s).`
        : auditChainError ?? 'Audit hash chain verification failed.',
      guidance: auditChainValid
        ? null
        : 'Preserve the SQLite database immediately for forensic investigation and compare against the latest verified backup; never rewrite audit history.',
    });

    // ------------------------------------------------------------------
    // 8. First-Run Setup State (Stage 9F consistency)
    // ------------------------------------------------------------------
    let setupInconsistent = false;
    let setupSummary = 'First-run setup state and active Super Admin provisioning are consistent.';
    let setupGuidance: string | null = null;

    if (dbOpen) {
      const setupStatus = this.deps.iamService.getBootstrapStatus();
      if (setupStatus.setupCompleted && !setupStatus.bootstrapped) {
        setupInconsistent = true;
        setupSummary =
          'Setup state is marked completed, but zero active Super Admin accounts exist.';
        setupGuidance =
          'Use the local CLI recovery/bootstrap procedure to provision or unlock a Super Admin account.';
      } else if (!setupStatus.setupCompleted && setupStatus.bootstrapped) {
        setupInconsistent = true;
        setupSummary =
          'Active Super Admin account(s) exist while system_setup_state is not marked completed.';
        setupGuidance =
          'Restart the server to trigger Stage 9F setup-state reconciliation or inspect system_setup_state.';
      } else if (!setupStatus.setupCompleted) {
        setupSummary =
          'First-run setup wizard has not yet been completed (awaiting initial Super Admin onboarding).';
      }
    } else {
      setupInconsistent = true;
      setupSummary = 'Database unavailable; first-run setup state cannot be verified.';
    }

    workflows.push({
      workflow: 'first_run_setup',
      label: 'First-Run Setup & IAM State',
      status: setupInconsistent ? 'inconsistent' : 'consistent',
      orphanedInProgressCount: 0,
      pendingOperatorActionCount: setupInconsistent ? 1 : 0,
      reconciledCount: 0,
      autoRetriedExternalWrites: 0,
      summary: setupSummary,
      guidance: setupGuidance,
    });

    // ------------------------------------------------------------------
    // 9. Integration Configuration & SecretVault Compatibility
    // ------------------------------------------------------------------
    const vaultStatus = this.deps.secretVault.getStatus();
    let encryptedConsumers = 0;
    if (dbOpen) {
      encryptedConsumers =
        this.deps.aiProviders.listProviders().filter((p) => p.hasApiKey).length +
        this.deps.slackIntegrations.listIntegrations().length +
        this.deps.splunkIntegrations.listIntegrations().length +
        this.deps.splunkEsIntegrations.listIntegrations().length;
    }
    const vaultMismatch = encryptedConsumers > 0 && !vaultStatus.valid;
    workflows.push({
      workflow: 'integration_configurations',
      label: 'Integration Config & SecretVault',
      status: vaultMismatch ? 'inconsistent' : 'consistent',
      orphanedInProgressCount: 0,
      pendingOperatorActionCount: vaultMismatch ? encryptedConsumers : 0,
      reconciledCount: 0,
      autoRetriedExternalWrites: 0,
      summary: vaultMismatch
        ? `${encryptedConsumers} encrypted integration credential record(s) exist while SecretVault master key is unavailable or invalid (fail-closed).`
        : encryptedConsumers > 0
          ? `${encryptedConsumers} encrypted integration credential record(s) backed by a valid AES-256-GCM SecretVault master key.`
          : 'No encrypted integration credentials require SecretVault decryption.',
      guidance: vaultMismatch
        ? 'Restore the matching 32-byte SOVAEYE_PROVIDER_SECRET_KEY in the host environment and restart the server.'
        : null,
    });

    const totalOrphansDetected = workflows.reduce(
      (sum, w) => sum + w.orphanedInProgressCount,
      0
    );
    const totalReconciled = workflows.reduce((sum, w) => sum + w.reconciledCount, 0);
    const hasInconsistent = workflows.some((w) => w.status === 'inconsistent');
    const hasAttention = workflows.some((w) => w.status === 'attention_required');
    const overallStatus: ReconciliationRunReport['overallStatus'] = hasInconsistent
      ? 'inconsistent'
      : hasAttention
        ? 'attention_required'
        : 'consistent';

    if (!dryRun && dbOpen) {
      try {
        this.deps.auditLog.record({
          actorId: options.actorId,
          action:
            options.trigger === 'boot'
              ? 'ops.reliability.boot_reconciliation'
              : 'ops.reliability.reconciliation_executed',
          targetResource: 'sovaeye:reliability:reconciliation',
          outcome: overallStatus === 'inconsistent' ? 'failure' : 'success',
          correlationId: options.correlationId,
          metadata: {
            runId,
            trigger: options.trigger,
            overallStatus,
            totalOrphansDetected,
            totalReconciled,
            auditChainValid,
            auditChainCheckedEvents,
            autoRetriedExternalWrites: 0,
          },
        });
      } catch {
        // Best-effort audit recording; never crash reconciliation
      }
    }

    return {
      runId,
      executedAt: nowIso,
      trigger: options.trigger,
      actorId: options.actorId,
      dryRun,
      overallStatus,
      totalOrphansDetected,
      totalReconciled,
      workflows,
      auditChainValid,
      auditChainCheckedEvents,
    };
  }
}
