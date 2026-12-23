/**
 * Stage 9J — Strictly Allowlisted Safe Operational Remediation Catalog.
 *
 * Security & Safety Rules (Non-Negotiable):
 * - Default behavior is ADVISORY (manual instructions with risk/reversibility/permissions).
 * - Only narrowly scoped, allowlisted, non-destructive operations may execute automatically.
 * - NEVER executes shell commands, arbitrary code, or remote commands.
 * - NEVER modifies IAM roles/permissions, credentials, encryption keys, security policies,
 *   firewall rules, or external integration settings.
 * - NEVER silently repairs SQLite corruption or performs an automatic database restore.
 * - Every allowlisted execution enforces: explicit administrator approval + RBAC +
 *   precondition validation + audit logging + post-action health check verification.
 */

import type { OperationalDatabase } from '../database';
import type { DeliveryEngine } from '../../integrations/delivery/index';
import type { BackupRestoreCoordinator } from '../restoreCoordinator';
import type { ReliabilityService } from '../reliability/index';
import {
  VALID_ISOLATED_INTEGRATION_KEYS,
  type CircuitBreakerRegistry,
} from '../reliability/circuitBreaker';
import type { IsolatedIntegrationKey } from '../reliability/types';
import { createDatabaseBackup, verifyDatabaseBackup } from '../backupManager';
import type { AllowlistedRemediationActionDefinition } from './types';

export const ALLOWLISTED_REMEDIATION_ACTIONS: readonly AllowlistedRemediationActionDefinition[] = [
  {
    actionId: 'reconcile_stale_webhook_leases',
    title: 'Recover Stale Webhook Delivery Leases',
    description:
      'Releases expired webhook delivery processing leases back into retry_scheduled or dead_letter state via DeliveryEngine.recoverStaleProcessingLeases().',
    applicableCheckIds: ['workers.webhook_delivery'],
    requiredPermission: 'health.remediation.execute',
    riskLevel: 'low',
    expectedImpact: 'Unblocks stalled outbound webhook deliveries while honoring existing retry caps.',
    prerequisites: ['SQLite database open', 'No active backup restore freeze'],
    reversibility: 'Delivery attempts remain auditable in webhook_deliveries and delivery_attempts tables.',
    rollbackGuidance:
      'Individual queued deliveries can be cancelled in Integrations → Delivery Queue & Telemetry if downstream endpoint maintenance is ongoing.',
    verificationCheckId: 'workers.webhook_delivery',
    verificationMethod: 'Re-execute workers.webhook_delivery and confirm staleLeases=0.',
  },
  {
    actionId: 'run_safe_state_reconciliation',
    title: 'Run Stage 9H Safe Operational State Reconciliation',
    description:
      'Invokes ReliabilityService.runSafeReconciliation() to reconcile stale leases, interrupted run metadata, and expired risk acceptances without altering security policy.',
    applicableCheckIds: [
      'db.backup_restore_metadata',
      'workers.compliance_and_observability',
      'engine.executor_and_reports',
    ],
    requiredPermission: 'health.remediation.execute',
    riskLevel: 'low',
    expectedImpact: 'Cleans up stale or interrupted operational metadata records with full hash-chained audit logging.',
    prerequisites: ['SQLite database open', 'No active backup restore freeze'],
    reversibility: 'Non-destructive state reconciliation; all updates are recorded in the immutable audit trail.',
    rollbackGuidance:
      'Inspect the reconciliation report in Administration → System Operations → Reliability & Resilience; failed/interrupted runs can be re-triggered manually.',
    verificationCheckId: 'db.backup_restore_metadata',
    verificationMethod: 'Re-execute db.backup_restore_metadata and verify 0 inconsistent workflows.',
  },
  {
    actionId: 'reset_open_circuit_breaker',
    title: 'Reset Open Integration Circuit Breaker',
    description:
      'Resets an open Stage 9H fault-isolation circuit breaker back to closed state after the operator verifies downstream availability.',
    applicableCheckIds: [
      'integrations.splunk_hec_and_es',
      'integrations.slack_and_webhooks',
      'workers.circuit_breaker_posture',
    ],
    requiredPermission: 'health.remediation.execute',
    riskLevel: 'low',
    expectedImpact: 'Allows outbound integration calls to resume under normal circuit-breaker failure thresholds.',
    prerequisites: ['At least one integration circuit breaker currently open'],
    reversibility: 'Circuit breaker automatically re-opens if consecutive upstream failures recur.',
    rollbackGuidance:
      'Disable the affected integration in Integrations workspace if downstream errors recur immediately.',
    verificationCheckId: 'workers.circuit_breaker_posture',
    verificationMethod: 'Re-execute workers.circuit_breaker_posture and confirm openBreakersCount=0.',
  },
  {
    actionId: 'create_verified_baseline_backup',
    title: 'Create Verified Online Baseline SQLite Backup',
    description:
      'Creates an additive online SQLite snapshot via createDatabaseBackup() and cryptographically verifies its SHA-256 manifest and integrity.',
    applicableCheckIds: ['backup.policy_and_freshness'],
    requiredPermission: 'health.remediation.execute',
    riskLevel: 'low',
    expectedImpact: 'Produces a fresh verified local recovery point without mutating or interrupting the live database.',
    prerequisites: ['SQLite open (non-memory)', 'Writable backup directory', 'No active backup restore freeze'],
    reversibility: 'Strictly additive backup artifact; never restores or overwrites live data.',
    rollbackGuidance:
      'Created backup snapshots are subject to standard retention policy in Administration → Backup & Recovery.',
    verificationCheckId: 'backup.policy_and_freshness',
    verificationMethod: 'Re-execute backup.policy_and_freshness and verify completeBackups >= 1 and healthy RPO.',
  },
  {
    actionId: 'run_wal_passive_checkpoint',
    title: 'Execute Non-Blocking SQLite WAL Passive Checkpoint',
    description:
      'Executes PRAGMA wal_checkpoint(PASSIVE) to flush eligible WAL pages back into the main SQLite database without blocking active readers.',
    applicableCheckIds: ['db.wal_locks_and_storage'],
    requiredPermission: 'health.remediation.execute',
    riskLevel: 'low',
    expectedImpact: 'Reduces WAL sidecar size safely without schema changes or data mutation.',
    prerequisites: ['SQLite open in WAL mode', 'No active backup restore freeze'],
    reversibility: 'Standard non-destructive SQLite WAL maintenance operation.',
    rollbackGuidance: 'No rollback required; SQLite continues writing new frames to the WAL journal seamlessly.',
    verificationCheckId: 'db.wal_locks_and_storage',
    verificationMethod: 'Re-execute db.wal_locks_and_storage and confirm WAL size and lock contention remain healthy.',
  },
  {
    actionId: 'restart_stopped_delivery_worker',
    title: 'Restart Stopped Webhook Delivery Worker',
    description:
      'Starts the outbound webhook delivery loop when delivery worker is enabled in configuration but currently stopped.',
    applicableCheckIds: ['workers.webhook_delivery'],
    requiredPermission: 'health.remediation.execute',
    riskLevel: 'low',
    expectedImpact: 'Resumes bounded outbound processing of queued Slack, Splunk HEC, and alert deliveries.',
    prerequisites: ['Delivery worker enabled in runtime config', 'Worker currently stopped', 'No active restore freeze'],
    reversibility: 'Worker pauses automatically during maintenance restores and graceful shutdown.',
    rollbackGuidance: 'Cancel specific queued deliveries in Integrations → Deliveries if needed.',
    verificationCheckId: 'workers.webhook_delivery',
    verificationMethod: 'Re-execute workers.webhook_delivery and confirm workerRunning=true.',
  },
] as const;

export const ALLOWLISTED_ACTION_MAP: ReadonlyMap<string, AllowlistedRemediationActionDefinition> =
  new Map(ALLOWLISTED_REMEDIATION_ACTIONS.map((a) => [a.actionId, a]));

export interface RemediationExecutorDeps {
  readonly db: OperationalDatabase;
  readonly backupDir: string;
  readonly deliveryEngine: DeliveryEngine;
  readonly backupRestoreCoordinator: BackupRestoreCoordinator;
  readonly reliabilityService: ReliabilityService;
  readonly circuitBreakers: CircuitBreakerRegistry;
}

export interface RemediationPreconditionOutcome {
  readonly passed: boolean;
  readonly summary: string;
  readonly details: Record<string, unknown>;
}

export interface RemediationRunOutcome {
  readonly executed: boolean;
  readonly succeeded: boolean;
  readonly summary: string;
  readonly details: Record<string, unknown>;
}

const VALID_INTEGRATION_KEYS: ReadonlySet<string> = VALID_ISOLATED_INTEGRATION_KEYS;

export function evaluateRemediationPreconditions(
  actionId: string,
  deps: RemediationExecutorDeps,
  params?: Record<string, unknown>
): RemediationPreconditionOutcome {
  if (!ALLOWLISTED_ACTION_MAP.has(actionId)) {
    return {
      passed: false,
      summary: `Action "${actionId}" is not in the strictly allowlisted safe remediation catalog.`,
      details: { allowlisted: false },
    };
  }

  if (!deps.db.isOpen()) {
    return {
      passed: false,
      summary: 'SQLite database handle is closed; automated remediation preconditions not met.',
      details: { dbOpen: false },
    };
  }

  if (deps.backupRestoreCoordinator.isRestoreInProgress()) {
    return {
      passed: false,
      summary: 'A database restore is currently in progress; remediation is blocked until restore finishes.',
      details: { restoreInProgress: true },
    };
  }

  switch (actionId) {
    case 'create_verified_baseline_backup': {
      if (deps.db.isMemory) {
        return {
          passed: false,
          summary: 'In-memory SQLite runtime cannot create file-based online backups.',
          details: { isMemory: true },
        };
      }
      return {
        passed: true,
        summary: 'SQLite open on disk and no active restore freeze; safe to create verified online backup.',
        details: { isMemory: false, restoreInProgress: false },
      };
    }

    case 'run_wal_passive_checkpoint': {
      if (deps.db.isMemory) {
        return {
          passed: false,
          summary: 'In-memory SQLite does not use a WAL journal sidecar.',
          details: { isMemory: true },
        };
      }
      return {
        passed: true,
        summary: 'SQLite WAL database open and eligible for non-blocking PASSIVE checkpoint.',
        details: { isMemory: false },
      };
    }

    case 'reset_open_circuit_breaker': {
      const rawKey = params?.integrationKey ?? params?.integration;
      const requestedKey = typeof rawKey === 'string' ? rawKey : null;
      const openKeys = deps.circuitBreakers
        .listSnapshots()
        .filter((s) => s.state === 'open')
        .map((s) => s.integrationKey);

      if (requestedKey && !VALID_INTEGRATION_KEYS.has(requestedKey)) {
        return {
          passed: false,
          summary: `Unknown integration circuit breaker key "${requestedKey}".`,
          details: { requestedKey },
        };
      }

      if (requestedKey) {
        const snap = deps.circuitBreakers.getSnapshot(requestedKey as IsolatedIntegrationKey);
        if (snap.state !== 'open') {
          return {
            passed: false,
            summary: `Circuit breaker "${requestedKey}" is currently "${snap.state}" (not open).`,
            details: { requestedKey, currentState: snap.state },
          };
        }
        return {
          passed: true,
          summary: `Circuit breaker "${requestedKey}" is open and eligible for controlled reset.`,
          details: { targetKeys: [requestedKey] },
        };
      }

      if (openKeys.length === 0) {
        return {
          passed: false,
          summary: 'No integration circuit breakers are currently open.',
          details: { openKeysCount: 0 },
        };
      }
      return {
        passed: true,
        summary: `${openKeys.length} open circuit breaker(s) eligible for reset (${openKeys.join(', ')}).`,
        details: { targetKeys: openKeys },
      };
    }

    case 'restart_stopped_delivery_worker': {
      const health = deps.deliveryEngine.getHealth();
      if (!health.workerEnabled) {
        return {
          passed: false,
          summary: 'Webhook delivery worker is disabled in runtime configuration; will not override operator config.',
          details: { workerEnabled: false },
        };
      }
      if (health.workerRunning) {
        return {
          passed: false,
          summary: 'Webhook delivery worker is already running.',
          details: { workerRunning: true },
        };
      }
      return {
        passed: true,
        summary: 'Webhook delivery worker is enabled and stopped; safe to restart.',
        details: { workerEnabled: true, workerRunning: false },
      };
    }

    case 'reconcile_stale_webhook_leases':
    case 'run_safe_state_reconciliation':
    default:
      return {
        passed: true,
        summary: 'Database open and no active restore freeze; preconditions satisfied.',
        details: { dbOpen: true, restoreInProgress: false },
      };
  }
}

export async function executeAllowlistedRemediationAction(
  actionId: string,
  deps: RemediationExecutorDeps,
  context: {
    readonly actorId: string;
    readonly correlationId: string;
    readonly params?: Record<string, unknown>;
  }
): Promise<RemediationRunOutcome> {
  try {
    switch (actionId) {
      case 'reconcile_stale_webhook_leases': {
        const recovered = deps.deliveryEngine.recoverStaleProcessingLeases();
        return {
          executed: true,
          succeeded: true,
          summary: `Recovered ${recovered} stale webhook processing lease(s).`,
          details: { recoveredLeases: recovered },
        };
      }

      case 'run_safe_state_reconciliation': {
        const report = deps.reliabilityService.runSafeReconciliation({
          actorId: context.actorId,
          correlationId: context.correlationId,
        });
        return {
          executed: true,
          succeeded: true,
          summary: `Safe reconciliation completed (${report.totalReconciled} item(s) reconciled across ${report.workflows.length} workflows).`,
          details: {
            reconciledCount: report.totalReconciled,
            checkedWorkflows: report.workflows.length,
          },
        };
      }

      case 'reset_open_circuit_breaker': {
        const rawKey = context.params?.integrationKey ?? context.params?.integration;
        const requestedKey =
          typeof rawKey === 'string' && VALID_INTEGRATION_KEYS.has(rawKey)
            ? (rawKey as IsolatedIntegrationKey)
            : null;
        const targets: IsolatedIntegrationKey[] = requestedKey
          ? [requestedKey]
          : deps.circuitBreakers
              .listSnapshots()
              .filter((s) => s.state === 'open')
              .map((s) => s.integrationKey);

        for (const key of targets) {
          deps.circuitBreakers.reset(key);
        }
        return {
          executed: true,
          succeeded: true,
          summary: `Reset ${targets.length} open circuit breaker(s): ${targets.join(', ')}.`,
          details: { resetIntegrations: targets },
        };
      }

      case 'create_verified_baseline_backup': {
        const created = await createDatabaseBackup(
          deps.db,
          deps.backupDir,
          'stage9j_remediation'
        );
        const verified = await verifyDatabaseBackup(created.backupPath);
        if (!verified.valid) {
          return {
            executed: true,
            succeeded: false,
            summary: 'Backup was created but post-creation verification failed; backup requires manual inspection.',
            details: {
              backupId: created.manifest.backupId,
              valid: false,
              errors: verified.error ? [verified.error] : [],
            },
          };
        }
        return {
          executed: true,
          succeeded: true,
          summary: `Created and verified baseline backup ${created.manifest.backupId} (${created.manifest.sizeBytes} bytes).`,
          details: {
            backupId: created.manifest.backupId,
            sizeBytes: created.manifest.sizeBytes,
            valid: true,
          },
        };
      }

      case 'run_wal_passive_checkpoint': {
        const row = deps.db
          .getConnection()
          .prepare('PRAGMA wal_checkpoint(PASSIVE);')
          .get() as { busy?: number; log?: number; checkpointed?: number } | undefined;
        return {
          executed: true,
          succeeded: true,
          summary: `Executed non-blocking WAL passive checkpoint (log=${row?.log ?? 0}, checkpointed=${row?.checkpointed ?? 0}, busy=${row?.busy ?? 0}).`,
          details: {
            busy: row?.busy ?? 0,
            logFrames: row?.log ?? 0,
            checkpointedFrames: row?.checkpointed ?? 0,
          },
        };
      }

      case 'restart_stopped_delivery_worker': {
        deps.deliveryEngine.startWorker();
        const runningNow = deps.deliveryEngine.getHealth().workerRunning;
        return {
          executed: true,
          succeeded: runningNow,
          summary: runningNow
            ? 'Webhook delivery worker resumed successfully.'
            : 'Attempted to start webhook delivery worker but it did not enter running state.',
          details: { workerRunning: runningNow },
        };
      }

      default:
        return {
          executed: false,
          succeeded: false,
          summary: `Rejected non-allowlisted remediation action "${actionId}".`,
          details: { allowlisted: false },
        };
    }
  } catch (err) {
    return {
      executed: true,
      succeeded: false,
      summary:
        err instanceof Error
          ? `Remediation execution failed safely: ${err.message.slice(0, 180)}`
          : 'Remediation execution failed safely with an unexpected error.',
      details: { failedSafely: true },
    };
  }
}
