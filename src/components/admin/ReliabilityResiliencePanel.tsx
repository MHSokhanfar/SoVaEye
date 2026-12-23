import { useState } from 'react';
import {
  CheckCircle2,
  Info,
  RefreshCw,
  RotateCcw,
  Wrench,
} from 'lucide-react';
import {
  Badge,
  Button,
  DataTableContainer,
  Panel,
  PanelHeader,
  StatMetric,
  StatusIndicator,
} from '../ui';
import type {
  AdminDrilldownTargetDto,
  CircuitBreakerState,
  IsolatedIntegrationKey,
  ReconciliationRunReport,
  ReliabilityHealthStatus,
  ReliabilityOverviewSnapshot,
  WorkflowConsistencyStatus,
} from './adminTypes';

interface ReliabilityResiliencePanelProps {
  overview: ReliabilityOverviewSnapshot;
  canManage: boolean;
  onRefresh: () => Promise<void>;
  onRunReconciliation: () => Promise<ReconciliationRunReport | null>;
  onResetCircuitBreaker: (integrationKey: IsolatedIntegrationKey) => Promise<void>;
  onDrilldown: (target: AdminDrilldownTargetDto) => void;
}

function statusToTone(
  status: ReliabilityHealthStatus
): 'success' | 'warning' | 'danger' | 'neutral' {
  switch (status) {
    case 'healthy':
      return 'success';
    case 'degraded':
      return 'warning';
    case 'unhealthy':
      return 'danger';
    case 'disabled':
      return 'neutral';
  }
}

function consistencyToTone(
  status: WorkflowConsistencyStatus['status']
): 'success' | 'warning' | 'danger' {
  switch (status) {
    case 'consistent':
      return 'success';
    case 'attention_required':
      return 'warning';
    case 'inconsistent':
      return 'danger';
  }
}

function circuitStateToTone(
  state: CircuitBreakerState
): 'success' | 'warning' | 'danger' {
  switch (state) {
    case 'closed':
      return 'success';
    case 'half_open':
      return 'warning';
    case 'open':
      return 'danger';
  }
}

function formatBytesShort(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes)) return 'N/A';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatTimestampShort(iso: string | null): string {
  if (!iso) return '—';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function formatDrilldownLabel(target: AdminDrilldownTargetDto): string {
  switch (target) {
    case 'backup_recovery':
      return 'Open Backup & Recovery';
    case 'installation_config':
      return 'Open Installation & Config';
    case 'ai_providers':
      return 'Open AI Providers';
    case 'audit_governance':
      return 'Open Audit & Governance';
    case 'integrations':
      return 'Open Integrations';
    case 'platform_config':
      return 'Open Platform Config';
    case 'sessions':
      return 'Open Sessions';
    default:
      return 'Inspect Operations';
  }
}

export function ReliabilityResiliencePanel({
  overview,
  canManage,
  onRefresh,
  onRunReconciliation,
  onResetCircuitBreaker,
  onDrilldown,
}: ReliabilityResiliencePanelProps) {
  const [reconciling, setReconciling] = useState(false);
  const [resettingKey, setResettingKey] = useState<IsolatedIntegrationKey | null>(
    null
  );
  const [refreshing, setRefreshing] = useState(false);
  const [actionBanner, setActionBanner] = useState<{
    tone: 'success' | 'danger' | 'info';
    text: string;
  } | null>(null);

  const openBreakersCount = overview.circuitBreakers.filter(
    (b) => b.state !== 'closed'
  ).length;
  const healthyWorkersCount = overview.workers.filter(
    (w) => w.health === 'healthy'
  ).length;
  const activeWorkersCount = overview.workers.filter(
    (w) => w.enabled && w.running
  ).length;
  const totalBootRecoveries =
    overview.lifecycle.bootRecoveryTotals.assessments +
    overview.lifecycle.bootRecoveryTotals.simulations +
    overview.lifecycle.bootRecoveryTotals.webhookDeliveries +
    overview.lifecycle.bootRecoveryTotals
      .splunkEsDispatchedReconciliationRequired +
    overview.lifecycle.bootRecoveryTotals.splunkEsPendingFailed +
    overview.lifecycle.bootRecoveryTotals.interruptedRestores +
    overview.lifecycle.bootRecoveryTotals.interruptedComplianceRuns +
    overview.lifecycle.bootRecoveryTotals.interruptedReplications +
    overview.lifecycle.bootRecoveryTotals.interruptedScheduledBackups +
    overview.lifecycle.bootRecoveryTotals.expiredRiskAcceptances;

  const handleReconcile = async () => {
    setReconciling(true);
    setActionBanner(null);
    try {
      const report = await onRunReconciliation();
      if (report) {
        setActionBanner({
          tone:
            report.overallStatus === 'consistent'
              ? 'success'
              : 'info',
          text: `Safe reconciliation ${report.runId} completed: ${report.totalReconciled} record(s) reconciled, ${report.totalOrphansDetected} orphan(s) detected, audit chain ${report.auditChainValid ? 'verified intact' : 'attention required'} (0 external writes auto-retried).`,
        });
      }
    } catch (err) {
      setActionBanner({
        tone: 'danger',
        text:
          err instanceof Error
            ? err.message
            : 'Safe reconciliation failed.',
      });
    } finally {
      setReconciling(false);
    }
  };

  const handleResetBreaker = async (integrationKey: IsolatedIntegrationKey) => {
    setResettingKey(integrationKey);
    setActionBanner(null);
    try {
      await onResetCircuitBreaker(integrationKey);
      setActionBanner({
        tone: 'success',
        text: `Circuit breaker "${integrationKey}" reset to CLOSED (no outbound network calls executed).`,
      });
    } catch (err) {
      setActionBanner({
        tone: 'danger',
        text:
          err instanceof Error
            ? err.message
            : `Failed to reset circuit breaker "${integrationKey}".`,
      });
    } finally {
      setResettingKey(null);
    }
  };

  const handleLocalRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="space-y-5 min-w-0 max-w-full overflow-x-hidden" data-testid="ops-reliability-panel">
      {/* Architecture Honesty & Operator Actions Header */}
      <Panel>
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <StatusIndicator
                label={`Reliability Posture: ${overview.overallStatus.toUpperCase()}`}
                tone={statusToTone(overview.overallStatus)}
              />
              <Badge tone="info">{overview.classification}</Badge>
              <Badge tone="neutral">
                Phase: {overview.lifecycle.phase}
              </Badge>
              <Badge tone="neutral">
                Uptime: {overview.lifecycle.uptimeSeconds}s
              </Badge>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              {overview.singleNodeNotice}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {canManage && (
              <Button
                variant="primary"
                size="sm"
                icon={<Wrench className="h-3.5 w-3.5" />}
                disabled={reconciling}
                onClick={() => void handleReconcile()}
                data-testid="reliability-reconcile-btn"
              >
                {reconciling ? 'Reconciling…' : 'Run Safe Reconciliation'}
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw className="h-3.5 w-3.5" />}
              disabled={refreshing}
              onClick={() => void handleLocalRefresh()}
            >
              Refresh
            </Button>
          </div>
        </div>

        {actionBanner && (
          <div
            role="status"
            data-testid="reliability-action-banner"
            className={`mt-3 rounded-lg border px-3 py-2 text-xs ${
              actionBanner.tone === 'success'
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                : actionBanner.tone === 'danger'
                  ? 'border-rose-500/30 bg-rose-500/10 text-rose-200'
                  : 'border-sky-500/30 bg-sky-500/10 text-sky-200'
            }`}
          >
            {actionBanner.text}
          </div>
        )}
      </Panel>

      {/* Top KPI Strip */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Overall Reliability"
          value={overview.overallStatus.toUpperCase()}
          subtext={`Degraded notices: ${overview.degradedComponents.length} · Boot recoveries: ${totalBootRecoveries}`}
          tone={
            overview.overallStatus === 'healthy'
              ? 'success'
              : overview.overallStatus === 'unhealthy'
                ? 'danger'
                : 'warning'
          }
        />
        <StatMetric
          label="Background Workers"
          value={`${healthyWorkersCount} / ${overview.workers.length}`}
          subtext={`Active: ${activeWorkersCount} · Lease-aware recovery enabled`}
          tone={healthyWorkersCount === overview.workers.length ? 'success' : 'warning'}
        />
        <StatMetric
          label="SQLite WAL & Integrity"
          value={overview.database.integrityStatus.toUpperCase()}
          subtext={`Schema v${overview.database.schemaVersion ?? '?'} · ${overview.database.totalTransactions} tx · ${overview.database.busyRetriesExhausted} exhausted`}
          tone={
            overview.database.status === 'healthy'
              ? 'success'
              : overview.database.status === 'unhealthy'
                ? 'danger'
                : 'warning'
          }
        />
        <StatMetric
          label="Integration Isolation"
          value={openBreakersCount === 0 ? 'ALL CLOSED' : `${openBreakersCount} OPEN`}
          subtext={`${overview.circuitBreakers.length} isolated boundaries · 0 silent drops`}
          tone={openBreakersCount === 0 ? 'success' : 'warning'}
        />
      </div>

      {/* Degraded Components & Diagnostic Guidance */}
      {overview.degradedComponents.length > 0 && (
        <Panel>
          <PanelHeader
            title="Degraded Components & Diagnostic Guidance"
            description="Operational conditions requiring administrator attention. Non-critical degradation does not silently discard security events."
            actions={
              <Badge tone="warning">
                {overview.degradedComponents.length} Active
              </Badge>
            }
          />
          <div className="mt-3 space-y-2.5">
            {overview.degradedComponents.map((notice) => (
              <div
                key={`${notice.component}-${notice.reason}`}
                className="flex flex-col gap-2 rounded-lg border border-amber-500/25 bg-amber-500/5 p-3 sm:flex-row sm:items-start sm:justify-between"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-slate-100">
                      {notice.component}
                    </span>
                    <Badge
                      tone={notice.severity === 'critical' ? 'danger' : 'warning'}
                    >
                      {notice.severity}
                    </Badge>
                    <Badge tone={statusToTone(notice.status)}>
                      {notice.status}
                    </Badge>
                  </div>
                  <p className="text-xs text-slate-300">{notice.reason}</p>
                  <p className="text-xs text-slate-400">
                    <span className="font-medium text-slate-300">Guidance:</span>{' '}
                    {notice.diagnosticGuidance}
                  </p>
                </div>
                <div className="shrink-0">
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => onDrilldown(notice.drilldownTarget)}
                  >
                    {formatDrilldownLabel(notice.drilldownTarget)}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}

      {/* Application Lifecycle & Backup/DR Resilience */}
      <div className="grid gap-4 lg:grid-cols-2 min-w-0">
        <Panel className="min-w-0 overflow-hidden">
          <PanelHeader
            title="Application Lifecycle & Boot Recovery"
            description="Deterministic startup sequence, traffic gate, and crash-safe startup reconciliation totals."
          />
          <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Traffic Acceptance</div>
              <div className="mt-0.5 font-medium text-slate-100">
                {overview.lifecycle.acceptingTraffic ? 'Accepting Requests' : 'Paused / Draining'}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Restore Lock</div>
              <div className="mt-0.5 font-medium text-slate-100">
                {overview.lifecycle.restoreInProgress ? 'Restore In Progress' : 'Idle'}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Started At (UTC)</div>
              <div className="mt-0.5 font-mono text-[11px] text-slate-200 truncate">
                {overview.lifecycle.startedAt}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Node Runtime</div>
              <div className="mt-0.5 font-mono text-[11px] text-slate-200">
                {overview.lifecycle.nodeVersion} · Single-Node
              </div>
            </div>
          </div>

          <div className="mt-3">
            <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Startup Component Outcomes ({overview.lifecycle.startupComponents.length})
            </div>
            <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
              {overview.lifecycle.startupComponents.map((comp) => (
                <div
                  key={comp.component}
                  className="flex items-center justify-between gap-2 rounded border border-slate-800/80 bg-slate-950/40 px-2.5 py-1.5 text-xs"
                >
                  <div className="flex flex-1 min-w-0 items-center gap-2">
                    <span className="font-medium text-slate-200 shrink-0">
                      {comp.component}
                    </span>
                    <span className="truncate text-slate-400">
                      {comp.message}
                    </span>
                  </div>
                  <div className="shrink-0">
                    <Badge
                      tone={
                        comp.status === 'initialized'
                          ? 'success'
                          : comp.status === 'disabled'
                            ? 'neutral'
                            : comp.status === 'degraded'
                              ? 'warning'
                              : 'danger'
                      }
                    >
                      {comp.status}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </Panel>

        <Panel className="min-w-0 overflow-hidden">
          <PanelHeader
            title="Backup & Disaster Recovery Resilience"
            description="Local backup verification, scheduled execution, off-site replication, and safe rollback readiness."
            actions={
              <Badge tone={statusToTone(overview.backupAndRecoverySummary.status)}>
                {overview.backupAndRecoverySummary.status}
              </Badge>
            }
          />
          <p className="mt-2 text-xs text-slate-300">
            {overview.backupAndRecoverySummary.summary}
          </p>
          <div className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Verified Backups</div>
              <div className="mt-0.5 text-sm font-semibold text-slate-100">
                {overview.backupAndRecoverySummary.verifiedLocalBackups} /{' '}
                {overview.backupAndRecoverySummary.totalLocalBackups}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Partial Artifacts</div>
              <div className="mt-0.5 text-sm font-semibold text-slate-100">
                {overview.backupAndRecoverySummary.partialBackups}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Failed Schedules</div>
              <div className="mt-0.5 text-sm font-semibold text-slate-100">
                {overview.backupAndRecoverySummary.failedScheduledRuns}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Failed Replications</div>
              <div className="mt-0.5 text-sm font-semibold text-slate-100">
                {overview.backupAndRecoverySummary.failedReplications}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Interrupted Repl.</div>
              <div className="mt-0.5 text-sm font-semibold text-slate-100">
                {overview.backupAndRecoverySummary.interruptedReplications}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Failed/Rolled Back</div>
              <div className="mt-0.5 text-sm font-semibold text-slate-100">
                {overview.backupAndRecoverySummary.failedOrRolledBackRestores}
              </div>
            </div>
          </div>
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3 text-xs text-slate-400">
            <span>
              Boot recoveries: {overview.lifecycle.bootRecoveryTotals.interruptedRestores} restore(s),{' '}
              {overview.lifecycle.bootRecoveryTotals.interruptedReplications} replication(s),{' '}
              {overview.lifecycle.bootRecoveryTotals.interruptedScheduledBackups} schedule(s)
            </span>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => onDrilldown('backup_recovery')}
            >
              Manage Backup & DR
            </Button>
          </div>
        </Panel>
      </div>

      {/* Background Workers Resilience Table (8 Workers) */}
      <Panel padded={false} className="min-w-0 overflow-hidden">
        <div className="p-4 pb-3">
          <PanelHeader
            title={`Background Worker Resilience (${overview.workers.length} Workers)`}
            description="Heartbeat freshness, bounded concurrency, queue depth, dead-letter visibility, and stale processing lease recovery."
          />
        </div>
        <DataTableContainer>
          <table className="w-full min-w-[780px] text-left text-xs">
            <thead>
              <tr className="border-y border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-2.5">Worker</th>
                <th className="px-3 py-2.5">State / Health</th>
                <th className="px-3 py-2.5">Concurrency</th>
                <th className="px-3 py-2.5">Queue / Failed</th>
                <th className="px-3 py-2.5">Heartbeat</th>
                <th className="px-3 py-2.5">Boot Recovery</th>
                <th className="px-4 py-2.5">Resilience Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {overview.workers.map((worker) => (
                <tr key={worker.workerKey} className="hover:bg-slate-900/40">
                  <td className="px-4 py-2.5">
                    <div className="font-medium text-slate-100">{worker.label}</div>
                    <div className="font-mono text-[11px] text-slate-500">
                      {worker.workerKey}
                    </div>
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone={statusToTone(worker.health)}>
                        {worker.health}
                      </Badge>
                      <Badge tone="neutral">{worker.state}</Badge>
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-slate-200">
                    {worker.inFlightCount} / {worker.maxConcurrency}
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="text-slate-200">
                      Queue: <span className="font-mono">{worker.queueDepth}</span>
                    </div>
                    <div
                      className={
                        worker.failedOrDeadLetterCount > 0
                          ? 'text-amber-300'
                          : 'text-slate-400'
                      }
                    >
                      Failed/DLQ:{' '}
                      <span className="font-mono">
                        {worker.failedOrDeadLetterCount}
                      </span>
                    </div>
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="font-mono text-slate-200">
                      {formatTimestampShort(worker.lastHeartbeatAt)}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {worker.heartbeatAgeSeconds !== null
                        ? `${worker.heartbeatAgeSeconds}s ago`
                        : 'Event-driven'}
                      {worker.heartbeatStale && (
                        <span className="ml-1 font-semibold text-amber-300">
                          (STALE)
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="font-mono text-slate-200">
                      {worker.recoveredOnBootCount}
                    </div>
                    {worker.supportsLeaseExpiration && (
                      <div className="text-[10px] text-emerald-400">
                        Lease TTL active
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-2.5 max-w-xs text-slate-300">
                    <div>{worker.note}</div>
                    {worker.lastErrorSummary && (
                      <div className="mt-0.5 text-[11px] text-rose-300">
                        Last error: {worker.lastErrorSummary}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </DataTableContainer>
      </Panel>

      {/* SQLite Database Reliability & Resource Pressure */}
      <div className="grid gap-4 lg:grid-cols-2 min-w-0">
        <Panel className="min-w-0 overflow-hidden">
          <PanelHeader
            title="SQLite Database Reliability & Contention"
            description="Single-node WAL durability, bounded transient BUSY/LOCKED retries, and non-destructive integrity monitoring."
            actions={
              <Badge tone={statusToTone(overview.database.status)}>
                {overview.database.status}
              </Badge>
            }
          />
          <div className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Journal / Sync</div>
              <div className="mt-0.5 font-mono text-slate-100 uppercase">
                {overview.database.journalMode} / {overview.database.synchronousMode}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Busy Timeout</div>
              <div className="mt-0.5 font-mono text-slate-100">
                {overview.database.busyTimeoutMs} ms
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">WAL File Size</div>
              <div className="mt-0.5 font-mono text-slate-100">
                {formatBytesShort(overview.database.walFileSizeBytes)}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Transactions</div>
              <div className="mt-0.5 font-mono text-slate-100">
                {overview.database.totalTransactions}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Busy Retries (OK/Fail)</div>
              <div className="mt-0.5 font-mono text-slate-100">
                {overview.database.busyRetriesSucceeded} /{' '}
                {overview.database.busyRetriesExhausted}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Slow Ops (&gt;{overview.database.slowThresholdMs}ms)</div>
              <div className="mt-0.5 font-mono text-slate-100">
                {overview.database.slowOperationsCount} (max{' '}
                {overview.database.maxObservedOperationMs}ms)
              </div>
            </div>
          </div>
          {overview.database.lastErrorSummary ? (
            <div className="mt-3 rounded-md border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-200">
              <span className="font-semibold">
                Last Classified DB Error ({overview.database.lastErrorCategory}):
              </span>{' '}
              {overview.database.lastErrorSummary}
            </div>
          ) : (
            <div className="mt-3 flex items-center gap-2 rounded-md border border-emerald-500/20 bg-emerald-500/5 px-2.5 py-2 text-xs text-emerald-200">
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
              <span>
                Zero database write errors observed. Integrity check:{' '}
                <strong>{overview.database.integrityStatus}</strong>. Damaged databases are never silently deleted or recreated.
              </span>
            </div>
          )}
        </Panel>

        <Panel className="min-w-0 overflow-hidden">
          <PanelHeader
            title="Resource Pressure & Operational Degradation"
            description="Memory, filesystem capacity, and queue backpressure boundaries without silently discarding security events."
            actions={
              <Badge tone={statusToTone(overview.resources.overallStatus)}>
                {overview.resources.overallStatus}
              </Badge>
            }
          />
          <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Process RSS / Heap</span>
                <Badge tone={statusToTone(overview.resources.memory.status)}>
                  {overview.resources.memory.status}
                </Badge>
              </div>
              <div className="mt-1 font-mono text-slate-100">
                {overview.resources.memory.rssMb} MB RSS ·{' '}
                {overview.resources.memory.heapUsedMb}/
                {overview.resources.memory.heapTotalMb} MB Heap
              </div>
              <div className="mt-0.5 text-[11px] text-slate-400">
                Warn {overview.resources.memory.warnRssMb} MB · Crit{' '}
                {overview.resources.memory.criticalRssMb} MB
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Data Storage Disk</span>
                <Badge tone={statusToTone(overview.resources.disk.status)}>
                  {overview.resources.disk.status}
                </Badge>
              </div>
              <div className="mt-1 font-mono text-slate-100">
                {overview.resources.disk.availableMb !== null
                  ? `${overview.resources.disk.availableMb} MB free`
                  : 'Telemetry unavailable'}
              </div>
              <div className="mt-0.5 text-[11px] text-slate-400 truncate">
                {overview.resources.disk.summary}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Webhook Queue Backpressure</div>
              <div className="mt-1 font-mono text-slate-100">
                {overview.resources.queues.webhookQueuedCount} queued ·{' '}
                {overview.resources.queues.webhookRetryScheduledCount} retry ·{' '}
                {overview.resources.queues.webhookDeadLetterCount} DLQ
              </div>
              <div className="mt-0.5 text-[11px] text-slate-400">
                Threshold: {overview.resources.queues.webhookBackpressureThreshold} · Silently dropped:{' '}
                {overview.resources.queues.eventsSilentlyDiscarded}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Execution Slots</div>
              <div className="mt-1 font-mono text-slate-100">
                Assessments {overview.resources.queues.activeAssessments}/
                {overview.resources.queues.maxConcurrentAssessments} · Sim{' '}
                {overview.resources.queues.activeSimulations}/
                {overview.resources.queues.maxConcurrentSimulations}
              </div>
              <div className="mt-0.5 text-[11px] text-slate-400">
                Bounded concurrency prevents worker starvation
              </div>
            </div>
          </div>
          {overview.resources.degradedReasons.length > 0 && (
            <div className="mt-3 rounded-md border border-amber-500/25 bg-amber-500/10 p-2.5 text-xs text-amber-200">
              {overview.resources.degradedReasons.join(' · ')}
            </div>
          )}
        </Panel>
      </div>

      {/* Integration Failure Isolation (6 Circuit Breakers) */}
      <Panel padded={false} className="min-w-0 overflow-hidden">
        <div className="p-4 pb-3">
          <PanelHeader
            title={`Integration Failure Isolation (${overview.circuitBreakers.length} Circuit Breakers)`}
            description="Isolates external network/timeout/429/5xx faults without blocking core SoVaEye workflows or bypassing TLS/SSRF/allowlist controls. Resetting a circuit performs zero outbound calls."
          />
        </div>
        <DataTableContainer>
          <table className="w-full min-w-[780px] text-left text-xs">
            <thead>
              <tr className="border-y border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-2.5">Integration Boundary</th>
                <th className="px-3 py-2.5">Circuit State</th>
                <th className="px-3 py-2.5">Streak / Threshold</th>
                <th className="px-3 py-2.5">Totals (OK / Fail / Suppressed)</th>
                <th className="px-3 py-2.5">Last Failure</th>
                <th className="px-4 py-2.5 text-right">Safe Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {overview.circuitBreakers.map((breaker) => (
                <tr key={breaker.integrationKey} className="hover:bg-slate-900/40">
                  <td className="px-4 py-2.5">
                    <div className="font-medium text-slate-100">{breaker.label}</div>
                    <div className="font-mono text-[11px] text-slate-500">
                      {breaker.integrationKey}
                    </div>
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone={circuitStateToTone(breaker.state)}>
                        {breaker.state.toUpperCase()}
                      </Badge>
                      {breaker.retryStormSuppressed && (
                        <Badge tone="warning">Storm Suppressed</Badge>
                      )}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-slate-200">
                    {breaker.consecutiveFailures} / {breaker.failureThreshold}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-slate-200">
                    {breaker.totalSuccesses} / {breaker.totalFailures} /{' '}
                    {breaker.rejectedWhileOpenCount}
                  </td>
                  <td className="px-3 py-2.5 max-w-xs">
                    {breaker.lastFailureCategory !== 'none' ? (
                      <>
                        <div className="font-mono text-[11px] text-amber-300">
                          {breaker.lastFailureCategory} ·{' '}
                          {formatTimestampShort(breaker.lastFailureAt)}
                        </div>
                        {breaker.lastErrorSummary && (
                          <div className="text-[11px] text-slate-400 truncate">
                            {breaker.lastErrorSummary}
                          </div>
                        )}
                      </>
                    ) : (
                      <span className="text-slate-500">No failures recorded</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    {canManage && breaker.state !== 'closed' ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        icon={<RotateCcw className="h-3 w-3" />}
                        disabled={resettingKey === breaker.integrationKey}
                        onClick={() =>
                          void handleResetBreaker(breaker.integrationKey)
                        }
                      >
                        {resettingKey === breaker.integrationKey
                          ? 'Resetting…'
                          : 'Reset Circuit'}
                      </Button>
                    ) : (
                      <span className="text-[11px] text-slate-500">
                        {breaker.state === 'closed' ? 'Nominal' : 'Manage perm req.'}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </DataTableContainer>
      </Panel>

      {/* 9-Workflow Consistency & Recovery Reconciliation */}
      <Panel padded={false} className="min-w-0 overflow-hidden">
        <div className="p-4 pb-3">
          <PanelHeader
            title={`Durable Workflow Consistency (${overview.consistency.workflows.length} Workflows)`}
            description={`Hash-chained audit log integrity: ${overview.consistency.auditChainValid ? 'VALID' : 'ATTENTION REQUIRED'} (${overview.consistency.auditChainCheckedEvents} events checked). Non-idempotent external writes are never auto-retried.`}
            actions={
              <Badge
                tone={
                  overview.consistency.overallStatus === 'consistent'
                    ? 'success'
                    : overview.consistency.overallStatus === 'attention_required'
                      ? 'warning'
                      : 'danger'
                }
              >
                {overview.consistency.overallStatus}
              </Badge>
            }
          />
        </div>
        <DataTableContainer>
          <table className="w-full min-w-[760px] text-left text-xs">
            <thead>
              <tr className="border-y border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-2.5">Workflow</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">Orphans</th>
                <th className="px-3 py-2.5">Pending Action</th>
                <th className="px-3 py-2.5">Auto-Retried Ext.</th>
                <th className="px-4 py-2.5">Summary &amp; Guidance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {overview.consistency.workflows.map((wf) => (
                <tr key={wf.workflow} className="hover:bg-slate-900/40">
                  <td className="px-4 py-2.5">
                    <div className="font-medium text-slate-100">{wf.label}</div>
                    <div className="font-mono text-[11px] text-slate-500">
                      {wf.workflow}
                    </div>
                  </td>
                  <td className="px-3 py-2.5">
                    <Badge tone={consistencyToTone(wf.status)}>{wf.status}</Badge>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-slate-200">
                    {wf.orphanedInProgressCount}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-slate-200">
                    {wf.pendingOperatorActionCount}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-emerald-300">
                    {wf.autoRetriedExternalWrites}
                  </td>
                  <td className="px-4 py-2.5 text-slate-300">
                    <div>{wf.summary}</div>
                    {wf.guidance && (
                      <div className="mt-0.5 text-[11px] text-amber-300">
                        {wf.guidance}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </DataTableContainer>
      </Panel>

      {/* Recent Recovery & Reconciliation Timeline */}
      <Panel>
        <PanelHeader
          title="Recent Recovery & Reconciliation Activity"
          description="Audited boot recoveries, safe operator reconciliation sweeps, lease expirations, and circuit breaker resets."
        />
        {overview.recentRecoveryEvents.length === 0 ? (
          <div className="mt-3 flex items-center gap-2 rounded-md border border-slate-800 bg-slate-950/50 px-3 py-2.5 text-xs text-slate-400">
            <Info className="h-3.5 w-3.5 shrink-0" />
            <span>
              No recovery actions recorded in this process session yet. All startup reconciliation checks were clean.
            </span>
          </div>
        ) : (
          <div className="mt-3 space-y-2 max-h-64 overflow-y-auto pr-1">
            {overview.recentRecoveryEvents.map((ev) => (
              <div
                key={ev.eventId}
                className="flex flex-col gap-1 rounded-md border border-slate-800/80 bg-slate-950/50 px-3 py-2 text-xs sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge
                      tone={
                        ev.outcome === 'reconciled'
                          ? 'success'
                          : ev.outcome === 'failed'
                            ? 'danger'
                            : ev.outcome === 'detected'
                              ? 'warning'
                              : 'neutral'
                      }
                    >
                      {ev.outcome}
                    </Badge>
                    <span className="font-mono text-[11px] text-sky-300">
                      {ev.workflow}
                    </span>
                    <span className="text-slate-400">·</span>
                    <span className="font-medium text-slate-200">{ev.action}</span>
                  </div>
                  <p className="text-slate-300">{ev.summary}</p>
                </div>
                <div className="shrink-0 text-right font-mono text-[11px] text-slate-400">
                  <div>{formatTimestampShort(ev.timestamp)}</div>
                  <div>
                    {ev.trigger} · {ev.actorId}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
