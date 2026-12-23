import {
  ArrowUpRight,
  CheckCircle2,
  Clock,
  Cpu,
  HardDrive,
  Plug,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Badge,
  Button,
  DataTableContainer,
  Panel,
  PanelHeader,
  ProgressBar,
  StatMetric,
  StatusIndicator,
  type StatusTone,
} from '../ui';
import type {
  AdminDrilldownTargetDto,
  OperationalHealthStateDto,
  UnifiedHealthSnapshotDto,
} from './adminTypes';

function stateToTone(state: OperationalHealthStateDto): StatusTone {
  switch (state) {
    case 'healthy':
      return 'success';
    case 'degraded':
      return 'warning';
    case 'unhealthy':
      return 'danger';
    default:
      return 'neutral';
  }
}

function stateLabel(state: OperationalHealthStateDto): string {
  switch (state) {
    case 'healthy':
      return 'Healthy';
    case 'degraded':
      return 'Degraded';
    case 'unhealthy':
      return 'Unhealthy';
    case 'disabled':
      return 'Disabled';
    default:
      return 'Unknown';
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatTs(ts: string | null): string {
  if (!ts) return '—';
  const ms = Date.parse(ts);
  if (!Number.isFinite(ms)) return '—';
  return new Date(ms).toLocaleString();
}

export function OperationalHealthOverview({
  snapshot,
  activeAlertCount,
  criticalAlertCount,
  onDrilldown,
  onOpenAlertsTab,
}: {
  snapshot: UnifiedHealthSnapshotDto;
  activeAlertCount: number;
  criticalAlertCount: number;
  onDrilldown: (target: AdminDrilldownTargetDto) => void;
  onOpenAlertsTab: () => void;
}) {
  const { backupPosture, storage } = snapshot;

  return (
    <div className="space-y-5" data-testid="ops-health-overview">
      {/* Top KPI Summary Row */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Overall Health"
          value={stateLabel(snapshot.overallState)}
          subtext={`${snapshot.summaryCounts.healthy} healthy · ${snapshot.summaryCounts.degraded} degraded · ${snapshot.summaryCounts.unhealthy} unhealthy`}
          tone={
            snapshot.overallState === 'healthy'
              ? 'success'
              : snapshot.overallState === 'unhealthy'
                ? 'danger'
                : 'warning'
          }
        />
        <StatMetric
          label="Active Alerts"
          value={String(activeAlertCount)}
          subtext={`${criticalAlertCount} critical · evaluated ${formatTs(snapshot.evaluatedAt)}`}
          tone={criticalAlertCount > 0 ? 'danger' : activeAlertCount > 0 ? 'warning' : 'success'}
        />
        <StatMetric
          label="Backup RPO Posture"
          value={
            backupPosture.local.backupAgeHours !== null
              ? `${backupPosture.local.backupAgeHours}h / ${backupPosture.local.rpoTargetHours}h`
              : 'No Verified Backup'
          }
          subtext={
            backupPosture.local.rpoBreached
              ? 'RPO target breached'
              : backupPosture.local.latestKnownGoodBackupId
                ? `Known-good: ${backupPosture.local.latestKnownGoodBackupId}`
                : 'Create or schedule baseline backup'
          }
          tone={
            backupPosture.local.rpoBreached
              ? 'danger'
              : !backupPosture.local.latestKnownGoodBackupId || backupPosture.local.rpoWarning
                ? 'warning'
                : 'success'
          }
        />
        <StatMetric
          label="Backup Storage Utilization"
          value={`${storage.utilizationPercent}%`}
          subtext={`${formatBytes(storage.backupUsedBytes)} / ${formatBytes(storage.backupCapacityBytes)} cap`}
          tone={
            storage.state === 'unhealthy'
              ? 'danger'
              : storage.state === 'degraded'
                ? 'warning'
                : 'success'
          }
        />
      </div>

      {/* Component Health Matrix */}
      <Panel>
        <PanelHeader
          title="Component Health Matrix"
          description="Unified readiness and health across 11 runtime, backup, DR, storage, security, and optional integration dimensions. Optional integration failures never mark the core application unhealthy."
          actions={
            activeAlertCount > 0 ? (
              <Button
                variant="secondary"
                size="sm"
                icon={<ShieldAlert className="h-3.5 w-3.5" />}
                onClick={onOpenAlertsTab}
              >
                Inspect {activeAlertCount} Active Alert{activeAlertCount === 1 ? '' : 's'}
              </Button>
            ) : undefined
          }
        />

        <div
          className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-3"
          data-testid="ops-component-matrix"
        >
          {snapshot.components.map((comp) => (
            <div
              key={comp.id}
              data-testid={`ops-component-${comp.id}`}
              className="flex flex-col justify-between gap-2.5 rounded-lg border border-slate-200 bg-slate-50/60 p-3.5 dark:border-slate-800 dark:bg-[#0D1424]"
            >
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {comp.label}
                  </span>
                  <StatusIndicator
                    label={stateLabel(comp.state)}
                    tone={stateToTone(comp.state)}
                  />
                </div>
                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {comp.summary}
                </p>
              </div>
              <div className="flex items-center justify-between gap-2 border-t border-slate-200/70 pt-2 dark:border-slate-800/80">
                <Badge tone={comp.critical ? 'info' : 'neutral'}>
                  {comp.critical ? 'Critical Path' : 'Optional / Advisory'}
                </Badge>
                {comp.drilldownTarget !== 'system_ops' && (
                  <button
                    type="button"
                    onClick={() => onDrilldown(comp.drilldownTarget)}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 hover:text-blue-700 dark:text-blue-400 dark:hover:text-blue-300"
                  >
                    Open workspace <ArrowUpRight className="h-3 w-3" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </Panel>

      {/* Backup & Disaster Recovery Posture (Explicit State Separation) */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel>
          <PanelHeader
            title="Backup & Disaster Recovery Posture"
            description="Explicitly separates local backup creation, local integrity verification, off-site replication, remote verification, and completed restores."
            actions={
              <Button
                variant="secondary"
                size="sm"
                onClick={() => onDrilldown('backup_recovery')}
              >
                Backup &amp; Recovery
              </Button>
            }
          />
          <dl className="mt-4 space-y-2 text-xs">
            {[
              ['Last Local Backup Created', formatTs(backupPosture.local.lastBackupCreatedAt)],
              ['Last Local Backup Verified', formatTs(backupPosture.local.lastBackupVerifiedAt)],
              [
                'Latest Known-Good Local',
                backupPosture.local.latestKnownGoodBackupId ?? 'None recorded',
              ],
              [
                'Last Successful Scheduled Run',
                formatTs(backupPosture.scheduler.lastSuccessfulScheduledBackupAt),
              ],
              [
                'Next Scheduled Backup',
                backupPosture.scheduler.enabled
                  ? formatTs(backupPosture.scheduler.nextScheduledBackupAt)
                  : 'Schedule disabled',
              ],
              [
                'Last Off-Site Replication',
                backupPosture.replication.enabled
                  ? formatTs(backupPosture.replication.lastReplicatedAt)
                  : 'Remote replication disabled',
              ],
              [
                'Last Remote Copy Verified',
                backupPosture.replication.enabled
                  ? formatTs(backupPosture.replication.lastRemoteVerifiedAt)
                  : 'Remote replication disabled',
              ],
              [
                'Latest Known-Good Remote',
                backupPosture.replication.latestKnownGoodRemoteBackupId ?? 'None verified',
              ],
              [
                'Last Completed Restore',
                formatTs(backupPosture.recovery.lastRestoreCompletedAt),
              ],
            ].map(([label, value]) => (
              <div
                key={label}
                className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-1.5 last:border-0 dark:border-slate-800/70"
              >
                <dt className="flex items-center gap-1.5 text-slate-500 dark:text-slate-400">
                  <Clock className="h-3.5 w-3.5 shrink-0" />
                  {label}
                </dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">
                  {value}
                </dd>
              </div>
            ))}
          </dl>
        </Panel>

        <Panel>
          <PanelHeader
            title="Storage Capacity & Integration Health"
            description="Local backup storage utilization against retention thresholds and sanitized external integration status."
          />
          <div className="mt-4 space-y-4">
            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-[#0D1424]">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-200">
                  <HardDrive className="h-3.5 w-3.5 text-blue-500" />
                  Backup Directory Storage
                </span>
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {storage.utilizationPercent}% ({formatBytes(storage.backupUsedBytes)} /{' '}
                  {formatBytes(storage.backupCapacityBytes)})
                </span>
              </div>
              <div className="mt-2">
                <ProgressBar
                  value={Math.min(100, storage.utilizationPercent)}
                  tone={
                    storage.state === 'unhealthy'
                      ? 'danger'
                      : storage.state === 'degraded'
                        ? 'warning'
                        : 'success'
                  }
                />
              </div>
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                <span>
                  Warn: {storage.warnPercent}% · Critical: {storage.criticalPercent}%
                </span>
                <span>
                  Live SQLite DB:{' '}
                  {storage.databaseSizeBytes !== null
                    ? formatBytes(storage.databaseSizeBytes)
                    : 'In-memory'}
                </span>
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-300">
                <span className="flex items-center gap-1.5">
                  <Plug className="h-3.5 w-3.5 text-slate-400" />
                  Optional External Integrations
                </span>
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  Isolated from core liveness/readiness
                </span>
              </div>
              {snapshot.integrations.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs dark:border-slate-800"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      {item.label}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      {item.summary}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusIndicator
                      label={stateLabel(item.state)}
                      tone={stateToTone(item.state)}
                    />
                    <button
                      type="button"
                      onClick={() => onDrilldown(item.drilldownTarget)}
                      className="text-[11px] font-medium text-blue-600 hover:underline dark:text-blue-400"
                    >
                      Manage
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </Panel>
      </div>

      {/* Background Worker Observability Table */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Background Worker Observability"
            description="Safe operational telemetry for delivery, scheduling, replication, restore, assessment, and simulation workers (no raw payloads, credentials, or stack traces)."
          />
        </div>
        <DataTableContainer className="rounded-none border-0">
          <table
            className="w-full min-w-[760px] text-left text-xs"
            data-testid="ops-workers-table"
          >
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Worker</th>
                <th className="px-4 py-2.5">State</th>
                <th className="px-4 py-2.5">Heartbeat</th>
                <th className="px-4 py-2.5">Workload / Queue</th>
                <th className="px-4 py-2.5">Consecutive Failures</th>
                <th className="px-4 py-2.5">Last Success</th>
                <th className="px-4 py-2.5">Last Error Category</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {snapshot.workers.map((worker) => (
                <tr key={worker.workerId}>
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2 font-medium text-slate-900 dark:text-slate-100">
                      <Cpu className="h-3.5 w-3.5 shrink-0 text-blue-500" />
                      <span>{worker.label}</span>
                    </div>
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusIndicator
                      label={worker.state}
                      tone={stateToTone(worker.healthState)}
                    />
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                    {worker.heartbeatStale ? (
                      <Badge tone="danger">
                        Stale ({worker.heartbeatAgeSeconds ?? '?'}s)
                      </Badge>
                    ) : worker.heartbeatAgeSeconds !== null ? (
                      <span>{worker.heartbeatAgeSeconds}s ago</span>
                    ) : (
                      <span>—</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                    {worker.currentWorkload}/{worker.maxConcurrency} active · {worker.queueDepth} queued
                  </td>
                  <td className="px-4 py-2.5 font-mono">
                    {worker.consecutiveFailures > 0 ? (
                      <Badge tone="warning">{worker.consecutiveFailures}</Badge>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="h-3.5 w-3.5" /> 0
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                    {formatTs(worker.lastSuccessAt)}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                    {worker.lastErrorCategory ? (
                      <Badge tone="danger">{worker.lastErrorCategory}</Badge>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-slate-400">
                        <ShieldCheck className="h-3.5 w-3.5" /> None
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </DataTableContainer>
      </Panel>
    </div>
  );
}
