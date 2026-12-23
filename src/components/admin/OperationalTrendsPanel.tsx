import { BarChart3, Clock, Database, HardDrive } from 'lucide-react';
import {
  Badge,
  DataTableContainer,
  EmptyState,
  Panel,
  PanelHeader,
  StatMetric,
} from '../ui';
import type { OperationalMetricsSnapshotDto } from './adminTypes';

function formatBytes(bytes: number | null): string {
  if (bytes === null) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatMs(ms: number | null): string {
  if (ms === null) return '—';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function OperationalTrendsPanel({
  metrics,
}: {
  metrics: OperationalMetricsSnapshotDto;
}) {
  const { current, history, retentionBounds } = metrics;
  const recentPoints = history.slice(-24);

  return (
    <div className="space-y-5" data-testid="ops-trends-panel">
      {/* Current Operational Metrics KPI Grid */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Scheduled Backup Success Rate"
          value={
            current.backupSuccessRatePercent !== null
              ? `${current.backupSuccessRatePercent}%`
              : 'No Runs Yet'
          }
          subtext={`Avg duration: ${formatMs(current.avgBackupDurationMs)} · Last size: ${formatBytes(current.lastBackupSizeBytes)}`}
          tone={
            current.backupSuccessRatePercent === null
              ? 'neutral'
              : current.backupSuccessRatePercent >= 95
                ? 'success'
                : 'warning'
          }
        />
        <StatMetric
          label="Replication Success Rate"
          value={
            current.replicationSuccessRatePercent !== null
              ? `${current.replicationSuccessRatePercent}%`
              : 'No Runs Yet'
          }
          subtext={`Avg duration: ${formatMs(current.avgReplicationDurationMs)} · Total: ${current.replicationCountTotal}`}
          tone={
            current.replicationSuccessRatePercent === null
              ? 'neutral'
              : current.replicationSuccessRatePercent >= 95
                ? 'success'
                : 'warning'
          }
        />
        <StatMetric
          label="Worker Failures & Dead Letters"
          value={`${current.workerFailureCount} / ${current.deliveryDeadLetterCount}`}
          subtext={`Queued deliveries: ${current.deliveryQueuedCount} · Last restore: ${formatMs(current.lastRestoreDurationMs)}`}
          tone={
            current.workerFailureCount > 0 || current.deliveryDeadLetterCount > 0
              ? 'warning'
              : 'success'
          }
        />
        <StatMetric
          label="Active Alerts by Severity"
          value={`${current.alertCountsBySeverity.critical}C / ${current.alertCountsBySeverity.warning}W / ${current.alertCountsBySeverity.info}I`}
          subtext={`Ring buffer: ${retentionBounds.currentHistoryPoints} / ${retentionBounds.maxHistoryPoints} pts (${retentionBounds.maxAgeHours}h max)`}
          tone={
            current.alertCountsBySeverity.critical > 0
              ? 'danger'
              : current.alertCountsBySeverity.warning > 0
                ? 'warning'
                : 'success'
          }
        />
      </div>

      {/* Visual Storage & Health Trend Bars */}
      <Panel>
        <PanelHeader
          title="Bounded Storage & Health Trend"
          description={`Ring-buffered operational telemetry persisted outside SQLite (max ${retentionBounds.maxHistoryPoints} samples, ${retentionBounds.maxAgeHours}h retention). Also exposed at GET /api/ops/metrics?format=prometheus (requires system.operations.view).`}
          actions={
            <Badge tone="info">
              <Database className="mr-1 inline h-3 w-3" />
              Bounded Retention Active
            </Badge>
          }
        />

        {recentPoints.length === 0 ? (
          <div className="mt-4">
            <EmptyState
              title="No historical trend samples recorded yet"
              description="Trend samples are recorded periodically by the observability loop or whenever an operator clicks Evaluate Now under Alerts & Incidents."
            />
          </div>
        ) : (
          <div className="mt-4 space-y-4">
            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-[#0D1424]">
              <div className="mb-2 flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
                <span className="flex items-center gap-1.5 font-medium">
                  <HardDrive className="h-3.5 w-3.5 text-blue-500" />
                  Backup Storage Utilization Trend (Last {recentPoints.length} Samples)
                </span>
                <span className="font-mono">0% — 100%</span>
              </div>
              <div className="flex h-24 items-end gap-1.5">
                {recentPoints.map((pt, i) => {
                  const pct = Math.max(0, Math.min(100, Math.round(pt.storageUtilizationPercent)));
                  const heightClass =
                    pct >= 90
                      ? 'h-24'
                      : pct >= 75
                        ? 'h-20'
                        : pct >= 60
                          ? 'h-16'
                          : pct >= 45
                            ? 'h-12'
                            : pct >= 30
                              ? 'h-8'
                              : pct >= 15
                                ? 'h-5'
                                : 'h-2';
                  const barColor =
                    pt.overallState === 'unhealthy'
                      ? 'bg-red-500'
                      : pt.overallState === 'degraded'
                        ? 'bg-amber-500'
                        : 'bg-blue-500';
                  return (
                    <div
                      key={`${pt.timestamp}-${i}`}
                      title={`${new Date(pt.timestamp).toLocaleString()} · State: ${pt.overallState} · Storage: ${pt.storageUtilizationPercent}%`}
                      className="flex flex-1 flex-col items-center justify-end"
                    >
                      <div
                        className={`w-full rounded-t ${heightClass} ${barColor} transition-all`}
                      />
                    </div>
                  );
                })}
              </div>
            </div>

            <DataTableContainer>
              <table className="w-full min-w-[680px] text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Sample Time</th>
                    <th className="px-4 py-2.5">Health State</th>
                    <th className="px-4 py-2.5">Storage Used</th>
                    <th className="px-4 py-2.5">Backup Success</th>
                    <th className="px-4 py-2.5">Replication Success</th>
                    <th className="px-4 py-2.5">Worker Failures</th>
                    <th className="px-4 py-2.5">Active Alerts (C/W/I)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {[...recentPoints].reverse().map((pt, idx) => (
                    <tr key={`${pt.timestamp}-${idx}`}>
                      <td className="px-4 py-2 font-mono text-slate-600 dark:text-slate-400">
                        <span className="inline-flex items-center gap-1">
                          <Clock className="h-3 w-3" />
                          {new Date(pt.timestamp).toLocaleString()}
                        </span>
                      </td>
                      <td className="px-4 py-2">
                        <Badge
                          tone={
                            pt.overallState === 'healthy'
                              ? 'success'
                              : pt.overallState === 'unhealthy'
                                ? 'danger'
                                : 'warning'
                          }
                        >
                          {pt.overallState}
                        </Badge>
                      </td>
                      <td className="px-4 py-2 font-mono text-slate-800 dark:text-slate-200">
                        {formatBytes(pt.storageUsedBytes)} ({pt.storageUtilizationPercent}%)
                      </td>
                      <td className="px-4 py-2 font-mono text-slate-700 dark:text-slate-300">
                        {pt.backupSuccessRatePercent !== null
                          ? `${pt.backupSuccessRatePercent}%`
                          : '—'}
                      </td>
                      <td className="px-4 py-2 font-mono text-slate-700 dark:text-slate-300">
                        {pt.replicationSuccessRatePercent !== null
                          ? `${pt.replicationSuccessRatePercent}%`
                          : '—'}
                      </td>
                      <td className="px-4 py-2 font-mono text-slate-700 dark:text-slate-300">
                        {pt.workerFailureCount}
                      </td>
                      <td className="px-4 py-2 font-mono text-slate-700 dark:text-slate-300">
                        {pt.activeAlertsCritical} / {pt.activeAlertsWarning} / {pt.activeAlertsInfo}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </DataTableContainer>
          </div>
        )}
      </Panel>
    </div>
  );
}
