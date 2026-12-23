import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Database,
  Gauge,
  Info,
  Layers,
  RefreshCw,
  Server,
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
  PerformanceHealthStatus,
  PerformanceOverviewSnapshot,
} from './adminTypes';

interface PerformanceCapacityPanelProps {
  overview: PerformanceOverviewSnapshot;
  onRefresh: () => Promise<void>;
}

function perfTone(
  status: PerformanceHealthStatus
): 'success' | 'warning' | 'danger' {
  if (status === 'healthy') return 'success';
  if (status === 'degraded') return 'warning';
  return 'danger';
}

function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes)) return 'Unavailable';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatMs(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return 'Unavailable';
  return `${ms.toFixed(ms >= 100 ? 0 : 1)} ms`;
}

export function PerformanceCapacityPanel({
  overview,
  onRefresh,
}: PerformanceCapacityPanelProps) {
  const apiLat = overview.api.latency;
  const el = overview.eventLoop;
  const mem = overview.cpuMemory;
  const db = overview.database;

  return (
    <div
      className="min-w-0 max-w-full space-y-5 overflow-x-hidden"
      data-testid="ops-performance-capacity-panel"
    >
      {/* Header & Runtime Context */}
      <Panel className="min-w-0 overflow-hidden">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <StatusIndicator
                label={`Performance Posture: ${overview.overallStatus}`}
                tone={perfTone(overview.overallStatus)}
              />
              <Badge tone="info">{overview.classification}</Badge>
              <Badge tone="neutral">{overview.runtimeProfile}</Badge>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Host: {overview.hardware.nodeVersion} · {overview.hardware.platform}/
              {overview.hardware.arch} · {overview.hardware.cpuCount} vCPU ·{' '}
              {overview.hardware.totalMemoryMb} MiB total RAM (
              {overview.hardware.freeMemoryMb} MiB free) · Uptime{' '}
              {overview.uptimeSeconds}s
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            icon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void onRefresh()}
          >
            Refresh Performance
          </Button>
        </div>

        {/* Capacity Warnings */}
        {overview.capacityWarnings.length > 0 ? (
          <div className="mt-4 space-y-2" data-testid="perf-capacity-warnings">
            {overview.capacityWarnings.map((w) => (
              <div
                key={w.id}
                className={`rounded-md border px-3.5 py-2.5 text-xs ${
                  w.severity === 'critical'
                    ? 'border-red-200 bg-red-50/80 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200'
                    : 'border-amber-200 bg-amber-50/80 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-semibold">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    {w.title}
                  </span>
                  <span className="font-mono text-[11px]">
                    Observed: {w.observedValue} (Threshold: {w.thresholdValue})
                  </span>
                </div>
                <p className="mt-1 opacity-90">{w.message}</p>
                <p className="mt-1 text-[11px] opacity-80">Guidance: {w.guidance}</p>
              </div>
            ))}
          </div>
        ) : (
          <div className="mt-4 flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50/70 px-3.5 py-2.5 text-xs text-emerald-800 dark:border-emerald-900/50 dark:bg-emerald-950/25 dark:text-emerald-300">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>
              All monitored single-node capacity indicators (API latency, event-loop lag,
              process memory, SQLite lock budget, and worker queues) are within healthy
              thresholds.
            </span>
          </div>
        )}
      </Panel>

      {/* Primary Performance KPIs */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="API Latency (p95)"
          value={apiLat ? formatMs(apiLat.p95Ms) : 'No samples'}
          subtext={
            apiLat
              ? `p50 ${formatMs(apiLat.p50Ms)} · p99 ${formatMs(apiLat.p99Ms)} · ${overview.api.totalRequests} reqs · ${overview.api.errorRatePercent}% err`
              : `${overview.api.totalRequests} reqs · ${overview.api.requestsPerSecond} req/s`
          }
          tone={
            apiLat && apiLat.p95Ms >= 1500
              ? 'danger'
              : apiLat && apiLat.p95Ms >= 500
                ? 'warning'
                : 'success'
          }
        />
        <StatMetric
          label="Event-Loop Lag (p95)"
          value={el.available ? formatMs(el.p95Ms) : 'Awaiting tick'}
          subtext={
            el.available
              ? `p50 ${formatMs(el.p50Ms)} · p99 ${formatMs(el.p99Ms)} · max ${formatMs(el.maxMs)}`
              : el.note
          }
          tone={perfTone(el.status)}
        />
        <StatMetric
          label="Process Memory & CPU"
          value={`${mem.rssMb} MiB RSS`}
          subtext={`Heap ${mem.heapUsedMb}/${mem.heapTotalMb} MiB (${mem.heapUtilizationPercent}%) · CPU ${
            mem.cpuAvailable && mem.cpuPercent !== null ? `${mem.cpuPercent}%` : 'Sampling…'
          }`}
          tone={perfTone(mem.status)}
        />
        <StatMetric
          label="SQLite WAL & Transactions"
          value={`${db.totalTransactions} tx (${db.transactionsPerSecond}/s)`}
          subtext={`Schema v${db.schemaVersion ?? '?'} · Busy ${db.busyEventsCount} (exhausted ${db.busyRetriesExhausted}) · WAL ${formatBytes(db.walFileSizeBytes)}`}
          tone={perfTone(db.status)}
        />
      </div>

      {/* API Endpoint Latency Breakdown */}
      <Panel padded={false} className="min-w-0 overflow-hidden">
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="API Endpoint Latency & Error Rates"
            description={`${overview.api.note} Sorted by p95 latency descending.`}
          />
        </div>
        {overview.api.endpoints.length > 0 ? (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[700px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Normalized Route</th>
                  <th className="px-4 py-2.5 text-right">Requests</th>
                  <th className="px-4 py-2.5 text-right">RPS</th>
                  <th className="px-4 py-2.5 text-right">p50</th>
                  <th className="px-4 py-2.5 text-right">p95</th>
                  <th className="px-4 py-2.5 text-right">p99</th>
                  <th className="px-4 py-2.5 text-right">Max</th>
                  <th className="px-4 py-2.5 text-right">Errors (4xx/5xx)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {overview.api.endpoints.slice(0, 20).map((ep) => (
                  <tr key={ep.routeKey}>
                    <td className="px-4 py-2 font-mono font-medium text-slate-900 dark:text-slate-100">
                      <Badge
                        tone={
                          ep.method === 'GET'
                            ? 'info'
                            : ep.method === 'POST'
                              ? 'warning'
                              : 'neutral'
                        }
                        className="mr-2"
                      >
                        {ep.method}
                      </Badge>
                      {ep.pathPattern}
                    </td>
                    <td className="px-4 py-2 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {ep.requestCount}
                    </td>
                    <td className="px-4 py-2 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                      {ep.requestsPerSecond}
                    </td>
                    <td className="px-4 py-2 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {ep.latency.p50Ms} ms
                    </td>
                    <td className="px-4 py-2 text-right font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                      {ep.latency.p95Ms} ms
                    </td>
                    <td className="px-4 py-2 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {ep.latency.p99Ms} ms
                    </td>
                    <td className="px-4 py-2 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                      {ep.latency.maxMs} ms
                    </td>
                    <td className="px-4 py-2 text-right font-mono tabular-nums">
                      <span
                        className={
                          ep.error5xxCount > 0
                            ? 'font-semibold text-red-600 dark:text-red-400'
                            : ep.error4xxCount > 0
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-slate-500 dark:text-slate-400'
                        }
                      >
                        {ep.error4xxCount}/{ep.error5xxCount} ({ep.errorRatePercent}%)
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        ) : (
          <div className="px-5 py-4 text-xs text-slate-600 dark:text-slate-400">
            No API request latency samples recorded yet in this runtime session.
          </div>
        )}
      </Panel>

      {/* Event-Loop, CPU/Memory Trend & SQLite Performance */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel className="min-w-0 overflow-hidden">
          <PanelHeader
            title="Event-Loop Lag, CPU & Memory Growth"
            description="Native Node.js perf_hooks event-loop histogram and bounded RSS/heap memory trend."
          />
          <dl className="mt-4 space-y-2 text-xs">
            {[
              [
                'Event-Loop Delay (p50 / p95 / p99)',
                el.available
                  ? `${formatMs(el.p50Ms)} / ${formatMs(el.p95Ms)} / ${formatMs(el.p99Ms)}`
                  : 'Unavailable (awaiting interval tick)',
              ],
              [
                'Event-Loop Mean / Max',
                el.available ? `${formatMs(el.meanMs)} / ${formatMs(el.maxMs)}` : 'Unavailable',
              ],
              [
                'Process CPU Utilization',
                mem.cpuAvailable && mem.cpuPercent !== null
                  ? `${mem.cpuPercent}% (user ${mem.cpuUserMs} ms / sys ${mem.cpuSystemMs} ms)`
                  : `Unavailable (awaiting >100ms delta; user ${mem.cpuUserMs} ms)`,
              ],
              [
                'RSS / Heap Used / External',
                `${mem.rssMb} MiB / ${mem.heapUsedMb} MiB / ${mem.externalMb} MiB`,
              ],
              [
                'Observed Memory Growth Slope',
                mem.memoryGrowthAvailable && mem.memoryGrowthMbPerHour !== null
                  ? `${mem.memoryGrowthMbPerHour >= 0 ? '+' : ''}${mem.memoryGrowthMbPerHour} MiB/hr (${mem.sampleCount} samples)`
                  : `Unavailable — ${mem.memoryGrowthNote}`,
              ],
            ].map(([label, value]) => (
              <div
                key={label}
                className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2 last:border-0 dark:border-slate-800/70"
              >
                <dt className="flex items-center gap-1.5 text-slate-500 dark:text-slate-400">
                  <Cpu className="h-3.5 w-3.5 shrink-0" />
                  {label}
                </dt>
                <dd className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {value}
                </dd>
              </div>
            ))}
          </dl>
        </Panel>

        <Panel className="min-w-0 overflow-hidden">
          <PanelHeader
            title="SQLite WAL Database Performance"
            description="Single-node embedded SQLite transaction throughput, lock contention, slow ops, and storage footprint."
          />
          <dl className="mt-4 space-y-2 text-xs">
            {[
              [
                'Journal & Durability Mode',
                `${db.journalMode.toUpperCase()} · synchronous=${db.synchronousMode} · Schema v${db.schemaVersion ?? '?'}`,
              ],
              [
                'Transactions Completed',
                `${db.totalTransactions} (${db.transactionsPerSecond} tx/s session avg)`,
              ],
              [
                'Slow Operations / Max Op',
                `${db.slowOperationsCount} (>= ${db.slowThresholdMs} ms) · max ${db.maxObservedOperationMs} ms`,
              ],
              [
                'SQLITE_BUSY / Lock Retries',
                `${db.busyEventsCount} events · ${db.busyRetriesSucceeded} recovered · ${db.busyRetriesExhausted} exhausted`,
              ],
              [
                'Write Errors / Integrity',
                `${db.writeErrorsCount} write errors · quick_check=${db.integrityStatus}`,
              ],
              [
                'SQLite File / WAL Sidecar Size',
                `${formatBytes(db.databaseFileSizeBytes)} DB · ${formatBytes(db.walFileSizeBytes)} WAL`,
              ],
            ].map(([label, value]) => (
              <div
                key={label}
                className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2 last:border-0 dark:border-slate-800/70"
              >
                <dt className="flex items-center gap-1.5 text-slate-500 dark:text-slate-400">
                  <Database className="h-3.5 w-3.5 shrink-0" />
                  {label}
                </dt>
                <dd className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {value}
                </dd>
              </div>
            ))}
          </dl>
        </Panel>
      </div>

      {/* Managed Background Worker Throughput & Queue Depth */}
      <Panel padded={false} className="min-w-0 overflow-hidden">
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Background Worker Concurrency, Queues & Throughput"
            description="Live capacity posture across all 8 managed SoVaEye background workers and executors."
          />
        </div>
        <DataTableContainer className="rounded-none border-0">
          <table className="w-full min-w-[720px] text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Worker</th>
                <th className="px-4 py-2.5">State</th>
                <th className="px-4 py-2.5 text-right">In-Flight / Max</th>
                <th className="px-4 py-2.5 text-right">Utilization</th>
                <th className="px-4 py-2.5 text-right">Queue Depth</th>
                <th className="px-4 py-2.5 text-right">Failed / DLQ</th>
                <th className="px-4 py-2.5">Throughput</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {overview.workers.map((w) => (
                <tr key={w.workerKey}>
                  <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                    <span className="inline-flex items-center gap-1.5">
                      <Server className="h-3.5 w-3.5 text-slate-400" />
                      {w.label}
                    </span>
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge
                      tone={
                        w.health === 'healthy'
                          ? 'success'
                          : w.health === 'degraded'
                            ? 'warning'
                            : w.health === 'unhealthy'
                              ? 'danger'
                              : 'neutral'
                      }
                    >
                      {w.state}
                    </Badge>
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {w.inFlightCount} / {w.maxConcurrency}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {w.utilizationPercent}%
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {w.queueDepth}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {w.failedOrDeadLetterCount}
                  </td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">
                    {w.throughputAvailable && w.throughputPerMinute !== null ? (
                      <span className="font-mono text-slate-800 dark:text-slate-200">
                        {w.throughputPerMinute}/min · {w.throughputNote}
                      </span>
                    ) : (
                      <span className="text-[11px]">{w.throughputNote}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </DataTableContainer>
      </Panel>

      {/* Assessment, Scanner, Backup & Compliance Workload Durations */}
      <Panel padded={false} className="min-w-0 overflow-hidden">
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Operational Workload Execution Durations"
            description="Measured execution durations in the current runtime session. Unexecuted workloads are explicitly labeled unavailable."
          />
        </div>
        <DataTableContainer className="rounded-none border-0">
          <table className="w-full min-w-[680px] text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Workload Category</th>
                <th className="px-4 py-2.5 text-right">Runs (OK/Fail)</th>
                <th className="px-4 py-2.5 text-right">p50</th>
                <th className="px-4 py-2.5 text-right">p95</th>
                <th className="px-4 py-2.5 text-right">Max</th>
                <th className="px-4 py-2.5">Measurement Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {overview.workloads.map((wl) => (
                <tr key={wl.category}>
                  <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                    <span className="inline-flex items-center gap-1.5">
                      <Layers className="h-3.5 w-3.5 text-slate-400" />
                      {wl.label}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {wl.totalRuns} ({wl.succeededRuns}/{wl.failedRuns})
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {wl.available && wl.latency ? `${wl.latency.p50Ms} ms` : 'Unavailable'}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {wl.available && wl.latency ? `${wl.latency.p95Ms} ms` : 'Unavailable'}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {wl.available && wl.latency ? `${wl.latency.maxMs} ms` : 'Unavailable'}
                  </td>
                  <td className="px-4 py-2.5 text-[11px] text-slate-600 dark:text-slate-400">
                    {wl.note}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </DataTableContainer>
      </Panel>

      {/* Telemetry Bounds & Honesty Disclosure */}
      <div className="flex flex-wrap items-start gap-2 rounded-lg border border-slate-200 bg-slate-50/70 px-4 py-3 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-blue-500" />
        <div className="min-w-0 space-y-1">
          <p className="font-medium text-slate-700 dark:text-slate-300">
            <Gauge className="mr-1 inline h-3 w-3" />
            Bounded Telemetry Memory Guarantees &amp; Honesty Notice
          </p>
          <p>{overview.telemetryHonestyNote}</p>
          <p className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
            <Activity className="mr-1 inline h-3 w-3" />
            Bounds: globalSamples={overview.measurementBounds.maxGlobalLatencySamples} ·
            routeSamples={overview.measurementBounds.maxRouteLatencySamples} · maxRoutes=
            {overview.measurementBounds.maxTrackedRoutes} · memoryHistory=
            {overview.measurementBounds.maxMemoryHistoryPoints} · workloadSamples=
            {overview.measurementBounds.maxWorkloadSamplesPerCategory}
          </p>
        </div>
      </div>
    </div>
  );
}
