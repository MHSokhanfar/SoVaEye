import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Database,
  HardDrive,
  RefreshCw,
  Server,
  ShieldCheck,
} from 'lucide-react';
import { useOperatorAuth } from '../../context/OperatorAuthContext';
import type { AuthoritativeAdminTabId } from '../../utils/dashboardMetrics';
import {
  Badge,
  Button,
  DataTableContainer,
  ErrorState,
  LoadingSkeleton,
  Panel,
  PanelHeader,
  StatMetric,
  StatusIndicator,
  Tabs,
} from '../ui';
import type {
  AdminDrilldownTargetDto,
  IsolatedIntegrationKey,
  OperationalAlertConfigDto,
  OperationalAlertsOverviewDto,
  OperationalMetricsSnapshotDto,
  PerformanceOverviewSnapshot,
  ReconciliationRunReport,
  ReliabilityOverviewSnapshot,
  UnifiedHealthSnapshotDto,
} from './adminTypes';
import { OperationalHealthOverview } from './OperationalHealthOverview';
import { OperationalAlertsPanel } from './OperationalAlertsPanel';
import { OperationalTrendsPanel } from './OperationalTrendsPanel';
import { ReliabilityResiliencePanel } from './ReliabilityResiliencePanel';
import { PerformanceCapacityPanel } from './PerformanceCapacityPanel';

interface HealthDto {
  status: string;
  state?: string;
  uptimeSeconds: number;
  version: string;
}

interface ReadyDto {
  ready: boolean;
  state?: string;
  checks: {
    database: string;
    migrations: string;
    acceptingTraffic: boolean;
  };
}

interface DiagnosticsDto {
  app: string;
  version: string;
  nodeEnv: string;
  startedAt: string;
  uptimeSeconds: number;
  readiness: ReadyDto;
  database: {
    status: string;
    schemaVersion: number | null;
    storageMode: string;
    tableCounts: Record<string, number> | null;
  };
  assessments: {
    activeCount: number;
    maxConcurrent: number;
    retentionDays: number;
    statusCounts: Record<string, number>;
    recoveredOrphansOnBoot: number;
    purgedExpiredOnBoot: number;
  };
  simulation: {
    activeCount: number;
    maxConcurrent: number;
    persistedRuns: number;
    recoveredOrphansOnBoot: number;
  };
  auth: {
    mode: string;
    activeSessions: number;
    requireAuthForAllApis: boolean;
    enableSourceBrowser: boolean;
  };
  aiProviders?: {
    total: number;
    enabled: number;
    healthy: number;
    failed: number;
    untested: number;
    defaultProviderName: string | null;
  };
  backups?: {
    totalCount: number;
    latest: {
      backupId: string;
      fileName: string;
      createdAt: string;
      sizeBytes: number;
      schemaVersion: number | null;
    } | null;
  };
  recentOperationalErrors?: Array<{
    eventId: string;
    timestampUtc: string;
    actorId: string;
    action: string;
    targetResource: string;
  }>;
  memoryMb: {
    rss: number;
    heapUsed: number;
    heapTotal: number;
  };
}

type OpsSubTabId =
  | 'health'
  | 'reliability'
  | 'performance'
  | 'alerts'
  | 'trends'
  | 'diagnostics';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function SystemOperationsTab({
  onNavigateTab,
  onOpenIntegrations,
}: {
  onNavigateTab?: (tab: AuthoritativeAdminTabId) => void;
  onOpenIntegrations?: () => void;
} = {}) {
  const { authHeaders, hasPermission, invalidateSession } = useOperatorAuth();
  const canManageOps = hasPermission('system.operations.manage');

  const [subTab, setSubTab] = useState<OpsSubTabId>('health');
  const [health, setHealth] = useState<HealthDto | null>(null);
  const [ready, setReady] = useState<ReadyDto | null>(null);
  const [diag, setDiag] = useState<DiagnosticsDto | null>(null);
  const [unifiedHealth, setUnifiedHealth] = useState<UnifiedHealthSnapshotDto | null>(null);
  const [alertsOverview, setAlertsOverview] = useState<OperationalAlertsOverviewDto | null>(null);
  const [deliveryAllowedHosts, setDeliveryAllowedHosts] = useState<string[]>([]);
  const [metrics, setMetrics] = useState<OperationalMetricsSnapshotDto | null>(null);
  const [reliability, setReliability] = useState<ReliabilityOverviewSnapshot | null>(
    null
  );
  const [performance, setPerformance] = useState<PerformanceOverviewSnapshot | null>(
    null
  );
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const subTabRef = useRef<OpsSubTabId>(subTab);
  subTabRef.current = subTab;

  const fetchSubTabData = useCallback(
    async (targetTab: OpsSubTabId) => {
      if (!authHeaders) return;
      try {
        if (targetTab === 'reliability') {
          const relResp = await fetch('/api/admin/reliability/overview', {
            headers: authHeaders,
          });
          if (relResp.status === 401) {
            invalidateSession();
            return;
          }
          if (relResp.ok) {
            setReliability((await relResp.json()) as ReliabilityOverviewSnapshot);
          }
        } else if (targetTab === 'performance') {
          const perfResp = await fetch('/api/admin/performance/overview', {
            headers: authHeaders,
          });
          if (perfResp.status === 401) {
            invalidateSession();
            return;
          }
          if (perfResp.ok) {
            setPerformance((await perfResp.json()) as PerformanceOverviewSnapshot);
          }
        } else if (targetTab === 'alerts') {
          const [aResp, cResp] = await Promise.all([
            fetch('/api/ops/alerts?limit=50', { headers: authHeaders }),
            fetch('/api/ops/alerts/config', { headers: authHeaders }),
          ]);
          if (aResp.status === 401 || cResp.status === 401) {
            invalidateSession();
            return;
          }
          if (aResp.ok) {
            setAlertsOverview((await aResp.json()) as OperationalAlertsOverviewDto);
          }
          if (cResp.ok) {
            const cfgPayload = (await cResp.json()) as {
              deliveryAllowedHosts?: string[];
            };
            setDeliveryAllowedHosts(cfgPayload.deliveryAllowedHosts ?? []);
          }
        } else if (targetTab === 'trends') {
          const mResp = await fetch('/api/ops/metrics', { headers: authHeaders });
          if (mResp.status === 401) {
            invalidateSession();
            return;
          }
          if (mResp.ok) {
            setMetrics((await mResp.json()) as OperationalMetricsSnapshotDto);
          }
        } else if (targetTab === 'diagnostics') {
          const dResp = await fetch('/api/ops/diagnostics', { headers: authHeaders });
          if (dResp.status === 401) {
            invalidateSession();
            return;
          }
          if (dResp.ok) {
            setDiag((await dResp.json()) as DiagnosticsDto);
          }
        }
      } catch {
        // Sub-tab errors handled gracefully on next refresh
      }
    },
    [authHeaders, invalidateSession]
  );

  const fetchOps = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      // Stage 9I API optimization: fetch lightweight core operational header + active sub-tab
      // on demand rather than eagerly firing all 9 heavy telemetry endpoints on initial mount.
      const [hResp, rResp, uResp, aResp] = await Promise.all([
        fetch('/api/health'),
        fetch('/api/ready'),
        fetch('/api/ops/health/summary', { headers: authHeaders }),
        fetch('/api/ops/alerts?limit=50', { headers: authHeaders }),
      ]);
      if (uResp.status === 401 || aResp.status === 401) {
        invalidateSession();
        return;
      }
      if (!uResp.ok) {
        const body = await uResp.json().catch(() => null);
        throw new Error(body?.error || 'Failed to load operational health summary.');
      }
      setHealth(hResp.ok ? ((await hResp.json()) as HealthDto) : null);
      setReady(rResp.ok ? ((await rResp.json()) as ReadyDto) : null);
      setUnifiedHealth((await uResp.json()) as UnifiedHealthSnapshotDto);
      if (aResp.ok) {
        setAlertsOverview((await aResp.json()) as OperationalAlertsOverviewDto);
      }
      if (subTabRef.current !== 'health') {
        await fetchSubTabData(subTabRef.current);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch operational metrics.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession, fetchSubTabData]);

  useEffect(() => {
    void fetchOps();
  }, [fetchOps]);

  useEffect(() => {
    if (!authHeaders) return;
    if (subTab === 'reliability' && !reliability) {
      void fetchSubTabData('reliability');
    } else if (subTab === 'performance' && !performance) {
      void fetchSubTabData('performance');
    } else if (subTab === 'alerts' && deliveryAllowedHosts.length === 0) {
      void fetchSubTabData('alerts');
    } else if (subTab === 'trends' && !metrics) {
      void fetchSubTabData('trends');
    } else if (subTab === 'diagnostics' && !diag) {
      void fetchSubTabData('diagnostics');
    }
  }, [
    authHeaders,
    subTab,
    reliability,
    performance,
    metrics,
    diag,
    deliveryAllowedHosts.length,
    fetchSubTabData,
  ]);

  const handleDrilldown = (target: AdminDrilldownTargetDto) => {
    if (target === 'integrations') {
      onOpenIntegrations?.();
      return;
    }
    if (target !== 'system_ops') {
      onNavigateTab?.(target);
    }
  };

  const handleEvaluateAlerts = async () => {
    if (!authHeaders) return;
    const resp = await fetch('/api/ops/alerts/evaluate', {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    if (!resp.ok) {
      const body = await resp.json().catch(() => null);
      throw new Error(body?.error || 'Failed to evaluate operational alerts.');
    }
    await fetchOps();
  };

  const handleAcknowledgeAlert = async (alertId: string) => {
    if (!authHeaders) return;
    const resp = await fetch(
      `/api/ops/alerts/${encodeURIComponent(alertId)}/acknowledge`,
      {
        method: 'POST',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }
    );
    if (!resp.ok) {
      const body = await resp.json().catch(() => null);
      throw new Error(body?.error || 'Failed to acknowledge alert.');
    }
    await fetchOps();
  };

  const handleSaveAlertConfig = async (
    patch: Partial<OperationalAlertConfigDto>
  ) => {
    if (!authHeaders) return;
    const resp = await fetch('/api/ops/alerts/config', {
      method: 'PUT',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    if (!resp.ok) {
      const body = await resp.json().catch(() => null);
      throw new Error(body?.error || 'Failed to save alert configuration.');
    }
    await fetchOps();
  };

  const handleRunReconciliation =
    async (): Promise<ReconciliationRunReport | null> => {
      if (!authHeaders) return null;
      const resp = await fetch('/api/admin/reliability/reconcile', {
        method: 'POST',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      if (resp.status === 401) {
        invalidateSession();
        return null;
      }
      if (!resp.ok) {
        const body = await resp.json().catch(() => null);
        throw new Error(body?.error || 'Failed to execute safe reconciliation.');
      }
      const report = (await resp.json()) as ReconciliationRunReport;
      await fetchOps();
      return report;
    };

  const handleResetCircuitBreaker = async (
    integrationKey: IsolatedIntegrationKey
  ) => {
    if (!authHeaders) return;
    const resp = await fetch(
      `/api/admin/reliability/circuit-breakers/${encodeURIComponent(integrationKey)}/reset`,
      {
        method: 'POST',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }
    );
    if (resp.status === 401) {
      invalidateSession();
      return;
    }
    if (!resp.ok) {
      const body = await resp.json().catch(() => null);
      throw new Error(
        body?.error || `Failed to reset circuit breaker ${integrationKey}.`
      );
    }
    await fetchOps();
  };

  if (loading && !unifiedHealth) {
    return <LoadingSkeleton rows={5} />;
  }

  if (error || !unifiedHealth) {
    return (
      <ErrorState
        message={error ?? 'Operational telemetry unavailable.'}
        onRetry={() => void fetchOps()}
      />
    );
  }

  const tableEntries = diag?.database.tableCounts
    ? Object.entries(diag.database.tableCounts)
    : [];

  return (
    <div className="space-y-5" data-testid="admin-system-ops-tab">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <StatusIndicator
            label={health?.status === 'ok' ? 'Liveness: OK' : 'Liveness: Degraded'}
            tone={health?.status === 'ok' ? 'success' : 'danger'}
          />
          <StatusIndicator
            label={ready?.ready ? 'Readiness: Ready' : 'Readiness: Not Ready'}
            tone={ready?.ready ? 'success' : 'warning'}
          />
          {unifiedHealth && (
            <StatusIndicator
              label={`Unified Health: ${unifiedHealth.overallState}`}
              tone={
                unifiedHealth.overallState === 'healthy'
                  ? 'success'
                  : unifiedHealth.overallState === 'unhealthy'
                    ? 'danger'
                    : 'warning'
              }
            />
          )}
          <Badge tone="info">Single-Node SQLite WAL</Badge>
        </div>
        <Button
          variant="secondary"
          size="sm"
          icon={<RefreshCw className="h-3.5 w-3.5" />}
          onClick={() => void fetchOps()}
        >
          Refresh Telemetry
        </Button>
      </div>

      <Tabs
        ariaLabel="System Operations observability views"
        activeId={subTab}
        onChange={(id) => setSubTab(id as OpsSubTabId)}
        options={[
          { id: 'health', label: 'Operational Health' },
          {
            id: 'reliability',
            label:
              reliability && reliability.degradedComponents.length > 0
                ? `Reliability & Resilience (${reliability.degradedComponents.length})`
                : 'Reliability & Resilience',
          },
          {
            id: 'performance',
            label:
              performance && performance.capacityWarnings.length > 0
                ? `Performance & Capacity (${performance.capacityWarnings.length})`
                : 'Performance & Capacity',
          },
          {
            id: 'alerts',
            label:
              alertsOverview && alertsOverview.activeCount > 0
                ? `Alerts & Incidents (${alertsOverview.activeCount})`
                : 'Alerts & Incidents',
          },
          { id: 'trends', label: 'Metrics & Trends' },
          { id: 'diagnostics', label: 'Runtime Diagnostics' },
        ]}
      />

      {subTab === 'health' && unifiedHealth && (
        <OperationalHealthOverview
          snapshot={unifiedHealth}
          activeAlertCount={alertsOverview?.activeCount ?? 0}
          criticalAlertCount={alertsOverview?.criticalActiveCount ?? 0}
          onDrilldown={handleDrilldown}
          onOpenAlertsTab={() => setSubTab('alerts')}
        />
      )}

      {subTab === 'reliability' &&
        (reliability ? (
          <ReliabilityResiliencePanel
            overview={reliability}
            canManage={canManageOps}
            onRefresh={() => fetchSubTabData('reliability')}
            onRunReconciliation={handleRunReconciliation}
            onResetCircuitBreaker={handleResetCircuitBreaker}
            onDrilldown={handleDrilldown}
          />
        ) : (
          <LoadingSkeleton rows={5} />
        ))}

      {subTab === 'performance' &&
        (performance ? (
          <PerformanceCapacityPanel
            overview={performance}
            onRefresh={() => fetchSubTabData('performance')}
          />
        ) : (
          <LoadingSkeleton rows={5} />
        ))}

      {subTab === 'alerts' &&
        (alertsOverview ? (
          <OperationalAlertsPanel
            overview={alertsOverview}
            deliveryAllowedHosts={deliveryAllowedHosts}
            canManage={canManageOps}
            onEvaluateNow={handleEvaluateAlerts}
            onAcknowledge={handleAcknowledgeAlert}
            onSaveConfig={handleSaveAlertConfig}
          />
        ) : (
          <LoadingSkeleton rows={5} />
        ))}

      {subTab === 'trends' &&
        (metrics ? (
          <OperationalTrendsPanel metrics={metrics} />
        ) : (
          <LoadingSkeleton rows={5} />
        ))}

      {subTab === 'diagnostics' && !diag && (
        <LoadingSkeleton rows={5} />
      )}

      {subTab === 'diagnostics' && diag && (
        <div className="space-y-5" data-testid="ops-runtime-diagnostics">
          {/* Key Operational KPIs */}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <StatMetric
              label="Database Storage"
              value={diag.database.storageMode === 'sqlite_wal' ? 'SQLite WAL' : 'In-Memory'}
              subtext={`Schema v${diag.database.schemaVersion ?? '?'} · ${diag.database.status}`}
              tone={diag.database.status === 'ok' ? 'success' : 'danger'}
            />
            <StatMetric
              label="Assessment Concurrency"
              value={`${diag.assessments.activeCount} / ${diag.assessments.maxConcurrent}`}
              subtext={`Queued: ${diag.assessments.statusCounts?.queued ?? 0} · Completed: ${diag.assessments.statusCounts?.completed ?? 0}`}
              tone="accent"
            />
            <StatMetric
              label="AI Providers Health"
              value={`${diag.aiProviders?.healthy ?? 0} / ${diag.aiProviders?.total ?? 0}`}
              subtext={`Failed: ${diag.aiProviders?.failed ?? 0} · Default: ${diag.aiProviders?.defaultProviderName ?? 'None'}`}
              tone={(diag.aiProviders?.failed ?? 0) > 0 ? 'warning' : 'success'}
            />
            <StatMetric
              label="Process Memory (RSS)"
              value={`${diag.memoryMb.rss} MB`}
              subtext={`Heap ${diag.memoryMb.heapUsed} / ${diag.memoryMb.heapTotal} MB · Up ${diag.uptimeSeconds}s`}
            />
          </div>

          {/* Live Health & Subsystem Breakdown */}
          <div className="grid gap-4 lg:grid-cols-2">
            <Panel>
              <PanelHeader
                title="Runtime & Persistence Health"
                description="Live readiness checks, SQLite WAL state, active sessions, and last verified backup."
              />
              <dl className="mt-4 space-y-2.5 text-xs">
                {[
                  ['Started At (UTC)', new Date(diag.startedAt).toLocaleString()],
                  ['Environment', diag.nodeEnv],
                  [
                    'Database Check',
                    `${diag.readiness.checks.database} (migrations: ${diag.readiness.checks.migrations})`,
                  ],
                  ['Active Operator Sessions', `${diag.auth.activeSessions} (${diag.auth.mode})`],
                  [
                    'Simulation Concurrency',
                    `${diag.simulation.activeCount} / ${diag.simulation.maxConcurrent} (${diag.simulation.persistedRuns} persisted runs)`,
                  ],
                  [
                    'Orphan Recovery on Boot',
                    `${diag.assessments.recoveredOrphansOnBoot} assessments · ${diag.simulation.recoveredOrphansOnBoot} simulations`,
                  ],
                  [
                    'Latest Verified Backup',
                    diag.backups?.latest
                      ? `${diag.backups.latest.fileName} (${formatBytes(diag.backups.latest.sizeBytes)})`
                      : 'No backups created yet',
                  ],
                ].map(([label, value]) => (
                  <div
                    key={label}
                    className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2 last:border-0 dark:border-slate-800/70"
                  >
                    <dt className="flex items-center gap-1.5 text-slate-500 dark:text-slate-400">
                      <Server className="h-3.5 w-3.5" /> {label}
                    </dt>
                    <dd className="font-mono font-medium text-slate-900 dark:text-slate-100">
                      {value}
                    </dd>
                  </div>
                ))}
              </dl>
            </Panel>

            <Panel>
              <PanelHeader
                title="SQLite Table Row Counts"
                description={`Live record counts across all operational tables (schema v${diag.database.schemaVersion ?? '?'}).`}
              />
              <div className="mt-4 grid grid-cols-2 gap-2.5 text-xs">
                {tableEntries.map(([table, count]) => (
                  <div
                    key={table}
                    className="flex items-center justify-between rounded-md border border-slate-200 bg-slate-50/70 px-3 py-2 dark:border-slate-800 dark:bg-[#0D1424]"
                  >
                    <span className="flex items-center gap-1.5 truncate font-mono text-slate-600 dark:text-slate-300">
                      <Database className="h-3 w-3 shrink-0 text-blue-500" />
                      <span className="truncate">{table}</span>
                    </span>
                    <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                      {count}
                    </span>
                  </div>
                ))}
              </div>
              <div className="mt-3 flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                <HardDrive className="h-3.5 w-3.5 shrink-0" />
                <span>
                  Retention policy: {diag.assessments.retentionDays} days · Total stored backups:{' '}
                  {diag.backups?.totalCount ?? 0}
                </span>
              </div>
            </Panel>
          </div>

          {/* Recent Operational Errors */}
          <Panel padded={false}>
            <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
              <PanelHeader
                title="Recent Operational Failures"
                description="Latest audited failure events across assessments, provider probes, and backups (secrets redacted)."
              />
            </div>
            {diag.recentOperationalErrors && diag.recentOperationalErrors.length > 0 ? (
              <DataTableContainer className="rounded-none border-0">
                <table className="w-full min-w-[620px] text-left text-xs">
                  <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                    <tr>
                      <th className="px-4 py-2.5">Timestamp</th>
                      <th className="px-4 py-2.5">Action</th>
                      <th className="px-4 py-2.5">Actor</th>
                      <th className="px-4 py-2.5">Target Resource</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {diag.recentOperationalErrors.map((ev) => (
                      <tr key={ev.eventId}>
                        <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                          {new Date(ev.timestampUtc).toLocaleString()}
                        </td>
                        <td className="px-4 py-2.5">
                          <span className="inline-flex items-center gap-1.5 font-mono font-medium text-red-700 dark:text-red-400">
                            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                            {ev.action}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-slate-700 dark:text-slate-300">
                          {ev.actorId}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                          {ev.targetResource}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </DataTableContainer>
            ) : (
              <div className="flex items-center gap-2 px-5 py-4 text-xs text-slate-600 dark:text-slate-400">
                <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                <Activity className="h-4 w-4 text-slate-400" />
                No operational failure events recorded in the recent audit log.
              </div>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}
