import { useCallback, useEffect, useMemo, useState } from 'react';
import { Play, RefreshCw } from 'lucide-react';
import { useOperatorAuth } from '../../../context/OperatorAuthContext';
import {
  Button,
  ErrorState,
  LoadingSkeleton,
  Select,
  Tabs,
} from '../../ui';
import type {
  AllowlistedRemediationActionDefinition,
  HealthCheckCategory,
  HealthCheckRunRecord,
  HealthDiagnosticFinding,
  HealthRunComparison,
  NormalizedHealthCheckResult,
  RemediationExecutionRecord,
  SecurityPostureSnapshot,
  SelfHealthOverviewSnapshot,
} from '../adminTypes';
import {
  HEALTH_CATEGORIES_ORDERED,
  HEALTH_CATEGORY_LABELS,
} from './healthUiHelpers';
import { HealthOverviewSubTab } from './HealthOverviewSubTab';
import { HealthDiagnosticsSubTab } from './HealthDiagnosticsSubTab';
import { HealthHistorySubTab } from './HealthHistorySubTab';
import { HealthRemediationSubTab } from './HealthRemediationSubTab';
import { SecurityPostureSubTab } from './SecurityPostureSubTab';

type HealthSubTabId =
  | 'overview'
  | 'diagnostics'
  | 'history'
  | 'remediation'
  | 'security_posture';

export function SystemHealthTab() {
  const { authHeaders, hasPermission, hasAnyPermission, invalidateSession } =
    useOperatorAuth();

  const canViewOverview = hasPermission('health.view');
  const canRun = hasPermission('health.run');
  const canViewDiagnostics = hasPermission('health.diagnostics.view');
  const canViewHistory = hasPermission('health.history.view');
  const canManageSchedule = hasPermission('health.schedules.manage');
  const canExecuteRemediation = hasPermission('health.remediation.execute');
  const canVerifyRemediation = canExecuteRemediation || canRun;
  const canViewSecurityPosture = hasAnyPermission([
    'health.view',
    'audit.view',
    'system.operations.view',
  ]);

  const availableSubTabs = useMemo(() => {
    const list: Array<{ id: HealthSubTabId; label: string }> = [];
    if (canViewOverview) list.push({ id: 'overview', label: 'Overview' });
    if (canViewDiagnostics) list.push({ id: 'diagnostics', label: 'Diagnostics' });
    if (canViewHistory) list.push({ id: 'history', label: 'History' });
    if (canViewDiagnostics || canViewOverview) {
      list.push({ id: 'remediation', label: 'Remediation' });
    }
    if (canViewSecurityPosture) {
      list.push({ id: 'security_posture', label: 'Security Posture' });
    }
    return list;
  }, [canViewOverview, canViewDiagnostics, canViewHistory, canViewSecurityPosture]);

  const [subTab, setSubTab] = useState<HealthSubTabId>(
    availableSubTabs[0]?.id ?? 'overview'
  );
  const [diagCategoryFilter, setDiagCategoryFilter] = useState<
    HealthCheckCategory | 'all'
  >('all');
  const [selectedFinding, setSelectedFinding] =
    useState<HealthDiagnosticFinding | null>(null);
  const [quickRunCategory, setQuickRunCategory] = useState<
    HealthCheckCategory | 'all'
  >('all');

  const [overview, setOverview] = useState<SelfHealthOverviewSnapshot | null>(null);
  const [findings, setFindings] = useState<HealthDiagnosticFinding[]>([]);
  const [latestCheckResults, setLatestCheckResults] = useState<
    NormalizedHealthCheckResult[]
  >([]);
  const [latestRunId, setLatestRunId] = useState<string | null>(null);
  const [runs, setRuns] = useState<HealthCheckRunRecord[]>([]);
  const [totalRuns, setTotalRuns] = useState(0);
  const [comparison, setComparison] = useState<HealthRunComparison | null>(null);
  const [remediationActions, setRemediationActions] = useState<
    AllowlistedRemediationActionDefinition[]
  >([]);
  const [remediationExecutions, setRemediationExecutions] = useState<
    RemediationExecutionRecord[]
  >([]);
  const [securityPosture, setSecurityPosture] =
    useState<SecurityPostureSnapshot | null>(null);

  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [comparing, setComparing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [runNotice, setRunNotice] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    if (!authHeaders || !canViewOverview) return;
    const resp = await fetch('/api/admin/health/overview', { headers: authHeaders });
    if (resp.status === 401) {
      invalidateSession();
      return;
    }
    if (!resp.ok) {
      const body = await resp.json().catch(() => null);
      throw new Error(body?.error || 'Failed to load self-health overview.');
    }
    const payload = (await resp.json()) as { overview: SelfHealthOverviewSnapshot };
    setOverview(payload.overview);
  }, [authHeaders, canViewOverview, invalidateSession]);

  const loadDiagnostics = useCallback(async () => {
    if (!authHeaders || !canViewDiagnostics) return;
    const resp = await fetch('/api/admin/health/diagnostics?limit=100&status=all', {
      headers: authHeaders,
    });
    if (resp.status === 401) {
      invalidateSession();
      return;
    }
    if (resp.ok) {
      const payload = (await resp.json()) as {
        findings: HealthDiagnosticFinding[];
        latestCheckResults: NormalizedHealthCheckResult[];
        latestRunId: string | null;
      };
      setFindings(payload.findings ?? []);
      setLatestCheckResults(payload.latestCheckResults ?? []);
      setLatestRunId(payload.latestRunId ?? null);
    }
  }, [authHeaders, canViewDiagnostics, invalidateSession]);

  const loadHistory = useCallback(async () => {
    if (!authHeaders || !canViewHistory) return;
    const resp = await fetch('/api/admin/health/runs?limit=50', {
      headers: authHeaders,
    });
    if (resp.status === 401) {
      invalidateSession();
      return;
    }
    if (resp.ok) {
      const payload = (await resp.json()) as {
        total: number;
        runs: HealthCheckRunRecord[];
      };
      setRuns(payload.runs ?? []);
      setTotalRuns(payload.total ?? 0);
    }
  }, [authHeaders, canViewHistory, invalidateSession]);

  const loadRemediation = useCallback(async () => {
    if (!authHeaders || (!canViewDiagnostics && !canViewOverview)) return;
    const resp = await fetch('/api/admin/health/remediation', {
      headers: authHeaders,
    });
    if (resp.status === 401) {
      invalidateSession();
      return;
    }
    if (resp.ok) {
      const payload = (await resp.json()) as {
        allowlistedActions?: AllowlistedRemediationActionDefinition[];
        actions?: AllowlistedRemediationActionDefinition[];
        recentExecutions?: RemediationExecutionRecord[];
      };
      setRemediationActions(payload.allowlistedActions ?? payload.actions ?? []);
      setRemediationExecutions(payload.recentExecutions ?? []);
    }
  }, [authHeaders, canViewDiagnostics, canViewOverview, invalidateSession]);

  const loadSecurityPosture = useCallback(async () => {
    if (!authHeaders || !canViewSecurityPosture) return;
    const resp = await fetch('/api/admin/health/security-posture', {
      headers: authHeaders,
    });
    if (resp.status === 401) {
      invalidateSession();
      return;
    }
    if (!resp.ok) {
      const body = await resp.json().catch(() => null);
      throw new Error(body?.error || 'Failed to load security posture summary.');
    }
    const payload = (await resp.json()) as { posture: SecurityPostureSnapshot };
    setSecurityPosture(payload.posture);
  }, [authHeaders, canViewSecurityPosture, invalidateSession]);

  const refreshActiveView = useCallback(
    async (targetTab: HealthSubTabId = subTab) => {
      if (!authHeaders) return;
      setLoading(true);
      setError(null);
      try {
        await loadOverview();
        if (targetTab === 'diagnostics') {
          await loadDiagnostics();
        } else if (targetTab === 'history') {
          await loadHistory();
        } else if (targetTab === 'remediation') {
          await loadRemediation();
        } else if (targetTab === 'security_posture') {
          await loadSecurityPosture();
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load System Health.');
      } finally {
        setLoading(false);
      }
    },
    [
      authHeaders,
      subTab,
      loadOverview,
      loadDiagnostics,
      loadHistory,
      loadRemediation,
      loadSecurityPosture,
    ]
  );

  useEffect(() => {
    void refreshActiveView(subTab);
  }, [subTab, refreshActiveView]);

  const triggerHealthCheck = async (categories?: HealthCheckCategory[]) => {
    if (!authHeaders || !canRun) return;
    setRunning(true);
    setError(null);
    setRunNotice(null);
    try {
      const resp = await fetch('/api/admin/health/runs', {
        method: 'POST',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify(categories && categories.length > 0 ? { categories } : {}),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const body = await resp.json().catch(() => null);
      if (resp.status === 409) {
        setRunNotice(
          body?.error || 'Another health-check run is already in progress.'
        );
        return;
      }
      if (!resp.ok) {
        throw new Error(body?.error || 'Failed to execute self-health check.');
      }
      const run = body?.run as HealthCheckRunRecord | undefined;
      setRunNotice(
        run
          ? `Completed ${run.triggerType} self-health check (${run.summaryCounts.healthy}/${run.summaryCounts.total} healthy, overall: ${run.overallState}).`
          : 'Self-health check completed.'
      );
      await Promise.all([
        loadOverview(),
        subTab === 'diagnostics' ? loadDiagnostics() : Promise.resolve(),
        subTab === 'history' ? loadHistory() : Promise.resolve(),
      ]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Health check run failed.');
    } finally {
      setRunning(false);
    }
  };

  const handleSaveSchedule = async (patch: {
    scheduleEnabled: boolean;
    intervalMinutes: number;
  }) => {
    if (!authHeaders) return;
    const resp = await fetch('/api/admin/health/schedule', {
      method: 'PUT',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    if (resp.status === 401) {
      invalidateSession();
      return;
    }
    const body = await resp.json().catch(() => null);
    if (!resp.ok) {
      throw new Error(body?.error || 'Failed to update health check schedule.');
    }
    await loadOverview();
  };

  const handleCompareRuns = async (baseRunId: string, targetRunId: string) => {
    if (!authHeaders) return;
    setComparing(true);
    try {
      const resp = await fetch(
        `/api/admin/health/runs/compare?baseRunId=${encodeURIComponent(baseRunId)}&targetRunId=${encodeURIComponent(targetRunId)}`,
        { headers: authHeaders }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const body = await resp.json().catch(() => null);
      if (!resp.ok) {
        throw new Error(body?.error || 'Failed to compare health check runs.');
      }
      setComparison(body.comparison as HealthRunComparison);
    } finally {
      setComparing(false);
    }
  };

  const handleExecuteRemediation = async (input: {
    actionId: string;
    findingId?: string | null;
    approved: boolean;
    approvalNote: string;
    params?: Record<string, unknown>;
  }): Promise<RemediationExecutionRecord> => {
    if (!authHeaders) {
      throw new Error('Authentication required.');
    }
    const resp = await fetch('/api/admin/health/remediation/execute', {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    });
    if (resp.status === 401) {
      invalidateSession();
      throw new Error('Session expired.');
    }
    const body = await resp.json().catch(() => null);
    if (!body?.execution) {
      throw new Error(body?.error || 'Remediation request failed.');
    }
    await Promise.all([loadRemediation(), loadOverview(), loadDiagnostics()]);
    return body.execution as RemediationExecutionRecord;
  };

  const handleReverifyExecution = async (executionId: string) => {
    if (!authHeaders) return;
    const resp = await fetch(
      `/api/admin/health/remediation/${encodeURIComponent(executionId)}/verify`,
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
    if (resp.ok) {
      await Promise.all([loadRemediation(), loadOverview(), loadDiagnostics()]);
    }
  };

  return (
    <div
      className="space-y-6 min-w-0 max-w-full overflow-x-hidden"
      data-testid="system-health-tab"
    >
      {/* Top Action Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Self-Health Check, Diagnostics &amp; Guided Remediation
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Evidence-based internal diagnostics across 9 operational domains with persisted run
            history and approval-gated safe remediation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canRun && (
            <>
              <div className="w-44">
                <Select
                  aria-label="Select check scope"
                  value={quickRunCategory}
                  onChange={(e) =>
                    setQuickRunCategory(
                      e.target.value as HealthCheckCategory | 'all'
                    )
                  }
                >
                  <option value="all">All 9 Domains</option>
                  {HEALTH_CATEGORIES_ORDERED.map((cat) => (
                    <option key={cat} value={cat}>
                      {HEALTH_CATEGORY_LABELS[cat]}
                    </option>
                  ))}
                </Select>
              </div>
              <Button
                variant="primary"
                size="sm"
                disabled={running}
                data-testid="run-full-health-check-btn"
                icon={<Play className="h-3.5 w-3.5" />}
                onClick={() =>
                  void triggerHealthCheck(
                    quickRunCategory === 'all' ? undefined : [quickRunCategory]
                  )
                }
              >
                {running
                  ? 'Running Checks...'
                  : quickRunCategory === 'all'
                    ? 'Run Full Health Check'
                    : 'Run Domain Check'}
              </Button>
            </>
          )}
          <Button
            variant="secondary"
            size="sm"
            disabled={loading}
            icon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void refreshActiveView(subTab)}
          >
            Refresh
          </Button>
        </div>
      </div>

      {runNotice && (
        <div
          className="rounded-md border border-blue-200 bg-blue-50/70 px-3.5 py-2.5 text-xs text-blue-800 dark:border-blue-900/60 dark:bg-blue-950/30 dark:text-blue-200"
          data-testid="health-run-notice"
        >
          {runNotice}
        </div>
      )}

      {error && (
        <ErrorState
          title="Unable to Load System Health"
          message={error}
          onRetry={() => void refreshActiveView(subTab)}
        />
      )}

      {/* 4 Sub-Tabs: Overview, Diagnostics, History, Remediation */}
      {availableSubTabs.length > 0 && (
        <Tabs
          ariaLabel="System Health sections"
          activeId={subTab}
          onChange={setSubTab}
          options={availableSubTabs}
        />
      )}

      {loading && !overview ? (
        <LoadingSkeleton rows={5} />
      ) : (
        <>
          {subTab === 'overview' && overview && (
            <HealthOverviewSubTab
              overview={overview}
              canRun={canRun}
              canManageSchedule={canManageSchedule}
              running={running}
              onRunCategory={async (cat) => {
                await triggerHealthCheck([cat]);
              }}
              onSaveSchedule={handleSaveSchedule}
              onInspectDiagnostics={(cat) => {
                setDiagCategoryFilter(cat ?? 'all');
                setSubTab('diagnostics');
              }}
              onOpenRemediation={() => setSubTab('remediation')}
            />
          )}

          {subTab === 'diagnostics' && (
            <HealthDiagnosticsSubTab
              key={diagCategoryFilter}
              findings={findings}
              latestCheckResults={latestCheckResults}
              latestRunId={latestRunId}
              initialCategoryFilter={diagCategoryFilter}
              onOpenRemediationForFinding={(finding) => {
                setSelectedFinding(finding);
                setSubTab('remediation');
              }}
            />
          )}

          {subTab === 'history' && (
            <HealthHistorySubTab
              runs={runs}
              totalRuns={totalRuns}
              comparison={comparison}
              comparing={comparing}
              onCompareRuns={handleCompareRuns}
            />
          )}

          {subTab === 'remediation' && (
            <HealthRemediationSubTab
              actions={remediationActions}
              executions={remediationExecutions}
              canExecute={canExecuteRemediation}
              canVerify={canVerifyRemediation}
              selectedFinding={selectedFinding}
              onClearSelectedFinding={() => setSelectedFinding(null)}
              onExecuteAction={handleExecuteRemediation}
              onReverifyExecution={handleReverifyExecution}
            />
          )}

          {subTab === 'security_posture' && securityPosture && (
            <SecurityPostureSubTab posture={securityPosture} />
          )}
        </>
      )}
    </div>
  );
}
