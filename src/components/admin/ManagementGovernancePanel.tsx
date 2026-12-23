import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Clock,
  RefreshCw,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  ErrorState,
  LoadingSkeleton,
  Panel,
  PanelHeader,
  StatMetric,
  StatusIndicator,
} from '../ui';

interface TrendPoint {
  evaluationId: string;
  frameworkId: string;
  evaluatedAt: string;
  strictCompliancePercent: number;
  evidenceCoveragePercent: number;
  compliantCount: number;
  nonCompliantCount: number;
  partialCount: number;
}

interface DriftRow {
  id: string;
  frameworkId: string;
  controlId: string;
  driftType: string;
  previousOutcome: string;
  newOutcome: string;
  severity: string;
  reason: string;
  detectedAt: string;
}

interface RemediationSummaryRow {
  id: string;
  title: string;
  priority: string;
  status: string;
  ownerUsername: string | null;
  dueAt: string;
  escalationLevel: number;
  frameworkId: string | null;
  controlId: string | null;
}

interface ExpiringRiskRow {
  id: string;
  frameworkId: string;
  controlId: string;
  exceptionType: string;
  riskOwner: string;
  expiresAt: string;
}

interface ManagementOverviewResponse {
  generatedAt: string;
  nonCertificationDisclaimer: string;
  complianceTrends: TrendPoint[];
  criticalRegressions: DriftRow[];
  recentDriftCount: number;
  highRiskOverdueRemediations: RemediationSummaryRow[];
  remediationMetrics: {
    totalCases: number;
    openCases: number;
    pendingReviewCases: number;
    overdueCases: number;
    reopenedCases: number;
    verifiedCases: number;
    verifiedRemediationRatePercent: number;
    slaCompliancePercent: number;
    byPriority: Record<'critical' | 'high' | 'medium' | 'low', number>;
  };
  riskAcceptancesApproachingExpiration: ExpiringRiskRow[];
  expiredRiskAcceptancesCount: number;
  schedulerStatus: {
    running: boolean;
    activeEvaluationsCount: number;
    maxConcurrentEvaluations: number;
    totalSchedules: number;
    enabledSchedules: number;
    schedulesWithMissedRuns: number;
    recoveredInterruptedOnBoot: number;
    lastTickAt: string | null;
  };
}

function frameworkLabel(fwId: string): string {
  if (fwId === 'iso_27001_2022') return 'ISO/IEC 27001:2022';
  if (fwId === 'nist_csf_2_0') return 'NIST CSF 2.0';
  if (fwId === 'cis_controls_v8_1') return 'CIS Controls v8.1';
  return fwId;
}

export function ManagementGovernancePanel({
  onNavigateContinuous,
  onNavigateRemediation,
  onNavigateRisk,
}: {
  onNavigateContinuous?: () => void;
  onNavigateRemediation?: () => void;
  onNavigateRisk?: () => void;
}) {
  const { authHeaders, invalidateSession } = useAuth();
  const [data, setData] = useState<ManagementOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch('/api/compliance/management-overview', {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const json = await resp.json();
      if (!resp.ok) throw new Error(json?.error || 'Failed to load management overview.');
      setData(json as ManagementOverviewResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch governance overview.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  if (loading && !data) {
    return <LoadingSkeleton rows={6} />;
  }

  if (error && !data) {
    return <ErrorState message={error} onRetry={() => void loadOverview()} />;
  }

  if (!data) return null;

  const rm = data.remediationMetrics;
  const recentTrends = [...data.complianceTrends].slice(-12).reverse();

  return (
    <div className="min-w-0 space-y-5" data-testid="management-governance-panel">
      <Panel>
        <PanelHeader
          title="Continuous Compliance & Remediation Management Overview"
          description="Operational governance visibility across scheduled deterministic compliance evaluations, detected drift, remediation SLA posture, and expiring risk acceptances."
          actions={
            <Button
              variant="secondary"
              size="sm"
              loading={loading}
              icon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={() => void loadOverview()}
            >
              Refresh
            </Button>
          }
        />

        <div className="mt-3 rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
          {data.nonCertificationDisclaimer}
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <StatMetric
            label="Verified Remediation Rate"
            value={`${rm.verifiedRemediationRatePercent}%`}
            subtext={`${rm.verifiedCases} verified of ${rm.totalCases} total cases`}
            tone={rm.verifiedRemediationRatePercent >= 80 ? 'success' : 'neutral'}
          />
          <StatMetric
            label="Remediation SLA Compliance"
            value={`${rm.slaCompliancePercent}%`}
            subtext={`${rm.overdueCases} overdue · ${rm.pendingReviewCases} pending verification`}
            tone={rm.overdueCases > 0 ? 'warning' : 'success'}
          />
          <StatMetric
            label="Active Compliance Schedules"
            value={`${data.schedulerStatus.enabledSchedules}/${data.schedulerStatus.totalSchedules}`}
            subtext={
              data.schedulerStatus.schedulesWithMissedRuns > 0
                ? `${data.schedulerStatus.schedulesWithMissedRuns} schedule(s) had missed runs`
                : `Scheduler ${data.schedulerStatus.running ? 'running' : 'standby'}`
            }
            tone={data.schedulerStatus.schedulesWithMissedRuns > 0 ? 'warning' : 'neutral'}
          />
          <StatMetric
            label="Critical Regressions & Exceptions"
            value={`${data.criticalRegressions.length}`}
            subtext={`${data.riskAcceptancesApproachingExpiration.length} expiring <30d · ${data.expiredRiskAcceptancesCount} expired`}
            tone={
              data.criticalRegressions.length > 0 || data.expiredRiskAcceptancesCount > 0
                ? 'danger'
                : 'neutral'
            }
          />
        </div>
      </Panel>

      <div className="grid gap-5 lg:grid-cols-2">
        <Panel padded={false} className="min-w-0 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <ShieldAlert className="h-4 w-4 text-rose-600 dark:text-rose-400" />
              <span>Critical Control Regressions ({data.criticalRegressions.length})</span>
            </div>
            {onNavigateContinuous && (
              <Button variant="ghost" size="sm" onClick={onNavigateContinuous}>
                View Drift Log
              </Button>
            )}
          </div>
          {data.criticalRegressions.length === 0 ? (
            <div className="p-5">
              <EmptyState
                title="No critical control regressions"
                description="Consecutive compliance evaluations have not detected critical control regressions."
              />
            </div>
          ) : (
            <DataTableContainer className="rounded-none border-0">
              <table className="w-full min-w-[460px] text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2">Control</th>
                    <th className="px-4 py-2">Transition</th>
                    <th className="px-4 py-2">Detected</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {data.criticalRegressions.slice(0, 6).map((d) => (
                    <tr key={d.id}>
                      <td className="px-4 py-2.5">
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {d.controlId}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {frameworkLabel(d.frameworkId)}
                        </div>
                      </td>
                      <td className="px-4 py-2.5">
                        <StatusIndicator
                          label={`${d.previousOutcome} → ${d.newOutcome}`}
                          tone="danger"
                        />
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] tabular-nums text-slate-500">
                        {new Date(d.detectedAt).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </DataTableContainer>
          )}
        </Panel>

        <Panel padded={false} className="min-w-0 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400" />
              <span>
                High-Risk Overdue Remediations ({data.highRiskOverdueRemediations.length})
              </span>
            </div>
            {onNavigateRemediation && (
              <Button variant="ghost" size="sm" onClick={onNavigateRemediation}>
                Open Remediation Center
              </Button>
            )}
          </div>
          {data.highRiskOverdueRemediations.length === 0 ? (
            <div className="p-5">
              <EmptyState
                title="No high-risk overdue remediations"
                description="All open critical and high-priority remediation cases are currently within their SLA window."
              />
            </div>
          ) : (
            <DataTableContainer className="rounded-none border-0">
              <table className="w-full min-w-[460px] text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2">Case</th>
                    <th className="px-4 py-2">Priority / Esc.</th>
                    <th className="px-4 py-2">Due</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {data.highRiskOverdueRemediations.slice(0, 6).map((c) => (
                    <tr key={c.id}>
                      <td className="px-4 py-2.5">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {c.title}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          Owner: {c.ownerUsername ?? 'Unassigned'}
                          {c.controlId ? ` · ${c.controlId}` : ''}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <Badge tone={c.priority === 'critical' ? 'danger' : 'warning'}>
                          {c.priority.toUpperCase()}
                        </Badge>
                        {c.escalationLevel > 0 && (
                          <span className="ml-1.5 font-mono text-[11px] text-rose-600 dark:text-rose-400">
                            L{c.escalationLevel}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] tabular-nums text-rose-600 dark:text-rose-400">
                        {new Date(c.dueAt).toLocaleDateString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </DataTableContainer>
          )}
        </Panel>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <Panel padded={false} className="min-w-0 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <TrendingUp className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              <span>Compliance Posture Trends (Recent Snapshots)</span>
            </div>
          </div>
          {recentTrends.length === 0 ? (
            <div className="p-5">
              <EmptyState
                title="No historical compliance snapshots yet"
                description="Run a deterministic framework evaluation or configure a recurring schedule to start tracking posture trends."
              />
            </div>
          ) : (
            <DataTableContainer className="rounded-none border-0">
              <table className="w-full min-w-[460px] text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2">Framework</th>
                    <th className="px-4 py-2 text-right">Strict %</th>
                    <th className="px-4 py-2 text-right">Coverage %</th>
                    <th className="px-4 py-2 text-right">Pass / Fail</th>
                    <th className="px-4 py-2">Evaluated</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {recentTrends.map((t) => (
                    <tr key={t.evaluationId}>
                      <td className="px-4 py-2 font-medium text-slate-900 dark:text-slate-100">
                        {frameworkLabel(t.frameworkId)}
                      </td>
                      <td className="px-4 py-2 text-right font-mono tabular-nums font-semibold text-slate-800 dark:text-slate-200">
                        {t.strictCompliancePercent}%
                      </td>
                      <td className="px-4 py-2 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                        {t.evidenceCoveragePercent}%
                      </td>
                      <td className="px-4 py-2 text-right font-mono tabular-nums">
                        <span className="text-emerald-700 dark:text-emerald-400">
                          {t.compliantCount}
                        </span>
                        {' / '}
                        <span className="text-rose-700 dark:text-rose-400">
                          {t.nonCompliantCount}
                        </span>
                      </td>
                      <td className="px-4 py-2 font-mono text-[11px] tabular-nums text-slate-500">
                        {new Date(t.evaluatedAt).toLocaleDateString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </DataTableContainer>
          )}
        </Panel>

        <Panel padded={false} className="min-w-0 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <Clock className="h-4 w-4 text-amber-600 dark:text-amber-400" />
              <span>
                Accepted Risks Approaching Expiration (&lt;30d:{' '}
                {data.riskAcceptancesApproachingExpiration.length})
              </span>
            </div>
            {onNavigateRisk && (
              <Button variant="ghost" size="sm" onClick={onNavigateRisk}>
                Review Exceptions
              </Button>
            )}
          </div>
          {data.riskAcceptancesApproachingExpiration.length === 0 ? (
            <div className="p-5">
              <EmptyState
                title="No risk acceptances expiring within 30 days"
                description={
                  data.expiredRiskAcceptancesCount > 0
                    ? `${data.expiredRiskAcceptancesCount} expired exception(s) require reassessment or remediation.`
                    : 'All currently approved risk acceptances have more than 30 days remaining.'
                }
              />
            </div>
          ) : (
            <DataTableContainer className="rounded-none border-0">
              <table className="w-full min-w-[440px] text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2">Control</th>
                    <th className="px-4 py-2">Risk Owner</th>
                    <th className="px-4 py-2">Expires</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {data.riskAcceptancesApproachingExpiration.map((ra) => (
                    <tr key={ra.id}>
                      <td className="px-4 py-2.5">
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {ra.controlId}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {frameworkLabel(ra.frameworkId)}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-slate-700 dark:text-slate-300">
                        {ra.riskOwner}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] tabular-nums text-amber-700 dark:text-amber-300">
                        {new Date(ra.expiresAt).toLocaleDateString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </DataTableContainer>
          )}
        </Panel>
      </div>
    </div>
  );
}
