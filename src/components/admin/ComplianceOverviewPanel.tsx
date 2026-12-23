import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Download,
  FileCheck2,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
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
  Select,
  StatMetric,
  StatusIndicator,
} from '../ui';

interface FrameworkOverviewItem {
  frameworkId: 'iso_27001_2022' | 'nist_csf_2_0' | 'cis_controls_v8_1';
  name: string;
  shortName: string;
  version: string;
  licensingStatus: string;
  totalControls: number;
  latestEvaluation: {
    id: string;
    evaluatedAt: string;
    scopeLabel: string;
    evidenceFreshnessMaxDays: number;
    strictCompliancePercent: number;
    evidenceCoveragePercent: number;
    countsByOutcome: Record<string, number>;
    controlsWithActiveRiskAcceptance: number;
    controlsWithStaleEvidence: number;
  } | null;
}

interface OverviewResponse {
  generatedAt: string;
  frameworks: FrameworkOverviewItem[];
  riskAcceptanceCounts: Record<string, number>;
  manualEvidenceCount: number;
  auditChainSummary: {
    total: number;
    latestSequence: number | null;
    chainHeadHash: string | null;
  };
  nonCertificationDisclaimer: string;
}

interface EvaluationHistoryRow {
  id: string;
  frameworkId: string;
  frameworkVersion: string;
  scopeLabel: string;
  evidenceFreshnessMaxDays: number;
  evaluatedBy: string;
  evaluatedAt: string;
  summary: {
    frameworkName: string;
    strictCompliancePercent: number;
    evidenceCoveragePercent: number;
    countsByOutcome: Record<string, number>;
  };
}

export function ComplianceOverviewPanel({
  onSelectFrameworkControls,
}: {
  onSelectFrameworkControls?: (
    fwId: 'iso_27001_2022' | 'nist_csf_2_0' | 'cis_controls_v8_1'
  ) => void;
}) {
  const { authHeaders, hasPermission, invalidateSession } = useAuth();
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [evaluations, setEvaluations] = useState<EvaluationHistoryRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [runningFw, setRunningFw] = useState<string | null>(null);
  const [exportingKey, setExportingKey] = useState<string | null>(null);
  const [freshnessDays, setFreshnessDays] = useState<number>(30);
  const [actionBanner, setActionBanner] = useState<string | null>(null);

  const canAssess = hasPermission('compliance.assess');
  const canExport = hasPermission('compliance.export');

  const loadData = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const [ovResp, evalResp] = await Promise.all([
        fetch('/api/compliance/overview', { credentials: 'include', headers: authHeaders }),
        fetch('/api/compliance/evaluations?limit=15', {
          credentials: 'include',
          headers: authHeaders,
        }),
      ]);
      if (ovResp.status === 401 || evalResp.status === 401) {
        invalidateSession();
        return;
      }
      const ovData = await ovResp.json();
      const evalData = await evalResp.json();
      if (!ovResp.ok) throw new Error(ovData?.error || 'Failed to load compliance overview.');
      if (!evalResp.ok) throw new Error(evalData?.error || 'Failed to load evaluation history.');
      setOverview(ovData as OverviewResponse);
      setEvaluations(
        Array.isArray(evalData.evaluations)
          ? (evalData.evaluations as EvaluationHistoryRow[])
          : []
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load compliance overview.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleRunEvaluation = async (
    frameworkId: 'iso_27001_2022' | 'nist_csf_2_0' | 'cis_controls_v8_1'
  ) => {
    if (!authHeaders || !canAssess) return;
    setRunningFw(frameworkId);
    setError(null);
    setActionBanner(null);
    try {
      const resp = await fetch('/api/compliance/evaluations', {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          frameworkId,
          evidenceFreshnessMaxDays: freshnessDays,
          includeSimulated: false,
        }),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Compliance evaluation failed.');
      }
      setActionBanner(
        `Deterministic evaluation ${data.evaluation?.id ?? ''} completed for ${data.evaluation?.summary?.frameworkName ?? frameworkId}.`
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to execute compliance evaluation.');
    } finally {
      setRunningFw(null);
    }
  };

  const handleExport = async (evaluationId: string, format: 'pdf' | 'html' | 'json') => {
    if (!authHeaders || !canExport) return;
    const key = `${evaluationId}:${format}`;
    setExportingKey(key);
    setError(null);
    try {
      const resp = await fetch(
        `/api/compliance/evaluations/${encodeURIComponent(evaluationId)}/export?format=${format}`,
        { credentials: 'include', headers: authHeaders }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData?.error || `Export failed (HTTP ${resp.status}).`);
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `sovaeye-compliance-${evaluationId}.${format}`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to download compliance report.');
    } finally {
      setExportingKey(null);
    }
  };

  if (loading && !overview) return <LoadingSkeleton rows={5} />;
  if (error && !overview) return <ErrorState message={error} onRetry={() => void loadData()} />;

  return (
    <div className="space-y-5" data-testid="compliance-overview-panel">
      {/* Non-Certification Disclaimer */}
      <div className="flex items-start gap-3 rounded-lg border border-amber-300/70 bg-amber-50/80 px-4 py-3 text-xs text-amber-950 dark:border-amber-500/30 dark:bg-amber-950/30 dark:text-amber-200">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
        <div>
          <span className="font-semibold">Evidence-Backed Posture Notice: </span>
          {overview?.nonCertificationDisclaimer}
        </div>
      </div>

      {error && <ErrorState message={error} onRetry={() => void loadData()} />}

      {actionBanner && (
        <div
          className="flex items-center gap-2 rounded-lg border border-emerald-300/70 bg-emerald-50/80 px-4 py-2.5 text-xs text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-950/30 dark:text-emerald-200"
          data-testid="compliance-action-banner"
        >
          <ShieldCheck className="h-4 w-4 shrink-0" />
          <span>{actionBanner}</span>
        </div>
      )}

      {/* Top Summary Metrics */}
      {overview && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <StatMetric
            label="Frameworks Tracked"
            value={overview.frameworks.length}
            subtext={`${overview.frameworks.reduce((a, f) => a + f.totalControls, 0)} versioned controls`}
          />
          <StatMetric
            label="Active Risk Acceptances"
            value={overview.riskAcceptanceCounts.approved ?? 0}
            tone={(overview.riskAcceptanceCounts.approved ?? 0) > 0 ? 'warning' : 'neutral'}
            subtext={`${overview.riskAcceptanceCounts.pending_approval ?? 0} pending approval`}
          />
          <StatMetric
            label="Expired Exceptions"
            value={overview.riskAcceptanceCounts.expired ?? 0}
            tone={(overview.riskAcceptanceCounts.expired ?? 0) > 0 ? 'danger' : 'neutral'}
            subtext={`${overview.manualEvidenceCount} manual attestations`}
          />
          <StatMetric
            label="Audit Chain Head"
            value={overview.auditChainSummary.latestSequence ?? 0}
            tone="success"
            subtext={`${overview.auditChainSummary.total} chained events`}
          />
        </div>
      )}

      {/* Framework Posture Cards */}
      <Panel>
        <PanelHeader
          title="Versioned Compliance Frameworks"
          description="Deterministic, evidence-backed posture across ISO/IEC 27001:2022, NIST CSF 2.0, and CIS Controls v8.1. Simulation data is excluded from compliance calculations."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <div className="min-w-[185px]">
                <Select
                  id="compliance-freshness-days"
                  aria-label="Evidence freshness threshold"
                  value={String(freshnessDays)}
                  onChange={(e) => setFreshnessDays(Number(e.target.value) || 30)}
                >
                  <option value="7">Freshness: 7 days</option>
                  <option value="30">Freshness: 30 days</option>
                  <option value="90">Freshness: 90 days</option>
                </Select>
              </div>
              <Button
                variant="secondary"
                size="sm"
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                onClick={() => void loadData()}
              >
                Refresh
              </Button>
            </div>
          }
        />

        <div className="mt-4 grid gap-4 lg:grid-cols-3">
          {overview?.frameworks.map((fw) => {
            const latest = fw.latestEvaluation;
            const counts = latest?.countsByOutcome ?? {};
            return (
              <div
                key={fw.frameworkId}
                data-testid={`framework-card-${fw.frameworkId}`}
                className="flex flex-col justify-between rounded-lg border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-[#0D1424]"
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {fw.shortName}
                      </h3>
                      <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                        v{fw.version} · {fw.totalControls} Controls
                      </p>
                    </div>
                    <Badge tone="neutral">
                      {fw.licensingStatus === 'us_public_domain_with_attribution'
                        ? 'Public Domain'
                        : 'IDs + Summaries'}
                    </Badge>
                  </div>

                  {latest ? (
                    <div className="mt-4 space-y-3">
                      <div className="grid grid-cols-2 gap-2">
                        <div className="rounded-md border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-[#111827]">
                          <div className="text-[10px] font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
                            Strict Compliance
                          </div>
                          <div className="mt-0.5 text-lg font-bold tabular-nums text-slate-900 dark:text-slate-100">
                            {latest.strictCompliancePercent}%
                          </div>
                        </div>
                        <div className="rounded-md border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-[#111827]">
                          <div className="text-[10px] font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
                            Evidence Coverage
                          </div>
                          <div className="mt-0.5 text-lg font-bold tabular-nums text-slate-900 dark:text-slate-100">
                            {latest.evidenceCoveragePercent}%
                          </div>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] tabular-nums text-slate-600 dark:text-slate-300">
                        <span>Compliant: {counts.compliant ?? 0}</span>
                        <span>Partial: {counts.partially_compliant ?? 0}</span>
                        <span>Non-Compliant: {counts.non_compliant ?? 0}</span>
                        <span>
                          Unassessed/Insuff:{' '}
                          {(counts.not_assessed ?? 0) + (counts.insufficient_evidence ?? 0)}
                        </span>
                      </div>

                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        Last evaluated {new Date(latest.evaluatedAt).toLocaleString()}
                      </div>
                    </div>
                  ) : (
                    <div className="mt-4 rounded-md border border-dashed border-slate-300 p-3 text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400">
                      Not yet evaluated. Run a deterministic evaluation to capture evidence-backed
                      control status.
                    </div>
                  )}
                </div>

                <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
                  {canAssess && (
                    <Button
                      variant="primary"
                      size="sm"
                      loading={runningFw === fw.frameworkId}
                      icon={<Play className="h-3.5 w-3.5" />}
                      data-testid={`run-eval-${fw.frameworkId}`}
                      onClick={() => void handleRunEvaluation(fw.frameworkId)}
                    >
                      Evaluate
                    </Button>
                  )}
                  {onSelectFrameworkControls && (
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={<FileCheck2 className="h-3.5 w-3.5" />}
                      onClick={() => onSelectFrameworkControls(fw.frameworkId)}
                    >
                      Controls
                    </Button>
                  )}
                  {latest && canExport && (
                    <Button
                      variant="ghost"
                      size="sm"
                      loading={exportingKey === `${latest.id}:pdf`}
                      icon={<Download className="h-3.5 w-3.5" />}
                      onClick={() => void handleExport(latest.id, 'pdf')}
                    >
                      PDF
                    </Button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </Panel>

      {/* Persisted Evaluation History */}
      <Panel padded={false}>
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Persisted Compliance Evaluation Snapshots
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Immutable point-in-time evaluation records available for PDF, HTML, and JSON audit
              export.
            </p>
          </div>
        </div>

        {evaluations.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No compliance evaluations recorded yet"
              description="Run an evaluation on ISO 27001:2022, NIST CSF 2.0, or CIS Controls v8.1 to produce an auditable snapshot."
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[720px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Evaluated At</th>
                  <th className="px-4 py-2.5">Framework</th>
                  <th className="px-4 py-2.5">Strict Compliance</th>
                  <th className="px-4 py-2.5">Evidence Coverage</th>
                  <th className="px-4 py-2.5">Evaluated By</th>
                  <th className="px-4 py-2.5 text-right">Report Exports</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {evaluations.map((ev) => (
                  <tr key={ev.id}>
                    <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] tabular-nums text-slate-600 dark:text-slate-400">
                      {new Date(ev.evaluatedAt).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="font-medium text-slate-900 dark:text-slate-100">
                        {ev.summary?.frameworkName ?? ev.frameworkId}
                      </div>
                      <div className="font-mono text-[10px] text-slate-500">{ev.id}</div>
                    </td>
                    <td className="px-4 py-2.5 font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                      <StatusIndicator
                        label={`${ev.summary?.strictCompliancePercent ?? 0}%`}
                        tone={
                          (ev.summary?.strictCompliancePercent ?? 0) >= 80
                            ? 'success'
                            : (ev.summary?.countsByOutcome?.non_compliant ?? 0) > 0
                              ? 'danger'
                              : 'warning'
                        }
                      />
                    </td>
                    <td className="px-4 py-2.5 tabular-nums text-slate-700 dark:text-slate-300">
                      {ev.summary?.evidenceCoveragePercent ?? 0}%
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                      {ev.evaluatedBy}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {canExport ? (
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={exportingKey === `${ev.id}:pdf`}
                            onClick={() => void handleExport(ev.id, 'pdf')}
                          >
                            PDF
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            loading={exportingKey === `${ev.id}:html`}
                            onClick={() => void handleExport(ev.id, 'html')}
                          >
                            HTML
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            loading={exportingKey === `${ev.id}:json`}
                            onClick={() => void handleExport(ev.id, 'json')}
                          >
                            JSON
                          </Button>
                        </div>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
                          <ShieldAlert className="h-3 w-3" /> Export restricted
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>
    </div>
  );
}
