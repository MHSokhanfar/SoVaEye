import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FileText,
  History,
  RefreshCw,
  Wrench,
} from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  ErrorState,
  Input,
  LoadingSkeleton,
  Panel,
  PanelHeader,
  Select,
  StatusIndicator,
} from '../ui';
import type { RemediationPrefillSource } from './ContinuousCompliancePanel';

type FrameworkId = 'iso_27001_2022' | 'nist_csf_2_0' | 'cis_controls_v8_1';

interface ControlMappingRow {
  mappingId: string;
  sourceType: string;
  sourceId: string;
  sourceLabel: string;
  relationship: string;
  evidenceKind: string;
  confidence: string;
  rationale: string;
}

interface EvidenceItemRow {
  evidenceId: string;
  sourceLabel: string;
  reliabilityTier: string;
  result: string;
  freshness: string;
  ageDays: number;
  collectedAt: string;
  summary: string;
}

interface ControlRow {
  frameworkId: FrameworkId;
  controlId: string;
  title: string;
  originalSummary: string;
  category: string;
  automationSupport: 'full_automated' | 'partial_automated_manual_required' | 'manual_only';
  requiresManualReview: boolean;
  mappings: ControlMappingRow[];
  latestEvaluation: {
    outcome: string;
    rationale: string;
    missingEvidence: string[];
    evidenceItems: EvidenceItemRow[];
    hasActiveRiskAcceptance: boolean;
    activeRiskAcceptanceIds: string[];
    hasExpiredRiskAcceptance: boolean;
  } | null;
}

function outcomeTone(outcome: string | undefined): 'success' | 'warning' | 'danger' | 'neutral' {
  if (outcome === 'compliant') return 'success';
  if (outcome === 'non_compliant') return 'danger';
  if (outcome === 'partially_compliant' || outcome === 'insufficient_evidence') return 'warning';
  return 'neutral';
}

function automationLabel(support: ControlRow['automationSupport']): string {
  if (support === 'full_automated') return 'Full Automated';
  if (support === 'partial_automated_manual_required') return 'Partial + Manual Review';
  return 'Manual Only';
}

interface ControlHistoryData {
  evaluatedOutcomes: Array<{
    evaluationId: string;
    evaluatedAt: string;
    outcome: string;
    failedEvidenceCount: number;
    passedEvidenceCount: number;
  }>;
  driftEvents: Array<{
    id: string;
    driftType: string;
    previousOutcome: string;
    newOutcome: string;
    severity: string;
    detectedAt: string;
  }>;
  remediationCases: Array<{
    id: string;
    title: string;
    status: string;
    priority: string;
    ownerUsername: string | null;
  }>;
  riskAcceptances: Array<{
    id: string;
    status: string;
    riskOwner: string;
    expiresAt: string;
  }>;
}

export function ComplianceControlsPanel({
  initialFrameworkId = 'iso_27001_2022',
  onOpenRemediationFromControl,
}: {
  initialFrameworkId?: FrameworkId;
  onOpenRemediationFromControl?: (prefill: RemediationPrefillSource) => void;
}) {
  const { authHeaders, hasPermission, invalidateSession } = useAuth();
  const [frameworkId, setFrameworkId] = useState<FrameworkId>(initialFrameworkId);
  const [controls, setControls] = useState<ControlRow[]>([]);
  const [frameworkNotice, setFrameworkNotice] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [outcomeFilter, setOutcomeFilter] = useState<string>('');
  const [search, setSearch] = useState<string>('');
  const [expandedControlId, setExpandedControlId] = useState<string | null>(null);
  const [controlHistory, setControlHistory] = useState<ControlHistoryData | null>(null);
  const [loadingHistory, setLoadingHistory] = useState(false);

  // Manual attestation inline form state
  const [attestControlId, setAttestControlId] = useState<string | null>(null);
  const [attestStatus, setAttestStatus] = useState<
    'verified' | 'failed' | 'not_applicable' | 'insufficient_evidence'
  >('verified');
  const [attestSummary, setAttestSummary] = useState('');
  const [attestRef, setAttestRef] = useState('');
  const [savingAttest, setSavingAttest] = useState(false);
  const [attestBanner, setAttestBanner] = useState<string | null>(null);

  const canAssess = hasPermission('compliance.assess');
  const canCreateRemediation = hasPermission('remediation.create');

  useEffect(() => {
    setFrameworkId(initialFrameworkId);
  }, [initialFrameworkId]);

  useEffect(() => {
    if (!expandedControlId || !authHeaders) {
      setControlHistory(null);
      return;
    }
    let cancelled = false;
    setLoadingHistory(true);
    fetch(
      `/api/compliance/controls/${frameworkId}/${encodeURIComponent(expandedControlId)}/history`,
      {
        credentials: 'include',
        headers: authHeaders,
      }
    )
      .then((r) => (r.ok ? r.json() : null))
      .then((json) => {
        if (!cancelled && json) {
          setControlHistory(json as ControlHistoryData);
        }
      })
      .catch(() => {
        if (!cancelled) setControlHistory(null);
      })
      .finally(() => {
        if (!cancelled) setLoadingHistory(false);
      });
    return () => {
      cancelled = true;
    };
  }, [authHeaders, expandedControlId, frameworkId]);

  const loadControls = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch(`/api/compliance/frameworks/${frameworkId}/controls`, {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to load framework controls.');
      setControls(Array.isArray(data.controls) ? (data.controls as ControlRow[]) : []);
      setFrameworkNotice(String(data.framework?.licensingNotice ?? ''));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch compliance controls.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, frameworkId, invalidateSession]);

  useEffect(() => {
    void loadControls();
  }, [loadControls]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return controls.filter((c) => {
      const outcome = c.latestEvaluation?.outcome ?? 'not_assessed';
      if (outcomeFilter && outcome !== outcomeFilter) return false;
      if (!q) return true;
      return [c.controlId, c.title, c.category, c.originalSummary]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [controls, outcomeFilter, search]);

  const submitAttestation = async (controlId: string) => {
    if (!authHeaders || !canAssess) return;
    setSavingAttest(true);
    setError(null);
    setAttestBanner(null);
    try {
      const resp = await fetch('/api/compliance/manual-evidence', {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          frameworkId,
          controlId,
          status: attestStatus,
          summary: attestSummary,
          evidenceReferences: attestRef.trim() ? [attestRef.trim()] : [],
        }),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to record manual attestation.');
      setAttestBanner(
        `Manual attestation recorded for ${controlId}. Re-run evaluation to update the control snapshot.`
      );
      setAttestControlId(null);
      setAttestSummary('');
      setAttestRef('');
      await loadControls();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to record manual attestation.');
    } finally {
      setSavingAttest(false);
    }
  };

  return (
    <div className="space-y-5" data-testid="compliance-controls-panel">
      <Panel>
        <PanelHeader
          title="Control Catalog & Evidence Traceability"
          description="Inspect mapped SoVaEye scanners, enterprise assessment modules, operational telemetry, and manual attestations per control."
          actions={
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={() => void loadControls()}
            >
              Refresh
            </Button>
          }
        />

        <div className="mt-4 grid gap-3 sm:grid-cols-3">
          <Select
            id="controls-framework-select"
            label="Framework"
            value={frameworkId}
            onChange={(e) => setFrameworkId(e.target.value as FrameworkId)}
          >
            <option value="iso_27001_2022">ISO/IEC 27001:2022</option>
            <option value="nist_csf_2_0">NIST CSF 2.0</option>
            <option value="cis_controls_v8_1">CIS Controls v8.1</option>
          </Select>

          <Select
            id="controls-outcome-filter"
            label="Evaluated Outcome"
            value={outcomeFilter}
            onChange={(e) => setOutcomeFilter(e.target.value)}
          >
            <option value="">All Outcomes</option>
            <option value="compliant">Compliant</option>
            <option value="partially_compliant">Partially Compliant</option>
            <option value="non_compliant">Non-Compliant</option>
            <option value="insufficient_evidence">Insufficient Evidence</option>
            <option value="not_assessed">Not Assessed</option>
            <option value="not_applicable">Not Applicable</option>
          </Select>

          <Input
            id="controls-search"
            label="Search Controls"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Control ID, title, or category..."
          />
        </div>

        {frameworkNotice && (
          <p className="mt-3 text-[11px] text-slate-500 dark:text-slate-400">{frameworkNotice}</p>
        )}
      </Panel>

      {attestBanner && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-300/70 bg-emerald-50/80 px-4 py-2.5 text-xs text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-950/30 dark:text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{attestBanner}</span>
        </div>
      )}

      {error && <ErrorState message={error} onRetry={() => void loadControls()} />}

      {loading && controls.length === 0 ? (
        <LoadingSkeleton rows={6} />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No matching controls"
          description="Adjust the framework, outcome, or search filter."
        />
      ) : (
        <Panel padded={false}>
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[760px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Control</th>
                  <th className="px-4 py-2.5">Category &amp; Automation</th>
                  <th className="px-4 py-2.5">Outcome</th>
                  <th className="px-4 py-2.5">Mapped Sources</th>
                  <th className="px-4 py-2.5 text-right">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filtered.map((ctrl) => {
                  const isExpanded = expandedControlId === ctrl.controlId;
                  const ev = ctrl.latestEvaluation;
                  const outcome = ev?.outcome ?? 'not_assessed';
                  return (
                    <tr key={ctrl.controlId} className="align-top">
                      <td className="px-4 py-3">
                        <div className="flex items-start gap-2">
                          <button
                            type="button"
                            className="mt-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                            onClick={() =>
                              setExpandedControlId(isExpanded ? null : ctrl.controlId)
                            }
                            aria-label={`Toggle details for ${ctrl.controlId}`}
                          >
                            {isExpanded ? (
                              <ChevronDown className="h-4 w-4" />
                            ) : (
                              <ChevronRight className="h-4 w-4" />
                            )}
                          </button>
                          <div>
                            <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                              {ctrl.controlId}
                            </div>
                            <div className="font-medium text-slate-800 dark:text-slate-200">
                              {ctrl.title}
                            </div>
                            <p className="mt-0.5 max-w-md text-[11px] text-slate-500 dark:text-slate-400">
                              {ctrl.originalSummary}
                            </p>
                          </div>
                        </div>

                        {isExpanded && (
                          <div className="mt-3 ml-6 space-y-3 rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-[#0D1424]">
                            <div>
                              <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                                Mapped Evidence Sources ({ctrl.mappings.length})
                              </div>
                              <ul className="mt-1 space-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                                {ctrl.mappings.map((m) => (
                                  <li key={m.mappingId}>
                                    <span className="font-mono font-medium text-slate-800 dark:text-slate-200">
                                      {m.sourceLabel}
                                    </span>{' '}
                                    [{m.relationship} · {m.evidenceKind} · {m.confidence}] —{' '}
                                    {m.rationale}
                                  </li>
                                ))}
                              </ul>
                            </div>

                            {ev && (
                              <div>
                                <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                                  Latest Evaluation Rationale
                                </div>
                                <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-300">
                                  {ev.rationale}
                                </p>
                                {ev.evidenceItems.length > 0 && (
                                  <ul className="mt-1.5 space-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                                    {ev.evidenceItems.map((item) => (
                                      <li key={item.evidenceId}>
                                        <span className="font-medium text-slate-800 dark:text-slate-200">
                                          {item.sourceLabel}
                                        </span>{' '}
                                        ({item.reliabilityTier}, {item.result}, {item.freshness},{' '}
                                        {item.ageDays}d) — {item.summary}
                                      </li>
                                    ))}
                                  </ul>
                                )}
                                {ev.missingEvidence.length > 0 && (
                                  <div className="mt-1.5 text-[11px] text-amber-700 dark:text-amber-300">
                                    Gaps: {ev.missingEvidence.join(' ')}
                                  </div>
                                )}
                              </div>
                            )}

                            {canAssess && (
                              <div className="border-t border-slate-200 pt-2.5 dark:border-slate-800">
                                {attestControlId === ctrl.controlId ? (
                                  <div className="space-y-2.5">
                                    <div className="grid gap-2 sm:grid-cols-2">
                                      <Select
                                        id={`attest-status-${ctrl.controlId}`}
                                        label="Manual Attestation Status"
                                        value={attestStatus}
                                        onChange={(e) =>
                                          setAttestStatus(
                                            e.target.value as typeof attestStatus
                                          )
                                        }
                                      >
                                        <option value="verified">Verified</option>
                                        <option value="failed">Failed</option>
                                        <option value="not_applicable">Not Applicable</option>
                                        <option value="insufficient_evidence">
                                          Insufficient Evidence
                                        </option>
                                      </Select>
                                      <Input
                                        id={`attest-ref-${ctrl.controlId}`}
                                        label="Evidence Reference / Ticket ID"
                                        value={attestRef}
                                        onChange={(e) => setAttestRef(e.target.value)}
                                        placeholder="e.g. GRC-2026-0412"
                                      />
                                    </div>
                                    <Input
                                      id={`attest-summary-${ctrl.controlId}`}
                                      label="Attestation Summary (min 10 chars)"
                                      value={attestSummary}
                                      onChange={(e) => setAttestSummary(e.target.value)}
                                      placeholder="Document reviewer verification evidence and scope..."
                                    />
                                    <div className="flex items-center gap-2">
                                      <Button
                                        variant="primary"
                                        size="sm"
                                        loading={savingAttest}
                                        onClick={() => void submitAttestation(ctrl.controlId)}
                                      >
                                        Save Attestation
                                      </Button>
                                      <Button
                                        variant="ghost"
                                        size="sm"
                                        onClick={() => setAttestControlId(null)}
                                      >
                                        Cancel
                                      </Button>
                                    </div>
                                  </div>
                                ) : (
                                  <div className="flex flex-wrap items-center gap-2">
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      icon={<FileText className="h-3.5 w-3.5" />}
                                      onClick={() => setAttestControlId(ctrl.controlId)}
                                    >
                                      Record Manual Attestation
                                    </Button>
                                    {canCreateRemediation && onOpenRemediationFromControl && (
                                      <Button
                                        variant="secondary"
                                        size="sm"
                                        icon={<Wrench className="h-3.5 w-3.5" />}
                                        onClick={() =>
                                          onOpenRemediationFromControl({
                                            sourceType: 'control',
                                            sourceId: `${ctrl.frameworkId}:${ctrl.controlId}`,
                                            frameworkId: ctrl.frameworkId,
                                            controlId: ctrl.controlId,
                                            title: `Remediate ${ctrl.controlId}: ${ctrl.title}`,
                                            description:
                                              ev?.rationale ??
                                              `Address control compliance deficiency for ${ctrl.controlId} (${ctrl.title}).`,
                                            priority:
                                              outcome === 'non_compliant' ? 'high' : 'medium',
                                          })
                                        }
                                      >
                                        Open Remediation Case
                                      </Button>
                                    )}
                                  </div>
                                )}
                              </div>
                            )}

                            {/* Stage 9E: Control Governance History */}
                            <div
                              data-testid={`control-history-${ctrl.controlId}`}
                              className="border-t border-slate-200 pt-2.5 dark:border-slate-800"
                            >
                              <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                                <History className="h-3.5 w-3.5" />
                                <span>Control Governance History</span>
                              </div>
                              {loadingHistory ? (
                                <p className="mt-1 text-[11px] text-slate-500">
                                  Loading evaluation, drift, remediation, and risk exception
                                  history...
                                </p>
                              ) : controlHistory ? (
                                <div className="mt-1.5 grid gap-2 text-[11px] sm:grid-cols-2">
                                  <div>
                                    <div className="font-medium text-slate-700 dark:text-slate-300">
                                      Evaluations ({controlHistory.evaluatedOutcomes.length})
                                    </div>
                                    {controlHistory.evaluatedOutcomes.length === 0 ? (
                                      <div className="text-slate-500">None persisted yet.</div>
                                    ) : (
                                      <ul className="mt-0.5 space-y-0.5 text-slate-600 dark:text-slate-400">
                                        {controlHistory.evaluatedOutcomes.slice(0, 4).map((pt) => (
                                          <li key={pt.evaluationId} className="font-mono text-[10px]">
                                            {new Date(pt.evaluatedAt).toLocaleDateString()} ·{' '}
                                            {pt.outcome} (pass {pt.passedEvidenceCount} / fail{' '}
                                            {pt.failedEvidenceCount})
                                          </li>
                                        ))}
                                      </ul>
                                    )}
                                  </div>
                                  <div>
                                    <div className="font-medium text-slate-700 dark:text-slate-300">
                                      Drift ({controlHistory.driftEvents.length}) · Remediations (
                                      {controlHistory.remediationCases.length}) · Exceptions (
                                      {controlHistory.riskAcceptances.length})
                                    </div>
                                    <ul className="mt-0.5 space-y-0.5 text-slate-600 dark:text-slate-400">
                                      {controlHistory.driftEvents.slice(0, 2).map((d) => (
                                        <li key={d.id} className="font-mono text-[10px]">
                                          [DRIFT] {d.driftType}: {d.previousOutcome} →{' '}
                                          {d.newOutcome}
                                        </li>
                                      ))}
                                      {controlHistory.remediationCases.slice(0, 2).map((rc) => (
                                        <li key={rc.id} className="font-mono text-[10px]">
                                          [REMEDIATION] {rc.status} ({rc.priority}) — {rc.title}
                                        </li>
                                      ))}
                                      {controlHistory.riskAcceptances.slice(0, 2).map((ra) => (
                                        <li key={ra.id} className="font-mono text-[10px]">
                                          [RISK EXCEPTION] {ra.status} · exp{' '}
                                          {ra.expiresAt.slice(0, 10)}
                                        </li>
                                      ))}
                                      {controlHistory.driftEvents.length === 0 &&
                                        controlHistory.remediationCases.length === 0 &&
                                        controlHistory.riskAcceptances.length === 0 && (
                                          <li className="text-slate-500">
                                            No drift, remediation, or risk acceptance records for
                                            this control.
                                          </li>
                                        )}
                                    </ul>
                                  </div>
                                </div>
                              ) : (
                                <p className="mt-1 text-[11px] text-slate-500">
                                  No historical records available.
                                </p>
                              )}
                            </div>
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-300">
                        <div>{ctrl.category}</div>
                        <div className="mt-1">
                          <Badge tone="neutral">{automationLabel(ctrl.automationSupport)}</Badge>
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator
                          label={outcome.replace(/_/g, ' ')}
                          tone={outcomeTone(outcome)}
                        />
                        {ev?.hasActiveRiskAcceptance && (
                          <div className="mt-1 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                            Active Risk Acceptance
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 tabular-nums text-slate-600 dark:text-slate-300">
                        {ctrl.mappings.length} source(s)
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() =>
                            setExpandedControlId(isExpanded ? null : ctrl.controlId)
                          }
                        >
                          {isExpanded ? 'Hide' : 'Inspect'}
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </DataTableContainer>
        </Panel>
      )}
    </div>
  );
}
