import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Wrench } from 'lucide-react';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  Panel,
  PanelHeader,
  SearchInput,
  Select,
  StatusIndicator,
} from '../../ui';
import type {
  DiagnosticFindingStatus,
  DiagnosticSeverity,
  HealthCheckCategory,
  HealthDiagnosticFinding,
  NormalizedHealthCheckResult,
} from '../adminTypes';
import {
  formatDurationMs,
  formatTimestamp,
  HEALTH_CATEGORIES_ORDERED,
  HEALTH_CATEGORY_LABELS,
  healthStateLabel,
  healthStateTone,
  severityTone,
} from './healthUiHelpers';

interface HealthDiagnosticsSubTabProps {
  readonly findings: readonly HealthDiagnosticFinding[];
  readonly latestCheckResults: readonly NormalizedHealthCheckResult[];
  readonly latestRunId: string | null;
  readonly initialCategoryFilter?: HealthCheckCategory | 'all';
  readonly onOpenRemediationForFinding: (finding: HealthDiagnosticFinding) => void;
}

export function HealthDiagnosticsSubTab({
  findings,
  latestCheckResults,
  latestRunId,
  initialCategoryFilter = 'all',
  onOpenRemediationForFinding,
}: HealthDiagnosticsSubTabProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<DiagnosticFindingStatus | 'all'>('open');
  const [severityFilter, setSeverityFilter] = useState<DiagnosticSeverity | 'all'>('all');
  const [categoryFilter, setCategoryFilter] = useState<HealthCheckCategory | 'all'>(
    initialCategoryFilter
  );
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>(null);

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (q) {
        const hay = `${f.component} ${f.checkId} ${f.evidenceSummary} ${f.likelyCause} ${f.operationalImpact}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, search, statusFilter, severityFilter, categoryFilter]);

  const filteredChecks = useMemo(() => {
    const q = search.trim().toLowerCase();
    return latestCheckResults.filter((r) => {
      if (categoryFilter !== 'all' && r.category !== categoryFilter) return false;
      if (q) {
        const hay = `${r.component} ${r.checkId} ${r.summary}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [latestCheckResults, categoryFilter, search]);

  return (
    <div className="space-y-6 min-w-0 max-w-full" data-testid="system-health-diagnostics">
      {/* Filter Toolbar */}
      <Panel>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <SearchInput
            value={search}
            onChange={setSearch}
            placeholder="Search component, check ID, or evidence..."
            ariaLabel="Search diagnostic findings"
          />
          <Select
            aria-label="Filter by finding status"
            value={statusFilter}
            onChange={(e) =>
              setStatusFilter(e.target.value as DiagnosticFindingStatus | 'all')
            }
          >
            <option value="all">All Statuses</option>
            <option value="open">Open Findings</option>
            <option value="recovered">Recovered</option>
            <option value="remediated">Remediated</option>
          </Select>
          <Select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) =>
              setSeverityFilter(e.target.value as DiagnosticSeverity | 'all')
            }
          >
            <option value="all">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </Select>
          <Select
            aria-label="Filter by domain category"
            value={categoryFilter}
            onChange={(e) =>
              setCategoryFilter(e.target.value as HealthCheckCategory | 'all')
            }
          >
            <option value="all">All Domains</option>
            {HEALTH_CATEGORIES_ORDERED.map((cat) => (
              <option key={cat} value={cat}>
                {HEALTH_CATEGORY_LABELS[cat]}
              </option>
            ))}
          </Select>
        </div>
      </Panel>

      {/* Evidence-Based Diagnostic Findings */}
      <Panel>
        <PanelHeader
          title={`Diagnostic Findings (${filteredFindings.length})`}
          description="Every finding separates measured evidence from probable root-cause hypotheses and states operational impact."
        />
        {filteredFindings.length === 0 ? (
          <EmptyState
            title="No Matching Diagnostic Findings"
            description="Adjust filters or run a fresh health check to evaluate all subsystems."
          />
        ) : (
          <div className="space-y-2.5">
            {filteredFindings.map((f) => {
              const expanded = expandedFindingId === f.id;
              return (
                <div
                  key={f.id}
                  className="rounded-md border border-slate-200 dark:border-slate-800"
                  data-testid={`diagnostic-finding-${f.checkId}`}
                >
                  <button
                    type="button"
                    onClick={() => setExpandedFindingId(expanded ? null : f.id)}
                    className="flex w-full items-start justify-between gap-3 px-3.5 py-3 text-left hover:bg-slate-50/70 dark:hover:bg-slate-800/30"
                  >
                    <div className="flex items-start gap-2.5 min-w-0">
                      <span className="mt-0.5 text-slate-400">
                        {expanded ? (
                          <ChevronDown className="h-4 w-4" />
                        ) : (
                          <ChevronRight className="h-4 w-4" />
                        )}
                      </span>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone={severityTone(f.severity)}>{f.severity}</Badge>
                          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                            {f.component}
                          </span>
                          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {f.checkId}
                          </span>
                        </div>
                        <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                          {f.evidenceSummary}
                        </p>
                      </div>
                    </div>
                    <div className="flex shrink-0 flex-col items-end gap-1">
                      <StatusIndicator
                        label={healthStateLabel(f.currentState)}
                        tone={healthStateTone(f.currentState)}
                      />
                      <span className="text-[11px] capitalize text-slate-500 dark:text-slate-400">
                        {f.status} · {f.occurrenceCount}×
                      </span>
                    </div>
                  </button>

                  {expanded && (
                    <div className="space-y-3 border-t border-slate-200 bg-slate-50/50 px-4 py-3.5 text-xs dark:border-slate-800 dark:bg-slate-900/30">
                      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                        <div>
                          <div className="flex items-center gap-2 font-semibold text-slate-800 dark:text-slate-200">
                            <span>Likely Cause</span>
                            {f.causeIsHypothesis && (
                              <Badge tone="warning">Hypothesis</Badge>
                            )}
                          </div>
                          <p className="mt-1 text-slate-600 dark:text-slate-300">
                            {f.likelyCause}
                          </p>
                        </div>
                        <div>
                          <div className="font-semibold text-slate-800 dark:text-slate-200">
                            Operational Impact
                          </div>
                          <p className="mt-1 text-slate-600 dark:text-slate-300">
                            {f.operationalImpact}
                          </p>
                        </div>
                      </div>

                      {Object.keys(f.measuredValues).length > 0 && (
                        <div>
                          <div className="font-semibold text-slate-800 dark:text-slate-200">
                            Measured Values (Redacted Evidence)
                          </div>
                          <div className="mt-1.5 flex flex-wrap gap-2">
                            {Object.entries(f.measuredValues).map(([k, v]) => (
                              <span
                                key={k}
                                className="rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                              >
                                {k}: {String(v)}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      <div className="rounded-md border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-950/60">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="font-semibold text-slate-900 dark:text-slate-100">
                            Recommended Remediation: {f.recommendedRemediation.summary}
                          </div>
                          <Badge tone={f.recommendedRemediation.mode === 'allowlisted_automated' ? 'info' : 'neutral'}>
                            {f.recommendedRemediation.mode === 'allowlisted_automated'
                              ? 'Allowlisted Action Available'
                              : 'Manual Advisory'}
                          </Badge>
                        </div>
                        <ol className="mt-2 list-decimal space-y-1 pl-4 text-slate-600 dark:text-slate-300">
                          {f.recommendedRemediation.steps.map((step, idx) => (
                            <li key={idx}>{step}</li>
                          ))}
                        </ol>
                        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2 text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-400">
                          <span>
                            Verify: {f.recommendedRemediation.verificationMethod}
                          </span>
                          {f.recommendedRemediation.mode === 'allowlisted_automated' && (
                            <Button
                              variant="secondary"
                              size="sm"
                              icon={<Wrench className="h-3 w-3" />}
                              onClick={() => onOpenRemediationForFinding(f)}
                            >
                              Review &amp; Approve Action
                            </Button>
                          )}
                        </div>
                      </div>

                      <div className="flex flex-wrap gap-4 text-[11px] text-slate-500 dark:text-slate-400">
                        <span>First detected: {formatTimestamp(f.firstDetectedAt)}</span>
                        <span>Last detected: {formatTimestamp(f.lastDetectedAt)}</span>
                        {f.recoveredAt && (
                          <span>Recovered: {formatTimestamp(f.recoveredAt)}</span>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </Panel>

      {/* Complete Latest Check Matrix */}
      <Panel>
        <PanelHeader
          title={`Latest Check Evaluations (${filteredChecks.length})`}
          description={
            latestRunId
              ? `Snapshot from run ${latestRunId}. Every routine check is strictly read-only.`
              : 'Trigger a health check to inspect individual component evaluations.'
          }
        />
        {filteredChecks.length === 0 ? (
          <EmptyState
            title="No Check Results Yet"
            description="Run a Full Health Check to populate component-by-component diagnostics."
          />
        ) : (
          <DataTableContainer>
            <table className="w-full min-w-[700px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <th className="px-3 py-2 font-medium">Component</th>
                  <th className="px-3 py-2 font-medium">Domain</th>
                  <th className="px-3 py-2 font-medium">State</th>
                  <th className="px-3 py-2 font-medium">Duration</th>
                  <th className="px-3 py-2 font-medium">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredChecks.map((r) => (
                  <tr key={r.id}>
                    <td className="px-3 py-2.5">
                      <div className="font-medium text-slate-900 dark:text-slate-100">
                        {r.component}
                      </div>
                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {r.checkId}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-slate-600 dark:text-slate-300">
                      {HEALTH_CATEGORY_LABELS[r.category]}
                    </td>
                    <td className="px-3 py-2.5">
                      <StatusIndicator
                        label={healthStateLabel(r.state)}
                        tone={healthStateTone(r.state)}
                      />
                    </td>
                    <td className="px-3 py-2.5 tabular-nums text-slate-500 dark:text-slate-400">
                      {formatDurationMs(r.durationMs)}
                    </td>
                    <td className="px-3 py-2.5 text-slate-600 dark:text-slate-300">
                      {r.summary}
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
