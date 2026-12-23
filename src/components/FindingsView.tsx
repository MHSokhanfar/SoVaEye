import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  FileSpreadsheet,
  FileText,
  FilterX,
  Save,
  ShieldCheck,
} from 'lucide-react';
import type { NavTab, ScanHistoryEntry, ScanReport, Severity } from '../types/sovaeye';
import { useAuth } from '../context/OperatorAuthContext';
import {
  aggregateFindingsFromHistory,
  filterAggregatedFindings,
  type AggregatedFindingRecord,
} from '../utils/dashboardMetrics';
import {
  Badge,
  Button,
  DataTableContainer,
  Drawer,
  EmptyState,
  PageHeader,
  Pagination,
  SearchInput,
  Select,
  SeverityLabel,
  StatMetric,
  StatusIndicator,
} from './ui';

type TriageStatus = 'open' | 'in_review' | 'remediated' | 'accepted_risk' | 'false_positive';

interface PersistedTriageRecord {
  findingKey: string;
  findingId: string;
  targetUrl: string;
  triageStatus: TriageStatus;
  assignee: string;
  notes: string;
  updatedBy: string;
  createdAt: string;
  updatedAt: string;
}

const TRIAGE_LABELS: Record<TriageStatus, { label: string; className: string }> = {
  open: { label: 'Open', className: 'text-slate-700 dark:text-slate-300' },
  in_review: { label: 'In Review', className: 'text-blue-700 font-medium dark:text-blue-400' },
  remediated: { label: 'Remediated', className: 'text-emerald-700 font-medium dark:text-emerald-400' },
  accepted_risk: { label: 'Accepted Risk', className: 'text-amber-700 font-medium dark:text-amber-400' },
  false_positive: { label: 'False Positive', className: 'text-slate-500 font-medium dark:text-slate-400' },
};

interface FindingsViewProps {
  scanHistory: ScanHistoryEntry[];
  activeReport: ScanReport | null;
  onOpenReportByHistoryId: (historyId: string) => void;
  onNavigate: (tab: NavTab) => void;
}

const PAGE_SIZE = 15;

export function FindingsView({
  scanHistory,
  activeReport,
  onOpenReportByHistoryId,
  onNavigate,
}: FindingsViewProps) {
  const { authHeaders, hasPermission } = useAuth();
  const canUpdateTriage = hasPermission('findings.update');
  const canExportFindings = hasPermission('findings.export');

  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'All'>('All');
  const [statusFilter, setStatusFilter] = useState<string>('All');
  const [triageFilter, setTriageFilter] = useState<TriageStatus | 'All'>('All');
  const [categoryFilter, setCategoryFilter] = useState<string>('All');
  const [targetFilter, setTargetFilter] = useState<string>('All');
  const [originFilter, setOriginFilter] = useState<
    'All' | 'live_target' | 'simulation' | 'offline_import'
  >('All');
  const [page, setPage] = useState(1);
  const [selectedRecord, setSelectedRecord] = useState<AggregatedFindingRecord | null>(null);

  // Persisted SQLite triage records keyed by AggregatedFindingRecord.key
  const [triageMap, setTriageMap] = useState<Record<string, PersistedTriageRecord>>({});
  const [draftTriageStatus, setDraftTriageStatus] = useState<TriageStatus>('open');
  const [draftAssignee, setDraftAssignee] = useState('');
  const [draftNotes, setDraftNotes] = useState('');
  const [savingTriage, setSavingTriage] = useState(false);
  const [triageFeedback, setTriageFeedback] = useState<{
    tone: 'success' | 'error';
    message: string;
  } | null>(null);
  const [exportingFormat, setExportingFormat] = useState<'sarif' | 'csv' | null>(null);
  const [exportFeedback, setExportFeedback] = useState<{
    tone: 'success' | 'error';
    message: string;
  } | null>(null);

  const loadTriageStates = useCallback(async () => {
    try {
      const resp = await fetch('/api/findings/triage?limit=500', {
        credentials: 'include',
        headers: authHeaders ?? {},
      });
      if (!resp.ok) return;
      const data = (await resp.json()) as { items?: PersistedTriageRecord[] };
      const next: Record<string, PersistedTriageRecord> = {};
      for (const item of data.items ?? []) {
        next[item.findingKey] = item;
      }
      setTriageMap(next);
    } catch {
      // Non-fatal: keep default open triage labels
    }
  }, [authHeaders]);

  useEffect(() => {
    void loadTriageStates();
  }, [loadTriageStates]);

  useEffect(() => {
    if (!selectedRecord) {
      setTriageFeedback(null);
      return;
    }
    const existing = triageMap[selectedRecord.key];
    setDraftTriageStatus(existing?.triageStatus ?? 'open');
    setDraftAssignee(existing?.assignee ?? '');
    setDraftNotes(existing?.notes ?? '');
    setTriageFeedback(null);
  }, [selectedRecord, triageMap]);

  const handleSaveTriage = async () => {
    if (!selectedRecord || !canUpdateTriage) return;
    setSavingTriage(true);
    setTriageFeedback(null);
    try {
      const resp = await fetch('/api/findings/triage', {
        method: 'PUT',
        credentials: 'include',
        headers: {
          ...(authHeaders ?? {}),
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          findingKey: selectedRecord.key,
          findingId: selectedRecord.finding.id,
          targetUrl: selectedRecord.assessmentTarget,
          triageStatus: draftTriageStatus,
          assignee: draftAssignee,
          notes: draftNotes,
        }),
      });
      const data = (await resp.json()) as { record?: PersistedTriageRecord; error?: string };
      if (!resp.ok || !data.record) {
        setTriageFeedback({
          tone: 'error',
          message: data?.error || `Failed to save triage status (HTTP ${resp.status}).`,
        });
        return;
      }
      setTriageMap((prev) => ({ ...prev, [data.record!.findingKey]: data.record! }));
      setTriageFeedback({
        tone: 'success',
        message: `Triage saved as "${TRIAGE_LABELS[data.record.triageStatus].label}" and recorded in audit trail.`,
      });
    } catch {
      setTriageFeedback({
        tone: 'error',
        message: 'Unable to reach server to persist triage update.',
      });
    } finally {
      setSavingTriage(false);
    }
  };

  const allRecords = useMemo(
    () => aggregateFindingsFromHistory(scanHistory, activeReport),
    [scanHistory, activeReport]
  );

  const categories = useMemo(
    () => ['All', ...Array.from(new Set(allRecords.map((r) => r.finding.category))).sort()],
    [allRecords]
  );

  const targets = useMemo(
    () => ['All', ...Array.from(new Set(allRecords.map((r) => r.assessmentTarget))).sort()],
    [allRecords]
  );

  const statuses = useMemo(
    () => ['All', ...Array.from(new Set(allRecords.map((r) => r.finding.status))).sort()],
    [allRecords]
  );

  const filtered = useMemo(() => {
    const base = filterAggregatedFindings(allRecords, {
      severity: severityFilter,
      status: statusFilter,
      category: categoryFilter,
      target: targetFilter,
      origin: originFilter,
      query,
    });
    if (triageFilter === 'All') return base;
    return base.filter((rec) => (triageMap[rec.key]?.triageStatus ?? 'open') === triageFilter);
  }, [
    allRecords,
    severityFilter,
    statusFilter,
    categoryFilter,
    targetFilter,
    originFilter,
    query,
    triageFilter,
    triageMap,
  ]);

  const handleExportFiltered = async (format: 'sarif' | 'csv') => {
    if (!canExportFindings || filtered.length === 0) return;
    setExportingFormat(format);
    setExportFeedback(null);
    try {
      const payloadFindings = filtered.map((rec) => ({
        ...rec.finding,
        affected_url: rec.finding.affected_url || rec.assessmentTarget,
        evidence_origin: rec.evidenceOrigin,
      }));
      const resp = await fetch('/api/findings/export', {
        method: 'POST',
        credentials: 'include',
        headers: {
          ...(authHeaders ?? {}),
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          format,
          findings: payloadFindings,
          targetUrl: targetFilter === 'All' ? 'consolidated-findings' : targetFilter,
        }),
      });
      if (!resp.ok) {
        let msg = `Findings export failed (HTTP ${resp.status}).`;
        try {
          const data = (await resp.json()) as { error?: string };
          if (data?.error) msg = data.error;
        } catch {
          // Non-JSON response
        }
        setExportFeedback({ tone: 'error', message: msg });
        return;
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      const filename = format === 'sarif' ? 'sovaeye_findings.sarif.json' : 'sovaeye_findings.csv';
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      setExportFeedback({
        tone: 'success',
        message: `Exported ${filtered.length} finding(s) to ${filename}.`,
      });
    } catch {
      setExportFeedback({
        tone: 'error',
        message: 'Unable to reach findings export endpoint.',
      });
    } finally {
      setExportingFormat(null);
    }
  };

  const counts = useMemo(() => {
    let critical = 0;
    let high = 0;
    let medium = 0;
    let simulated = 0;
    for (const r of allRecords) {
      if (r.finding.severity === 'Critical') critical += 1;
      else if (r.finding.severity === 'High') high += 1;
      else if (r.finding.severity === 'Medium') medium += 1;
      if (r.evidenceOrigin === 'simulation') simulated += 1;
    }
    return { critical, high, medium, simulated };
  }, [allRecords]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedRecords = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  const hasFilters =
    query.trim().length > 0 ||
    severityFilter !== 'All' ||
    statusFilter !== 'All' ||
    triageFilter !== 'All' ||
    categoryFilter !== 'All' ||
    targetFilter !== 'All' ||
    originFilter !== 'All';

  const resetFilters = () => {
    setQuery('');
    setSeverityFilter('All');
    setStatusFilter('All');
    setTriageFilter('All');
    setCategoryFilter('All');
    setTargetFilter('All');
    setOriginFilter('All');
    setPage(1);
  };

  return (
    <div className="space-y-6" data-testid="findings-workspace">
      <PageHeader
        title="Findings & Risk Management"
        description="Consolidated, evidence-linked findings from recorded security assessments. Persist triage workflow decisions and export filtered sets to SARIF 2.1.0 or formula-safe CSV."
        breadcrumbs={[{ label: 'Operations' }, { label: 'Findings' }]}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {canExportFindings && (
              <>
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="findings-export-sarif-btn"
                  disabled={exportingFormat !== null || filtered.length === 0}
                  icon={<ShieldCheck className="h-3.5 w-3.5" />}
                  onClick={() => void handleExportFiltered('sarif')}
                >
                  {exportingFormat === 'sarif' ? 'Exporting...' : 'Export SARIF'}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="findings-export-csv-btn"
                  disabled={exportingFormat !== null || filtered.length === 0}
                  icon={<FileSpreadsheet className="h-3.5 w-3.5" />}
                  onClick={() => void handleExportFiltered('csv')}
                >
                  {exportingFormat === 'csv' ? 'Exporting...' : 'Export CSV'}
                </Button>
              </>
            )}
            <Button
              variant="secondary"
              size="sm"
              icon={<FileText className="h-3.5 w-3.5" />}
              onClick={() => onNavigate('reports')}
            >
              Reports Center
            </Button>
          </div>
        }
      />

      {exportFeedback && (
        <div
          role={exportFeedback.tone === 'error' ? 'alert' : 'status'}
          className={`flex items-center gap-2 rounded-lg border px-4 py-2.5 text-xs ${
            exportFeedback.tone === 'error'
              ? 'border-red-300 bg-red-50 text-red-800 dark:border-red-800/70 dark:bg-red-950/35 dark:text-red-200'
              : 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800/70 dark:bg-emerald-950/35 dark:text-emerald-200'
          }`}
        >
          {exportFeedback.tone === 'error' ? (
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
          ) : (
            <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          )}
          <span>{exportFeedback.message}</span>
        </div>
      )}

      {counts.simulated > 0 && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/30 dark:text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <div>
            <span className="font-semibold">SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE:</span>{' '}
            {counts.simulated} finding(s) carry <span className="font-mono">evidence_origin: simulation</span> and are strictly separated from live target evidence.
          </div>
        </div>
      )}

      {/* Summary Strip */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric label="Unique Findings" value={allRecords.length} subtext={`${filtered.length} matching current filters`} />
        <StatMetric label="Critical Severity" value={counts.critical} tone={counts.critical > 0 ? 'danger' : 'neutral'} />
        <StatMetric label="High Severity" value={counts.high} tone={counts.high > 0 ? 'danger' : 'neutral'} />
        <StatMetric label="Medium Severity" value={counts.medium} tone={counts.medium > 0 ? 'warning' : 'neutral'} />
      </div>

      {/* Filter Bar */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-6">
          <SearchInput
            value={query}
            onChange={(v) => {
              setQuery(v);
              setPage(1);
            }}
            placeholder="Search ID, title, module, target..."
            ariaLabel="Search findings"
            className="md:col-span-2"
          />
          <Select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value as Severity | 'All');
              setPage(1);
            }}
          >
            <option value="All">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Informational">Informational</option>
          </Select>
          <Select
            aria-label="Filter by verification status"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(1);
            }}
          >
            {statuses.map((s) => (
              <option key={s} value={s}>
                {s === 'All' ? 'All Statuses' : s}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Filter by category"
            value={categoryFilter}
            onChange={(e) => {
              setCategoryFilter(e.target.value);
              setPage(1);
            }}
          >
            {categories.map((c) => (
              <option key={c} value={c}>
                {c === 'All' ? 'All Categories' : c}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Filter by target or origin"
            value={targetFilter}
            onChange={(e) => {
              setTargetFilter(e.target.value);
              setPage(1);
            }}
          >
            {targets.map((t) => (
              <option key={t} value={t}>
                {t === 'All' ? 'All Targets' : t}
              </option>
            ))}
          </Select>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 text-xs dark:border-slate-800">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-slate-500 dark:text-slate-400">Evidence Origin:</span>
              {(['All', 'live_target', 'simulation', 'offline_import'] as const).map((origin) => (
                <button
                  key={origin}
                  type="button"
                  onClick={() => {
                    setOriginFilter(origin);
                    setPage(1);
                  }}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                    originFilter === origin
                      ? 'bg-blue-600 text-white'
                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700'
                  }`}
                >
                  {origin === 'All' ? 'All Origins' : origin}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-1.5">
              <label htmlFor="findings-triage-filter" className="text-slate-500 dark:text-slate-400">
                Triage:
              </label>
              <Select
                id="findings-triage-filter"
                aria-label="Filter by triage status"
                value={triageFilter}
                onChange={(e) => {
                  setTriageFilter(e.target.value as TriageStatus | 'All');
                  setPage(1);
                }}
              >
                <option value="All">All Triage States</option>
                <option value="open">Open</option>
                <option value="in_review">In Review</option>
                <option value="remediated">Remediated</option>
                <option value="accepted_risk">Accepted Risk</option>
                <option value="false_positive">False Positive</option>
              </Select>
            </div>
          </div>
          {hasFilters && (
            <Button
              variant="ghost"
              size="sm"
              icon={<FilterX className="h-3.5 w-3.5" />}
              onClick={resetFilters}
            >
              Reset Filters
            </Button>
          )}
        </div>
      </div>

      {/* Findings Table */}
      {pagedRecords.length === 0 ? (
        <EmptyState
          title="No findings match the current filters"
          description="Adjust your search criteria or run a new authorized assessment to collect evidence-linked findings."
          action={
            hasFilters ? (
              <Button variant="secondary" size="sm" onClick={resetFilters}>
                Clear Filters
              </Button>
            ) : (
              <Button variant="primary" size="sm" onClick={() => onNavigate('assessments')}>
                Run Assessment
              </Button>
            )
          }
        />
      ) : (
        <DataTableContainer>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
              <tr>
                <th className="px-3 py-3 font-medium">Severity</th>
                <th className="px-3 py-3 font-medium">Finding &amp; ID</th>
                <th className="px-3 py-3 font-medium">Affected Target</th>
                <th className="px-3 py-3 font-medium">Scanner / Module</th>
                <th className="px-3 py-3 font-medium">Status</th>
                <th className="px-3 py-3 font-medium">Triage</th>
                <th className="px-3 py-3 font-medium">Origin</th>
                <th className="px-3 py-3 font-medium">Last Observed</th>
                <th className="px-3 py-3 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {pagedRecords.map((rec) => {
                const persistedTriage = triageMap[rec.key];
                const triageState: TriageStatus = persistedTriage?.triageStatus ?? 'open';
                const triageMeta = TRIAGE_LABELS[triageState];
                return (
                <tr
                  key={rec.key}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/40"
                >
                  <td className="whitespace-nowrap px-3 py-3">
                    <SeverityLabel severity={rec.finding.severity} />
                  </td>
                  <td className="max-w-[260px] px-3 py-3">
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      {rec.finding.title}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {rec.finding.id} · {rec.finding.category}
                    </div>
                  </td>
                  <td
                    title={rec.assessmentTarget}
                    className="max-w-[155px] truncate px-3 py-3 font-mono text-slate-700 dark:text-slate-300"
                  >
                    {rec.assessmentTarget}
                  </td>
                  <td
                    title={rec.finding.scanner_name}
                    className="max-w-[155px] truncate px-3 py-3 font-mono text-slate-600 dark:text-slate-300"
                  >
                    {rec.finding.scanner_name}
                  </td>
                  <td className="whitespace-nowrap px-3 py-3">
                    <StatusIndicator
                      label={rec.finding.status}
                      tone={rec.finding.status === 'Confirmed' ? 'danger' : 'warning'}
                    />
                  </td>
                  <td className="whitespace-nowrap px-3 py-3">
                    <span className={`text-xs ${triageMeta.className}`}>
                      {triageMeta.label}
                    </span>
                    {persistedTriage?.assignee && (
                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {persistedTriage.assignee}
                      </div>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-3 py-3">
                    {rec.evidenceOrigin === 'simulation' ? (
                      <Badge tone="warning">simulation</Badge>
                    ) : (
                      <span className="font-mono text-slate-500 dark:text-slate-400">
                        {rec.evidenceOrigin}
                      </span>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-3 py-3 font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                    {new Date(rec.lastObserved).toLocaleDateString()}
                  </td>
                  <td className="whitespace-nowrap px-3 py-3 text-right">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => setSelectedRecord(rec)}
                      data-testid={`inspect-finding-${rec.finding.id}`}
                    >
                      Details
                    </Button>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
          <Pagination
            page={safePage}
            totalPages={totalPages}
            totalItems={filtered.length}
            pageSize={PAGE_SIZE}
            onPageChange={setPage}
          />
        </DataTableContainer>
      )}

      {/* Finding Inspection Drawer */}
      <Drawer
        open={selectedRecord !== null}
        onClose={() => setSelectedRecord(null)}
        title={selectedRecord?.finding.title || 'Finding Details'}
        subtitle={
          selectedRecord
            ? `${selectedRecord.finding.id} · ${selectedRecord.finding.category} · ${selectedRecord.finding.scanner_name}`
            : undefined
        }
      >
        {selectedRecord && (
          <div className="space-y-5 text-sm">
            {selectedRecord.evidenceOrigin === 'simulation' && (
              <div
                role="alert"
                className="rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200"
              >
                <strong>SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE</strong> (
                <span className="font-mono">evidence_origin: simulation</span>)
              </div>
            )}

            <div className="grid grid-cols-2 gap-3 rounded-lg border border-slate-200 p-4 text-xs dark:border-slate-800 sm:grid-cols-3">
              <div>
                <div className="text-slate-500 dark:text-slate-400">Severity</div>
                <div className="mt-1">
                  <SeverityLabel severity={selectedRecord.finding.severity} />
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Verification Status</div>
                <div className="mt-1 font-medium text-slate-900 dark:text-slate-100">
                  {selectedRecord.finding.status}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Confidence</div>
                <div className="mt-1 font-medium text-slate-900 dark:text-slate-100">
                  {selectedRecord.finding.confidence}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">CVSS Score</div>
                <div className="mt-1 font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                  {selectedRecord.finding.cvss_score !== null
                    ? selectedRecord.finding.cvss_score
                    : 'Not scored'}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">First Detected</div>
                <div className="mt-1 font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                  {new Date(selectedRecord.firstDetected).toLocaleString()}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Last Observed</div>
                <div className="mt-1 font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                  {new Date(selectedRecord.lastObserved).toLocaleString()}
                </div>
              </div>
            </div>

            {/* Persistent Triage & Remediation Workflow */}
            <div
              className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-[#0D1424]"
              data-testid="finding-triage-panel"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Triage &amp; Remediation Workflow
                </h3>
                {triageMap[selectedRecord.key] && (
                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    Updated by {triageMap[selectedRecord.key].updatedBy} ·{' '}
                    {new Date(triageMap[selectedRecord.key].updatedAt).toLocaleString()}
                  </span>
                )}
              </div>

              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="drawer-triage-status"
                    className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                  >
                    Triage Status
                  </label>
                  <Select
                    id="drawer-triage-status"
                    value={draftTriageStatus}
                    disabled={!canUpdateTriage || savingTriage}
                    onChange={(e) => setDraftTriageStatus(e.target.value as TriageStatus)}
                    className="mt-1 w-full"
                  >
                    <option value="open">Open</option>
                    <option value="in_review">In Review</option>
                    <option value="remediated">Remediated</option>
                    <option value="accepted_risk">Accepted Risk</option>
                    <option value="false_positive">False Positive</option>
                  </Select>
                </div>
                <div>
                  <label
                    htmlFor="drawer-triage-assignee"
                    className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                  >
                    Assigned Owner
                  </label>
                  <input
                    id="drawer-triage-assignee"
                    type="text"
                    value={draftAssignee}
                    disabled={!canUpdateTriage || savingTriage}
                    onChange={(e) => setDraftAssignee(e.target.value)}
                    placeholder="e.g. secops-team or engineer username"
                    maxLength={120}
                    className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none disabled:opacity-60 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-100"
                  />
                </div>
              </div>

              <div className="mt-3">
                <label
                  htmlFor="drawer-triage-notes"
                  className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                >
                  Remediation Notes / Ticket Reference (Secrets Automatically Redacted)
                </label>
                <textarea
                  id="drawer-triage-notes"
                  rows={2}
                  value={draftNotes}
                  disabled={!canUpdateTriage || savingTriage}
                  onChange={(e) => setDraftNotes(e.target.value)}
                  placeholder="Record verification rationale, compensating controls, or issue tracker reference..."
                  maxLength={2000}
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none disabled:opacity-60 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-100"
                />
              </div>

              <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                {canUpdateTriage ? (
                  <Button
                    variant="primary"
                    size="sm"
                    data-testid="save-finding-triage-btn"
                    disabled={savingTriage}
                    icon={<Save className="h-3.5 w-3.5" />}
                    onClick={() => void handleSaveTriage()}
                  >
                    {savingTriage ? 'Saving...' : 'Save Triage State'}
                  </Button>
                ) : (
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    Read-only view (requires <span className="font-mono">findings.update</span> permission to modify).
                  </span>
                )}
                {triageFeedback && (
                  <span
                    role={triageFeedback.tone === 'error' ? 'alert' : 'status'}
                    className={`text-xs ${
                      triageFeedback.tone === 'error'
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-emerald-600 dark:text-emerald-400'
                    }`}
                  >
                    {triageFeedback.message}
                  </span>
                )}
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Executive Summary &amp; Technical Description
              </h3>
              <p className="mt-1.5 leading-relaxed text-slate-700 dark:text-slate-300">
                {selectedRecord.finding.summary}
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Business Impact
              </h3>
              <p className="mt-1.5 leading-relaxed text-slate-700 dark:text-slate-300">
                {selectedRecord.finding.business_impact}
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Remediation Guidance
              </h3>
              <p className="mt-1.5 leading-relaxed text-slate-700 dark:text-slate-300">
                {selectedRecord.finding.remediation}
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Redacted Evidence &amp; Provenance
              </h3>
              <div className="mt-1.5 space-y-2">
                {selectedRecord.finding.evidence_references &&
                  selectedRecord.finding.evidence_references.length > 0 && (
                    <div className="font-mono text-xs text-slate-600 dark:text-slate-400">
                      Evidence IDs: {selectedRecord.finding.evidence_references.join(', ')}
                    </div>
                  )}
                {selectedRecord.finding.redacted_evidence_excerpt && (
                  <pre className="overflow-x-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-800 dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-200">
                    {selectedRecord.finding.redacted_evidence_excerpt}
                  </pre>
                )}
                <pre className="max-h-60 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-800 dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-200">
                  {JSON.stringify(selectedRecord.finding.evidence ?? {}, null, 2)}
                </pre>
              </div>
            </div>

            {selectedRecord.finding.limitations && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600 dark:border-slate-800 dark:bg-[#111827] dark:text-slate-400">
                <strong className="text-slate-800 dark:text-slate-200">Assessment Limitations:</strong>{' '}
                {selectedRecord.finding.limitations}
              </div>
            )}

            {selectedRecord.finding.references && selectedRecord.finding.references.length > 0 && (
              <div>
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Standards &amp; References
                </h3>
                <ul className="mt-1.5 space-y-1 text-xs text-slate-600 dark:text-slate-400">
                  {selectedRecord.finding.references.map((ref) => (
                    <li key={ref} className="break-all font-mono">
                      {ref}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                <span>
                  Observed in {selectedRecord.occurrences} assessment run(s) · Target:{' '}
                  <span className="font-mono">{selectedRecord.assessmentTarget}</span>
                </span>
                {scanHistory.some((h) => h.id === selectedRecord.assessmentId) && (
                  <Button
                    variant="secondary"
                    size="sm"
                    icon={<ExternalLink className="h-3.5 w-3.5" />}
                    onClick={() => {
                      const id = selectedRecord.assessmentId;
                      setSelectedRecord(null);
                      onOpenReportByHistoryId(id);
                    }}
                  >
                    Open Source Report
                  </Button>
                )}
              </div>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
