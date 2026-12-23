import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  ExternalLink,
  GitCompareArrows,
  Search,
} from 'lucide-react';
import type { DiffRowStatus, ScanHistoryEntry, Severity } from '../types/sovaeye';
import { buildSideBySideDiffRows, compareScanEntries } from '../utils/assessmentUtils';

interface ComparisonViewProps {
  history: ScanHistoryEntry[];
  initialBaselineId?: string | null;
  initialCurrentId?: string | null;
  onViewReport: (entry: ScanHistoryEntry) => void;
}

const SEVERITY_TEXT: Record<Severity, string> = {
  Critical: 'text-red-700 font-semibold dark:text-red-400',
  High: 'text-red-600 font-semibold dark:text-red-400',
  Medium: 'text-amber-700 font-semibold dark:text-amber-400',
  Low: 'text-blue-700 font-semibold dark:text-blue-400',
  Informational: 'text-slate-600 font-medium dark:text-slate-400',
};

const STATUS_LABEL: Record<DiffRowStatus, { text: string; className: string }> = {
  new: { text: 'New in Scan B', className: 'text-red-700 font-semibold dark:text-red-400' },
  resolved: { text: 'Resolved in Scan B', className: 'text-emerald-700 font-semibold dark:text-emerald-400' },
  persistent: { text: 'Unchanged', className: 'text-slate-500 font-medium dark:text-slate-400' },
};

function formatRunTimestamp(iso: string): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toLocaleString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

function formatOptionLabel(entry: ScanHistoryEntry): string {
  const host = (() => {
    try {
      return new URL(entry.report.assessment_scope.target_url).hostname;
    } catch {
      return entry.report.assessment_scope.target_url;
    }
  })();
  return `${formatRunTimestamp(entry.recordedAt)} · ${host} (${entry.trigger}, ${entry.report.findings.length} findings)`;
}

export function ComparisonView({
  history,
  initialBaselineId,
  initialCurrentId,
  onViewReport,
}: ComparisonViewProps) {
  const defaultBaseline =
    initialBaselineId && history.some((h) => h.id === initialBaselineId)
      ? initialBaselineId
      : history.length >= 2
        ? history[history.length - 1].id
        : history[0]?.id ?? '';

  const defaultCurrent =
    initialCurrentId && history.some((h) => h.id === initialCurrentId)
      ? initialCurrentId
      : history[0]?.id ?? '';

  const [scanAId, setScanAId] = useState<string>(defaultBaseline);
  const [scanBId, setScanBId] = useState<string>(defaultCurrent);
  const [statusFilter, setStatusFilter] = useState<DiffRowStatus | 'all'>('all');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'All'>('All');
  const [query, setQuery] = useState<string>('');

  useEffect(() => {
    if (initialBaselineId && history.some((h) => h.id === initialBaselineId)) {
      setScanAId(initialBaselineId);
    }
    if (initialCurrentId && history.some((h) => h.id === initialCurrentId)) {
      setScanBId(initialCurrentId);
    }
  }, [initialBaselineId, initialCurrentId, history]);

  useEffect(() => {
    if (history.length === 0) {
      setScanAId('');
      setScanBId('');
      return;
    }
    const ids = new Set(history.map((h) => h.id));
    if (!ids.has(scanBId)) setScanBId(history[0].id);
    if (!ids.has(scanAId)) {
      setScanAId(history.length >= 2 ? history[history.length - 1].id : history[0].id);
    }
  }, [history, scanAId, scanBId]);

  const scanA = history.find((h) => h.id === scanAId) ?? null;
  const scanB = history.find((h) => h.id === scanBId) ?? null;
  const sameRunSelected = Boolean(scanA && scanB && scanA.id === scanB.id);

  const summary = useMemo(() => {
    if (!scanA || !scanB) return null;
    return compareScanEntries(scanA, scanB);
  }, [scanA, scanB]);

  const diffRows = useMemo(() => {
    if (!scanA || !scanB) return [];
    const all = buildSideBySideDiffRows(scanA, scanB);
    const q = query.trim().toLowerCase();
    return all.filter((row) => {
      if (statusFilter !== 'all' && row.status !== statusFilter) return false;
      if (severityFilter !== 'All' && row.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        row.findingId.toLowerCase().includes(q) ||
        row.title.toLowerCase().includes(q) ||
        row.category.toLowerCase().includes(q) ||
        row.affectedUrl.toLowerCase().includes(q)
      );
    });
  }, [scanA, scanB, statusFilter, severityFilter, query]);

  const handleSwap = () => {
    setScanAId(scanBId);
    setScanBId(scanAId);
  };

  if (history.length < 2) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white px-6 py-16 text-center dark:bg-[#111827] dark:border-slate-800">
        <GitCompareArrows className="mx-auto h-10 w-10 text-slate-300" />
        <h1 className="mt-4 text-lg font-semibold text-slate-900 dark:text-slate-100">
          At least two scan entries are required for comparison
        </h1>
        <p className="mx-auto mt-1.5 max-w-md text-sm text-slate-600 dark:text-slate-400">
          Run two authorized assessments from the Workbench to compare findings side-by-side across snapshots.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 border-b border-slate-200 pb-5 md:flex-row md:items-end dark:border-slate-800">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Side-by-Side Assessment Comparison
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Select two scan snapshots from history to inspect resolved, newly detected, and persistent findings side-by-side.
          </p>
        </div>

        <button
          type="button"
          onClick={handleSwap}
          className="inline-flex items-center gap-1.5 self-start rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 md:self-auto dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
        >
          <ArrowLeftRight className="h-3.5 w-3.5" />
          <span>Swap Scan A / Scan B</span>
        </button>
      </div>

      {/* Scan Selector Panel */}
      <section className="rounded-lg border border-slate-200 bg-white p-6 dark:bg-[#111827] dark:border-slate-800">
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div>
            <div className="flex items-center justify-between">
              <label
                htmlFor="compare-scan-a"
                className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400"
              >
                Scan A (Baseline)
              </label>
              {scanA && (
                <button
                  type="button"
                  onClick={() => onViewReport(scanA)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-950 dark:text-slate-300"
                >
                  <span>Open Report</span>
                  <ExternalLink className="h-3 w-3" />
                </button>
              )}
            </div>
            <select
              id="compare-scan-a"
              value={scanAId}
              onChange={(e) => setScanAId(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
            >
              {history.map((entry) => (
                <option key={entry.id} value={entry.id}>
                  {formatOptionLabel(entry)}
                </option>
              ))}
            </select>
            {scanA && (
              <p className="mt-2 font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                {scanA.report.assessment_scope.target_url} ·{' '}
                <span className="text-red-700 font-semibold dark:text-red-400">
                  {scanA.report.scan_statistics.severity_counts.Critical}C
                </span>{' '}
                /{' '}
                <span className="text-red-600 font-semibold dark:text-red-400">
                  {scanA.report.scan_statistics.severity_counts.High}H
                </span>{' '}
                /{' '}
                <span className="text-amber-700 font-semibold dark:text-amber-400">
                  {scanA.report.scan_statistics.severity_counts.Medium}M
                </span>{' '}
                /{' '}
                <span className="text-blue-700 font-semibold dark:text-blue-400">
                  {scanA.report.scan_statistics.severity_counts.Low}L
                </span>{' '}
                / {scanA.report.scan_statistics.severity_counts.Informational}I
              </p>
            )}
          </div>

          <div>
            <div className="flex items-center justify-between">
              <label
                htmlFor="compare-scan-b"
                className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400"
              >
                Scan B (Comparison Target)
              </label>
              {scanB && (
                <button
                  type="button"
                  onClick={() => onViewReport(scanB)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-950 dark:text-slate-300"
                >
                  <span>Open Report</span>
                  <ExternalLink className="h-3 w-3" />
                </button>
              )}
            </div>
            <select
              id="compare-scan-b"
              value={scanBId}
              onChange={(e) => setScanBId(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
            >
              {history.map((entry) => (
                <option key={entry.id} value={entry.id}>
                  {formatOptionLabel(entry)}
                </option>
              ))}
            </select>
            {scanB && (
              <p className="mt-2 font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                {scanB.report.assessment_scope.target_url} ·{' '}
                <span className="text-red-700 font-semibold dark:text-red-400">
                  {scanB.report.scan_statistics.severity_counts.Critical}C
                </span>{' '}
                /{' '}
                <span className="text-red-600 font-semibold dark:text-red-400">
                  {scanB.report.scan_statistics.severity_counts.High}H
                </span>{' '}
                /{' '}
                <span className="text-amber-700 font-semibold dark:text-amber-400">
                  {scanB.report.scan_statistics.severity_counts.Medium}M
                </span>{' '}
                /{' '}
                <span className="text-blue-700 font-semibold dark:text-blue-400">
                  {scanB.report.scan_statistics.severity_counts.Low}L
                </span>{' '}
                / {scanB.report.scan_statistics.severity_counts.Informational}I
              </p>
            )}
          </div>
        </div>

        {sameRunSelected && (
          <div
            role="status"
            className="mt-4 flex items-center gap-2 rounded-md border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-800 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-300"
          >
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              Scan A and Scan B currently point to the same snapshot. Choose two different entries to inspect posture changes.
            </span>
          </div>
        )}

        {summary && (
          <div className="mt-5 grid grid-cols-2 gap-4 border-t border-slate-100 pt-4 sm:grid-cols-5 dark:border-slate-800/70">
            <div>
              <span className="block text-xs text-slate-500 dark:text-slate-400">Critical + High Delta</span>
              <p
                className={`mt-0.5 font-mono text-lg font-bold tabular-nums ${
                  summary.deltaCriticalHigh < 0
                    ? 'text-emerald-700'
                    : summary.deltaCriticalHigh > 0
                      ? 'text-red-600 dark:text-red-400' : 'text-slate-700 dark:text-slate-300'
                }`}
                data-testid="comparison-ch-delta"
              >
                {summary.deltaCriticalHigh > 0
                  ? `+${summary.deltaCriticalHigh}`
                  : summary.deltaCriticalHigh}
              </p>
            </div>
            <div>
              <span className="block text-xs text-slate-500 dark:text-slate-400">Total Findings Delta</span>
              <p
                className={`mt-0.5 font-mono text-lg font-bold tabular-nums ${
                  summary.deltaTotal < 0
                    ? 'text-emerald-700'
                    : summary.deltaTotal > 0
                      ? 'text-amber-700 dark:text-amber-400' : 'text-slate-700 dark:text-slate-300'
                }`}
              >
                {summary.deltaTotal > 0 ? `+${summary.deltaTotal}` : summary.deltaTotal}
              </p>
            </div>
            <div>
              <span className="flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
                <span>Resolved</span>
              </span>
              <p
                className="mt-0.5 font-mono text-lg font-bold tabular-nums text-emerald-700 dark:text-emerald-400"
                data-testid="comparison-resolved-count"
              >
                {summary.resolvedFindings.length}
              </p>
            </div>
            <div>
              <span className="flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400">
                <AlertTriangle className="h-3.5 w-3.5 text-red-600 dark:text-red-400" />
                <span>Newly Detected</span>
              </span>
              <p
                className="mt-0.5 font-mono text-lg font-bold tabular-nums text-red-600 dark:text-red-400"
                data-testid="comparison-new-count"
              >
                {summary.newFindings.length}
              </p>
            </div>
            <div>
              <span className="block text-xs text-slate-500 dark:text-slate-400">Persistent</span>
              <p className="mt-0.5 font-mono text-lg font-bold tabular-nums text-slate-700 dark:text-slate-300">
                {summary.persistentFindings.length}
              </p>
            </div>
          </div>
        )}
      </section>

      {/* Side-by-Side Diff Table */}
      <section className="rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-6 py-4 lg:flex-row lg:items-center lg:justify-between dark:border-slate-800">
          <div
            role="group"
            aria-label="Filter diff status"
            className="inline-flex flex-wrap rounded-md border border-slate-200 bg-slate-50 p-0.5 dark:bg-[#0D1424] dark:border-slate-800"
          >
            {(
              [
                { id: 'all', label: 'All Findings' },
                { id: 'new', label: 'New' },
                { id: 'resolved', label: 'Resolved' },
                { id: 'persistent', label: 'Persistent' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setStatusFilter(opt.id)}
                aria-pressed={statusFilter === opt.id}
                className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                  statusFilter === opt.id
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-[#111827] dark:text-slate-100' : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter diff by ID, title, endpoint..."
                aria-label="Filter comparison findings"
                className="w-56 rounded-md border border-slate-300 bg-white py-1.5 pl-8 pr-2.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
              />
            </div>

            <select
              aria-label="Filter comparison by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as Severity | 'All')}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-300"
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Informational">Informational</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto" data-testid="side-by-side-diff-grid">
          <div className="min-w-[920px]">
            {/* Column Headers */}
            <div className="grid grid-cols-[9.5rem_1fr_1fr] border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400">
              <div className="px-4 py-2.5">Diff Status</div>
              <div className="border-l border-slate-200 px-4 py-2.5 dark:border-slate-800">
                Scan A (Baseline) — {scanA ? formatRunTimestamp(scanA.recordedAt) : '—'}
              </div>
              <div className="border-l border-slate-200 px-4 py-2.5 dark:border-slate-800">
                Scan B (Comparison) — {scanB ? formatRunTimestamp(scanB.recordedAt) : '—'}
              </div>
            </div>

            <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {diffRows.length === 0 ? (
                <div className="px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
                  No findings match the current comparison filter.
                </div>
              ) : (
                diffRows.map((row) => {
                  const statusMeta = STATUS_LABEL[row.status];
                  const rowTint =
                    row.status === 'resolved'
                      ? 'bg-emerald-50/35'
                      : row.status === 'new'
                        ? 'bg-red-50/35'
                        : '';
                  return (
                    <div
                      key={row.key}
                      className={`grid grid-cols-[9.5rem_1fr_1fr] text-xs ${rowTint}`}
                    >
                      <div className="flex flex-col justify-center gap-0.5 px-4 py-3">
                        <span className={statusMeta.className}>{statusMeta.text}</span>
                        <span className={SEVERITY_TEXT[row.severity]}>{row.severity}</span>
                      </div>

                      {/* Left Cell: Scan A */}
                      <div className="border-l border-slate-200 px-4 py-3 dark:border-slate-800">
                        {row.baselineFinding ? (
                          <div>
                            <div className="flex items-baseline justify-between gap-2">
                              <span className="font-mono text-slate-500 dark:text-slate-400">
                                {row.baselineFinding.id}
                              </span>
                              <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                                CVSS{' '}
                                {row.baselineFinding.cvss_score !== null
                                  ? row.baselineFinding.cvss_score.toFixed(1)
                                  : '—'}
                              </span>
                            </div>
                            <p className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                              {row.baselineFinding.title}
                            </p>
                            <p className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                              {row.baselineFinding.category} · {row.baselineFinding.affected_url}
                            </p>
                          </div>
                        ) : (
                          <div className="flex h-full items-center font-mono text-slate-400">
                            — Not detected in Scan A
                          </div>
                        )}
                      </div>

                      {/* Right Cell: Scan B */}
                      <div className="border-l border-slate-200 px-4 py-3 dark:border-slate-800">
                        {row.currentFinding ? (
                          <div>
                            <div className="flex items-baseline justify-between gap-2">
                              <span className="font-mono text-slate-500 dark:text-slate-400">
                                {row.currentFinding.id}
                              </span>
                              <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                                CVSS{' '}
                                {row.currentFinding.cvss_score !== null
                                  ? row.currentFinding.cvss_score.toFixed(1)
                                  : '—'}
                              </span>
                            </div>
                            <p className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                              {row.currentFinding.title}
                            </p>
                            <p className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                              {row.currentFinding.category} · {row.currentFinding.affected_url}
                            </p>
                          </div>
                        ) : (
                          <div className="flex h-full items-center font-mono text-emerald-700 dark:text-emerald-400">
                            ✓ Remediated / Absent in Scan B
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
