import { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Clock,
  ExternalLink,
  GitCompareArrows,
  RotateCcw,
  Search,
  Trash2,
  AlertTriangle,
} from 'lucide-react';
import type { Finding, ScanHistoryEntry, Severity } from '../types/sovaeye';
import { compareScanEntries } from '../utils/assessmentUtils';

interface HistoryViewProps {
  history: ScanHistoryEntry[];
  activeHistoryId: string | null;
  onViewReport: (entry: ScanHistoryEntry) => void;
  onOpenComparison: (baselineId: string, currentId: string) => void;
  onDeleteEntry: (id: string) => void;
  onResetBaselines: () => void;
}

const SEVERITY_TEXT: Record<Severity, string> = {
  Critical: 'text-red-700 font-semibold dark:text-red-400',
  High: 'text-red-600 font-semibold dark:text-red-400',
  Medium: 'text-amber-700 font-semibold dark:text-amber-400',
  Low: 'text-blue-700 font-semibold dark:text-blue-400',
  Informational: 'text-slate-600 font-medium dark:text-slate-400',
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

function formatRunOptionLabel(entry: ScanHistoryEntry): string {
  const host = (() => {
    try {
      return new URL(entry.report.assessment_scope.target_url).hostname;
    } catch {
      return entry.report.assessment_scope.target_url;
    }
  })();
  return `${formatRunTimestamp(entry.recordedAt)} · ${host} (${entry.trigger}, ${entry.report.findings.length} findings)`;
}

function DiffFindingList({
  title,
  emptyLabel,
  findings,
  accentClass,
}: {
  title: string;
  emptyLabel: string;
  findings: Finding[];
  accentClass: string;
}) {
  return (
    <div>
      <div className="flex items-center justify-between">
        <h3 className={`text-xs font-semibold uppercase tracking-wider ${accentClass}`}>
          {title}
        </h3>
        <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
          {findings.length}
        </span>
      </div>
      {findings.length === 0 ? (
        <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{emptyLabel}</p>
      ) : (
        <ul className="mt-2 divide-y divide-slate-100 border-t border-slate-100 dark:border-slate-800/70 dark:divide-slate-800/70">
          {findings.map((item) => (
            <li
              key={`${item.id}-${item.affected_url}`}
              className="flex flex-col justify-between gap-1 py-2 text-xs sm:flex-row sm:items-center"
            >
              <div className="min-w-0">
                <span className="font-mono text-slate-500 dark:text-slate-400">{item.id}</span>
                <span className="mx-1.5 text-slate-300">·</span>
                <span className="font-medium text-slate-900 dark:text-slate-100">{item.title}</span>
                <span className="block truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  {item.affected_url}
                </span>
              </div>
              <span className={`shrink-0 ${SEVERITY_TEXT[item.severity]}`}>
                {item.severity}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function HistoryView({
  history,
  activeHistoryId,
  onViewReport,
  onOpenComparison,
  onDeleteEntry,
  onResetBaselines,
}: HistoryViewProps) {
  const [targetFilter, setTargetFilter] = useState<string>('All');
  const [searchQuery, setSearchQuery] = useState<string>('');

  const [baselineId, setBaselineId] = useState<string>(
    history.length >= 2 ? history[history.length - 1].id : history[0]?.id ?? ''
  );
  const [currentId, setCurrentId] = useState<string>(history[0]?.id ?? '');

  // Keep selected comparison IDs valid if history changes (new run added or entry deleted)
  useEffect(() => {
    if (history.length === 0) {
      setBaselineId('');
      setCurrentId('');
      return;
    }
    const ids = new Set(history.map((h) => h.id));
    if (!ids.has(currentId)) {
      setCurrentId(history[0].id);
    }
    if (!ids.has(baselineId)) {
      setBaselineId(history.length >= 2 ? history[history.length - 1].id : history[0].id);
    }
  }, [history, baselineId, currentId]);

  const uniqueTargets = useMemo(
    () =>
      Array.from(
        new Set(history.map((entry) => entry.report.assessment_scope.target_url))
      ).sort(),
    [history]
  );

  const filteredHistory = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return history.filter((entry) => {
      if (
        targetFilter !== 'All' &&
        entry.report.assessment_scope.target_url !== targetFilter
      ) {
        return false;
      }
      if (!q) return true;
      return (
        entry.report.assessment_scope.target_url.toLowerCase().includes(q) ||
        entry.trigger.toLowerCase().includes(q) ||
        entry.report.assessment_scope.scan_profile.toLowerCase().includes(q) ||
        entry.id.toLowerCase().includes(q)
      );
    });
  }, [history, targetFilter, searchQuery]);

  const baselineEntry = history.find((h) => h.id === baselineId) ?? null;
  const currentEntry = history.find((h) => h.id === currentId) ?? null;

  const comparison = useMemo(() => {
    if (!baselineEntry || !currentEntry) return null;
    return compareScanEntries(baselineEntry, currentEntry);
  }, [baselineEntry, currentEntry]);

  const latestEntry = history[0] ?? null;
  const latestCriticalHigh = latestEntry
    ? (latestEntry.report.scan_statistics.severity_counts.Critical ?? 0) +
      (latestEntry.report.scan_statistics.severity_counts.High ?? 0)
    : 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 border-b border-slate-200 pb-5 md:flex-row md:items-end dark:border-slate-800">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Assessment History &amp; Comparison
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Inspect previous authorized scan snapshots, reopen full findings reports, and diff posture changes across runs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 self-start md:self-auto">
          {history.length >= 2 && (
            <button
              type="button"
              onClick={() => onOpenComparison(baselineId, currentId)}
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              <GitCompareArrows className="h-3.5 w-3.5" />
              <span>Side-by-Side Diff</span>
            </button>
          )}
          <button
            type="button"
            onClick={onResetBaselines}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Restore Baseline Samples</span>
          </button>
        </div>
      </div>

      {/* Unboxed Summary Strip */}
      <div className="grid grid-cols-2 gap-6 border-b border-slate-200 pb-5 sm:grid-cols-4 dark:border-slate-800">
        <div>
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Total Recorded Runs</span>
          <p
            className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100"
            data-testid="history-total-runs"
          >
            {history.length}
          </p>
        </div>
        <div>
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Targets Tracked</span>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {uniqueTargets.length}
          </p>
        </div>
        <div>
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Latest Critical + High</span>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-red-600 dark:text-red-400">
            {latestCriticalHigh}
          </p>
        </div>
        <div>
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Latest Total Findings</span>
          <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {latestEntry ? latestEntry.report.findings.length : 0}
          </p>
        </div>
      </div>

      {/* Side-by-Side Assessment Comparison Panel */}
      <section className="rounded-lg border border-slate-200 bg-white p-6 dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-col justify-between gap-3 border-b border-slate-100 pb-4 md:flex-row md:items-center dark:border-slate-800/70">
          <div className="flex items-center gap-2">
            <GitCompareArrows className="h-4 w-4 text-slate-700 dark:text-slate-300" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Compare Assessments Over Time
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Select a baseline snapshot and a target comparison run to verify remediated or newly surfaced issues.
              </p>
            </div>
          </div>
        </div>

        {history.length < 2 ? (
          <p className="mt-4 text-sm text-slate-500 dark:text-slate-400">
            At least two recorded assessments are required to compute a posture diff. Run another scan from the Workbench to compare results.
          </p>
        ) : (
          <div className="mt-4 space-y-5">
            <div className="grid grid-cols-1 items-end gap-3 md:grid-cols-[1fr_auto_1fr]">
              <div>
                <label
                  htmlFor="baseline-run-select"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
                >
                  Baseline Assessment
                </label>
                <select
                  id="baseline-run-select"
                  value={baselineId}
                  onChange={(e) => setBaselineId(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-200"
                >
                  {history.map((entry) => (
                    <option key={entry.id} value={entry.id}>
                      {formatRunOptionLabel(entry)}
                    </option>
                  ))}
                </select>
              </div>

              <div className="hidden pb-2 text-slate-400 md:block" aria-hidden="true">
                <ArrowRight className="h-4 w-4" />
              </div>

              <div>
                <label
                  htmlFor="comparison-run-select"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
                >
                  Comparison Assessment
                </label>
                <select
                  id="comparison-run-select"
                  value={currentId}
                  onChange={(e) => setCurrentId(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-200"
                >
                  {history.map((entry) => (
                    <option key={entry.id} value={entry.id}>
                      {formatRunOptionLabel(entry)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {comparison && (
              <>
                <div className="grid grid-cols-2 gap-4 border-y border-slate-100 py-4 sm:grid-cols-5 dark:border-slate-800/70">
                  <div>
                    <span className="text-xs text-slate-500 dark:text-slate-400">Critical + High Delta</span>
                    <p
                      className={`mt-0.5 font-mono text-lg font-bold tabular-nums ${
                        comparison.deltaCriticalHigh < 0
                          ? 'text-emerald-700'
                          : comparison.deltaCriticalHigh > 0
                            ? 'text-red-600 dark:text-red-400' : 'text-slate-700 dark:text-slate-300'
                      }`}
                    >
                      {comparison.deltaCriticalHigh > 0
                        ? `+${comparison.deltaCriticalHigh}`
                        : comparison.deltaCriticalHigh}
                    </p>
                  </div>
                  <div>
                    <span className="text-xs text-slate-500 dark:text-slate-400">Total Findings Delta</span>
                    <p
                      className={`mt-0.5 font-mono text-lg font-bold tabular-nums ${
                        comparison.deltaTotal < 0
                          ? 'text-emerald-700'
                          : comparison.deltaTotal > 0
                            ? 'text-amber-700 dark:text-amber-400' : 'text-slate-700 dark:text-slate-300'
                      }`}
                    >
                      {comparison.deltaTotal > 0
                        ? `+${comparison.deltaTotal}`
                        : comparison.deltaTotal}
                    </p>
                  </div>
                  <div>
                    <span className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400">
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
                      <span>Resolved</span>
                    </span>
                    <p
                      className="mt-0.5 font-mono text-lg font-bold tabular-nums text-emerald-700 dark:text-emerald-400"
                      data-testid="diff-resolved-count"
                    >
                      {comparison.resolvedFindings.length}
                    </p>
                  </div>
                  <div>
                    <span className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400">
                      <AlertTriangle className="h-3.5 w-3.5 text-red-600 dark:text-red-400" />
                      <span>Newly Detected</span>
                    </span>
                    <p
                      className="mt-0.5 font-mono text-lg font-bold tabular-nums text-red-600 dark:text-red-400"
                      data-testid="diff-new-count"
                    >
                      {comparison.newFindings.length}
                    </p>
                  </div>
                  <div>
                    <span className="text-xs text-slate-500 dark:text-slate-400">Persistent</span>
                    <p className="mt-0.5 font-mono text-lg font-bold tabular-nums text-slate-700 dark:text-slate-300">
                      {comparison.persistentFindings.length}
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                  <DiffFindingList
                    title="Resolved Since Baseline"
                    emptyLabel="No findings were resolved between the selected runs."
                    findings={comparison.resolvedFindings}
                    accentClass="text-emerald-700"
                  />
                  <DiffFindingList
                    title="Newly Detected Findings"
                    emptyLabel="No new findings appeared in the comparison run."
                    findings={comparison.newFindings}
                    accentClass="text-red-700"
                  />
                </div>
              </>
            )}
          </div>
        )}
      </section>

      {/* Recorded Scan Runs Table */}
      <section className="rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-6 py-4 md:flex-row md:items-center md:justify-between dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Previous Scan Results
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Click View Report on any historical entry to load its full findings, evidence, and export tools.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search runs..."
                aria-label="Search scan history"
                className="w-44 rounded-md border border-slate-300 bg-white py-1.5 pl-8 pr-2.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
              />
            </div>

            <select
              aria-label="Filter history by target"
              value={targetFilter}
              onChange={(e) => setTargetFilter(e.target.value)}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-300"
            >
              <option value="All">All Targets</option>
              {uniqueTargets.map((target) => (
                <option key={target} value={target}>
                  {target}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[820px] border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400">
                <th className="px-6 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Target URL</th>
                <th className="px-4 py-2.5">Profile · Trigger</th>
                <th className="px-4 py-2.5">Severity Counts (C / H / M / L / I)</th>
                <th className="px-4 py-2.5 text-right">Duration</th>
                <th className="px-6 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {filteredHistory.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="px-6 py-10 text-center text-sm text-slate-500 dark:text-slate-400"
                  >
                    No recorded assessments match the current filter.
                  </td>
                </tr>
              ) : (
                filteredHistory.map((entry) => {
                  const counts = entry.report.scan_statistics.severity_counts;
                  const isActive = activeHistoryId === entry.id;
                  return (
                    <tr
                      key={entry.id}
                      className={`transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/60 ${
                        isActive ? 'bg-slate-50/80 dark:bg-slate-800/60' : ''
                      }`}
                    >
                      <td className="whitespace-nowrap px-6 py-3 text-xs text-slate-700 dark:text-slate-300">
                        <span className="inline-flex items-center gap-1.5 font-mono tabular-nums">
                          <Clock className="h-3.5 w-3.5 text-slate-400" />
                          <span>{formatRunTimestamp(entry.recordedAt)}</span>
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span className="block max-w-[260px] truncate font-mono text-xs font-medium text-slate-900 dark:text-slate-100">
                          {entry.report.assessment_scope.target_url}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-600 dark:text-slate-400">
                        <span className="capitalize">
                          {entry.report.assessment_scope.scan_profile}
                        </span>
                        <span className="mx-1.5 text-slate-300">·</span>
                        <span className="font-medium text-slate-800 dark:text-slate-200">
                          {entry.trigger}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-xs tabular-nums">
                        <span className="text-red-700 font-semibold dark:text-red-400">
                          {counts.Critical}C
                        </span>
                        <span className="mx-1 text-slate-300">/</span>
                        <span className="text-red-600 font-semibold dark:text-red-400">
                          {counts.High}H
                        </span>
                        <span className="mx-1 text-slate-300">/</span>
                        <span className="text-amber-700 font-semibold dark:text-amber-400">
                          {counts.Medium}M
                        </span>
                        <span className="mx-1 text-slate-300">/</span>
                        <span className="text-blue-700 font-semibold dark:text-blue-400">
                          {counts.Low}L
                        </span>
                        <span className="mx-1 text-slate-300">/</span>
                        <span className="text-slate-500 dark:text-slate-400">
                          {counts.Informational}I
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs tabular-nums text-slate-600 dark:text-slate-400">
                        {entry.report.scan_statistics.duration_seconds}s
                      </td>
                      <td className="whitespace-nowrap px-6 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => setBaselineId(entry.id)}
                            aria-label={`Set ${formatRunTimestamp(entry.recordedAt)} as baseline`}
                            className={`rounded-md border px-2 py-1 text-xs font-medium transition-colors ${
                              baselineId === entry.id
                                ? 'border-slate-900 bg-slate-900 text-white dark:bg-blue-600 dark:border-blue-500' : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300'
                            }`}
                          >
                            Baseline
                          </button>
                          <button
                            type="button"
                            onClick={() => onViewReport(entry)}
                            aria-label={`View full report for ${entry.report.assessment_scope.target_url} on ${formatRunTimestamp(entry.recordedAt)}`}
                            className="inline-flex items-center gap-1 rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
                          >
                            <span>View Report</span>
                            <ExternalLink className="h-3 w-3" />
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteEntry(entry.id)}
                            aria-label={`Delete scan ${entry.id}`}
                            className="rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-red-600 dark:hover:bg-slate-800"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
