import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  FileCode2,
  FileJson,
  FileSpreadsheet,
  FileText,
  Search,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type {
  FindingResultStatus,
  ScanHistoryEntry,
  ScanReport,
  Severity,
} from '../types/sovaeye';
import { filterAndSortFindings } from '../utils/assessmentUtils';
import { FindingsTrendChart } from './FindingsTrendChart';
import { PageHeader } from './ui';

export type ExportableReportFormat = 'html' | 'pdf' | 'json' | 'sarif' | 'csv' | 'md';

interface ReportsViewProps {
  report: ScanReport | null;
  scanHistory: ScanHistoryEntry[];
  onLoadHistoryEntry: (entry: ScanHistoryEntry) => void;
  onRunSandboxQuick: () => void;
  onExportReport: (format: ExportableReportFormat) => void;
  exportingFormat: string | null;
  exportFeedback?: { tone: 'success' | 'error'; message: string } | null;
  onRequestAiAnalysis: () => void;
  isAnalyzingAi: boolean;
  aiSummaryResult: {
    provider: string;
    model: string;
    executive_summary: string;
    priority_actions: string[];
  } | null;
  aiError: string | null;
}

const SEVERITY_STYLES: Record<Severity, string> = {
  Critical: 'text-red-700 font-semibold dark:text-red-400',
  High: 'text-red-600 font-semibold dark:text-red-400',
  Medium: 'text-amber-700 font-semibold dark:text-amber-400',
  Low: 'text-blue-700 font-semibold dark:text-blue-400',
  Informational: 'text-slate-600 font-medium dark:text-slate-400',
};

const RESULT_STATUS_LABELS: Record<
  FindingResultStatus,
  { label: string; className: string }
> = {
  fail: { label: 'Fail', className: 'text-red-700 font-semibold dark:text-red-400' },
  warning: { label: 'Warning', className: 'text-amber-700 font-semibold dark:text-amber-400' },
  insufficient_evidence: {
    label: 'Insufficient Evidence',
    className: 'text-slate-700 font-semibold dark:text-slate-300',
  },
  pass: { label: 'Pass', className: 'text-emerald-700 font-semibold dark:text-emerald-400' },
  not_applicable: { label: 'Not Applicable', className: 'text-slate-500 font-medium dark:text-slate-400' },
};

export function ReportsView({
  report,
  scanHistory,
  onLoadHistoryEntry,
  onRunSandboxQuick,
  onExportReport,
  exportingFormat,
  exportFeedback,
  onRequestAiAnalysis,
  isAnalyzingAi,
  aiSummaryResult,
  aiError,
}: ReportsViewProps) {
  const [severityFilter, setSeverityFilter] = useState<Severity | 'All'>('All');
  const [categoryFilter, setCategoryFilter] = useState<string>('All');
  const [query, setQuery] = useState<string>('');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (!report) {
    return (
      <div className="space-y-6">
        <div className="rounded-lg border border-slate-200 bg-white px-6 py-12 text-center dark:bg-[#111827] dark:border-slate-800">
          <FileText className="mx-auto h-10 w-10 text-slate-300" />
          <h2 className="mt-4 text-lg font-semibold text-slate-900 dark:text-slate-100">
            No active assessment report selected
          </h2>
          <p className="mx-auto mt-1.5 max-w-md text-sm text-slate-600 dark:text-slate-400">
            Run a new authorized assessment against the local sandbox target or open the latest recorded run from History to inspect findings and export HTML, PDF, JSON, SARIF 2.1.0, Safe CSV, and Markdown reports.
          </p>
          <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              onClick={onRunSandboxQuick}
              className="inline-flex items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              <span>Run Local Sandbox Assessment</span>
            </button>
            {scanHistory.length > 0 && (
              <button
                type="button"
                onClick={() => onLoadHistoryEntry(scanHistory[0])}
                className="inline-flex items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
              >
                <span>Open Latest Recorded Report</span>
              </button>
            )}
          </div>
        </div>

        {scanHistory.length > 0 && <FindingsTrendChart history={scanHistory} />}
      </div>
    );
  }

  const categories = Array.from(new Set(report.findings.map((f) => f.category))).sort();
  const filteredFindings = filterAndSortFindings(report.findings, {
    severity: severityFilter,
    category: categoryFilter,
    query,
  });

  const isSimulated =
    report.evidence_origin === 'simulation' ||
    Boolean(report.simulation_warning) ||
    Boolean(report.simulation_metadata);
  const simulationBannerText =
    report.simulation_warning || 'SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE';

  return (
    <div className="space-y-6">
      {isSimulated && (
        <div
          role="alert"
          data-testid="report-simulation-warning"
          className="flex items-start gap-2.5 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-700/70 dark:text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
          <div>
            <div className="font-semibold tracking-wide">{simulationBannerText}</div>
            <p className="mt-0.5 text-amber-800 dark:text-amber-300">
              Evidence Origin: <span className="font-mono font-semibold">simulation</span>
              {report.simulation_metadata
                ? ` · Environment: ${report.simulation_metadata.environment_id} · Scenario: ${report.simulation_metadata.scenario_id} · Seed: ${report.simulation_metadata.seed} · Real Vendor Verified: 0/11`
                : ' · Real Vendor Verified: 0/11'}
            </p>
          </div>
        </div>
      )}

      <PageHeader
        title="Security Assessment Report"
        description={`${report.assessment_scope.target_url} · Profile: ${report.assessment_scope.scan_profile} · ${report.findings.length} Findings${isSimulated ? ' · Origin: simulation' : ''}`}
        breadcrumbs={[{ label: 'Operations' }, { label: 'Reports' }]}
        actions={
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Export report formats">
            <button
              type="button"
              onClick={() => onExportReport('sarif')}
              disabled={exportingFormat !== null}
              data-testid="export-report-sarif"
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{exportingFormat === 'sarif' ? 'Exporting...' : 'SARIF 2.1.0'}</span>
            </button>
            <button
              type="button"
              onClick={() => onExportReport('csv')}
              disabled={exportingFormat !== null}
              data-testid="export-report-csv"
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
            >
              <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{exportingFormat === 'csv' ? 'Exporting...' : 'Safe CSV'}</span>
            </button>
            <button
              type="button"
              onClick={() => onExportReport('md')}
              disabled={exportingFormat !== null}
              data-testid="export-report-md"
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
            >
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{exportingFormat === 'md' ? 'Exporting...' : 'Markdown'}</span>
            </button>
            <button
              type="button"
              onClick={() => onExportReport('html')}
              disabled={exportingFormat !== null}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
            >
              <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{exportingFormat === 'html' ? 'Exporting...' : 'HTML'}</span>
            </button>
            <button
              type="button"
              onClick={() => onExportReport('pdf')}
              disabled={exportingFormat !== null}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{exportingFormat === 'pdf' ? 'Exporting...' : 'PDF'}</span>
            </button>
            <button
              type="button"
              onClick={() => onExportReport('json')}
              disabled={exportingFormat !== null}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
            >
              <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{exportingFormat === 'json' ? 'Exporting...' : 'JSON'}</span>
            </button>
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

      {/* Recorded Report History Switcher */}
      {scanHistory.length > 0 && (
        <section className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
              Recorded Reports ({scanHistory.length})
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              {scanHistory.slice(0, 6).map((entry) => {
                const isSelected =
                  entry.report.scan_statistics?.completed_at ===
                    report.scan_statistics?.completed_at &&
                  entry.report.assessment_scope.target_url === report.assessment_scope.target_url;
                return (
                  <button
                    key={entry.id}
                    type="button"
                    onClick={() => onLoadHistoryEntry(entry)}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                      isSelected
                        ? 'border-blue-500 bg-blue-50 text-blue-700 dark:border-blue-500 dark:bg-blue-950/40 dark:text-blue-300'
                        : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#0D1424] dark:text-slate-300 dark:hover:bg-slate-800'
                    }`}
                  >
                    <span className="font-mono">
                      {entry.report.assessment_scope.target_url.replace(/^https?:\/\//, '')}
                    </span>{' '}
                    · {new Date(entry.recordedAt).toLocaleDateString()} ({entry.report.findings.length})
                  </button>
                );
              })}
            </div>
          </div>
        </section>
      )}

      {/* Executive Summary & Optional Server-Side AI Evidence Interpretation */}
      <section className="rounded-lg border border-slate-200 bg-white p-6 dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-col justify-between gap-3 border-b border-slate-100 pb-4 sm:flex-row sm:items-center dark:border-slate-800/70">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Executive Summary</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Evidence-grounded posture overview. AI interpretation never fabricates findings beyond technical evidence.
            </p>
          </div>
          <button
            type="button"
            onClick={onRequestAiAnalysis}
            disabled={isAnalyzingAi}
            className="inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            <Sparkles className="h-3.5 w-3.5" />
            <span>{isAnalyzingAi ? 'Analyzing Evidence...' : 'Generate AI Remediation Summary'}</span>
          </button>
        </div>

        {isSimulated && (
          <div className="mt-3 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs font-medium text-amber-900 dark:border-amber-700/70 dark:bg-amber-950/35 dark:text-amber-200">
            {simulationBannerText} — Synthetic findings generated offline (evidence_origin: simulation).
          </div>
        )}

        <p className="mt-4 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
          {aiSummaryResult ? aiSummaryResult.executive_summary : report.executive_summary}
        </p>

        {aiSummaryResult && aiSummaryResult.priority_actions.length > 0 && (
          <div className="mt-4 border-t border-slate-100 pt-4 dark:border-slate-800/70">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Prioritized Defensive Actions ({aiSummaryResult.provider} · {aiSummaryResult.model})
            </h3>
            <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-sm text-slate-700 dark:text-slate-300">
              {aiSummaryResult.priority_actions.map((action, idx) => (
                <li key={idx}>{action}</li>
              ))}
            </ol>
          </div>
        )}

        {aiError && (
          <p className="mt-3 text-xs text-amber-700 dark:text-amber-400">
            AI enrichment unavailable: {aiError}. Standard evidence-based report summary remains active.
          </p>
        )}

        {/* Discovered Technologies & Recon Summary */}
        <div className="mt-5 grid grid-cols-1 gap-4 border-t border-slate-100 pt-4 text-xs sm:grid-cols-3 dark:border-slate-800/70">
          <div>
            <span className="font-semibold text-slate-700 dark:text-slate-300">Discovered Technologies</span>
            <p className="mt-1 font-mono text-slate-600 dark:text-slate-400">
              {report.discovered_technologies.length > 0
                ? report.discovered_technologies.join(' · ')
                : 'None identified passively'}
            </p>
          </div>
          <div>
            <span className="font-semibold text-slate-700 dark:text-slate-300">Allowed Scope</span>
            <p className="mt-1 font-mono text-slate-600 dark:text-slate-400">
              {report.assessment_scope.allowed_domains.join(', ')}
            </p>
          </div>
          <div>
            <span className="font-semibold text-slate-700 dark:text-slate-300">Scan Statistics</span>
            <p className="mt-1 font-mono tabular-nums text-slate-600 dark:text-slate-400">
              {report.scan_statistics.requests_sent} reqs · {report.scan_statistics.pages_crawled} pages ·{' '}
              {report.scan_statistics.duration_seconds}s
            </p>
            <p className="mt-1 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
              {report.scan_statistics.scanners_executed.length} executed ·{' '}
              {report.scan_statistics.scanners_insufficient_evidence?.length ?? 0} insufficient evidence ·{' '}
              {report.scan_statistics.scanners_failed?.length ?? 0} failed ·{' '}
              {report.scan_statistics.scanners_skipped?.length ?? 0} disabled by policy ·{' '}
              {report.scan_statistics.scanners_unavailable?.length ?? 0} planned
            </p>
          </div>
        </div>
      </section>

      {/* Findings Trend Visualization Across Scan Runs */}
      <FindingsTrendChart
        history={scanHistory}
        activeTargetUrl={report.assessment_scope.target_url}
      />

      {/* Filter Bar + High-Density Findings Table */}
      <section className="rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-6 py-4 md:flex-row md:items-center md:justify-between dark:border-slate-800">
          <div className="relative flex-1 max-w-md">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter findings by ID, title, category, or endpoint..."
              className="w-full rounded-md border border-slate-300 bg-white py-1.5 pl-9 pr-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter by severity"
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

            <select
              aria-label="Filter by category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-300"
            >
              <option value="All">All Categories</option>
              {categories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <div className="min-w-[780px]">
            <div className="grid grid-cols-[2rem_6.5rem_6.5rem_1fr_12rem_4.5rem] items-center gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2.5 text-xs font-semibold text-slate-600 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400">
              <span></span>
              <span>ID</span>
              <span>Severity</span>
              <span>Finding &amp; Endpoint</span>
              <span>Classification</span>
              <span className="text-right">CVSS</span>
            </div>

            <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {filteredFindings.length === 0 ? (
                <div className="px-6 py-8 text-center text-sm text-slate-500 dark:text-slate-400">
                  No findings match the current filter criteria.
                </div>
              ) : (
                filteredFindings.map((finding, idx) => {
                  const rowKey = finding.fingerprint || `${finding.id}:${finding.affected_url}:${idx}`;
                  const isOpen = expandedId === rowKey;
                  const resultMeta = finding.result_status
                    ? RESULT_STATUS_LABELS[finding.result_status]
                    : null;
                  return (
                    <div key={rowKey}>
                      <button
                        type="button"
                        onClick={() => setExpandedId(isOpen ? null : rowKey)}
                        className="grid w-full grid-cols-[2rem_6.5rem_6.5rem_1fr_12rem_4.5rem] items-center gap-2 px-4 py-3 text-left transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/60"
                      >
                        <span className="text-slate-400">
                          {isOpen ? (
                            <ChevronDown className="h-4 w-4" />
                          ) : (
                            <ChevronRight className="h-4 w-4" />
                          )}
                        </span>
                        <span className="font-mono text-xs text-slate-600 dark:text-slate-400">{finding.id}</span>
                        <span className={`text-xs ${SEVERITY_STYLES[finding.severity]}`}>
                          {finding.severity}
                        </span>
                        <span className="min-w-0">
                          <span className="block truncate font-medium text-slate-900 dark:text-slate-100">
                            {finding.title}
                          </span>
                          <span className="block truncate font-mono text-xs text-slate-500 dark:text-slate-400">
                            {finding.category} · {finding.affected_url}
                          </span>
                        </span>
                        <span className="min-w-0 text-xs text-slate-600 dark:text-slate-400">
                          {resultMeta && (
                            <span className={`block truncate ${resultMeta.className}`}>
                              {resultMeta.label}
                            </span>
                          )}
                          <span className="block truncate text-[11px] text-slate-500 dark:text-slate-400">
                            {finding.status} · {finding.confidence}
                          </span>
                        </span>
                        <span className="text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                          {finding.cvss_score !== null ? finding.cvss_score.toFixed(1) : '—'}
                        </span>
                      </button>

                      {isOpen && (
                        <div className="border-t border-slate-100 bg-slate-50/70 dark:bg-[#0D1424] px-6 py-4 space-y-3 text-sm sm:px-12 dark:border-slate-800/70">
                          <p className="text-slate-700 dark:text-slate-300">{finding.summary}</p>
                          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                            <div>
                              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                                Business Impact
                              </h4>
                              <p className="mt-1 text-slate-700 dark:text-slate-300">{finding.business_impact}</p>
                            </div>
                            <div>
                              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                                Remediation Recommendation
                              </h4>
                              <p className="mt-1 text-slate-700 dark:text-slate-300">{finding.remediation}</p>
                            </div>
                          </div>

                          {finding.limitations && (
                            <div className="rounded-md border border-amber-200 bg-amber-50/70 px-3.5 py-2.5 text-xs text-amber-950 dark:border-amber-800/60">
                              <span className="font-semibold uppercase tracking-wider text-amber-900 dark:text-amber-200">
                                Assessment Limitations:{' '}
                              </span>
                              <span>{finding.limitations}</span>
                            </div>
                          )}

                          {finding.redacted_evidence_excerpt && (
                            <div>
                              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                                Redacted Evidence Excerpt
                              </h4>
                              <pre className="mt-1.5 overflow-x-auto rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-800 whitespace-pre-wrap break-all dark:bg-[#111827] dark:border-slate-800 dark:text-slate-200">
                                {finding.redacted_evidence_excerpt}
                              </pre>
                            </div>
                          )}

                          {finding.evidence_references && finding.evidence_references.length > 0 && (
                            <div>
                              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                                Evidence References
                              </h4>
                              <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 font-mono text-xs text-slate-600 dark:text-slate-400">
                                {finding.evidence_references.map((ref, refIdx) => (
                                  <span key={`${ref}-${refIdx}`}>{ref}</span>
                                ))}
                              </div>
                            </div>
                          )}

                          <div>
                            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                              Technical Evidence ({finding.scanner_name})
                            </h4>
                            <pre className="mt-1.5 overflow-x-auto rounded-md bg-slate-900 p-3 font-mono text-xs text-slate-100 dark:bg-blue-600">
                              {JSON.stringify(finding.evidence, null, 2)}
                            </pre>
                          </div>
                        </div>
                      )}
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
