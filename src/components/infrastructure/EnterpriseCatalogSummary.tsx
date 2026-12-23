import type { EnterpriseCatalogOverviewMetrics } from './domainCatalogUtils';

interface EnterpriseCatalogSummaryProps {
  summary: EnterpriseCatalogOverviewMetrics;
}

export function EnterpriseCatalogSummary({
  summary,
}: EnterpriseCatalogSummaryProps) {
  return (
    <section
      aria-label="Enterprise assessment catalog summary"
      data-testid="enterprise-catalog-summary"
      className="space-y-3"
    >
      <div className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800">
        <div className="grid grid-cols-2 gap-px bg-slate-200 sm:grid-cols-5 dark:bg-slate-800">
          <div className="bg-white px-4 py-3.5 dark:bg-[#111827]">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Enterprise Catalog
            </div>
            <div
              data-testid="metric-total-catalog"
              className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100"
            >
              {summary.totalCatalogModules}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              v{summary.catalogVersion} · {summary.domainCount} domains
            </div>
          </div>

          <div className="bg-white px-4 py-3.5 dark:bg-[#111827]">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Implemented
            </div>
            <div
              data-testid="metric-implemented"
              className="mt-1 font-mono text-2xl font-bold tabular-nums text-emerald-700 dark:text-emerald-400"
            >
              {summary.implementedModules}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              Operational offline modules
            </div>
          </div>

          <div className="bg-white px-4 py-3.5 dark:bg-[#111827]">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Planned</div>
            <div
              data-testid="metric-planned"
              className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-700 dark:text-slate-300"
            >
              {summary.plannedModules}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              Contract defined · non-executable
            </div>
          </div>

          <div className="bg-white px-4 py-3.5 dark:bg-[#111827]">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Partial</div>
            <div
              data-testid="metric-partial"
              className="mt-1 font-mono text-2xl font-bold tabular-nums text-amber-700 dark:text-amber-400"
            >
              {summary.partialModules}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              Not counted as operational
            </div>
          </div>

          <div className="col-span-2 bg-white px-4 py-3.5 sm:col-span-1 dark:bg-[#111827]">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Unsupported
            </div>
            <div
              data-testid="metric-unsupported"
              className="mt-1 font-mono text-2xl font-bold tabular-nums text-red-700 dark:text-red-400"
            >
              {summary.unsupportedModules}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              Blocked from execution
            </div>
          </div>
        </div>

        {/* Overall Catalog Implementation Progress Bar */}
        <div className="border-t border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] px-4 py-3 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-medium text-slate-700 dark:text-slate-300">
              Enterprise Catalog Implementation Progress
            </span>
            <span
              data-testid="metric-overall-progress"
              className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100"
            >
              {summary.implementedModules} / {summary.totalCatalogModules} implemented (
              {summary.overallProgressPercent}%)
            </span>
          </div>
          <div
            className="mt-2 h-2 w-full overflow-hidden rounded-sm bg-slate-200 dark:bg-slate-800"
            role="progressbar"
            aria-label="Enterprise catalog implementation progress"
            aria-valuenow={summary.overallProgressPercent}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <div
              className="h-full bg-emerald-600 transition-all duration-300"
              style={{ width: `${summary.overallProgressPercent}%` }}
            />
          </div>
          <p className="mt-2 text-[11px] text-slate-600 dark:text-slate-400">
            Select an Enterprise security domain below to inspect and execute its modules. Web/API security scanners and Base infrastructure adapters are tracked separately.
          </p>
        </div>
      </div>
    </section>
  );
}
