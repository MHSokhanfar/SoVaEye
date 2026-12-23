import { ArrowRight, CheckCircle2, Clock, FileCheck2 } from 'lucide-react';
import type { DomainCatalogSummary } from './domainCatalogUtils';
import { DomainIcon } from './DomainIcon';

interface DomainCardProps {
  domain: DomainCatalogSummary;
  onSelectDomain: (domainId: DomainCatalogSummary['id']) => void;
}

export function DomainCard({ domain, onSelectDomain }: DomainCardProps) {
  const isComplete = domain.total > 0 && domain.implemented === domain.total;
  const isPlanned = domain.isPlannedOnly;

  return (
    <article
      data-testid={`domain-card-${domain.id}`}
      className="flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-5 transition-colors hover:border-slate-300 dark:bg-[#111827] dark:border-slate-800"
    >
      <div>
        {/* Card Header: Icon, Name, Module Count */}
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div
              className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-md border ${
                isPlanned
                  ? 'border-slate-200 bg-slate-50 text-slate-500 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400' : 'border-slate-200 bg-slate-900 text-white dark:bg-blue-600 dark:border-slate-800'
              }`}
            >
              <DomainIcon iconKey={domain.uiMeta.iconKey} className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-bold leading-snug text-slate-900 dark:text-slate-100">
                {domain.name}
              </h3>
              <div className="mt-0.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                {domain.uiMeta.workflowLabel}
              </div>
            </div>
          </div>

          <span
            data-testid={`domain-count-${domain.id}`}
            className="shrink-0 font-mono text-xs font-semibold tabular-nums text-slate-700 dark:text-slate-300"
          >
            {domain.total} {domain.total === 1 ? 'mod' : 'mods'}
          </span>
        </div>

        {/* Concise Description */}
        <p className="mt-3 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
          {domain.description}
        </p>

        {/* Status Summary Line (unboxed inline metadata) */}
        <div className="mt-3.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
          {isComplete ? (
            <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="font-mono tabular-nums">
                {domain.implemented}/{domain.total} Implemented
              </span>
            </span>
          ) : isPlanned ? (
            <span className="inline-flex items-center gap-1 font-medium text-slate-600 dark:text-slate-400">
              <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="font-mono tabular-nums">
                {domain.planned} Planned
              </span>
            </span>
          ) : (
            <>
              <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="font-mono tabular-nums">
                  {domain.implemented} Implemented
                </span>
              </span>
              <span className="text-slate-300" aria-hidden="true">
                ·
              </span>
              <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
                {domain.planned} Planned
              </span>
            </>
          )}

          {domain.partial > 0 && (
            <>
              <span className="text-slate-300" aria-hidden="true">
                ·
              </span>
              <span className="font-mono tabular-nums text-amber-700 dark:text-amber-400">
                {domain.partial} Partial
              </span>
            </>
          )}

          {domain.hasOfflineImplemented && (
            <>
              <span className="text-slate-300" aria-hidden="true">
                ·
              </span>
              <span className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-400">
                <FileCheck2 className="h-3 w-3 shrink-0" aria-hidden="true" />
                <span>Offline Evidence</span>
              </span>
            </>
          )}
        </div>
      </div>

      {/* Progress Bar + Action */}
      <div className="mt-4 border-t border-slate-100 pt-3.5 dark:border-slate-800/70">
        <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
          <span>Implementation coverage</span>
          <span className="font-mono font-semibold tabular-nums text-slate-800 dark:text-slate-200">
            {domain.progressPercent}%
          </span>
        </div>
        <div
          className="mt-1.5 h-1.5 w-full overflow-hidden rounded-sm bg-slate-100 dark:bg-slate-800/80"
          role="progressbar"
          aria-label={`${domain.name} implementation progress`}
          aria-valuenow={domain.progressPercent}
          aria-valuemin={0}
          aria-valuemax={100}
        >
          <div
            className={`h-full transition-all duration-300 ${
              isPlanned ? 'bg-slate-300' : 'bg-emerald-600'
            }`}
            style={{ width: `${domain.progressPercent}%` }}
          />
        </div>

        <button
          type="button"
          data-testid={`open-domain-${domain.id}`}
          onClick={() => onSelectDomain(domain.id)}
          className={`mt-3.5 inline-flex w-full items-center justify-between rounded-md px-3 py-2 text-xs font-medium transition-colors ${
            isPlanned
              ? 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50 hover:text-slate-900 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-800 dark:text-slate-300 dark:hover:text-slate-100' : 'bg-slate-900 text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500'
          }`}
        >
          <span>
            {isPlanned ? 'Inspect Planned Specs' : 'Open Domain Workspace'}
          </span>
          <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        </button>
      </div>
    </article>
  );
}
