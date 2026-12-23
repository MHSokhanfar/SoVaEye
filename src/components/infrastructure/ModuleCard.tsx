import { ChevronRight, FileText } from 'lucide-react';
import type { AssessmentModuleDescriptor } from '../../infrastructure/modules/types';
import { getModuleExecutionSummary } from './domainCatalogUtils';
import { ModuleStatusIndicator } from './ModuleStatusIndicator';

interface ModuleCardProps {
  module: AssessmentModuleDescriptor;
  selected: boolean;
  onSelect: (moduleId: string) => void;
}

export function ModuleCard({ module: mod, selected, onSelect }: ModuleCardProps) {
  const executionSummary = getModuleExecutionSummary(mod);
  const requiredEvidenceCount = mod.requiredEvidence.filter((e) => e.required).length;

  return (
    <li>
      <button
        type="button"
        data-testid={`module-card-${mod.id}`}
        aria-pressed={selected}
        onClick={() => onSelect(mod.id)}
        className={`flex w-full flex-col gap-2 px-4 py-3.5 text-left ${
          selected
            ? 'bg-slate-900 text-white dark:bg-blue-600' : 'bg-white text-slate-900 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:text-slate-100'
        }`}
      >
        {/* Title & Status */}
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <div
              className={`text-xs font-semibold leading-snug ${
                selected ? 'text-white' : 'text-slate-900 dark:text-slate-100'
              }`}
            >
              {mod.name}
            </div>
            <div
              className={`mt-0.5 truncate font-mono text-[11px] ${
                selected ? 'text-slate-300' : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              {mod.id}
            </div>
          </div>

          <ChevronRight
            className={`mt-0.5 h-4 w-4 shrink-0 ${
              selected ? 'text-slate-300' : 'text-slate-400'
            }`}
            aria-hidden="true"
          />
        </div>

        {/* Short security assessment description */}
        <p
          className={`line-clamp-2 text-[11px] leading-relaxed ${
            selected ? 'text-slate-200' : 'text-slate-600 dark:text-slate-400'
          }`}
        >
          {mod.description}
        </p>

        {/* Unboxed metadata row: Status · Execution Method · Required Evidence */}
        <div
          className={`flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] ${
            selected ? 'text-slate-200' : 'text-slate-600 dark:text-slate-400'
          }`}
        >
          {selected ? (
            <span
              data-status={mod.implementationStatus}
              className={`font-medium ${
                mod.implementationStatus === 'implemented'
                  ? 'text-emerald-300'
                  : mod.implementationStatus === 'partial'
                    ? 'text-amber-300'
                    : mod.implementationStatus === 'unsupported'
                      ? 'text-red-300' : 'text-slate-300'
              }`}
            >
              {mod.implementationStatus === 'implemented'
                ? 'Implemented'
                : mod.implementationStatus === 'partial'
                  ? 'Partial'
                  : mod.implementationStatus === 'unsupported'
                    ? 'Unsupported'
                    : 'Planned'}
            </span>
          ) : (
            <ModuleStatusIndicator status={mod.implementationStatus} compact />
          )}

          <span className={selected ? 'text-slate-500 dark:text-slate-400' : 'text-slate-300'} aria-hidden="true">
            ·
          </span>

          <span className="font-medium">{executionSummary.label}</span>

          <span className={selected ? 'text-slate-500 dark:text-slate-400' : 'text-slate-300'} aria-hidden="true">
            ·
          </span>

          <span className="inline-flex items-center gap-1 font-mono tabular-nums">
            <FileText className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>
              {requiredEvidenceCount} req evidence
            </span>
          </span>
        </div>
      </button>
    </li>
  );
}
