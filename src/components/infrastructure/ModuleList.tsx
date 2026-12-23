import type { AssessmentModuleDescriptor } from '../../infrastructure/modules/types';
import { ModuleCard } from './ModuleCard';

interface ModuleListProps {
  domainName: string;
  modules: readonly AssessmentModuleDescriptor[];
  totalDomainModules: number;
  selectedModuleId: string | null;
  onSelectModule: (moduleId: string) => void;
  onResetFilters: () => void;
}

export function ModuleList({
  domainName,
  modules,
  totalDomainModules,
  selectedModuleId,
  onSelectModule,
  onResetFilters,
}: ModuleListProps) {
  if (modules.length === 0) {
    return (
      <div
        data-testid="domain-module-list-empty"
        className="rounded-lg border border-slate-200 bg-white px-5 py-10 text-center dark:bg-[#111827] dark:border-slate-800"
      >
        <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          No modules in {domainName} match these filters
        </p>
        <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
          Clear your domain search query or status filter to view all{' '}
          {totalDomainModules} modules in this domain.
        </p>
        <button
          type="button"
          onClick={onResetFilters}
          className="mt-3 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          Reset Domain Filters
        </button>
      </div>
    );
  }

  return (
    <div
      data-testid="domain-module-list"
      className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800"
    >
      <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50 px-4 py-2.5 dark:bg-[#0D1424] dark:border-slate-800">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400">
          {domainName} Modules
        </h3>
        <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
          {modules.length} of {totalDomainModules}
        </span>
      </div>

      <ul className="divide-y divide-slate-200 dark:divide-slate-800">
        {modules.map((mod) => (
          <ModuleCard
            key={mod.id}
            module={mod}
            selected={selectedModuleId === mod.id}
            onSelect={onSelectModule}
          />
        ))}
      </ul>
    </div>
  );
}
