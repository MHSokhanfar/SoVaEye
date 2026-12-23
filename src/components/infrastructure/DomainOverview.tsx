import { useMemo } from 'react';
import {
  ArrowUpRight,
  ChevronRight,
  Cpu,
  Globe,
  Search,
  X,
} from 'lucide-react';
import type {
  AssessmentDomainDefinition,
  AssessmentModuleDescriptor,
  AssessmentModuleStatus,
  AssessmentPlatformDomain,
} from '../../infrastructure/modules/types';
import type { InfrastructureAdapterMetadata } from '../../infrastructure/types';
import type { PluginDescriptor } from '../../types/sovaeye';
import {
  type DomainCatalogSummary,
  type EnterpriseCatalogOverviewMetrics,
  getModuleExecutionSummary,
  searchModulesAcrossDomains,
} from './domainCatalogUtils';
import { DomainCard } from './DomainCard';
import { EnterpriseCatalogSummary } from './EnterpriseCatalogSummary';
import { ModuleStatusIndicator } from './ModuleStatusIndicator';

interface DomainOverviewProps {
  enterpriseSummary: EnterpriseCatalogOverviewMetrics;
  domainSummaries: readonly DomainCatalogSummary[];
  domains: readonly AssessmentDomainDefinition[];
  modules: readonly AssessmentModuleDescriptor[];
  globalQuery: string;
  onGlobalQueryChange: (value: string) => void;
  globalStatus: 'all' | AssessmentModuleStatus;
  onGlobalStatusChange: (status: 'all' | AssessmentModuleStatus) => void;
  onSelectDomain: (domainId: AssessmentPlatformDomain, moduleId?: string) => void;
  webPlugins?: readonly PluginDescriptor[];
  adapters?: readonly InfrastructureAdapterMetadata[];
  onOpenWebPlugins?: () => void;
  onOpenWorkbench?: () => void;
  onOpenBaseAdapters?: () => void;
}

export function DomainOverview({
  enterpriseSummary,
  domainSummaries,
  domains,
  modules,
  globalQuery,
  onGlobalQueryChange,
  globalStatus,
  onGlobalStatusChange,
  onSelectDomain,
  webPlugins = [],
  adapters = [],
  onOpenWebPlugins,
  onOpenWorkbench,
  onOpenBaseAdapters,
}: DomainOverviewProps) {
  const isGlobalSearchActive =
    globalQuery.trim().length > 0 || globalStatus !== 'all';

  const globalMatches = useMemo(
    () =>
      searchModulesAcrossDomains(modules, domains, {
        query: globalQuery,
        status: globalStatus,
      }),
    [modules, domains, globalQuery, globalStatus]
  );

  // Group global search matches by domain so cross-domain search stays domain-structured
  const groupedMatches = useMemo(() => {
    const groups = new Map<
      AssessmentPlatformDomain,
      {
        domainId: AssessmentPlatformDomain;
        domainName: string;
        items: typeof globalMatches[number][];
      }
    >();
    for (const match of globalMatches) {
      const existing = groups.get(match.domainId);
      if (existing) {
        existing.items.push(match);
      } else {
        groups.set(match.domainId, {
          domainId: match.domainId,
          domainName: match.domainDisplayName,
          items: [match],
        });
      }
    }
    return Array.from(groups.values());
  }, [globalMatches]);

  const webCatalogCounts = useMemo(() => {
    const total = webPlugins.length;
    const executableList = webPlugins.filter(
      (p) => p.executable === true && p.implementationStatus === 'implemented'
    );
    const executable = executableList.length;
    const incomplete = executableList.filter((p) => p.completeness === 'incomplete').length;
    const verified = Math.max(0, executable - incomplete);
    const planned = Math.max(0, total - executable);
    return { total, executable, verified, incomplete, planned };
  }, [webPlugins]);

  const adapterCatalogCounts = useMemo(() => {
    const total = adapters.length;
    const implemented = adapters.filter((a) => a.executable).length;
    const planned = Math.max(0, total - implemented);
    return { total, implemented, planned };
  }, [adapters]);

  const resetGlobalFilters = () => {
    onGlobalQueryChange('');
    onGlobalStatusChange('all');
  };

  return (
    <div className="space-y-6" data-testid="domain-overview">
      {/* Top Enterprise Catalog Summary */}
      <EnterpriseCatalogSummary summary={enterpriseSummary} />

      {/* Global Search & Status Filter Toolbar */}
      <section
        aria-label="Global Enterprise module search and status filter"
        className="rounded-lg border border-slate-200 bg-white p-4 dark:bg-[#111827] dark:border-slate-800"
      >
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="text"
              role="searchbox"
              data-testid="global-module-search"
              aria-label="Search modules across all 8 Enterprise domains"
              value={globalQuery}
              onChange={(e) => onGlobalQueryChange(e.target.value)}
              placeholder="Search across all 8 domains by module title, exact ID, domain, or control..."
              className="w-full rounded-md border border-slate-300 bg-white py-2 pl-9 pr-8 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
            {globalQuery && (
              <button
                type="button"
                aria-label="Clear search query"
                onClick={() => onGlobalQueryChange('')}
                className="absolute right-2.5 top-2.5 text-slate-400 hover:text-slate-700"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </div>

          <div
            role="group"
            aria-label="Filter modules by implementation status"
            className="flex flex-wrap items-center gap-1"
          >
            {(
              [
                ['all', 'All Domains'],
                ['implemented', 'Implemented'],
                ['partial', 'Partial'],
                ['planned', 'Planned'],
                ['unsupported', 'Unsupported'],
              ] as const
            ).map(([statusKey, label]) => {
              const active = globalStatus === statusKey;
              return (
                <button
                  key={statusKey}
                  type="button"
                  data-testid={`global-status-${statusKey}`}
                  aria-pressed={active}
                  onClick={() => onGlobalStatusChange(statusKey)}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                    active
                      ? 'bg-slate-900 text-white dark:bg-blue-600' : 'border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 hover:text-slate-900 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-800 dark:text-slate-400 dark:hover:text-slate-100'
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>
        </div>

        {isGlobalSearchActive && (
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2.5 text-[11px] text-slate-600 dark:border-slate-800/70 dark:text-slate-400">
            <span className="font-mono tabular-nums" data-testid="global-search-count">
              {globalMatches.length} matching{' '}
              {globalMatches.length === 1 ? 'module' : 'modules'} across{' '}
              {groupedMatches.length}{' '}
              {groupedMatches.length === 1 ? 'domain' : 'domains'}
            </span>
            <button
              type="button"
              data-testid="global-search-reset"
              onClick={resetGlobalFilters}
              className="font-medium text-slate-700 underline decoration-slate-300 underline-offset-2 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100"
            >
              Clear search &amp; return to domain view
            </button>
          </div>
        )}
      </section>

      {/* Conditional Cross-Domain Search Results (only shown when user searches or filters by status) */}
      {isGlobalSearchActive && (
        <section
          aria-label="Matching modules across Enterprise domains"
          data-testid="global-search-results"
          className="space-y-3"
        >
          {groupedMatches.length === 0 ? (
            <div className="rounded-lg border border-slate-200 bg-white px-6 py-10 text-center dark:bg-[#111827] dark:border-slate-800">
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                No Enterprise modules match the active search or status filter
              </p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                Try another module ID, technology keyword, or clear the status filter to inspect all 8 domains.
              </p>
              <button
                type="button"
                onClick={resetGlobalFilters}
                className="mt-3 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                Reset Search &amp; Filters
              </button>
            </div>
          ) : (
            groupedMatches.map((group) => (
              <div
                key={group.domainId}
                data-testid={`search-group-${group.domainId}`}
                className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2.5 dark:bg-[#0D1424] dark:border-slate-800">
                  <div className="flex items-center gap-2 text-xs">
                    <h3 className="font-bold text-slate-900 dark:text-slate-100">{group.domainName}</h3>
                    <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                      ({group.items.length}{' '}
                      {group.items.length === 1 ? 'match' : 'matches'})
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => onSelectDomain(group.domainId)}
                    className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100"
                  >
                    <span>Open Domain</span>
                    <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>

                <ul className="divide-y divide-slate-200 dark:divide-slate-800">
                  {group.items.map(({ module: mod }) => {
                    const execInfo = getModuleExecutionSummary(mod);
                    return (
                      <li key={mod.id}>
                        <button
                          type="button"
                          data-testid={`search-result-${mod.id}`}
                          onClick={() => onSelectDomain(group.domainId, mod.id)}
                          className="flex w-full flex-col justify-between gap-2 px-4 py-3 text-left transition-colors hover:bg-slate-50 sm:flex-row sm:items-center dark:hover:bg-slate-800/60"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                                {mod.name}
                              </span>
                              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                {mod.id}
                              </span>
                            </div>
                            <p className="mt-0.5 line-clamp-1 text-[11px] text-slate-600 dark:text-slate-400">
                              {mod.description}
                            </p>
                          </div>

                          <div className="flex shrink-0 flex-wrap items-center gap-3 text-[11px]">
                            <ModuleStatusIndicator
                              status={mod.implementationStatus}
                              compact
                            />
                            <span className="text-slate-300" aria-hidden="true">
                              ·
                            </span>
                            <span className="text-slate-600 dark:text-slate-400">{execInfo.label}</span>
                            <ChevronRight
                              className="h-4 w-4 text-slate-400"
                              aria-hidden="true"
                            />
                          </div>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))
          )}
        </section>
      )}

      {/* Eight Independent Enterprise Security Domains */}
      <section aria-label="Enterprise Security Domains" className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 className="text-base font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Enterprise Security Domains
            </h2>
            <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
              {domainSummaries.length} independent platform domains covering{' '}
              <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-200">
                {enterpriseSummary.totalCatalogModules}
              </span>{' '}
              authoritative Enterprise assessment modules. Select a domain to inspect or execute its modules.
            </p>
          </div>
          <div
            data-testid="domain-operational-breakdown"
            className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400"
          >
            {domainSummaries.filter((d) => !d.isPlannedOnly).length} operational domains ·{' '}
            {domainSummaries.filter((d) => d.isPlannedOnly).length} planned domains
          </div>
        </div>

        <div
          data-testid="enterprise-domains-grid"
          className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4"
        >
          {domainSummaries.map((domain) => (
            <DomainCard
              key={domain.id}
              domain={domain}
              onSelectDomain={(id) => onSelectDomain(id)}
            />
          ))}
        </div>
      </section>

      {/* Strictly Separated Non-Enterprise Platform Catalogs */}
      <section
        aria-label="Separate platform catalogs"
        data-testid="separate-catalogs-section"
        className="border-t border-slate-200 pt-6 dark:border-slate-800"
      >
        <div className="mb-3">
          <h2 className="text-sm font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Other Platform Catalogs (Tracked Separately)
          </h2>
          <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
            These catalogs are intentionally separate from the 60-module Enterprise Assessment Catalog and are never merged into Enterprise domain totals.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {/* Web / API Security Scanners */}
          <article
            data-testid="separate-catalog-web-api"
            className="flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-4 dark:bg-[#111827] dark:border-slate-800"
          >
            <div>
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-slate-200 bg-slate-50 text-slate-700 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-300">
                    <Globe className="h-4 w-4" aria-hidden="true" />
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Web &amp; API Security Scanners
                    </h3>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      HTTP, TLS, OWASP, GraphQL, and passive/standard web checks
                    </div>
                  </div>
                </div>
                <span className="shrink-0 font-mono text-xs font-semibold tabular-nums text-slate-800 dark:text-slate-200">
                  {webCatalogCounts.executable}/{webCatalogCounts.total} live
                </span>
              </div>
              <p className="mt-2.5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Tracked independently in the Web Workbench and Scanner Plugins catalog:{' '}
                <span className="font-mono tabular-nums font-medium text-emerald-700 dark:text-emerald-400">
                  {webCatalogCounts.executable} executable
                </span>{' '}
                <span className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400">
                  ({webCatalogCounts.verified} verified, {webCatalogCounts.incomplete} incomplete)
                </span>{' '}
                ·{' '}
                <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
                  {webCatalogCounts.planned} planned
                </span>{' '}
                ({webCatalogCounts.total} total).
              </p>
            </div>

            <div className="mt-3.5 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-3 dark:border-slate-800/70">
              {onOpenWebPlugins && (
                <button
                  type="button"
                  data-testid="nav-web-plugins"
                  onClick={onOpenWebPlugins}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
                >
                  <span>Open Scanner Plugins</span>
                  <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              )}
              {onOpenWorkbench && (
                <button
                  type="button"
                  data-testid="nav-web-workbench"
                  onClick={onOpenWorkbench}
                  className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:hover:bg-slate-800 dark:text-slate-400 dark:hover:text-slate-100"
                >
                  <span>Go to Workbench</span>
                  <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              )}
            </div>
          </article>

          {/* Base Infrastructure Adapters */}
          <article
            data-testid="separate-catalog-base-adapters"
            className="flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-4 dark:bg-[#111827] dark:border-slate-800"
          >
            <div>
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-slate-200 bg-slate-50 text-slate-700 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-300">
                    <Cpu className="h-4 w-4" aria-hidden="true" />
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Base Infrastructure Adapters
                    </h3>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      Read-only transport primitives, IP-pinned TLS, and offline ingestion
                    </div>
                  </div>
                </div>
                <span className="shrink-0 font-mono text-xs font-semibold tabular-nums text-slate-800 dark:text-slate-200">
                  {adapterCatalogCounts.implemented}/{adapterCatalogCounts.total} live
                </span>
              </div>
              <p className="mt-2.5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Connectivity foundation adapters managed under Platform Catalog:{' '}
                <span className="font-mono tabular-nums font-medium text-emerald-700 dark:text-emerald-400">
                  {adapterCatalogCounts.implemented} implemented
                </span>{' '}
                ·{' '}
                <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
                  {adapterCatalogCounts.planned} planned
                </span>{' '}
                ({adapterCatalogCounts.total} total).
              </p>
            </div>

            <div className="mt-3.5 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-3 dark:border-slate-800/70">
              {onOpenBaseAdapters && (
                <button
                  type="button"
                  data-testid="nav-base-adapters"
                  onClick={onOpenBaseAdapters}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
                >
                  <span>Open Platform Catalog</span>
                  <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              )}
            </div>
          </article>
        </div>
      </section>
    </div>
  );
}
