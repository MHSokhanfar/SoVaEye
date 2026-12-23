import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Blocks,
  ChevronDown,
  ChevronRight,
  RefreshCw,
  Search,
  ShieldCheck,
} from 'lucide-react';
import type {
  ModuleSettingsMap,
  PluginDescriptor,
  ScannerImplementationStatus,
  ScanReport,
} from '../types/sovaeye';
import { DynamicModuleConfigForm } from './DynamicModuleConfigForm';

interface PluginsViewProps {
  plugins: PluginDescriptor[];
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  disabledPlugins: string[];
  moduleSettings: ModuleSettingsMap;
  initialSelectedPluginId?: string | null;
  latestReport?: ScanReport | null;
  onTogglePlugin: (pluginId: string) => void;
  onSetAllExecutablePlugins: (enabled: boolean) => void;
  onSaveModuleSettings: (moduleId: string, normalized: Record<string, unknown>) => void;
}

function getImplementationStatus(plugin: PluginDescriptor): ScannerImplementationStatus {
  if (plugin.implementationStatus) return plugin.implementationStatus;
  return plugin.executable ? 'implemented' : 'planned';
}

export function PluginsView({
  plugins,
  loading,
  error,
  onRetry,
  disabledPlugins,
  moduleSettings,
  initialSelectedPluginId,
  latestReport = null,
  onTogglePlugin,
  onSetAllExecutablePlugins,
  onSaveModuleSettings,
}: PluginsViewProps) {
  const [query, setQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<string>('All');
  const [statusFilter, setStatusFilter] = useState<
    'All' | ScannerImplementationStatus | 'incomplete'
  >('All');
  const [sourceFilter, setSourceFilter] = useState<'All' | 'Built-in' | 'Custom'>('All');
  const [selectedPluginId, setSelectedPluginId] = useState<string | null>(
    initialSelectedPluginId ?? null
  );
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(false);

  useEffect(() => {
    if (initialSelectedPluginId) {
      setSelectedPluginId(initialSelectedPluginId);
    }
  }, [initialSelectedPluginId]);

  const disabledSet = useMemo(() => new Set(disabledPlugins), [disabledPlugins]);

  const lastExecutionByScanner = useMemo(() => {
    const map = new Map<string, { outcome: string; findingsCount: number }>();
    if (!latestReport) return map;
    const findingCounts = new Map<string, number>();
    for (const f of latestReport.findings ?? []) {
      const key = f.module_id || f.scanner_name;
      findingCounts.set(key, (findingCounts.get(key) ?? 0) + 1);
      if (f.scanner_name && f.scanner_name !== key) {
        findingCounts.set(f.scanner_name, (findingCounts.get(f.scanner_name) ?? 0) + 1);
      }
    }
    const outcomes = latestReport.scan_statistics?.scanner_outcomes ?? {};
    for (const [id, outcome] of Object.entries(outcomes)) {
      map.set(id, {
        outcome,
        findingsCount: findingCounts.get(id) ?? 0,
      });
    }
    for (const executedId of latestReport.scan_statistics?.scanners_executed ?? []) {
      if (!map.has(executedId)) {
        map.set(executedId, {
          outcome: 'executed',
          findingsCount: findingCounts.get(executedId) ?? 0,
        });
      }
    }
    for (const [k, count] of findingCounts.entries()) {
      if (!map.has(k)) {
        map.set(k, { outcome: 'executed', findingsCount: count });
      }
    }
    return map;
  }, [latestReport]);

  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const p of plugins) {
      if (p.category) set.add(p.category);
    }
    return ['All', ...Array.from(set).sort((a, b) => a.localeCompare(b))];
  }, [plugins]);

  const summary = useMemo(() => {
    let implemented = 0;
    let verified = 0;
    let incomplete = 0;
    let enabled = 0;
    let planned = 0;
    let unavailable = 0;

    for (const p of plugins) {
      const id = p.id ?? p.name;
      const status = getImplementationStatus(p);
      const isExecutable = p.executable === true && status === 'implemented';
      if (status === 'implemented') {
        implemented += 1;
        if (p.completeness === 'incomplete') incomplete += 1;
        else verified += 1;
        if (isExecutable && !disabledSet.has(id)) enabled += 1;
      } else if (status === 'unavailable') {
        unavailable += 1;
      } else {
        planned += 1;
      }
    }

    return {
      total: plugins.length,
      implemented,
      verified,
      incomplete,
      enabled,
      planned,
      unavailable,
    };
  }, [plugins, disabledSet]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return plugins.filter((plugin) => {
      const id = plugin.id ?? plugin.name;
      const status = getImplementationStatus(plugin);
      if (sourceFilter !== 'All' && plugin.source !== sourceFilter) return false;
      if (categoryFilter !== 'All' && plugin.category !== categoryFilter) return false;
      if (statusFilter === 'incomplete') {
        if (!(status === 'implemented' && plugin.completeness === 'incomplete')) return false;
      } else if (statusFilter === 'implemented') {
        if (!(status === 'implemented' && plugin.completeness !== 'incomplete')) return false;
      } else if (statusFilter !== 'All' && status !== statusFilter) {
        return false;
      }
      if (!q) return true;
      return (
        id.toLowerCase().includes(q) ||
        (plugin.displayName ?? '').toLowerCase().includes(q) ||
        plugin.category.toLowerCase().includes(q) ||
        plugin.description.toLowerCase().includes(q)
      );
    });
  }, [plugins, query, sourceFilter, categoryFilter, statusFilter]);

  useEffect(() => {
    if (plugins.length === 0) {
      setSelectedPluginId(null);
      return;
    }
    if (
      !selectedPluginId ||
      !plugins.some((p) => (p.id ?? p.name) === selectedPluginId)
    ) {
      const firstId = plugins[0].id ?? plugins[0].name;
      setSelectedPluginId(firstId);
    }
  }, [plugins, selectedPluginId]);

  const selectedPlugin = useMemo(
    () => plugins.find((p) => (p.id ?? p.name) === selectedPluginId) ?? null,
    [plugins, selectedPluginId]
  );

  const selectedStatus = selectedPlugin ? getImplementationStatus(selectedPlugin) : null;
  const selectedExecutable =
    selectedPlugin !== null &&
    selectedPlugin.executable === true &&
    selectedStatus === 'implemented';
  const selectedId = selectedPlugin ? selectedPlugin.id ?? selectedPlugin.name : null;
  const selectedEnabled =
    selectedExecutable && selectedId !== null && !disabledSet.has(selectedId);

  const hasFilters =
    query.trim().length > 0 ||
    categoryFilter !== 'All' ||
    statusFilter !== 'All' ||
    sourceFilter !== 'All';

  const resetFilters = () => {
    setQuery('');
    setCategoryFilter('All');
    setStatusFilter('All');
    setSourceFilter('All');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 border-b border-slate-200 pb-5 sm:flex-row sm:items-end dark:border-slate-800">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Scanner Plugin Registry &amp; Configuration
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Inspect implementation status, configure schema-validated module parameters, and control execution eligibility for native TypeScript scanners.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading || Boolean(error) || summary.implemented === 0}
            onClick={() => onSetAllExecutablePlugins(true)}
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
          >
            Enable All Executable
          </button>
          <button
            type="button"
            disabled={loading || Boolean(error) || summary.implemented === 0}
            onClick={() => onSetAllExecutablePlugins(false)}
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
          >
            Disable All Executable
          </button>
        </div>
      </div>

      {/* Summary Metrics Strip */}
      <div className="grid grid-cols-2 divide-x divide-slate-200 rounded-lg border border-slate-200 bg-white sm:grid-cols-4 dark:bg-[#111827] dark:border-slate-800 dark:divide-slate-800">
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Registered Modules</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {summary.total}
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Implemented (Executable)</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-emerald-700 dark:text-emerald-400">
            {summary.implemented}
          </div>
          <div className="mt-0.5 font-mono text-[11px] text-slate-500 tabular-nums dark:text-slate-400">
            {summary.verified} verified · {summary.incomplete} incomplete
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Enabled by Policy</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {summary.enabled}
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Planned / Unavailable</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-500 dark:text-slate-400">
            {summary.planned + summary.unavailable}
          </div>
        </div>
      </div>

      {error ? (
        <div
          role="alert"
          data-testid="plugins-error-state"
          className="flex flex-col items-center justify-center gap-3 rounded-lg border border-red-200 bg-white px-6 py-12 text-center dark:bg-[#111827] dark:border-red-900/60"
        >
          <AlertTriangle className="h-8 w-8 text-red-600 dark:text-red-400" />
          <div>
            <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Failed to retrieve plugin metadata from backend
            </p>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{error}</p>
          </div>
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Retry Loading Registry</span>
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left: Filterable Registry Table */}
          <section className="lg:col-span-7 rounded-lg border border-slate-200 bg-white overflow-hidden dark:bg-[#111827] dark:border-slate-800">
            <div className="space-y-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                <div className="relative flex-1">
                  <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                  <input
                    type="search"
                    aria-label="Search plugins"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Search by module name, ID, category, or description..."
                    className="w-full rounded-md border border-slate-300 bg-white py-1.5 pl-9 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
                  />
                </div>
                <select
                  aria-label="Filter plugins by category"
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-200"
                >
                  {categories.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat === 'All' ? 'All Categories' : cat}
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(
                    [
                      ['All', 'All Statuses'],
                      ['implemented', 'Implemented — Verified'],
                      ['incomplete', 'Implemented — Incomplete'],
                      ['planned', 'Planned'],
                      ['unavailable', 'Unavailable'],
                    ] as const
                  ).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => setStatusFilter(val)}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                        statusFilter === val
                          ? 'bg-slate-900 text-white dark:bg-blue-600' : 'border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 hover:text-slate-900 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-800 dark:text-slate-400 dark:hover:text-slate-100'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-1.5">
                  {(['All', 'Built-in', 'Custom'] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => setSourceFilter(tab)}
                      className={`rounded-md px-2 py-1 text-[11px] font-medium transition-colors ${
                        sourceFilter === tab
                          ? 'bg-slate-800 text-white' : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:hover:bg-slate-800 dark:text-slate-400 dark:hover:text-slate-100'
                      }`}
                    >
                      {tab}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {loading ? (
              <div className="divide-y divide-slate-100 px-5 py-4 dark:divide-slate-800/70">
                {[0, 1, 2, 3, 4, 5].map((row) => (
                  <div key={row} className="flex items-center justify-between py-3 animate-pulse">
                    <div className="space-y-1.5">
                      <div className="h-3.5 w-48 rounded bg-slate-200 dark:bg-slate-800" />
                      <div className="h-3 w-32 rounded bg-slate-100 dark:bg-slate-800/80" />
                    </div>
                    <div className="h-5 w-9 rounded-full bg-slate-200 dark:bg-slate-800" />
                  </div>
                ))}
              </div>
            ) : filtered.length === 0 ? (
              <div className="px-6 py-12 text-center">
                <Blocks className="mx-auto h-8 w-8 text-slate-300" />
                <p className="mt-3 text-sm text-slate-600 dark:text-slate-400">
                  No scanner modules match the current filter selection.
                </p>
                {hasFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="mt-3 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
                  >
                    Reset Filters
                  </button>
                )}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400">
                      <th className="px-5 py-2.5">Module</th>
                      <th className="px-3 py-2.5">Implementation</th>
                      <th className="px-3 py-2.5">Execution Policy</th>
                      <th className="px-3 py-2.5">Last Run</th>
                      <th className="px-5 py-2.5 text-right">Policy Toggle</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                    {filtered.map((plugin) => {
                      const id = plugin.id ?? plugin.name;
                      const status = getImplementationStatus(plugin);
                      const isExecutable = plugin.executable === true && status === 'implemented';
                      const isIncomplete = status === 'implemented' && plugin.completeness === 'incomplete';
                      const isEnabled = isExecutable && !disabledSet.has(id);
                      const isSelected = id === selectedId;
                      const paramCount = Object.keys(plugin.configurationSchema ?? {}).length;
                      const lastExec =
                        lastExecutionByScanner.get(id) ??
                        lastExecutionByScanner.get(plugin.name);

                      return (
                        <tr
                          key={id}
                          data-testid={`plugin-row-${id}`}
                          onClick={() => {
                            setSelectedPluginId(id);
                            setShowTechnicalDetails(false);
                          }}
                          className={`cursor-pointer transition-colors ${
                            isSelected
                              ? 'bg-blue-50/70 dark:bg-blue-950/30'
                              : isExecutable
                                ? 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                                : 'bg-slate-50/40 hover:bg-slate-100/50 dark:bg-slate-900/40 dark:hover:bg-slate-800/30'
                          }`}
                        >
                          <td className="px-5 py-3">
                            <div className="flex items-center gap-2">
                              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                                {plugin.displayName || plugin.name}
                              </span>
                              {paramCount > 0 && isExecutable && (
                                <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                                  · {paramCount} cfg
                                </span>
                              )}
                            </div>
                            <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                              {id} · {plugin.category}
                            </div>
                          </td>
                          <td className="px-3 py-3 text-xs whitespace-nowrap">
                            {status === 'implemented' ? (
                              isIncomplete ? (
                                <span
                                  title={plugin.completenessNote}
                                  className="font-medium text-amber-700 dark:text-amber-400"
                                >
                                  Implemented — Incomplete
                                </span>
                              ) : (
                                <span className="font-medium text-emerald-700 dark:text-emerald-400">
                                  Implemented — Verified
                                </span>
                              )
                            ) : status === 'unavailable' ? (
                              <span className="font-medium text-red-700 dark:text-red-400">
                                Unavailable
                              </span>
                            ) : (
                              <span className="font-medium text-slate-500 dark:text-slate-400">
                                Planned
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-3 text-xs whitespace-nowrap">
                            {!isExecutable ? (
                              <span className="text-slate-400">
                                {status === 'unavailable' ? 'Non-Executable (Unavailable)' : 'Non-Executable (Planned)'}
                              </span>
                            ) : isEnabled ? (
                              <span className="font-semibold text-slate-900 dark:text-slate-100">Eligible</span>
                            ) : (
                              <span className="text-slate-500 dark:text-slate-400">Disabled by Policy</span>
                            )}
                          </td>
                          <td className="px-3 py-3 text-xs whitespace-nowrap font-mono tabular-nums text-slate-600 dark:text-slate-400">
                            {lastExec
                              ? `${lastExec.outcome} · ${lastExec.findingsCount} finding${lastExec.findingsCount === 1 ? '' : 's'}`
                              : 'Not yet run'}
                          </td>
                          <td
                            className="px-5 py-3 text-right whitespace-nowrap"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <button
                              type="button"
                              role="switch"
                              disabled={!isExecutable}
                              aria-checked={isEnabled}
                              aria-label={
                                isExecutable
                                  ? `Toggle ${plugin.displayName || id}`
                                  : `${plugin.displayName || id} is ${status}`
                              }
                              onClick={() => {
                                if (isExecutable) onTogglePlugin(id);
                              }}
                              className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors focus:outline-none focus:ring-2 focus:ring-slate-900 focus:ring-offset-2 ${
                                !isExecutable
                                  ? 'cursor-not-allowed bg-slate-200 dark:bg-slate-700 opacity-60'
                                  : isEnabled
                                    ? 'cursor-pointer bg-slate-900 dark:bg-blue-600' : 'cursor-pointer bg-slate-300'
                              }`}
                            >
                              <span
                                className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                                  isEnabled ? 'translate-x-4.5' : 'translate-x-1'
                                }`}
                              />
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Right: Detailed Module Information & Dynamic Configuration Panel */}
          <aside
            className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-6 self-start dark:bg-[#111827] dark:border-slate-800"
            data-testid="plugin-detail-panel"
          >
            {!selectedPlugin ? (
              <div className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
                Select a module from the registry to view technical metadata and configuration controls.
              </div>
            ) : (
              <div className="space-y-5">
                <div className="border-b border-slate-200 pb-4 dark:border-slate-800">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                        {selectedPlugin.displayName || selectedPlugin.name}
                      </h2>
                      <div className="mt-0.5 font-mono text-xs text-slate-500 dark:text-slate-400">
                        ID: {selectedId}
                      </div>
                    </div>
                    <div className="shrink-0 text-right text-xs">
                      <div
                        className={
                          selectedStatus === 'implemented'
                            ? selectedPlugin.completeness === 'incomplete'
                              ? 'font-semibold text-amber-700 dark:text-amber-400' : 'font-semibold text-emerald-700 dark:text-emerald-400'
                            : selectedStatus === 'unavailable'
                              ? 'font-semibold text-red-700 dark:text-red-400' : 'font-semibold text-slate-500 dark:text-slate-400'
                        }
                      >
                        {selectedStatus === 'implemented'
                          ? selectedPlugin.completeness === 'incomplete'
                            ? 'Implemented — Incomplete'
                            : 'Implemented — Verified'
                          : selectedStatus === 'unavailable'
                            ? 'Unavailable'
                            : 'Planned'}
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                        {selectedExecutable
                          ? selectedEnabled
                            ? 'Eligible'
                            : 'Disabled by Policy'
                          : 'Non-Executable'}
                      </div>
                    </div>
                  </div>
                  <p className="mt-3 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                    {selectedPlugin.description}
                  </p>
                </div>

                {selectedExecutable && selectedPlugin.completeness === 'incomplete' && (
                  <div className="rounded-md border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200">
                    <strong className="font-semibold text-amber-950">
                      Incomplete Baseline Coverage:
                    </strong>{' '}
                    {selectedPlugin.completenessNote ||
                      'This module executes a baseline read-only subset and requires expanded coverage in a future release.'}
                  </div>
                )}

                {!selectedExecutable && (
                  <div className="rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs text-slate-700 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-300">
                    <strong className="font-semibold text-slate-900 dark:text-slate-100">
                      Not Executable in Current Stage:
                    </strong>{' '}
                    {selectedPlugin.unavailableReason ||
                      'This module is cataloged as planned metadata only and will not execute during assessments.'}
                  </div>
                )}

                <dl className="grid grid-cols-2 gap-x-4 gap-y-3 rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-4 text-xs dark:border-slate-800">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Version</dt>
                    <dd className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                      v{selectedPlugin.version}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Category</dt>
                    <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                      {selectedPlugin.category}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Risk Level</dt>
                    <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                      {selectedPlugin.riskLevel ?? 'Low'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Execution Mode</dt>
                    <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                      {selectedPlugin.executionMode ?? 'passive'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Supported Profiles</dt>
                    <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                      {(selectedPlugin.supportedProfiles ?? ['passive']).join(', ')}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Config Requirements</dt>
                    <dd className="mt-0.5 text-slate-900 dark:text-slate-100">
                      {Object.keys(selectedPlugin.configurationSchema ?? {}).length === 0
                        ? 'None (Fixed Safe Defaults)'
                        : `${Object.keys(selectedPlugin.configurationSchema ?? {}).length} validated field(s)`}
                    </dd>
                  </div>
                </dl>

                {/* Dynamic Configuration UI */}
                <DynamicModuleConfigForm
                  plugin={selectedPlugin}
                  savedSettings={selectedId ? moduleSettings[selectedId] : undefined}
                  onSaveValidated={onSaveModuleSettings}
                />

                {/* Expandable Technical Details */}
                <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
                  <button
                    type="button"
                    onClick={() => setShowTechnicalDetails((prev) => !prev)}
                    className="flex w-full items-center justify-between text-xs font-semibold text-slate-800 hover:text-slate-950 dark:text-slate-200"
                  >
                    <span className="inline-flex items-center gap-1.5">
                      <ShieldCheck className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
                      <span>Technical Details &amp; Schema Definition</span>
                    </span>
                    {showTechnicalDetails ? (
                      <ChevronDown className="h-4 w-4 text-slate-500 dark:text-slate-400" />
                    ) : (
                      <ChevronRight className="h-4 w-4 text-slate-500 dark:text-slate-400" />
                    )}
                  </button>

                  {showTechnicalDetails && (
                    <div className="mt-3 space-y-2.5 text-xs text-slate-600 dark:text-slate-400">
                      <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                        <div>
                          <span className="text-slate-400">Source: </span>
                          <span className="text-slate-800 dark:text-slate-200">{selectedPlugin.source}</span>
                        </div>
                        <div>
                          <span className="text-slate-400">Passive Only: </span>
                          <span className="text-slate-800 dark:text-slate-200">
                            {selectedPlugin.passiveOnly !== false ? 'true' : 'false'}
                          </span>
                        </div>
                        <div>
                          <span className="text-slate-400">Enabled By Default: </span>
                          <span className="text-slate-800 dark:text-slate-200">
                            {selectedPlugin.enabledByDefault ? 'true' : 'false'}
                          </span>
                        </div>
                        <div>
                          <span className="text-slate-400">Boundary: </span>
                          <span className="text-slate-800 dark:text-slate-200">Central Snapshot Only</span>
                        </div>
                      </div>
                      <pre className="max-h-56 overflow-auto rounded-md bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-200">
                        {JSON.stringify(
                          {
                            id: selectedId,
                            implementationStatus: selectedStatus,
                            completeness: selectedPlugin.completeness,
                            auditClassification: selectedPlugin.auditClassification,
                            executable: selectedExecutable,
                            configurationSchema: selectedPlugin.configurationSchema ?? {},
                          },
                          null,
                          2
                        )}
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
