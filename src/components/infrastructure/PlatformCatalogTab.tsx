import { useEffect, useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Search, Server } from 'lucide-react';
import type {
  AdapterImplementationStatus,
  InfrastructureAdapterMetadata,
  InfrastructurePlatform,
  PlatformFamilyId,
} from '../../infrastructure/types';

interface PlatformCatalogTabProps {
  platforms: InfrastructurePlatform[];
  adapters: InfrastructureAdapterMetadata[];
  loading: boolean;
  onCreateProfileForAdapter: (adapter: InfrastructureAdapterMetadata) => void;
}

const METHOD_LABELS: Record<string, string> = {
  https_rest: 'HTTPS / REST API',
  offline_snapshot: 'Offline Snapshot',
  ssh: 'SSH (Host-Key Verified)',
  winrm: 'WinRM (HTTPS 5986)',
  ldaps: 'LDAPS (TLS 636)',
};

function formatStatusLabel(status: AdapterImplementationStatus): string {
  switch (status) {
    case 'implemented':
      return 'Implemented';
    case 'partially_implemented':
      return 'Partially Implemented';
    case 'unavailable':
      return 'Unavailable';
    default:
      return 'Planned';
  }
}

function formatVerificationLabel(adapter: InfrastructureAdapterMetadata): string {
  const v = adapter.verificationStatus;
  if (!v) return 'Not externally verified';
  if (v.realVendorIntegrationTested || v.verificationTier === 'vendor_verified') {
    return 'Vendor verified';
  }
  if (v.stagingVerified || v.verificationTier === 'staging_verified') {
    return 'Staging verified · Not vendor verified';
  }
  if (v.loopbackIntegrationTested || v.verificationTier === 'loopback_verified') {
    return 'Loopback + mock · Not externally verified';
  }
  if (v.mockIntegrationTested || v.verificationTier === 'mock_verified') {
    return 'Mock-verified · Not externally verified';
  }
  if (v.unitTested) return 'Unit-tested · Not externally verified';
  return 'Not tested';
}

function formatLastValidation(ts?: string | null): string {
  if (!ts) return 'Never validated';
  const parsed = new Date(ts);
  if (Number.isNaN(parsed.getTime())) return 'Never validated';
  return parsed.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function PlatformCatalogTab({
  platforms,
  adapters,
  loading,
  onCreateProfileForAdapter,
}: PlatformCatalogTabProps) {
  const [query, setQuery] = useState('');
  const [selectedPlatform, setSelectedPlatform] = useState<'all' | PlatformFamilyId>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | AdapterImplementationStatus>('all');
  const [selectedAdapterId, setSelectedAdapterId] = useState<string | null>(null);
  const [showSchema, setShowSchema] = useState(false);

  const filteredAdapters = useMemo(() => {
    const q = query.trim().toLowerCase();
    return adapters.filter((adapter) => {
      if (selectedPlatform !== 'all' && adapter.platformFamily !== selectedPlatform) return false;
      if (statusFilter !== 'all' && adapter.implementationStatus !== statusFilter) return false;
      if (!q) return true;
      return (
        adapter.id.toLowerCase().includes(q) ||
        adapter.displayName.toLowerCase().includes(q) ||
        adapter.description.toLowerCase().includes(q) ||
        adapter.supportedProducts.some((p) => p.toLowerCase().includes(q)) ||
        (adapter.supportedVendors ?? []).some((v) => v.toLowerCase().includes(q)) ||
        adapter.supportedConnectionMethods.some((m) => m.toLowerCase().includes(q))
      );
    });
  }, [adapters, query, selectedPlatform, statusFilter]);

  useEffect(() => {
    if (adapters.length === 0) {
      setSelectedAdapterId(null);
      return;
    }
    if (!selectedAdapterId || !adapters.some((a) => a.id === selectedAdapterId)) {
      setSelectedAdapterId(adapters[0].id);
    }
  }, [adapters, selectedAdapterId]);

  const selectedAdapter = useMemo(
    () => adapters.find((a) => a.id === selectedAdapterId) ?? null,
    [adapters, selectedAdapterId]
  );

  const platformNameMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of platforms) map.set(p.id, p.name);
    return map;
  }, [platforms]);

  return (
    <div className="space-y-6">
      {/* 9 Platform Families Selector Grid */}
      <section aria-label="Supported platform families" className="rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Platform Families ({platforms.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Select a platform family to filter the 11 read-only Base Infrastructure Adapters. Implementation status and external verification status are reported separately.
            </p>
          </div>
          {selectedPlatform !== 'all' && (
            <button
              type="button"
              onClick={() => setSelectedPlatform('all')}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
            >
              Show All Platforms
            </button>
          )}
        </div>

        {loading ? (
          <div className="grid grid-cols-1 divide-y divide-slate-100 sm:grid-cols-3 sm:divide-x dark:divide-slate-800/70">
            {[0, 1, 2].map((i) => (
              <div key={i} className="p-4 animate-pulse space-y-2">
                <div className="h-4 w-32 rounded bg-slate-200 dark:bg-slate-800" />
                <div className="h-3 w-48 rounded bg-slate-100 dark:bg-slate-800/80" />
              </div>
            ))}
          </div>
        ) : (
          <div className="grid grid-cols-1 divide-y divide-slate-200 sm:grid-cols-2 lg:grid-cols-3 lg:divide-y-0 dark:divide-slate-800">
            {platforms.map((platform) => {
              const isActive = selectedPlatform === platform.id;
              const implCount = platform.implementedAdapterCount ?? 0;
              const planCount = platform.plannedAdapterCount ?? 0;
              return (
                <button
                  key={platform.id}
                  type="button"
                  onClick={() =>
                    setSelectedPlatform((prev) => (prev === platform.id ? 'all' : platform.id))
                  }
                  aria-pressed={isActive}
                  className={`flex flex-col items-start justify-between gap-2 border-b border-r border-slate-100 p-4 text-left transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 dark:border-slate-800/70 ${
                    isActive ? 'bg-slate-900 text-white dark:bg-blue-600' : 'bg-white hover:bg-slate-50 text-slate-900 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:text-slate-100'
                  }`}
                >
                  <div className="w-full">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold">{platform.name}</span>
                      <span
                        className={`font-mono text-[11px] tabular-nums ${
                          isActive ? 'text-slate-300' : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {implCount} implemented
                        {planCount > 0 ? ` · ${planCount} planned` : ''}
                      </span>
                    </div>
                    <p
                      className={`mt-1 line-clamp-2 text-[11px] leading-relaxed ${
                        isActive ? 'text-slate-300' : 'text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      {platform.description}
                    </p>
                  </div>
                  <div
                    className={`font-mono text-[10px] ${
                      isActive ? 'text-slate-400' : 'text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {platform.supportedConnectionMethods.map((m) => METHOD_LABELS[m] ?? m).join(' · ')}
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>

      {/* Master-Detail Adapter Catalog */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <section className="lg:col-span-7 rounded-lg border border-slate-200 bg-white overflow-hidden dark:bg-[#111827] dark:border-slate-800">
          <div className="space-y-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <div className="relative flex-1">
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  aria-label="Search infrastructure adapters"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search adapters by name, ID, vendor, product, or transport..."
                  className="w-full rounded-md border border-slate-300 bg-white py-1.5 pl-9 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
                />
              </div>
              <div className="flex items-center gap-1" role="group" aria-label="Filter by status">
                {(
                  [
                    ['all', 'All'],
                    ['implemented', 'Implemented'],
                    ['planned', 'Planned'],
                    ['unavailable', 'Unavailable'],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setStatusFilter(val)}
                    className={`whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                      statusFilter === val
                        ? 'bg-slate-900 text-white dark:bg-blue-600' : 'border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 hover:text-slate-900 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-800 dark:text-slate-400 dark:hover:text-slate-100'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {filteredAdapters.length === 0 ? (
            <div className="px-6 py-12 text-center">
              <Server className="mx-auto h-8 w-8 text-slate-300" aria-hidden="true" />
              <p className="mt-3 text-sm text-slate-600 dark:text-slate-400">
                No infrastructure adapters match the current filters.
              </p>
              <button
                type="button"
                onClick={() => {
                  setQuery('');
                  setSelectedPlatform('all');
                  setStatusFilter('all');
                }}
                className="mt-3 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
              >
                Reset Filters
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400">
                    <th className="px-5 py-2.5">Adapter</th>
                    <th className="px-3 py-2.5">Platform</th>
                    <th className="px-3 py-2.5">Transports</th>
                    <th className="px-5 py-2.5 text-right">Implementation / Verification</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {filteredAdapters.map((adapter) => {
                    const isSelected = adapter.id === selectedAdapterId;
                    return (
                      <tr
                        key={adapter.id}
                        data-testid={`infra-adapter-row-${adapter.id}`}
                        onClick={() => {
                          setSelectedAdapterId(adapter.id);
                          setShowSchema(false);
                        }}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-slate-100/90 dark:bg-slate-800/70'
                            : adapter.executable
                              ? 'hover:bg-slate-50 dark:hover:bg-slate-800/60' : 'bg-slate-50/40 dark:bg-slate-900/40 hover:bg-slate-100/50'
                        }`}
                      >
                        <td className="px-5 py-3">
                          <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                            {adapter.displayName}
                          </div>
                          <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{adapter.id}</div>
                        </td>
                        <td className="px-3 py-3 text-xs text-slate-700 whitespace-nowrap dark:text-slate-300">
                          {platformNameMap.get(adapter.platformFamily) ?? adapter.platformFamily}
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                          {adapter.supportedConnectionMethods.join(', ')}
                        </td>
                        <td className="px-5 py-3 text-right text-xs whitespace-nowrap">
                          <div
                            className={
                              adapter.executable
                                ? 'font-semibold text-slate-900'
                                : adapter.implementationStatus === 'unavailable'
                                  ? 'font-semibold text-red-700 dark:text-red-400' : 'font-medium text-slate-500 dark:text-slate-400'
                            }
                          >
                            {formatStatusLabel(adapter.implementationStatus)}
                          </div>
                          <div
                            className={
                              adapter.verificationStatus?.realVendorIntegrationTested
                                ? 'text-[10px] font-medium text-emerald-700 dark:text-emerald-400' : 'text-[10px] font-medium text-amber-800 dark:text-amber-300'
                            }
                          >
                            {formatVerificationLabel(adapter)}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Right: Adapter Detail Inspector */}
        <aside
          className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-6 self-start dark:bg-[#111827] dark:border-slate-800"
          data-testid="infra-adapter-detail"
        >
          {!selectedAdapter ? (
            <div className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
              Select an infrastructure adapter to inspect capabilities, transports, verification posture, and permission requirements.
            </div>
          ) : (
            <div className="space-y-5">
              <div className="border-b border-slate-200 pb-4 dark:border-slate-800">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">
                      {selectedAdapter.displayName}
                    </h3>
                    <div className="mt-0.5 font-mono text-xs text-slate-500 dark:text-slate-400">
                      {selectedAdapter.id} · v{selectedAdapter.version}
                    </div>
                  </div>
                  <div className="shrink-0 text-right text-xs">
                    <div
                      className={
                        selectedAdapter.executable
                          ? 'font-semibold text-slate-900 dark:text-slate-100' : 'font-semibold text-slate-500 dark:text-slate-400'
                      }
                    >
                      {formatStatusLabel(selectedAdapter.implementationStatus)}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      {selectedAdapter.supportsReadOnly ? 'Read-Only Enforced' : 'Restricted'}
                    </div>
                  </div>
                </div>
                <p className="mt-3 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {selectedAdapter.description}
                </p>
              </div>

              {/* Explicit Verification Posture Panel (Strictly Separated from Implementation Status) */}
              {selectedAdapter.verificationStatus && (
                <div
                  data-testid="adapter-verification-panel"
                  className="rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-xs space-y-2.5 dark:bg-[#0D1424] dark:border-slate-800"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2 dark:border-slate-800">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      Verification &amp; Interoperability Status
                    </span>
                    <span
                      className={`font-mono text-[11px] font-medium ${
                        selectedAdapter.verificationStatus.realVendorIntegrationTested
                          ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-800 dark:text-amber-300'
                      }`}
                    >
                      {formatVerificationLabel(selectedAdapter)}
                    </span>
                  </div>
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[11px]">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Implementation Status</dt>
                      <dd className="font-medium text-slate-900 dark:text-slate-100">
                        {formatStatusLabel(selectedAdapter.implementationStatus)}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Unit Test Status</dt>
                      <dd className="font-mono text-slate-900 dark:text-slate-100">
                        {selectedAdapter.verificationStatus.unitTested ? 'Passed' : 'Not run'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Mock / Loopback Status</dt>
                      <dd className="font-mono text-slate-900 dark:text-slate-100">
                        {selectedAdapter.verificationStatus.loopbackIntegrationTested
                          ? 'Loopback + Mock Verified'
                          : selectedAdapter.verificationStatus.mockIntegrationTested
                            ? 'Mock Verified'
                            : 'Not tested'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Staging Verification</dt>
                      <dd
                        className={`font-mono ${
                          selectedAdapter.verificationStatus.stagingVerified
                            ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-800 dark:text-amber-300'
                        }`}
                      >
                        {selectedAdapter.verificationStatus.stagingVerified
                          ? 'Verified'
                          : 'Not Verified'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Real Vendor Verification</dt>
                      <dd
                        className={`font-mono ${
                          selectedAdapter.verificationStatus.realVendorIntegrationTested
                            ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-800 dark:text-amber-300'
                        }`}
                      >
                        {selectedAdapter.verificationStatus.realVendorIntegrationTested
                          ? 'Verified'
                          : 'Not Verified'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Last Successful Validation</dt>
                      <dd className="font-mono text-slate-700 dark:text-slate-300">
                        {formatLastValidation(
                          selectedAdapter.verificationStatus.lastSuccessfulValidationAt
                        )}
                      </dd>
                    </div>
                  </dl>
                  {selectedAdapter.verificationStatus.supportedVendorVersions &&
                    selectedAdapter.verificationStatus.supportedVendorVersions.length > 0 && (
                      <div className="border-t border-slate-200 pt-2 dark:border-slate-800">
                        <div className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
                          Target Vendor &amp; Version Scope
                        </div>
                        <ul className="mt-1 space-y-0.5 text-[11px] text-slate-700 list-disc pl-4 dark:text-slate-300">
                          {selectedAdapter.verificationStatus.supportedVendorVersions.map((ver) => (
                            <li key={ver}>{ver}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  {selectedAdapter.verificationStatus.externalVerificationNote && (
                    <p className="border-t border-slate-200 pt-2 text-[11px] leading-relaxed text-slate-600 dark:border-slate-800 dark:text-slate-400">
                      {selectedAdapter.verificationStatus.externalVerificationNote}
                    </p>
                  )}
                </div>
              )}

              <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-b border-slate-200 pb-4 text-xs dark:border-slate-800">
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Platform Family</dt>
                  <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                    {platformNameMap.get(selectedAdapter.platformFamily) ??
                      selectedAdapter.platformFamily}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Connection Methods</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                    {selectedAdapter.supportedConnectionMethods.join(', ')}
                  </dd>
                </div>
                {selectedAdapter.supportedProtocols && selectedAdapter.supportedProtocols.length > 0 && (
                  <div className="col-span-2">
                    <dt className="text-slate-500 dark:text-slate-400">Protocols</dt>
                    <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                      {selectedAdapter.supportedProtocols.join(' · ')}
                    </dd>
                  </div>
                )}
                {selectedAdapter.supportedVendors && selectedAdapter.supportedVendors.length > 0 && (
                  <div className="col-span-2">
                    <dt className="text-slate-500 dark:text-slate-400">Supported Vendor Connectors</dt>
                    <dd className="mt-0.5 font-mono text-slate-800 dark:text-slate-200">
                      {selectedAdapter.supportedVendors.join(' · ')}
                    </dd>
                  </div>
                )}
                <div className="col-span-2">
                  <dt className="text-slate-500 dark:text-slate-400">Supported Products</dt>
                  <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                    {selectedAdapter.supportedProducts.join(' · ')}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-slate-500 dark:text-slate-400">Credential Requirements</dt>
                  <dd className="mt-0.5 font-mono text-slate-800 dark:text-slate-200">
                    {selectedAdapter.requiredCredentialCategories.join(' · ')}
                  </dd>
                </div>
              </dl>

              <div>
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">Required Permissions</h4>
                <ul className="mt-2 space-y-1 text-xs text-slate-600 list-disc pl-4 dark:text-slate-400">
                  {selectedAdapter.requiredPermissions.map((perm) => (
                    <li key={perm}>{perm}</li>
                  ))}
                </ul>
              </div>

              {selectedAdapter.collectionLimitations &&
                selectedAdapter.collectionLimitations.length > 0 && (
                  <div>
                    <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">Known Limitations</h4>
                    <ul className="mt-2 space-y-1 text-xs text-slate-600 list-disc pl-4 dark:text-slate-400">
                      {selectedAdapter.collectionLimitations.map((lim) => (
                        <li key={lim}>{lim}</li>
                      ))}
                    </ul>
                  </div>
                )}

              <div>
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">Declared Capabilities</h4>
                <div className="mt-2 divide-y divide-slate-100 border-t border-b border-slate-100 dark:border-slate-800/70 dark:divide-slate-800/70">
                  {selectedAdapter.capabilities.map((cap) => (
                    <div key={cap.id} className="py-2">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-medium text-slate-900 dark:text-slate-100">{cap.name}</span>
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {cap.operation}
                        </span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">{cap.description}</p>
                    </div>
                  ))}
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => onCreateProfileForAdapter(selectedAdapter)}
                  disabled={!selectedAdapter.executable}
                  className="rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45 dark:bg-blue-600 dark:hover:bg-blue-500"
                >
                  {selectedAdapter.executable
                    ? 'Configure Connection Profile'
                    : 'Not Available for Execution Yet'}
                </button>
              </div>

              {/* Progressive Disclosure for Raw Contract Metadata */}
              <div className="border-t border-slate-200 pt-3 dark:border-slate-800">
                <button
                  type="button"
                  aria-expanded={showSchema}
                  onClick={() => setShowSchema((prev) => !prev)}
                  className="flex w-full items-center justify-between text-xs font-medium text-slate-700 hover:text-slate-950 dark:text-slate-300"
                >
                  <span>Adapter Contract &amp; Configuration Schema</span>
                  {showSchema ? (
                    <ChevronDown className="h-4 w-4 text-slate-500 dark:text-slate-400" aria-hidden="true" />
                  ) : (
                    <ChevronRight className="h-4 w-4 text-slate-500 dark:text-slate-400" aria-hidden="true" />
                  )}
                </button>
                {showSchema && (
                  <pre className="mt-2.5 max-h-52 overflow-auto rounded-md bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-200">
                    {JSON.stringify(
                      {
                        id: selectedAdapter.id,
                        executable: selectedAdapter.executable,
                        implementationStatus: selectedAdapter.implementationStatus,
                        verificationStatus: selectedAdapter.verificationStatus,
                        configurationSchema: selectedAdapter.configurationSchema,
                      },
                      null,
                      2
                    )}
                  </pre>
                )}
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
