import { useMemo, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  BookOpen,
  FileCode2,
  Lock,
  Play,
  Search,
  ShieldAlert,
  Terminal,
  X,
} from 'lucide-react';
import type {
  AssessmentModuleDescriptor,
  AssessmentModuleStatus,
  AssessmentPlatformDomain,
} from '../../infrastructure/modules/types';
import {
  type DomainCatalogSummary,
  filterDomainModules,
  getModuleExecutionSummary,
} from './domainCatalogUtils';
import { DomainIcon } from './DomainIcon';
import { ModuleList } from './ModuleList';
import { ModuleStatusIndicator } from './ModuleStatusIndicator';
import { OfflineAdAssessmentPanel } from './OfflineAdAssessmentPanel';
import { OfflineCloudM365AssessmentPanel } from './OfflineCloudM365AssessmentPanel';
import { OfflineKubernetesAssessmentPanel } from './OfflineKubernetesAssessmentPanel';
import { OfflineLinuxAssessmentPanel } from './OfflineLinuxAssessmentPanel';
import { OfflineNetworkAssessmentPanel } from './OfflineNetworkAssessmentPanel';
import { OfflineStorageBackupAssessmentPanel } from './OfflineStorageBackupAssessmentPanel';
import { OfflineVmwareAssessmentPanel } from './OfflineVmwareAssessmentPanel';
import { OfflineWindowsAssessmentPanel } from './OfflineWindowsAssessmentPanel';

interface DomainDetailViewProps {
  domain: DomainCatalogSummary;
  allDomains: readonly DomainCatalogSummary[];
  selectedModuleId: string | null;
  onSelectModule: (moduleId: string) => void;
  onBackToOverview: () => void;
  onSwitchDomain: (domainId: AssessmentPlatformDomain) => void;
  authToken: string | null;
  operatorId: string | null;
  onRequestAuth: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}

function getExecutionBoundaryCopy(mod: AssessmentModuleDescriptor): string {
  if (!mod.executable) {
    return (
      mod.unavailableReason ||
      'This module is cataloged as planned and has no live collection or security-check implementation yet. The backend execution runner enforces HTTP 501 NOT_IMPLEMENTED.'
    );
  }
  if (mod.platformFamily === 'windows') {
    return 'Implemented for read-only offline Windows evidence bundles (sovaeye.windows.offline_bundle v1.0.0 / v1.1.0 / v1.2.0). Remote WinRM and agent execution remain strictly planned.';
  }
  if (mod.platformFamily === 'identity_infrastructure') {
    return mod.id === 'idp_sso_mfa_conditional_access'
      ? 'Implemented for explicit read-only offline IdP configuration exports (sovaeye.idp.sso_mfa v1.0.0). Live remote IdP API collection and agent execution remain strictly planned.'
      : 'Implemented for read-only offline Active Directory evidence bundles (sovaeye.ad_identity.offline_bundle v1.0.0 / v1.1.0). Remote WinRM/LDAPS and agent execution remain strictly planned.';
  }
  if (mod.platformFamily === 'vmware') {
    return 'Implemented for read-only offline VMware vCenter and ESXi evidence bundles (sovaeye.vmware.offline_bundle v1.0.0). Remote vCenter REST/SSH/PowerCLI and agent execution remain strictly planned.';
  }
  if (mod.platformFamily === 'network_devices') {
    return 'Implemented for read-only sanitized offline Network & Firewall configuration bundles (sovaeye.network_firewall.offline_bundle v1.0.0). Remote device REST/SSH remains planned (HTTP 501) and closed-appliance agent execution is unsupported (HTTP 501).';
  }
  if (mod.platformFamily === 'containers_orchestration') {
    return 'Implemented for read-only sanitized offline Containers & Kubernetes cluster evidence bundles (sovaeye.containers_kubernetes.offline_bundle v1.0.0–v1.1.0). Live Kubernetes API REST and agent execution remain strictly planned (HTTP 501).';
  }
  if (mod.platformFamily === 'cloud_platforms') {
    return 'Implemented for read-only sanitized offline Cloud & Microsoft 365 evidence bundles (sovaeye.cloud_m365.offline_bundle v1.0.0–v1.1.0). Live cloud API / Microsoft Graph REST and agent execution remain strictly planned (HTTP 501).';
  }
  if (mod.platformFamily === 'storage_backup') {
    return 'Implemented for read-only sanitized offline Storage & Backup evidence bundles (sovaeye.storage_backup.offline_bundle v1.0.0). Live backup/NAS APIs, share mounting, file reads, and agent execution remain strictly blocked or planned (HTTP 501).';
  }
  return 'Implemented for read-only offline Linux evidence bundles (sovaeye.linux.offline_bundle v1.0.0 / v1.1.0). Remote SSH and agent execution remain strictly planned.';
}

export function DomainDetailView({
  domain,
  allDomains,
  selectedModuleId,
  onSelectModule,
  onBackToOverview,
  onSwitchDomain,
  authToken,
  operatorId,
  onRequestAuth,
}: DomainDetailViewProps) {
  const [domainQuery, setDomainQuery] = useState('');
  const [domainStatus, setDomainStatus] = useState<'all' | AssessmentModuleStatus>('all');
  const [showSchemaDetails, setShowSchemaDetails] = useState(false);

  const filteredModules = useMemo(
    () =>
      filterDomainModules(domain.modules, {
        query: domainQuery,
        status: domainStatus,
      }),
    [domain.modules, domainQuery, domainStatus]
  );

  const activeModule = useMemo(() => {
    if (selectedModuleId) {
      const match = filteredModules.find((m) => m.id === selectedModuleId);
      if (match) return match;
    }
    return filteredModules[0] ?? null;
  }, [filteredModules, selectedModuleId]);

  const resetDomainFilters = () => {
    setDomainQuery('');
    setDomainStatus('all');
  };

  return (
    <div
      className="space-y-5"
      data-testid={`domain-detail-${domain.id}`}
    >
      {/* Breadcrumb & Quick Domain Switcher */}
      <nav
        aria-label="Domain breadcrumb"
        className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between"
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            type="button"
            data-testid="back-to-domains-button"
            onClick={onBackToOverview}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50 hover:text-slate-900 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300 dark:hover:text-slate-100"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            <span>All Enterprise Domains</span>
          </button>
          <span className="text-slate-400" aria-hidden="true">
            /
          </span>
          <span className="font-semibold text-slate-900 dark:text-slate-100">{domain.name}</span>
        </div>

        <div className="flex items-center gap-2">
          <label
            htmlFor="domain-quick-switcher"
            className="text-[11px] font-medium text-slate-500 dark:text-slate-400"
          >
            Switch domain
          </label>
          <select
            id="domain-quick-switcher"
            data-testid="domain-quick-switcher"
            value={domain.id}
            onChange={(e) => {
              setDomainQuery('');
              setDomainStatus('all');
              setShowSchemaDetails(false);
              onSwitchDomain(e.target.value as AssessmentPlatformDomain);
            }}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-500 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-200"
          >
            {allDomains.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name} ({d.implemented}/{d.total})
              </option>
            ))}
          </select>
        </div>
      </nav>

      {/* Domain Header Banner */}
      <section
        aria-label={`${domain.name} domain summary`}
        className="rounded-lg border border-slate-200 bg-white p-5 dark:bg-[#111827] dark:border-slate-800"
      >
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
          <div className="flex items-start gap-3.5">
            <div
              className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-md border ${
                domain.isPlannedOnly
                  ? 'border-slate-200 bg-slate-50 text-slate-500 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400' : 'border-slate-200 bg-slate-900 text-white dark:bg-blue-600 dark:border-slate-800'
              }`}
            >
              <DomainIcon iconKey={domain.uiMeta.iconKey} className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                <h2 className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100">
                  {domain.name}
                </h2>
                <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                  {domain.uiMeta.workflowLabel}
                </span>
              </div>
              <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                {domain.uiMeta.workflowSummary}
              </p>
            </div>
          </div>

          {/* Domain Progress Metrics */}
          <div className="w-full shrink-0 lg:w-64">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-600 dark:text-slate-400">Domain Coverage</span>
              <span
                data-testid="domain-detail-counts"
                className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100"
              >
                {domain.implemented}/{domain.total} implemented ({domain.progressPercent}%)
              </span>
            </div>
            <div
              className="mt-1.5 h-2 w-full overflow-hidden rounded-sm bg-slate-100 dark:bg-slate-800/80"
              role="progressbar"
              aria-label={`${domain.name} implementation progress`}
              aria-valuenow={domain.progressPercent}
              aria-valuemin={0}
              aria-valuemax={100}
            >
              <div
                className={`h-full ${
                  domain.isPlannedOnly ? 'bg-slate-300' : 'bg-emerald-600'
                }`}
                style={{ width: `${domain.progressPercent}%` }}
              />
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
              <span>{domain.total} total</span>
              <span aria-hidden="true">·</span>
              <span className="text-emerald-700 dark:text-emerald-400">{domain.implemented} live</span>
              <span aria-hidden="true">·</span>
              <span>{domain.planned} planned</span>
            </div>
          </div>
        </div>

        {/* Execution & Evidence Boundary Notice */}
        <div className="mt-4 flex flex-col gap-2 border-t border-slate-100 pt-3.5 text-[11px] text-slate-600 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800/70 dark:text-slate-400">
          <p>{domain.uiMeta.evidenceBoundaryNote}</p>
          {domain.uiMeta.collectorReference && (
            <div className="inline-flex shrink-0 items-center gap-1.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
              <Terminal className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" aria-hidden="true" />
              <span>{domain.uiMeta.collectorReference}</span>
            </div>
          )}
        </div>
      </section>

      {/* Domain-Scoped Search & Status Filter */}
      <div className="rounded-lg border border-slate-200 bg-white p-3.5 dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="text"
              role="searchbox"
              data-testid="domain-module-search"
              aria-label={`Search modules inside ${domain.name}`}
              value={domainQuery}
              onChange={(e) => setDomainQuery(e.target.value)}
              placeholder={`Filter ${domain.total} modules in ${domain.name} by title, ID, or control...`}
              className="w-full rounded-md border border-slate-300 bg-white py-1.5 pl-8 pr-8 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
            {domainQuery && (
              <button
                type="button"
                aria-label="Clear domain search"
                onClick={() => setDomainQuery('')}
                className="absolute right-2.5 top-2 text-slate-400 hover:text-slate-700"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </div>

          <div
            role="group"
            aria-label={`Filter ${domain.name} modules by status`}
            className="flex flex-wrap items-center gap-1"
          >
            {(
              [
                ['all', 'All'],
                ['implemented', 'Implemented'],
                ['partial', 'Partial'],
                ['planned', 'Planned'],
                ['unsupported', 'Unsupported'],
              ] as const
            ).map(([statusKey, label]) => {
              const active = domainStatus === statusKey;
              return (
                <button
                  key={statusKey}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setDomainStatus(statusKey)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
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

        {(domainQuery.trim() !== '' || domainStatus !== 'all') && (
          <div className="mt-2.5 flex items-center justify-between border-t border-slate-100 pt-2 text-[11px] text-slate-500 dark:border-slate-800/70 dark:text-slate-400">
            <span className="font-mono tabular-nums">
              Showing {filteredModules.length} of {domain.total} modules in {domain.name}
            </span>
            <button
              type="button"
              onClick={resetDomainFilters}
              className="font-medium text-slate-700 underline decoration-slate-300 underline-offset-2 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100"
            >
              Reset domain filters
            </button>
          </div>
        )}
      </div>

      {/* Domain-Scoped Master-Detail Workspace */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left Column: Strictly Domain-Scoped Module List */}
        <div className="lg:col-span-5">
          <ModuleList
            domainName={domain.name}
            modules={filteredModules}
            totalDomainModules={domain.total}
            selectedModuleId={activeModule?.id ?? null}
            onSelectModule={(id) => {
              onSelectModule(id);
              setShowSchemaDetails(false);
            }}
            onResetFilters={resetDomainFilters}
          />
        </div>

        {/* Right Column: Module Specification & Offline Execution Workspace */}
        <div className="lg:col-span-7">
          {activeModule ? (
            <aside
              aria-label="Selected assessment module details"
              data-testid="module-detail-panel"
              className="space-y-4 rounded-lg border border-slate-200 bg-white p-5 dark:bg-[#111827] dark:border-slate-800"
            >
              {/* Module Header */}
              <div className="border-b border-slate-200 pb-4 dark:border-slate-800">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">
                      {activeModule.name}
                    </h3>
                    <div className="mt-0.5 font-mono text-xs text-slate-500 dark:text-slate-400">
                      {activeModule.id} · v{activeModule.catalogVersion}
                    </div>
                  </div>
                  <ModuleStatusIndicator status={activeModule.implementationStatus} />
                </div>

                <p className="mt-2.5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {activeModule.description}
                </p>

                <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                  <span>
                    Domain:{' '}
                    <strong className="font-medium text-slate-800 dark:text-slate-200">{domain.name}</strong>
                  </span>
                  <span>
                    Technology:{' '}
                    <strong className="font-medium text-slate-800 dark:text-slate-200">
                      {activeModule.technology}
                    </strong>
                  </span>
                  <span>
                    Execution:{' '}
                    <strong className="font-medium text-slate-800 dark:text-slate-200">
                      {getModuleExecutionSummary(activeModule).label}
                    </strong>
                  </span>
                  <span>
                    Test Coverage:{' '}
                    <strong className="font-mono font-medium text-slate-800 dark:text-slate-200">
                      {activeModule.testCoverageStatus}
                    </strong>
                  </span>
                </div>
              </div>

              {/* Execution Eligibility Gate (never shows executable button for planned modules) */}
              <div
                data-testid="module-execution-gate"
                className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:bg-[#0D1424] dark:border-slate-800"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {activeModule.executable ? (
                      <Play className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
                    ) : (
                      <Lock className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" aria-hidden="true" />
                    )}
                    <span>
                      {activeModule.executable
                        ? 'Eligible for Read-Only Offline Evidence Execution'
                        : 'Non-Executable Specification (Planned Module)'}
                    </span>
                  </div>

                  {!activeModule.executable && (
                    <span
                      data-testid="module-planned-notice"
                      className="font-mono text-[11px] font-medium text-slate-600 dark:text-slate-400"
                    >
                      HTTP 501 · Planned Only
                    </span>
                  )}
                </div>
                <p className="mt-1.5 text-[11px] leading-relaxed text-slate-600 dark:text-slate-400">
                  {getExecutionBoundaryCopy(activeModule)}
                </p>
              </div>

              {/* Existing Untouched Read-Only Offline Assessment Panels */}
              {activeModule.executable && activeModule.platformFamily === 'linux' && (
                <OfflineLinuxAssessmentPanel
                  module={activeModule}
                  authToken={authToken}
                  operatorId={operatorId}
                  onRequestAuth={onRequestAuth}
                />
              )}

              {activeModule.executable && activeModule.platformFamily === 'windows' && (
                <OfflineWindowsAssessmentPanel
                  module={activeModule}
                  authToken={authToken}
                  operatorId={operatorId}
                  onRequestAuth={onRequestAuth}
                />
              )}

              {activeModule.executable &&
                activeModule.platformFamily === 'identity_infrastructure' && (
                  <OfflineAdAssessmentPanel
                    module={activeModule}
                    authToken={authToken}
                    operatorId={operatorId}
                    onRequestAuth={onRequestAuth}
                  />
                )}

              {activeModule.executable && activeModule.platformFamily === 'vmware' && (
                <OfflineVmwareAssessmentPanel
                  module={activeModule}
                  authToken={authToken}
                  operatorId={operatorId}
                  onRequestAuth={onRequestAuth}
                />
              )}

              {activeModule.executable && activeModule.platformFamily === 'network_devices' && (
                <OfflineNetworkAssessmentPanel
                  module={activeModule}
                  authToken={authToken}
                  operatorId={operatorId}
                  onRequestAuth={onRequestAuth}
                />
              )}

              {activeModule.executable &&
                activeModule.platformFamily === 'containers_orchestration' && (
                  <OfflineKubernetesAssessmentPanel
                    module={activeModule}
                    authToken={authToken}
                    operatorId={operatorId}
                    onRequestAuth={onRequestAuth}
                  />
                )}

              {activeModule.executable && activeModule.platformFamily === 'cloud_platforms' && (
                <OfflineCloudM365AssessmentPanel
                  module={activeModule}
                  authToken={authToken}
                  operatorId={operatorId}
                  onRequestAuth={onRequestAuth}
                />
              )}

              {activeModule.executable && activeModule.platformFamily === 'storage_backup' && (
                <OfflineStorageBackupAssessmentPanel
                  module={activeModule}
                  authToken={authToken}
                  operatorId={operatorId}
                  onRequestAuth={onRequestAuth}
                />
              )}

              {/* Assessment Objectives */}
              <div>
                <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  Assessment Objectives
                </h4>
                <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-slate-700 dark:text-slate-300">
                  {activeModule.assessmentObjectives.map((obj) => (
                    <li key={obj}>{obj}</li>
                  ))}
                </ul>
              </div>

              {/* Control Categories */}
              <div>
                <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  Security Control Categories
                </h4>
                <p className="mt-1 text-xs text-slate-700 dark:text-slate-300">
                  {activeModule.securityControlCategories.join(' · ')}
                </p>
              </div>

              {/* Execution Methods */}
              <div>
                <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  Execution Methods
                </h4>
                <div className="mt-1.5 divide-y divide-slate-200 rounded-md border border-slate-200 dark:border-slate-800 dark:divide-slate-800">
                  {activeModule.executionMethods.map((method) => (
                    <div key={method.method} className="px-3 py-2 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold uppercase text-slate-800 dark:text-slate-200">
                          {method.method}
                        </span>
                        <span
                          className={`text-[11px] font-medium ${
                            method.status === 'supported'
                              ? 'text-emerald-700'
                              : method.status === 'unsupported'
                                ? 'text-red-700 dark:text-red-400' : 'text-slate-500 dark:text-slate-400'
                          }`}
                        >
                          {method.status}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-700 dark:text-slate-300">
                        {method.protocolOrMechanism}
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                        {method.notes}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Required Evidence & Schema */}
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                    Required Evidence ({activeModule.requiredEvidence.length})
                  </h4>
                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    {activeModule.evidenceSchema.schemaId}@
                    {activeModule.evidenceSchema.version}
                  </span>
                </div>
                <div className="mt-1.5 divide-y divide-slate-200 rounded-md border border-slate-200 dark:border-slate-800 dark:divide-slate-800">
                  {activeModule.requiredEvidence.map((ev) => (
                    <div key={ev.id} className="px-3 py-2 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-900 dark:text-slate-100">{ev.name}</span>
                        <span className="font-mono text-[10px] uppercase text-slate-500 dark:text-slate-400">
                          {ev.required ? 'Required' : 'Optional'}
                        </span>
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {ev.id} · {ev.source}
                      </div>
                      <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">
                        {ev.description}
                      </p>
                    </div>
                  ))}
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                  <span>
                    Schema format:{' '}
                    <span className="font-mono">{activeModule.evidenceSchema.format}</span>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    Max payload:{' '}
                    <span className="font-mono tabular-nums">
                      {formatBytes(activeModule.evidenceSchema.maxBytes)}
                    </span>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="inline-flex items-center gap-1">
                    Missing required evidence reports{' '}
                    <ModuleStatusIndicator status="insufficient_evidence" compact />
                  </span>
                </div>
              </div>

              {/* Required Permissions & Authorization Scopes */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                    Required Permissions
                  </h4>
                  <ul className="mt-1 space-y-1 text-[11px] text-slate-700 dark:text-slate-300">
                    {activeModule.requiredPermissions.map((perm) => (
                      <li key={perm} className="leading-snug">
                        {perm}
                      </li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                    Authorization Scopes
                  </h4>
                  <ul className="mt-1 space-y-1 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                    {activeModule.requiredAuthorizationScopes.map((scope) => (
                      <li key={scope}>{scope}</li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* Module-Specific Configuration Schema */}
              {(() => {
                const schemaEntries = Object.entries(
                  activeModule.configurationSchema || {}
                );
                return (
                  <div className="border-t border-slate-200 pt-3 dark:border-slate-800">
                    <button
                      type="button"
                      onClick={() => setShowSchemaDetails((prev) => !prev)}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100"
                    >
                      <FileCode2 className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" aria-hidden="true" />
                      <span>
                        {showSchemaDetails ? 'Hide' : 'Inspect'} Module Configuration Schema (
                        {schemaEntries.length}{' '}
                        {schemaEntries.length === 1 ? 'parameter' : 'parameters'})
                      </span>
                    </button>
                    {showSchemaDetails && (
                      <div className="mt-2 divide-y divide-slate-200 rounded-md border border-slate-200 text-[11px] dark:border-slate-800 dark:divide-slate-800">
                        {schemaEntries.length === 0 ? (
                          <div className="px-3 py-2 text-slate-500 dark:text-slate-400">
                            No custom parameters required; runs against the authoritative baseline defaults.
                          </div>
                        ) : (
                          schemaEntries.map(([key, field]) => (
                            <div key={key} className="px-3 py-2">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                                  {key}
                                </span>
                                <span className="font-mono text-slate-500 dark:text-slate-400">
                                  {field.type}
                                  {field.default !== undefined
                                    ? ` · default: ${String(field.default)}`
                                    : ''}
                                </span>
                              </div>
                              <p className="mt-0.5 text-slate-600 dark:text-slate-400">{field.description}</p>
                            </div>
                          ))
                        )}
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* Planned Module Findings & Evidence Guarantee */}
              {!activeModule.executable && (
                <div className="rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-3 dark:border-slate-800">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
                    <ShieldAlert className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" aria-hidden="true" />
                    <span>Planned Contract Guarantee</span>
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-slate-600 dark:text-slate-400">
                    No findings can be generated while this module is planned. When implemented, every finding will require verified evidence references and timestamps; missing evidence always records explicit <span className="font-mono">insufficient_evidence</span> rather than PASS.
                  </p>
                </div>
              )}

              {/* Known Limitations */}
              <div>
                <h4 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  <AlertCircle className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Known Limitations</span>
                </h4>
                <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[11px] text-slate-600 dark:text-slate-400">
                  {activeModule.knownLimitations.map((lim) => (
                    <li key={lim}>{lim}</li>
                  ))}
                </ul>
              </div>

              {/* Authoritative References */}
              <div>
                <h4 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Authoritative References</span>
                </h4>
                <ul className="mt-1.5 space-y-1 text-[11px] text-slate-700 dark:text-slate-300">
                  {activeModule.references.map((ref) => (
                    <li key={`${ref.authority}-${ref.title}`}>
                      <span className="font-medium text-slate-900 dark:text-slate-100">{ref.title}</span>
                      <span className="text-slate-500 dark:text-slate-400">
                        {' '}
                        — {ref.authority}
                        {ref.document ? ` (${ref.document})` : ''}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            </aside>
          ) : (
            <div className="rounded-lg border border-slate-200 bg-white px-6 py-12 text-center text-xs text-slate-500 dark:bg-[#111827] dark:border-slate-800 dark:text-slate-400">
              Select a module from {domain.name} to inspect its specification and execution controls.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
