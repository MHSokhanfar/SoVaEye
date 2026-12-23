import { useMemo, useState } from 'react';
import type {
  AssessmentDomainDefinition,
  AssessmentModuleDescriptor,
  AssessmentModuleStatus,
  AssessmentPlatformDomain,
  AssessmentStatusMetrics,
} from '../../infrastructure/modules/types';
import type { InfrastructureAdapterMetadata } from '../../infrastructure/types';
import type { PluginDescriptor } from '../../types/sovaeye';
import {
  buildDomainSummaries,
  computeEnterpriseSummary,
} from './domainCatalogUtils';
import { DomainDetailView } from './DomainDetailView';
import { DomainOverview } from './DomainOverview';

interface AssessmentModulesTabProps {
  modules: AssessmentModuleDescriptor[];
  domains: AssessmentDomainDefinition[];
  metrics: AssessmentStatusMetrics | null;
  loading: boolean;
  authToken: string | null;
  operatorId: string | null;
  onRequestAuth: () => void;
  webPlugins?: readonly PluginDescriptor[];
  adapters?: readonly InfrastructureAdapterMetadata[];
  onOpenWebPlugins?: () => void;
  onOpenWorkbench?: () => void;
  onOpenBaseAdapters?: () => void;
}

export function AssessmentModulesTab({
  modules,
  domains,
  metrics,
  loading,
  authToken,
  operatorId,
  onRequestAuth,
  webPlugins = [],
  adapters = [],
  onOpenWebPlugins,
  onOpenWorkbench,
  onOpenBaseAdapters,
}: AssessmentModulesTabProps) {
  const [activeDomainId, setActiveDomainId] =
    useState<AssessmentPlatformDomain | null>(null);
  const [selectedModuleId, setSelectedModuleId] = useState<string | null>(null);
  const [globalQuery, setGlobalQuery] = useState('');
  const [globalStatus, setGlobalStatus] = useState<
    'all' | AssessmentModuleStatus
  >('all');

  const enterpriseSummary = useMemo(
    () => computeEnterpriseSummary(modules, domains, metrics),
    [modules, domains, metrics]
  );

  const domainSummaries = useMemo(
    () => buildDomainSummaries(domains, modules),
    [domains, modules]
  );

  const activeDomain = useMemo(
    () => domainSummaries.find((d) => d.id === activeDomainId) ?? null,
    [domainSummaries, activeDomainId]
  );

  const scrollWorkspaceTop = () => {
    if (typeof window !== 'undefined') {
      window.scrollTo({ top: 0, behavior: 'auto' });
    }
  };

  const handleSelectDomain = (
    domainId: AssessmentPlatformDomain,
    moduleId?: string
  ) => {
    setActiveDomainId(domainId);
    setSelectedModuleId(moduleId ?? null);
    scrollWorkspaceTop();
  };

  const handleBackToOverview = () => {
    setActiveDomainId(null);
    setSelectedModuleId(null);
    scrollWorkspaceTop();
  };

  if (loading && modules.length === 0) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white px-6 py-12 text-center text-sm text-slate-500 dark:bg-[#111827] dark:border-slate-800 dark:text-slate-400">
        Loading Enterprise Security Assessment domains and catalog...
      </div>
    );
  }

  return (
    <div data-testid="assessment-modules-tab">
      {activeDomain ? (
        <DomainDetailView
          domain={activeDomain}
          allDomains={domainSummaries}
          selectedModuleId={selectedModuleId}
          onSelectModule={setSelectedModuleId}
          onBackToOverview={handleBackToOverview}
          onSwitchDomain={(nextDomainId) => {
            setActiveDomainId(nextDomainId);
            setSelectedModuleId(null);
            scrollWorkspaceTop();
          }}
          authToken={authToken}
          operatorId={operatorId}
          onRequestAuth={onRequestAuth}
        />
      ) : (
        <DomainOverview
          enterpriseSummary={enterpriseSummary}
          domainSummaries={domainSummaries}
          domains={domains}
          modules={modules}
          globalQuery={globalQuery}
          onGlobalQueryChange={setGlobalQuery}
          globalStatus={globalStatus}
          onGlobalStatusChange={setGlobalStatus}
          onSelectDomain={handleSelectDomain}
          webPlugins={webPlugins}
          adapters={adapters}
          onOpenWebPlugins={onOpenWebPlugins}
          onOpenWorkbench={onOpenWorkbench}
          onOpenBaseAdapters={onOpenBaseAdapters}
        />
      )}
    </div>
  );
}
