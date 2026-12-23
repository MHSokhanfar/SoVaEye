import type { Finding, ScanHistoryEntry, ScanReport, Severity } from '../types/sovaeye';
import type { InfrastructureAdapterMetadata } from '../infrastructure/types';
import type { AssessmentDomainDefinition, AssessmentModuleDescriptor } from '../infrastructure/modules/types';
import type { SimulationRunSummary } from '../infrastructure/simulation/types';

export interface ServerAssessmentRecord {
  id: string;
  targetUrl: string;
  profile: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | 'timed_out';
  startedAt: string;
  completedAt: string | null;
  findingsCount?: number;
  criticalCount?: number;
  highCount?: number;
  errorMessage?: string | null;
}

export interface AggregatedFindingRecord {
  key: string;
  finding: Finding;
  assessmentId: string;
  assessmentTarget: string;
  assessmentDate: string;
  trigger: string;
  firstDetected: string;
  lastObserved: string;
  occurrences: number;
  relatedAssessmentIds: string[];
  evidenceOrigin: 'simulation' | 'live_target' | 'offline_import';
}

export interface OverviewSummaryMetrics {
  totalAssessments: number;
  completedAssessments: number;
  activeAssessments: number;
  failedAssessments: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  infoFindings: number;
  totalFindings: number;
  webScannersTotal: number;
  webScannersImplemented: number;
  enterpriseModulesTotal: number;
  enterpriseModulesImplemented: number;
  adaptersTotal: number;
  adaptersImplemented: number;
  adaptersUnitTested: number;
  adaptersMockLoopback: number;
  adaptersSimulated: number;
  adaptersStagingVerified: number;
  adaptersRealVendorVerified: number;
  adaptersNotVerified: number;
  simulationRunsCount: number;
}

export interface AdapterVerificationChartDatum {
  tier: string;
  count: number;
  total: number;
  tone: 'emerald' | 'blue' | 'amber' | 'slate';
}

export interface DomainCoverageDatum {
  domainId: string;
  domainName: string;
  implemented: number;
  total: number;
}

const SEVERITY_ORDER: Record<Severity, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Informational: 4,
};

export type AuthoritativeAdminTabId =
  | 'users'
  | 'roles'
  | 'sessions'
  | 'ai_providers'
  | 'platform_config'
  | 'installation_config'
  | 'system_ops'
  | 'system_health'
  | 'pilot_acceptance'
  | 'backup_recovery'
  | 'audit_governance';

export type AuthoritativeIntegrationTabId =
  | 'overview'
  | 'slack'
  | 'splunk_hec'
  | 'deliveries'
  | 'cli_source';

export const ADMINISTRATION_AUTHORITATIVE_TABS: readonly AuthoritativeAdminTabId[] = [
  'users',
  'roles',
  'sessions',
  'ai_providers',
  'platform_config',
  'installation_config',
  'system_ops',
  'system_health',
  'pilot_acceptance',
  'backup_recovery',
  'audit_governance',
] as const;

export const INTEGRATIONS_AUTHORITATIVE_TABS: readonly AuthoritativeIntegrationTabId[] = [
  'overview',
  'slack',
  'splunk_hec',
  'deliveries',
  'cli_source',
] as const;

export interface IntegrationOwnershipEntry {
  readonly domain: string;
  readonly workspace: 'administration' | 'integrations';
  readonly tabId: AuthoritativeAdminTabId | AuthoritativeIntegrationTabId;
  readonly apiPrefix: string;
}

/**
 * Single authoritative configuration location for every integration and governance control.
 * Splunk HEC and Splunk ES REST remain strictly independent architectures.
 */
export const AUTHORITATIVE_INTEGRATION_OWNERSHIP: readonly IntegrationOwnershipEntry[] = [
  {
    domain: 'ai_providers',
    workspace: 'administration',
    tabId: 'ai_providers',
    apiPrefix: '/api/ai-providers',
  },
  {
    domain: 'slack_incoming_webhooks',
    workspace: 'integrations',
    tabId: 'slack',
    apiPrefix: '/api/integrations/slack',
  },
  {
    domain: 'splunk_hec',
    workspace: 'integrations',
    tabId: 'splunk_hec',
    apiPrefix: '/api/integrations/splunk',
  },
  {
    domain: 'splunk_es_rest',
    workspace: 'integrations',
    tabId: 'overview',
    apiPrefix: '/api/integrations/splunk-es',
  },
  {
    domain: 'webhook_delivery_engine',
    workspace: 'integrations',
    tabId: 'deliveries',
    apiPrefix: '/api/integrations/deliveries',
  },
  {
    domain: 'python_cli_distribution',
    workspace: 'integrations',
    tabId: 'cli_source',
    apiPrefix: '/api/source',
  },
] as const;

/**
 * Normalize legacy NavTab IDs into the canonical workspace ID.
 */
export function resolveCanonicalNavTab(tab: string): {
  workspace:
    | 'overview'
    | 'assessments'
    | 'web_api'
    | 'enterprise_modules'
    | 'infrastructure'
    | 'simulation'
    | 'findings'
    | 'reports'
    | 'audit'
    | 'integrations'
    | 'administration'
    | 'settings';
  assessmentSubTab?: 'runner' | 'history' | 'comparison' | 'server_runs';
} {
  switch (tab) {
    case 'overview':
      return { workspace: 'overview' };
    case 'assessments':
    case 'workbench':
      return { workspace: 'assessments', assessmentSubTab: 'runner' };
    case 'history':
      return { workspace: 'assessments', assessmentSubTab: 'history' };
    case 'comparison':
      return { workspace: 'assessments', assessmentSubTab: 'comparison' };
    case 'web_api':
    case 'plugins':
      return { workspace: 'web_api' };
    case 'enterprise_modules':
      return { workspace: 'enterprise_modules' };
    case 'infrastructure':
      return { workspace: 'infrastructure' };
    case 'simulation':
      return { workspace: 'simulation' };
    case 'findings':
      return { workspace: 'findings' };
    case 'reports':
      return { workspace: 'reports' };
    case 'audit':
      return { workspace: 'audit' };
    case 'integrations':
    case 'source':
      return { workspace: 'integrations' };
    case 'administration':
      return { workspace: 'administration' };
    case 'settings':
    case 'configuration':
      return { workspace: 'settings' };
    default:
      return { workspace: 'overview' };
  }
}

/**
 * Aggregate findings across active report and scan history without fabricating scores or status.
 */
export function aggregateFindingsFromHistory(
  scanHistory: readonly ScanHistoryEntry[],
  activeReport: ScanReport | null
): AggregatedFindingRecord[] {
  const byKey = new Map<string, AggregatedFindingRecord>();

  const ingest = (
    findings: readonly Finding[],
    assessmentId: string,
    assessmentTarget: string,
    assessmentDate: string,
    trigger: string,
    reportOrigin?: 'simulation' | 'live_target' | 'offline_import'
  ) => {
    for (const f of findings) {
      const origin = f.evidence_origin ?? reportOrigin ?? 'live_target';
      const dedupKey = `${f.id}::${f.affected_url || assessmentTarget}::${origin}`;
      const ts = f.detected_at || assessmentDate;
      const existing = byKey.get(dedupKey);
      if (!existing) {
        byKey.set(dedupKey, {
          key: dedupKey,
          finding: f,
          assessmentId,
          assessmentTarget: f.affected_url || assessmentTarget,
          assessmentDate,
          trigger,
          firstDetected: ts,
          lastObserved: ts,
          occurrences: 1,
          relatedAssessmentIds: [assessmentId],
          evidenceOrigin: origin,
        });
      } else {
        existing.occurrences += 1;
        if (!existing.relatedAssessmentIds.includes(assessmentId)) {
          existing.relatedAssessmentIds.push(assessmentId);
        }
        if (ts && existing.firstDetected && ts < existing.firstDetected) {
          existing.firstDetected = ts;
        }
        if (ts && existing.lastObserved && ts > existing.lastObserved) {
          existing.lastObserved = ts;
          existing.finding = f;
          existing.assessmentId = assessmentId;
          existing.assessmentDate = assessmentDate;
        }
      }
    }
  };

  for (const entry of scanHistory) {
    const repOrigin =
      entry.report.evidence_origin ||
      (entry.report.simulation_metadata ? 'simulation' : 'live_target');
    ingest(
      entry.report.findings ?? [],
      entry.id,
      entry.report.assessment_scope?.target_url || 'Unknown target',
      entry.recordedAt,
      entry.trigger,
      repOrigin
    );
  }

  if (activeReport) {
    const repOrigin =
      activeReport.evidence_origin ||
      (activeReport.simulation_metadata ? 'simulation' : 'live_target');
    const activeId =
      activeReport.simulation_metadata?.simulation_run_id ||
      activeReport.scan_statistics?.completed_at ||
      'active-report';
    ingest(
      activeReport.findings ?? [],
      activeId,
      activeReport.assessment_scope?.target_url || 'Active assessment',
      activeReport.scan_statistics?.completed_at || new Date().toISOString(),
      repOrigin === 'simulation' ? 'Simulation' : 'Active',
      repOrigin
    );
  }

  return Array.from(byKey.values()).sort((a, b) => {
    const sevDelta = SEVERITY_ORDER[a.finding.severity] - SEVERITY_ORDER[b.finding.severity];
    if (sevDelta !== 0) return sevDelta;
    return b.lastObserved.localeCompare(a.lastObserved);
  });
}

export function filterAggregatedFindings(
  records: readonly AggregatedFindingRecord[],
  filters: {
    severity?: Severity | 'All';
    status?: string;
    category?: string;
    target?: string;
    assessmentId?: string;
    origin?: 'All' | 'live_target' | 'simulation' | 'offline_import';
    query?: string;
  }
): AggregatedFindingRecord[] {
  const q = (filters.query ?? '').trim().toLowerCase();
  return records.filter((rec) => {
    if (filters.severity && filters.severity !== 'All' && rec.finding.severity !== filters.severity) {
      return false;
    }
    if (filters.status && filters.status !== 'All' && rec.finding.status !== filters.status) {
      return false;
    }
    if (filters.category && filters.category !== 'All' && rec.finding.category !== filters.category) {
      return false;
    }
    if (filters.target && filters.target !== 'All' && rec.assessmentTarget !== filters.target) {
      return false;
    }
    if (
      filters.assessmentId &&
      filters.assessmentId !== 'All' &&
      !rec.relatedAssessmentIds.includes(filters.assessmentId)
    ) {
      return false;
    }
    if (filters.origin && filters.origin !== 'All' && rec.evidenceOrigin !== filters.origin) {
      return false;
    }
    if (q) {
      const haystack = [
        rec.finding.id,
        rec.finding.title,
        rec.finding.category,
        rec.finding.scanner_name,
        rec.finding.summary,
        rec.assessmentTarget,
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });
}

/**
 * Compute executive overview metrics strictly from actual application state and backend data.
 */
export function computeOverviewMetrics(input: {
  scanHistory: readonly ScanHistoryEntry[];
  serverAssessments: readonly ServerAssessmentRecord[];
  activeReport: ScanReport | null;
  webPluginsTotal: number;
  webPluginsImplemented: number;
  enterpriseModules: readonly AssessmentModuleDescriptor[];
  adapters: readonly InfrastructureAdapterMetadata[];
  verificationSummary: {
    unitTested: number;
    mockIntegrationTested: number;
    loopbackIntegrationTested: number;
    stagingVerified: number;
    realVendorIntegrationTested: number;
    notExternallyVerified: number;
  } | null;
  simulationRuns: readonly SimulationRunSummary[];
}): OverviewSummaryMetrics {
  const hasServerAssessments = input.serverAssessments.length > 0;
  const serverCompleted = input.serverAssessments.filter((a) => a.status === 'completed').length;
  const serverActive = input.serverAssessments.filter(
    (a) => a.status === 'running' || a.status === 'queued'
  ).length;
  const serverFailed = input.serverAssessments.filter(
    (a) => a.status === 'failed' || a.status === 'timed_out' || a.status === 'cancelled'
  ).length;

  const totalAssessments = hasServerAssessments
    ? input.serverAssessments.length + input.scanHistory.length
    : input.scanHistory.length;
  const completedAssessments = hasServerAssessments
    ? serverCompleted + input.scanHistory.length
    : input.scanHistory.length;

  const latestFindings =
    input.activeReport?.findings ?? input.scanHistory[0]?.report.findings ?? [];

  let criticalFindings = 0;
  let highFindings = 0;
  let mediumFindings = 0;
  let lowFindings = 0;
  let infoFindings = 0;
  for (const f of latestFindings) {
    if (f.severity === 'Critical') criticalFindings += 1;
    else if (f.severity === 'High') highFindings += 1;
    else if (f.severity === 'Medium') mediumFindings += 1;
    else if (f.severity === 'Low') lowFindings += 1;
    else infoFindings += 1;
  }

  const adaptersTotal = input.adapters.length;
  const adaptersImplemented = input.adapters.filter((a) => a.executable).length;
  const adaptersUnitTested =
    input.verificationSummary?.unitTested ??
    input.adapters.filter((a) => a.verificationStatus?.unitTested).length;
  const adaptersMockLoopback =
    input.verificationSummary?.mockIntegrationTested ??
    input.adapters.filter((a) => a.verificationStatus?.mockIntegrationTested).length;
  const adaptersStagingVerified =
    input.verificationSummary?.stagingVerified ??
    input.adapters.filter((a) => a.verificationStatus?.stagingVerified).length;
  const adaptersRealVendorVerified =
    input.verificationSummary?.realVendorIntegrationTested ??
    input.adapters.filter((a) => a.verificationStatus?.realVendorIntegrationTested).length;
  const adaptersNotVerified =
    input.verificationSummary?.notExternallyVerified ??
    Math.max(0, adaptersTotal - adaptersRealVendorVerified);

  const enterpriseModulesImplemented = input.enterpriseModules.filter(
    (m) => m.implementationStatus === 'implemented'
  ).length;

  return {
    totalAssessments,
    completedAssessments,
    activeAssessments: serverActive,
    failedAssessments: serverFailed,
    criticalFindings,
    highFindings,
    mediumFindings,
    lowFindings,
    infoFindings,
    totalFindings: latestFindings.length,
    webScannersTotal: input.webPluginsTotal,
    webScannersImplemented: input.webPluginsImplemented,
    enterpriseModulesTotal: input.enterpriseModules.length,
    enterpriseModulesImplemented,
    adaptersTotal,
    adaptersImplemented,
    adaptersUnitTested,
    adaptersMockLoopback,
    adaptersSimulated: adaptersImplemented,
    adaptersStagingVerified,
    adaptersRealVendorVerified,
    adaptersNotVerified,
    simulationRunsCount: input.simulationRuns.length,
  };
}

export function buildAdapterVerificationDistribution(
  metrics: OverviewSummaryMetrics
): AdapterVerificationChartDatum[] {
  const total = Math.max(metrics.adaptersTotal, 1);
  return [
    { tier: 'Implemented', count: metrics.adaptersImplemented, total, tone: 'emerald' },
    { tier: 'Unit Tested', count: metrics.adaptersUnitTested, total, tone: 'emerald' },
    { tier: 'Mock / Loopback', count: metrics.adaptersMockLoopback, total, tone: 'blue' },
    { tier: 'Offline Simulated', count: metrics.adaptersSimulated, total, tone: 'amber' },
    { tier: 'Staging Verified', count: metrics.adaptersStagingVerified, total, tone: 'slate' },
    { tier: 'Real Vendor Verified', count: metrics.adaptersRealVendorVerified, total, tone: 'slate' },
  ];
}

export function buildDomainCoverageData(
  domains: readonly AssessmentDomainDefinition[],
  modules: readonly AssessmentModuleDescriptor[]
): DomainCoverageDatum[] {
  return domains.map((domain) => {
    const domainMods = modules.filter((m) => m.domain === domain.id);
    const implemented = domainMods.filter(
      (m) => m.implementationStatus === 'implemented'
    ).length;
    return {
      domainId: domain.id,
      domainName: domain.name,
      implemented,
      total: domainMods.length,
    };
  });
}
