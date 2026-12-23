import { useMemo } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, FlaskConical, Play, RefreshCw } from 'lucide-react';
import type { NavTab, PluginDescriptor, ScanHistoryEntry, ScanReport } from '../types/sovaeye';
import type { InfrastructureAdapterMetadata } from '../infrastructure/types';
import type {
  AssessmentDomainDefinition,
  AssessmentModuleDescriptor,
} from '../infrastructure/modules/types';
import type { SimulationRunSummary } from '../infrastructure/simulation/types';
import {
  buildAdapterVerificationDistribution,
  buildDomainCoverageData,
  computeOverviewMetrics,
  type ServerAssessmentRecord,
} from '../utils/dashboardMetrics';
import { useTheme } from '../context/ThemeContext';
import { useOperatorAuth } from '../context/OperatorAuthContext';
import {
  Badge,
  Button,
  EmptyState,
  PageHeader,
  Panel,
  PanelHeader,
  ProgressBar,
  SeverityLabel,
  StatMetric,
  StatusIndicator,
} from './ui';
import { FindingsTrendChart } from './FindingsTrendChart';

interface OverviewDashboardViewProps {
  scanHistory: ScanHistoryEntry[];
  serverAssessments: ServerAssessmentRecord[];
  activeReport: ScanReport | null;
  webPlugins: PluginDescriptor[];
  enterpriseDomains: AssessmentDomainDefinition[];
  enterpriseModules: AssessmentModuleDescriptor[];
  adapters: InfrastructureAdapterMetadata[];
  verificationSummary: {
    unitTested: number;
    mockIntegrationTested: number;
    loopbackIntegrationTested: number;
    stagingVerified: number;
    realVendorIntegrationTested: number;
    notExternallyVerified: number;
  } | null;
  simulationRuns: SimulationRunSummary[];
  loadingPlatformData: boolean;
  onRefreshPlatformData: () => void;
  onNavigate: (tab: NavTab) => void;
  onOpenReportFromHistory: (entry: ScanHistoryEntry) => void;
}

export function OverviewDashboardView({
  scanHistory,
  serverAssessments,
  activeReport,
  webPlugins,
  enterpriseDomains,
  enterpriseModules,
  adapters,
  verificationSummary,
  simulationRuns,
  loadingPlatformData,
  onRefreshPlatformData,
  onNavigate,
  onOpenReportFromHistory,
}: OverviewDashboardViewProps) {
  const { theme } = useTheme();
  const { authToken, openAuthModal } = useOperatorAuth();

  const webImplemented = useMemo(
    () =>
      webPlugins.filter(
        (p) => p.executable === true && p.implementationStatus === 'implemented'
      ).length,
    [webPlugins]
  );

  const metrics = useMemo(
    () =>
      computeOverviewMetrics({
        scanHistory,
        serverAssessments,
        activeReport,
        webPluginsTotal: webPlugins.length,
        webPluginsImplemented: webImplemented,
        enterpriseModules,
        adapters,
        verificationSummary,
        simulationRuns,
      }),
    [
      scanHistory,
      serverAssessments,
      activeReport,
      webPlugins.length,
      webImplemented,
      enterpriseModules,
      adapters,
      verificationSummary,
      simulationRuns,
    ]
  );

  const severityChartData = useMemo(
    () => [
      { name: 'Critical', count: metrics.criticalFindings, fill: '#dc2626' },
      { name: 'High', count: metrics.highFindings, fill: '#ea580c' },
      { name: 'Medium', count: metrics.mediumFindings, fill: '#d97706' },
      { name: 'Low', count: metrics.lowFindings, fill: '#2563eb' },
      { name: 'Info', count: metrics.infoFindings, fill: '#64748b' },
    ],
    [metrics]
  );

  const verificationDist = useMemo(
    () => buildAdapterVerificationDistribution(metrics),
    [metrics]
  );

  const domainCoverage = useMemo(
    () => buildDomainCoverageData(enterpriseDomains, enterpriseModules),
    [enterpriseDomains, enterpriseModules]
  );

  const latestReport = activeReport ?? scanHistory[0]?.report ?? null;
  const recentFindings = useMemo(() => (latestReport?.findings ?? []).slice(0, 6), [latestReport]);

  const axisColor = theme === 'dark' ? '#94a3b8' : '#64748b';
  const gridColor = theme === 'dark' ? '#1e293b' : '#e2e8f0';
  const tooltipStyle =
    theme === 'dark'
      ? {
          backgroundColor: '#0f172a',
          borderColor: '#334155',
          color: '#f1f5f9',
          fontSize: '12px',
          borderRadius: '6px',
        }
      : {
          backgroundColor: '#ffffff',
          borderColor: '#e2e8f0',
          color: '#0f172a',
          fontSize: '12px',
          borderRadius: '6px',
        };

  return (
    <div className="space-y-6" data-testid="overview-dashboard">
      <PageHeader
        title="Security Posture Overview"
        description="Operational summary across authorized assessments, findings, scanner catalogs, and read-only infrastructure adapters. All values reflect live application state."
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              loading={loadingPlatformData}
              icon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={onRefreshPlatformData}
            >
              Refresh
            </Button>
            <Button
              variant="primary"
              size="sm"
              icon={<Play className="h-3.5 w-3.5" />}
              onClick={() => onNavigate('assessments')}
            >
              New Assessment
            </Button>
          </>
        }
      />

      {/* Primary KPI Strip */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatMetric
          label="Assessment Runs"
          value={metrics.totalAssessments}
          subtext={`${metrics.completedAssessments} completed · ${metrics.activeAssessments} active · ${metrics.failedAssessments} failed`}
        />
        <StatMetric
          label="Critical & High Findings"
          value={metrics.criticalFindings + metrics.highFindings}
          tone={metrics.criticalFindings + metrics.highFindings > 0 ? 'danger' : 'success'}
          subtext={`${metrics.criticalFindings} critical · ${metrics.highFindings} high · ${metrics.totalFindings} total in latest report`}
        />
        <StatMetric
          label="Scanner & Module Coverage"
          value={`${metrics.webScannersImplemented}/${metrics.webScannersTotal} · ${metrics.enterpriseModulesImplemented}/${metrics.enterpriseModulesTotal}`}
          tone="success"
          subtext="Web & API scanners · Enterprise modules"
        />
        <StatMetric
          label="Real Vendor Verification"
          value={`${metrics.adaptersRealVendorVerified}/${metrics.adaptersTotal || 11}`}
          tone="warning"
          subtext={`${metrics.adaptersImplemented}/${metrics.adaptersTotal || 11} implemented · ${metrics.adaptersStagingVerified} staging · Pilot-Ready`}
        />
      </div>

      {/* Primary Charts Row */}
      <div className="grid gap-6 xl:grid-cols-12">
        {/* Severity Distribution */}
        <Panel className="min-w-0 xl:col-span-5">
          <PanelHeader
            title="Finding Severity Distribution"
            description={
              latestReport
                ? `Latest report: ${latestReport.assessment_scope.target_url}`
                : 'No assessment report loaded'
            }
            actions={
              <Button variant="ghost" size="sm" onClick={() => onNavigate('findings')}>
                View Findings
              </Button>
            }
          />
          <div className="mt-4 h-56 w-full">
            {latestReport && metrics.totalFindings > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={severityChartData}
                  margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke={gridColor} vertical={false} />
                  <XAxis
                    dataKey="name"
                    tick={{ fill: axisColor, fontSize: 12 }}
                    axisLine={{ stroke: gridColor }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: axisColor, fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <RechartsTooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(148,163,184,0.1)' }} />
                  <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={42}>
                    {severityChartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-xs text-slate-500 dark:text-slate-400">
                Run an authorized assessment to populate severity distribution.
              </div>
            )}
          </div>
        </Panel>

        {/* Infrastructure 6-Tier Verification Matrix */}
        <Panel className="min-w-0 xl:col-span-7">
          <PanelHeader
            title="Base Infrastructure Adapter Verification Tiers"
            description="Strict separation between implementation, automated testing, offline simulation, and external vendor validation."
            actions={
              <Button variant="ghost" size="sm" onClick={() => onNavigate('infrastructure')}>
                Inspect Adapters
              </Button>
            }
          />
          <div className="mt-4 grid gap-3.5 sm:grid-cols-2">
            {verificationDist.map((item) => (
              <ProgressBar
                key={item.tier}
                label={item.tier}
                value={item.count}
                max={item.total}
                tone={
                  item.tone === 'emerald'
                    ? 'success'
                    : item.tone === 'blue'
                      ? 'info'
                      : item.tone === 'amber'
                        ? 'warning'
                        : 'neutral'
                }
              />
            ))}
          </div>
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <span>
              Not externally verified:{' '}
              <strong className="font-mono text-slate-700 dark:text-slate-200">
                {metrics.adaptersNotVerified}/{metrics.adaptersTotal || 11}
              </strong>{' '}
              · External staging: <strong className="font-mono">0/11</strong> · Real vendor:{' '}
              <strong className="font-mono">0/11</strong>
            </span>
            <button
              type="button"
              onClick={() => onNavigate('simulation')}
              className="inline-flex items-center gap-1 font-medium text-blue-600 hover:text-blue-500 dark:text-blue-400"
            >
              <FlaskConical className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Simulation Lab ({metrics.simulationRunsCount} runs)</span>
            </button>
          </div>
        </Panel>
      </div>

      {/* Assessment Execution Trend */}
      {scanHistory.length > 0 && <FindingsTrendChart history={scanHistory} />}

      {/* Enterprise Domain Coverage + Recent Findings / Activity */}
      <div className="grid gap-6 xl:grid-cols-12">
        {/* 8-Domain Enterprise Module Coverage */}
        <Panel className="min-w-0 xl:col-span-5">
          <PanelHeader
            title="Enterprise Module Coverage (60 Modules)"
            description="Authoritative coverage across all 8 read-only infrastructure security domains."
            actions={
              <Button variant="ghost" size="sm" onClick={() => onNavigate('enterprise_modules')}>
                Open Catalog
              </Button>
            }
          />
          <div className="mt-4 space-y-2.5">
            {domainCoverage.length > 0 ? (
              domainCoverage.map((d) => (
                <ProgressBar
                  key={d.domainId}
                  label={d.domainName}
                  value={d.implemented}
                  max={d.total}
                  tone="success"
                />
              ))
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Loading authoritative enterprise domains from backend...
              </p>
            )}
          </div>
        </Panel>

        {/* Recent Findings & Recent Activity */}
        <div className="min-w-0 space-y-6 xl:col-span-7">
          <Panel padded={false}>
            <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
              <PanelHeader
                title="Recent Findings"
                description="Top prioritized findings from the active or most recent assessment report."
                actions={
                  <Button
                    variant="ghost"
                    size="sm"
                    icon={<ArrowRight className="h-3.5 w-3.5" />}
                    onClick={() => onNavigate('findings')}
                  >
                    All Findings
                  </Button>
                }
              />
            </div>
            {recentFindings.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                    <tr>
                      <th className="px-4 py-2.5 font-medium">Severity</th>
                      <th className="px-4 py-2.5 font-medium">Finding</th>
                      <th className="px-4 py-2.5 font-medium">Module</th>
                      <th className="px-4 py-2.5 font-medium">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {recentFindings.map((f) => (
                      <tr
                        key={`${f.id}-${f.affected_url}`}
                        className="hover:bg-slate-50 dark:hover:bg-slate-800/40"
                      >
                        <td className="px-4 py-2.5">
                          <SeverityLabel severity={f.severity} />
                        </td>
                        <td className="max-w-xs px-4 py-2.5">
                          <div className="truncate font-medium text-slate-900 dark:text-slate-100">
                            {f.title}
                          </div>
                          <div className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {f.id} · {f.affected_url}
                          </div>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-300">
                          {f.scanner_name}
                        </td>
                        <td className="px-4 py-2.5">
                          <StatusIndicator
                            label={f.status}
                            tone={f.status === 'Confirmed' ? 'danger' : 'warning'}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-5">
                <EmptyState
                  title="No findings recorded yet"
                  description="Run an assessment in Security Assessments or Simulation Lab to review evidence-backed findings."
                />
              </div>
            )}
          </Panel>

          {/* Recent Assessment & Report Activity */}
          <Panel padded={false}>
            <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
              <PanelHeader
                title="Recent Assessment & Report Activity"
                description={
                  authToken
                    ? 'Live recorded runs and authenticated SQLite persistence history.'
                    : 'Recorded browser runs. Sign in as operator to view persisted SQLite server runs and simulations.'
                }
                actions={
                  !authToken ? (
                    <Button variant="secondary" size="sm" onClick={openAuthModal}>
                      Sign In for Server Runs
                    </Button>
                  ) : (
                    <Button variant="ghost" size="sm" onClick={() => onNavigate('reports')}>
                      Reports Center
                    </Button>
                  )
                }
              />
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {scanHistory.slice(0, 4).map((entry) => {
                const critHigh = entry.report.findings.filter(
                  (f) => f.severity === 'Critical' || f.severity === 'High'
                ).length;
                return (
                  <div
                    key={entry.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-xs hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="truncate font-mono font-medium text-slate-900 dark:text-slate-100">
                          {entry.report.assessment_scope.target_url}
                        </span>
                        {entry.report.evidence_origin === 'simulation' && (
                          <Badge tone="warning">Simulated</Badge>
                        )}
                      </div>
                      <div className="mt-0.5 text-slate-500 dark:text-slate-400">
                        {entry.trigger} · Profile: {entry.report.assessment_scope.scan_profile} ·{' '}
                        <span className="font-mono tabular-nums">
                          {new Date(entry.recordedAt).toLocaleString()}
                        </span>
                      </div>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <span className="font-mono text-slate-600 dark:text-slate-300 tabular-nums">
                        {entry.report.findings.length} findings ({critHigh} C/H)
                      </span>
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => onOpenReportFromHistory(entry)}
                      >
                        Inspect
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
