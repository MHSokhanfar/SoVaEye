import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FileCode2,
  Globe,
  Lock,
  Play,
  RefreshCw,
  Search,
  Shield,
  SlidersHorizontal,
  Terminal,
  Trash2,
} from 'lucide-react';
import type {
  AIProviderId,
  AssessmentLogEntry,
  PluginDescriptor,
  ScanReport,
  ScannerImplementationStatus,
} from '../types/sovaeye';
import { AI_PROVIDER_CATALOG, validateTargetUrlInput } from '../utils/assessmentUtils';

interface WorkbenchViewProps {
  targetUrl: string;
  onTargetUrlChange: (value: string) => void;
  profile: 'passive' | 'standard';
  onProfileChange: (value: 'passive' | 'standard') => void;
  selectedProvider: AIProviderId;
  onProviderChange: (value: AIProviderId) => void;
  authorizationConfirmed: boolean;
  onAuthorizationChange: (value: boolean) => void;
  isAssessing: boolean;
  assessError: string | null;
  report: ScanReport | null;
  assessmentLogs: AssessmentLogEntry[];
  onClearLogs: () => void;
  plugins: PluginDescriptor[];
  loadingPlugins: boolean;
  pluginsError: string | null;
  onRetryPlugins: () => void;
  disabledPlugins: string[];
  onTogglePlugin: (pluginId: string) => void;
  scheduleSummary: string;
  apiSpecText: string;
  onApiSpecTextChange: (value: string) => void;
  graphqlSchemaText: string;
  onGraphqlSchemaTextChange: (value: string) => void;
  graphqlGatewayConfigText: string;
  onGraphqlGatewayConfigTextChange: (value: string) => void;
  clientSourceText: string;
  onClientSourceTextChange: (value: string) => void;
  onRunAssessment: () => void;
  onOpenReports: () => void;
  onOpenPlugins: (pluginId?: string) => void;
}

const SAMPLE_OPENAPI_YAML = `openapi: 3.0.3
info:
  title: Sample Partner Commerce API
  version: 2.1.0
servers:
  - url: https://api.example.org
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
    LegacyQueryKey:
      type: apiKey
      in: query
      name: api_key
security:
  - BearerAuth: []
paths:
  /v1/orders/{orderId}:
    get:
      deprecated: true
      parameters:
        - name: orderId
          in: path
          required: true
          schema:
            type: integer
      responses:
        '200':
          description: Order record
          content:
            application/json:
              schema:
                type: object
                properties:
                  id: { type: integer }
                  customerSsn: { type: string }
                  passwordHash: { type: string }
  /v2/orders:
    get:
      parameters:
        - name: sortBy
          in: query
          schema:
            type: string
        - name: filter
          in: query
          schema:
            type: string
        - name: search
          in: query
          schema:
            type: string
      responses:
        '200':
          description: List of orders
          content:
            application/json:
              schema:
                type: array
                items:
                  type: object
                  properties:
                    id: { type: string }
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: true
      responses:
        '201':
          description: Created
  /v2/admin/audit:
    delete:
      security: []
      responses:
        '200':
          description: Purged
  /v2/diagnostics/ping:
    get:
      summary: Network connectivity diagnostic
      description: Invokes the system ping utility to verify host reachability.
      parameters:
        - name: host
          in: query
          required: true
          schema:
            type: string
        - name: cli_args
          in: query
          schema:
            type: string
      responses:
        '200':
          description: Diagnostic output
  /v2/attachments/upload:
    post:
      summary: Upload customer attachment
      security: []
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
              properties:
                file:
                  type: string
                  format: binary
                filename:
                  type: string
      responses:
        '201':
          description: Uploaded
  /v2/attachments/{fileId}:
    get:
      summary: Retrieve uploaded attachment
      security: []
      responses:
        '200':
          description: Publicly served attachment
`;

const SAMPLE_GRAPHQL_SDL = `type Query {
  user(id: ID!): User
  users: [User!]!
  adminSystemConfig: String
}

type Mutation {
  deleteUser(id: ID!): Boolean
  grantAdminRole(userId: ID!, role: String!): User
}

type User {
  id: ID!
  email: String
  passwordHash: String
  posts: [Post!]!
}

type Post {
  id: ID!
  title: String
  author: User!
}
`;

const SAMPLE_GRAPHQL_GATEWAY_CONFIG = JSON.stringify(
  {
    introspectionEnabled: true,
    maxDepth: null,
    maxComplexity: null,
    batchingEnabled: true,
    rateLimitConfigured: false,
  },
  null,
  2
);

const SAMPLE_CLIENT_SOURCE = `// Sample client/server source & template excerpt for passive XSS, Command Injection, and File Upload review
export function renderSearchBanner() {
  const params = new URLSearchParams(window.location.search);
  const query = params.get('q') || '';
  const banner = document.getElementById('search-banner');
  if (banner) {
    banner.innerHTML = 'Results for: ' + query;
  }
}

export const profileCardTemplate = '<div class="bio">{{{userBio}}}</div>';

// Example backend helper excerpt (passive static review only)
export function runDiagnostic(req: { query: { host: string } }) {
  return child_process.exec('ping -c 1 ' + req.query.host);
}

export const uploadHandler = multer({ dest: './public/uploads' });
`;

const SEVERITY_TEXT_COLORS: Record<string, string> = {
  Critical: 'text-red-700 dark:text-red-400',
  High: 'text-red-600 dark:text-red-400',
  Medium: 'text-amber-600',
  Low: 'text-blue-600',
  Informational: 'text-slate-600 dark:text-slate-400',
};

const LOG_LEVEL_STYLES: Record<AssessmentLogEntry['level'], string> = {
  info: 'text-sky-400',
  success: 'text-emerald-400',
  warn: 'text-amber-400',
  error: 'text-red-400',
};

function formatLogTime(iso: string): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '--:--:--';
  return dt.toLocaleTimeString('en-US', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function getImplementationStatus(plugin: PluginDescriptor): ScannerImplementationStatus {
  if (plugin.implementationStatus) return plugin.implementationStatus;
  return plugin.executable ? 'implemented' : 'planned';
}

export function WorkbenchView({
  targetUrl,
  onTargetUrlChange,
  profile,
  onProfileChange,
  selectedProvider,
  onProviderChange,
  authorizationConfirmed,
  onAuthorizationChange,
  isAssessing,
  assessError,
  report,
  assessmentLogs,
  onClearLogs,
  plugins,
  loadingPlugins,
  pluginsError,
  onRetryPlugins,
  disabledPlugins,
  onTogglePlugin,
  scheduleSummary,
  apiSpecText,
  onApiSpecTextChange,
  graphqlSchemaText,
  onGraphqlSchemaTextChange,
  graphqlGatewayConfigText,
  onGraphqlGatewayConfigTextChange,
  clientSourceText,
  onClientSourceTextChange,
  onRunAssessment,
  onOpenReports,
  onOpenPlugins,
}: WorkbenchViewProps) {
  const urlCheck = validateTargetUrlInput(targetUrl);
  const logContainerRef = useRef<HTMLDivElement | null>(null);

  const [evidencePanelOpen, setEvidencePanelOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<string>('All');
  const [statusFilter, setStatusFilter] = useState<
    'All' | ScannerImplementationStatus | 'incomplete'
  >('All');
  const [enabledFilter, setEnabledFilter] = useState<'All' | 'Enabled' | 'Disabled'>('All');

  const attachedEvidenceCount =
    (apiSpecText.trim() ? 1 : 0) +
    (graphqlSchemaText.trim() || graphqlGatewayConfigText.trim() ? 1 : 0) +
    (clientSourceText.trim() ? 1 : 0);

  useEffect(() => {
    const el = logContainerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [assessmentLogs]);

  const disabledSet = useMemo(() => new Set(disabledPlugins), [disabledPlugins]);

  const lastRunOutcomeByScanner = useMemo(() => {
    const map = new Map<string, { status: string; note?: string; findingsCount: number }>();
    const outcomes = report?.scan_statistics.scanner_outcomes;
    if (!outcomes || typeof outcomes !== 'object') return map;

    const counts = new Map<string, number>();
    for (const f of report?.findings ?? []) {
      counts.set(f.scanner_name, (counts.get(f.scanner_name) ?? 0) + 1);
    }
    const failNotes = new Map<string, string>();
    for (const failed of report?.scan_statistics.scanners_failed ?? []) {
      failNotes.set(failed.id, failed.error);
    }

    for (const [scannerId, status] of Object.entries(outcomes)) {
      map.set(scannerId, {
        status,
        note: failNotes.get(scannerId),
        findingsCount: counts.get(scannerId) ?? 0,
      });
    }
    return map;
  }, [report]);

  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const p of plugins) {
      if (p.category) set.add(p.category);
    }
    return ['All', ...Array.from(set).sort((a, b) => a.localeCompare(b))];
  }, [plugins]);

  const moduleStats = useMemo(() => {
    let implemented = 0;
    let verified = 0;
    let incomplete = 0;
    let planned = 0;
    let unavailable = 0;
    let eligibleForProfile = 0;

    for (const plugin of plugins) {
      const id = plugin.id ?? plugin.name;
      const status = getImplementationStatus(plugin);
      const isExecutable = plugin.executable === true && status === 'implemented';
      if (status === 'implemented') {
        implemented += 1;
        if (plugin.completeness === 'incomplete') incomplete += 1;
        else verified += 1;
      } else if (status === 'unavailable') {
        unavailable += 1;
      } else {
        planned += 1;
      }

      const supportedProfiles = plugin.supportedProfiles ?? ['passive', 'standard'];
      const profileCompatible = supportedProfiles.includes(profile);
      if (isExecutable && !disabledSet.has(id) && profileCompatible) {
        eligibleForProfile += 1;
      }
    }

    return { implemented, verified, incomplete, planned, unavailable, eligibleForProfile };
  }, [plugins, disabledSet, profile]);

  const filteredPlugins = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return plugins.filter((plugin) => {
      const id = plugin.id ?? plugin.name;
      const status = getImplementationStatus(plugin);
      const isExecutable = plugin.executable === true && status === 'implemented';
      const isEnabled = isExecutable && !disabledSet.has(id);

      if (categoryFilter !== 'All' && plugin.category !== categoryFilter) return false;
      if (statusFilter === 'incomplete') {
        if (!(status === 'implemented' && plugin.completeness === 'incomplete')) return false;
      } else if (statusFilter !== 'All' && status !== statusFilter) {
        return false;
      }
      if (enabledFilter === 'Enabled' && !isEnabled) return false;
      if (enabledFilter === 'Disabled' && isEnabled) return false;

      if (!q) return true;
      return (
        id.toLowerCase().includes(q) ||
        (plugin.displayName ?? '').toLowerCase().includes(q) ||
        plugin.category.toLowerCase().includes(q) ||
        plugin.description.toLowerCase().includes(q)
      );
    });
  }, [plugins, searchQuery, categoryFilter, statusFilter, enabledFilter, disabledSet]);

  const hasActiveFilters =
    searchQuery.trim().length > 0 ||
    categoryFilter !== 'All' ||
    statusFilter !== 'All' ||
    enabledFilter !== 'All';

  const resetFilters = () => {
    setSearchQuery('');
    setCategoryFilter('All');
    setStatusFilter('All');
    setEnabledFilter('All');
  };

  const canRunAssessment =
    !isAssessing &&
    authorizationConfirmed &&
    urlCheck.valid &&
    !loadingPlugins &&
    !pluginsError &&
    moduleStats.eligibleForProfile > 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-2 border-b border-slate-200 pb-5 sm:flex-row sm:items-end dark:border-slate-800">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Authorized Security Posture Workbench
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Configure scope, confirm written authorization, and run non-destructive reconnaissance and posture assessment.
          </p>
        </div>
        <div className="text-xs text-slate-500 font-mono tabular-nums dark:text-slate-400">
          {loadingPlugins
            ? 'Loading scanner registry...'
            : pluginsError
              ? 'Registry unavailable'
              : `${moduleStats.eligibleForProfile}/${moduleStats.implemented} Executable (${moduleStats.verified} verified, ${moduleStats.incomplete} incomplete) · ${moduleStats.planned} Planned · Schedule: ${scheduleSummary}`}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left: Target & Safety Controls */}
        <section className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-6 dark:bg-[#111827] dark:border-slate-800">
          <div className="flex items-center justify-between border-b border-slate-100 pb-4 dark:border-slate-800/70">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Target &amp; Authorization Scope</h2>
            <button
              type="button"
              onClick={() => onTargetUrlChange('https://sandbox.sovaeye.local')}
              className="text-xs font-medium text-slate-700 underline decoration-slate-300 underline-offset-4 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100"
            >
              Load Safe Sandbox Target
            </button>
          </div>

          <div className="mt-5 space-y-5">
            <div>
              <label htmlFor="target-url" className="block text-sm font-medium text-slate-800 dark:text-slate-200">
                Authorized Target URL
              </label>
              <div className="mt-1.5 flex flex-col gap-2 sm:flex-row">
                <div className="relative flex-1">
                  <Globe className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                  <input
                    id="target-url"
                    type="url"
                    value={targetUrl}
                    onChange={(e) => onTargetUrlChange(e.target.value)}
                    placeholder="https://sandbox.sovaeye.local or https://your-domain.com"
                    className="w-full rounded-md border border-slate-300 bg-white py-2 pl-9 pr-3 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
                  />
                </div>
                <button
                  type="button"
                  onClick={onRunAssessment}
                  disabled={!canRunAssessment}
                  className="inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-5 py-2 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:bg-slate-300 dark:bg-blue-600 dark:hover:bg-blue-500 dark:disabled:bg-slate-800 dark:disabled:text-slate-500"
                >
                  <Play className="h-4 w-4" />
                  <span>{isAssessing ? 'Assessing...' : 'Run Assessment'}</span>
                </button>
              </div>
              {!urlCheck.valid && targetUrl.trim().length > 0 && (
                <p className="mt-1.5 text-xs text-red-600 dark:text-red-400">{urlCheck.error}</p>
              )}
              {!loadingPlugins && !pluginsError && moduleStats.eligibleForProfile === 0 && (
                <p className="mt-1.5 text-xs text-amber-700 dark:text-amber-400">
                  Enable at least one implemented module compatible with the{' '}
                  <code className="font-mono">{profile}</code> profile before starting an assessment.
                </p>
              )}
              <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
                Use <code className="font-mono text-slate-700 dark:text-slate-300">https://sandbox.sovaeye.local</code> for an instant local posture demonstration across all{' '}
                {moduleStats.implemented || 'enabled'} executable modules, or enter an authorized public domain you own.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="scan-profile" className="block text-sm font-medium text-slate-800 dark:text-slate-200">
                  Assessment Profile
                </label>
                <select
                  id="scan-profile"
                  value={profile}
                  onChange={(e) => onProfileChange(e.target.value as 'passive' | 'standard')}
                  className="mt-1.5 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                >
                  <option value="passive">Passive (Read-Only Default)</option>
                  <option value="standard">Standard (Passive + Harmless Canary)</option>
                </select>
              </div>

              <div>
                <label htmlFor="ai-provider" className="block text-sm font-medium text-slate-800 dark:text-slate-200">
                  CLI AI Provider Target
                </label>
                <select
                  id="ai-provider"
                  value={selectedProvider}
                  onChange={(e) => onProviderChange(e.target.value as AIProviderId)}
                  className="mt-1.5 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                >
                  {AI_PROVIDER_CATALOG.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label} ({p.defaultModel})
                    </option>
                  ))}
                  <option value="none">Disabled (No AI Required)</option>
                </select>
              </div>
            </div>

            <div className="rounded-md border border-slate-200 bg-slate-50 p-4 dark:bg-[#0D1424] dark:border-slate-800">
              <label className="flex cursor-pointer items-start gap-3">
                <input
                  type="checkbox"
                  checked={authorizationConfirmed}
                  onChange={(e) => onAuthorizationChange(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900 dark:border-slate-700 dark:text-slate-100"
                />
                <span className="text-sm text-slate-700 leading-relaxed dark:text-slate-300">
                  <strong className="font-semibold text-slate-900 dark:text-slate-100">Explicit Authorization Declaration:</strong>{' '}
                  I confirm that I own this target or hold explicit written permission to perform non-destructive defensive security posture assessment against it.
                </span>
              </label>
            </div>

            {assessError && (
              <div
                role="alert"
                className="flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{assessError}</span>
              </div>
            )}
          </div>
        </section>

        {/* Right: Safety Boundaries & Assessment Snapshot */}
        <section className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-6 flex flex-col justify-between dark:bg-[#111827] dark:border-slate-800">
          <div>
            <div className="flex items-center justify-between border-b border-slate-100 pb-4 dark:border-slate-800/70">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Safety &amp; Execution Status</h2>
              <Lock className="h-4 w-4 text-slate-500 dark:text-slate-400" />
            </div>

            {!report ? (
              <div className="py-10 text-center">
                <Shield className="mx-auto h-9 w-9 text-slate-300" />
                <h3 className="mt-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
                  No assessment run yet
                </h3>
                <p className="mt-1 text-xs text-slate-500 max-w-xs mx-auto dark:text-slate-400">
                  Confirm authorization and run an assessment against the local sandbox or an authorized target to generate evidence-backed posture findings.
                </p>
              </div>
            ) : (
              <div className="mt-4 space-y-4">
                <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
                  <span className="font-mono truncate max-w-[260px]">
                    {report.assessment_scope.target_url}
                  </span>
                  <span className="font-mono tabular-nums text-emerald-700 font-medium dark:text-emerald-400">
                    Completed in {report.scan_statistics.duration_seconds}s
                  </span>
                </div>

                <div className="grid grid-cols-5 divide-x divide-slate-200 rounded-md border border-slate-200 bg-slate-50 text-center dark:bg-[#0D1424] dark:border-slate-800 dark:divide-slate-800">
                  {(['Critical', 'High', 'Medium', 'Low', 'Informational'] as const).map((sev) => (
                    <div key={sev} className="px-2 py-3">
                      <div className="text-[11px] font-medium text-slate-500 truncate dark:text-slate-400">
                        {sev === 'Informational' ? 'Info' : sev}
                      </div>
                      <div
                        className={`mt-1 font-mono text-lg font-bold tabular-nums ${SEVERITY_TEXT_COLORS[sev]}`}
                      >
                        {report.scan_statistics.severity_counts[sev]}
                      </div>
                    </div>
                  ))}
                </div>

                <dl className="grid grid-cols-3 gap-3 border-t border-slate-100 pt-4 text-xs dark:border-slate-800/70">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">HTTP Requests</dt>
                    <dd className="mt-0.5 font-mono text-sm font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                      {report.scan_statistics.requests_sent}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Endpoints</dt>
                    <dd className="mt-0.5 font-mono text-sm font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                      {report.scan_statistics.endpoints_discovered}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Modules Run</dt>
                    <dd className="mt-0.5 font-mono text-sm font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                      {report.scan_statistics.scanners_executed.length}
                    </dd>
                  </div>
                </dl>

                <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono text-slate-600 tabular-nums dark:text-slate-400">
                  <span>
                    Execution Failed:{' '}
                    <strong className={report.scan_statistics.scanners_failed?.length ? 'text-red-700 dark:text-red-400' : 'text-slate-800 dark:text-slate-200'}>
                      {report.scan_statistics.scanners_failed?.length ?? 0}
                    </strong>
                  </span>
                  <span>
                    Insufficient Evidence:{' '}
                    <strong className="text-slate-800 dark:text-slate-200">
                      {report.scan_statistics.scanners_insufficient_evidence?.length ?? 0}
                    </strong>
                  </span>
                  <span>
                    Disabled by Policy:{' '}
                    <strong className="text-slate-800 dark:text-slate-200">
                      {report.scan_statistics.scanners_skipped?.length ?? 0}
                    </strong>
                  </span>
                  <span>
                    Planned:{' '}
                    <strong className="text-slate-800 dark:text-slate-200">
                      {report.scan_statistics.scanners_unavailable?.length ?? 0}
                    </strong>
                  </span>
                </div>

                <button
                  type="button"
                  onClick={onOpenReports}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-900 transition-colors hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-100"
                >
                  <span>Inspect Full Findings &amp; Export Report</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
              </div>
            )}
          </div>

          <div className="mt-6 border-t border-slate-100 pt-4 text-xs text-slate-500 space-y-1.5 dark:border-slate-800/70 dark:text-slate-400">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
              <span>Private RFC1918, loopback, and cloud metadata IPs blocked by default.</span>
            </div>
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
              <span>Zero destructive operations, credential guessing, or exploit payloads.</span>
            </div>
          </div>
        </section>
      </div>

      {/* Optional Offline API Specification & GraphQL Evidence Drawer */}
      <section
        className="rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800"
        data-testid="api-graphql-evidence-section"
      >
        <button
          type="button"
          onClick={() => setEvidencePanelOpen((prev) => !prev)}
          aria-expanded={evidencePanelOpen}
          data-testid="toggle-api-graphql-evidence"
          className="flex w-full flex-col items-start justify-between gap-2 px-4 py-3.5 text-left transition-colors hover:bg-slate-50 sm:flex-row sm:items-center sm:px-6 dark:hover:bg-slate-800/60"
        >
          <div className="flex w-full min-w-0 flex-1 items-start gap-2.5 sm:w-auto sm:items-center">
            {evidencePanelOpen ? (
              <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-500 sm:mt-0 dark:text-slate-400" />
            ) : (
              <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-500 sm:mt-0 dark:text-slate-400" />
            )}
            <FileCode2 className="mt-0.5 h-4 w-4 shrink-0 text-slate-700 sm:mt-0 dark:text-slate-300" />
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                API, GraphQL &amp; Source Evidence (Optional)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Attach OpenAPI / Swagger specs, GraphQL SDL / gateway config, or static client/server source for passive offline API, GraphQL, SQLi, XSS, Command Injection, and File Upload analysis.
              </p>
            </div>
          </div>
          <span className="shrink-0 pl-9 font-mono text-xs text-slate-600 sm:pl-0 dark:text-slate-400">
            {attachedEvidenceCount > 0
              ? `${attachedEvidenceCount} source${attachedEvidenceCount === 1 ? '' : 's'} attached`
              : 'None attached'}
          </span>
        </button>

        {evidencePanelOpen && (
          <div className="grid grid-cols-1 gap-5 border-t border-slate-200 px-4 py-5 sm:px-6 lg:grid-cols-2 dark:border-slate-800">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="openapi-spec-input"
                  className="text-xs font-semibold text-slate-800 dark:text-slate-200"
                >
                  OpenAPI 3.x / Swagger 2.0 Specification (JSON or YAML)
                </label>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    data-testid="load-sample-openapi"
                    onClick={() => onApiSpecTextChange(SAMPLE_OPENAPI_YAML)}
                    className="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
                  >
                    Load Sample OpenAPI
                  </button>
                  {apiSpecText.trim().length > 0 && (
                    <button
                      type="button"
                      onClick={() => onApiSpecTextChange('')}
                      className="rounded border border-slate-200 px-2 py-0.5 text-[11px] text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 dark:border-slate-800 dark:text-slate-400"
                    >
                      Clear
                    </button>
                  )}
                </div>
              </div>
              <textarea
                id="openapi-spec-input"
                rows={8}
                value={apiSpecText}
                onChange={(e) => onApiSpecTextChange(e.target.value)}
                placeholder="Paste OpenAPI 3.0/3.1 or Swagger 2.0 JSON/YAML (max 512 KB, external $ref blocked)..."
                className="w-full rounded-md border border-slate-300 bg-slate-50 p-2.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none dark:bg-[#0D1424] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
              />
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="graphql-schema-input"
                  className="text-xs font-semibold text-slate-800 dark:text-slate-200"
                >
                  GraphQL Schema (SDL or Introspection JSON)
                </label>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    data-testid="load-sample-graphql"
                    onClick={() => {
                      onGraphqlSchemaTextChange(SAMPLE_GRAPHQL_SDL);
                      onGraphqlGatewayConfigTextChange(SAMPLE_GRAPHQL_GATEWAY_CONFIG);
                    }}
                    className="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
                  >
                    Load Sample GraphQL
                  </button>
                  {(graphqlSchemaText.trim().length > 0 ||
                    graphqlGatewayConfigText.trim().length > 0) && (
                    <button
                      type="button"
                      onClick={() => {
                        onGraphqlSchemaTextChange('');
                        onGraphqlGatewayConfigTextChange('');
                      }}
                      className="rounded border border-slate-200 px-2 py-0.5 text-[11px] text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 dark:border-slate-800 dark:text-slate-400"
                    >
                      Clear
                    </button>
                  )}
                </div>
              </div>
              <textarea
                id="graphql-schema-input"
                rows={5}
                value={graphqlSchemaText}
                onChange={(e) => onGraphqlSchemaTextChange(e.target.value)}
                placeholder="Paste GraphQL SDL (type Query { ... }) or Introspection JSON..."
                className="w-full rounded-md border border-slate-300 bg-slate-50 p-2.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none dark:bg-[#0D1424] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
              />
              <div>
                <label
                  htmlFor="graphql-gateway-input"
                  className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                >
                  Optional GraphQL Gateway / Server Config JSON (depth/complexity/batching posture)
                </label>
                <textarea
                  id="graphql-gateway-input"
                  rows={2}
                  value={graphqlGatewayConfigText}
                  onChange={(e) => onGraphqlGatewayConfigTextChange(e.target.value)}
                  placeholder='{"introspectionEnabled": false, "maxQueryDepth": 8, "maxQueryComplexity": 250}'
                  className="mt-1 w-full rounded-md border border-slate-300 bg-slate-50 p-2 font-mono text-[11px] text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none dark:bg-[#0D1424] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
                />
              </div>
            </div>

            <div className="space-y-2 lg:col-span-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="client-source-input"
                  className="text-xs font-semibold text-slate-800 dark:text-slate-200"
                >
                  Source &amp; Configuration Evidence (Passive XSS / Command / Upload Static Review)
                </label>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    data-testid="load-sample-client-source"
                    onClick={() => onClientSourceTextChange(SAMPLE_CLIENT_SOURCE)}
                    className="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
                  >
                    Load Sample Source
                  </button>
                  {clientSourceText.trim().length > 0 && (
                    <button
                      type="button"
                      onClick={() => onClientSourceTextChange('')}
                      className="rounded border border-slate-200 px-2 py-0.5 text-[11px] text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 dark:border-slate-800 dark:text-slate-400"
                    >
                      Clear
                    </button>
                  )}
                </div>
              </div>
              <textarea
                id="client-source-input"
                rows={4}
                value={clientSourceText}
                onChange={(e) => onClientSourceTextChange(e.target.value)}
                placeholder="Paste client-side JS/TS/JSX, template excerpts, or server-side process/upload handler code for passive XSS, Command Injection, and File Upload posture review..."
                className="w-full rounded-md border border-slate-300 bg-slate-50 p-2.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none dark:bg-[#0D1424] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
              />
            </div>
          </div>
        )}
      </section>

      {/* Real-time Backend Assessment Logs Panel */}
      <section className="rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-6 py-3.5 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-slate-700 dark:text-slate-300" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Real-time Logs</h2>
            <span className="font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
              {isAssessing
                ? '· Streaming from backend...'
                : assessmentLogs.length > 0
                  ? `· ${assessmentLogs.length} event${assessmentLogs.length === 1 ? '' : 's'}`
                  : '· Idle'}
            </span>
          </div>

          {assessmentLogs.length > 0 && (
            <button
              type="button"
              onClick={onClearLogs}
              disabled={isAssessing}
              className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Clear Logs</span>
            </button>
          )}
        </div>

        <div
          ref={logContainerRef}
          role="log"
          aria-live="polite"
          aria-label="Real-time backend assessment progress logs"
          data-testid="realtime-logs-panel"
          className="max-h-60 overflow-y-auto rounded-b-lg bg-slate-950 px-5 py-4 font-mono text-xs leading-relaxed text-slate-200"
        >
          {assessmentLogs.length === 0 ? (
            <p className="text-slate-400">
              Awaiting assessment start. Confirm authorization and click Run Assessment to stream live backend progress messages here.
            </p>
          ) : (
            <ul className="space-y-1.5">
              {assessmentLogs.map((entry) => (
                <li key={entry.id} className="flex items-start gap-2.5">
                  <span className="shrink-0 tabular-nums text-slate-500 dark:text-slate-400">
                    [{formatLogTime(entry.timestamp)}]
                  </span>
                  <span
                    className={`w-16 shrink-0 font-semibold ${LOG_LEVEL_STYLES[entry.level]}`}
                  >
                    {entry.stage}
                  </span>
                  <span className="min-w-0 break-words text-slate-100">
                    {entry.message}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      {/* Dynamic Backend-Driven Assessment Modules Registry */}
      <section className="rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800" data-testid="workbench-modules-section">
        <div className="flex flex-col justify-between gap-2 border-b border-slate-200 px-6 py-4 sm:flex-row sm:items-center dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Scanner Registry &amp; Execution Eligibility
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Live metadata from <code className="font-mono text-slate-700 dark:text-slate-300">GET /api/plugins</code>. Planned and unavailable modules cannot execute.
            </p>
          </div>
          <div className="flex items-center gap-4">
            <span className="text-xs text-slate-600 font-mono tabular-nums dark:text-slate-400">
              {moduleStats.eligibleForProfile} eligible · {moduleStats.implemented} implemented · {moduleStats.planned} planned
            </span>
            <button
              type="button"
              onClick={() => onOpenPlugins()}
              className="text-xs font-medium text-slate-800 underline decoration-slate-300 underline-offset-4 hover:text-slate-950 dark:text-slate-200"
            >
              Configure All Plugins
            </button>
          </div>
        </div>

        {/* Dynamic Filter Toolbar */}
        <div className="flex flex-col gap-3 border-b border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] px-6 py-3.5 lg:flex-row lg:items-center lg:justify-between dark:border-slate-800">
          <div className="relative flex-1 max-w-md">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="search"
              aria-label="Search modules by name or ID"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search modules by name, ID, or category..."
              className="w-full rounded-md border border-slate-300 bg-white py-1.5 pl-9 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter by category"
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

            <select
              aria-label="Filter by implementation status"
              value={statusFilter}
              onChange={(e) =>
                setStatusFilter(
                  e.target.value as 'All' | ScannerImplementationStatus | 'incomplete'
                )
              }
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-200"
            >
              <option value="All">All Statuses</option>
              <option value="implemented">Implemented — Verified &amp; Active ({moduleStats.implemented})</option>
              <option value="incomplete">Implemented — Incomplete ({moduleStats.incomplete})</option>
              <option value="planned">Planned ({moduleStats.planned})</option>
              <option value="unavailable">Unavailable ({moduleStats.unavailable})</option>
            </select>

            <select
              aria-label="Filter by enabled state"
              value={enabledFilter}
              onChange={(e) =>
                setEnabledFilter(e.target.value as 'All' | 'Enabled' | 'Disabled')
              }
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-200"
            >
              <option value="All">All Selections</option>
              <option value="Enabled">Enabled Only</option>
              <option value="Disabled">Disabled / Inactive</option>
            </select>

            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetFilters}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-300"
              >
                Reset
              </button>
            )}
          </div>
        </div>

        {/* Loading, Error, Empty, or Table State */}
        {loadingPlugins ? (
          <div className="divide-y divide-slate-100 px-6 py-4 dark:divide-slate-800/70" data-testid="workbench-plugins-loading">
            {[0, 1, 2, 3, 4].map((row) => (
              <div key={row} className="flex items-center justify-between py-3 animate-pulse">
                <div className="space-y-1.5">
                  <div className="h-3.5 w-44 rounded bg-slate-200 dark:bg-slate-800" />
                  <div className="h-3 w-28 rounded bg-slate-100 dark:bg-slate-800/80" />
                </div>
                <div className="h-3.5 w-24 rounded bg-slate-200 dark:bg-slate-800" />
                <div className="h-5 w-9 rounded-full bg-slate-200 dark:bg-slate-800" />
              </div>
            ))}
          </div>
        ) : pluginsError ? (
          <div
            role="alert"
            data-testid="workbench-plugins-error"
            className="flex flex-col items-center justify-center gap-3 px-6 py-10 text-center"
          >
            <AlertTriangle className="h-7 w-7 text-red-600 dark:text-red-400" />
            <div>
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Unable to load scanner registry from backend
              </p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{pluginsError}</p>
            </div>
            <button
              type="button"
              onClick={onRetryPlugins}
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Retry</span>
            </button>
          </div>
        ) : filteredPlugins.length === 0 ? (
          <div className="px-6 py-10 text-center" data-testid="workbench-plugins-empty">
            <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
              No scanner modules match the active filters.
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Adjust your search term, category, implementation status, or enabled filter.
            </p>
            {hasActiveFilters && (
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
                  <th className="px-6 py-2.5">Module</th>
                  <th className="px-4 py-2.5">Category</th>
                  <th className="px-4 py-2.5">Implementation</th>
                  <th className="px-4 py-2.5">Profile ({profile})</th>
                  <th className="px-4 py-2.5">Eligibility</th>
                  <th className="px-4 py-2.5 text-right">Select</th>
                  <th className="px-6 py-2.5 text-right">Config</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {filteredPlugins.map((plugin) => {
                  const id = plugin.id ?? plugin.name;
                  const status = getImplementationStatus(plugin);
                  const isExecutable = plugin.executable === true && status === 'implemented';
                  const isEnabled = isExecutable && !disabledSet.has(id);
                  const supportedProfiles = plugin.supportedProfiles ?? ['passive', 'standard'];
                  const profileCompatible = supportedProfiles.includes(profile);

                  let eligibilityText = 'Eligible';
                  let eligibilityClass = 'font-semibold text-emerald-700';
                  if (status === 'planned') {
                    eligibilityText = 'Non-Executable (Planned)';
                    eligibilityClass = 'text-slate-500';
                  } else if (status === 'unavailable' || !isExecutable) {
                    eligibilityText = 'Non-Executable (Unavailable)';
                    eligibilityClass = 'text-red-700';
                  } else if (!profileCompatible) {
                    eligibilityText = 'Disabled by Policy (Profile)';
                    eligibilityClass = 'text-amber-700';
                  } else if (!isEnabled) {
                    eligibilityText = 'Disabled by Policy (Operator)';
                    eligibilityClass = 'text-slate-500';
                  }

                  const isIncomplete = status === 'implemented' && plugin.completeness === 'incomplete';
                  const lastOutcome = lastRunOutcomeByScanner.get(id);
                  let lastRunLabel: string | null = null;
                  let lastRunClass = 'text-slate-500';
                  if (lastOutcome) {
                    if (lastOutcome.status === 'failed') {
                      lastRunLabel = 'Execution Failed';
                      lastRunClass = 'text-red-700 font-medium';
                    } else if (lastOutcome.status === 'insufficient_evidence') {
                      lastRunLabel = 'Insufficient Evidence';
                      lastRunClass = 'text-amber-700 font-medium';
                    } else if (
                      lastOutcome.status === 'disabled_by_operator' ||
                      lastOutcome.status === 'disabled_by_profile' ||
                      lastOutcome.status === 'skipped_by_profile'
                    ) {
                      lastRunLabel = 'Disabled by Policy';
                      lastRunClass = 'text-slate-500';
                    } else if (
                      lastOutcome.status === 'executed' ||
                      lastOutcome.status === 'executed_incomplete'
                    ) {
                      lastRunLabel = `Executed (${lastOutcome.findingsCount} finding${lastOutcome.findingsCount === 1 ? '' : 's'})`;
                      lastRunClass = 'text-slate-500';
                    }
                  }

                  return (
                    <tr
                      key={id}
                      data-testid={`workbench-module-row-${id}`}
                      className={`transition-colors hover:bg-slate-50/80 dark:bg-slate-800/60 ${
                        isExecutable ? '' : 'bg-slate-50/40 dark:bg-slate-900/40'
                      }`}
                    >
                      <td className="px-6 py-3">
                        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {plugin.displayName || plugin.name}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{id}</div>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-700 whitespace-nowrap dark:text-slate-300">
                        {plugin.category}
                      </td>
                      <td className="px-4 py-3 text-xs whitespace-nowrap">
                        {status === 'implemented' ? (
                          isIncomplete ? (
                            <span
                              title={plugin.completenessNote}
                              className="inline-flex items-center gap-1.5 font-medium text-amber-700 dark:text-amber-400"
                            >
                              <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                              Implemented — Incomplete
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                              <span className="h-1.5 w-1.5 rounded-full bg-emerald-600" />
                              Implemented — Verified
                            </span>
                          )
                        ) : status === 'unavailable' ? (
                          <span className="inline-flex items-center gap-1.5 font-medium text-red-700 dark:text-red-400">
                            <span className="h-1.5 w-1.5 rounded-full bg-red-600" />
                            Unavailable
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 font-medium text-slate-500 dark:text-slate-400">
                            <span className="h-1.5 w-1.5 rounded-full bg-slate-400" />
                            Planned
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs whitespace-nowrap">
                        {profileCompatible ? (
                          <span className="text-slate-700 dark:text-slate-300">Compatible</span>
                        ) : (
                          <span className="text-amber-700 dark:text-amber-400">
                            Requires {supportedProfiles.join('/')}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-xs whitespace-nowrap">
                        <div className={eligibilityClass}>{eligibilityText}</div>
                        {lastRunLabel && (
                          <div
                            title={lastOutcome?.note}
                            className={`mt-0.5 text-[11px] font-mono ${lastRunClass}`}
                          >
                            {lastRunLabel}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <button
                          type="button"
                          role="switch"
                          disabled={!isExecutable}
                          aria-checked={isEnabled}
                          aria-label={
                            isExecutable
                              ? `Toggle ${plugin.displayName || id} module`
                              : `${plugin.displayName || id} is ${status} and cannot execute`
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
                      <td className="px-6 py-3 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onOpenPlugins(id)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-950 underline decoration-slate-300 underline-offset-4 dark:text-slate-300"
                        >
                          <SlidersHorizontal className="h-3 w-3" />
                          <span>{isExecutable ? 'Configure' : 'Details'}</span>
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
    </div>
  );
}
