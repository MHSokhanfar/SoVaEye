import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Lock, LogOut, RefreshCw, ShieldCheck } from 'lucide-react';
import type {
  InfrastructureAdapterMetadata,
  InfrastructureConnectionProfile,
  InfrastructureCredentialReference,
  InfrastructurePlatform,
} from '../infrastructure/types';
import type {
  AssessmentDomainDefinition,
  AssessmentModuleDescriptor,
  AssessmentStatusMetrics,
} from '../infrastructure/modules/types';
import type { NavTab, PluginDescriptor } from '../types/sovaeye';
import { useOperatorAuth } from '../context/OperatorAuthContext';
import { PlatformCatalogTab } from './infrastructure/PlatformCatalogTab';
import { AssessmentModulesTab } from './infrastructure/AssessmentModulesTab';
import { ConnectionProfilesTab } from './infrastructure/ConnectionProfilesTab';
import { ConnectionTestingTab } from './infrastructure/ConnectionTestingTab';
import { SimulationTab } from './infrastructure/SimulationTab';
import { PageHeader, StatMetric, Tabs } from './ui';

type InfraSubTab = 'modules' | 'catalog' | 'profiles' | 'testing' | 'simulation';

export type InfrastructureSectionMode =
  | 'enterprise_modules'
  | 'infrastructure'
  | 'simulation';

interface InfrastructureViewProps {
  sectionMode?: InfrastructureSectionMode;
  webPlugins?: readonly PluginDescriptor[];
  onNavigateTab?: (tab: NavTab) => void;
}

export function InfrastructureView({
  sectionMode = 'infrastructure',
  webPlugins = [],
  onNavigateTab,
}: InfrastructureViewProps = {}) {
  const {
    authToken,
    operatorId,
    authStatus,
    submitting: authSubmitting,
    authError,
    authenticate,
    signOut,
    invalidateSession,
  } = useOperatorAuth();

  const [infraSubTab, setInfraSubTab] = useState<'catalog' | 'profiles' | 'testing'>('catalog');

  const activeSubTab: InfraSubTab =
    sectionMode === 'enterprise_modules'
      ? 'modules'
      : sectionMode === 'simulation'
        ? 'simulation'
        : infraSubTab;

  // Authoritative catalog state from backend
  const [platforms, setPlatforms] = useState<InfrastructurePlatform[]>([]);
  const [adapters, setAdapters] = useState<InfrastructureAdapterMetadata[]>([]);
  const [verificationSummary, setVerificationSummary] = useState<{
    unitTested: number;
    mockIntegrationTested: number;
    loopbackIntegrationTested: number;
    stagingVerified: number;
    realVendorIntegrationTested: number;
    notExternallyVerified: number;
  } | null>(null);
  const [assessmentModules, setAssessmentModules] = useState<AssessmentModuleDescriptor[]>([]);
  const [assessmentDomains, setAssessmentDomains] = useState<AssessmentDomainDefinition[]>([]);
  const [moduleMetrics, setModuleMetrics] = useState<AssessmentStatusMetrics | null>(null);
  const [loadingCatalog, setLoadingCatalog] = useState(true);
  const [catalogError, setCatalogError] = useState<string | null>(null);

  // Inline operator sign-in form inputs (bound to shared OperatorAuthContext)
  const [authInputOperator, setAuthInputOperator] = useState('security-operator@org.local');
  const [authInputPasscode, setAuthInputPasscode] = useState('');
  const [showAuthOnModules, setShowAuthOnModules] = useState(false);

  // Server-backed profiles and credential references (metadata only, zero secrets)
  const [profiles, setProfiles] = useState<InfrastructureConnectionProfile[]>([]);
  const [credentials, setCredentials] = useState<InfrastructureCredentialReference[]>([]);
  const [preselectedAdapter, setPreselectedAdapter] =
    useState<InfrastructureAdapterMetadata | null>(null);
  const [selectedTestProfileId, setSelectedTestProfileId] = useState<string | null>(null);

  const loadCatalog = useCallback(async () => {
    setLoadingCatalog(true);
    setCatalogError(null);
    try {
      const [platResp, adapResp, modResp] = await Promise.all([
        fetch('/api/infrastructure/platforms'),
        fetch('/api/infrastructure/adapters'),
        fetch('/api/infrastructure/modules'),
      ]);

      if (!platResp.ok || !adapResp.ok || !modResp.ok) {
        throw new Error(
          'Failed to load infrastructure platform, adapter, and assessment module catalogs from backend.'
        );
      }
      const platData = await platResp.json();
      const adapData = await adapResp.json();
      const modData = await modResp.json();
      setPlatforms(Array.isArray(platData?.platforms) ? platData.platforms : []);
      setAdapters(Array.isArray(adapData?.adapters) ? adapData.adapters : []);
      setVerificationSummary(adapData?.verificationSummary ?? null);
      setAssessmentModules(Array.isArray(modData?.modules) ? modData.modules : []);
      setAssessmentDomains(Array.isArray(modData?.domains) ? modData.domains : []);
      setModuleMetrics(modData?.metrics ?? null);
    } catch (err) {
      setCatalogError(
        err instanceof Error
          ? err.message
          : 'Unable to contact backend infrastructure catalog endpoints.'
      );
    } finally {
      setLoadingCatalog(false);
    }
  }, []);

  const loadProfilesAndCredentials = useCallback(async () => {
    if (!authToken) {
      setProfiles([]);
      setCredentials([]);
      return;
    }
    const headers = { Authorization: `Bearer ${authToken}` };
    const [profResp, credResp] = await Promise.all([
      fetch('/api/infrastructure/profiles', { headers }),
      fetch('/api/infrastructure/credentials', { headers }),
    ]);

    if (profResp.status === 401 || credResp.status === 401) {
      invalidateSession();
      setProfiles([]);
      setCredentials([]);
      return;
    }
    if (profResp.ok) {
      const data = await profResp.json();
      setProfiles(Array.isArray(data?.profiles) ? data.profiles : []);
    }
    if (credResp.ok) {
      const data = await credResp.json();
      setCredentials(Array.isArray(data?.credentials) ? data.credentials : []);
    }
  }, [authToken, invalidateSession]);

  useEffect(() => {
    void loadCatalog();
  }, [loadCatalog]);

  useEffect(() => {
    void loadProfilesAndCredentials();
  }, [loadProfilesAndCredentials]);

  const handleOperatorAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await authenticate(authInputOperator, authInputPasscode);
    if (ok) {
      setAuthInputPasscode('');
    }
  };

  const summary = useMemo(() => {
    const implementedAdapters = adapters.filter((a) => a.executable).length;
    const plannedAdapters = adapters.filter((a) => !a.executable).length;
    return {
      totalCatalogModules: moduleMetrics?.totalCatalogModules ?? assessmentModules.length,
      implementedModules: moduleMetrics?.implementedModules ?? 0,
      plannedModules: moduleMetrics?.plannedModules ?? assessmentModules.length,
      platforms: platforms.length,
      implementedAdapters,
      plannedAdapters,
      profiles: profiles.length,
    };
  }, [platforms, adapters, profiles, moduleMetrics, assessmentModules.length]);

  const headerMeta =
    sectionMode === 'enterprise_modules'
      ? {
          title: 'Enterprise Assessment Modules',
          description:
            'Authoritative 60-module enterprise assessment catalog organized across 8 infrastructure security domains with read-only offline collector workflows.',
          crumb: 'Enterprise Modules',
        }
      : sectionMode === 'simulation'
        ? {
            title: 'Offline Enterprise Simulation Lab',
            description:
              'Deterministic offline validation lab exercising all 11 real Base Infrastructure Adapters, Enterprise Modules, and Web/API scanners across 5 synthetic environments and 24 fault scenarios.',
            crumb: 'Simulation Lab',
          }
        : {
            title: 'Infrastructure Adapters & Connectivity',
            description:
              '11 read-only Base Infrastructure Adapters with separated six-tier verification accounting (Real vendor verified: 0/11), server-validated connection profiles, and staged connectivity testing.',
            crumb: 'Infrastructure',
          };

  return (
    <div className="space-y-6" data-testid={`workspace-${sectionMode}`}>
      <PageHeader
        title={headerMeta.title}
        description={headerMeta.description}
        breadcrumbs={[{ label: 'Security Catalogs' }, { label: headerMeta.crumb }]}
        actions={
          sectionMode === 'infrastructure' ? (
            <Tabs
              ariaLabel="Infrastructure workspace tabs"
              activeId={infraSubTab}
              onChange={setInfraSubTab}
              options={[
                { id: 'catalog', label: 'Platform Catalog', count: adapters.length },
                { id: 'profiles', label: 'Connection Profiles', count: authToken ? profiles.length : undefined },
                { id: 'testing', label: 'Connection Testing' },
              ]}
            />
          ) : undefined
        }
      />

      {/* Summary Strip (shown on Infrastructure & Simulation sections) */}
      {sectionMode !== 'enterprise_modules' && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <StatMetric
            label="Catalog Modules"
            value={summary.totalCatalogModules}
            subtext={`${summary.implementedModules} operational · ${summary.plannedModules} planned`}
          />
          <StatMetric
            label="Platform Families"
            value={summary.platforms}
            subtext="Enterprise infrastructure scope"
          />
          <StatMetric
            label="Base Adapters"
            value={`${summary.implementedAdapters}/${adapters.length || summary.implementedAdapters}`}
            subtext={
              verificationSummary
                ? `${summary.implementedAdapters} impl · ${verificationSummary.mockIntegrationTested} mock (${verificationSummary.loopbackIntegrationTested} loopback) · ${verificationSummary.stagingVerified} staging · ${verificationSummary.realVendorIntegrationTested} live vendor`
                : `${summary.implementedAdapters} implemented`
            }
          />
          <StatMetric
            label="Server Profiles"
            value={authToken ? summary.profiles : '—'}
            subtext={authToken ? 'Authenticated operator view' : 'Sign in to manage profiles'}
          />
        </div>
      )}

      {/* Inline Operator Session Guard Bar */}
      {(activeSubTab === 'profiles' ||
        activeSubTab === 'testing' ||
        activeSubTab === 'simulation' ||
        showAuthOnModules ||
        Boolean(authToken && operatorId)) && (
        <section
          aria-label="Operator authentication"
          data-testid="operator-auth-bar"
          className="rounded-lg border border-slate-200 bg-white px-5 py-4 dark:border-slate-800 dark:bg-[#111827]"
        >
          {authToken && operatorId ? (
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 text-xs">
                <ShieldCheck
                  className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400"
                  aria-hidden="true"
                />
                <div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100">
                    Authenticated Enterprise Session · <span className="font-mono">{operatorId}</span>
                  </div>
                  <p className="mt-0.5 text-slate-600 dark:text-slate-400">
                    Protected by HttpOnly session cookie, in-memory CSRF token, and server-side RBAC enforcement.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => void signOut()}
                className="inline-flex min-h-[34px] items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#161F30] dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Sign Out</span>
              </button>
            </div>
          ) : (
            <form onSubmit={handleOperatorAuthSubmit} className="space-y-3">
              <div className="flex items-start gap-2.5 text-xs">
                <Lock className="mt-0.5 h-4 w-4 shrink-0 text-slate-600 dark:text-slate-400" aria-hidden="true" />
                <div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100">
                    {authStatus?.requiresBootstrap
                      ? 'First-Run Super Admin Bootstrap Required'
                      : 'Enterprise Sign-In Required for Protected Operations'}
                  </div>
                  <p className="mt-0.5 text-slate-600 dark:text-slate-400">
                    Infrastructure profiles, credential references, simulation, and connection validation routes require a server-verified enterprise session with RBAC permissions.
                  </p>
                </div>
              </div>

              {authError && (
                <div
                  role="alert"
                  className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300"
                >
                  {authError}
                </div>
              )}

              <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
                <div className="flex-1">
                  <label
                    htmlFor="operator-id"
                    className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                  >
                    Username or Email
                  </label>
                  <input
                    id="operator-id"
                    type="text"
                    required
                    value={authInputOperator}
                    onChange={(e) => setAuthInputOperator(e.target.value)}
                    className="mt-1 min-h-[38px] w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-[#0D1424] dark:text-slate-100"
                  />
                </div>
                <div className="flex-1">
                  <label
                    htmlFor="operator-passcode"
                    className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
                  >
                    Password
                  </label>
                  <input
                    id="operator-passcode"
                    type="password"
                    required
                    minLength={8}
                    autoComplete="current-password"
                    value={authInputPasscode}
                    onChange={(e) => setAuthInputPasscode(e.target.value)}
                    placeholder="Enter your password"
                    className="mt-1 min-h-[38px] w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-[#0D1424] dark:text-slate-100"
                  />
                </div>
                <button
                  type="submit"
                  disabled={authSubmitting}
                  data-testid="operator-auth-submit"
                  className="min-h-[38px] whitespace-nowrap rounded-md bg-blue-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
                >
                  {authSubmitting ? 'Verifying...' : 'Sign In'}
                </button>
              </div>
            </form>
          )}
        </section>
      )}

      {catalogError ? (
        <div
          role="alert"
          className="flex flex-col items-center justify-center gap-3 rounded-lg border border-red-200 bg-white px-6 py-12 text-center dark:border-red-900/60 dark:bg-[#111827]"
        >
          <AlertTriangle className="h-7 w-7 text-red-600 dark:text-red-400" aria-hidden="true" />
          <div>
            <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Unable to load Infrastructure Catalog
            </p>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{catalogError}</p>
          </div>
          <button
            type="button"
            onClick={() => void loadCatalog()}
            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-md bg-blue-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Retry</span>
          </button>
        </div>
      ) : (
        <>
          {activeSubTab === 'modules' && (
            <AssessmentModulesTab
              modules={assessmentModules}
              domains={assessmentDomains}
              metrics={moduleMetrics}
              loading={loadingCatalog}
              authToken={authToken}
              operatorId={operatorId}
              onRequestAuth={() => setShowAuthOnModules(true)}
              webPlugins={webPlugins}
              adapters={adapters}
              onOpenWebPlugins={onNavigateTab ? () => onNavigateTab('web_api') : undefined}
              onOpenWorkbench={onNavigateTab ? () => onNavigateTab('assessments') : undefined}
              onOpenBaseAdapters={
                onNavigateTab ? () => onNavigateTab('infrastructure') : () => setInfraSubTab('catalog')
              }
            />
          )}

          {activeSubTab === 'catalog' && (
            <PlatformCatalogTab
              platforms={platforms}
              adapters={adapters}
              loading={loadingCatalog}
              onCreateProfileForAdapter={(adapter) => {
                setPreselectedAdapter(adapter);
                setInfraSubTab('profiles');
              }}
            />
          )}

          {activeSubTab === 'profiles' && (
            <ConnectionProfilesTab
              authToken={authToken}
              adapters={adapters}
              profiles={profiles}
              credentials={credentials}
              preselectedAdapter={preselectedAdapter}
              onRefreshProfilesAndCredentials={loadProfilesAndCredentials}
              onTestProfile={(profileId) => {
                setSelectedTestProfileId(profileId);
                setInfraSubTab('testing');
              }}
            />
          )}

          {activeSubTab === 'testing' && (
            <ConnectionTestingTab
              authToken={authToken}
              operatorId={operatorId}
              profiles={profiles}
              initialProfileId={selectedTestProfileId}
              onValidationCompleted={loadProfilesAndCredentials}
            />
          )}

          {activeSubTab === 'simulation' && (
            <SimulationTab authToken={authToken} operatorId={operatorId} />
          )}
        </>
      )}
    </div>
  );
}
