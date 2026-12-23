import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ThemeProvider } from './context/ThemeContext';
import { OperatorAuthProvider, useAuth } from './context/OperatorAuthContext';
import { AppShell, SIDEBAR_NAV_ITEMS, type CanonicalWorkspaceId } from './components/AppShell';
import { AuthScreen } from './components/auth/AuthScreen';
import { OverviewDashboardView } from './components/OverviewDashboardView';
import { LoadingSkeleton } from './components/ui';
import type { AssessmentWorkspaceTab } from './components/SecurityAssessmentsView';
import type { IntegrationSubTabId } from './components/IntegrationsView';
import type { AdministrationTabId } from './components/AdministrationView';

const SecurityAssessmentsView = lazy(() =>
  import('./components/SecurityAssessmentsView').then((m) => ({
    default: m.SecurityAssessmentsView,
  }))
);
const ReportsView = lazy(() =>
  import('./components/ReportsView').then((m) => ({ default: m.ReportsView }))
);
const FindingsView = lazy(() =>
  import('./components/FindingsView').then((m) => ({ default: m.FindingsView }))
);
const PluginsView = lazy(() =>
  import('./components/PluginsView').then((m) => ({ default: m.PluginsView }))
);
const InfrastructureView = lazy(() =>
  import('./components/InfrastructureView').then((m) => ({ default: m.InfrastructureView }))
);
const AuditTrailView = lazy(() =>
  import('./components/AuditTrailView').then((m) => ({ default: m.AuditTrailView }))
);
const IntegrationsView = lazy(() =>
  import('./components/IntegrationsView').then((m) => ({ default: m.IntegrationsView }))
);
const AdministrationView = lazy(() =>
  import('./components/AdministrationView').then((m) => ({ default: m.AdministrationView }))
);
const SettingsView = lazy(() =>
  import('./components/SettingsView').then((m) => ({ default: m.SettingsView }))
);
import type {
  AIProviderId,
  AssessmentLogEntry,
  ModuleSettingsMap,
  NavTab,
  PluginDescriptor,
  ScanHistoryEntry,
  ScanReport,
  ScheduleSettings,
  ScheduledAuthorizationRecord,
} from './types/sovaeye';
import type { InfrastructureAdapterMetadata } from './infrastructure/types';
import type {
  AssessmentDomainDefinition,
  AssessmentModuleDescriptor,
} from './infrastructure/modules/types';
import type { SimulationRunSummary } from './infrastructure/simulation/types';
import {
  buildBaselineHistory,
  computeNextRunIso,
  formatScheduleSummary,
  intervalToMs,
  parseSseChunk,
} from './utils/assessmentUtils';
import {
  resolveCanonicalNavTab,
  type ServerAssessmentRecord,
} from './utils/dashboardMetrics';
import { validateScheduledAuthorization } from './scanners/authorization';

const HISTORY_STORAGE_KEY = 'sovaeye_scan_history_v1';
const MODULE_CONFIG_STORAGE_KEY = 'sovaeye_module_config_v1';
const SCHEDULED_AUTH_STORAGE_KEY = 'sovaeye_scheduled_auth_v1';

function loadInitialHistory(): ScanHistoryEntry[] {
  try {
    const raw = window.localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) return buildBaselineHistory();
    const parsed = JSON.parse(raw);
    if (
      Array.isArray(parsed) &&
      parsed.every(
        (item) =>
          item &&
          typeof item.id === 'string' &&
          typeof item.recordedAt === 'string' &&
          item.report &&
          Array.isArray(item.report.findings)
      )
    ) {
      return parsed as ScanHistoryEntry[];
    }
  } catch {
    // Fallback to clean deterministic baseline snapshots
  }
  return buildBaselineHistory();
}

function loadInitialModuleConfig(): {
  disabledPlugins: string[];
  moduleSettings: ModuleSettingsMap;
} {
  try {
    const raw = window.localStorage.getItem(MODULE_CONFIG_STORAGE_KEY);
    if (!raw) return { disabledPlugins: [], moduleSettings: {} };
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') {
      const disabledPlugins = Array.isArray(parsed.disabledPlugins)
        ? parsed.disabledPlugins.filter((id: unknown): id is string => typeof id === 'string')
        : [];
      const moduleSettings =
        parsed.moduleSettings &&
        typeof parsed.moduleSettings === 'object' &&
        !Array.isArray(parsed.moduleSettings)
          ? (parsed.moduleSettings as ModuleSettingsMap)
          : {};
      return { disabledPlugins, moduleSettings };
    }
  } catch {
    // Ignore storage read errors
  }
  return { disabledPlugins: [], moduleSettings: {} };
}

function loadInitialScheduledAuth(): ScheduledAuthorizationRecord | null {
  try {
    const raw = window.localStorage.getItem(SCHEDULED_AUTH_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as ScheduledAuthorizationRecord;
    }
  } catch {
    // Ignore storage read errors
  }
  return null;
}

function SoVaEyeApplication() {
  const {
    user,
    authenticated,
    loadingStatus,
    authHeaders,
    hasPermission,
    hasAnyPermission,
    invalidateSession,
  } = useAuth();

  const [activeWorkspace, setActiveWorkspace] = useState<CanonicalWorkspaceId>('overview');
  const [assessmentSubTab, setAssessmentSubTab] = useState<AssessmentWorkspaceTab>('runner');
  const [adminInitialTab, setAdminInitialTab] = useState<AdministrationTabId>('users');
  const [integrationInitialTab, setIntegrationInitialTab] =
    useState<IntegrationSubTabId>('overview');

  const [targetUrl, setTargetUrl] = useState<string>('https://sandbox.sovaeye.local');
  const [profile, setProfile] = useState<'passive' | 'standard'>('passive');
  const [selectedProvider, setSelectedProvider] = useState<AIProviderId>('ollama');
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState<boolean>(false);
  const [apiSpecText, setApiSpecText] = useState<string>('');
  const [graphqlSchemaText, setGraphqlSchemaText] = useState<string>('');
  const [graphqlGatewayConfigText, setGraphqlGatewayConfigText] = useState<string>('');
  const [clientSourceText, setClientSourceText] = useState<string>('');

  // Authoritative catalogs fetched from backend
  const [plugins, setPlugins] = useState<PluginDescriptor[]>([]);
  const [loadingPlugins, setLoadingPlugins] = useState<boolean>(true);
  const [pluginsError, setPluginsError] = useState<string | null>(null);
  const [selectedPluginId, setSelectedPluginId] = useState<string | null>(null);

  const [enterpriseDomains, setEnterpriseDomains] = useState<AssessmentDomainDefinition[]>([]);
  const [enterpriseModules, setEnterpriseModules] = useState<AssessmentModuleDescriptor[]>([]);
  const [adapters, setAdapters] = useState<InfrastructureAdapterMetadata[]>([]);
  const [verificationSummary, setVerificationSummary] = useState<{
    unitTested: number;
    mockIntegrationTested: number;
    loopbackIntegrationTested: number;
    stagingVerified: number;
    realVendorIntegrationTested: number;
    notExternallyVerified: number;
  } | null>(null);
  const [serverAssessments, setServerAssessments] = useState<ServerAssessmentRecord[]>([]);
  const [simulationRuns, setSimulationRuns] = useState<SimulationRunSummary[]>([]);
  const [loadingOverviewData, setLoadingOverviewData] = useState<boolean>(false);

  const initialModuleConfig = useMemo(() => loadInitialModuleConfig(), []);
  const [disabledPlugins, setDisabledPlugins] = useState<string[]>(
    initialModuleConfig.disabledPlugins
  );
  const [moduleSettings, setModuleSettings] = useState<ModuleSettingsMap>(
    initialModuleConfig.moduleSettings
  );

  const [scheduledAuthorization, setScheduledAuthorization] =
    useState<ScheduledAuthorizationRecord | null>(() => loadInitialScheduledAuth());

  const [schedule, setSchedule] = useState<ScheduleSettings>({
    enabled: false,
    intervalValue: 6,
    intervalUnit: 'hours',
    nextRunAt: null,
    lastRunAt: null,
    runsCompleted: 0,
  });

  const [isAssessing, setIsAssessing] = useState<boolean>(false);
  const [assessError, setAssessError] = useState<string | null>(null);
  const [assessmentLogs, setAssessmentLogs] = useState<AssessmentLogEntry[]>([]);
  const [scanHistory, setScanHistory] = useState<ScanHistoryEntry[]>(() => loadInitialHistory());
  const [activeHistoryId, setActiveHistoryId] = useState<string | null>(null);
  const [comparePair, setComparePair] = useState<{
    baselineId: string | null;
    currentId: string | null;
  }>({ baselineId: null, currentId: null });
  const [report, setReport] = useState<ScanReport | null>(null);

  const abortControllerRef = useRef<AbortController | null>(null);

  const isWorkspaceAllowed = useCallback(
    (workspace: CanonicalWorkspaceId): boolean => {
      const def = SIDEBAR_NAV_ITEMS.find((item) => item.id === workspace);
      if (!def) return true;
      return hasAnyPermission(def.requiredAnyPermissions);
    },
    [hasAnyPermission]
  );

  const handleNavigate = useCallback(
    (tab: NavTab) => {
      const resolved = resolveCanonicalNavTab(tab);
      if (!isWorkspaceAllowed(resolved.workspace)) {
        setActiveWorkspace('overview');
        return;
      }
      setActiveWorkspace(resolved.workspace);
      if (resolved.assessmentSubTab) {
        setAssessmentSubTab(resolved.assessmentSubTab);
      }
      if (tab === 'source') {
        setIntegrationInitialTab('cli_source');
      } else if (resolved.workspace === 'integrations') {
        setIntegrationInitialTab('overview');
      }
    },
    [isWorkspaceAllowed]
  );

  useEffect(() => {
    if (authenticated && !isWorkspaceAllowed(activeWorkspace)) {
      setActiveWorkspace('overview');
    }
  }, [authenticated, activeWorkspace, isWorkspaceAllowed]);

  useEffect(() => {
    try {
      window.localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(scanHistory));
    } catch {
      // Ignore storage quota errors in restricted iframe environments
    }
  }, [scanHistory]);

  useEffect(() => {
    try {
      window.localStorage.setItem(
        MODULE_CONFIG_STORAGE_KEY,
        JSON.stringify({ disabledPlugins, moduleSettings })
      );
    } catch {
      // Ignore storage quota errors
    }
  }, [disabledPlugins, moduleSettings]);

  useEffect(() => {
    try {
      if (scheduledAuthorization) {
        window.localStorage.setItem(
          SCHEDULED_AUTH_STORAGE_KEY,
          JSON.stringify(scheduledAuthorization)
        );
      } else {
        window.localStorage.removeItem(SCHEDULED_AUTH_STORAGE_KEY);
      }
    } catch {
      // Ignore storage quota errors
    }
  }, [scheduledAuthorization]);

  const [exportingFormat, setExportingFormat] = useState<string | null>(null);
  const [exportFeedback, setExportFeedback] = useState<{
    tone: 'success' | 'error';
    message: string;
  } | null>(null);
  const [isDownloadingZip, setIsDownloadingZip] = useState<boolean>(false);

  const [isAnalyzingAi, setIsAnalyzingAi] = useState<boolean>(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiSummaryResult, setAiSummaryResult] = useState<{
    provider: string;
    model: string;
    executive_summary: string;
    priority_actions: string[];
  } | null>(null);

  const isUnlocked = authenticated && !user?.mustChangePassword;

  const fetchPlugins = useCallback(async () => {
    if (!isUnlocked || !authHeaders || !hasPermission('modules.view')) {
      setPlugins([]);
      setLoadingPlugins(false);
      return;
    }
    setLoadingPlugins(true);
    setPluginsError(null);
    try {
      const resp = await fetch('/api/plugins', {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      if (!resp.ok) {
        const errBody = await resp.json().catch(() => null);
        throw new Error(
          errBody?.error || `Registry request failed with HTTP ${resp.status}.`
        );
      }
      const data = await resp.json();
      if (!Array.isArray(data?.plugins)) {
        throw new Error('Backend returned an invalid plugin registry payload.');
      }
      setPlugins(data.plugins as PluginDescriptor[]);
    } catch (err) {
      setPlugins([]);
      setPluginsError(
        err instanceof Error
          ? err.message
          : 'Unable to contact backend /api/plugins registry endpoint.'
      );
    } finally {
      setLoadingPlugins(false);
    }
  }, [isUnlocked, authHeaders, hasPermission, invalidateSession]);

  const fetchPlatformSummary = useCallback(async () => {
    if (!isUnlocked || !authHeaders) {
      setAdapters([]);
      setEnterpriseDomains([]);
      setEnterpriseModules([]);
      setLoadingOverviewData(false);
      return;
    }
    const canViewInfra = hasPermission('infrastructure.view');
    const canViewModules = hasAnyPermission(['infrastructure.view', 'modules.view']);
    if (!canViewInfra && !canViewModules) {
      setLoadingOverviewData(false);
      return;
    }
    setLoadingOverviewData(true);
    try {
      const [adapResp, modResp] = await Promise.all([
        canViewInfra
          ? fetch('/api/infrastructure/adapters', {
              credentials: 'include',
              headers: authHeaders,
            })
          : Promise.resolve(null),
        canViewModules
          ? fetch('/api/infrastructure/modules', {
              credentials: 'include',
              headers: authHeaders,
            })
          : Promise.resolve(null),
      ]);
      if (adapResp?.status === 401 || modResp?.status === 401) {
        invalidateSession();
        return;
      }
      if (adapResp && adapResp.ok) {
        const adapData = await adapResp.json();
        setAdapters(Array.isArray(adapData?.adapters) ? adapData.adapters : []);
        setVerificationSummary(adapData?.verificationSummary ?? null);
      }
      if (modResp && modResp.ok) {
        const modData = await modResp.json();
        setEnterpriseDomains(Array.isArray(modData?.domains) ? modData.domains : []);
        setEnterpriseModules(Array.isArray(modData?.modules) ? modData.modules : []);
      }
    } catch {
      // Handled gracefully in individual views
    } finally {
      setLoadingOverviewData(false);
    }
  }, [isUnlocked, authHeaders, hasPermission, hasAnyPermission, invalidateSession]);

  const fetchAuthenticatedServerState = useCallback(async () => {
    if (!isUnlocked || !authHeaders) {
      setServerAssessments([]);
      setSimulationRuns([]);
      return;
    }
    const canViewAssessments = hasPermission('assessments.view');
    const canViewSimulation = hasPermission('simulation.view');
    try {
      const [assResp, simResp] = await Promise.all([
        canViewAssessments
          ? fetch('/api/assessments?limit=50', {
              credentials: 'include',
              headers: authHeaders,
            })
          : Promise.resolve(null),
        canViewSimulation
          ? fetch('/api/simulation/runs?limit=50', {
              credentials: 'include',
              headers: authHeaders,
            })
          : Promise.resolve(null),
      ]);
      if (assResp?.status === 401 || simResp?.status === 401) {
        invalidateSession();
        return;
      }
      if (assResp && assResp.ok) {
        const data = await assResp.json();
        setServerAssessments(Array.isArray(data?.assessments) ? data.assessments : []);
      }
      if (simResp && simResp.ok) {
        const data = await simResp.json();
        setSimulationRuns(Array.isArray(data?.runs) ? data.runs : []);
      }
    } catch {
      // Non-fatal
    }
  }, [isUnlocked, authHeaders, hasPermission, invalidateSession]);

  useEffect(() => {
    void fetchPlugins();
    void fetchPlatformSummary();
  }, [fetchPlugins, fetchPlatformSummary]);

  useEffect(() => {
    void fetchAuthenticatedServerState();
  }, [fetchAuthenticatedServerState]);

  const activeExecutableModuleIds = useMemo(() => {
    const disabledSet = new Set(disabledPlugins);
    return plugins
      .filter((p) => {
        const id = p.id ?? p.name;
        const supported = p.supportedProfiles ?? ['passive', 'standard'];
        return (
          p.executable === true &&
          p.implementationStatus === 'implemented' &&
          !disabledSet.has(id) &&
          supported.includes(profile)
        );
      })
      .map((p) => p.id ?? p.name);
  }, [plugins, disabledPlugins, profile]);

  const handleCancelAssessment = useCallback(() => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
      abortControllerRef.current = null;
    }
  }, []);

  const executeAssessment = useCallback(
    async (overrideUrl?: string, overrideAuth?: boolean, fromSchedule = false) => {
      const effectiveTargetUrl = overrideUrl ?? targetUrl;

      if (fromSchedule) {
        const authCheck = validateScheduledAuthorization(scheduledAuthorization, {
          targetUrl: effectiveTargetUrl,
          profile,
          requestedModuleIds: activeExecutableModuleIds,
        });
        if (!authCheck.valid) {
          const msg = authCheck.errors.join(' ');
          setAssessError(msg);
          setAssessmentLogs((prev) => [
            ...prev,
            {
              id: `log-sched-auth-${Date.now()}`,
              timestamp: new Date().toISOString(),
              level: 'error',
              stage: 'AUTH',
              message: `Scheduled run blocked: ${msg}`,
            },
          ]);
          setSchedule((prev) => ({ ...prev, enabled: false, nextRunAt: null }));
          return;
        }
      }

      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
      const controller = new AbortController();
      abortControllerRef.current = controller;

      setIsAssessing(true);
      setAssessError(null);
      setAiSummaryResult(null);
      setAiError(null);
      setAssessmentLogs([]);

      const finalizeReport = (completedReport: ScanReport) => {
        setReport(completedReport);
        const newEntry: ScanHistoryEntry = {
          id: `scan-${Date.now()}`,
          recordedAt:
            completedReport.scan_statistics?.completed_at || new Date().toISOString(),
          trigger: fromSchedule ? 'Scheduled' : 'Manual',
          report: completedReport,
        };
        setScanHistory((prev) => [newEntry, ...prev].slice(0, 50));
        setActiveHistoryId(newEntry.id);

        if (fromSchedule) {
          const now = new Date();
          setSchedule((prev) => ({
            ...prev,
            lastRunAt: now.toISOString(),
            runsCompleted: prev.runsCompleted + 1,
            nextRunAt: prev.enabled
              ? computeNextRunIso(now, prev.intervalValue, prev.intervalUnit)
              : null,
          }));
        }
        void fetchAuthenticatedServerState();
      };

      try {
        const trimmedApiSpec = apiSpecText.trim();
        const trimmedGqlSchema = graphqlSchemaText.trim();
        const trimmedGqlGateway = graphqlGatewayConfigText.trim();
        const trimmedClientSource = clientSourceText.trim();

        let parsedGatewayConfig: Record<string, unknown> | undefined;
        if (trimmedGqlGateway) {
          try {
            const parsed = JSON.parse(trimmedGqlGateway);
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
              parsedGatewayConfig = parsed as Record<string, unknown>;
            }
          } catch {
            // Ignore malformed JSON
          }
        }

        const graphqlEvidencePayload =
          trimmedGqlSchema || parsedGatewayConfig
            ? {
                source: 'uploaded' as const,
                ...(trimmedGqlSchema
                  ? trimmedGqlSchema.startsWith('{')
                    ? { introspectionJson: trimmedGqlSchema }
                    : { schemaSdl: trimmedGqlSchema }
                  : {}),
                ...(parsedGatewayConfig ? { gatewayConfig: parsedGatewayConfig } : {}),
              }
            : undefined;

        const clientSourcePayload = trimmedClientSource
          ? {
              source: 'uploaded' as const,
              filename: 'client-evidence.js',
              content: trimmedClientSource,
            }
          : undefined;

        const requestBody = fromSchedule
          ? {
              targetUrl: effectiveTargetUrl,
              profile,
              scheduledRun: true,
              authorizationRecord: scheduledAuthorization,
              disabledPlugins,
              moduleSettings,
              ...(trimmedApiSpec
                ? { apiSpecification: { source: 'uploaded', rawContent: trimmedApiSpec } }
                : {}),
              ...(graphqlEvidencePayload ? { graphqlEvidence: graphqlEvidencePayload } : {}),
              ...(clientSourcePayload ? { clientSourceEvidence: clientSourcePayload } : {}),
            }
          : {
              targetUrl: effectiveTargetUrl,
              profile,
              authorizationConfirmed: overrideAuth ?? authorizationConfirmed,
              disabledPlugins,
              moduleSettings,
              ...(trimmedApiSpec
                ? { apiSpecification: { source: 'uploaded', rawContent: trimmedApiSpec } }
                : {}),
              ...(graphqlEvidencePayload ? { graphqlEvidence: graphqlEvidencePayload } : {}),
              ...(clientSourcePayload ? { clientSourceEvidence: clientSourcePayload } : {}),
            };

        const resp = await fetch('/api/assess/stream', {
          method: 'POST',
          credentials: 'include',
          headers: {
            ...(authHeaders ?? {}),
            'Content-Type': 'application/json',
            Accept: 'text/event-stream',
          },
          body: JSON.stringify(requestBody),
          signal: controller.signal,
        });

        if (!resp.ok) {
          const errData = await resp.json().catch(() => null);
          const msg = errData?.error || 'Assessment failed to complete.';
          setAssessError(msg);
          setAssessmentLogs((prev) => [
            ...prev,
            {
              id: `log-err-${Date.now()}`,
              timestamp: new Date().toISOString(),
              level: 'error',
              stage: 'ERROR',
              message: msg,
            },
          ]);
          return;
        }

        if (!resp.body) {
          setAssessError('Streaming response body is not supported in this browser.');
          return;
        }

        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        const handleSseEvent = (eventName: string, rawData: string) => {
          try {
            const payload = JSON.parse(rawData);
            if (eventName === 'log' && payload && typeof payload.message === 'string') {
              setAssessmentLogs((prev) => [...prev, payload as AssessmentLogEntry]);
            } else if (eventName === 'complete' && payload) {
              finalizeReport(payload as ScanReport);
            } else if (eventName === 'error') {
              setAssessError(payload?.error || 'Assessment stream reported an error.');
            }
          } catch {
            // Ignore malformed partial JSON frame
          }
        };

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const parsed = parseSseChunk(buffer);
          buffer = parsed.remainder;
          for (const evt of parsed.events) {
            handleSseEvent(evt.event, evt.data);
          }
        }

        if (buffer.trim()) {
          const tail = parseSseChunk(`${buffer}\n\n`);
          for (const evt of tail.events) {
            handleSseEvent(evt.event, evt.data);
          }
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          setAssessmentLogs((prev) => [
            ...prev,
            {
              id: `log-cancel-${Date.now()}`,
              timestamp: new Date().toISOString(),
              level: 'warn',
              stage: 'CANCELLED',
              message: 'Assessment stream cancelled by operator.',
            },
          ]);
        } else {
          const msg = 'Network error while contacting the local assessment service.';
          setAssessError(msg);
          setAssessmentLogs((prev) => [
            ...prev,
            {
              id: `log-net-${Date.now()}`,
              timestamp: new Date().toISOString(),
              level: 'error',
              stage: 'NETWORK',
              message: msg,
            },
          ]);
        }
      } finally {
        abortControllerRef.current = null;
        setIsAssessing(false);
      }
    },
    [
      targetUrl,
      profile,
      authorizationConfirmed,
      disabledPlugins,
      moduleSettings,
      scheduledAuthorization,
      activeExecutableModuleIds,
      apiSpecText,
      graphqlSchemaText,
      graphqlGatewayConfigText,
      clientSourceText,
      authHeaders,
      fetchAuthenticatedServerState,
    ]
  );

  const handleUpdateSchedule = (patch: Partial<ScheduleSettings>) => {
    setSchedule((prev) => {
      const merged: ScheduleSettings = { ...prev, ...patch };
      if (merged.enabled) {
        const check = validateScheduledAuthorization(scheduledAuthorization, {
          targetUrl,
          profile,
          requestedModuleIds: activeExecutableModuleIds,
        });
        if (!check.valid) {
          merged.enabled = false;
          merged.nextRunAt = null;
          return merged;
        }
        merged.nextRunAt = computeNextRunIso(
          new Date(),
          merged.intervalValue,
          merged.intervalUnit
        );
      } else {
        merged.nextRunAt = null;
      }
      return merged;
    });
  };

  useEffect(() => {
    if (!schedule.enabled) return;
    const authCheck = validateScheduledAuthorization(scheduledAuthorization, {
      targetUrl,
      profile,
      requestedModuleIds: activeExecutableModuleIds,
    });
    if (!authCheck.valid) {
      setSchedule((prev) =>
        prev.enabled ? { ...prev, enabled: false, nextRunAt: null } : prev
      );
      return;
    }

    const ms = intervalToMs(schedule.intervalValue, schedule.intervalUnit);
    const safeDelay = Math.min(ms, 2_147_483_647);
    const timer = window.setInterval(() => {
      void executeAssessment(undefined, false, true);
    }, safeDelay);
    return () => window.clearInterval(timer);
  }, [
    schedule.enabled,
    schedule.intervalValue,
    schedule.intervalUnit,
    scheduledAuthorization,
    targetUrl,
    profile,
    activeExecutableModuleIds,
    executeAssessment,
  ]);

  const handleTogglePlugin = (pluginId: string) => {
    const target = plugins.find((p) => (p.id ?? p.name) === pluginId);
    if (!target || target.executable !== true || target.implementationStatus !== 'implemented') {
      return;
    }
    setDisabledPlugins((prev) =>
      prev.includes(pluginId)
        ? prev.filter((name) => name !== pluginId)
        : [...prev, pluginId]
    );
  };

  const handleSetAllExecutablePlugins = (enabled: boolean) => {
    const executableIds = plugins
      .filter((p) => p.executable === true && p.implementationStatus === 'implemented')
      .map((p) => p.id ?? p.name);
    setDisabledPlugins(enabled ? [] : executableIds);
  };

  const handleSaveModuleSettings = (
    moduleId: string,
    normalized: Record<string, unknown>
  ) => {
    setModuleSettings((prev) => ({
      ...prev,
      [moduleId]: normalized,
    }));
  };

  const handleOpenPlugins = (pluginId?: string) => {
    if (pluginId) {
      setSelectedPluginId(pluginId);
    }
    setActiveWorkspace('web_api');
  };

  const handleViewHistoryEntry = (entry: ScanHistoryEntry) => {
    setReport(entry.report);
    setActiveHistoryId(entry.id);
    setAiSummaryResult(null);
    setAiError(null);
    setActiveWorkspace('reports');
  };

  const handleOpenReportByHistoryId = (historyId: string) => {
    const found = scanHistory.find((h) => h.id === historyId);
    if (found) {
      handleViewHistoryEntry(found);
    } else {
      setActiveWorkspace('reports');
    }
  };

  const handleDeleteHistoryEntry = (id: string) => {
    setScanHistory((prev) => prev.filter((item) => item.id !== id));
    if (activeHistoryId === id) {
      setActiveHistoryId(null);
    }
  };

  const handleResetBaselines = () => {
    const baselines = buildBaselineHistory();
    setScanHistory(baselines);
    setActiveHistoryId(null);
  };

  const handleExportReport = async (format: 'html' | 'pdf' | 'json' | 'sarif' | 'csv' | 'md') => {
    if (!report) return;
    setExportingFormat(format);
    setExportFeedback(null);
    try {
      const resp = await fetch('/api/reports/export', {
        method: 'POST',
        credentials: 'include',
        headers: {
          ...(authHeaders ?? {}),
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ report, format }),
      });
      if (!resp.ok) {
        let errorMessage = `Report export failed (HTTP ${resp.status}).`;
        try {
          const payload = (await resp.json()) as { error?: string };
          if (payload?.error) errorMessage = payload.error;
        } catch {
          // Non-JSON error response
        }
        setExportFeedback({ tone: 'error', message: errorMessage });
        return;
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      const fileNameMap: Record<'html' | 'pdf' | 'json' | 'sarif' | 'csv' | 'md', string> = {
        html: 'sovaeye_report.html',
        pdf: 'sovaeye_report.pdf',
        json: 'sovaeye_report.json',
        sarif: 'sovaeye_report.sarif.json',
        csv: 'sovaeye_findings.csv',
        md: 'sovaeye_report.md',
      };
      anchor.href = url;
      anchor.download = fileNameMap[format];
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      setExportFeedback({
        tone: 'success',
        message: `Downloaded ${fileNameMap[format]} (${format.toUpperCase()}).`,
      });
    } catch {
      setExportFeedback({
        tone: 'error',
        message: 'Unable to reach report export service. Verify server connectivity and retry.',
      });
    } finally {
      setExportingFormat(null);
    }
  };

  const handleRequestAiAnalysis = async () => {
    if (!report) return;
    setIsAnalyzingAi(true);
    setAiError(null);
    try {
      const resp = await fetch('/api/ai/analyze', {
        method: 'POST',
        credentials: 'include',
        headers: {
          ...(authHeaders ?? {}),
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ report }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setAiError(data?.error || 'AI analysis failed.');
        return;
      }
      setAiSummaryResult(data);
    } catch {
      setAiError('Unable to reach server-side AI analysis service.');
    } finally {
      setIsAnalyzingAi(false);
    }
  };

  const handleDownloadZip = async () => {
    setIsDownloadingZip(true);
    try {
      const resp = await fetch('/api/source/download', {
        credentials: 'include',
        headers: authHeaders ?? {},
      });
      if (!resp.ok) return;
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = 'SoVaEye-python-v1.0.0.zip';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } finally {
      setIsDownloadingZip(false);
    }
  };

  if (loadingStatus && !authenticated) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 text-sm text-slate-600 dark:bg-[#0B1120] dark:text-slate-300">
        Verifying enterprise session…
      </div>
    );
  }

  if (!authenticated || user?.mustChangePassword) {
    return <AuthScreen />;
  }

  return (
    <AppShell activeWorkspace={activeWorkspace} onSelectWorkspace={handleNavigate}>
      {activeWorkspace === 'overview' && (
        <OverviewDashboardView
          scanHistory={scanHistory}
          serverAssessments={serverAssessments}
          activeReport={report}
          webPlugins={plugins}
          enterpriseDomains={enterpriseDomains}
          enterpriseModules={enterpriseModules}
          adapters={adapters}
          verificationSummary={verificationSummary}
          simulationRuns={simulationRuns}
          loadingPlatformData={loadingPlugins || loadingOverviewData}
          onRefreshPlatformData={() => {
            void fetchPlugins();
            void fetchPlatformSummary();
            void fetchAuthenticatedServerState();
          }}
          onNavigate={handleNavigate}
          onOpenReportFromHistory={handleViewHistoryEntry}
        />
      )}

      <Suspense fallback={<LoadingSkeleton rows={6} />}>
        {activeWorkspace === 'assessments' && (
        <SecurityAssessmentsView
          subTab={assessmentSubTab}
          onSubTabChange={setAssessmentSubTab}
          targetUrl={targetUrl}
          onTargetUrlChange={setTargetUrl}
          profile={profile}
          onProfileChange={setProfile}
          selectedProvider={selectedProvider}
          onProviderChange={setSelectedProvider}
          authorizationConfirmed={authorizationConfirmed}
          onAuthorizationChange={setAuthorizationConfirmed}
          isAssessing={isAssessing}
          onCancelAssessment={handleCancelAssessment}
          assessError={assessError}
          report={report}
          assessmentLogs={assessmentLogs}
          onClearLogs={() => setAssessmentLogs([])}
          plugins={plugins}
          loadingPlugins={loadingPlugins}
          pluginsError={pluginsError}
          onRetryPlugins={() => void fetchPlugins()}
          disabledPlugins={disabledPlugins}
          onTogglePlugin={handleTogglePlugin}
          scheduleSummary={formatScheduleSummary(schedule)}
          apiSpecText={apiSpecText}
          onApiSpecTextChange={setApiSpecText}
          graphqlSchemaText={graphqlSchemaText}
          onGraphqlSchemaTextChange={setGraphqlSchemaText}
          graphqlGatewayConfigText={graphqlGatewayConfigText}
          onGraphqlGatewayConfigTextChange={setGraphqlGatewayConfigText}
          clientSourceText={clientSourceText}
          onClientSourceTextChange={setClientSourceText}
          onRunAssessment={() => void executeAssessment()}
          onOpenReports={() => setActiveWorkspace('reports')}
          onOpenPlugins={handleOpenPlugins}
          scanHistory={scanHistory}
          activeHistoryId={activeHistoryId}
          comparePair={comparePair}
          onComparePairChange={setComparePair}
          onViewHistoryEntry={handleViewHistoryEntry}
          onDeleteHistoryEntry={handleDeleteHistoryEntry}
          onResetBaselines={handleResetBaselines}
          serverAssessments={serverAssessments}
          onRefreshServerAssessments={fetchAuthenticatedServerState}
        />
      )}

      {activeWorkspace === 'web_api' && (
        <PluginsView
          plugins={plugins}
          loading={loadingPlugins}
          error={pluginsError}
          onRetry={() => void fetchPlugins()}
          disabledPlugins={disabledPlugins}
          moduleSettings={moduleSettings}
          initialSelectedPluginId={selectedPluginId}
          latestReport={report ?? scanHistory[0]?.report ?? null}
          onTogglePlugin={handleTogglePlugin}
          onSetAllExecutablePlugins={handleSetAllExecutablePlugins}
          onSaveModuleSettings={handleSaveModuleSettings}
        />
      )}

      {activeWorkspace === 'enterprise_modules' && (
        <InfrastructureView
          sectionMode="enterprise_modules"
          webPlugins={plugins}
          onNavigateTab={handleNavigate}
        />
      )}

      {activeWorkspace === 'infrastructure' && (
        <InfrastructureView
          sectionMode="infrastructure"
          webPlugins={plugins}
          onNavigateTab={handleNavigate}
        />
      )}

      {activeWorkspace === 'simulation' && (
        <InfrastructureView
          sectionMode="simulation"
          webPlugins={plugins}
          onNavigateTab={handleNavigate}
        />
      )}

      {activeWorkspace === 'findings' && (
        <FindingsView
          scanHistory={scanHistory}
          activeReport={report}
          onOpenReportByHistoryId={handleOpenReportByHistoryId}
          onNavigate={handleNavigate}
        />
      )}

      {activeWorkspace === 'reports' && (
        <ReportsView
          report={report}
          scanHistory={scanHistory}
          onLoadHistoryEntry={handleViewHistoryEntry}
          onRunSandboxQuick={() => {
            setTargetUrl('https://sandbox.sovaeye.local');
            setAuthorizationConfirmed(true);
            void executeAssessment('https://sandbox.sovaeye.local', true, false);
          }}
          onExportReport={handleExportReport}
          exportingFormat={exportingFormat}
          exportFeedback={exportFeedback}
          onRequestAiAnalysis={handleRequestAiAnalysis}
          isAnalyzingAi={isAnalyzingAi}
          aiSummaryResult={aiSummaryResult}
          aiError={aiError}
        />
      )}

      {activeWorkspace === 'audit' && <AuditTrailView />}

      {activeWorkspace === 'integrations' && (
        <IntegrationsView
          selectedProvider={selectedProvider}
          onProviderChange={setSelectedProvider}
          onDownloadZip={handleDownloadZip}
          isDownloadingZip={isDownloadingZip}
          initialTab={integrationInitialTab}
          onOpenAiProviders={() => {
            setAdminInitialTab('ai_providers');
            setActiveWorkspace('administration');
          }}
        />
      )}

      {activeWorkspace === 'administration' && (
        <AdministrationView
          initialTab={adminInitialTab}
          onOpenIntegrations={() => {
            setIntegrationInitialTab('overview');
            setActiveWorkspace('integrations');
          }}
        />
      )}

      {activeWorkspace === 'settings' && (
        <SettingsView
          targetUrl={targetUrl}
          profile={profile}
          selectedProvider={selectedProvider}
          authorizationConfirmed={authorizationConfirmed}
          plugins={plugins}
          disabledPlugins={disabledPlugins}
          schedule={schedule}
          onUpdateSchedule={handleUpdateSchedule}
          scheduledAuthorization={scheduledAuthorization}
          onSaveScheduledAuthorization={(record) => setScheduledAuthorization(record)}
          onRevokeScheduledAuthorization={() => {
            setScheduledAuthorization(null);
            setSchedule((prev) => ({ ...prev, enabled: false, nextRunAt: null }));
          }}
          onTriggerScheduledRunNow={() => void executeAssessment(undefined, false, true)}
          isAssessing={isAssessing}
          report={report}
        />
      )}
      </Suspense>
    </AppShell>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <OperatorAuthProvider>
        <SoVaEyeApplication />
      </OperatorAuthProvider>
    </ThemeProvider>
  );
}
