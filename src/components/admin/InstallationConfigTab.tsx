import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowUpRight,
  Plug,
  RefreshCw,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import type { AuthoritativeAdminTabId } from '../../utils/dashboardMetrics';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  ErrorState,
  LoadingSkeleton,
  Panel,
  PanelHeader,
  SearchInput,
  Select,
  StatMetric,
  StatusIndicator,
  Tabs,
  type StatusTone,
} from '../ui';
import type {
  ConfigDomainId,
  ConfigManagementSource,
  ConfigValidationReport,
  InstallationComponentState,
  InstallationReadinessAssessment,
  InstallationReadinessClassification,
  InstallationStatusSnapshot,
  IntegrationConnectivityTestResponse,
  IntegrationReadinessStage,
  IntegrationTypeId,
} from '../../ops/installation/types';

type SubViewId =
  | 'overview'
  | 'database'
  | 'vault'
  | 'integrations'
  | 'settings';

function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes)) return 'Unavailable';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function formatDateTime(iso: string | null): string {
  if (!iso) return 'Not yet executed';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString();
}

function formatUptime(seconds: number): string {
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = Math.floor(seconds % 60);
  if (hrs > 0) return `${hrs}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

function componentStateTone(state: InstallationComponentState): StatusTone {
  switch (state) {
    case 'ready':
      return 'success';
    case 'configured':
      return 'info';
    case 'requires_attention':
      return 'warning';
    case 'misconfigured':
    case 'unavailable':
      return 'danger';
    case 'not_configured':
    case 'not_applicable':
    default:
      return 'neutral';
  }
}

function toMetricTone(
  tone: StatusTone
): 'neutral' | 'danger' | 'warning' | 'success' | 'accent' {
  return tone === 'info' ? 'accent' : tone;
}

function componentStateLabel(state: InstallationComponentState): string {
  switch (state) {
    case 'ready':
      return 'Ready';
    case 'configured':
      return 'Configured';
    case 'not_configured':
      return 'Not Configured';
    case 'misconfigured':
      return 'Misconfigured';
    case 'unavailable':
      return 'Unavailable';
    case 'requires_attention':
      return 'Requires Attention';
    case 'not_applicable':
      return 'Not Applicable';
  }
}

function readinessTone(classification: InstallationReadinessClassification): StatusTone {
  switch (classification) {
    case 'operationally_ready':
      return 'success';
    case 'installation_ready':
      return 'info';
    case 'ready_with_warnings':
      return 'warning';
    case 'blocked':
      return 'danger';
  }
}

function integrationStageTone(stage: IntegrationReadinessStage): StatusTone {
  switch (stage) {
    case 'operational':
      return 'success';
    case 'authentication_validated':
      return 'info';
    case 'validated_locally':
    case 'configuration_present':
      return 'neutral';
    case 'connectivity_tested':
      return 'warning';
    case 'not_configured':
    default:
      return 'neutral';
  }
}

function sourceLabel(source: ConfigManagementSource): string {
  switch (source) {
    case 'environment_managed':
      return 'Environment-Managed';
    case 'database_managed':
      return 'Database-Managed';
    case 'secret_vault_managed':
      return 'SecretVault-Managed';
    case 'runtime_discovered':
      return 'Runtime-Discovered';
  }
}

export function InstallationConfigTab({
  onNavigateTab,
  onOpenIntegrations,
}: {
  onNavigateTab?: (tabId: AuthoritativeAdminTabId) => void;
  onOpenIntegrations?: () => void;
}) {
  const { authHeaders, hasAnyPermission, hasPermission } = useAuth();

  const apiFetch = useCallback(
    (url: string, init: RequestInit = {}) =>
      fetch(url, {
        ...init,
        credentials: 'include',
        headers: {
          ...(authHeaders ?? {}),
          ...(init.headers as Record<string, string> | undefined),
        },
      }),
    [authHeaders]
  );

  const [subView, setSubView] = useState<SubViewId>('overview');
  const [status, setStatus] = useState<InstallationStatusSnapshot | null>(null);
  const [validation, setValidation] = useState<ConfigValidationReport | null>(null);
  const [readiness, setReadiness] = useState<InstallationReadinessAssessment | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [validating, setValidating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [bannerMessage, setBannerMessage] = useState<{
    tone: 'success' | 'warning' | 'danger' | 'info';
    text: string;
  } | null>(null);

  const [testingKey, setTestingKey] = useState<string | null>(null);
  const [lastTestResult, setLastTestResult] = useState<IntegrationConnectivityTestResponse | null>(null);

  const [domainFilter, setDomainFilter] = useState<string>('all');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');

  const canValidate = hasAnyPermission(['settings.manage', 'system.operations.manage']);

  const canTestIntegration = useCallback(
    (type: IntegrationTypeId): boolean => {
      switch (type) {
        case 'ai_providers':
          return hasPermission('ai_providers.manage');
        case 'slack_webhooks':
          return hasAnyPermission(['slack.manage', 'integrations.test']);
        case 'webhook_delivery':
          return hasAnyPermission([
            'integrations.test',
            'deliveries.retry',
            'system.operations.manage',
          ]);
        case 'splunk_hec':
          return hasAnyPermission(['splunk.manage', 'integrations.test']);
        case 'splunk_es_rest':
          return hasPermission('splunk_es.manage');
        case 's3_backup_storage':
          return hasAnyPermission(['backups.restore', 'system.operations.manage']);
      }
    },
    [hasPermission, hasAnyPermission]
  );

  const loadAll = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const [statusRes, validationRes, readinessRes] = await Promise.all([
          apiFetch('/api/admin/installation/status'),
          apiFetch('/api/admin/installation/validation'),
          apiFetch('/api/admin/installation/readiness'),
        ]);
        if (!statusRes.ok || !validationRes.ok || !readinessRes.ok) {
          const failed = !statusRes.ok ? statusRes : !validationRes.ok ? validationRes : readinessRes;
          const payload = await failed.json().catch(() => ({}));
          throw new Error(
            (payload as { error?: string }).error ||
              `Failed to load installation readiness (HTTP ${failed.status}).`
          );
        }
        const [statusJson, validationJson, readinessJson] = await Promise.all([
          statusRes.json() as Promise<InstallationStatusSnapshot>,
          validationRes.json() as Promise<ConfigValidationReport>,
          readinessRes.json() as Promise<InstallationReadinessAssessment>,
        ]);
        setStatus(statusJson);
        setValidation(validationJson);
        setReadiness(readinessJson);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load installation configuration status.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [apiFetch]
  );

  useEffect(() => {
    void loadAll(false);
  }, [loadAll]);

  const handleRunLocalValidation = async () => {
    setValidating(true);
    setBannerMessage(null);
    try {
      const res = await apiFetch('/api/admin/installation/validate', {
        method: 'POST',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          (data as { error?: string }).error || `Validation failed (HTTP ${res.status}).`
        );
      }
      const typed = data as {
        status: InstallationStatusSnapshot;
        validation: ConfigValidationReport;
        readiness: InstallationReadinessAssessment;
      };
      setStatus(typed.status);
      setValidation(typed.validation);
      setReadiness(typed.readiness);
      setBannerMessage({
        tone:
          typed.readiness.classification === 'blocked'
            ? 'danger'
            : typed.readiness.classification === 'operationally_ready'
              ? 'success'
              : 'warning',
        text: `Local validation completed (${typed.readiness.classificationLabel}: ${typed.readiness.blockingIssuesCount} blocking, ${typed.readiness.warningsCount} warnings). Zero external network calls were executed.`,
      });
    } catch (err) {
      setBannerMessage({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Unable to execute local validation.',
      });
    } finally {
      setValidating(false);
    }
  };

  const handleTestConnectivity = async (
    integrationType: IntegrationTypeId,
    targetId?: string
  ) => {
    const key = `${integrationType}:${targetId ?? 'default'}`;
    setTestingKey(key);
    setLastTestResult(null);
    setBannerMessage(null);
    try {
      const res = await apiFetch('/api/admin/installation/integrations/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          integrationType,
          ...(targetId ? { targetId } : {}),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          (data as { error?: string }).error ||
            `Integration connectivity test failed (HTTP ${res.status}).`
        );
      }
      const result = data as IntegrationConnectivityTestResponse;
      setLastTestResult(result);
      setBannerMessage({
        tone: result.authenticated ? 'success' : result.executedExternalCheck ? 'warning' : 'info',
        text: `${result.targetName}: ${result.summary}`,
      });
      await loadAll(true);
    } catch (err) {
      setBannerMessage({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Unable to execute connectivity check.',
      });
    } finally {
      setTestingKey(null);
    }
  };

  const handleNavigateLocation = (location: {
    workspace: 'administration' | 'integrations';
    tabId: string;
  }) => {
    if (location.workspace === 'integrations') {
      onOpenIntegrations?.();
      return;
    }
    onNavigateTab?.(location.tabId as AuthoritativeAdminTabId);
  };

  const filteredSettings = useMemo(() => {
    if (!validation) return [];
    const q = searchQuery.trim().toLowerCase();
    return validation.settings.filter((s) => {
      if (domainFilter !== 'all' && s.domain !== domainFilter) return false;
      if (sourceFilter !== 'all' && s.source !== sourceFilter) return false;
      if (!q) return true;
      return (
        s.key.toLowerCase().includes(q) ||
        s.purpose.toLowerCase().includes(q) ||
        s.guidance.toLowerCase().includes(q) ||
        (s.safeDisplayValue ?? '').toLowerCase().includes(q)
      );
    });
  }, [validation, domainFilter, sourceFilter, searchQuery]);

  if (loading && !status) {
    return (
      <div className="space-y-4" data-testid="installation-config-loading">
        <LoadingSkeleton rows={4} />
        <LoadingSkeleton rows={5} />
      </div>
    );
  }

  if (error && !status) {
    return (
      <ErrorState
        title="Unable to Load Installation & Configuration Readiness"
        message={error}
        onRetry={() => void loadAll(false)}
      />
    );
  }

  if (!status || !validation || !readiness) {
    return (
      <EmptyState
        title="No Installation Data Available"
        description="Refresh to inspect server configuration and deployment readiness."
        action={
          <Button variant="secondary" size="sm" onClick={() => void loadAll(false)}>
            Refresh
          </Button>
        }
      />
    );
  }

  const bannerBorder =
    readiness.classification === 'blocked'
      ? 'border-red-200 bg-red-50/70 dark:border-red-900/70 dark:bg-red-950/30'
      : readiness.classification === 'operationally_ready'
        ? 'border-emerald-200 bg-emerald-50/70 dark:border-emerald-900/70 dark:bg-emerald-950/30'
        : readiness.classification === 'ready_with_warnings'
          ? 'border-amber-200 bg-amber-50/70 dark:border-amber-900/70 dark:bg-amber-950/30'
          : 'border-blue-200 bg-blue-50/70 dark:border-blue-900/70 dark:bg-blue-950/30';

  return (
    <div className="space-y-6" data-testid="installation-config-tab">
      {/* Top Readiness Banner */}
      <div
        className={`rounded-lg border p-5 ${bannerBorder}`}
        data-testid="installation-readiness-banner"
      >
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="space-y-2 min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <Badge tone={readinessTone(readiness.classification)}>
                {readiness.classificationLabel}
              </Badge>
              <span className="text-xs font-medium text-slate-600 dark:text-slate-300 tabular-nums">
                {status.productClassification} · v{status.applicationVersion} · Schema v
                {status.schemaVersion ?? '?'} · External Vendors:{' '}
                {status.platformCatalogDisclosure.externalVendorVerifiedCount}/
                {status.platformCatalogDisclosure.totalAdaptersCount} Verified
              </span>
            </div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Installation &amp; Deployment Readiness
            </h2>
            <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed max-w-3xl">
              {readiness.summary}
            </p>
            <p className="text-xs text-slate-600 dark:text-slate-400 tabular-nums">
              Assessed: {formatDateTime(readiness.assessedAt)} · Last explicit local validation:{' '}
              {formatDateTime(status.lastLocalValidationAt)} · Runtime uptime:{' '}
              {formatUptime(status.uptimeSeconds)} ({status.nodeVersion})
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {canValidate && (
              <Button
                variant="primary"
                size="sm"
                loading={validating}
                data-testid="run-local-validation-btn"
                icon={<ShieldCheck className="h-4 w-4" />}
                onClick={() => void handleRunLocalValidation()}
              >
                Run Local Validation
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              loading={refreshing}
              data-testid="refresh-installation-btn"
              icon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={() => void loadAll(true)}
            >
              Refresh
            </Button>
          </div>
        </div>
      </div>

      {bannerMessage && (
        <div
          data-testid="installation-action-feedback"
          className={`rounded-lg border px-4 py-3 text-sm ${
            bannerMessage.tone === 'success'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
              : bannerMessage.tone === 'danger'
                ? 'border-red-200 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200'
                : bannerMessage.tone === 'warning'
                  ? 'border-amber-200 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
                  : 'border-blue-200 bg-blue-50 text-blue-900 dark:border-blue-800 dark:bg-blue-950/40 dark:text-blue-200'
          }`}
        >
          {bannerMessage.text}
        </div>
      )}

      {/* Key Metrics */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Readiness Classification"
          value={readiness.classificationLabel}
          subtext={
            readiness.isInstallationReady
              ? 'Core installation prerequisites met'
              : 'Resolve blocking issues below'
          }
          tone={toMetricTone(readinessTone(readiness.classification))}
        />
        <StatMetric
          label="Blocking Issues"
          value={readiness.blockingIssuesCount}
          subtext={
            readiness.blockingIssuesCount === 0
              ? 'Zero blocking defects'
              : 'Must be resolved before use'
          }
          tone={readiness.blockingIssuesCount > 0 ? 'danger' : 'success'}
        />
        <StatMetric
          label="Operational Warnings"
          value={readiness.warningsCount}
          subtext="Non-blocking hardening guidance"
          tone={readiness.warningsCount > 0 ? 'warning' : 'success'}
        />
        <StatMetric
          label="Database & Vault"
          value={
            status.databaseAndStorage.walModeEnabled
              ? `WAL · v${status.schemaVersion ?? '?'}`
              : `SQLite · v${status.schemaVersion ?? '?'}`
          }
          subtext={
            status.secretVault.masterKeyAvailable
              ? `SecretVault ready (${status.secretVault.encryptedConsumersCount} consumers)`
              : `SecretVault ${componentStateLabel(status.secretVault.state)}`
          }
          tone={
            status.databaseAndStorage.accessible && status.secretVault.state !== 'misconfigured'
              ? 'success'
              : 'danger'
          }
        />
      </div>

      {/* Blocking Issues & Warnings Callouts */}
      {(readiness.blockingIssues.length > 0 || readiness.warnings.length > 0) && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {readiness.blockingIssues.length > 0 && (
            <Panel
              padded={false}
              className="border-red-200 dark:border-red-900/70"
              data-testid="installation-blocking-issues"
            >
              <PanelHeader
                className="px-5 py-4 border-b border-slate-100 dark:border-slate-800"
                title={`Blocking Issues (${readiness.blockingIssues.length})`}
                description="Must be resolved before this installation can be considered ready."
              />
              <div className="divide-y divide-slate-100 dark:divide-slate-800">
                {readiness.blockingIssues.map((issue) => (
                  <div key={issue.id} className="px-5 py-3.5 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-medium text-slate-900 dark:text-slate-100">
                        {issue.title}
                      </span>
                      <div className="flex items-center gap-1.5">
                        {issue.settingKey && (
                          <code className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[11px] font-mono text-slate-700 dark:text-slate-300">
                            {issue.settingKey}
                          </code>
                        )}
                        {issue.restartRequired && <Badge tone="warning">Restart Required</Badge>}
                      </div>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400">{issue.message}</p>
                    <p className="text-xs text-slate-800 dark:text-slate-200">
                      <span className="font-medium">Remediation:</span> {issue.remediation}
                    </p>
                  </div>
                ))}
              </div>
            </Panel>
          )}

          {readiness.warnings.length > 0 && (
            <Panel
              padded={false}
              className={`border-amber-200 dark:border-amber-900/70 ${
                readiness.blockingIssues.length === 0 ? 'lg:col-span-2' : ''
              }`}
              data-testid="installation-warnings"
            >
              <PanelHeader
                className="px-5 py-4 border-b border-slate-100 dark:border-slate-800"
                title={`Warnings & Operational Guidance (${readiness.warnings.length})`}
                description="Non-blocking recommendations to achieve full operational readiness."
              />
              <div className="divide-y divide-slate-100 dark:divide-slate-800">
                {readiness.warnings.map((issue) => (
                  <div key={issue.id} className="px-5 py-3.5 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-medium text-slate-900 dark:text-slate-100">
                        {issue.title}
                      </span>
                      <div className="flex items-center gap-1.5">
                        {issue.settingKey && (
                          <code className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[11px] font-mono text-slate-700 dark:text-slate-300">
                            {issue.settingKey}
                          </code>
                        )}
                        {issue.restartRequired && <Badge tone="neutral">Restart Required</Badge>}
                      </div>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400">{issue.message}</p>
                    <p className="text-xs text-slate-800 dark:text-slate-200">
                      <span className="font-medium">Remediation:</span> {issue.remediation}
                    </p>
                  </div>
                ))}
              </div>
            </Panel>
          )}
        </div>
      )}

      {/* Sub-View Navigation */}
      <Tabs
        ariaLabel="Installation and Configuration views"
        activeId={subView}
        onChange={setSubView}
        options={[
          { id: 'overview', label: 'Overview & Components' },
          { id: 'database', label: 'Database & Storage' },
          { id: 'vault', label: 'SecretVault & Encryption' },
          { id: 'integrations', label: 'Integration Readiness' },
          { id: 'settings', label: `Environment & Settings (${validation.settings.length})` },
        ]}
      />

      {/* SUB-VIEW 1: Overview & Components */}
      {subView === 'overview' && (
        <div className="space-y-6" data-testid="installation-subview-overview">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
            {status.components.map((comp) => (
              <Panel key={comp.id} className="flex flex-col justify-between">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {comp.label}
                    </h3>
                    <StatusIndicator
                      tone={componentStateTone(comp.state)}
                      label={componentStateLabel(comp.state)}
                    />
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {comp.summary}
                  </p>
                  {comp.remediation && (
                    <p className="text-xs text-amber-800 dark:text-amber-300 bg-amber-50/80 dark:bg-amber-950/40 border border-amber-200/70 dark:border-amber-800/70 rounded px-2.5 py-1.5">
                      {comp.remediation}
                    </p>
                  )}
                </div>

                {comp.authoritativeLocation && (
                  <div className="mt-4 pt-3 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between gap-2">
                    <span className="text-[11px] text-slate-500 dark:text-slate-400">
                      Authoritative view
                    </span>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => handleNavigateLocation(comp.authoritativeLocation!)}
                    >
                      {comp.authoritativeLocation.label.replace(/^Administration → /, '')}
                      <ArrowUpRight className="h-3.5 w-3.5 ml-1" />
                    </Button>
                  </div>
                )}
              </Panel>
            ))}
          </div>

          <Panel padded={false}>
            <PanelHeader
              className="px-5 py-4 border-b border-slate-100 dark:border-slate-800"
              title="Deployment Readiness Criteria"
              description="Evidence-based checks separating core installation readiness from full operational readiness."
            />
            <DataTableContainer>
              <table className="min-w-full divide-y divide-slate-200 dark:divide-slate-800 text-left text-xs">
                <thead className="bg-slate-50 dark:bg-slate-900/50 text-slate-600 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5 font-semibold">Criterion</th>
                    <th className="px-4 py-2.5 font-semibold">Tier</th>
                    <th className="px-4 py-2.5 font-semibold">Status</th>
                    <th className="px-4 py-2.5 font-semibold">Observed Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {readiness.criteria.map((c) => (
                    <tr key={c.id}>
                      <td className="px-4 py-3 font-medium text-slate-900 dark:text-slate-100">
                        {c.label}
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-400">
                        {c.requiredFor === 'installation_ready'
                          ? 'Installation Required'
                          : 'Operational Baseline'}
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator
                          tone={componentStateTone(c.state)}
                          label={c.passed ? 'Passed' : c.blocking ? 'Blocked' : 'Attention'}
                        />
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-400">
                        <div>{c.evidence}</div>
                        {c.remediation && (
                          <div className="mt-1 text-[11px] text-slate-500">{c.remediation}</div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </DataTableContainer>
          </Panel>

          <Panel>
            <PanelHeader
              className="pb-4 border-b border-slate-100 dark:border-slate-800"
              title="Platform Scope & External Vendor Validation Disclosure"
              description="Explicitly distinguishes local platform capabilities from live external enterprise tenant validation."
            />
            <div className="pt-4 space-y-4">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 p-3">
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    Web &amp; API Scanners
                  </div>
                  <div className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    {status.platformCatalogDisclosure.webApiScanners}
                  </div>
                </div>
                <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 p-3">
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    Enterprise Modules
                  </div>
                  <div className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    {status.platformCatalogDisclosure.enterpriseModules}
                  </div>
                </div>
                <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 p-3">
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    Infra Adapters
                  </div>
                  <div className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    {status.platformCatalogDisclosure.infrastructureAdapters}
                  </div>
                </div>
                <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 p-3">
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    Compliance Controls
                  </div>
                  <div className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    {status.platformCatalogDisclosure.complianceControlsCount}
                  </div>
                </div>
                <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 p-3">
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    IAM Permissions
                  </div>
                  <div className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    {status.platformCatalogDisclosure.iamPermissionsCount}
                  </div>
                </div>
                <div className="rounded border border-amber-200 dark:border-amber-800/70 bg-amber-50/60 dark:bg-amber-950/40 p-3">
                  <div className="text-[11px] text-amber-800 dark:text-amber-300">
                    Live Vendor Verified
                  </div>
                  <div className="mt-1 text-base font-semibold text-amber-950 dark:text-amber-200 tabular-nums">
                    {status.platformCatalogDisclosure.externalVendorVerifiedCount}/
                    {status.platformCatalogDisclosure.totalAdaptersCount}
                  </div>
                </div>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {readiness.vendorVerificationDisclosure}
              </p>
            </div>
          </Panel>
        </div>
      )}

      {/* SUB-VIEW 2: Database & Storage */}
      {subView === 'database' && (
        <div className="space-y-6" data-testid="installation-subview-database">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatMetric
              label="Database Integrity"
              value={status.databaseAndStorage.integrityOk ? 'Verified OK' : 'Check Failed'}
              subtext={status.databaseAndStorage.integritySummary}
              tone={status.databaseAndStorage.integrityOk ? 'success' : 'danger'}
            />
            <StatMetric
              label="Journal & Storage Mode"
              value={
                status.databaseAndStorage.walModeEnabled
                  ? 'WAL Enabled'
                  : status.databaseAndStorage.storageMode
              }
              subtext={`Schema v${status.databaseAndStorage.schemaVersion ?? '?'}`}
              tone={status.databaseAndStorage.walModeEnabled ? 'success' : 'warning'}
            />
            <StatMetric
              label="Database File Size"
              value={formatBytes(status.databaseAndStorage.databaseSizeBytes)}
              subtext={
                status.databaseAndStorage.pathConsistencyOk
                  ? 'Path consistency verified'
                  : 'Check path configuration'
              }
              tone="accent"
            />
            <StatMetric
              label="Available Disk Space"
              value={formatBytes(status.databaseAndStorage.availableDiskBytes)}
              subtext={
                status.databaseAndStorage.totalDiskBytes
                  ? `of ${formatBytes(status.databaseAndStorage.totalDiskBytes)} volume`
                  : 'Filesystem stats unavailable'
              }
              tone={toMetricTone(componentStateTone(status.databaseAndStorage.diskSpaceState))}
            />
          </div>

          <Panel padded={false}>
            <PanelHeader
              className="px-5 py-4 border-b border-slate-100 dark:border-slate-800"
              title="Persistent Directory Accessibility & Permissions"
              description="Read/write checks across data, backup, restore staging, and temporary work directories."
            />
            <DataTableContainer>
              <table className="min-w-full divide-y divide-slate-200 dark:divide-slate-800 text-left text-xs">
                <thead className="bg-slate-50 dark:bg-slate-900/50 text-slate-600 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5 font-semibold">Directory</th>
                    <th className="px-4 py-2.5 font-semibold">Resolved Path</th>
                    <th className="px-4 py-2.5 font-semibold">Access</th>
                    <th className="px-4 py-2.5 font-semibold">Status</th>
                    <th className="px-4 py-2.5 font-semibold">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {status.databaseAndStorage.directories.map((dir) => (
                    <tr key={dir.id}>
                      <td className="px-4 py-3 font-medium text-slate-900 dark:text-slate-100">
                        {dir.label}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all">
                        {dir.path}
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-400 tabular-nums">
                        {dir.readable ? 'R' : '-'} / {dir.writable ? 'W' : '-'}
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator
                          tone={componentStateTone(dir.state)}
                          label={componentStateLabel(dir.state)}
                        />
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-400">
                        {dir.message}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </DataTableContainer>
          </Panel>

          <Panel>
            <PanelHeader
              className="pb-4 border-b border-slate-100 dark:border-slate-800"
              title="Backup, Restore & Background Workers Summary"
              description="Current local backup availability and active scheduler loops."
              actions={
                onNavigateTab ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => onNavigateTab('backup_recovery')}
                  >
                    Open Backup &amp; Recovery
                    <ArrowUpRight className="h-3.5 w-3.5 ml-1" />
                  </Button>
                ) : undefined
              }
            />
            <div className="pt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded border border-slate-200 dark:border-slate-800 p-4 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    Backup &amp; Restore Posture
                  </span>
                  <StatusIndicator
                    tone={componentStateTone(status.backupAndRecovery.state)}
                    label={componentStateLabel(status.backupAndRecovery.state)}
                  />
                </div>
                <p className="text-slate-600 dark:text-slate-400">
                  {status.backupAndRecovery.summary}
                </p>
                <div className="text-slate-500 dark:text-slate-400 tabular-nums space-y-0.5">
                  <div>
                    Local backups: {status.backupAndRecovery.localBackupCount} (
                    {status.backupAndRecovery.verifiedBackupCount} verified)
                  </div>
                  <div>
                    Latest verified backup:{' '}
                    {formatDateTime(status.backupAndRecovery.latestVerifiedBackupAt)}
                  </div>
                  <div>
                    Automated scheduler:{' '}
                    {status.backupAndRecovery.schedulerEnabled ? 'Enabled' : 'Disabled'} · Off-site
                    S3 replication:{' '}
                    {status.backupAndRecovery.remoteReplicationEnabled ? 'Enabled' : 'Disabled'}
                  </div>
                </div>
              </div>

              <div className="rounded border border-slate-200 dark:border-slate-800 p-4 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    Background Workers
                  </span>
                  <StatusIndicator
                    tone={componentStateTone(status.backgroundWorkers.state)}
                    label={`${status.backgroundWorkers.runningWorkers}/${status.backgroundWorkers.totalWorkers} Running`}
                  />
                </div>
                <div className="space-y-1.5">
                  {status.backgroundWorkers.workers.map((w) => (
                    <div
                      key={w.id}
                      className="flex items-start justify-between gap-2 border-t border-slate-100 dark:border-slate-800 pt-1.5 first:border-t-0 first:pt-0"
                    >
                      <div>
                        <div className="font-medium text-slate-800 dark:text-slate-200">
                          {w.label}
                        </div>
                        <div className="text-slate-500 dark:text-slate-400">{w.summary}</div>
                      </div>
                      <StatusIndicator
                        tone={w.running ? 'success' : w.enabled ? 'warning' : 'neutral'}
                        label={w.state}
                      />
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </Panel>
        </div>
      )}

      {/* SUB-VIEW 3: SecretVault & Encryption */}
      {subView === 'vault' && (
        <div className="space-y-6" data-testid="installation-subview-vault">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatMetric
              label="SecretVault Status"
              value={componentStateLabel(status.secretVault.state)}
              subtext={`Validation: ${status.secretVault.encryptionValidationStatus}`}
              tone={toMetricTone(componentStateTone(status.secretVault.state))}
            />
            <StatMetric
              label="Cipher & Binding"
              value="AES-256-GCM"
              subtext="Record-bound AAD enabled"
              tone="accent"
            />
            <StatMetric
              label="Key Rotation State"
              value={
                status.secretVault.keyRotationReadiness === 'rotation_key_loaded'
                  ? 'Rotation Key Loaded'
                  : status.secretVault.keyRotationReadiness === 'ready_for_rotation'
                    ? 'Ready for Rotation'
                    : 'Unavailable'
              }
              subtext="Env-managed (no external KMS)"
              tone={status.secretVault.masterKeyAvailable ? 'success' : 'warning'}
            />
            <StatMetric
              label="Encrypted Consumers"
              value={status.secretVault.encryptedConsumersCount}
              subtext="Stored integration credentials"
              tone="neutral"
            />
          </div>

          <Panel padded={false}>
            <PanelHeader
              className="px-5 py-4 border-b border-slate-100 dark:border-slate-800"
              title="SecretVault Operational Attributes"
              description="Safe operational readiness posture. Master encryption keys, ciphertext, and secret values are never exposed."
            />
            <div className="p-5 grid grid-cols-1 gap-4 md:grid-cols-2">
              <dl className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                <div className="flex justify-between py-2.5">
                  <dt className="text-slate-600 dark:text-slate-400">Encryption Configured</dt>
                  <dd className="font-medium text-slate-900 dark:text-slate-100">
                    {status.secretVault.encryptionConfigured ? 'Yes' : 'No'}
                  </dd>
                </div>
                <div className="flex justify-between py-2.5">
                  <dt className="text-slate-600 dark:text-slate-400">
                    Master Key Available &amp; Valid
                  </dt>
                  <dd className="font-medium text-slate-900 dark:text-slate-100">
                    {status.secretVault.masterKeyAvailable
                      ? 'Yes (32-byte key verified)'
                      : 'No'}
                  </dd>
                </div>
                <div className="flex justify-between py-2.5">
                  <dt className="text-slate-600 dark:text-slate-400">
                    Persistent Encrypted Storage
                  </dt>
                  <dd className="font-medium text-slate-900 dark:text-slate-100">
                    {status.secretVault.persistentEncryptedStorageAvailable
                      ? 'Enabled'
                      : 'Disabled (Fail-Closed)'}
                  </dd>
                </div>
                <div className="flex justify-between py-2.5">
                  <dt className="text-slate-600 dark:text-slate-400">External KMS Integration</dt>
                  <dd className="font-medium text-slate-900 dark:text-slate-100">
                    Not Integrated (Environment Key)
                  </dd>
                </div>
              </dl>

              <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 p-4 space-y-2 text-xs">
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  Encrypted Credential Consumers
                </div>
                <div className="grid grid-cols-2 gap-2 tabular-nums">
                  <div className="rounded bg-white dark:bg-[#0D1424] border border-slate-200 dark:border-slate-800 px-3 py-2">
                    <div className="text-slate-500 dark:text-slate-400">AI Providers</div>
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {status.secretVault.encryptedConsumersBreakdown.aiProviders}
                    </div>
                  </div>
                  <div className="rounded bg-white dark:bg-[#0D1424] border border-slate-200 dark:border-slate-800 px-3 py-2">
                    <div className="text-slate-500 dark:text-slate-400">Slack Webhooks</div>
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {status.secretVault.encryptedConsumersBreakdown.slackIntegrations}
                    </div>
                  </div>
                  <div className="rounded bg-white dark:bg-[#0D1424] border border-slate-200 dark:border-slate-800 px-3 py-2">
                    <div className="text-slate-500 dark:text-slate-400">Splunk HEC</div>
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {status.secretVault.encryptedConsumersBreakdown.splunkHecIntegrations}
                    </div>
                  </div>
                  <div className="rounded bg-white dark:bg-[#0D1424] border border-slate-200 dark:border-slate-800 px-3 py-2">
                    <div className="text-slate-500 dark:text-slate-400">Splunk ES REST</div>
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {status.secretVault.encryptedConsumersBreakdown.splunkEsIntegrations}
                    </div>
                  </div>
                </div>
              </div>
            </div>

            <div className="border-t border-slate-100 dark:border-slate-800 px-5 py-4 bg-slate-50/50 dark:bg-slate-900/30 space-y-2">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Key Management &amp; Disaster Recovery Limitations
              </div>
              <ul className="list-disc pl-5 space-y-1 text-xs text-slate-600 dark:text-slate-400">
                {status.secretVault.recoveryLimitations.map((note, idx) => (
                  <li key={idx}>{note}</li>
                ))}
              </ul>
            </div>
          </Panel>
        </div>
      )}

      {/* SUB-VIEW 4: Integration Readiness */}
      {subView === 'integrations' && (
        <div className="space-y-4" data-testid="installation-subview-integrations">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 px-4 py-3 text-xs text-slate-700 dark:text-slate-300">
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              Explicit Validation Policy:
            </span>{' '}
            SoVaEye never initiates automatic external connectivity checks at startup or during status
            page loads. Local validation advances an integration at most to{' '}
            <strong>Validated Locally</strong>. Live network and authentication checks execute only
            when an authorized administrator explicitly selects <strong>Test Connectivity</strong>.
          </div>

          {lastTestResult && (
            <div
              data-testid="integration-test-result-banner"
              className={`rounded-lg border px-4 py-3 text-xs space-y-1 ${
                lastTestResult.authenticated
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                  : 'border-amber-200 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
              }`}
            >
              <div className="font-semibold">
                Connectivity Check Result — {lastTestResult.targetName} ({lastTestResult.stage})
              </div>
              <div>{lastTestResult.summary}</div>
              {lastTestResult.remediation && (
                <div className="text-[11px] opacity-90">
                  Remediation: {lastTestResult.remediation}
                </div>
              )}
            </div>
          )}

          <div className="space-y-4">
            {status.integrations.map((entry) => {
              const allowedToTest = canTestIntegration(entry.type);
              return (
                <Panel
                  key={entry.type}
                  padded={false}
                  data-testid={`integration-card-${entry.type}`}
                >
                  <div className="px-5 py-4 flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between border-b border-slate-100 dark:border-slate-800">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <Plug className="h-4 w-4 text-slate-500" />
                        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {entry.label}
                        </h3>
                        <Badge tone={integrationStageTone(entry.stage)}>
                          {entry.stageLabel}
                        </Badge>
                        {componentStateLabel(entry.state) !== entry.stageLabel && (
                          <StatusIndicator
                            tone={componentStateTone(entry.state)}
                            label={componentStateLabel(entry.state)}
                          />
                        )}
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400">{entry.summary}</p>
                      {entry.remediation && (
                        <p className="text-xs text-slate-500 dark:text-slate-400">
                          {entry.remediation}
                        </p>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => handleNavigateLocation(entry.authoritativeLocation)}
                      >
                        Configure
                        <ArrowUpRight className="h-3.5 w-3.5 ml-1" />
                      </Button>
                    </div>
                  </div>

                  {entry.targets.length > 0 && (
                    <div className="divide-y divide-slate-100 dark:divide-slate-800">
                      {entry.targets.map((target) => {
                        const rowKey = `${entry.type}:${target.id}`;
                        const isTesting = testingKey === rowKey;
                        return (
                          <div
                            key={target.id}
                            className="px-5 py-3 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between text-xs"
                          >
                            <div className="space-y-0.5 min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-medium text-slate-900 dark:text-slate-100">
                                  {target.name}
                                </span>
                                <StatusIndicator
                                  tone={target.enabled ? 'info' : 'neutral'}
                                  label={target.enabled ? 'Enabled' : 'Disabled'}
                                />
                                <span className="text-slate-500 dark:text-slate-400">
                                  Stage:{' '}
                                  <strong className="text-slate-700 dark:text-slate-200">
                                    {target.stage.replace(/_/g, ' ')}
                                  </strong>
                                </span>
                              </div>
                              <div className="text-slate-600 dark:text-slate-400">
                                {target.localValidationSummary}
                              </div>
                              <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                                Last live test: {formatDateTime(target.lastTestedAt)} · Outcome:{' '}
                                {target.lastTestOutcome}
                                {target.lastErrorSummary ? ` · ${target.lastErrorSummary}` : ''}
                              </div>
                            </div>

                            {entry.supportsLiveConnectivityTest && (
                              <div className="shrink-0">
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  loading={isTesting}
                                  disabled={
                                    !allowedToTest || !target.testable || testingKey !== null
                                  }
                                  data-testid={`test-integration-${entry.type}-${target.id}`}
                                  onClick={() =>
                                    void handleTestConnectivity(entry.type, target.id)
                                  }
                                >
                                  Test Connectivity
                                </Button>
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </Panel>
              );
            })}
          </div>
        </div>
      )}

      {/* SUB-VIEW 5: Environment & Settings */}
      {subView === 'settings' && (
        <div className="space-y-4" data-testid="installation-subview-settings">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 px-4 py-3 text-xs text-slate-700 dark:text-slate-300 flex items-start gap-2.5">
            <Wrench className="h-4 w-4 text-slate-500 shrink-0 mt-0.5" />
            <div>
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                Read-Only Configuration Reference:
              </span>{' '}
              Environment-managed settings are controlled by your host process or secret manager
              and require a server restart to apply changes. Secret values are strictly redacted
              and never returned to the browser.
            </div>
          </div>

          <Panel padded={false}>
            <PanelHeader
              className="px-5 py-4 border-b border-slate-100 dark:border-slate-800"
              title="Configuration Settings & Validation Inventory"
              description={`${filteredSettings.length} of ${validation.settings.length} settings shown across ${validation.domains.length} operational domains.`}
            />

            <div className="px-5 py-3 border-b border-slate-100 dark:border-slate-800 flex flex-col gap-3 md:flex-row md:items-center">
              <div className="flex-1 min-w-[200px]">
                <SearchInput
                  value={searchQuery}
                  onChange={setSearchQuery}
                  placeholder="Search setting key, purpose, or guidance..."
                  ariaLabel="Search settings"
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <Select
                  aria-label="Filter by domain"
                  value={domainFilter}
                  onChange={(e) => setDomainFilter(e.target.value)}
                >
                  <option value="all">All Domains</option>
                  {validation.domains.map((d) => (
                    <option key={d.domain} value={d.domain as ConfigDomainId}>
                      {d.label}
                    </option>
                  ))}
                </Select>
                <Select
                  aria-label="Filter by management source"
                  value={sourceFilter}
                  onChange={(e) => setSourceFilter(e.target.value)}
                >
                  <option value="all">All Sources</option>
                  <option value="environment_managed">Environment-Managed</option>
                  <option value="secret_vault_managed">SecretVault-Managed</option>
                  <option value="database_managed">Database-Managed</option>
                  <option value="runtime_discovered">Runtime-Discovered</option>
                </Select>
              </div>
            </div>

            {filteredSettings.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  title="No Matching Configuration Settings"
                  description="Clear or adjust the domain, source, or search filter."
                />
              </div>
            ) : (
              <DataTableContainer>
                <table className="min-w-full divide-y divide-slate-200 dark:divide-slate-800 text-left text-xs">
                  <thead className="bg-slate-50 dark:bg-slate-900/50 text-slate-600 dark:text-slate-400">
                    <tr>
                      <th className="px-4 py-2.5 font-semibold">Setting</th>
                      <th className="px-4 py-2.5 font-semibold">Source</th>
                      <th className="px-4 py-2.5 font-semibold">State</th>
                      <th className="px-4 py-2.5 font-semibold">Effective Value (Safe)</th>
                      <th className="px-4 py-2.5 font-semibold">Restart</th>
                      <th className="px-4 py-2.5 font-semibold">Purpose &amp; Guidance</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {filteredSettings.map((s) => (
                      <tr key={s.key}>
                        <td className="px-4 py-3 align-top">
                          <code className="font-mono text-[11px] font-semibold text-slate-900 dark:text-slate-100 break-all">
                            {s.key}
                          </code>
                          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                            {s.required ? 'Required' : 'Optional'}
                            {s.isSecret ? ' · Secret' : ''}
                          </div>
                        </td>
                        <td className="px-4 py-3 align-top text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {sourceLabel(s.source)}
                        </td>
                        <td className="px-4 py-3 align-top whitespace-nowrap">
                          <StatusIndicator
                            tone={
                              s.validationState === 'valid'
                                ? 'success'
                                : s.validationState === 'invalid'
                                  ? 'danger'
                                  : s.validationState === 'warning'
                                    ? 'warning'
                                    : 'neutral'
                            }
                            label={s.validationState}
                          />
                        </td>
                        <td className="px-4 py-3 align-top font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all max-w-[220px]">
                          {s.safeDisplayValue ?? 'Not set'}
                        </td>
                        <td className="px-4 py-3 align-top whitespace-nowrap text-slate-600 dark:text-slate-400">
                          {s.restartRequired ? 'Yes' : 'No'}
                        </td>
                        <td className="px-4 py-3 align-top text-slate-600 dark:text-slate-400 max-w-sm">
                          <div className="text-slate-800 dark:text-slate-200">{s.purpose}</div>
                          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                            Format: {s.expectedFormat}. {s.guidance}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </DataTableContainer>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}
