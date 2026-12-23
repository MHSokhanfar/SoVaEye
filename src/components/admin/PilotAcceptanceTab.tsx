import { useCallback, useEffect, useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { useOperatorAuth } from '../../context/OperatorAuthContext';
import type {
  IntegrationValidationStage,
  PilotIntegrationValidationItem,
  PilotReadinessSnapshot,
  PlatformValidationStatus,
} from '../../ops/pilotReadinessService';
import {
  Button,
  DataTableContainer,
  ErrorState,
  LoadingSkeleton,
  Panel,
  PanelHeader,
} from '../ui';

type IntegrationFilter = 'all' | 'infrastructure_adapter' | 'outbound_and_storage';

const STAGE_LABELS: Record<IntegrationValidationStage, string> = {
  unconfigured: 'Not configured',
  configured: 'Configured',
  locally_validated: 'Locally validated',
  connectivity_tested: 'Connectivity tested',
  authentication_validated: 'Authentication validated',
  operational: 'Operational',
};

const PLATFORM_STATUS_META: Record<
  PlatformValidationStatus,
  { label: string; textClass: string }
> = {
  validated: {
    label: 'Validated',
    textClass: 'text-emerald-700 dark:text-emerald-400',
  },
  not_executed: {
    label: 'Not Executed',
    textClass: 'text-amber-700 dark:text-amber-400',
  },
  blocked: {
    label: 'Blocked',
    textClass: 'text-red-700 dark:text-red-400',
  },
  failed: {
    label: 'Failed',
    textClass: 'text-red-700 dark:text-red-400',
  },
};

function formatUtcTimestamp(iso: string | null): string {
  if (!iso) return 'None recorded';
  try {
    return new Date(iso).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  } catch {
    return iso;
  }
}

function renderStageMark(passed: boolean): string {
  return passed ? 'Yes' : 'No';
}

export function PilotAcceptanceTab() {
  const { authHeaders, invalidateSession } = useOperatorAuth();
  const [snapshot, setSnapshot] = useState<PilotReadinessSnapshot | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [integrationFilter, setIntegrationFilter] = useState<IntegrationFilter>('all');

  const fetchSnapshot = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch('/api/admin/pilot-readiness', { headers: authHeaders });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Unable to load pilot readiness summary.');
      }
      setSnapshot(data as PilotReadinessSnapshot);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load pilot readiness summary.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession]);

  useEffect(() => {
    void fetchSnapshot();
  }, [fetchSnapshot]);

  const filteredIntegrations = useMemo<PilotIntegrationValidationItem[]>(() => {
    if (!snapshot) return [];
    if (integrationFilter === 'infrastructure_adapter') {
      return snapshot.integrationValidation.items.filter(
        (item) => item.category === 'infrastructure_adapter'
      );
    }
    if (integrationFilter === 'outbound_and_storage') {
      return snapshot.integrationValidation.items.filter(
        (item) => item.category !== 'infrastructure_adapter'
      );
    }
    return [...snapshot.integrationValidation.items];
  }, [snapshot, integrationFilter]);

  if (loading && !snapshot) {
    return (
      <div className="space-y-6" data-testid="pilot-acceptance-loading">
        <LoadingSkeleton rows={6} />
      </div>
    );
  }

  if (error && !snapshot) {
    return (
      <ErrorState
        title="Unable to Load Pilot Readiness Data"
        message={error}
        onRetry={() => void fetchSnapshot()}
      />
    );
  }

  if (!snapshot) return null;

  const verdictColor =
    snapshot.verdict === 'Enterprise Pilot Validation Blocked'
      ? 'text-red-700 dark:text-red-400'
      : snapshot.verdict === 'Enterprise Pilot Validation Passed'
        ? 'text-emerald-700 dark:text-emerald-400'
        : 'text-amber-700 dark:text-amber-400';

  return (
    <div className="space-y-8" data-testid="pilot-acceptance-tab">
      {/* Header & Deployment Summary */}
      <Panel>
        <PanelHeader
          title="Enterprise Pilot Readiness & Acceptance"
          description="Sanitized operational readiness baseline, integration validation tiers, recovery status, and traceable validation evidence."
          actions={
            <Button
              variant="secondary"
              size="sm"
              data-testid="pilot-acceptance-refresh-btn"
              icon={<RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />}
              onClick={() => void fetchSnapshot()}
              disabled={loading}
            >
              Refresh
            </Button>
          }
        />

        <div className="mt-4 border-t border-slate-200 dark:border-slate-800 pt-5 space-y-5">
          <div className="flex flex-col gap-1">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Current Pilot Acceptance Status
            </p>
            <p className={`text-lg font-semibold ${verdictColor}`} data-testid="pilot-verdict">
              {snapshot.verdict}
            </p>
            <p className="text-xs text-slate-600 dark:text-slate-400 flex flex-wrap items-center gap-x-2 gap-y-1">
              <span>{snapshot.deploymentProfile.classification}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                v{snapshot.versions.softwareVersion} ({snapshot.versions.releaseCandidate})
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                Schema v{snapshot.versions.schemaVersion ?? 'N/A'}
              </span>
              <span aria-hidden="true">·</span>
              <span>{snapshot.versions.nodeMajorVersion}</span>
              <span aria-hidden="true">·</span>
              <span>Unsigned local RC (unpublished)</span>
            </p>
          </div>

          {/* 4-column top KPI strip with hairline dividers */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 border-t border-slate-200 dark:border-slate-800 pt-5">
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Operational Health</p>
              <p className="mt-1 text-xl font-semibold text-slate-900 dark:text-slate-100 capitalize">
                {snapshot.healthStatus.overallState}
              </p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
                Ready: {snapshot.healthStatus.ready ? 'Yes' : 'No'} · Audit chain:{' '}
                {snapshot.healthStatus.auditIntegrityValid ? 'Valid' : 'Failed'} (
                {snapshot.healthStatus.auditVerifiedRecords})
              </p>
            </div>

            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Commercial Vendor Appliances
              </p>
              <p
                className="mt-1 text-xl font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums"
                data-testid="pilot-vendor-ratio"
              >
                {snapshot.integrationValidation.commercialVendorsValidated} /{' '}
                {snapshot.integrationValidation.commercialVendorsTotal}
              </p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                Live vendor appliances validated (read-only pilot pending)
              </p>
            </div>

            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Backup &amp; Recovery</p>
              <p className="mt-1 text-xl font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
                {snapshot.backupAndRecovery.verifiedLocalBackupCount} verified
              </p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
                Total local: {snapshot.backupAndRecovery.localBackupCount} · Rollback:{' '}
                {snapshot.backupAndRecovery.rollbackVerified ? 'Verified' : 'Unverified'}
              </p>
            </div>

            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Last Validation</p>
              <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
                {formatUtcTimestamp(snapshot.timestamps.lastPilotValidationAt)}
              </p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
                Snapshot: {formatUtcTimestamp(snapshot.timestamps.evaluatedAt)}
              </p>
            </div>
          </div>

          {/* Deployment Profile & Runtime Boundaries */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 border-t border-slate-200 dark:border-slate-800 pt-5 text-sm">
            <div>
              <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Runtime &amp; Persistence
              </p>
              <p className="mt-1 text-slate-900 dark:text-slate-100">
                Single-node ({snapshot.deploymentProfile.persistenceEngine === 'sqlite_wal' ? 'Embedded SQLite WAL' : 'In-Memory'})
              </p>
              <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
                Host OS family: {snapshot.environmentCompatibility.activeHostOsFamily} · Clustering/HA: Unsupported
              </p>
            </div>
            <div>
              <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Security &amp; SecretVault
              </p>
              <p className="mt-1 text-slate-900 dark:text-slate-100">
                SecretVault: {snapshot.deploymentProfile.secretVaultStatus === 'ready' ? 'Configured (AES-256-GCM)' : 'Unconfigured'}
              </p>
              <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
                Proxy mode:{' '}
                {snapshot.deploymentProfile.reverseProxyTrust === 'trusted_proxy_configured'
                  ? 'Trusted Reverse Proxy'
                  : 'Direct-Host Default'}
              </p>
            </div>
            <div>
              <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Off-Site DR &amp; Alerts
              </p>
              <p className="mt-1 text-slate-900 dark:text-slate-100">
                Remote S3 DR: {snapshot.backupAndRecovery.remoteDrEnabled ? 'Enabled' : 'Disabled'} (
                {snapshot.backupAndRecovery.remoteDrConfigured ? 'Configured' : 'Unconfigured'})
              </p>
              <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
                Critical alerts: {snapshot.healthStatus.activeCriticalAlerts} · Warnings:{' '}
                {snapshot.healthStatus.activeWarningAlerts}
              </p>
            </div>
          </div>
        </div>
      </Panel>

      {/* Integration Validation Status (5-tier matrix) */}
      <Panel>
        <PanelHeader
          title="Integration Validation Coverage"
          description="Explicit distinction between configured, locally validated, connectivity tested, authentication validated, and operational integrations."
          actions={
            <div
              className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80"
              role="group"
              aria-label="Filter integrations"
            >
              {(
                [
                  { id: 'all', label: 'All (17)' },
                  { id: 'infrastructure_adapter', label: 'Vendor Adapters (11)' },
                  { id: 'outbound_and_storage', label: 'Outbound & DR (6)' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setIntegrationFilter(opt.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    integrationFilter === opt.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          }
        />

        {/* 5-tier summary bar */}
        <div
          className="mt-4 grid grid-cols-2 sm:grid-cols-5 gap-4 border-y border-slate-200 dark:border-slate-800 py-4"
          data-testid="pilot-integration-tiers"
        >
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Configured</p>
            <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {snapshot.integrationValidation.tierCounts.configured}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Locally Validated</p>
            <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {snapshot.integrationValidation.tierCounts.locallyValidated}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Connectivity Tested</p>
            <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {snapshot.integrationValidation.tierCounts.connectivityTested}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Auth Validated</p>
            <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {snapshot.integrationValidation.tierCounts.authenticationValidated}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Operational (Live)</p>
            <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {snapshot.integrationValidation.tierCounts.operational}
            </p>
          </div>
        </div>

        <div className="mt-4">
          <DataTableContainer>
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-4 font-medium">Integration</th>
                  <th className="py-2.5 px-3 font-medium text-right">Configured</th>
                  <th className="py-2.5 px-3 font-medium">Local</th>
                  <th className="py-2.5 px-3 font-medium">Connect</th>
                  <th className="py-2.5 px-3 font-medium">Auth</th>
                  <th className="py-2.5 px-3 font-medium">Operational</th>
                  <th className="py-2.5 pl-3 font-medium">Highest Stage &amp; Scope</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredIntegrations.map((item) => (
                  <tr
                    key={item.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-2.5 pr-4 font-medium text-slate-900 dark:text-slate-100">
                      {item.name}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {item.configuredCount}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-emerald-700 dark:text-emerald-400">
                      {renderStageMark(item.stages.locallyValidated)}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-400">
                      {renderStageMark(item.stages.connectivityTested)}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-400">
                      {renderStageMark(item.stages.authenticationValidated)}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-400">
                      {renderStageMark(item.stages.operational)}
                    </td>
                    <td className="py-2.5 pl-3 text-slate-600 dark:text-slate-400">
                      <span className="font-medium text-slate-800 dark:text-slate-200">
                        {STAGE_LABELS[item.highestStage]}
                      </span>{' '}
                      · {item.validationScope}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        </div>
      </Panel>

      {/* Environment Compatibility Matrix */}
      <Panel>
        <PanelHeader
          title="Environment & Platform Validation Matrix"
          description="Targets validated in this environment versus targets explicitly classified as NOT EXECUTED pending pilot infrastructure."
        />
        <div className="mt-4">
          <DataTableContainer>
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-4 font-medium">Target Environment</th>
                  <th className="py-2.5 px-3 font-medium">Status</th>
                  <th className="py-2.5 px-3 font-medium">Evidence Reference</th>
                  <th className="py-2.5 pl-3 font-medium">Validation Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {snapshot.environmentCompatibility.targets.map((target) => {
                  const meta = PLATFORM_STATUS_META[target.status];
                  return (
                    <tr
                      key={target.id}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-2.5 pr-4 font-medium text-slate-900 dark:text-slate-100">
                        {target.target}
                      </td>
                      <td className={`py-2.5 px-3 font-semibold whitespace-nowrap ${meta.textClass}`}>
                        {meta.label}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {target.evidenceRef}
                      </td>
                      <td className="py-2.5 pl-3 text-slate-600 dark:text-slate-400">
                        {target.notes}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </DataTableContainer>
        </div>
      </Panel>

      {/* Outstanding Findings & Validation Evidence References */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        <Panel>
          <PanelHeader
            title="Outstanding Findings & Limitations"
            description="Active runtime gaps and documented enterprise pilot boundaries."
          />
          <ul className="mt-4 divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {snapshot.outstandingFindings.map((finding) => (
              <li key={finding.id} className="py-3 first:pt-0 last:pb-0 space-y-1">
                <div className="flex items-center justify-between gap-3">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    {finding.title}
                  </span>
                  <span
                    className={`font-mono uppercase shrink-0 ${
                      finding.severity === 'critical' || finding.severity === 'high'
                        ? 'text-red-700 dark:text-red-400 font-semibold'
                        : finding.severity === 'medium'
                          ? 'text-amber-700 dark:text-amber-400 font-medium'
                          : 'text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {finding.severity}
                  </span>
                </div>
                <p className="text-slate-600 dark:text-slate-400">{finding.detail}</p>
                <p className="text-slate-500 dark:text-slate-400">
                  Action: {finding.remediation}
                </p>
              </li>
            ))}
          </ul>
        </Panel>

        <Panel>
          <PanelHeader
            title="Validation Evidence References"
            description="Traceable repository reports backing this pilot acceptance baseline."
          />
          <ul className="mt-4 divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {snapshot.evidenceReferences.map((ev) => (
              <li key={ev.id} className="py-3 first:pt-0 last:pb-0 space-y-1">
                <div className="flex items-center justify-between gap-3">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    {ev.title}
                  </span>
                  <span
                    className={`font-mono shrink-0 ${
                      ev.status === 'verified'
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : ev.status === 'partial'
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {ev.status === 'verified'
                      ? 'Verified'
                      : ev.status === 'partial'
                        ? 'Partial'
                        : 'Not Executed'}
                  </span>
                </div>
                <p className="font-mono text-slate-500 dark:text-slate-400">{ev.path}</p>
                <p className="text-slate-600 dark:text-slate-400">{ev.summary}</p>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
    </div>
  );
}
