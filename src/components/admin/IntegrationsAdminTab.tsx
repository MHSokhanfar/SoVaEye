import { useCallback, useEffect, useState } from 'react';
import { ArrowRight, Plug, RefreshCw, ShieldCheck } from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import {
  Button,
  DataTableContainer,
  ErrorState,
  LoadingSkeleton,
  Panel,
  PanelHeader,
  StatMetric,
  StatusIndicator,
  type StatusTone,
} from '../ui';
import type { AdminIntegrationDto } from './adminTypes';

function mapIntegrationStatus(status: AdminIntegrationDto['status']): {
  label: string;
  tone: StatusTone;
} {
  switch (status) {
    case 'connected':
      return { label: 'Connected', tone: 'success' };
    case 'connection_failed':
      return { label: 'Connection Failed', tone: 'danger' };
    case 'configured':
      return { label: 'Configured', tone: 'info' };
    case 'implemented_not_configured':
      return { label: 'Not Configured', tone: 'warning' };
    case 'planned':
      return { label: 'Planned', tone: 'neutral' };
    case 'unsupported':
      return { label: 'Unsupported', tone: 'neutral' };
  }
}

export interface IntegrationsAdminTabProps {
  onOpenAiProviders?: () => void;
  onOpenSlack?: () => void;
  onOpenSplunkHec?: () => void;
  onOpenDeliveries?: () => void;
  onOpenCliSource?: () => void;
}

/**
 * Authoritative live integration status & architecture inventory.
 * Rendered exclusively inside Integrations & CLI Tooling -> Integration Status
 * (zero duplicate copies inside Administration).
 */
export function IntegrationsAdminTab({
  onOpenAiProviders,
  onOpenSlack,
  onOpenSplunkHec,
  onOpenDeliveries,
  onOpenCliSource,
}: IntegrationsAdminTabProps) {
  const { authHeaders, hasAnyPermission, hasPermission, invalidateSession } = useAuth();
  const [integrations, setIntegrations] = useState<AdminIntegrationDto[]>([]);
  const [summary, setSummary] = useState<{
    configuredAiProviders: number;
    connectedAiProviders: number;
    failedAiProviders: number;
  } | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const fetchIntegrations = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch('/api/admin/integrations', {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Failed to load integration status inventory.');
      }
      setIntegrations(
        Array.isArray(data.integrations) ? (data.integrations as AdminIntegrationDto[]) : []
      );
      setSummary(data.summary ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch integration status.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession]);

  useEffect(() => {
    void fetchIntegrations();
  }, [fetchIntegrations]);

  const canManageAiProviders = hasAnyPermission(['ai_providers.view', 'ai_providers.manage']);
  const canViewDeliveries = hasPermission('deliveries.view');
  const canOpenCli = hasPermission('system.operations.manage');

  const resolveRowAction = (
    item: AdminIntegrationDto
  ): { label: string; onClick: () => void; testId?: string } | null => {
    if (
      (item.category === 'AI Provider' || item.id === 'ai_runtime_summarization') &&
      onOpenAiProviders &&
      canManageAiProviders
    ) {
      return {
        label: 'Configure in Admin',
        onClick: onOpenAiProviders,
        testId: `integration-action-${item.id}`,
      };
    }
    if (item.type === 'slack_incoming_webhook' && onOpenSlack) {
      return {
        label: 'Open Slack Setup',
        onClick: onOpenSlack,
        testId: 'integrations-open-slack-btn',
      };
    }
    if (item.type === 'splunk_hec' && onOpenSplunkHec) {
      return {
        label: 'Open Splunk HEC',
        onClick: onOpenSplunkHec,
        testId: 'integrations-open-splunk-btn',
      };
    }
    if (item.type === 'generic_https_webhook' && onOpenDeliveries && canViewDeliveries) {
      return {
        label: 'Open Delivery Queue',
        onClick: onOpenDeliveries,
        testId: 'integrations-open-deliveries-btn',
      };
    }
    if (item.id === 'python_cli_package' && onOpenCliSource && canOpenCli) {
      return {
        label: 'Open CLI & Source',
        onClick: onOpenCliSource,
        testId: 'integrations-open-cli-btn',
      };
    }
    return null;
  };

  if (loading && integrations.length === 0) {
    return <LoadingSkeleton rows={5} />;
  }

  if (error) {
    return <ErrorState message={error} onRetry={() => void fetchIntegrations()} />;
  }

  const operationalCount = integrations.filter(
    (i) => i.status === 'connected' || i.status === 'configured'
  ).length;

  return (
    <div className="space-y-5" data-testid="integrations-overview-tab">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Active / Configured Integrations"
          value={operationalCount}
          subtext={`Across ${integrations.length} tracked capabilities`}
          tone={operationalCount > 0 ? 'accent' : 'neutral'}
        />
        <StatMetric
          label="Managed AI Providers"
          value={summary?.configuredAiProviders ?? 0}
          subtext="Configured in Administration → AI Providers"
          tone="accent"
        />
        <StatMetric
          label="Verified AI Connections"
          value={summary?.connectedAiProviders ?? 0}
          subtext="Passed live authenticated probe"
          tone={(summary?.connectedAiProviders ?? 0) > 0 ? 'success' : 'neutral'}
        />
        <StatMetric
          label="Failed AI Checks"
          value={summary?.failedAiProviders ?? 0}
          subtext="Requires remediation before default"
          tone={(summary?.failedAiProviders ?? 0) > 0 ? 'danger' : 'neutral'}
        />
      </div>

      {/* Explicit Architectural Separation Notice: Splunk HEC vs Splunk ES REST */}
      <div className="flex items-start gap-3 rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs text-slate-600 dark:border-slate-800 dark:bg-[#111827] dark:text-slate-300">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" aria-hidden="true" />
        <p className="leading-relaxed">
          <span className="font-semibold text-slate-900 dark:text-slate-100">
            Single Authoritative Configuration Boundaries:
          </span>{' '}
          AI Providers are managed exclusively in <span className="font-medium">Administration → AI Providers</span>.
          Slack Webhooks, Splunk HEC, Webhook Delivery, and Python CLI are managed exclusively in this workspace.{' '}
          <span className="font-medium text-slate-900 dark:text-slate-100">Splunk HEC</span> and{' '}
          <span className="font-medium text-slate-900 dark:text-slate-100">Splunk ES REST</span> remain strictly
          separate credential, API, and RBAC boundaries.
        </p>
      </div>

      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Authoritative Integration Status & Architecture Inventory"
            description="Live status across AI providers, Slack webhooks, Splunk HEC, Splunk ES REST, outbound webhook delivery, CLI tooling, and planned capabilities."
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<RefreshCw className="h-3.5 w-3.5" />}
                  onClick={() => void fetchIntegrations()}
                >
                  Refresh
                </Button>
                {onOpenAiProviders && canManageAiProviders && (
                  <Button
                    variant="primary"
                    size="sm"
                    data-testid="overview-open-ai-providers-btn"
                    icon={<ArrowRight className="h-3.5 w-3.5" />}
                    onClick={onOpenAiProviders}
                  >
                    Manage AI Providers
                  </Button>
                )}
              </div>
            }
          />
        </div>

        <DataTableContainer className="rounded-none border-0">
          <table className="w-full min-w-[780px] text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
              <tr>
                <th className="px-4 py-3">Integration</th>
                <th className="px-4 py-3">Boundary / Category</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Details &amp; Diagnostics</th>
                <th className="px-4 py-3">Last Checked</th>
                <th className="px-4 py-3 text-right">Configuration</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {integrations.map((item) => {
                const st = mapIntegrationStatus(item.status);
                const action = resolveRowAction(item);
                return (
                  <tr key={item.id} data-testid={`integration-row-${item.id}`}>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                        <Plug className="h-3.5 w-3.5 shrink-0 text-blue-500" aria-hidden="true" />
                        <span>{item.name}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-400">
                      <div className="font-medium text-slate-700 dark:text-slate-300">
                        {item.category}
                      </div>
                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-500">
                        {item.type}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusIndicator label={st.label} tone={st.tone} />
                    </td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-400">
                      <div className="max-w-md leading-relaxed">{item.detail}</div>
                      {item.errorMessage && item.errorMessage !== item.detail && (
                        <div className="mt-1 text-[11px] text-red-600 dark:text-red-400">
                          {item.errorMessage}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                      {item.lastCheckedAt
                        ? new Date(item.lastCheckedAt).toLocaleString()
                        : '—'}
                    </td>
                    <td className="px-4 py-3 text-right">
                      {action ? (
                        <Button
                          variant="secondary"
                          size="sm"
                          data-testid={action.testId}
                          onClick={action.onClick}
                        >
                          {action.label}
                        </Button>
                      ) : item.type === 'splunk_es_rest' ? (
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          /api/integrations/splunk-es
                        </span>
                      ) : (
                        <span className="text-[11px] text-slate-400 dark:text-slate-500">—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </DataTableContainer>
      </Panel>
    </div>
  );
}
