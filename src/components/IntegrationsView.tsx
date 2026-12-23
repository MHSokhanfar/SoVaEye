import { useEffect, useMemo, useState } from 'react';
import { Download, SlidersHorizontal } from 'lucide-react';
import { AI_PROVIDER_CATALOG } from '../utils/assessmentUtils';
import type { AuthoritativeIntegrationTabId } from '../utils/dashboardMetrics';
import type { AIProviderId } from '../types/sovaeye';
import { useAuth } from '../context/OperatorAuthContext';
import { SourceExplorerView } from './SourceExplorerView';
import { IntegrationsAdminTab } from './admin/IntegrationsAdminTab';
import { WebhookDeliveryTab } from './admin/WebhookDeliveryTab';
import { SlackIntegrationTab } from './integrations/SlackIntegrationTab';
import { SplunkIntegrationTab } from './integrations/SplunkIntegrationTab';
import {
  Button,
  PageHeader,
  Panel,
  PanelHeader,
  PermissionDeniedState,
  Select,
  Tabs,
} from './ui';

export type IntegrationSubTabId = AuthoritativeIntegrationTabId;

interface IntegrationsViewProps {
  selectedProvider: AIProviderId;
  onProviderChange: (provider: AIProviderId) => void;
  onDownloadZip: () => void;
  isDownloadingZip: boolean;
  initialTab?: IntegrationSubTabId;
  onOpenAiProviders?: () => void;
}

export function IntegrationsView({
  selectedProvider,
  onProviderChange,
  onDownloadZip,
  isDownloadingZip,
  initialTab = 'overview',
  onOpenAiProviders,
}: IntegrationsViewProps) {
  const { hasPermission, hasAnyPermission, openProfileModal } = useAuth();

  const availableTabs = useMemo(() => {
    const list: Array<{ id: IntegrationSubTabId; label: string }> = [];
    if (hasPermission('integrations.view')) {
      list.push({ id: 'overview', label: 'Integration Status' });
      list.push({ id: 'slack', label: 'Slack Webhooks' });
    }
    if (
      hasAnyPermission([
        'integrations.view',
        'splunk.manage',
        'splunk.cim_profile.manage',
      ])
    ) {
      list.push({ id: 'splunk_hec', label: 'Splunk HEC' });
    }
    if (hasPermission('deliveries.view')) {
      list.push({ id: 'deliveries', label: 'Webhook Delivery' });
    }
    if (hasPermission('system.operations.manage')) {
      list.push({ id: 'cli_source', label: 'Python CLI & Source' });
    }
    return list;
  }, [hasPermission, hasAnyPermission]);

  const [subTab, setSubTab] = useState<IntegrationSubTabId>(initialTab);

  useEffect(() => {
    setSubTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (availableTabs.length > 0 && !availableTabs.some((t) => t.id === subTab)) {
      setSubTab(availableTabs[0].id);
    }
  }, [availableTabs, subTab]);

  const effectiveTab = availableTabs.some((t) => t.id === subTab)
    ? subTab
    : (availableTabs[0]?.id ?? null);

  const canManageAiProviders = hasAnyPermission(['ai_providers.view', 'ai_providers.manage']);
  const canDownloadCli = hasPermission('system.operations.manage');

  return (
    <div className="space-y-6" data-testid="integrations-workspace">
      <PageHeader
        title="Integrations & CLI Tooling"
        description="Single authoritative home for Slack Incoming Webhooks, Splunk HEC & CIM profiles, Generic HTTPS Webhook Delivery, integration readiness status, and Python CLI distribution."
        breadcrumbs={[{ label: 'Governance' }, { label: 'Integrations' }]}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {onOpenAiProviders && canManageAiProviders && (
              <Button
                variant="secondary"
                size="sm"
                data-testid="integrations-open-admin-btn"
                icon={<SlidersHorizontal className="h-3.5 w-3.5" />}
                onClick={onOpenAiProviders}
              >
                AI Providers (Admin)
              </Button>
            )}
            {canDownloadCli && (
              <Button
                variant="primary"
                size="sm"
                loading={isDownloadingZip}
                icon={<Download className="h-3.5 w-3.5" />}
                onClick={onDownloadZip}
              >
                Download Python CLI
              </Button>
            )}
          </div>
        }
      />

      {availableTabs.length === 0 ? (
        <PermissionDeniedState
          title="Integrations Permissions Required"
          description="Your role does not grant access to view integrations, webhook deliveries, or CLI tooling."
          onAuthenticate={openProfileModal}
        />
      ) : (
        <>
          <Tabs
            ariaLabel="Integrations sections"
            activeId={effectiveTab ?? availableTabs[0].id}
            onChange={setSubTab}
            options={availableTabs}
          />

          {effectiveTab === 'overview' && (
            <IntegrationsAdminTab
              onOpenAiProviders={onOpenAiProviders}
              onOpenSlack={() => setSubTab('slack')}
              onOpenSplunkHec={() => setSubTab('splunk_hec')}
              onOpenDeliveries={() => setSubTab('deliveries')}
              onOpenCliSource={() => setSubTab('cli_source')}
            />
          )}

          {effectiveTab === 'slack' && <SlackIntegrationTab />}

          {effectiveTab === 'splunk_hec' && <SplunkIntegrationTab />}

          {effectiveTab === 'deliveries' && <WebhookDeliveryTab />}

          {effectiveTab === 'cli_source' && (
            <div className="space-y-6">
              <Panel>
                <PanelHeader
                  title="Python CLI Export Target Preference"
                  description="Selects the default provider template emitted when exporting YAML configurations for the standalone Python CLI. Server-side AI credentials and runtime execution are configured exclusively in Administration -> AI Providers."
                  actions={
                    onOpenAiProviders && canManageAiProviders ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={onOpenAiProviders}
                      >
                        Manage Server AI Providers
                      </Button>
                    ) : undefined
                  }
                />
                <div className="mt-4 max-w-md">
                  <Select
                    id="cli-yaml-ai-provider"
                    label="CLI YAML Template Provider"
                    value={selectedProvider}
                    onChange={(e) => onProviderChange(e.target.value as AIProviderId)}
                    hint={
                      AI_PROVIDER_CATALOG.find((p) => p.id === selectedProvider)?.notes ??
                      'Controls CLI YAML export defaults only.'
                    }
                  >
                    {AI_PROVIDER_CATALOG.map((provider) => (
                      <option key={provider.id} value={provider.id}>
                        {provider.label} — {provider.defaultModel} ({provider.envVar})
                      </option>
                    ))}
                  </Select>
                </div>
              </Panel>

              <SourceExplorerView
                onDownloadZip={onDownloadZip}
                isDownloadingZip={isDownloadingZip}
              />
            </div>
          )}
        </>
      )}
    </div>
  );
}
