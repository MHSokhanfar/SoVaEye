import { useEffect, useMemo, useState } from 'react';
import { Plug } from 'lucide-react';
import { useAuth } from '../context/OperatorAuthContext';
import type { AuthoritativeAdminTabId } from '../utils/dashboardMetrics';
import { Button, PageHeader, PermissionDeniedState, Tabs } from './ui';
import { UsersAdminTab } from './admin/UsersAdminTab';
import { RolesAdminTab } from './admin/RolesAdminTab';
import { AiProvidersTab } from './admin/AiProvidersTab';
import { SessionsAdminTab } from './admin/SessionsAdminTab';
import { PlatformConfigTab } from './admin/PlatformConfigTab';
import { SystemOperationsTab } from './admin/SystemOperationsTab';
import { BackupRecoveryTab } from './admin/BackupRecoveryTab';
import { AuditGovernanceTab } from './admin/AuditGovernanceTab';
import { InstallationConfigTab } from './admin/InstallationConfigTab';
import { SystemHealthTab } from './admin/health/SystemHealthTab';
import { PilotAcceptanceTab } from './admin/PilotAcceptanceTab';

export type AdministrationTabId = AuthoritativeAdminTabId;

interface AdminTabDef {
  id: AdministrationTabId;
  label: string;
  requiredAnyPermissions: readonly string[];
}

/**
 * Authoritative Administration tabs (zero overlap with Integrations & CLI Tooling).
 * External integrations (Slack, Splunk HEC, Splunk ES REST status, Webhook Delivery,
 * and Python CLI distribution) live exclusively in the Integrations workspace.
 */
export const ADMIN_TABS: readonly AdminTabDef[] = [
  { id: 'users', label: 'Users', requiredAnyPermissions: ['users.view'] },
  { id: 'roles', label: 'Roles & Permissions', requiredAnyPermissions: ['roles.view'] },
  { id: 'sessions', label: 'Sessions', requiredAnyPermissions: ['users.sessions.manage'] },
  { id: 'ai_providers', label: 'AI Providers', requiredAnyPermissions: ['ai_providers.view'] },
  { id: 'platform_config', label: 'Platform Config', requiredAnyPermissions: ['settings.view'] },
  {
    id: 'installation_config',
    label: 'Installation & Config',
    requiredAnyPermissions: ['settings.view', 'system.operations.view'],
  },
  { id: 'system_ops', label: 'System Operations', requiredAnyPermissions: ['system.operations.view'] },
  {
    id: 'system_health',
    label: 'System Health',
    requiredAnyPermissions: ['health.view', 'health.diagnostics.view', 'health.history.view'],
  },
  {
    id: 'pilot_acceptance',
    label: 'Pilot Acceptance',
    requiredAnyPermissions: ['system.operations.view', 'health.view', 'settings.view'],
  },
  { id: 'backup_recovery', label: 'Backup & Recovery', requiredAnyPermissions: ['backups.view'] },
  {
    id: 'audit_governance',
    label: 'Audit & Governance',
    requiredAnyPermissions: [
      'audit.view',
      'compliance.view',
      'risk_acceptance.request',
      'risk_acceptance.approve',
    ],
  },
];

export function AdministrationView({
  initialTab = 'users',
  onOpenIntegrations,
}: {
  initialTab?: AdministrationTabId;
  onOpenIntegrations?: () => void;
}) {
  const { authenticated, hasAnyPermission, openProfileModal } = useAuth();

  const visibleTabs = useMemo(
    () => ADMIN_TABS.filter((t) => hasAnyPermission(t.requiredAnyPermissions)),
    [hasAnyPermission]
  );

  const [activeTab, setActiveTab] = useState<AdministrationTabId>(initialTab);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (visibleTabs.length > 0 && !visibleTabs.some((t) => t.id === activeTab)) {
      setActiveTab(visibleTabs[0].id);
    }
  }, [visibleTabs, activeTab]);

  const effectiveTab = visibleTabs.some((t) => t.id === activeTab)
    ? activeTab
    : (visibleTabs[0]?.id ?? null);

  const canOpenIntegrations = hasAnyPermission([
    'integrations.view',
    'splunk.manage',
    'splunk.cim_profile.manage',
    'splunk_es.view',
    'deliveries.view',
    'system.operations.manage',
  ]);

  return (
    <div className="space-y-6" data-testid="administration-workspace">
      <PageHeader
        title="Enterprise Administration"
        description="Authoritative control plane for IAM & RBAC, encrypted AI provider management, active sessions, platform defaults, system operations, verified backups, and audit governance."
        breadcrumbs={[{ label: 'Governance' }, { label: 'Administration' }]}
        actions={
          onOpenIntegrations && canOpenIntegrations ? (
            <Button
              variant="secondary"
              size="sm"
              data-testid="admin-open-integrations-btn"
              icon={<Plug className="h-3.5 w-3.5" />}
              onClick={onOpenIntegrations}
            >
              Integrations &amp; CLI
            </Button>
          ) : undefined
        }
      />

      {!authenticated || visibleTabs.length === 0 ? (
        <PermissionDeniedState
          data-testid="admin-auth-gate"
          title="Administrative Permissions Required"
          description="Your account does not hold administrative permissions for this workspace. Contact a Super Admin or Administrator to request least-privilege role assignment."
          onAuthenticate={openProfileModal}
        />
      ) : (
        <>
          <Tabs
            ariaLabel="Enterprise Administration sections"
            activeId={effectiveTab ?? visibleTabs[0].id}
            onChange={setActiveTab}
            options={visibleTabs.map((t) => ({ id: t.id, label: t.label }))}
          />

          {effectiveTab === 'users' && <UsersAdminTab />}
          {effectiveTab === 'roles' && <RolesAdminTab />}
          {effectiveTab === 'sessions' && <SessionsAdminTab />}
          {effectiveTab === 'ai_providers' && <AiProvidersTab />}
          {effectiveTab === 'platform_config' && <PlatformConfigTab />}
          {effectiveTab === 'installation_config' && (
            <InstallationConfigTab
              onNavigateTab={(tabId) => {
                if (visibleTabs.some((t) => t.id === tabId)) {
                  setActiveTab(tabId);
                }
              }}
              onOpenIntegrations={canOpenIntegrations ? onOpenIntegrations : undefined}
            />
          )}
          {effectiveTab === 'system_ops' && (
            <SystemOperationsTab
              onNavigateTab={(tabId) => {
                if (visibleTabs.some((t) => t.id === tabId)) {
                  setActiveTab(tabId);
                }
              }}
              onOpenIntegrations={canOpenIntegrations ? onOpenIntegrations : undefined}
            />
          )}
          {effectiveTab === 'system_health' && <SystemHealthTab />}
          {effectiveTab === 'pilot_acceptance' && <PilotAcceptanceTab />}
          {effectiveTab === 'backup_recovery' && <BackupRecoveryTab />}
          {effectiveTab === 'audit_governance' && <AuditGovernanceTab />}
        </>
      )}
    </div>
  );
}
