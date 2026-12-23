import { useEffect, useMemo, useState, type ChangeEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileCheck2,
  Lock,
  Play,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import type {
  AssessmentFindingResultStatus,
  AssessmentModuleDescriptor,
  AssessmentModuleExecutionResult,
} from '../../infrastructure/modules/types';

interface OfflineCloudM365BundleValidationResponse {
  valid: boolean;
  code: string;
  message: string;
  errors: string[];
  schemaId?: string;
  schemaVersion?: string;
  sanitizedFilename?: string;
  byteLength?: number;
  sha256?: string;
  collectedAt?: string;
  stale?: boolean;
  scope?: {
    coverageLevel?: string;
    collectionMethod?: string;
    collectionSource?: string;
    inventoryComplete?: boolean | null;
    runtimeEnforcementVerified?: boolean;
    truncatedSections?: string[];
  };
  tenant?: {
    provider: string;
    providerDisplayName: string;
    displayName: string;
    tenantId: string | null;
    tenantDomain: string | null;
    subscriptionId: string | null;
    accountId: string | null;
    projectId: string | null;
    environment: string | null;
    region: string | null;
  };
  availableSections?: string[];
  collectionErrorCount?: number;
  secretLeakRedacted?: boolean;
}

interface OfflineCloudM365AssessmentPanelProps {
  module: AssessmentModuleDescriptor;
  authToken: string | null;
  operatorId: string | null;
  onRequestAuth: () => void;
}

function buildSyntheticCloudM365SampleBundle(): string {
  const now = new Date().toISOString();
  return JSON.stringify(
    {
      schemaId: 'sovaeye.cloud_m365.offline_bundle',
      schemaVersion: '1.1.0',
      collector: {
        name: 'sovaeye-cloud-m365-collector.ps1',
        version: '1.1.0',
        readOnly: true,
      },
      collectedAt: now,
      scope: {
        coverageLevel: 'tenant_and_subscription_metadata',
        collectionMethod: 'synthetic_sample_reference',
        collectionSource: 'synthetic-contoso-cloud-m365-sample',
        includedScopes: ['contoso.onmicrosoft.com', 'sub-prod-001', 'aws-acct-123456789012'],
        excludedScopes: [],
        inventoryComplete: true,
        runtimeEnforcementVerified: false,
        unsupportedAreas: [
          'live_cloud_api_probing',
          'stored_object_payload_inspection',
          'mailbox_content_inspection',
          'oauth_token_or_secret_export',
        ],
        limitsApplied: {
          maxPrincipals: 150,
          maxStorageBuckets: 150,
          maxPolicies: 150,
          maxOutputBytes: 491520,
          maxRuntimeSeconds: 90,
        },
        truncatedSections: [],
      },
      tenant: {
        provider: 'azure_m365',
        tenantId: '11111111-2222-3333-4444-555555555555',
        tenantDomain: 'contoso.onmicrosoft.com',
        subscriptionId: 'sub-prod-001',
        accountId: 'aws-acct-123456789012',
        projectId: null,
        displayName: 'Contoso Production Cloud & M365',
        environment: 'production',
        region: 'eastus2',
      },
      collectionErrors: [],
      modules: {
        iamPosture: {
          status: 'ok',
          inventoryComplete: true,
          rootAccountApplicable: true,
          rootHardwareMfaEnabled: true,
          rootMfaEnabled: true,
          rootAccessKeysActiveCount: 0,
          breakGlassMfaExcludedCount: 0,
          staticAccessKeys: [
            {
              keyLabel: 'ci-deploy-legacy-01',
              principalType: 'service_account',
              active: true,
              ageDays: 148,
              lastUsedDays: 12,
              neverUsed: false,
            },
            {
              keyLabel: 'ops-readonly-02',
              principalType: 'user',
              active: true,
              ageDays: 34,
              lastUsedDays: 2,
              neverUsed: false,
            },
          ],
          wildcardPolicies: [
            {
              policyName: 'AdministratorAccess',
              principalRef: 'user-legacy-ops',
              principalType: 'user',
              directUserAssignment: true,
              hasFullWildcard: true,
              scope: 'sub-prod-001',
            },
          ],
          workloadIdentityFederationEnabled: true,
          longLivedServiceAccountKeyCount: 1,
          privilegedServicePrincipalsWithoutExpiryCount: 0,
          runtimeEffectiveAccessVerified: false,
          entriesTruncated: false,
        },
        objectStorage: {
          status: 'ok',
          inventoryComplete: true,
          accountBlockPublicAccessEnabled: true,
          encryptionEffectivenessVerified: false,
          buckets: [
            {
              name: 'contoso-prod-ledger-archive',
              provider: 'azure_storage',
              region: 'eastus2',
              publicRead: false,
              publicWrite: false,
              publicList: false,
              allowBlobPublicAccess: false,
              blockPublicAccessEnabled: true,
              httpsOnlyEnforced: true,
              minTlsVersion: 'TLS1_2',
              encryptionAtRestEnabled: true,
              encryptionType: 'kms_cmek',
              versioningEnabled: true,
              softDeleteEnabled: true,
              immutabilityPolicyConfigured: true,
              allowSharedKeyAccess: false,
            },
            {
              name: 'contoso-marketing-assets-legacy',
              provider: 'azure_storage',
              region: 'eastus2',
              publicRead: true,
              publicWrite: false,
              publicList: false,
              allowBlobPublicAccess: true,
              blockPublicAccessEnabled: false,
              httpsOnlyEnforced: true,
              minTlsVersion: 'TLS1_2',
              encryptionAtRestEnabled: true,
              encryptionType: 'provider_managed',
              versioningEnabled: false,
              softDeleteEnabled: false,
              immutabilityPolicyConfigured: false,
              allowSharedKeyAccess: true,
            },
          ],
          entriesTruncated: false,
        },
        m365Tenant: {
          status: 'ok',
          inventoryComplete: true,
          globalAdminCount: 4,
          globalAdminMfaEnforced: true,
          globalAdminPhishingResistantMfaEnforced: true,
          securityDefaultsEnabled: false,
          legacyAuthBlocked: true,
          conditionalAccessPolicies: [
            {
              name: 'CA001-Block-Legacy-Authentication',
              state: 'enabled',
              targetsAllUsers: true,
              targetsPrivilegedRoles: false,
              blocksLegacyAuth: true,
              requiresMfa: false,
              requiresPhishingResistantMfa: false,
              excludedUsersCount: 2,
              excludedGroupsCount: 0,
            },
            {
              name: 'CA002-Require-MFA-All-Users',
              state: 'enabled',
              targetsAllUsers: true,
              targetsPrivilegedRoles: false,
              blocksLegacyAuth: false,
              requiresMfa: true,
              requiresPhishingResistantMfa: false,
              excludedUsersCount: 2,
              excludedGroupsCount: 0,
            },
            {
              name: 'CA003-Require-PhishingResistant-MFA-Admins',
              state: 'enabled',
              targetsAllUsers: false,
              targetsPrivilegedRoles: true,
              blocksLegacyAuth: false,
              requiresMfa: true,
              requiresPhishingResistantMfa: true,
              excludedUsersCount: 2,
              excludedGroupsCount: 0,
            },
          ],
          guestInviteSetting: 'adminsAndGuestInviters',
          userAppConsentRestricted: true,
          highPrivilegeAppGrants: [
            {
              appDisplayName: 'Legacy-HR-Sync-App',
              highPrivilegeGraphPermissions: ['Directory.ReadWrite.All'],
              adminConsentGrantedTenantWide: true,
            },
          ],
          exchangeExternalForwardingBlocked: false,
          emailAuthDomains: [
            {
              domain: 'contoso.com',
              spfConfigured: true,
              dkimEnabled: true,
              dmarcPolicy: 'quarantine',
            },
          ],
          sharePointAnonymousLinksDisabled: true,
          oneDriveAnonymousLinksDisabled: true,
          unifiedAuditLogEnabled: true,
          defenderBaselineConfigured: true,
          runtimePolicyEnforcementVerified: false,
          entriesTruncated: false,
        },
        auditTrails: {
          status: 'ok',
          inventoryComplete: true,
          expectedScopes: ['sub-prod-001', 'aws-acct-123456789012'],
          coveredScopes: ['sub-prod-001', 'aws-acct-123456789012'],
          trails: [
            {
              name: 'contoso-org-cloudtrail-prod',
              provider: 'aws_cloudtrail',
              scopeId: 'aws-acct-123456789012',
              enabled: true,
              isMultiRegion: true,
              organizationWide: true,
              includesGlobalServices: true,
              capturesManagementEvents: true,
              capturesAdminActivity: true,
              capturesDataEvents: false,
              destinationType: 'object_storage',
              destinationRef: 's3://contoso-sec-audit-archive',
              centralizedForwardingConfigured: true,
              retentionDays: 365,
              logFileValidationEnabled: true,
              encryptionAtRestEnabled: true,
              kmsKeyEncryptionEnabled: true,
              retentionLockConfigured: true,
              destinationPublicAccessBlocked: true,
              destinationAccessRestricted: true,
            },
            {
              name: 'sub-prod-001-activity-diag',
              provider: 'azure_activity_log',
              scopeId: 'sub-prod-001',
              enabled: true,
              isMultiRegion: true,
              organizationWide: false,
              includesGlobalServices: true,
              capturesManagementEvents: true,
              capturesAdminActivity: true,
              capturesDataEvents: false,
              destinationType: 'log_analytics',
              destinationRef: 'law-contoso-secops-prod',
              centralizedForwardingConfigured: true,
              retentionDays: 60,
              logFileValidationEnabled: true,
              encryptionAtRestEnabled: true,
              kmsKeyEncryptionEnabled: false,
              retentionLockConfigured: false,
              destinationPublicAccessBlocked: true,
              destinationAccessRestricted: true,
            },
          ],
          criticalAdminAlertRules: [
            {
              name: 'alert-root-owner-usage',
              category: 'root_or_owner_usage',
              enabled: true,
              notificationTargetConfigured: true,
            },
            {
              name: 'alert-iam-policy-modifications',
              category: 'iam_policy_change',
              enabled: true,
              notificationTargetConfigured: true,
            },
            {
              name: 'alert-audit-config-changes',
              category: 'audit_config_change',
              enabled: true,
              notificationTargetConfigured: true,
            },
            {
              name: 'alert-network-perimeter-changes',
              category: 'network_perimeter_change',
              enabled: true,
              notificationTargetConfigured: true,
            },
          ],
          runtimeIngestionVerified: false,
          entriesTruncated: false,
        },
        networkPerimeter: {
          status: 'ok',
          inventoryComplete: true,
          expectedNetworkScopes: ['sub-prod-001', 'aws-acct-123456789012'],
          securityGroups: [
            {
              id: 'nsg-prod-web-01',
              name: 'nsg-prod-web-01',
              provider: 'azure_nsg',
              scopeId: 'sub-prod-001',
              vpcOrVnetId: 'vnet-prod-eastus2',
              isDefaultGroup: false,
              attachedResourceCount: 4,
              defaultDenyIngress: true,
              defaultDenyEgress: false,
              rules: [
                {
                  ruleId: 'allow-https-ingress',
                  direction: 'ingress',
                  action: 'allow',
                  protocol: 'tcp',
                  fromPort: 443,
                  toPort: 443,
                  cidrBlocks: ['0.0.0.0/0'],
                  referencedGroupIds: [],
                  priority: 100,
                  description: 'Public HTTPS ingress via WAF',
                },
                {
                  ruleId: 'legacy-ssh-admin',
                  direction: 'ingress',
                  action: 'allow',
                  protocol: 'tcp',
                  fromPort: 22,
                  toPort: 22,
                  cidrBlocks: ['0.0.0.0/0'],
                  referencedGroupIds: [],
                  priority: 120,
                  description: 'Legacy SSH rule requiring removal',
                },
                {
                  ruleId: 'allow-app-tier',
                  direction: 'egress',
                  action: 'allow',
                  protocol: 'tcp',
                  fromPort: 8443,
                  toPort: 8443,
                  cidrBlocks: [],
                  referencedGroupIds: ['nsg-prod-app-01'],
                  priority: 200,
                  description: 'Tier-to-tier SG reference',
                },
              ],
            },
            {
              id: 'sg-default-prod-vpc',
              name: 'default',
              provider: 'aws_sg',
              scopeId: 'aws-acct-123456789012',
              vpcOrVnetId: 'vpc-0a1b2c3d4e',
              isDefaultGroup: true,
              attachedResourceCount: 0,
              defaultDenyIngress: true,
              defaultDenyEgress: true,
              rules: [],
            },
          ],
          publicManagementInterfaces: [
            {
              name: 'aks-prod-apiserver',
              resourceType: 'k8s_api',
              scopeId: 'sub-prod-001',
              publiclyAccessible: true,
              sourceIpRestricted: true,
              exposedPorts: [443],
            },
          ],
          flowLogCoverage: [
            {
              networkId: 'vnet-prod-eastus2',
              scopeId: 'sub-prod-001',
              flowLogsEnabled: true,
              capturesRejectedTraffic: true,
            },
            {
              networkId: 'vpc-0a1b2c3d4e',
              scopeId: 'aws-acct-123456789012',
              flowLogsEnabled: true,
              capturesRejectedTraffic: true,
            },
          ],
          runtimeReachabilityVerified: false,
          entriesTruncated: false,
        },
      },
    },
    null,
    2
  );
}

const FINDING_STATUS_META: Record<
  AssessmentFindingResultStatus,
  { label: string; dotClass: string; textClass: string }
> = {
  pass: { label: 'PASS', dotClass: 'bg-emerald-600', textClass: 'text-emerald-700 dark:text-emerald-400' },
  fail: { label: 'FAIL', dotClass: 'bg-red-600', textClass: 'text-red-700 dark:text-red-400' },
  warning: { label: 'WARNING', dotClass: 'bg-amber-600', textClass: 'text-amber-700 dark:text-amber-400' },
  insufficient_evidence: {
    label: 'INSUFFICIENT EVIDENCE',
    dotClass: 'bg-indigo-600',
    textClass: 'text-indigo-700',
  },
  collection_error: {
    label: 'COLLECTION ERROR',
    dotClass: 'bg-rose-600',
    textClass: 'text-rose-700',
  },
  not_applicable: {
    label: 'NOT APPLICABLE',
    dotClass: 'bg-slate-400',
    textClass: 'text-slate-600 dark:text-slate-400',
  },
  not_assessed: {
    label: 'NOT ASSESSED',
    dotClass: 'bg-slate-400',
    textClass: 'text-slate-600 dark:text-slate-400',
  },
  error: { label: 'ERROR', dotClass: 'bg-red-600', textClass: 'text-red-700 dark:text-red-400' },
};

export function OfflineCloudM365AssessmentPanel({
  module,
  authToken,
  operatorId,
  onRequestAuth,
}: OfflineCloudM365AssessmentPanelProps) {
  const [rawBundleText, setRawBundleText] = useState('');
  const [filename, setFilename] = useState('sovaeye-cloud-m365-bundle.json');
  const [targetScope, setTargetScope] = useState('contoso.onmicrosoft.com');
  const [authorizingIdentity, setAuthorizingIdentity] = useState(
    operatorId || 'cloud-secops-lead'
  );
  const [ticketOrReference, setTicketOrReference] = useState('CHG-CLOUD-8I1');
  const [readOnlyConfirmed, setReadOnlyConfirmed] = useState(true);
  const [isSyntheticSampleLoaded, setIsSyntheticSampleLoaded] = useState(false);

  const [moduleSettings, setModuleSettings] = useState<Record<string, number | boolean>>({});
  const [validating, setValidating] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [validationResult, setValidationResult] =
    useState<OfflineCloudM365BundleValidationResponse | null>(null);
  const [executionResult, setExecutionResult] = useState<AssessmentModuleExecutionResult | null>(
    null
  );
  const [requestError, setRequestError] = useState<string | null>(null);

  useEffect(() => {
    const defaults: Record<string, number | boolean> = {};
    for (const [key, field] of Object.entries(module.configurationSchema || {})) {
      if (typeof field.default === 'number' || typeof field.default === 'boolean') {
        defaults[key] = field.default;
      }
    }
    setModuleSettings(defaults);
    setExecutionResult(null);
    setRequestError(null);
  }, [module.id, module.configurationSchema]);

  useEffect(() => {
    if (operatorId) {
      setAuthorizingIdentity(operatorId);
    }
  }, [operatorId]);

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 512 * 1024) {
      setRequestError(
        `File '${file.name}' (${Math.round(file.size / 1024)} KB) exceeds the 512 KB offline bundle limit.`
      );
      return;
    }
    try {
      const content = await file.text();
      setFilename(file.name);
      setRawBundleText(content);
      setIsSyntheticSampleLoaded(false);
      setValidationResult(null);
      setExecutionResult(null);
      setRequestError(null);
      try {
        const parsed = JSON.parse(content) as {
          tenant?: {
            tenantDomain?: string;
            tenantId?: string;
            subscriptionId?: string;
            accountId?: string;
            displayName?: string;
          };
        };
        const detectedScope =
          parsed?.tenant?.tenantDomain ||
          parsed?.tenant?.tenantId ||
          parsed?.tenant?.subscriptionId ||
          parsed?.tenant?.accountId ||
          parsed?.tenant?.displayName;
        if (typeof detectedScope === 'string' && detectedScope.trim()) {
          setTargetScope(detectedScope.trim());
        }
      } catch {
        // Validation endpoint reports malformed JSON cleanly
      }
    } catch {
      setRequestError('Unable to read the selected offline Cloud & Microsoft 365 bundle file.');
    }
  };

  const handleLoadSyntheticSample = () => {
    const sample = buildSyntheticCloudM365SampleBundle();
    setFilename('synthetic-cloud-m365-sample.json');
    setRawBundleText(sample);
    setTargetScope('contoso.onmicrosoft.com');
    setIsSyntheticSampleLoaded(true);
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
  };

  const handleValidateBundle = async () => {
    if (!authToken) {
      onRequestAuth();
      return;
    }
    setValidating(true);
    setRequestError(null);
    try {
      const response = await fetch('/api/infrastructure/modules/validate-offline-bundle', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          platformFamily: 'cloud_platforms',
          offlineSnapshot: {
            filename,
            format: 'json',
            rawContent: rawBundleText,
          },
        }),
      });
      const data = (await response.json()) as OfflineCloudM365BundleValidationResponse & {
        error?: string;
      };
      if (response.status === 401) {
        setRequestError(data.error || 'Operator authentication is required.');
        onRequestAuth();
        return;
      }
      setValidationResult(data);
    } catch {
      setRequestError('Network error while validating the offline Cloud & Microsoft 365 bundle.');
    } finally {
      setValidating(false);
    }
  };

  const handleExecuteAssessment = async () => {
    if (!authToken) {
      onRequestAuth();
      return;
    }
    if (!readOnlyConfirmed) {
      setRequestError(
        'Explicit read-only authorization confirmation is required before execution.'
      );
      return;
    }
    setExecuting(true);
    setRequestError(null);
    setExecutionResult(null);

    const now = new Date();
    const expiresAt = new Date(now.getTime() + 4 * 60 * 60 * 1000).toISOString();

    try {
      const response = await fetch(
        `/api/infrastructure/modules/${encodeURIComponent(module.id)}/execute`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authToken}`,
          },
          body: JSON.stringify({
            executionMethod: 'offline',
            offlineTarget: {
              targetHost: targetScope.trim(),
              displayName: targetScope.trim(),
            },
            authorization: {
              id: `auth_cloud_offline_${Date.now()}`,
              targetScope: targetScope.trim(),
              platformScope: ['cloud_platforms'],
              allowedConnectionMethods: ['offline_snapshot'],
              permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
              expiresAt,
              authorizingIdentity: authorizingIdentity.trim(),
              operationMode: 'read_only',
              ticketOrReference: ticketOrReference.trim() || undefined,
              createdAt: now.toISOString(),
            },
            moduleSettings,
            offlineSnapshot: {
              filename,
              format: 'json',
              rawContent: rawBundleText,
              sourceLabel: 'operator_offline_upload',
            },
          }),
        }
      );

      const data = (await response.json()) as AssessmentModuleExecutionResult & {
        error?: string;
      };
      if (response.status === 401) {
        setRequestError(data.error || 'Operator authentication is required.');
        onRequestAuth();
        return;
      }
      if (!data.findings && data.error) {
        setRequestError(data.error);
        return;
      }
      setExecutionResult(data);
    } catch {
      setRequestError('Network error while executing the offline Cloud & Microsoft 365 module.');
    } finally {
      setExecuting(false);
    }
  };

  const findingCounts = useMemo(() => {
    const list = executionResult?.findings ?? [];
    return {
      fail: list.filter((f) => f.resultStatus === 'fail').length,
      warning: list.filter((f) => f.resultStatus === 'warning').length,
      pass: list.filter((f) => f.resultStatus === 'pass').length,
      insufficient: list.filter((f) => f.resultStatus === 'insufficient_evidence').length,
      collectionError: list.filter((f) => f.resultStatus === 'collection_error').length,
      notApplicableOrAssessed: list.filter(
        (f) => f.resultStatus === 'not_applicable' || f.resultStatus === 'not_assessed'
      ).length,
    };
  }, [executionResult]);

  return (
    <div
      data-testid="offline-cloud-assessment-panel"
      className="space-y-4 rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-3 sm:p-4 dark:border-slate-800"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-xs font-bold text-slate-900 dark:text-slate-100">
            Offline Cloud &amp; Microsoft 365 Evidence Bundle Assessment
          </div>
          <p className="mt-0.5 text-[11px] leading-relaxed text-slate-600 dark:text-slate-400">
            Evaluates sanitized offline tenant and cloud account exports produced by{' '}
            <span className="break-all font-mono text-slate-800 dark:text-slate-200">
              collectors/cloud/sovaeye-cloud-m365-collector.ps1
            </span>{' '}
            (<span className="break-all font-mono">sovaeye.cloud_m365.offline_bundle</span>{' '}
            v1.0.0–v1.1.0, max 512 KB). Never connects live to Microsoft Graph or cloud APIs, never
            reads tokens, passwords, client secrets, private keys, stored objects, or mailbox
            content; Remote HTTPS REST and Agent execution remain strictly planned (HTTP 501).
          </p>
        </div>

        <button
          type="button"
          onClick={handleLoadSyntheticSample}
          data-testid="load-cloud-reference-bundle-btn"
          className="max-w-full whitespace-normal rounded-md border border-slate-300 bg-white px-2.5 py-1 text-left text-[11px] font-medium text-slate-700 hover:bg-slate-100 sm:shrink-0 sm:whitespace-nowrap dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-300"
        >
          Load Synthetic Sample Bundle (Azure &amp; M365 Tenant)
        </button>
      </div>

      {isSyntheticSampleLoaded && (
        <div
          data-testid="cloud-synthetic-sample-notice"
          className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[11px] text-sky-900"
        >
          <strong>Synthetic Sample Bundle Loaded:</strong> Illustrative sanitized Azure &amp;
          Microsoft 365 tenant metadata snapshot covering all 5 Cloud &amp; M365 modules (not
          collected from a live tenant). To assess a real tenant or cloud account, run{' '}
          <span className="break-all font-mono">
            collectors/cloud/sovaeye-cloud-m365-collector.ps1
          </span>{' '}
          with read-only SecurityAudit / Global Reader permissions and upload the resulting{' '}
          <span className="font-mono">.json</span> bundle.
        </div>
      )}

      {!authToken && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2.5 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
            <span>
              Operator session required to validate Cloud &amp; M365 bundles and execute
              assessments.
            </span>
          </div>
          <button
            type="button"
            onClick={onRequestAuth}
            data-testid="open-operator-auth-btn"
            className="rounded-md bg-slate-900 px-3 py-1 text-[11px] font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            Sign In as Operator
          </button>
        </div>
      )}

      {/* Bundle Upload / JSON Editor */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="cloud-bundle-json"
            className="text-[11px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400"
          >
            Cloud &amp; M365 Evidence Bundle JSON ({filename})
          </label>
          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300">
            <Upload className="h-3 w-3" aria-hidden="true" />
            <span>Upload .json</span>
            <input
              type="file"
              accept=".json,application/json"
              onChange={(e) => void handleFileUpload(e)}
              className="sr-only"
            />
          </label>
        </div>

        <textarea
          id="cloud-bundle-json"
          data-testid="cloud-bundle-textarea"
          rows={5}
          value={rawBundleText}
          onChange={(e) => {
            setRawBundleText(e.target.value);
            setIsSyntheticSampleLoaded(false);
            setValidationResult(null);
          }}
          placeholder="Paste sovaeye.cloud_m365.offline_bundle v1.0.0 or v1.1.0 JSON or upload a sanitized .json bundle..."
          className="w-full rounded-md border border-slate-300 bg-white p-2.5 font-mono text-[11px] text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
        />
      </div>

      {/* Module-specific Configuration Parameters */}
      {Object.keys(module.configurationSchema || {}).length > 0 && (
        <div className="grid grid-cols-1 gap-2.5 rounded-md border border-slate-200 bg-white p-2.5 sm:grid-cols-2 dark:bg-[#111827] dark:border-slate-800">
          {Object.entries(module.configurationSchema || {}).map(([key, field]) => (
            <div key={key}>
              {field.type === 'boolean' ? (
                <label className="flex items-center gap-2 pt-1 text-[11px] font-medium text-slate-700 dark:text-slate-300">
                  <input
                    id={`cloud-setting-${key}`}
                    type="checkbox"
                    checked={Boolean(moduleSettings[key] ?? field.default)}
                    onChange={(e) =>
                      setModuleSettings((prev) => ({
                        ...prev,
                        [key]: e.target.checked,
                      }))
                    }
                    className="rounded border-slate-300 dark:border-slate-700"
                  />
                  <span>{field.label}</span>
                </label>
              ) : (
                <>
                  <label
                    htmlFor={`cloud-setting-${key}`}
                    className="block text-[11px] font-medium text-slate-700 dark:text-slate-300"
                  >
                    {field.label}
                  </label>
                  <input
                    id={`cloud-setting-${key}`}
                    type="number"
                    min={field.min}
                    max={field.max}
                    value={
                      typeof moduleSettings[key] === 'number'
                        ? (moduleSettings[key] as number)
                        : typeof field.default === 'number'
                          ? field.default
                          : 0
                    }
                    onChange={(e) => {
                      const parsedNum = Number(e.target.value);
                      setModuleSettings((prev) => ({
                        ...prev,
                        [key]: Number.isFinite(parsedNum) ? parsedNum : 0,
                      }));
                    }}
                    className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                  />
                </>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Explicit Read-Only Authorization Fields */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div>
          <label
            htmlFor="cloud-offline-target-scope"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Target Tenant / Account Scope
          </label>
          <input
            id="cloud-offline-target-scope"
            type="text"
            value={targetScope}
            onChange={(e) => setTargetScope(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="cloud-offline-auth-identity"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Authorizing Identity
          </label>
          <input
            id="cloud-offline-auth-identity"
            type="text"
            value={authorizingIdentity}
            onChange={(e) => setAuthorizingIdentity(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="cloud-offline-ticket-ref"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Ticket / Reference
          </label>
          <input
            id="cloud-offline-ticket-ref"
            type="text"
            value={ticketOrReference}
            onChange={(e) => setTicketOrReference(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
      </div>

      <label className="flex items-center gap-2 text-[11px] text-slate-700 dark:text-slate-300">
        <input
          type="checkbox"
          checked={readOnlyConfirmed}
          onChange={(e) => setReadOnlyConfirmed(e.target.checked)}
          className="rounded border-slate-300 dark:border-slate-700"
        />
        <span>
          Confirm explicit read-only offline assessment authorization for Cloud &amp; M365 scope{' '}
          <span className="break-all font-mono font-medium text-slate-900 dark:text-slate-100">
            {targetScope || '(required)'}
          </span>
          .
        </span>
      </label>

      {/* Action Buttons */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={validating || !rawBundleText.trim()}
          onClick={() => void handleValidateBundle()}
          data-testid="validate-cloud-bundle-btn"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap shrink-0 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-200"
        >
          <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{validating ? 'Validating...' : 'Validate Cloud & M365 Bundle'}</span>
        </button>

        <button
          type="button"
          disabled={executing || !rawBundleText.trim() || !targetScope.trim()}
          onClick={() => void handleExecuteAssessment()}
          data-testid="execute-cloud-module-btn"
          className="inline-flex max-w-full items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-left text-xs font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 sm:whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          <Play className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="break-all sm:break-normal">
            {executing ? 'Assessing...' : `Execute ${module.id}`}
          </span>
        </button>
      </div>

      {requestError && (
        <div
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400"
        >
          {requestError}
        </div>
      )}

      {/* Bundle Validation Result */}
      {validationResult && (
        <div
          data-testid="cloud-bundle-validation-summary"
          className={`rounded-md border px-3.5 py-2.5 text-xs ${
            validationResult.valid
              ? 'border-emerald-200 bg-emerald-50/70 text-emerald-950 dark:border-emerald-800/60' : 'border-red-200 bg-red-50 text-red-900 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-200'
          }`}
        >
          <div className="flex items-center gap-1.5 font-semibold">
            {validationResult.valid ? (
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-red-700 dark:text-red-400" aria-hidden="true" />
            )}
            <span>{validationResult.message}</span>
          </div>
          {validationResult.valid && validationResult.tenant && (
            <div className="mt-1.5 grid grid-cols-1 gap-x-4 gap-y-1 text-[11px] text-slate-700 sm:grid-cols-2 dark:text-slate-300">
              <div className="min-w-0">
                Tenant / Account:{' '}
                <strong className="break-all font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.tenant.displayName} (
                  {validationResult.tenant.tenantDomain ||
                    validationResult.tenant.subscriptionId ||
                    validationResult.tenant.accountId ||
                    validationResult.tenant.tenantId}
                  )
                </strong>
              </div>
              <div>
                Provider:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.tenant.providerDisplayName}
                </strong>
              </div>
              <div className="min-w-0">
                Schema:{' '}
                <strong className="break-all font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.schemaId}@{validationResult.schemaVersion}
                </strong>
              </div>
              <div>
                Boundary:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.scope?.runtimeEnforcementVerified
                    ? 'Runtime Telemetry'
                    : 'Offline Metadata Only'}
                </strong>
              </div>
              <div className="min-w-0">
                Sections:{' '}
                <strong className="break-words font-mono font-medium text-slate-900 dark:text-slate-100">
                  {(validationResult.availableSections ?? []).join(', ') || 'none'}
                </strong>
              </div>
              <div>
                SHA-256:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.sha256?.slice(0, 16)}…
                </strong>{' '}
                · Errors:{' '}
                <strong className="font-mono tabular-nums">
                  {validationResult.collectionErrorCount ?? 0}
                </strong>
                {validationResult.secretLeakRedacted && (
                  <span className="ml-1.5 font-semibold text-amber-800 dark:text-amber-300">
                    (Secrets auto-redacted)
                  </span>
                )}
              </div>
            </div>
          )}
          {!validationResult.valid && validationResult.errors.length > 0 && (
            <ul className="mt-1 list-disc pl-4 text-[11px]">
              {validationResult.errors.map((err) => (
                <li key={err}>{err}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Assessment Execution Result */}
      {executionResult && (
        <div
          data-testid="cloud-module-execution-results"
          className="space-y-3 rounded-md border border-slate-200 bg-white p-2.5 sm:p-3.5 dark:bg-[#111827] dark:border-slate-800"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2.5 dark:border-slate-800">
            <div>
              <div className="text-xs font-bold text-slate-900 dark:text-slate-100">
                Assessment Result ·{' '}
                <span className="font-mono uppercase">{executionResult.status}</span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">{executionResult.message}</p>
            </div>
            {executionResult.platformMetadata?.distribution && (
              <div
                data-testid="detected-cloud-tenant"
                className="text-left font-mono text-[11px] text-slate-700 sm:text-right dark:text-slate-300"
              >
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {executionResult.platformMetadata.distribution}
                </div>
                <div className="break-all text-slate-500 dark:text-slate-400">
                  {executionResult.platformMetadata.hostIdentifier} ·{' '}
                  {executionResult.platformMetadata.kernelVersion}
                </div>
              </div>
            )}
          </div>

          <div className="grid grid-cols-3 gap-px overflow-hidden rounded-md border border-slate-200 bg-slate-200 sm:grid-cols-6 dark:bg-slate-800 dark:border-slate-800">
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Fail</div>
              <div className="font-mono text-sm font-bold tabular-nums text-red-700 dark:text-red-400">
                {findingCounts.fail}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Warning</div>
              <div className="font-mono text-sm font-bold tabular-nums text-amber-700 dark:text-amber-400">
                {findingCounts.warning}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Pass</div>
              <div className="font-mono text-sm font-bold tabular-nums text-emerald-700 dark:text-emerald-400">
                {findingCounts.pass}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Insufficient</div>
              <div className="font-mono text-sm font-bold tabular-nums text-indigo-700">
                {findingCounts.insufficient}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Col. Error</div>
              <div className="font-mono text-sm font-bold tabular-nums text-rose-700">
                {findingCounts.collectionError}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">N/A · N/Assessed</div>
              <div className="font-mono text-sm font-bold tabular-nums text-slate-700 dark:text-slate-300">
                {findingCounts.notApplicableOrAssessed}
              </div>
            </div>
          </div>

          {/* Traceable Findings List */}
          {executionResult.findings.length > 0 && (
            <div className="divide-y divide-slate-200 rounded-md border border-slate-200 dark:border-slate-800 dark:divide-slate-800">
              {executionResult.findings.map((finding) => {
                const meta = FINDING_STATUS_META[finding.resultStatus] ?? FINDING_STATUS_META.error;
                return (
                  <div key={finding.findingId} className="space-y-1.5 px-3 py-2.5 text-xs">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <span className="font-mono text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                          {finding.controlId}
                        </span>{' '}
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{finding.title}</span>
                      </div>
                      <div className="flex items-center gap-2 font-mono text-[11px]">
                        <span className="text-slate-600 dark:text-slate-400">{finding.severity}</span>
                        <span aria-hidden="true" className="text-slate-300">
                          ·
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 font-semibold ${meta.textClass}`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`}
                            aria-hidden="true"
                          />
                          {meta.label}
                        </span>
                      </div>
                    </div>

                    <p className="text-[11px] leading-relaxed text-slate-700 dark:text-slate-300">
                      {finding.technicalExplanation}
                    </p>
                    <p className="text-[11px] text-slate-600 dark:text-slate-400">
                      <strong className="font-medium text-slate-800 dark:text-slate-200">Remediation:</strong>{' '}
                      {finding.remediationGuidance}
                    </p>
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                      <span className="break-all">
                        Evidence: {finding.evidenceReferences.join(', ') || 'none'}
                      </span>
                      <span className="break-all">Source: {finding.evidenceSource}</span>
                      <span>Quality: {finding.evidenceQuality}</span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* Separated Collection Errors */}
          {executionResult.collectionErrors.length > 0 && (
            <div
              data-testid="cloud-collection-errors-list"
              className="rounded-md border border-rose-200 bg-rose-50/70 p-3 text-xs"
            >
              <div className="flex items-center gap-1.5 font-semibold text-rose-900">
                <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-700" aria-hidden="true" />
                <span>
                  Collection &amp; Validation Errors ({executionResult.collectionErrors.length})
                </span>
              </div>
              <ul className="mt-1.5 space-y-1 text-[11px] text-rose-800">
                {executionResult.collectionErrors.map((err, idx) => (
                  <li key={`${err.code}-${idx}`} className="break-words font-mono">
                    [{err.code}] {err.message}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
