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

interface OfflineStorageBackupBundleValidationResponse {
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
  storageTarget?: {
    platform: string;
    platformDisplayName: string;
    displayName: string;
    applianceId: string | null;
    clusterName: string | null;
    hostIdentifier: string | null;
    domainName: string | null;
    environment: string | null;
    siteOrRegion: string | null;
    vendorVersion: string | null;
  };
  availableSections?: string[];
  collectionErrorCount?: number;
  secretLeakRedacted?: boolean;
}

interface OfflineStorageBackupAssessmentPanelProps {
  module: AssessmentModuleDescriptor;
  authToken: string | null;
  operatorId: string | null;
  onRequestAuth: () => void;
}

function buildSyntheticStorageBackupSampleBundle(): string {
  const now = new Date().toISOString();
  return JSON.stringify(
    {
      schemaId: 'sovaeye.storage_backup.offline_bundle',
      schemaVersion: '1.0.0',
      collector: {
        name: 'sovaeye-storage-backup-collector.ps1',
        version: '1.0.0',
        readOnly: true,
      },
      collectedAt: now,
      scope: {
        coverageLevel: 'appliance_and_backup_metadata',
        collectionMethod: 'synthetic_sample_reference',
        collectionSource: 'synthetic-contoso-storage-backup-sample',
        includedScopes: ['vbr-prod-cluster-01.corp.local', 'nas-prod-ontap-01'],
        excludedScopes: ['file_payloads', 'share_mounts', 'encryption_keys'],
        inventoryComplete: true,
        runtimeEnforcementVerified: false,
        unsupportedAreas: [
          'live_backup_restore_drills',
          'file_or_share_content_inspection',
          'encryption_key_or_kmip_material_export',
          'runtime_smb_nfs_mount_testing',
        ],
        limitsApplied: {
          maxRepositories: 150,
          maxExportsAndShares: 200,
          maxAccounts: 200,
          maxOutputBytes: 491520,
          maxRuntimeSeconds: 120,
        },
        truncatedSections: [],
      },
      storageTarget: {
        platform: 'multi_storage',
        applianceId: 'stor-prod-01',
        clusterName: 'vbr-prod-cluster-01.corp.local',
        hostIdentifier: 'vbr-prod-cluster-01.corp.local',
        domainName: null,
        displayName: 'Contoso Enterprise Backup & NAS Cluster',
        environment: 'production',
        siteOrRegion: 'us-east-dc1',
        vendorVersion: 'Veeam v12.2 / ONTAP 9.14',
      },
      collectionErrors: [],
      modules: {
        backupImmutability: {
          status: 'ok',
          inventoryComplete: true,
          repositories: [
            {
              name: 'hardened-xfs-repo-01',
              repositoryType: 'linux_hardened_immutable',
              wormOrObjectLockEnabled: true,
              immutabilityMode: 'compliance',
              immutableRetentionDays: 30,
              deletionProtectionEnabled: true,
              clockTamperProtectionEnabled: true,
              administrativeOverrideRestricted: true,
              isolatedFromPrimaryDomain: true,
            },
            {
              name: 'legacy-nas-backup-share',
              repositoryType: 'smb_repository',
              wormOrObjectLockEnabled: false,
              immutabilityMode: 'disabled',
              immutableRetentionDays: 0,
              deletionProtectionEnabled: false,
              clockTamperProtectionEnabled: false,
              administrativeOverrideRestricted: false,
              isolatedFromPrimaryDomain: false,
            },
          ],
          backupJobs: [
            {
              name: 'Tier1-ERP-Core-Backups',
              criticalTier: true,
              targetsImmutableRepository: true,
              hasAirGapOrOffsiteCopy: true,
              secondaryCopyConfigured: true,
              rpoConfiguredHours: 4,
              rtoConfiguredHours: 8,
            },
            {
              name: 'Legacy-FileServer-Daily',
              criticalTier: true,
              targetsImmutableRepository: false,
              hasAirGapOrOffsiteCopy: false,
              secondaryCopyConfigured: false,
              rpoConfiguredHours: 24,
              rtoConfiguredHours: 48,
            },
          ],
          dedicatedBackupCredentialsIsolatedFromProdAd: true,
          storageAndBackupAdminsSeparated: true,
          snapshotLockingEnabled: true,
          recoveryTesting: {
            automatedRestoreVerificationConfigured: true,
            lastTestAgeDays: 14,
            lastTestResult: 'passed',
          },
          runtimeDeletionResistanceVerified: false,
          runtimeRestoreVerified: false,
          entriesTruncated: false,
        },
        adminPlane: {
          status: 'ok',
          inventoryComplete: true,
          mfaRequiredForAdmins: true,
          phishingResistantMfaForAdmins: true,
          breakGlassMfaExemptCount: 1,
          dualApprovalForDestructiveActions: true,
          multiAdminApprovalForRetentionOrWormChanges: true,
          roleSeparationConfigured: true,
          dedicatedBackupCredentialsIsolatedFromProdAd: true,
          sharedAdminAccountsCount: 0,
          dormantAdminAccountsCount: 0,
          overPrivilegedServiceAccountCount: 0,
          lastAccessReviewAgeDays: 120,
          publicManagementInterfaceExposed: false,
          privilegedSessionAuditEnabled: true,
          adminAccounts: [
            {
              accountLabel: 'vbr-sec-officer',
              roleName: 'Security_Officer',
              isBreakGlass: false,
              isSharedAccount: false,
              mfaEnabled: true,
              enabled: true,
              dormantDays: 3,
            },
            {
              accountLabel: 'vbr-backup-op1',
              roleName: 'Backup_Operator',
              isBreakGlass: false,
              isSharedAccount: false,
              mfaEnabled: true,
              enabled: true,
              dormantDays: 1,
            },
          ],
          managementInterfaces: [
            {
              name: 'mgmt-oob-lif',
              networkZone: 'dedicated_oob',
              publiclyExposed: false,
              tlsOnlyEnforced: true,
              insecureProtocolsEnabled: [],
            },
          ],
          runtimeMfaAndRbacVerified: false,
          entriesTruncated: false,
        },
        encryption: {
          status: 'ok',
          inventoryComplete: true,
          volumes: [
            {
              name: 'vol_finance_erp',
              assetType: 'volume',
              encryptionAtRestEnabled: true,
              encryptionAlgorithm: 'AES-256-XTS',
              keyManagementType: 'external_kmip',
            },
            {
              name: 'repo_offsite_archive',
              assetType: 'repository',
              encryptionAtRestEnabled: true,
              encryptionAlgorithm: 'AES-256-GCM',
              keyManagementType: 'external_kmip',
            },
          ],
          backupArchiveEncryptionEnabled: true,
          snapshotEncryptionEnabled: true,
          externalKmsConfigured: true,
          kmsProviderType: 'external_kmip',
          keyAccessSeparatedFromVolumeAdmins: true,
          keyVaultOrKmipHaEnabled: true,
          keyRotationEnabled: true,
          keyRotationPolicyDays: 180,
          lastKeyRotationAgeDays: 45,
          keyMaterialExcluded: true,
          replicationTlsEnabled: true,
          managementTlsEnabled: true,
          kmipTlsEnabled: true,
          tlsEndpoints: [
            {
              name: 'snapmirror-replication-lif',
              channel: 'replication',
              tlsEnabled: true,
              minimumTlsVersion: 'TLS1_3',
              weakCipherSuitesEnabled: false,
              certificateVerificationEnabled: true,
            },
            {
              name: 'kmip-hsm-channel',
              channel: 'kmip',
              tlsEnabled: true,
              minimumTlsVersion: 'TLS1_2',
              weakCipherSuitesEnabled: false,
              certificateVerificationEnabled: true,
            },
          ],
          runtimeCryptoEffectivenessVerified: false,
          entriesTruncated: false,
        },
        nasExports: {
          status: 'ok',
          inventoryComplete: true,
          shareContentsRead: false,
          nfsExports: [
            {
              exportPath: '/vol/app_prod_data',
              policyName: 'pol-app-prod',
              enabled: true,
              wildcardHostsAllowed: false,
              clientCidrs: ['10.20.40.0/24'],
              accessMode: 'rw',
              rootSquashEnabled: true,
              nfsVersions: ['v4.1'],
              authFlavors: ['krb5p'],
            },
            {
              exportPath: '/vol/legacy_devops_scratch',
              policyName: 'pol-legacy-open',
              enabled: true,
              wildcardHostsAllowed: true,
              clientCidrs: ['0.0.0.0/0'],
              accessMode: 'rw',
              rootSquashEnabled: false,
              nfsVersions: ['v3'],
              authFlavors: ['sys'],
            },
          ],
          smbShares: [
            {
              shareName: 'Finance-Restricted$',
              enabled: true,
              anonymousAccessAllowed: false,
              guestAccessEnabled: false,
              everyoneReadAllowed: false,
              everyoneWriteAllowed: false,
              authenticatedUsersWriteAllowed: false,
              smbEncryptionEnabled: true,
              smbSigningRequired: true,
              accessBasedEnumerationEnabled: true,
            },
          ],
          smbV1Enabled: false,
          globalSmbEncryptionEnabled: true,
          globalSmbSigningRequired: true,
          nfsv3EnabledGlobally: false,
          kerberosNfsEnabled: true,
          runtimeNasAccessVerified: false,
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

export function OfflineStorageBackupAssessmentPanel({
  module,
  authToken,
  operatorId,
  onRequestAuth,
}: OfflineStorageBackupAssessmentPanelProps) {
  const [rawBundleText, setRawBundleText] = useState('');
  const [filename, setFilename] = useState('sovaeye-storage-backup-bundle.json');
  const [targetScope, setTargetScope] = useState('vbr-prod-cluster-01.corp.local');
  const [authorizingIdentity, setAuthorizingIdentity] = useState(
    operatorId || 'storage-secops-lead'
  );
  const [ticketOrReference, setTicketOrReference] = useState('CHG-STOR-8J');
  const [readOnlyConfirmed, setReadOnlyConfirmed] = useState(true);
  const [isSyntheticSampleLoaded, setIsSyntheticSampleLoaded] = useState(false);

  const [moduleSettings, setModuleSettings] = useState<Record<string, number | boolean>>({});
  const [validating, setValidating] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [validationResult, setValidationResult] =
    useState<OfflineStorageBackupBundleValidationResponse | null>(null);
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
          storageTarget?: {
            clusterName?: string;
            hostIdentifier?: string;
            applianceId?: string;
            domainName?: string;
            displayName?: string;
          };
        };
        const detectedScope =
          parsed?.storageTarget?.clusterName ||
          parsed?.storageTarget?.hostIdentifier ||
          parsed?.storageTarget?.applianceId ||
          parsed?.storageTarget?.domainName ||
          parsed?.storageTarget?.displayName;
        if (typeof detectedScope === 'string' && detectedScope.trim()) {
          setTargetScope(detectedScope.trim());
        }
      } catch {
        // Validation endpoint reports malformed JSON cleanly
      }
    } catch {
      setRequestError('Unable to read the selected offline Storage & Backup bundle file.');
    }
  };

  const handleLoadSyntheticSample = () => {
    const sample = buildSyntheticStorageBackupSampleBundle();
    setFilename('synthetic-storage-backup-sample.json');
    setRawBundleText(sample);
    setTargetScope('vbr-prod-cluster-01.corp.local');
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
          platformFamily: 'storage_backup',
          offlineSnapshot: {
            filename,
            format: 'json',
            rawContent: rawBundleText,
          },
        }),
      });
      const data = (await response.json()) as OfflineStorageBackupBundleValidationResponse & {
        error?: string;
      };
      if (response.status === 401) {
        setRequestError(data.error || 'Operator authentication is required.');
        onRequestAuth();
        return;
      }
      setValidationResult(data);
    } catch {
      setRequestError('Network error while validating the offline Storage & Backup bundle.');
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
              id: `auth_storage_offline_${Date.now()}`,
              targetScope: targetScope.trim(),
              platformScope: ['storage_backup'],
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
      setRequestError('Network error while executing the offline Storage & Backup module.');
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
      data-testid="offline-storage-assessment-panel"
      className="space-y-4 rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-3 sm:p-4 dark:border-slate-800"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-xs font-bold text-slate-900 dark:text-slate-100">
            Offline Storage &amp; Backup Evidence Bundle Assessment
          </div>
          <p className="mt-0.5 text-[11px] leading-relaxed text-slate-600 dark:text-slate-400">
            Evaluates sanitized offline backup appliance and NAS policy exports produced by{' '}
            <span className="break-all font-mono text-slate-800 dark:text-slate-200">
              collectors/storage/sovaeye-storage-backup-collector.ps1
            </span>{' '}
            (<span className="break-all font-mono">sovaeye.storage_backup.offline_bundle</span>{' '}
            v1.0.0, max 512 KB). Never mounts shares, never reads file or backup payloads, and
            never retains encryption keys, MFA secrets, passwords, or API tokens; Remote HTTPS
            REST/SSH and Agent execution remain strictly planned (HTTP 501).
          </p>
        </div>

        <button
          type="button"
          onClick={handleLoadSyntheticSample}
          data-testid="load-storage-reference-bundle-btn"
          className="max-w-full whitespace-normal rounded-md border border-slate-300 bg-white px-2.5 py-1 text-left text-[11px] font-medium text-slate-700 hover:bg-slate-100 sm:shrink-0 sm:whitespace-nowrap dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-300"
        >
          Load Synthetic Sample Bundle (Backup &amp; NAS Cluster)
        </button>
      </div>

      {isSyntheticSampleLoaded && (
        <div
          data-testid="storage-synthetic-sample-notice"
          className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[11px] text-sky-900"
        >
          <strong>Synthetic Sample Bundle Loaded:</strong> Illustrative sanitized Storage &amp;
          Backup metadata snapshot covering all 4 modules (not collected from a live appliance).
          For production environments, run{' '}
          <span className="break-all font-mono">
            collectors/storage/sovaeye-storage-backup-collector.ps1
          </span>{' '}
          with read-only auditor credentials and upload the generated{' '}
          <span className="font-mono">.json</span> bundle.
        </div>
      )}

      {!authToken && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2.5 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
            <span>
              Operator session required to validate Storage &amp; Backup bundles and execute
              assessments.
            </span>
          </div>
          <button
            type="button"
            onClick={onRequestAuth}
            data-testid="open-operator-auth-btn"
            className="shrink-0 whitespace-nowrap rounded-md bg-slate-900 px-3 py-1 text-[11px] font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            Sign In as Operator
          </button>
        </div>
      )}

      {/* Bundle Upload / JSON Editor */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="storage-bundle-json"
            className="text-[11px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400"
          >
            Storage &amp; Backup Evidence Bundle JSON ({filename})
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
          id="storage-bundle-json"
          data-testid="storage-bundle-textarea"
          rows={5}
          value={rawBundleText}
          onChange={(e) => {
            setRawBundleText(e.target.value);
            setIsSyntheticSampleLoaded(false);
            setValidationResult(null);
          }}
          placeholder="Paste sovaeye.storage_backup.offline_bundle v1.0.0 JSON or upload a sanitized .json bundle..."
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
                    id={`storage-setting-${key}`}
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
                    htmlFor={`storage-setting-${key}`}
                    className="block text-[11px] font-medium text-slate-700 dark:text-slate-300"
                  >
                    {field.label}
                  </label>
                  <input
                    id={`storage-setting-${key}`}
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
            htmlFor="storage-offline-target-scope"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Target Appliance / Cluster Scope
          </label>
          <input
            id="storage-offline-target-scope"
            type="text"
            value={targetScope}
            onChange={(e) => setTargetScope(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="storage-offline-auth-identity"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Authorizing Identity
          </label>
          <input
            id="storage-offline-auth-identity"
            type="text"
            value={authorizingIdentity}
            onChange={(e) => setAuthorizingIdentity(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="storage-offline-ticket-ref"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Ticket / Reference
          </label>
          <input
            id="storage-offline-ticket-ref"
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
          Confirm explicit read-only offline assessment authorization for Storage &amp; Backup scope{' '}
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
          data-testid="validate-storage-bundle-btn"
          className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-200"
        >
          <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{validating ? 'Validating...' : 'Validate Storage & Backup Bundle'}</span>
        </button>

        <button
          type="button"
          disabled={executing || !rawBundleText.trim() || !targetScope.trim()}
          onClick={() => void handleExecuteAssessment()}
          data-testid="execute-storage-module-btn"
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
          data-testid="storage-bundle-validation-summary"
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
          {validationResult.valid && validationResult.storageTarget && (
            <div className="mt-1.5 grid grid-cols-1 gap-x-4 gap-y-1 text-[11px] text-slate-700 sm:grid-cols-2 dark:text-slate-300">
              <div className="min-w-0">
                Storage Target:{' '}
                <strong className="break-all font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.storageTarget.displayName} (
                  {validationResult.storageTarget.clusterName ||
                    validationResult.storageTarget.applianceId ||
                    validationResult.storageTarget.hostIdentifier ||
                    validationResult.storageTarget.domainName}
                  )
                </strong>
              </div>
              <div>
                Platform:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.storageTarget.platformDisplayName}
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
          data-testid="storage-module-execution-results"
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
                data-testid="detected-storage-target"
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
              data-testid="storage-collection-errors-list"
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
