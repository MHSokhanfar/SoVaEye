import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileCheck2,
  FileJson,
  Lock,
  Play,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import type {
  AssessmentControlFinding,
  AssessmentFindingResultStatus,
  AssessmentModuleDescriptor,
  AssessmentModuleExecutionResult,
  DetectedPlatformMetadata,
} from '../../infrastructure/modules/types';
import type { NetworkBundleScopeMetadata } from '../../infrastructure/modules/network/bundleSchema';

interface OfflineNetworkBundleValidationResponse {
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
  platformMetadata?: DetectedPlatformMetadata;
  scope?: NetworkBundleScopeMetadata;
  device?: {
    hostname: string;
    managementAddress: string | null;
    vendor: string;
    vendorDisplayName: string;
    platform: string;
    deviceRole: string;
    osVersion: string | null;
  };
  availableSections?: string[];
  collectionErrorCount?: number;
  secretLeakRedacted?: boolean;
}

interface OfflineNetworkAssessmentPanelProps {
  module: AssessmentModuleDescriptor;
  authToken: string | null;
  operatorId: string | null;
  onRequestAuth: () => void;
}

function buildSyntheticNetworkSampleBundle(): string {
  const now = new Date().toISOString();
  return JSON.stringify(
    {
      schemaId: 'sovaeye.network_firewall.offline_bundle',
      schemaVersion: '1.0.0',
      collector: {
        name: 'sovaeye-network-offline-normalizer.ps1',
        version: '1.1.0',
        readOnly: true,
        durationMs: 465,
      },
      collectedAt: now,
      scope: {
        coverageLevel: 'single_device_config',
        collectionMethod: 'synthetic_sample_reference',
        collectionSource: 'synthetic-panos11-perimeter-sample',
        singleDeviceSnapshot: true,
        networkWideClaimSupported: false,
        runtimeEnforcementVerified: false,
        unsupportedAreas: [
          'live_device_ssh_rest',
          'runtime_packet_enforcement_verification',
        ],
        limitsApplied: {
          maxRules: 500,
          maxRecordsPerCategory: 200,
          maxOutputBytes: 491520,
          maxRuntimeSeconds: 60,
        },
        truncatedSections: [],
      },
      device: {
        deviceId: 'net-fw-edge-01',
        hostname: 'fw-edge-01.corp.example',
        managementAddress: '10.250.0.10',
        vendor: 'palo_alto',
        platform: 'PAN-OS',
        deviceRole: 'perimeter_firewall',
        osVersion: '11.1.4-h1',
        model: 'PA-3420',
        site: 'DC-Primary',
        haRole: 'active',
        vdomOrVsys: 'vsys1',
      },
      collectionErrors: [],
      modules: {
        mgmtPlane: {
          status: 'ok',
          telnetEnabled: false,
          httpCleartextEnabled: true,
          httpsEnabled: true,
          sshEnabled: true,
          sshVersion: '2',
          sshWeakCiphersOrKex: [],
          loginBannerConfigured: true,
          idleTimeoutMinutes: 10,
          trustedHostAclConfigured: true,
          trustedSourceCidrs: ['10.250.0.0/24'],
          managementInterfaces: [
            {
              name: 'mgmt',
              zone: 'mgmt',
              isExternalOrUntrusted: false,
              isDedicatedOutOfBand: true,
              mgmtServicesEnabled: ['https', 'ssh'],
              allowedSourceCidrs: ['10.250.0.0/24'],
              mgmtAclApplied: true,
            },
            {
              name: 'ethernet1/1',
              zone: 'untrust-wan',
              isExternalOrUntrusted: true,
              isDedicatedOutOfBand: false,
              mgmtServicesEnabled: ['https', 'http'],
              allowedSourceCidrs: ['0.0.0.0/0'],
              mgmtAclApplied: false,
            },
          ],
          runtimeReachabilityVerified: false,
          interfacesTruncated: false,
        },
        firewallRules: {
          status: 'ok',
          policyTableName: 'Perimeter-Security-Policy',
          defaultImplicitAction: 'deny',
          defaultImplicitLoggingEnabled: true,
          runtimeEnforcementTelemetryCollected: false,
          rules: [
            {
              ruleId: 'rule-100',
              name: 'Allow-HTTPS-To-Web-DMZ',
              position: 1,
              enabled: true,
              action: 'allow',
              sourceZones: ['untrust-wan'],
              destinationZones: ['dmz-web'],
              sourceAddresses: ['any'],
              destinationAddresses: ['198.51.100.20/32'],
              services: ['tcp/443'],
              logAtSessionEnd: true,
              securityProfileGroup: 'Strict-Perimeter-Profile',
              hitCount: null,
              description: 'Inbound HTTPS to DMZ reverse proxy',
            },
            {
              ruleId: 'rule-200',
              name: 'Temp-Allow-Any-Any-Migration',
              position: 2,
              enabled: true,
              action: 'allow',
              sourceZones: ['untrust-wan'],
              destinationZones: ['trust-app'],
              sourceAddresses: ['any'],
              destinationAddresses: ['any'],
              services: ['any'],
              logAtSessionEnd: false,
              securityProfileGroup: null,
              hitCount: null,
              description: 'Overly permissive migration rule left active',
            },
            {
              ruleId: 'rule-210',
              name: 'Allow-App-SSH-From-Untrust',
              position: 3,
              enabled: true,
              action: 'allow',
              sourceZones: ['untrust-wan'],
              destinationZones: ['trust-app'],
              sourceAddresses: ['any'],
              destinationAddresses: ['10.40.10.0/24'],
              services: ['tcp/22'],
              logAtSessionEnd: true,
              securityProfileGroup: null,
              hitCount: null,
              description: 'Shadowed by rule-200 and exposes SSH from untrusted zone',
            },
            {
              ruleId: 'rule-999',
              name: 'Explicit-Cleanup-Deny',
              position: 4,
              enabled: true,
              action: 'deny',
              sourceZones: ['any'],
              destinationZones: ['any'],
              sourceAddresses: ['any'],
              destinationAddresses: ['any'],
              services: ['any'],
              logAtSessionEnd: true,
              securityProfileGroup: null,
              hitCount: null,
              description: 'Explicit logged cleanup deny',
            },
          ],
          rulesTruncated: false,
        },
        aaaAuth: {
          status: 'ok',
          aaaNewModelEnabled: true,
          centralizedAuthConfigured: true,
          commandAuthorizationEnabled: true,
          commandAccountingEnabled: false,
          localFallbackConfigured: true,
          localFallbackOnlyWhenAaaUnreachable: true,
          enableSecretConfigured: true,
          enableSecretAlgorithm: 'type9',
          servicePasswordEncryptionEnabled: true,
          aaaServers: [
            {
              name: 'tacacs-primary',
              protocol: 'tacacs+',
              address: '10.250.0.50',
              encryptedTransport: true,
              sharedKeyConfigured: true,
            },
          ],
          localAccounts: [
            {
              username: 'breakglass-admin',
              privilegeLevel: 15,
              role: 'superadmin',
              breakGlassOnly: true,
              passwordHashAlgorithm: 'pbkdf2',
              disabled: false,
            },
            {
              username: 'legacy-ops',
              privilegeLevel: 15,
              role: 'superadmin',
              breakGlassOnly: false,
              passwordHashAlgorithm: 'type7',
              disabled: false,
            },
          ],
          runtimeAaaReachabilityVerified: false,
        },
        syslogNtpConfig: {
          status: 'ok',
          syslogTargets: [
            {
              host: '10.250.0.70',
              protocol: 'tls',
              port: 6514,
              minSeverity: 'informational',
            },
          ],
          logTimestampsIncludeYearAndTimezone: true,
          syslogDeliveryVerified: null,
          ntpServers: [
            { host: '10.250.0.81', authenticated: true, authAlgorithm: 'sha256', preferred: true },
            { host: '10.250.0.82', authenticated: true, authAlgorithm: 'sha256', preferred: false },
          ],
          ntpAuthenticationEnabled: true,
          ntpSyncVerified: null,
          clockOffsetMs: null,
          unsavedConfigDriftDetected: false,
          lastConfigSavedAt: now,
          configBackupArchivingConfigured: true,
        },
        snmpConfig: {
          status: 'ok',
          snmpEnabled: true,
          v1Enabled: false,
          v2cEnabled: true,
          v3Enabled: true,
          defaultNameIndicatorDetected: false,
          globalAclApplied: true,
          allowedSourceCidrs: ['10.250.0.40/32'],
          legacyBindings: [
            {
              label: 'legacy-nms-ro',
              version: 'v2c',
              accessMode: 'ro',
              isDefaultNameIndicator: false,
              aclApplied: true,
              allowedSourceCidrs: ['10.250.0.40/32'],
            },
          ],
          v3Users: [
            {
              username: 'nms-secops-ro',
              groupName: 'RO-MONITOR',
              securityLevel: 'authPriv',
              authAlgorithm: 'SHA-256',
              privAlgorithm: 'AES-256',
              accessMode: 'ro',
              aclApplied: true,
            },
          ],
          trapsEnabled: true,
          trapTargets: [
            {
              host: '10.250.0.40',
              version: 'v3',
              securityLevel: 'authPriv',
              informEnabled: true,
            },
          ],
          runtimePollingVerified: false,
          entriesTruncated: false,
        },
        vpnCrypto: {
          status: 'ok',
          ipsecEnabled: true,
          sslVpnEnabled: true,
          ipsecProfiles: [
            {
              name: 's2s-dc-dr-ikev2',
              enabled: true,
              ikeVersion: 'ikev2',
              aggressiveModeEnabled: false,
              phase1Encryption: ['aes-256-gcm'],
              phase1Integrity: ['sha384'],
              phase1DhGroups: [19],
              phase2Encryption: ['aes-256-gcm'],
              phase2Integrity: ['aead'],
              pfsEnabled: true,
              pfsDhGroup: 19,
              authMethod: 'certificate',
              dpdEnabled: true,
            },
            {
              name: 's2s-partner-legacy',
              enabled: true,
              ikeVersion: 'ikev1',
              aggressiveModeEnabled: false,
              phase1Encryption: ['3des'],
              phase1Integrity: ['sha1'],
              phase1DhGroups: [2],
              phase2Encryption: ['aes-128-cbc'],
              phase2Integrity: ['sha1'],
              pfsEnabled: false,
              pfsDhGroup: null,
              authMethod: 'pre_shared_auth',
              dpdEnabled: true,
            },
          ],
          sslVpnPortals: [
            {
              name: 'corp-remote-access',
              enabled: true,
              minTlsVersion: 'TLS 1.2',
              enabledTlsVersions: ['TLS 1.2', 'TLS 1.3'],
              weakCiphers: [],
              mfaEnforced: true,
              splitTunnelingEnabled: false,
            },
          ],
          runtimeNegotiationVerified: false,
          profilesTruncated: false,
        },
        routingAuth: {
          status: 'ok',
          bgpEnabled: true,
          ospfEnabled: true,
          bgpPeers: [
            {
              peerAddress: '198.51.100.1',
              peerAsn: 64512,
              peerType: 'ebgp',
              enabled: true,
              authEnabled: true,
              authAlgorithm: 'tcp-ao',
              inboundPrefixListApplied: true,
              outboundPrefixListApplied: true,
              maxPrefixLimit: 10000,
              gtsmTtlSecurityEnabled: true,
            },
            {
              peerAddress: '203.0.113.1',
              peerAsn: 64513,
              peerType: 'ebgp',
              enabled: true,
              authEnabled: false,
              authAlgorithm: 'none',
              inboundPrefixListApplied: true,
              outboundPrefixListApplied: false,
              maxPrefixLimit: null,
              gtsmTtlSecurityEnabled: false,
            },
          ],
          ospfPassiveInterfaceDefault: true,
          ospfAreas: [
            {
              areaId: '0.0.0.0',
              authType: 'hmac-sha256',
            },
          ],
          ospfInterfaces: [
            {
              interfaceName: 'ethernet1/2',
              isTransitLink: true,
              passive: false,
              authType: 'hmac-sha256',
            },
            {
              interfaceName: 'ethernet1/4',
              isTransitLink: false,
              passive: true,
              authType: 'hmac-sha256',
            },
          ],
          runtimeAdjacencyVerified: false,
          peersTruncated: false,
        },
        l2Switchport: {
          status: 'ok',
          l2SwitchingEnabled: true,
          globalBpduGuardDefault: true,
          dhcpSnoopingEnabled: true,
          dhcpSnoopingVlans: [10, 20],
          daiEnabled: false,
          daiVlans: [],
          accessPorts: [
            {
              name: 'GigabitEthernet1/0/1',
              adminUp: true,
              operUp: true,
              isUnusedPort: false,
              vlanId: 10,
              isQuarantineVlan: false,
              portFastOrEdgeEnabled: true,
              bpduGuardEnabled: true,
              dhcpSnoopingTrusted: false,
              portSecurityEnabled: true,
              dot1xEnabled: true,
              maxMacAddresses: 2,
              stormControlEnabled: true,
            },
            {
              name: 'GigabitEthernet1/0/24',
              adminUp: true,
              operUp: false,
              isUnusedPort: true,
              vlanId: 1,
              isQuarantineVlan: false,
              portFastOrEdgeEnabled: false,
              bpduGuardEnabled: false,
              dhcpSnoopingTrusted: false,
              portSecurityEnabled: false,
              dot1xEnabled: false,
              maxMacAddresses: null,
              stormControlEnabled: false,
            },
          ],
          trunkPorts: [
            {
              name: 'TenGigabitEthernet1/1/1',
              adminUp: true,
              nativeVlanId: 999,
              allowedVlans: [10, 20, 30],
              allowsAllVlans: false,
              dtpNegotiationEnabled: false,
              rootGuardEnabled: true,
            },
          ],
          runtimeCamTableVerified: false,
          portsTruncated: false,
        },
      },
    },
    null,
    2
  );
}

const FINDING_STATUS_META: Record<
  AssessmentFindingResultStatus,
  { label: string; textClass: string; dotClass: string }
> = {
  fail: { label: 'FAIL', textClass: 'text-red-700 dark:text-red-400', dotClass: 'bg-red-600' },
  warning: { label: 'WARNING', textClass: 'text-amber-700 dark:text-amber-400', dotClass: 'bg-amber-500' },
  pass: { label: 'PASS', textClass: 'text-emerald-700 dark:text-emerald-400', dotClass: 'bg-emerald-600' },
  insufficient_evidence: {
    label: 'INSUFFICIENT EVIDENCE',
    textClass: 'text-indigo-700',
    dotClass: 'bg-indigo-600',
  },
  collection_error: {
    label: 'COLLECTION ERROR',
    textClass: 'text-rose-700',
    dotClass: 'bg-rose-600',
  },
  not_applicable: {
    label: 'NOT APPLICABLE',
    textClass: 'text-slate-600 dark:text-slate-400',
    dotClass: 'bg-slate-400',
  },
  not_assessed: {
    label: 'NOT ASSESSED',
    textClass: 'text-slate-600 dark:text-slate-400',
    dotClass: 'bg-slate-400',
  },
  error: { label: 'ERROR', textClass: 'text-red-700 dark:text-red-400', dotClass: 'bg-red-600' },
};

function buildDefaultSettings(module: AssessmentModuleDescriptor): Record<string, number> {
  const settings: Record<string, number> = {};
  for (const [key, field] of Object.entries(module.configurationSchema || {})) {
    if (typeof field.default === 'number') {
      settings[key] = field.default;
    }
  }
  return settings;
}

export function OfflineNetworkAssessmentPanel({
  module,
  authToken,
  operatorId,
  onRequestAuth,
}: OfflineNetworkAssessmentPanelProps) {
  const [rawBundleText, setRawBundleText] = useState('');
  const [filename, setFilename] = useState('network-bundle.json');
  const [isSyntheticSampleLoaded, setIsSyntheticSampleLoaded] = useState(false);
  const [targetHost, setTargetHost] = useState('fw-edge-01.corp.example');
  const [authorizingIdentity, setAuthorizingIdentity] = useState(
    operatorId || 'network-secops-lead'
  );
  const [ticketOrReference, setTicketOrReference] = useState('CHG-NET-8G2');
  const [readOnlyConfirmed, setReadOnlyConfirmed] = useState(true);
  const [moduleSettings, setModuleSettings] = useState<Record<string, number>>(() =>
    buildDefaultSettings(module)
  );
  const [validating, setValidating] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [requestError, setRequestError] = useState<string | null>(null);
  const [validationResult, setValidationResult] =
    useState<OfflineNetworkBundleValidationResponse | null>(null);
  const [executionResult, setExecutionResult] =
    useState<AssessmentModuleExecutionResult | null>(null);

  useEffect(() => {
    setModuleSettings(buildDefaultSettings(module));
    setExecutionResult(null);
    setRequestError(null);
  }, [module.id]);

  useEffect(() => {
    if (operatorId) {
      setAuthorizingIdentity(operatorId);
    }
  }, [operatorId]);

  const handleLoadSyntheticSample = () => {
    setRawBundleText(buildSyntheticNetworkSampleBundle());
    setFilename('synthetic-panos11-perimeter-sample.json');
    setTargetHost('fw-edge-01.corp.example');
    setIsSyntheticSampleLoaded(true);
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 512 * 1024) {
      setRequestError(
        `Selected file '${file.name}' is ${Math.round(file.size / 1024)} KB, exceeding the 512 KB offline bundle limit.`
      );
      return;
    }
    const text = await file.text();
    setRawBundleText(text);
    setFilename(file.name);
    setIsSyntheticSampleLoaded(false);
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
    try {
      const parsed = JSON.parse(text) as { device?: { hostname?: string } };
      if (parsed?.device?.hostname && typeof parsed.device.hostname === 'string') {
        setTargetHost(parsed.device.hostname);
      }
    } catch {
      // Leave current targetHost for server validator to report malformed JSON
    }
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
          platformFamily: 'network_devices',
          offlineSnapshot: {
            filename,
            format: 'json',
            rawContent: rawBundleText,
          },
        }),
      });
      const data = (await response.json()) as OfflineNetworkBundleValidationResponse & {
        error?: string;
      };
      if (response.status === 401) {
        setRequestError(data.error || 'Operator authentication is required.');
        onRequestAuth();
        return;
      }
      setValidationResult(data);
    } catch {
      setRequestError('Network error while validating the offline Network & Firewall bundle.');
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
              targetHost: targetHost.trim(),
              displayName: targetHost.trim(),
            },
            authorization: {
              id: `auth_network_offline_${Date.now()}`,
              targetScope: targetHost.trim(),
              platformScope: ['network_devices'],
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
      setRequestError('Network error while executing offline Network & Firewall assessment.');
    } finally {
      setExecuting(false);
    }
  };

  const findingCounts = useMemo(() => {
    const findings: readonly AssessmentControlFinding[] = executionResult?.findings ?? [];
    return {
      fail: findings.filter((f) => f.resultStatus === 'fail').length,
      warning: findings.filter((f) => f.resultStatus === 'warning').length,
      pass: findings.filter((f) => f.resultStatus === 'pass').length,
      insufficient: findings.filter((f) => f.resultStatus === 'insufficient_evidence').length,
      collectionError: findings.filter((f) => f.resultStatus === 'collection_error').length,
      notApplicableOrAssessed: findings.filter(
        (f) => f.resultStatus === 'not_applicable' || f.resultStatus === 'not_assessed'
      ).length,
    };
  }, [executionResult]);

  return (
    <div
      data-testid="offline-network-assessment-panel"
      className="space-y-3 rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-3.5 dark:border-slate-800"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <FileJson className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            <span>Offline Network &amp; Firewall Configuration Bundle Assessment</span>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">
            Evaluates sanitized offline configuration exports normalized via{' '}
            <span className="font-mono">
              collectors/network/sovaeye-network-offline-normalizer.ps1
            </span>{' '}
            (<span className="font-mono">sovaeye.network_firewall.offline_bundle</span> v1.0.0, max
            512 KB). Performs zero live firewall/device connections; Remote REST/SSH and Agent
            execution remain strictly blocked (HTTP 501).
          </p>
        </div>
        <button
          type="button"
          onClick={handleLoadSyntheticSample}
          data-testid="load-network-reference-bundle-btn"
          className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-300"
        >
          Load Synthetic Sample Bundle (PAN-OS Perimeter Firewall)
        </button>
      </div>

      {isSyntheticSampleLoaded && (
        <div
          data-testid="network-synthetic-sample-notice"
          className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[11px] text-sky-900"
        >
          <strong>Synthetic Sample Bundle Loaded:</strong> Illustrative sanitized PAN-OS 11.1
          perimeter firewall snapshot (not collected from a live network appliance). To assess a
          real device, export its read-only running config, run{' '}
          <span className="font-mono">
            collectors/network/sovaeye-network-offline-normalizer.ps1
          </span>{' '}
          offline to scrub secrets, and upload the resulting{' '}
          <span className="font-mono">.json</span> bundle.
        </div>
      )}

      {!authToken && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2.5 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
            <span>
              Operator session required to validate Network &amp; Firewall bundles and execute
              assessments.
            </span>
          </div>
          <button
            type="button"
            onClick={onRequestAuth}
            data-testid="open-operator-auth-btn"
            className="rounded-md bg-slate-900 px-3 py-1 text-[11px] font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            Sign In as Operator
          </button>
        </div>
      )}

      {/* Bundle Upload / JSON Editor */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="network-bundle-json"
            className="text-[11px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400"
          >
            Network &amp; Firewall Evidence Bundle JSON ({filename})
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
          id="network-bundle-json"
          data-testid="network-bundle-textarea"
          rows={5}
          value={rawBundleText}
          onChange={(e) => {
            setRawBundleText(e.target.value);
            setIsSyntheticSampleLoaded(false);
            setValidationResult(null);
          }}
          placeholder="Paste sovaeye.network_firewall.offline_bundle v1.0.0 JSON or upload a sanitized .json bundle..."
          className="w-full rounded-md border border-slate-300 bg-white p-2.5 font-mono text-[11px] text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
        />
      </div>

      {/* Module-specific Configuration Parameters */}
      {Object.keys(module.configurationSchema || {}).length > 0 && (
        <div className="grid grid-cols-1 gap-2.5 rounded-md border border-slate-200 bg-white p-2.5 sm:grid-cols-2 dark:bg-[#111827] dark:border-slate-800">
          {Object.entries(module.configurationSchema || {}).map(([key, field]) => (
            <div key={key}>
              <label
                htmlFor={`network-setting-${key}`}
                className="block text-[11px] font-medium text-slate-700 dark:text-slate-300"
              >
                {field.label}
              </label>
              <input
                id={`network-setting-${key}`}
                type="number"
                min={field.min}
                max={field.max}
                value={
                  moduleSettings[key] ?? (typeof field.default === 'number' ? field.default : 0)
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
            </div>
          ))}
        </div>
      )}

      {/* Explicit Read-Only Authorization Fields */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div>
          <label
            htmlFor="network-offline-target-host"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Target Device / Firewall Scope
          </label>
          <input
            id="network-offline-target-host"
            type="text"
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="network-offline-auth-identity"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Authorizing Identity
          </label>
          <input
            id="network-offline-auth-identity"
            type="text"
            value={authorizingIdentity}
            onChange={(e) => setAuthorizingIdentity(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="network-offline-ticket-ref"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Ticket / Reference
          </label>
          <input
            id="network-offline-ticket-ref"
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
          Confirm explicit read-only offline assessment authorization for network device scope{' '}
          <span className="font-mono font-medium text-slate-900 dark:text-slate-100">{targetHost || '(required)'}</span>
          .
        </span>
      </label>

      {/* Action Buttons */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={validating || !rawBundleText.trim()}
          onClick={() => void handleValidateBundle()}
          data-testid="validate-network-bundle-btn"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-200"
        >
          <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{validating ? 'Validating...' : 'Validate Network Bundle'}</span>
        </button>

        <button
          type="button"
          disabled={executing || !rawBundleText.trim() || !targetHost.trim()}
          onClick={() => void handleExecuteAssessment()}
          data-testid="execute-network-module-btn"
          className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{executing ? 'Assessing...' : `Execute ${module.id}`}</span>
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
          data-testid="network-bundle-validation-summary"
          className={`rounded-md border px-3.5 py-2.5 text-xs ${
            validationResult.valid
              ? 'border-emerald-200 bg-emerald-50/70 text-emerald-950 dark:border-emerald-800/60' : 'border-red-200 bg-red-50 text-red-900 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-200'
          }`}
        >
          <div className="flex items-center gap-1.5 font-semibold">
            {validationResult.valid ? (
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5 text-red-700 dark:text-red-400" aria-hidden="true" />
            )}
            <span>{validationResult.message}</span>
          </div>
          {validationResult.valid && validationResult.device && (
            <div className="mt-1.5 grid grid-cols-1 gap-x-4 gap-y-1 text-[11px] text-slate-700 sm:grid-cols-2 dark:text-slate-300">
              <div>
                Device:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.device.hostname} ({validationResult.device.deviceRole})
                </strong>
              </div>
              <div>
                Vendor / OS:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.device.vendorDisplayName} ·{' '}
                  {validationResult.device.osVersion || 'unknown'}
                </strong>
              </div>
              <div>
                Schema:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.schemaId}@{validationResult.schemaVersion}
                </strong>
              </div>
              <div>
                Runtime Enforcement:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.scope?.runtimeEnforcementVerified
                    ? 'Telemetry Included'
                    : 'Config-Only (Unverified Runtime Packet Enforcement)'}
                </strong>
              </div>
              <div>
                Sections:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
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
          data-testid="network-module-execution-results"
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
                data-testid="detected-network-device"
                className="text-right font-mono text-[11px] text-slate-700 dark:text-slate-300"
              >
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {executionResult.platformMetadata.distribution}
                </div>
                <div className="text-slate-500 dark:text-slate-400">
                  {executionResult.platformMetadata.hostIdentifier} ·{' '}
                  {executionResult.platformMetadata.distributionVersion}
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
                      <span>Evidence: {finding.evidenceReferences.join(', ') || 'none'}</span>
                      <span>Source: {finding.evidenceSource}</span>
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
              data-testid="network-collection-errors-list"
              className="rounded-md border border-rose-200 bg-rose-50/70 p-3 text-xs"
            >
              <div className="flex items-center gap-1.5 font-semibold text-rose-900">
                <ShieldAlert className="h-3.5 w-3.5 text-rose-700" aria-hidden="true" />
                <span>
                  Collection &amp; Validation Errors ({executionResult.collectionErrors.length})
                </span>
              </div>
              <ul className="mt-1.5 space-y-1 text-[11px] text-rose-800">
                {executionResult.collectionErrors.map((err, idx) => (
                  <li key={`${err.code}-${idx}`}>
                    <span className="font-mono font-semibold">[{err.code}]</span> {err.message}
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
