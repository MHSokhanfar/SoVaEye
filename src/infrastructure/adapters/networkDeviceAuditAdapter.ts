import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import type {
  AdapterPartialError,
  ConnectionValidationResult,
  InfrastructureAdapter,
  InfrastructureAssessmentContext,
  InfrastructureEvidence,
  InfrastructureExecutionResult,
  ValidationStageResult,
  VerifiedPlatformIdentity,
} from '../types.ts';
import type { NormalizeInfrastructureFindingInput } from '../normalizer.ts';
import { createInfrastructureEvidence } from '../evidence.ts';
import { HttpsRestTransport } from '../transports/httpsRestTransport.ts';
import {
  SshReadOnlyTransport,
  SshTransportError,
  validateSshTransportConfig,
  type SshAllowlistedCommand,
  type SshSessionConnector,
} from '../transports/sshTransport.ts';
import {
  buildAdapterVerificationStatus,
  buildEvidenceLinkedFindings,
  buildHttpsBaseUrl,
  collectOfflineSnapshotEvidence,
  makeExecutionFailure,
  makeValidationFailure,
  makeValidationSuccess,
  safeParseJsonAny,
  validateOfflineSnapshotStage,
} from './adapterHelpers.ts';

export interface NetworkDeviceAuditAdapterOptions {
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  readonly sshConnector?: SshSessionConnector;
  readonly sshConnectHostOverride?: string;
}

export type SupportedNetworkVendor =
  | 'cisco_ios_xe'
  | 'juniper_junos'
  | 'fortinet_fortigate'
  | 'mikrotik_routeros';

export const SUPPORTED_NETWORK_VENDORS: readonly SupportedNetworkVendor[] = [
  'cisco_ios_xe',
  'juniper_junos',
  'fortinet_fortigate',
  'mikrotik_routeros',
];

const VENDOR_REST_ENDPOINTS: Readonly<
  Record<
    SupportedNetworkVendor,
    {
      readonly displayName: string;
      readonly identityPath: string;
      readonly extraHeaders?: Record<string, string>;
      readonly endpoints: readonly { key: string; path: string }[];
    }
  >
> = {
  cisco_ios_xe: {
    displayName: 'Cisco IOS-XE (RESTCONF)',
    identityPath: '/restconf/data/Cisco-IOS-XE-native:native/version',
    extraHeaders: { Accept: 'application/yang-data+json, application/json' },
    endpoints: [
      { key: 'version', path: '/restconf/data/Cisco-IOS-XE-native:native/version' },
      { key: 'interfaces', path: '/restconf/data/ietf-interfaces:interfaces' },
      { key: 'management', path: '/restconf/data/Cisco-IOS-XE-native:native/ip/http' },
      { key: 'logging', path: '/restconf/data/Cisco-IOS-XE-native:native/logging' },
      { key: 'ntp', path: '/restconf/data/Cisco-IOS-XE-native:native/ntp' },
    ],
  },
  juniper_junos: {
    displayName: 'Juniper Junos (REST API)',
    identityPath: '/rpc/get-software-information',
    extraHeaders: { Accept: 'application/json' },
    endpoints: [
      { key: 'version', path: '/rpc/get-software-information' },
      { key: 'interfaces', path: '/rpc/get-interface-information?terse=' },
      { key: 'services', path: '/rpc/get-configuration?filter=system/services' },
      { key: 'security', path: '/rpc/get-configuration?filter=security' },
    ],
  },
  fortinet_fortigate: {
    displayName: 'Fortinet FortiGate (FortiOS REST API)',
    identityPath: '/api/v2/monitor/system/status',
    endpoints: [
      { key: 'status', path: '/api/v2/monitor/system/status' },
      { key: 'interfaces', path: '/api/v2/cmdb/system/interface' },
      { key: 'firewall_policies', path: '/api/v2/cmdb/firewall/policy' },
      { key: 'admins', path: '/api/v2/cmdb/system/admin' },
      { key: 'syslog', path: '/api/v2/cmdb/log/syslogd/setting' },
    ],
  },
  mikrotik_routeros: {
    displayName: 'MikroTik RouterOS (REST API)',
    identityPath: '/rest/system/resource',
    endpoints: [
      { key: 'resource', path: '/rest/system/resource' },
      { key: 'interfaces', path: '/rest/interface' },
      { key: 'services', path: '/rest/ip/service' },
      { key: 'firewall_filter', path: '/rest/ip/firewall/filter' },
      { key: 'logging', path: '/rest/system/logging' },
    ],
  },
};

export const NETWORK_SSH_ALLOWLIST: Readonly<
  Record<Exclude<SupportedNetworkVendor, 'fortinet_fortigate'>, Readonly<Record<string, SshAllowlistedCommand>>>
> = {
  cisco_ios_xe: Object.freeze({
    version: { id: 'version', command: 'show version', description: 'Read IOS-XE version and model.', readOnly: true },
    interfaces: { id: 'interfaces', command: 'show ip interface brief', description: 'Read interface summary.', readOnly: true },
    services: { id: 'services', command: 'show ip http server status', description: 'Read HTTP/HTTPS mgmt status.', readOnly: true },
    ntp: { id: 'ntp', command: 'show ntp status', description: 'Read NTP sync posture.', readOnly: true },
    logging: { id: 'logging', command: 'show logging | include Trap|Log', description: 'Read syslog configuration summary.', readOnly: true },
  }),
  juniper_junos: Object.freeze({
    version: { id: 'version', command: 'show version', description: 'Read Junos software version.', readOnly: true },
    interfaces: { id: 'interfaces', command: 'show interfaces terse', description: 'Read interface table.', readOnly: true },
    services: { id: 'services', command: 'show configuration system services | display set', description: 'Read management plane services.', readOnly: true },
    syslog: { id: 'syslog', command: 'show configuration system syslog | display set', description: 'Read syslog settings.', readOnly: true },
  }),
  mikrotik_routeros: Object.freeze({
    version: { id: 'version', command: '/system resource print', description: 'Read RouterOS version and board.', readOnly: true },
    services: { id: 'services', command: '/ip service print without-paging', description: 'Read enabled management services.', readOnly: true },
    firewall: { id: 'firewall', command: '/ip firewall filter print without-paging', description: 'Read firewall filter rules.', readOnly: true },
    logging: { id: 'logging', command: '/system logging print without-paging', description: 'Read logging configuration.', readOnly: true },
  }),
};

function resolveVendor(profileVendor?: string, cfgVendor?: unknown): string {
  const raw = String(profileVendor ?? cfgVendor ?? '').trim().toLowerCase();
  return raw;
}

function isSupportedNetworkVendor(v: string): v is SupportedNetworkVendor {
  return (SUPPORTED_NETWORK_VENDORS as readonly string[]).includes(v);
}

function evaluateNetworkFindings(params: {
  readonly assetId: string;
  readonly targetHost: string;
  readonly vendor: string;
  readonly rawSignals: readonly { evidenceId: string; text: string }[];
}): NormalizeInfrastructureFindingInput[] {
  const findings: NormalizeInfrastructureFindingInput[] = [];
  let telnetRef: string | null = null;
  let permissiveRef: string | null = null;

  for (const sig of params.rawSignals) {
    if (
      !telnetRef &&
      (/"telnet"\s*,\s*"disabled"\s*:\s*(?:false|"false")/i.test(sig.text) ||
        /"allowaccess"\s*:\s*"[^"]*\btelnet\b/i.test(sig.text) ||
        /\bset system services telnet\b/i.test(sig.text) ||
        /\btransport input[^\n]*\btelnet\b/i.test(sig.text) ||
        /^\s*ip http server\b/im.test(sig.text) ||
        /\bhttp server status:\s*Enabled\b/i.test(sig.text))
    ) {
      telnetRef = sig.evidenceId;
    }
    if (
      !permissiveRef &&
      (/"srcaddr"[^}]*"all"[^}]*"dstaddr"[^}]*"all"[^}]*"action"\s*:\s*"accept"/i.test(sig.text) ||
        /"permissiveAnyAny"\s*:\s*true/i.test(sig.text))
    ) {
      permissiveRef = sig.evidenceId;
    }
  }

  if (telnetRef) {
    findings.push({
      assetId: params.assetId,
      platform: 'network_devices',
      adapterId: 'network_device_audit',
      ruleId: 'NET-BASE-PLAINTEXT-MGMT',
      title: `Plaintext management service (Telnet/HTTP) enabled on ${params.vendor}`,
      category: 'Management Plane Security',
      severity: 'High',
      confidence: 'High',
      status: 'Confirmed',
      description:
        'Read-only device configuration inspection detected plaintext management access (Telnet or unencrypted HTTP) enabled.',
      evidenceReferences: [telnetRef],
      remediationGuidance:
        'Disable Telnet and plaintext HTTP management services and restrict administration to SSHv2 and TLS-verified HTTPS on dedicated management interfaces.',
      complianceReferences: ['CIS Network Device Benchmarks'],
      affectedTarget: params.targetHost,
      cweIds: ['CWE-319'],
    });
  }

  if (permissiveRef) {
    findings.push({
      assetId: params.assetId,
      platform: 'network_devices',
      adapterId: 'network_device_audit',
      ruleId: 'NET-BASE-PERMISSIVE-POLICY',
      title: 'Overly permissive any-to-any firewall policy detected',
      category: 'Firewall Policy Hygiene',
      severity: 'High',
      confidence: 'High',
      status: 'Confirmed',
      description:
        'Read-only firewall policy inspection detected an allow/accept rule permitting all sources to all destinations.',
      evidenceReferences: [permissiveRef],
      remediationGuidance:
        'Replace broad any-to-any accept rules with least-privilege source, destination, service, and logging constraints.',
      complianceReferences: ['NIST SP 800-41'],
      affectedTarget: params.targetHost,
      cweIds: ['CWE-284'],
    });
  }

  return findings;
}

export function createNetworkDeviceAuditAdapter(
  options: NetworkDeviceAuditAdapterOptions = {}
): InfrastructureAdapter {
  const id = 'network_device_audit';

  return {
    id,
    displayName: 'Network & Firewall Device Adapter',
    description:
      'Read-only network appliance collector supporting Cisco IOS-XE (RESTCONF/SSH), Juniper Junos (REST/SSH), Fortinet FortiGate (FortiOS REST API), and MikroTik RouterOS (REST/SSH), plus offline config snapshots.',
    version: '1.0.0',
    platformFamily: 'network_devices',
    supportedProducts: [
      'Cisco IOS-XE (RESTCONF HTTPS & Host-Key Pinned SSH)',
      'Juniper Junos (REST API HTTPS & Host-Key Pinned SSH)',
      'Fortinet FortiGate (FortiOS REST API HTTPS)',
      'MikroTik RouterOS v7+ (REST API HTTPS & Host-Key Pinned SSH)',
    ],
    supportedVendors: [...SUPPORTED_NETWORK_VENDORS],
    supportedProtocols: [
      'Cisco RESTCONF (HTTPS)',
      'Juniper Junos REST (HTTPS)',
      'FortiOS REST API (HTTPS)',
      'RouterOS REST API (HTTPS)',
      'SSH-2 Allowlisted Show Commands (Host-Key Pinned)',
      'Offline Snapshot',
    ],
    supportedConnectionMethods: ['https_rest', 'ssh', 'offline_snapshot'],
    requiredPermissions: [
      'Read-only device monitoring/auditor role (privilege level 1 / read-only API admin)',
      'Valid TLS certificate for REST/RESTCONF or enrolled SHA-256 host key for SSH',
      'Zero configuration commit, reload, or interface modification privileges',
    ],
    capabilities: [
      {
        id: 'net_validate',
        name: 'Vendor-Aware Network Device Validation',
        description:
          'Validates vendor support, TLS or SSH host-key trust, authentication, and device identity/firmware.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['https_rest', 'ssh', 'offline_snapshot'],
      },
      {
        id: 'net_collect_readonly',
        name: 'Read-Only Network Posture Collection',
        description:
          'Collects device version, interfaces, management plane services, firewall policies, NTP, and syslog posture via vendor-specific allowlisted paths/commands.',
        operation: 'collect_readonly_config',
        readOnly: true,
        supportedMethods: ['https_rest', 'ssh', 'offline_snapshot'],
      },
    ],
    configurationSchema: {
      vendor: {
        type: 'enum',
        label: 'Network Device Vendor',
        description: 'Explicit supported vendor connector; unsupported vendors return unsupported.',
        enum: [...SUPPORTED_NETWORK_VENDORS],
        default: 'fortinet_fortigate',
      },
    },
    requiredCredentialCategories: [
      'api_token',
      'api_key',
      'ssh_private_key',
      'ssh_password',
      'windows_username_password',
      'none',
    ],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Supports exactly four vendor connectors: cisco_ios_xe, juniper_junos, fortinet_fortigate, mikrotik_routeros. Other vendors are explicitly reported as unsupported.',
      'Fortinet FortiGate live collection uses FortiOS REST API over HTTPS (SSH CLI is not used for FortiGate).',
      'SSH mode executes only fixed read-only show/print commands; configuration mode is never entered.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'loopback_verified',
      supportedVendorVersions: [
        'Cisco IOS-XE 17.x RESTCONF/SSH (target; live unverified)',
        'Juniper Junos 21.x–23.x REST/SSH (target; live unverified)',
        'Fortinet FortiOS 7.0–7.4 REST API (target; live unverified)',
        'MikroTik RouterOS 7.x REST/SSH (target; live unverified)',
      ],
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const stages: ValidationStageResult[] = [];

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return validateOfflineSnapshotStage(id, context, stages, 'Network Security Appliance');
      }

      const vendor = resolveVendor(context.profile.vendor, context.profile.adapterConfig?.vendor);
      if (!vendor || !isSupportedNetworkVendor(vendor)) {
        const msg = vendor
          ? `Vendor '${vendor}' is not supported by network_device_audit. Supported vendors: ${SUPPORTED_NETWORK_VENDORS.join(', ')}.`
          : `Explicit vendor selection is required. Supported vendors: ${SUPPORTED_NETWORK_VENDORS.join(', ')}.`;
        stages.push({ stage: 'configuration', status: 'failed', code: 'UNSUPPORTED_VENDOR', message: msg });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_VENDOR',
          message: msg,
          executionStatus: 'unsupported',
          stages,
        });
      }

      if (context.profile.connectionMethod === 'ssh') {
        if (vendor === 'fortinet_fortigate') {
          const msg = "Vendor 'fortinet_fortigate' supports FortiOS HTTPS REST API ('https_rest') or 'offline_snapshot', not SSH.";
          stages.push({ stage: 'configuration', status: 'failed', code: 'UNSUPPORTED_TRANSPORT', message: msg });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'configuration',
            code: 'UNSUPPORTED_TRANSPORT',
            message: msg,
            executionStatus: 'unsupported',
            stages,
          });
        }

        const cred = context.credentialSecret;
        const sshCfg = {
          host: context.profile.targetHost,
          port: context.profile.port ?? 22,
          username: cred?.username ?? '',
          authMethod: (cred?.category === 'ssh_password' ? 'ssh_password' : 'ssh_private_key') as
            | 'ssh_private_key'
            | 'ssh_password',
          hostKey: context.profile.sshHostKeyRef!,
          connectTimeoutMs: context.profile.connectionTimeoutMs,
          commandTimeoutMs: Math.min(30_000, context.profile.connectionTimeoutMs * 2),
          strictHostKeyChecking: true as const,
          allowUnknownHostKeys: false as const,
          allowedDomains: [context.profile.authorizationScope],
        };
        const cfgCheck = validateSshTransportConfig(sshCfg);
        if (!cfgCheck.valid) {
          stages.push({
            stage: 'configuration',
            status: 'failed',
            code: 'INVALID_SSH_CONFIG',
            message: cfgCheck.errors.join(' '),
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'configuration',
            code: 'INVALID_SSH_CONFIG',
            message: cfgCheck.errors.join(' '),
            executionStatus: 'connection_failed',
            stages,
          });
        }
        stages.push({
          stage: 'configuration',
          status: 'passed',
          code: 'CONFIG_VALID',
          message: `Configured ${vendor} SSH connector with strict SHA-256 host-key pinning.`,
        });
        if (!cred || (cred.category !== 'ssh_private_key' && cred.category !== 'ssh_password')) {
          stages.push({
            stage: 'credential',
            status: 'failed',
            code: 'CREDENTIAL_REQUIRED',
            message: 'Network SSH mode requires an ssh_private_key or ssh_password credential.',
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'credential',
            code: 'CREDENTIAL_REQUIRED',
            message: 'SSH credential reference is required.',
            executionStatus: 'configuration_valid',
            stages,
          });
        }
        stages.push({
          stage: 'credential',
          status: 'passed',
          code: 'CREDENTIAL_RESOLVED',
          message: `Resolved SSH credential (${cred.category}) in server memory.`,
        });

        const ssh = new SshReadOnlyTransport({
          config: sshCfg,
          credential: cred,
          signal: context.signal,
          dnsResolver: options.dnsResolver,
          connector: options.sshConnector,
          connectHostOverride: options.sshConnectHostOverride,
        });
        try {
          const info = await ssh.connect();
          stages.push({
            stage: 'reachability',
            status: 'passed',
            code: 'SSH_HOST_KEY_VERIFIED',
            message: `SSH connected and verified pinned host key (${info.verifiedHostKeyFingerprint}).`,
            latencyMs: info.latencyMs,
          });
          stages.push({
            stage: 'authentication',
            status: 'passed',
            code: 'AUTHENTICATION_VERIFIED',
            message: 'Network device SSH authentication succeeded.',
          });
          const allowlist = NETWORK_SSH_ALLOWLIST[vendor];
          const ver = await ssh.executeAllowlistedCommand('version', allowlist);
          const firstLine = ver.stdout.trim().split(/\r?\n/)[0]?.slice(0, 100);
          const identity: VerifiedPlatformIdentity = {
            platformFamily: 'network_devices',
            product: VENDOR_REST_ENDPOINTS[vendor].displayName,
            ...(firstLine ? { version: firstLine } : {}),
            evidenceSource: `${vendor}_ssh_version`,
          };
          stages.push({
            stage: 'platform_identification',
            status: 'passed',
            code: 'PLATFORM_IDENTIFIED',
            message: `Identified ${identity.product}.`,
          });
          stages.push({
            stage: 'permissions',
            status: 'passed',
            code: 'READ_ONLY_ACCESS_CONFIRMED',
            message: 'Allowlisted read-only SSH command succeeded.',
          });
          return makeValidationSuccess({
            adapterId: id,
            profileId: context.profile.id,
            code: 'CONNECTION_VALIDATED',
            message: `Network device (${vendor}) validated over host-key-pinned SSH.`,
            executionStatus: 'authentication_successful',
            stages,
            latencyMs: info.latencyMs,
            platformIdentity: identity,
          });
        } catch (err) {
          const sErr = err instanceof SshTransportError ? err : null;
          const stage = sErr?.stage ?? 'reachability';
          const code = sErr?.code ?? 'CONNECTION_FAILED';
          const message = sErr?.message ?? 'Network SSH validation failed.';
          stages.push({ stage, status: 'failed', code, message });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: stage,
            code,
            message,
            executionStatus: 'connection_failed',
            stages,
          });
        } finally {
          await ssh.close();
        }
      }

      // HTTPS REST vendor validation
      if (context.profile.connectionMethod !== 'https_rest') {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'UNSUPPORTED_TRANSPORT',
          message: `Transport '${context.profile.connectionMethod}' is unsupported for network_device_audit.`,
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: `Unsupported transport '${context.profile.connectionMethod}'.`,
          executionStatus: 'unsupported',
          stages,
        });
      }

      const vendorSpec = VENDOR_REST_ENDPOINTS[vendor];
      stages.push({
        stage: 'configuration',
        status: 'passed',
        code: 'CONFIG_VALID',
        message: `Configured ${vendorSpec.displayName} over verified HTTPS.`,
      });

      const cred = context.credentialSecret;
      if (!cred || cred.category === 'none') {
        stages.push({
          stage: 'credential',
          status: 'failed',
          code: 'CREDENTIAL_REQUIRED',
          message: `${vendorSpec.displayName} requires a server-side credential reference.`,
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'credential',
          code: 'CREDENTIAL_REQUIRED',
          message: 'Device API credential reference is required.',
          executionStatus: 'configuration_valid',
          stages,
        });
      }
      stages.push({
        stage: 'credential',
        status: 'passed',
        code: 'CREDENTIAL_RESOLVED',
        message: `Resolved ${cred.category} credential in server memory.`,
      });

      const transport = new HttpsRestTransport({
        baseUrl: buildHttpsBaseUrl(context.profile.targetHost, context.profile.port),
        allowedDomains: [context.profile.authorizationScope],
        timeoutMs: context.profile.connectionTimeoutMs,
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });

      try {
        const res = await transport.getReadOnly(vendorSpec.identityPath, {
          extraHeaders: vendorSpec.extraHeaders,
        });
        const status = res.response.statusCode;
        stages.push({
          stage: 'reachability',
          status: 'passed',
          code: 'REACHABLE_PINNED_HTTPS',
          message: `Reached ${vendorSpec.identityPath} over IP-pinned HTTPS (HTTP ${status}).`,
          latencyMs: res.latencyMs,
        });

        if (status === 401) {
          stages.push({
            stage: 'authentication',
            status: 'failed',
            code: 'AUTHENTICATION_FAILED',
            message: `${vendorSpec.displayName} rejected authentication (HTTP 401).`,
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'authentication',
            code: 'AUTHENTICATION_FAILED',
            message: 'Device management API rejected authentication (HTTP 401).',
            executionStatus: 'connection_failed',
            stages,
            latencyMs: res.latencyMs,
          });
        }
        if (status === 403) {
          stages.push({
            stage: 'authentication',
            status: 'passed',
            code: 'AUTHENTICATED_ACCESS_DENIED',
            message: 'Credentials accepted, but device denied read access (HTTP 403).',
          });
          stages.push({
            stage: 'permissions',
            status: 'failed',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: 'Device account lacks read-only API monitoring permissions (HTTP 403).',
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: 'Insufficient read-only device API permissions (HTTP 403).',
            executionStatus: 'insufficient_evidence',
            stages,
            latencyMs: res.latencyMs,
          });
        }
        if (status < 200 || status >= 300) {
          stages.push({
            stage: 'permissions',
            status: 'failed',
            code: 'UNEXPECTED_HTTP_STATUS',
            message: `Device API returned HTTP ${status}.`,
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'UNEXPECTED_HTTP_STATUS',
            message: `Device API returned unexpected HTTP ${status}.`,
            executionStatus: 'connection_failed',
            stages,
            latencyMs: res.latencyMs,
          });
        }

        const parsed = safeParseJsonAny(res.response.body) as Record<string, unknown> | null;
        if (!parsed) {
          stages.push({
            stage: 'platform_identification',
            status: 'failed',
            code: 'MALFORMED_RESPONSE',
            message: 'Device API returned malformed JSON for identity query.',
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'platform_identification',
            code: 'MALFORMED_RESPONSE',
            message: 'Device API returned malformed JSON.',
            executionStatus: 'connection_failed',
            stages,
            latencyMs: res.latencyMs,
          });
        }

        const ver =
          typeof parsed.version === 'string'
            ? parsed.version
            : typeof (parsed.results as Record<string, unknown> | undefined)?.version === 'string'
              ? String((parsed.results as Record<string, unknown>).version)
              : undefined;
        const identity: VerifiedPlatformIdentity = {
          platformFamily: 'network_devices',
          product: vendorSpec.displayName,
          ...(ver ? { version: ver.slice(0, 64) } : {}),
          evidenceSource: `${vendor}_rest_api`,
        };

        stages.push({
          stage: 'authentication',
          status: 'passed',
          code: 'AUTHENTICATION_VERIFIED',
          message: 'Device management API authenticated successfully.',
        });
        stages.push({
          stage: 'platform_identification',
          status: 'passed',
          code: 'PLATFORM_IDENTIFIED',
          message: `Identified '${identity.product}'${identity.version ? ` (${identity.version})` : ''}.`,
        });
        stages.push({
          stage: 'permissions',
          status: 'passed',
          code: 'READ_ONLY_ACCESS_CONFIRMED',
          message: 'Read-only device API access verified.',
        });

        return makeValidationSuccess({
          adapterId: id,
          profileId: context.profile.id,
          code: 'CONNECTION_VALIDATED',
          message: `${vendorSpec.displayName} validated over IP-pinned HTTPS.`,
          executionStatus: 'authentication_successful',
          stages,
          latencyMs: res.latencyMs,
          platformIdentity: identity,
        });
      } catch (err) {
        const code = err instanceof SafeNetworkError ? err.code : 'CONNECTION_FAILED';
        const message =
          err instanceof SafeNetworkError
            ? err.publicMessage
            : 'Unable to connect to network device API.';
        stages.push({ stage: 'reachability', status: 'failed', code, message });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'reachability',
          code,
          message,
          executionStatus: 'connection_failed',
          stages,
        });
      }
    },

    async collectEvidence(
      context: InfrastructureAssessmentContext
    ): Promise<InfrastructureExecutionResult> {
      const startedAt = new Date().toISOString();

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return collectOfflineSnapshotEvidence(id, context, startedAt, (data, evId) =>
          evaluateNetworkFindings({
            assetId: context.asset.id,
            targetHost: context.profile.targetHost,
            vendor: resolveVendor(context.profile.vendor, data.vendor) || 'offline_device',
            rawSignals: [{ evidenceId: evId, text: JSON.stringify(data) }],
          })
        );
      }

      const vendor = resolveVendor(context.profile.vendor, context.profile.adapterConfig?.vendor);
      if (!vendor || !isSupportedNetworkVendor(vendor)) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'unsupported',
          errorCode: 'UNSUPPORTED_VENDOR',
          errorMessage: `Unsupported or missing network device vendor '${vendor || '(none)'}'. Supported: ${SUPPORTED_NETWORK_VENDORS.join(', ')}.`,
        });
      }

      const cred = context.credentialSecret;
      if (!cred || cred.category === 'none') {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'configuration_valid',
          errorCode: 'CREDENTIAL_REQUIRED',
          errorMessage: 'Network device read-only collection requires a credential reference.',
        });
      }

      const knownSecrets = cred.secretValue ? [cred.secretValue] : [];
      const evidence: InfrastructureEvidence[] = [];
      const partialErrors: AdapterPartialError[] = [];
      const rawSignals: Array<{ evidenceId: string; text: string }> = [];
      let identity: VerifiedPlatformIdentity | null = null;

      if (context.profile.connectionMethod === 'ssh') {
        if (vendor === 'fortinet_fortigate') {
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'unsupported',
            errorCode: 'UNSUPPORTED_TRANSPORT',
            errorMessage: "Fortinet FortiGate requires 'https_rest' or 'offline_snapshot'.",
          });
        }
        const allowlist = NETWORK_SSH_ALLOWLIST[vendor];
        const ssh = new SshReadOnlyTransport({
          config: {
            host: context.profile.targetHost,
            port: context.profile.port ?? 22,
            username: cred.username ?? '',
            authMethod: cred.category === 'ssh_password' ? 'ssh_password' : 'ssh_private_key',
            hostKey: context.profile.sshHostKeyRef!,
            connectTimeoutMs: context.profile.connectionTimeoutMs,
            commandTimeoutMs: Math.min(30_000, context.profile.connectionTimeoutMs * 2),
            strictHostKeyChecking: true,
            allowUnknownHostKeys: false,
            allowedDomains: [context.profile.authorizationScope],
          },
          credential: cred,
          signal: context.signal,
          dnsResolver: options.dnsResolver,
          connector: options.sshConnector,
          connectHostOverride: options.sshConnectHostOverride,
        });
        try {
          await ssh.connect();
          for (const cmdId of Object.keys(allowlist)) {
            const res = await ssh.executeAllowlistedCommand(cmdId, allowlist);
            if (cmdId === 'version') {
              identity = {
                platformFamily: 'network_devices',
                product: VENDOR_REST_ENDPOINTS[vendor].displayName,
                version: res.stdout.trim().split(/\r?\n/)[0]?.slice(0, 64),
                evidenceSource: `${vendor}_ssh_version`,
              };
            }
            const ev = createInfrastructureEvidence({
              assetId: context.asset.id,
              adapterId: id,
              collectionMethod: 'ssh',
              sourceType: 'config_document',
              evidenceType: `network_${vendor}_${cmdId}`,
              content: { vendor, commandId: cmdId, stdout: res.stdout, exitCode: res.exitCode },
              sourceMetadata: { vendor, commandId: cmdId, latencyMs: res.latencyMs },
              knownSecretsToScrub: knownSecrets,
            });
            evidence.push(ev);
            rawSignals.push({ evidenceId: ev.evidenceId, text: res.stdout });
          }
        } catch (err) {
          const sErr = err instanceof SshTransportError ? err : null;
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'connection_failed',
            errorCode: sErr?.code ?? 'CONNECTION_FAILED',
            errorMessage: sErr?.message ?? 'Network device SSH collection failed.',
          });
        } finally {
          await ssh.close();
        }
      } else {
        const vendorSpec = VENDOR_REST_ENDPOINTS[vendor];
        const transport = new HttpsRestTransport({
          baseUrl: buildHttpsBaseUrl(context.profile.targetHost, context.profile.port),
          allowedDomains: [context.profile.authorizationScope],
          timeoutMs: context.profile.connectionTimeoutMs,
          credential: cred,
          signal: context.signal,
          dnsResolver: options.dnsResolver,
          transport: options.transport,
        });

        for (const ep of vendorSpec.endpoints) {
          if (context.signal.aborted) {
            return makeExecutionFailure({
              adapterId: id,
              assetId: context.asset.id,
              startedAt,
              executionStatus: 'connection_failed',
              errorCode: 'ABORTED',
              errorMessage: 'Network device REST collection was cancelled.',
            });
          }
          try {
            const res = await transport.getReadOnly(ep.path, { extraHeaders: vendorSpec.extraHeaders });
            if (res.response.statusCode === 401) {
              return makeExecutionFailure({
                adapterId: id,
                assetId: context.asset.id,
                startedAt,
                executionStatus: 'connection_failed',
                errorCode: 'AUTHENTICATION_FAILED',
                errorMessage: `${vendorSpec.displayName} rejected authentication (HTTP 401).`,
              });
            }
            if (res.response.statusCode === 403) {
              partialErrors.push({
                code: 'INSUFFICIENT_PERMISSIONS',
                resource: ep.path,
                message: `Read-only access to ${ep.path} denied (HTTP 403).`,
                httpStatus: 403,
              });
              continue;
            }
            if (res.response.statusCode < 200 || res.response.statusCode >= 300) {
              partialErrors.push({
                code: 'HTTP_ERROR',
                resource: ep.path,
                message: `Endpoint ${ep.path} returned HTTP ${res.response.statusCode}.`,
                httpStatus: res.response.statusCode,
              });
              continue;
            }
            const parsed = safeParseJsonAny(res.response.body);
            if (parsed === null) {
              partialErrors.push({
                code: 'MALFORMED_RESPONSE',
                resource: ep.path,
                message: `Endpoint ${ep.path} returned malformed JSON.`,
              });
              continue;
            }
            if (!identity && typeof parsed === 'object') {
              const pObj = parsed as Record<string, unknown>;
              const ver =
                typeof pObj.version === 'string'
                  ? pObj.version
                  : typeof (pObj.results as Record<string, unknown> | undefined)?.version === 'string'
                    ? String((pObj.results as Record<string, unknown>).version)
                    : undefined;
              identity = {
                platformFamily: 'network_devices',
                product: vendorSpec.displayName,
                ...(ver ? { version: ver.slice(0, 64) } : {}),
                evidenceSource: `${vendor}_rest_api`,
              };
            }
            const ev = createInfrastructureEvidence({
              assetId: context.asset.id,
              adapterId: id,
              collectionMethod: 'https_rest',
              sourceType: 'api_response',
              evidenceType: `network_${vendor}_${ep.key}`,
              content: { vendor, resource: ep.key, data: parsed },
              sourceMetadata: { vendor, endpoint: ep.path, latencyMs: res.latencyMs },
              knownSecretsToScrub: knownSecrets,
            });
            evidence.push(ev);
            rawSignals.push({ evidenceId: ev.evidenceId, text: res.response.body });
          } catch (err) {
            if (err instanceof SafeNetworkError && (err.code === 'ABORTED' || err.code === 'REQUEST_TIMEOUT')) {
              return makeExecutionFailure({
                adapterId: id,
                assetId: context.asset.id,
                startedAt,
                executionStatus: 'connection_failed',
                errorCode: err.code,
                errorMessage: err.publicMessage,
                partialErrors,
              });
            }
            partialErrors.push({
              code: err instanceof SafeNetworkError ? err.code : 'CONNECTION_FAILED',
              resource: ep.path,
              message: err instanceof SafeNetworkError ? err.publicMessage : `Failed querying ${ep.path}.`,
            });
          }
        }
      }

      if (evidence.length === 0) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'insufficient_evidence',
          errorCode: partialErrors[0]?.code ?? 'INSUFFICIENT_EVIDENCE',
          errorMessage: 'No read-only network device evidence could be collected.',
          partialErrors,
        });
      }

      const findingInputs = evaluateNetworkFindings({
        assetId: context.asset.id,
        targetHost: context.profile.targetHost,
        vendor,
        rawSignals,
      });
      const { findings, soVaEyeFindings } = buildEvidenceLinkedFindings(findingInputs, evidence);

      return {
        adapterId: id,
        assetId: context.asset.id,
        status: 'completed',
        executionStatus: partialErrors.length > 0 ? 'insufficient_evidence' : 'collection_successful',
        evidence,
        findings,
        soVaEyeFindings,
        platformIdentity: identity,
        ...(partialErrors.length > 0 ? { partialErrors } : {}),
        startedAt,
        completedAt: new Date().toISOString(),
      };
    },
  };
}
