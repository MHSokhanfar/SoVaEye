import { EventEmitter } from 'node:events';
import type tls from 'node:tls';
import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type PinnedTransportResponse,
} from '../../network/safeHttpClient.ts';
import type { OfflineSnapshotInput } from '../types.ts';
import {
  SshTransportError,
  type SshSessionConnector,
} from '../transports/sshTransport.ts';
import {
  decodeLdapMessage,
  type LdapsTlsSocketFactory,
} from '../transports/ldapsTransport.ts';
import type {
  SimulationFaultType,
  SimulationTargetSpec,
} from './types.ts';

export const SIMULATED_SSH_HOST_KEY_FP =
  'SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU';

/**
 * Strictly offline deterministic DNS resolver returning RFC 5737 TEST-NET-2/3
 * public-format addresses so `safeHttpClient.ts` IP validation runs without ever
 * issuing a real OS DNS query or outbound network packet.
 */
export function createSimulationDnsResolver(
  faultType: SimulationFaultType,
  targetIndex = 0
): DnsResolverAdapter {
  const octet = 10 + (targetIndex % 200);
  // Strictly offline synthetic address (never contacted over a real socket; all transports are in-process simulators)
  const ip = `93.184.216.${octet}`;
  return {
    resolve4: async () => {
      if (faultType === 'dns_failure') {
        const err = new Error('Simulated offline DNS lookup failed (ENOTFOUND).') as NodeJS.ErrnoException;
        err.code = 'ENOTFOUND';
        throw err;
      }
      return [ip];
    },
    resolve6: async () => [],
  };
}

function makeHttpResponse(
  statusCode: number,
  body: string,
  headers: Record<string, string> = { 'content-type': 'application/json' },
  connectedAddress = '93.184.216.10'
): PinnedTransportResponse {
  return {
    statusCode,
    headers,
    setCookieHeaders: [],
    body,
    truncated: false,
    connectedAddress,
  };
}

// ============================================================================
// 1. HTTPS / REST / WINRM / VMWARE / K8S / CLOUD / STORAGE / ENTRA / SIEM
// ============================================================================

export function createSimulatedHttpTransport(params: {
  readonly target: SimulationTargetSpec;
  readonly faultType: SimulationFaultType;
  readonly syntheticSecret: string;
  readonly connectedAddress?: string;
  readonly onSessionCleanup?: () => void;
}): PinnedTransportAdapter {
  const { target, faultType, syntheticSecret } = params;
  const connectedAddress = params.connectedAddress ?? '198.51.100.10';
  let requestCounter = 0;
  let lastWinRmCmd = '';
  const hardened = target.postureMode === 'hardened_mature';

  return {
    request: async (req: PinnedTransportRequestOptions): Promise<PinnedTransportResponse> => {
      requestCounter += 1;

      if (req.signal?.aborted) {
        throw new SafeNetworkError('ABORTED', 499, 'Simulated HTTP request was aborted.');
      }

      // Deterministic network/TLS/timeout faults
      if (faultType === 'untrusted_tls_certificate') {
        throw new SafeNetworkError(
          'CONNECTION_FAILED',
          502,
          'TLS certificate verification failed (simulated DEPTH_ZERO_SELF_SIGNED_CERT).'
        );
      }
      if (faultType === 'network_unreachable') {
        throw new SafeNetworkError(
          'CONNECTION_FAILED',
          502,
          'Simulated target host unreachable (EHOSTUNREACH).'
        );
      }
      if (faultType === 'connection_timeout') {
        throw new SafeNetworkError(
          'REQUEST_TIMEOUT',
          504,
          'Simulated HTTPS connection timed out.'
        );
      }

      // Always allow cleanup DELETE calls so finally-block cleanup is verified
      const href = req.url.toString();
      const bodyStr = req.body ?? '';
      const isWinRmDelete =
        target.connectionMethod === 'winrm' && bodyStr.includes('/transfer/Delete');
      const isVsphereDelete =
        target.adapterId === 'vmware_esxi_vcenter' &&
        req.method === 'DELETE' &&
        href.endsWith('/api/session');

      if (isWinRmDelete) {
        params.onSessionCleanup?.();
        return makeHttpResponse(
          200,
          '<s:Envelope><s:Body/></s:Envelope>',
          { 'content-type': 'application/soap+xml' },
          connectedAddress
        );
      }
      if (isVsphereDelete) {
        params.onSessionCleanup?.();
        return makeHttpResponse(204, '', {}, connectedAddress);
      }

      // Auth & HTTP error fault injections
      if (faultType === 'invalid_credentials' || faultType === 'http_401') {
        return makeHttpResponse(
          401,
          JSON.stringify({ error: 'Unauthorized (simulated)', detail: 'Invalid synthetic credentials.' }),
          { 'content-type': 'application/json' },
          connectedAddress
        );
      }
      if (faultType === 'session_expiration' && requestCounter >= 2) {
        return makeHttpResponse(
          401,
          JSON.stringify({ error: 'Session expired mid-collection (simulated).' }),
          { 'content-type': 'application/json' },
          connectedAddress
        );
      }
      if (faultType === 'insufficient_permissions' || faultType === 'http_403') {
        return makeHttpResponse(
          403,
          JSON.stringify({ error: 'Forbidden (simulated)', code: 'AccessDenied' }),
          { 'content-type': 'application/json' },
          connectedAddress
        );
      }
      if (faultType === 'http_429') {
        return makeHttpResponse(
          429,
          JSON.stringify({ error: 'Too Many Requests (simulated)' }),
          { 'content-type': 'application/json', 'retry-after': '30' },
          connectedAddress
        );
      }
      if (faultType === 'http_500') {
        return makeHttpResponse(
          500,
          JSON.stringify({ error: 'Internal Server Error (simulated)' }),
          { 'content-type': 'application/json' },
          connectedAddress
        );
      }
      if (faultType === 'malformed_json' && target.connectionMethod === 'https_rest') {
        return makeHttpResponse(
          200,
          '{malformed-simulated-json:::[',
          { 'content-type': 'application/json' },
          connectedAddress
        );
      }
      if (faultType === 'malformed_xml' && target.connectionMethod === 'winrm') {
        return makeHttpResponse(
          200,
          '<broken-non-soap-xml><unclosed>',
          { 'content-type': 'application/soap+xml' },
          connectedAddress
        );
      }
      if (faultType === 'partial_evidence' && requestCounter >= 3) {
        return makeHttpResponse(
          403,
          JSON.stringify({ error: 'Partial secondary endpoint permission denied (simulated).' }),
          { 'content-type': 'application/json' },
          connectedAddress
        );
      }
      if (faultType === 'incomplete_pagination' && href.includes('page=2')) {
        return makeHttpResponse(
          503,
          JSON.stringify({ error: 'Pagination continuation unavailable (simulated).' }),
          { 'content-type': 'application/json' },
          connectedAddress
        );
      }

      // --- WinRM SOAP WS-Man simulator ---
      if (target.connectionMethod === 'winrm') {
        if (bodyStr.includes('wsmid:Identify')) {
          return makeHttpResponse(
            200,
            `<s:Envelope><s:Body><wsmid:IdentifyResponse><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor><wsmid:ProductVersion>OS: 10.0.20348 SP: 0.0 Stack: 3.0</wsmid:ProductVersion><wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion></wsmid:IdentifyResponse></s:Body></s:Envelope>`,
            { 'content-type': 'application/soap+xml' },
            connectedAddress
          );
        }
        if (bodyStr.includes('/transfer/Create')) {
          return makeHttpResponse(
            200,
            `<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SIM-SHELL-${target.targetId}</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`,
            { 'content-type': 'application/soap+xml' },
            connectedAddress
          );
        }
        if (bodyStr.includes('/shell/Command')) {
          const b64Match =
            bodyStr.match(/-EncodedCommand<\/rsp:Arguments><rsp:Arguments>([A-Za-z0-9+/=]+)/) ??
            bodyStr.match(/-EncodedCommand\s+([A-Za-z0-9+/=]+)/);
          if (b64Match) {
            lastWinRmCmd = Buffer.from(b64Match[1], 'base64').toString('utf16le');
          }
          return makeHttpResponse(
            200,
            `<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>SIM-CMD-${requestCounter}</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`,
            { 'content-type': 'application/soap+xml' },
            connectedAddress
          );
        }
        if (bodyStr.includes('/shell/Receive')) {
          const winOutputs: Record<string, string> =
            faultType === 'empty_inventory'
              ? {
                  Win32_OperatingSystem: JSON.stringify({
                    Caption: target.productLabel,
                    Version: '10.0.20348',
                    CSName: target.targetId,
                  }),
                  'Get-SmbServerConfiguration': JSON.stringify({}),
                  'Get-NetFirewallProfile': JSON.stringify([]),
                  'WSMan:\\localhost\\Service': JSON.stringify([]),
                  'Get-MpComputerStatus': JSON.stringify({}),
                  'Get-Service': JSON.stringify([]),
                  'Get-LocalGroupMember': JSON.stringify([]),
                }
              : hardened
                ? {
                    Win32_OperatingSystem: JSON.stringify({
                      Caption: target.productLabel,
                      Version: '10.0.20348',
                      BuildNumber: '20348',
                      CSName: target.targetId,
                    }),
                    'Get-SmbServerConfiguration': JSON.stringify({
                      EnableSMB1Protocol: false,
                      RequireSecuritySignature: true,
                      EncryptData: true,
                    }),
                    'Get-NetFirewallProfile': JSON.stringify([
                      { Name: 'Domain', Enabled: true },
                      { Name: 'Private', Enabled: true },
                      { Name: 'Public', Enabled: true },
                    ]),
                    'WSMan:\\localhost\\Service': JSON.stringify([
                      { Name: 'AllowUnencrypted', Value: 'false' },
                      { Name: 'Basic', Value: 'false' },
                    ]),
                    'Get-MpComputerStatus': JSON.stringify({
                      RealTimeProtectionEnabled: true,
                      AntivirusEnabled: true,
                    }),
                    'Get-Service': JSON.stringify([
                      { Name: 'WinRM', Status: 'Running', StartType: 'Automatic' },
                    ]),
                    'Get-LocalGroupMember': JSON.stringify([
                      { Name: 'MATURECORP\\Tier0-Admins' },
                    ]),
                  }
                : {
                    Win32_OperatingSystem: JSON.stringify({
                      Caption: target.productLabel,
                      Version: '10.0.20348',
                      BuildNumber: '20348',
                      CSName: target.targetId,
                    }),
                    'Get-SmbServerConfiguration': JSON.stringify({
                      EnableSMB1Protocol: true,
                      RequireSecuritySignature: false,
                      EncryptData: false,
                    }),
                    'Get-NetFirewallProfile': JSON.stringify([
                      { Name: 'Domain', Enabled: true },
                      { Name: 'Public', Enabled: false },
                    ]),
                    'WSMan:\\localhost\\Service': JSON.stringify([
                      { Name: 'AllowUnencrypted', Value: 'true' },
                      { Name: 'Basic', Value: 'true' },
                    ]),
                    'Get-MpComputerStatus': JSON.stringify({
                      RealTimeProtectionEnabled: false,
                      AntivirusEnabled: true,
                    }),
                    'Get-Service': JSON.stringify([
                      { Name: 'WinRM', Status: 'Running', StartType: 'Automatic' },
                    ]),
                    'Get-LocalGroupMember': JSON.stringify([
                      { Name: 'CORP\\Domain Admins' },
                      { Name: `${target.targetId}\\Administrator` },
                    ]),
                  };

          let out = '{}';
          for (const [needle, val] of Object.entries(winOutputs)) {
            if (lastWinRmCmd.includes(needle)) {
              out = val;
              break;
            }
          }
          // Embed synthetic secret into stderr in baseline test to verify redaction scrubs it
          const b64Out = Buffer.from(out, 'utf8').toString('base64');
          const b64Err = Buffer.from(
            `sim-debug-trace token=${syntheticSecret}`,
            'utf8'
          ).toString('base64');
          return makeHttpResponse(
            200,
            `<s:Envelope><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout">${b64Out}</rsp:Stream><rsp:Stream Name="stderr">${b64Err}</rsp:Stream><rsp:CommandState State="Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`,
            { 'content-type': 'application/soap+xml' },
            connectedAddress
          );
        }
        return makeHttpResponse(
          200,
          '<s:Envelope><s:Body/></s:Envelope>',
          { 'content-type': 'application/soap+xml' },
          connectedAddress
        );
      }

      // --- VMware vCenter / ESXi REST simulator ---
      if (target.adapterId === 'vmware_esxi_vcenter') {
        if (req.method === 'POST' && href.endsWith('/api/session')) {
          return makeHttpResponse(
            201,
            JSON.stringify(`sim-vsphere-session-${syntheticSecret}`),
            { 'content-type': 'application/json' },
            connectedAddress
          );
        }
        if (href.includes('/appliance/system/version')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              product: 'VMware vCenter Server (Simulated)',
              version: '8.0.2',
              build: '22617221',
            }),
            undefined,
            connectedAddress
          );
        }
        if (faultType === 'empty_inventory') {
          return makeHttpResponse(200, JSON.stringify([]), undefined, connectedAddress);
        }
        if (href.includes('/vcenter/host')) {
          return makeHttpResponse(
            200,
            JSON.stringify([
              {
                host: 'host-sim-1',
                name: `esxi-01.${target.targetHost}`,
                connection_state: hardened ? 'CONNECTED' : 'DISCONNECTED',
                power_state: 'POWERED_ON',
                lockdown_mode: hardened ? 'NORMAL' : 'DISABLED',
              },
            ]),
            undefined,
            connectedAddress
          );
        }
        if (href.includes('/vcenter/cluster')) {
          return makeHttpResponse(
            200,
            JSON.stringify([
              {
                cluster: 'domain-sim-c1',
                name: 'Sim-Cluster-01',
                ha_enabled: hardened,
                drs_enabled: true,
              },
            ]),
            undefined,
            connectedAddress
          );
        }
        if (href.includes('/vcenter/datastore')) {
          return makeHttpResponse(
            200,
            JSON.stringify([{ datastore: 'ds-sim-1', name: 'SIM-SAN-DS-01', type: 'VMFS' }]),
            undefined,
            connectedAddress
          );
        }
        return makeHttpResponse(200, JSON.stringify([]), undefined, connectedAddress);
      }

      // --- Kubernetes API simulator ---
      if (target.adapterId === 'container_orchestration_audit') {
        if (href.endsWith('/version')) {
          return makeHttpResponse(
            200,
            JSON.stringify({ gitVersion: 'v1.30.2', platform: 'linux/amd64' }),
            undefined,
            connectedAddress
          );
        }
        if (faultType === 'empty_inventory') {
          return makeHttpResponse(200, JSON.stringify({ items: [] }), undefined, connectedAddress);
        }
        if (href.includes('/namespaces')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              items: [{ metadata: { name: 'sim-prod', labels: hardened ? { 'pod-security.kubernetes.io/enforce': 'restricted' } : {} } }],
            }),
            undefined,
            connectedAddress
          );
        }
        if (href.includes('/pods')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              items: hardened
                ? [
                    {
                      metadata: { name: 'hardened-api', namespace: 'sim-prod' },
                      spec: {
                        hostNetwork: false,
                        containers: [
                          {
                            name: 'api',
                            securityContext: {
                              privileged: false,
                              runAsNonRoot: true,
                              readOnlyRootFilesystem: true,
                            },
                          },
                        ],
                      },
                    },
                  ]
                : [
                    {
                      metadata: { name: `priv-workload-${target.targetId}`, namespace: 'sim-prod' },
                      spec: {
                        hostNetwork: true,
                        containers: [
                          { name: 'workload', securityContext: { privileged: true } },
                        ],
                      },
                    },
                  ],
            }),
            undefined,
            connectedAddress
          );
        }
        if (href.includes('/clusterrolebindings')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              items: hardened
                ? []
                : [
                    {
                      metadata: { name: `sim-anon-admin-${target.targetId}` },
                      roleRef: { name: 'cluster-admin' },
                      subjects: [{ kind: 'User', name: 'system:anonymous' }],
                    },
                  ],
            }),
            undefined,
            connectedAddress
          );
        }
        return makeHttpResponse(200, JSON.stringify({ items: [] }), undefined, connectedAddress);
      }

      // --- Cloud Posture (AWS SigV4) simulator ---
      if (target.adapterId === 'cloud_posture_audit') {
        if (href.includes('GetCallerIdentity')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              GetCallerIdentityResponse: {
                GetCallerIdentityResult: {
                  Account: '111122223333',
                  Arn: `arn:aws:iam::111122223333:user/sim-ro-${target.targetId}`,
                },
              },
            }),
            undefined,
            connectedAddress
          );
        }
        if (href.includes('GetAccountSummary')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              SummaryMap: hardened
                ? { AccountMFAEnabled: 1, AccountAccessKeysPresent: 0 }
                : { AccountMFAEnabled: 0, AccountAccessKeysPresent: 1 },
            }),
            undefined,
            connectedAddress
          );
        }
        if (faultType === 'empty_inventory') {
          return makeHttpResponse(200, JSON.stringify({}), undefined, connectedAddress);
        }
        return makeHttpResponse(
          200,
          JSON.stringify({ Users: [], Buckets: [], trailList: [] }),
          undefined,
          connectedAddress
        );
      }

      // --- Storage & Backup (NetApp ONTAP) simulator ---
      if (target.adapterId === 'storage_backup_audit') {
        if (href.endsWith('/api/cluster')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              name: `ontap-${target.targetId}`,
              version: { full: 'NetApp Release 9.14.1 (Simulated)' },
            }),
            undefined,
            connectedAddress
          );
        }
        if (faultType === 'empty_inventory') {
          return makeHttpResponse(200, JSON.stringify({ records: [] }), undefined, connectedAddress);
        }
        if (href.includes('/api/storage/volumes') || href.includes('/api/storage/aggregates')) {
          const nextLink =
            faultType === 'incomplete_pagination' && !href.includes('page=2')
              ? { _links: { next: { href: '/api/storage/volumes?page=2' } } }
              : {};
          return makeHttpResponse(
            200,
            JSON.stringify({
              records: [
                {
                  name: `vol_${target.targetId}`,
                  encryption: { enabled: hardened },
                  snaplock: { type: hardened ? 'compliance' : 'non_snaplock' },
                },
              ],
              ...nextLink,
            }),
            undefined,
            connectedAddress
          );
        }
        if (href.includes('/api/security/audit')) {
          return makeHttpResponse(200, JSON.stringify({ enabled: hardened }), undefined, connectedAddress);
        }
        return makeHttpResponse(200, JSON.stringify({ records: [] }), undefined, connectedAddress);
      }

      // --- Identity Infrastructure (Entra ID Graph REST) simulator ---
      if (target.adapterId === 'identity_infra_audit') {
        if (href.includes('/organization')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              value: [
                {
                  id: `tenant-sim-${target.targetId}`,
                  displayName: 'Simulated Hybrid Tenant',
                  verifiedDomains: [{ name: target.targetHost, isDefault: true }],
                },
              ],
            }),
            undefined,
            connectedAddress
          );
        }
        if (href.includes('identitySecurityDefaultsEnforcementPolicy')) {
          return makeHttpResponse(
            200,
            JSON.stringify({ isEnabled: hardened }),
            undefined,
            connectedAddress
          );
        }
        if (href.includes('conditionalAccess/policies')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              value: hardened
                ? [{ id: 'ca-mfa-all', displayName: 'Require MFA All Users', state: 'enabled' }]
                : [],
            }),
            undefined,
            connectedAddress
          );
        }
        return makeHttpResponse(200, JSON.stringify({ value: [] }), undefined, connectedAddress);
      }

      // --- Security Product (Elastic Security SIEM) simulator ---
      if (target.adapterId === 'security_product_audit') {
        if (href.includes('/_cluster/health')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              cluster_name: `siem-${target.targetId}`,
              status: hardened ? 'green' : 'yellow',
              number_of_nodes: hardened ? 5 : 3,
            }),
            undefined,
            connectedAddress
          );
        }
        if (href.includes('/_xpack')) {
          return makeHttpResponse(
            200,
            JSON.stringify({
              features: {
                security: { enabled: hardened },
                audit: { enabled: hardened },
              },
            }),
            undefined,
            connectedAddress
          );
        }
        return makeHttpResponse(
          200,
          JSON.stringify({
            cluster_name: `siem-${target.targetId}`,
            version: { number: '8.14.0' },
          }),
          undefined,
          connectedAddress
        );
      }

      // --- Generic HTTPS / REST Baseline simulator ---
      return makeHttpResponse(
        200,
        JSON.stringify({
          service: target.displayName,
          targetId: target.targetId,
          status: 'ok',
          version: '1.0.0-sim',
          evidence_origin: 'simulation',
        }),
        hardened
          ? {
              'content-type': 'application/json',
              'strict-transport-security': 'max-age=63072000; includeSubDomains',
              'x-content-type-options': 'nosniff',
              'x-frame-options': 'DENY',
              'content-security-policy': "default-src 'none'",
              server: 'SimHardenedApi',
            }
          : {
              'content-type': 'application/json',
              server: 'SimRestGateway/1.0',
            },
        connectedAddress
      );
    },
  };
}

// ============================================================================
// 2. SSH-2 SIMULATOR (Linux Host + Network Device Cisco IOS-XE)
// ============================================================================

export function createSimulatedSshConnector(params: {
  readonly target: SimulationTargetSpec;
  readonly faultType: SimulationFaultType;
  readonly syntheticSecret: string;
}): SshSessionConnector {
  const { target, faultType, syntheticSecret } = params;
  const hardened = target.postureMode === 'hardened_mature';

  return async (connectParams) => {
    if (connectParams.signal?.aborted) {
      throw new SshTransportError('ABORTED', 'reachability', 'Simulated SSH connection aborted.');
    }
    if (faultType === 'ssh_host_key_mismatch') {
      throw new SshTransportError(
        'SSH_HOST_KEY_MISMATCH',
        'reachability',
        'Simulated SSH host key fingerprint does not match the enrolled SHA-256 fingerprint.'
      );
    }
    if (faultType === 'network_unreachable') {
      throw new SshTransportError(
        'CONNECTION_FAILED',
        'reachability',
        'Simulated SSH host unreachable (EHOSTUNREACH).'
      );
    }
    if (faultType === 'connection_timeout') {
      throw new SshTransportError(
        'REQUEST_TIMEOUT',
        'reachability',
        'Simulated SSH handshake timed out.'
      );
    }
    if (faultType === 'invalid_credentials') {
      throw new SshTransportError(
        'AUTHENTICATION_FAILED',
        'authentication',
        'Simulated SSH authentication rejected by host.'
      );
    }

    const outputs: Record<string, string> =
      target.adapterId === 'network_device_audit'
        ? faultType === 'empty_inventory'
          ? { 'show version': 'Cisco IOS XE Software, Version 17.09.04a' }
          : {
              'show version': 'Cisco IOS XE Software, Version 17.09.04a (Simulated)',
              'show ip http server status': hardened
                ? 'HTTP server status: Disabled\nHTTP secure server status: Enabled'
                : 'HTTP server status: Enabled\nHTTP secure server status: Enabled',
              'show ip interface': `GigabitEthernet1 198.51.100.1 YES manual up up (${target.targetId})`,
              'show ntp status': 'Clock is synchronized, stratum 2',
              'show logging': 'Trap logging: level informational',
            }
        : faultType === 'empty_inventory'
          ? { 'os-release': `PRETTY_NAME="${target.productLabel}"` }
          : hardened
            ? {
                'os-release': `PRETTY_NAME="${target.productLabel}"\nVERSION_ID="24.04"`,
                'uname -a': `Linux ${target.targetId} 6.8.0-49-generic x86_64`,
                sshd_config: 'PermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes\nPort 22',
                sysctl: 'net.ipv4.ip_forward = 0\nkernel.randomize_va_space = 2',
                ufw: 'Status: active',
                'passwd -S': 'root L 01/01/2026\nsim_ro_ssh P 01/01/2026',
              }
            : {
                'os-release': `PRETTY_NAME="${target.productLabel}"\nVERSION_ID="22.04"`,
                'uname -a': `Linux ${target.targetId} 5.15.0-107-generic x86_64`,
                sshd_config: `PermitRootLogin yes\nPasswordAuthentication yes\nPort 22\n# debug=${syntheticSecret}`,
                sysctl: 'net.ipv4.ip_forward = 1\nkernel.randomize_va_space = 2',
                ufw: 'Status: inactive',
                'passwd -S': 'root P 01/01/2025\nsvc_app L 01/01/2025',
              };

    let cmdIdx = 0;
    return {
      info: {
        connectedAddress: connectParams.connectHost,
        verifiedHostKeyFingerprint: connectParams.expectedFingerprintSha256,
        serverBanner: `SSH-2.0-Simulated-${target.adapterId}`,
        latencyMs: 3,
      },
      execRaw: async (command: string, _timeoutMs: number, _maxBytes: number, signal?: AbortSignal) => {
        cmdIdx += 1;
        if (signal?.aborted) {
          throw new SshTransportError('ABORTED', 'permissions', 'Simulated SSH command cancelled.');
        }
        if (faultType === 'insufficient_permissions' && cmdIdx >= 2) {
          return { stdout: '', stderr: 'Permission denied (simulated)', exitCode: 1, truncated: false };
        }
        if (faultType === 'partial_evidence' && cmdIdx >= 3) {
          return { stdout: '', stderr: 'Permission denied reading secondary file (simulated)', exitCode: 1, truncated: false };
        }
        for (const [needle, stdout] of Object.entries(outputs)) {
          if (command.includes(needle)) {
            return { stdout, stderr: '', exitCode: 0, truncated: false };
          }
        }
        return { stdout: '', stderr: '', exitCode: 0, truncated: false };
      },
      close: async () => undefined,
    };
  };
}

// ============================================================================
// 3. LDAPS (TLS 636, RFC 4511 BER) SIMULATOR
// ============================================================================

function encodeBerLen(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  if (len < 0x100) return Buffer.from([0x81, len]);
  return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
}
function berTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeBerLen(content.length), content]);
}
function berInt(n: number): Buffer {
  return berTlv(0x02, Buffer.from([n & 0xff]));
}
function berEnum(n: number): Buffer {
  return berTlv(0x0a, Buffer.from([n & 0xff]));
}
function berOctet(s: string): Buffer {
  return berTlv(0x04, Buffer.from(s, 'utf8'));
}

export function createSimulatedLdapsSocketFactory(params: {
  readonly target: SimulationTargetSpec;
  readonly faultType: SimulationFaultType;
}): LdapsTlsSocketFactory {
  const { target, faultType } = params;
  const hardened = target.postureMode === 'hardened_mature';
  const baseDn = String(target.adapterConfig?.baseDn ?? 'DC=sim,DC=invalid');

  const entries =
    faultType === 'empty_inventory'
      ? []
      : [
          {
            dn: baseDn,
            attributes: {
              defaultNamingContext: [baseDn],
              supportedLDAPVersion: ['3'],
              domainFunctionality: ['7'],
              dnsHostName: [target.targetHost],
              minPwdLength: [hardened ? '14' : '7'],
              lockoutThreshold: [hardened ? '5' : '0'],
            },
          },
        ];

  return () => {
    const ee = new EventEmitter();
    let destroyed = false;
    let searchCount = 0;

    const sock = Object.assign(ee, {
      get destroyed() {
        return destroyed;
      },
      writable: true,
      authorized: true,
      write(data: Buffer) {
        const msg = decodeLdapMessage(data);
        if (!msg || msg.opTag === 0x42) return true;
        setImmediate(() => {
          if (destroyed) return;
          if (faultType === 'malformed_ldap_response') {
            ee.emit('data', Buffer.from([0xff, 0x00, 0xde, 0xad, 0xbe, 0xef]));
            return;
          }
          if (msg.opTag === 0x60) {
            const bindRc =
              faultType === 'invalid_credentials'
                ? 49
                : faultType === 'insufficient_permissions'
                  ? 50
                  : 0;
            ee.emit(
              'data',
              berTlv(
                0x30,
                Buffer.concat([
                  berInt(msg.messageId),
                  berTlv(0x61, Buffer.concat([berEnum(bindRc), berOctet(''), berOctet('')])),
                ])
              )
            );
          } else if (msg.opTag === 0x63) {
            searchCount += 1;
            if (faultType === 'partial_evidence' && searchCount >= 2) {
              ee.emit(
                'data',
                berTlv(
                  0x30,
                  Buffer.concat([
                    berInt(msg.messageId),
                    berTlv(0x65, Buffer.concat([berEnum(50), berOctet(''), berOctet('Insufficient access')])),
                  ])
                )
              );
              return;
            }
            for (const entry of entries) {
              const attrBufs = Object.entries(entry.attributes).map(([k, vals]) =>
                berTlv(
                  0x30,
                  Buffer.concat([
                    berOctet(k),
                    berTlv(0x31, Buffer.concat(vals.map((v) => berOctet(v)))),
                  ])
                )
              );
              const entryInner = Buffer.concat([
                berOctet(entry.dn),
                berTlv(0x30, Buffer.concat(attrBufs)),
              ]);
              ee.emit(
                'data',
                berTlv(0x30, Buffer.concat([berInt(msg.messageId), berTlv(0x64, entryInner)]))
              );
            }
            ee.emit(
              'data',
              berTlv(
                0x30,
                Buffer.concat([
                  berInt(msg.messageId),
                  berTlv(0x65, Buffer.concat([berEnum(0), berOctet(''), berOctet('')])),
                ])
              )
            );
          }
        });
        return true;
      },
      end() {
        destroyed = true;
        setImmediate(() => ee.emit('close'));
        return this;
      },
      destroy() {
        destroyed = true;
        setImmediate(() => ee.emit('close'));
        return this;
      },
    }) as unknown as tls.TLSSocket;

    setImmediate(() => {
      if (faultType === 'untrusted_tls_certificate') {
        const err = new Error('Simulated self-signed LDAPS cert') as NodeJS.ErrnoException;
        err.code = 'DEPTH_ZERO_SELF_SIGNED_CERT';
        ee.emit('error', err);
        return;
      }
      if (faultType === 'network_unreachable') {
        const err = new Error('Simulated LDAPS host unreachable') as NodeJS.ErrnoException;
        err.code = 'EHOSTUNREACH';
        ee.emit('error', err);
        return;
      }
      if (faultType === 'connection_timeout') {
        // Deliberately do not emit secureConnect so LDAPS connectTimeoutMs fires cleanly
        return;
      }
      ee.emit('secureConnect');
    });

    return sock;
  };
}

// ============================================================================
// 4. OFFLINE EVIDENCE SNAPSHOT FIXTURE BUILDER
// ============================================================================

export function createSimulatedOfflineSnapshot(params: {
  readonly target: SimulationTargetSpec;
  readonly faultType: SimulationFaultType;
  readonly syntheticSecret: string;
}): OfflineSnapshotInput {
  const { target, faultType, syntheticSecret } = params;
  if (faultType === 'malformed_json') {
    return {
      filename: `${target.targetId}-corrupt.json`,
      rawContent: '{broken-offline-json-fixture',
      sourceLabel: 'simulation_fixture',
    };
  }
  const payload =
    faultType === 'empty_inventory'
      ? {
          evidence_origin: 'simulation',
          product: target.productLabel,
          targetId: target.targetId,
          controls: [],
        }
      : {
          evidence_origin: 'simulation',
          product: target.productLabel,
          version: '1.0.0-sim',
          targetId: target.targetId,
          environmentMode: target.postureMode,
          auditEnabled: target.postureMode === 'hardened_mature',
          encryptionEnabled: target.postureMode === 'hardened_mature',
          // Synthetic secret injected solely to verify redaction before persistence/export
          syntheticApiSecret: syntheticSecret,
        };

  return {
    filename: `${target.targetId}-snapshot.json`,
    rawContent: JSON.stringify(payload, null, 2),
    collectedAt: '2026-12-01T12:00:00.000Z',
    sourceLabel: 'simulation_offline_fixture',
  };
}
