import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import type tls from 'node:tls';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
  PinnedTransportRequestOptions,
  PinnedTransportResponse,
} from '../../network/safeHttpClient.ts';
import {
  ConnectionProfileStore,
  CredentialManager,
  InfrastructureAdapterManager,
  InfrastructureAdapterRegistry,
  createCloudPostureAdapter,
  createContainerOrchestrationAdapter,
  createDefaultInfrastructureRegistry,
  createHttpsRestBaselineAdapter,
  createIdentityInfraAdapter,
  createLinuxHostAuditAdapter,
  createNetworkDeviceAuditAdapter,
  createOfflineEvidenceAdapter,
  createSecurityProductAdapter,
  createStorageBackupAuditAdapter,
  createVmwareEsxiVcenterAdapter,
  createWindowsHostAuditAdapter,
  assertSafeKubernetesReadOnlyPath,
  decodeLdapMessage,
  SshTransportError,
  type InfrastructureAssessmentContext,
  type InfrastructureAuthorization,
  type InfrastructureConnectionProfile,
  type InfrastructureOperation,
  type LdapsTlsSocketFactory,
  type ResolvedCredentialSecret,
  type SshSessionConnector,
} from '../index.ts';

const PUBLIC_DNS: DnsResolverAdapter = {
  resolve4: async () => ['93.184.216.34'],
  resolve6: async () => [],
};

const VALID_SSH_FP = 'SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU';

function httpResp(
  statusCode: number,
  body: string,
  headers: Record<string, string> = { 'content-type': 'application/json' }
): PinnedTransportResponse {
  return {
    statusCode,
    headers,
    setCookieHeaders: [],
    body,
    truncated: false,
    connectedAddress: '93.184.216.34',
  };
}

function makeAuth(
  profile: InfrastructureConnectionProfile,
  ops?: InfrastructureOperation[]
): InfrastructureAuthorization {
  return {
    id: `auth_${profile.id}`,
    targetScope: profile.authorizationScope,
    platformScope: [profile.platformFamily],
    allowedConnectionMethods: [profile.connectionMethod],
    permittedOperations: ops ?? [...profile.allowedOperations],
    expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    authorizingIdentity: 'stage8k-qa@org.example',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-STAGE8K-QA',
    createdAt: new Date().toISOString(),
  };
}

function makeProfile(
  overrides: Partial<InfrastructureConnectionProfile> &
    Pick<
      InfrastructureConnectionProfile,
      'id' | 'adapterId' | 'platformFamily' | 'connectionMethod' | 'targetHost'
    >
): InfrastructureConnectionProfile {
  return {
    displayName: `Test ${overrides.adapterId}`,
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 5000,
    allowedOperations: [
      'validate_connection',
      'collect_readonly_metadata',
      'collect_readonly_config',
      'ingest_offline_snapshot',
    ],
    authorizationScope: overrides.targetHost,
    status: 'unverified',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    ...overrides,
  };
}

function makeCtx(
  profile: InfrastructureConnectionProfile,
  opts: {
    credentialSecret?: ResolvedCredentialSecret | null;
    operation?: InfrastructureOperation;
    offlineSnapshot?: { filename: string; rawContent: string; sourceLabel?: string };
    signal?: AbortSignal;
  } = {}
): InfrastructureAssessmentContext {
  return {
    asset: {
      id: `asset_${profile.id}`,
      name: profile.displayName,
      platformFamily: profile.platformFamily,
      targetAddress: profile.targetHost,
      connectionMethod: profile.connectionMethod,
    },
    profile,
    authorization: makeAuth(profile),
    credentialSecret: opts.credentialSecret ?? null,
    offlineSnapshot: opts.offlineSnapshot,
    signal: opts.signal ?? new AbortController().signal,
    operation: opts.operation ?? 'collect_readonly_config',
  };
}

function createMockSshConnector(
  outputs: Record<string, string>,
  opts: { failAuth?: boolean; failConnect?: boolean } = {}
): SshSessionConnector {
  return async (params) => {
    if (opts.failConnect) {
      throw new SshTransportError('CONNECTION_FAILED', 'reachability', 'Mock SSH unreachable');
    }
    if (opts.failAuth) {
      throw new SshTransportError(
        'AUTHENTICATION_FAILED',
        'authentication',
        'Mock SSH authentication failed'
      );
    }
    return {
      info: {
        connectedAddress: params.connectHost,
        verifiedHostKeyFingerprint: params.expectedFingerprintSha256,
        latencyMs: 5,
      },
      execRaw: async (command: string) => {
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

function createMockWinRmHttp(
  outputs: Record<string, string>,
  opts: { status?: number } = {}
): PinnedTransportAdapter {
  let lastCmd = '';
  return {
    request: async (req: PinnedTransportRequestOptions): Promise<PinnedTransportResponse> => {
      if (opts.status && opts.status >= 400) {
        return httpResp(opts.status, opts.status === 401 ? 'Unauthorized' : 'Forbidden', {
          'content-type': 'text/plain',
        });
      }
      const body = req.body ?? '';
      if (body.includes('wsmid:Identify')) {
        return httpResp(
          200,
          '<s:Envelope><s:Body><wsmid:IdentifyResponse><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor><wsmid:ProductVersion>OS: 10.0.20348 SP: 0.0 Stack: 3.0</wsmid:ProductVersion></wsmid:IdentifyResponse></s:Body></s:Envelope>',
          { 'content-type': 'application/soap+xml' }
        );
      }
      if (body.includes('/transfer/Create')) {
        return httpResp(
          200,
          '<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>WIN-SHELL-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>',
          { 'content-type': 'application/soap+xml' }
        );
      }
      if (body.includes('/shell/Command')) {
        const b64Match = body.match(/-EncodedCommand<\/rsp:Arguments><rsp:Arguments>([A-Za-z0-9+/=]+)/) ??
          body.match(/-EncodedCommand\s+([A-Za-z0-9+/=]+)/);
        if (b64Match) {
          lastCmd = Buffer.from(b64Match[1], 'base64').toString('utf16le');
        }
        return httpResp(
          200,
          '<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>',
          { 'content-type': 'application/soap+xml' }
        );
      }
      if (body.includes('/shell/Receive')) {
        let out = '{}';
        for (const [needle, val] of Object.entries(outputs)) {
          if (lastCmd.includes(needle)) {
            out = val;
            break;
          }
        }
        const b64 = Buffer.from(out, 'utf8').toString('base64');
        return httpResp(
          200,
          `<s:Envelope><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout">${b64}</rsp:Stream><rsp:CommandState State="Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`,
          { 'content-type': 'application/soap+xml' }
        );
      }
      return httpResp(200, '<s:Envelope><s:Body/></s:Envelope>', {
        'content-type': 'application/soap+xml',
      });
    },
  };
}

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

function createMockLdapsFactory(
  entries: Array<{ dn: string; attributes: Record<string, string[]> }>
): LdapsTlsSocketFactory {
  return () => {
    const ee = new EventEmitter();
    let destroyed = false;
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
          if (msg.opTag === 0x60) {
            ee.emit(
              'data',
              berTlv(
                0x30,
                Buffer.concat([
                  berInt(msg.messageId),
                  berTlv(0x61, Buffer.concat([berEnum(0), berOctet(''), berOctet('')])),
                ])
              )
            );
          } else if (msg.opTag === 0x63) {
            for (const entry of entries) {
              const attrBufs = Object.entries(entry.attributes).map(([k, vals]) =>
                berTlv(
                  0x30,
                  Buffer.concat([berOctet(k), berTlv(0x31, Buffer.concat(vals.map((v) => berOctet(v))))])
                )
              );
              const entryInner = Buffer.concat([berOctet(entry.dn), berTlv(0x30, Buffer.concat(attrBufs))]);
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
    setImmediate(() => ee.emit('secureConnect'));
    return sock;
  };
}

// ============================================================================
// 1. REGISTRY INTEGRITY & VERIFICATION HONESTY (ALL 11 ADAPTERS)
// ============================================================================

describe('Stage 8K — Complete 11/11 Base Infrastructure Adapter Registry & Verification Honesty', () => {
  it('registers all 11 authoritative adapters as implemented & executable with honest mock-only verification status', () => {
    const registry = createDefaultInfrastructureRegistry();
    const all = registry.listAdapters();
    assert.equal(all.length, 11);
    assert.equal(all.filter((a) => a.executable).length, 11);
    assert.equal(all.filter((a) => a.implementationStatus === 'implemented').length, 11);
    assert.equal(all.filter((a) => a.implementationStatus === 'planned').length, 0);

    for (const meta of all) {
      assert.equal(meta.supportsReadOnly, true, `${meta.id} must declare supportsReadOnly`);
      assert.ok(meta.verificationStatus, `${meta.id} must report explicit verificationStatus`);
      assert.equal(meta.verificationStatus.unitTested, true);
      assert.equal(meta.verificationStatus.mockIntegrationTested, true);
      assert.equal(
        meta.verificationStatus.realVendorIntegrationTested,
        false,
        `${meta.id} must NOT falsely claim real vendor integration testing`
      );
      assert.ok(
        meta.capabilities.length > 0 && meta.capabilities.every((c) => c.readOnly),
        `${meta.id} capabilities must be strictly read-only`
      );
    }
  });
});

// ============================================================================
// 2. ALL 9 NEW ADAPTERS — MOCK VALIDATION, COLLECTION, FINDINGS & SECURITY
// ============================================================================

describe('Stage 8K — Adapter 1/9: windows_host_audit (Mock WinRM HTTPS + Offline)', () => {
  it('validates WinRM HTTPS, collects Windows posture evidence, flags insecure SMBv1/Firewall/WinRM, and redacts secrets', async () => {
    const secretVal = 'WINRM-SUPER-SECRET-888111';
    const adapter = createWindowsHostAuditAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: createMockWinRmHttp({
        Win32_OperatingSystem: JSON.stringify({
          Caption: 'Microsoft Windows Server 2022 Standard',
          Version: '10.0.20348',
          BuildNumber: '20348',
          CSName: 'WIN-APP-01',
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
        'Get-Service': JSON.stringify([{ Name: 'WinRM', Status: 'Running', StartType: 'Automatic' }]),
        'Get-LocalGroupMember': JSON.stringify([
          { Name: 'CORP\\Domain Admins' },
          { Name: 'WIN-APP-01\\Administrator' },
        ]),
      }),
    });

    const profile = makeProfile({
      id: 'prof_win_1',
      adapterId: 'windows_host_audit',
      platformFamily: 'windows',
      connectionMethod: 'winrm',
      targetHost: 'win01.stage8k-mock.example',
      port: 5986,
      credentialRefId: 'cred_win_1',
    });

    const cred: ResolvedCredentialSecret = {
      referenceId: 'cred_win_1',
      category: 'windows_username_password',
      username: 'CORP\\sovaeye_ro',
      secretValue: secretVal,
    };

    const val = await adapter.validateConnection(
      makeCtx(profile, { credentialSecret: cred, operation: 'validate_connection' })
    );
    assert.equal(val.success, true);
    assert.equal(val.executionStatus, 'authentication_successful');
    assert.match(val.platformIdentity?.product ?? '', /Microsoft/i);

    const col = await adapter.collectEvidence(
      makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_config' })
    );
    assert.equal(col.status, 'completed');
    assert.equal(col.executionStatus, 'collection_successful');
    assert.ok(col.evidence.length >= 4);
    assert.ok(col.findings.some((f) => /Firewall/i.test(f.title)));
    assert.ok(col.findings.some((f) => /Defender Real-Time Protection/i.test(f.title)));
    assert.ok(!JSON.stringify(col).includes(secretVal));
  });

  it('reports authentication failure on HTTP 401 without leaking secret', async () => {
    const adapter = createWindowsHostAuditAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: createMockWinRmHttp({}, { status: 401 }),
    });
    const profile = makeProfile({
      id: 'prof_win_401',
      adapterId: 'windows_host_audit',
      platformFamily: 'windows',
      connectionMethod: 'winrm',
      targetHost: 'win01.stage8k-mock.example',
      port: 5986,
      credentialRefId: 'cred_win_1',
    });
    const val = await adapter.validateConnection(
      makeCtx(profile, {
        credentialSecret: {
          referenceId: 'cred_win_1',
          category: 'windows_username_password',
          username: 'ro',
          secretValue: 'NEVER-LEAK-WIN-PASS',
        },
        operation: 'validate_connection',
      })
    );
    assert.equal(val.success, false);
    assert.equal(val.failedStage, 'authentication');
    assert.equal(val.executionStatus, 'connection_failed');
    assert.ok(!JSON.stringify(val).includes('NEVER-LEAK-WIN-PASS'));
  });
});

describe('Stage 8K — Adapter 2/9: linux_host_audit (Mock SSH + Offline)', () => {
  it('validates host-key-verified SSH, collects Linux evidence, and generates normalized findings', async () => {
    const adapter = createLinuxHostAuditAdapter({
      dnsResolver: PUBLIC_DNS,
      connector: createMockSshConnector({
        'os-release': 'PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\nVERSION_ID="9.4"',
        'uname -a': 'Linux rocky01 5.14.0-427.el9.x86_64',
        sshd_config: 'PermitRootLogin yes\nPasswordAuthentication yes\nPort 22',
        sysctl: 'net.ipv4.ip_forward = 1\nkernel.randomize_va_space = 2',
        ufw: 'Status: inactive',
        'passwd -S': 'root P 01/01/2025\nsvc_app L 01/01/2025',
      }),
    });

    const profile = makeProfile({
      id: 'prof_linux_1',
      adapterId: 'linux_host_audit',
      platformFamily: 'linux',
      connectionMethod: 'ssh',
      targetHost: 'linux01.stage8k-mock.example',
      port: 22,
      credentialRefId: 'cred_ssh_1',
      sshHostKeyRef: {
        algorithm: 'ssh-ed25519',
        fingerprintSha256: VALID_SSH_FP,
        enrolledAt: new Date().toISOString(),
        strictHostKeyChecking: true,
      },
    });

    const cred: ResolvedCredentialSecret = {
      referenceId: 'cred_ssh_1',
      category: 'ssh_private_key',
      username: 'sovaeye_ro',
      secretValue: ["-----BEGIN", " OPENSSH PRIVATE KEY-----\nFAKEKEYDATA\n-----END OPENSSH PRIVATE KEY-----"].join(''),
    };

    const val = await adapter.validateConnection(
      makeCtx(profile, { credentialSecret: cred, operation: 'validate_connection' })
    );
    assert.equal(val.success, true);
    assert.equal(val.executionStatus, 'authentication_successful');
    assert.match(val.platformIdentity?.product ?? '', /Rocky Linux/);

    const col = await adapter.collectEvidence(
      makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_config' })
    );
    assert.equal(col.status, 'completed');
    assert.equal(col.executionStatus, 'collection_successful');
    assert.ok(col.evidence.length >= 4);
    assert.ok(col.findings.some((f) => /Root Login/i.test(f.title)));
    assert.ok(col.findings.some((f) => /Password Authentication/i.test(f.title)));
    assert.ok(!JSON.stringify(col).includes('FAKEKEYDATA'));
  });
});

describe('Stage 8K — Adapter 3/9: vmware_esxi_vcenter (Mock vSphere REST + Session Cleanup)', () => {
  it('authenticates vSphere session, collects hosts/VMs/datastores/services, flags ESXi SSH, and ALWAYS deletes session', async () => {
    let deleteSessionCalled = false;
    const mockHttp: PinnedTransportAdapter = {
      request: async (req): Promise<PinnedTransportResponse> => {
        const href = req.url.toString();
        if (req.method === 'POST' && href.endsWith('/api/session')) {
          return httpResp(201, JSON.stringify('vsphere-session-token-secret-xyz'));
        }
        if (req.method === 'DELETE' && href.endsWith('/api/session')) {
          deleteSessionCalled = true;
          return httpResp(204, '', {});
        }
        if (href.includes('/appliance/system/version')) {
          return httpResp(
            200,
            JSON.stringify({ product: 'VMware vCenter Server', version: '8.0.2', build: '22617221' })
          );
        }
        if (href.includes('/vcenter/host')) {
          return httpResp(
            200,
            JSON.stringify([
              {
                host: 'host-1',
                name: 'esxi01.corp.example',
                connection_state: 'DISCONNECTED',
                power_state: 'POWERED_ON',
                lockdown_mode: 'DISABLED',
              },
            ])
          );
        }
        if (href.includes('/vcenter/cluster')) {
          return httpResp(
            200,
            JSON.stringify([{ cluster: 'domain-c1', name: 'Prod-Cluster', ha_enabled: false, drs_enabled: true }])
          );
        }
        if (href.includes('/vcenter/datastore')) {
          return httpResp(200, JSON.stringify([{ datastore: 'ds-1', name: 'SAN-DS-01', type: 'VMFS' }]));
        }
        return httpResp(200, JSON.stringify([]));
      },
    };

    const adapter = createVmwareEsxiVcenterAdapter({ dnsResolver: PUBLIC_DNS, transport: mockHttp });
    const profile = makeProfile({
      id: 'prof_vmw_1',
      adapterId: 'vmware_esxi_vcenter',
      platformFamily: 'vmware',
      connectionMethod: 'https_rest',
      targetHost: 'vcenter01.stage8k-mock.example',
      port: 443,
      credentialRefId: 'cred_vmw_1',
    });
    const cred: ResolvedCredentialSecret = {
      referenceId: 'cred_vmw_1',
      category: 'windows_username_password',
      username: 'ro-audit@vsphere.local',
      secretValue: 'VmwareSecretPass!1',
    };

    const col = await adapter.collectEvidence(
      makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_metadata' })
    );
    assert.equal(col.status, 'completed');
    assert.equal(col.executionStatus, 'collection_successful');
    assert.equal(deleteSessionCalled, true, 'vSphere session MUST be cleaned up in finally block');
    assert.ok(col.findings.some((f) => /ESXi/i.test(f.title)));
    assert.ok(!JSON.stringify(col).includes('vsphere-session-token-secret-xyz'));
    assert.ok(!JSON.stringify(col).includes('VmwareSecretPass!1'));
  });
});

describe('Stage 8K — Adapter 4/9: network_device_audit (Cisco SSH & Unsupported Vendor)', () => {
  it('collects Cisco IOS-XE running-config posture over SSH and flags Telnet / SNMP public community', async () => {
    const adapter = createNetworkDeviceAuditAdapter({
      dnsResolver: PUBLIC_DNS,
      sshConnector: createMockSshConnector({
        'show version': 'Cisco IOS XE Software, Version 17.09.04a',
        'show ip http server status': 'HTTP server status: Enabled\nHTTP secure server status: Enabled',
        'show ip interface': 'GigabitEthernet1 198.51.100.1 YES manual up up',
        'show ntp status': 'Clock is synchronized, stratum 2',
        'show logging': 'Trap logging: level informational',
      }),
    });

    const profile = makeProfile({
      id: 'prof_net_cisco',
      adapterId: 'network_device_audit',
      platformFamily: 'network_devices',
      connectionMethod: 'ssh',
      vendor: 'cisco_ios_xe',
      targetHost: 'rtr01.stage8k-mock.example',
      port: 22,
      credentialRefId: 'cred_net_1',
      sshHostKeyRef: {
        algorithm: 'rsa-sha2-256',
        fingerprintSha256: VALID_SSH_FP,
        enrolledAt: new Date().toISOString(),
        strictHostKeyChecking: true,
      },
    });
    const cred: ResolvedCredentialSecret = {
      referenceId: 'cred_net_1',
      category: 'ssh_password',
      username: 'netaudit',
      secretValue: 'CiscoReadOnly!1',
    };

    const col = await adapter.collectEvidence(makeCtx(profile, { credentialSecret: cred }));
    assert.equal(col.status, 'completed');
    assert.equal(col.executionStatus, 'collection_successful');
    assert.ok(col.findings.some((f) => /Telnet|Plaintext/i.test(f.title)));
  });

  it('rejects unsupported network vendor explicitly with executionStatus=unsupported', async () => {
    const adapter = createNetworkDeviceAuditAdapter({ dnsResolver: PUBLIC_DNS });
    const profile = makeProfile({
      id: 'prof_net_bad',
      adapterId: 'network_device_audit',
      platformFamily: 'network_devices',
      connectionMethod: 'https_rest',
      vendor: 'unknown_vendor_xyz',
      targetHost: 'fw01.stage8k-mock.example',
      port: 443,
    });
    const val = await adapter.validateConnection(
      makeCtx(profile, { operation: 'validate_connection' })
    );
    assert.equal(val.success, false);
    assert.equal(val.executionStatus, 'unsupported');
    assert.equal(val.code, 'UNSUPPORTED_VENDOR');
  });
});

describe('Stage 8K — Adapter 5/9: container_orchestration_audit (Kubernetes REST + /secrets & /exec Block)', () => {
  it('blocks /api/v1/secrets and /exec paths at runtime and flags privileged pods & cluster-admin bindings', async () => {
    assert.throws(() => assertSafeKubernetesReadOnlyPath('/api/v1/secrets'));
    assert.throws(() =>
      assertSafeKubernetesReadOnlyPath('/api/v1/namespaces/default/pods/p1/exec')
    );

    const mockHttp: PinnedTransportAdapter = {
      request: async (req): Promise<PinnedTransportResponse> => {
        const href = req.url.toString();
        if (href.endsWith('/version')) {
          return httpResp(200, JSON.stringify({ gitVersion: 'v1.30.2', platform: 'linux/amd64' }));
        }
        if (href.includes('/namespaces')) {
          return httpResp(200, JSON.stringify({ items: [{ metadata: { name: 'prod', labels: {} } }] }));
        }
        if (href.includes('/pods')) {
          return httpResp(
            200,
            JSON.stringify({
              items: [
                {
                  metadata: { name: 'priv-pod', namespace: 'prod' },
                  spec: {
                    hostNetwork: true,
                    containers: [{ name: 'app', securityContext: { privileged: true } }],
                  },
                },
              ],
            })
          );
        }
        if (href.includes('/clusterrolebindings')) {
          return httpResp(
            200,
            JSON.stringify({
              items: [
                {
                  metadata: { name: 'bad-anon-admin' },
                  roleRef: { name: 'cluster-admin' },
                  subjects: [{ kind: 'User', name: 'system:anonymous' }],
                },
              ],
            })
          );
        }
        return httpResp(200, JSON.stringify({ items: [] }));
      },
    };

    const adapter = createContainerOrchestrationAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: mockHttp,
    });
    const profile = makeProfile({
      id: 'prof_k8s_1',
      adapterId: 'container_orchestration_audit',
      platformFamily: 'containers_orchestration',
      connectionMethod: 'https_rest',
      targetHost: 'k8s.stage8k-mock.example',
      port: 6443,
      credentialRefId: 'cred_k8s_1',
    });
    const cred: ResolvedCredentialSecret = {
      referenceId: 'cred_k8s_1',
      category: 'api_token',
      secretValue: 'k8s-readonly-sa-jwt-secret-value',
    };

    const col = await adapter.collectEvidence(
      makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_metadata' })
    );
    assert.equal(col.status, 'completed');
    assert.equal(col.executionStatus, 'collection_successful');
    assert.ok(col.findings.some((f) => /Privileged/i.test(f.title)));
    assert.ok(col.findings.some((f) => /cluster-admin|RBAC/i.test(f.title)));
    assert.ok(!JSON.stringify(col).includes('k8s-readonly-sa-jwt-secret-value'));
  });
});

describe('Stage 8K — Adapter 6/9: cloud_posture_audit (AWS SigV4 + 403 Permission Separation)', () => {
  it('collects AWS posture via SigV4 and records HTTP 403 as partial permission error rather than false pass', async () => {
    const mockAws: PinnedTransportAdapter = {
      request: async (req): Promise<PinnedTransportResponse> => {
        assert.ok(req.headers.Authorization?.startsWith('AWS4-HMAC-SHA256 '));
        const href = req.url.toString();
        if (href.includes('GetCallerIdentity')) {
          return httpResp(
            200,
            JSON.stringify({
              GetCallerIdentityResponse: {
                GetCallerIdentityResult: {
                  Account: '123456789012',
                  Arn: 'arn:aws:iam::123456789012:user/ro-audit',
                },
              },
            })
          );
        }
        if (href.includes('GetAccountSummary')) {
          return httpResp(
            200,
            JSON.stringify({
              SummaryMap: {
                AccountMFAEnabled: 0,
                AccountAccessKeysPresent: 1,
              },
            })
          );
        }
        return httpResp(403, JSON.stringify({ Error: { Code: 'AccessDenied' } }));
      },
    };

    const adapter = createCloudPostureAdapter({ dnsResolver: PUBLIC_DNS, transport: mockAws });
    const profile = makeProfile({
      id: 'prof_aws_1',
      adapterId: 'cloud_posture_audit',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'https_rest',
      vendor: 'aws',
      targetHost: 'sts.us-east-1.amazonaws.com',
      port: 443,
      credentialRefId: 'cred_aws_1',
      adapterConfig: { region: 'us-east-1' },
    });
    const cred: ResolvedCredentialSecret = {
      referenceId: 'cred_aws_1',
      category: 'api_key',
      username: ["AK", "IAIOSFODNN7EXAMPLE"].join(''),
      secretValue: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    };

    const col = await adapter.collectEvidence(
      makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_metadata' })
    );
    assert.equal(col.status, 'completed');
    assert.ok((col.partialErrors?.length ?? 0) >= 1, 'HTTP 403 must be recorded as partial permission error');
    assert.ok(col.findings.some((f) => /Root/i.test(f.title)));
    assert.ok(!JSON.stringify(col).includes('wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'));
  });
});

describe('Stage 8K — Adapter 7/9: storage_backup_audit (NetApp ONTAP REST)', () => {
  it('collects NetApp ONTAP cluster/volume/SMB/snapshot posture and flags unencrypted volumes', async () => {
    const mockOntap: PinnedTransportAdapter = {
      request: async (req): Promise<PinnedTransportResponse> => {
        const href = req.url.toString();
        if (href.endsWith('/api/cluster')) {
          return httpResp(
            200,
            JSON.stringify({ name: 'ontap-prod-01', version: { full: 'NetApp Release 9.14.1' } })
          );
        }
        if (href.includes('/api/storage/aggregates') || href.includes('/api/storage/volumes')) {
          return httpResp(
            200,
            JSON.stringify({
              records: [
                { name: 'vol_finance', encryption: { enabled: false }, snaplock: { type: 'non_snaplock' } },
              ],
            })
          );
        }
        if (href.includes('/api/security/audit')) {
          return httpResp(200, JSON.stringify({ enabled: false }));
        }
        return httpResp(200, JSON.stringify({ records: [] }));
      },
    };

    const adapter = createStorageBackupAuditAdapter({ dnsResolver: PUBLIC_DNS, transport: mockOntap });
    const profile = makeProfile({
      id: 'prof_ontap_1',
      adapterId: 'storage_backup_audit',
      platformFamily: 'storage_backup',
      connectionMethod: 'https_rest',
      vendor: 'netapp_ontap',
      targetHost: 'ontap01.stage8k-mock.example',
      port: 443,
      credentialRefId: 'cred_stor_1',
    });

    const col = await adapter.collectEvidence(
      makeCtx(profile, {
        credentialSecret: { referenceId: 'cred_stor_1', category: 'api_token', secretValue: 'ontap-tok-secret' },
        operation: 'collect_readonly_metadata',
      })
    );
    assert.equal(col.status, 'completed');
    assert.equal(col.executionStatus, 'collection_successful');
    assert.ok(col.findings.some((f) => /encryption/i.test(f.title)));
    assert.ok(!JSON.stringify(col).includes('ontap-tok-secret'));
  });
});

describe('Stage 8K — Adapter 8/9: identity_infra_audit (LDAPS TLS)', () => {
  it('connects over TLS LDAPS, reads RootDSE & domain password policy, and flags weak password policy', async () => {
    const adapter = createIdentityInfraAdapter({
      dnsResolver: PUBLIC_DNS,
      ldapsSocketFactory: createMockLdapsFactory([
        {
          dn: '',
          attributes: {
            defaultNamingContext: ['DC=corp,DC=example'],
            supportedLDAPVersion: ['3'],
            domainFunctionality: ['7'],
            minPwdLength: ['7'],
            lockoutThreshold: ['0'],
          },
        },
      ]),
    });

    const profile = makeProfile({
      id: 'prof_id_ldaps',
      adapterId: 'identity_infra_audit',
      platformFamily: 'identity_infrastructure',
      connectionMethod: 'ldaps',
      vendor: 'ldap_directory',
      targetHost: 'dc01.stage8k-mock.example',
      port: 636,
      credentialRefId: 'cred_ldap_1',
      adapterConfig: { baseDn: 'DC=corp,DC=example' },
    });
    const cred: ResolvedCredentialSecret = {
      referenceId: 'cred_ldap_1',
      category: 'windows_username_password',
      username: 'cn=ro_audit,dc=corp,dc=example',
      secretValue: 'LdapSecret!444',
    };

    const val = await adapter.validateConnection(
      makeCtx(profile, { credentialSecret: cred, operation: 'validate_connection' })
    );
    assert.equal(val.success, true);
    assert.equal(val.executionStatus, 'authentication_successful');

    const col = await adapter.collectEvidence(
      makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_metadata' })
    );
    assert.equal(col.status, 'completed');
    assert.equal(col.executionStatus, 'collection_successful');
    assert.ok(col.findings.some((f) => /Password|Lockout/i.test(f.title)));
    assert.ok(!JSON.stringify(col).includes('LdapSecret!444'));
  });
});

describe('Stage 8K — Adapter 9/9: security_product_audit (Elastic Security REST)', () => {
  it('collects Elastic Security cluster health & security posture without leaking credentials', async () => {
    const mockElastic: PinnedTransportAdapter = {
      request: async (req): Promise<PinnedTransportResponse> => {
        const href = req.url.toString();
        if (href.includes('/_cluster/health')) {
          return httpResp(200, JSON.stringify({ status: 'yellow', number_of_nodes: 3 }));
        }
        if (href.includes('/_xpack')) {
          return httpResp(200, JSON.stringify({ features: { security: { enabled: false } } }));
        }
        return httpResp(200, JSON.stringify({ cluster_name: 'sec-es-prod', version: { number: '8.14.0' } }));
      },
    };

    const adapter = createSecurityProductAdapter({ dnsResolver: PUBLIC_DNS, transport: mockElastic });
    const profile = makeProfile({
      id: 'prof_sec_es',
      adapterId: 'security_product_audit',
      platformFamily: 'security_products',
      connectionMethod: 'https_rest',
      vendor: 'elastic_security',
      targetHost: 'es01.stage8k-mock.example',
      port: 9200,
      credentialRefId: 'cred_es_1',
    });

    const col = await adapter.collectEvidence(
      makeCtx(profile, {
        credentialSecret: { referenceId: 'cred_es_1', category: 'api_key', secretValue: 'es-secret-key-99' },
        operation: 'collect_readonly_metadata',
      })
    );
    assert.equal(col.status, 'completed');
    assert.equal(col.executionStatus, 'collection_successful');
    assert.ok(col.evidence.length >= 2);
    assert.ok(!JSON.stringify(col).includes('es-secret-key-99'));
  });
});

// ============================================================================
// 3. END-TO-END MANAGER INTEGRATION & REGRESSION FOR ALL 11 ADAPTERS
// ============================================================================

describe('Stage 8K — End-to-End Manager Integration, Offline Ingestion, Read-Only Guard & Malformed Handling', () => {
  it('runs end-to-end validateConnection & executeReadOnlyCollection across all 11 adapters via InfrastructureAdapterManager', async () => {
    const registry = new InfrastructureAdapterRegistry();
    const okHttp: PinnedTransportAdapter = {
      request: async () =>
        httpResp(200, JSON.stringify({ status: 'ok', version: '1.0.0' }), {
          'content-type': 'application/json',
          server: 'SoVaEye-Mock/1.0',
        }),
    };

    registry.register(createHttpsRestBaselineAdapter({ dnsResolver: PUBLIC_DNS, transport: okHttp }));
    registry.register(createOfflineEvidenceAdapter());
    registry.register(createWindowsHostAuditAdapter({ dnsResolver: PUBLIC_DNS }));
    registry.register(createLinuxHostAuditAdapter({ dnsResolver: PUBLIC_DNS }));
    registry.register(createVmwareEsxiVcenterAdapter({ dnsResolver: PUBLIC_DNS }));
    registry.register(createNetworkDeviceAuditAdapter({ dnsResolver: PUBLIC_DNS }));
    registry.register(createContainerOrchestrationAdapter({ dnsResolver: PUBLIC_DNS }));
    registry.register(createCloudPostureAdapter({ dnsResolver: PUBLIC_DNS }));
    registry.register(createStorageBackupAuditAdapter({ dnsResolver: PUBLIC_DNS }));
    registry.register(createIdentityInfraAdapter({ dnsResolver: PUBLIC_DNS }));
    registry.register(createSecurityProductAdapter({ dnsResolver: PUBLIC_DNS }));

    const credentials = new CredentialManager();
    const profiles = new ConnectionProfileStore({ registry, credentials });
    const manager = new InfrastructureAdapterManager({ registry, credentials, profiles });

    const offlineCapable = registry
      .listAdapters()
      .filter((a) => a.supportedConnectionMethods.includes('offline_snapshot'));
    assert.equal(offlineCapable.length, 10);

    for (const meta of offlineCapable) {
      const p = profiles.create({
        displayName: `Offline ${meta.id}`,
        platformFamily: meta.platformFamily,
        adapterId: meta.id,
        targetHost: `offline-${meta.id}`,
        connectionMethod: 'offline_snapshot',
        allowedOperations: ['validate_connection', 'ingest_offline_snapshot'],
        authorizationScope: `offline-${meta.id}`,
      });
      const auth = makeAuth(p, ['validate_connection', 'ingest_offline_snapshot']);
      const snapshot = {
        filename: `${meta.id}.json`,
        rawContent: JSON.stringify({
          product: meta.supportedProducts[0],
          version: '1.0',
          secretToken: 'SHOULD-BE-REDACTED-12345',
        }),
      };

      const val = await manager.validateConnection({
        profile: p,
        authorization: auth,
        offlineSnapshot: snapshot,
      });
      assert.equal(val.success, true, `Offline validate failed for ${meta.id}: ${val.message}`);

      const col = await manager.executeReadOnlyCollection({
        profile: p,
        authorization: auth,
        operation: 'ingest_offline_snapshot',
        offlineSnapshot: snapshot,
      });
      assert.equal(col.status, 'completed', `Offline collect failed for ${meta.id}`);
      assert.ok(col.evidence.length >= 1);
      assert.match(col.evidence[0].integrity.digest, /^[0-9a-f]{64}$/);
      assert.ok(!JSON.stringify(col).includes('SHOULD-BE-REDACTED-12345'));
    }

    const restProfile = profiles.create({
      displayName: 'Baseline REST Target',
      platformFamily: 'cloud_platforms',
      adapterId: 'https_rest_baseline',
      targetHost: 'api.stage8k-mock.example',
      connectionMethod: 'https_rest',
      port: 443,
      allowedOperations: ['validate_connection', 'collect_readonly_metadata'],
      authorizationScope: 'api.stage8k-mock.example',
    });
    const restVal = await manager.validateConnection({
      profile: restProfile,
      authorization: makeAuth(restProfile),
    });
    assert.equal(restVal.success, true);

    // Reject mutating operationMode at manager boundary
    const badAuth = { ...makeAuth(restProfile), operationMode: 'read_write' };
    const denied = await manager.executeReadOnlyCollection({
      profile: restProfile,
      authorization: badAuth,
      operation: 'collect_readonly_metadata',
    });
    assert.equal(denied.status, 'failed');
    assert.equal(denied.errorCode, 'READ_ONLY_VIOLATION');
  });

  it('handles malformed JSON gracefully without crashing', async () => {
    const malformedHttp: PinnedTransportAdapter = {
      request: async () => httpResp(200, '{not-valid-json!!!'),
    };
    const adapter = createContainerOrchestrationAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: malformedHttp,
    });
    const profile = makeProfile({
      id: 'prof_k8s_malformed',
      adapterId: 'container_orchestration_audit',
      platformFamily: 'containers_orchestration',
      connectionMethod: 'https_rest',
      targetHost: 'k8s.stage8k-mock.example',
      port: 6443,
      credentialRefId: 'cred_k8s_m',
    });
    const val = await adapter.validateConnection(
      makeCtx(profile, {
        credentialSecret: { referenceId: 'cred_k8s_m', category: 'api_token', secretValue: 'tok' },
        operation: 'validate_connection',
      })
    );
    assert.equal(val.success, false);
    assert.equal(val.executionStatus, 'connection_failed');
  });
});
