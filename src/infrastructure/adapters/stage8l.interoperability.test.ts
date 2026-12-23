import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import tls from 'node:tls';
import { EventEmitter } from 'node:events';
import ssh2 from 'ssh2';
import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type PinnedTransportResponse,
} from '../../network/safeHttpClient.ts';
import {
  ConnectionProfileStore,
  CredentialManager,
  InfrastructureAdapterManager,
  LdapsReadOnlyTransport,
  PLATFORM_FAMILIES,
  SshReadOnlyTransport,
  WinRmHttpsReadOnlyTransport,
  assertSafeKubernetesReadOnlyPath,
  computeSshHostKeySha256,
  createCloudPostureAdapter,
  createContainerOrchestrationAdapter,
  createDefaultInfrastructureRegistry,
  createHttpsRestBaselineAdapter,
  createIdentityInfraAdapter,
  createLinuxHostAuditAdapter,
  createNetworkDeviceAuditAdapter,
  createSecurityProductAdapter,
  createStorageBackupAuditAdapter,
  createVmwareEsxiVcenterAdapter,
  createWindowsHostAuditAdapter,
  paginateReadOnlyJson,
  validateWinRmTransportConfig,
  type InfrastructureAssessmentContext,
  type InfrastructureAuthorization,
  type InfrastructureConnectionProfile,
  type InfrastructureOperation,
  type LdapsTlsSocketFactory,
  type ResolvedCredentialSecret,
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

function mockHttp(
  fn: (req: PinnedTransportRequestOptions) => Promise<PinnedTransportResponse> | PinnedTransportResponse
): PinnedTransportAdapter {
  return {
    request: async (options) => fn(options),
  };
}

function makeAuth(
  profile: InfrastructureConnectionProfile,
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  return {
    id: `auth_${profile.id}`,
    targetScope: profile.authorizationScope,
    platformScope: [profile.platformFamily],
    allowedConnectionMethods: [profile.connectionMethod],
    permittedOperations: [...profile.allowedOperations],
    expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    authorizingIdentity: 'stage8l-validator@org.example',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-STAGE8L-VAL',
    createdAt: new Date().toISOString(),
    ...overrides,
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
    displayName: `Stage8L ${overrides.adapterId}`,
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 4000,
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
    signal?: AbortSignal;
    authorization?: InfrastructureAuthorization;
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
    authorization: opts.authorization ?? makeAuth(profile),
    credentialSecret: opts.credentialSecret ?? null,
    signal: opts.signal ?? new AbortController().signal,
    operation: opts.operation ?? 'collect_readonly_config',
  };
}

// --- Pure-Node Ephemeral Self-Signed X.509 Certificate Generator (zero shell deps) ---
function derLen(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
function derSeq(items: Buffer[]): Buffer {
  return derTlv(0x30, Buffer.concat(items));
}
function derSet(items: Buffer[]): Buffer {
  return derTlv(0x31, Buffer.concat(items));
}
function derInt(buf: Buffer): Buffer {
  const padded = buf[0] & 0x80 ? Buffer.concat([Buffer.from([0x00]), buf]) : buf;
  return derTlv(0x02, padded);
}
function derBitString(buf: Buffer): Buffer {
  return derTlv(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}
function derOid(oid: number[]): Buffer {
  const out: number[] = [oid[0] * 40 + oid[1]];
  for (let i = 2; i < oid.length; i++) {
    let v = oid[i];
    const tmp: number[] = [v & 0x7f];
    v >>= 7;
    while (v > 0) {
      tmp.unshift((v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.push(...tmp);
  }
  return derTlv(0x06, Buffer.from(out));
}
function derUtcTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, '0');
  const s =
    String(date.getUTCFullYear()).slice(-2) +
    pad(date.getUTCMonth() + 1) +
    pad(date.getUTCDate()) +
    pad(date.getUTCHours()) +
    pad(date.getUTCMinutes()) +
    pad(date.getUTCSeconds()) +
    'Z';
  return derTlv(0x17, Buffer.from(s, 'ascii'));
}
function generateSelfSignedCertPem(commonName: string): { keyPem: string; certPem: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const keyPem = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;

  const sha256WithRsaAlg = derSeq([
    derOid([1, 2, 840, 113549, 1, 1, 11]),
    Buffer.from([0x05, 0x00]),
  ]);
  const dn = derSeq([
    derSet([derSeq([derOid([2, 5, 4, 3]), derTlv(0x0c, Buffer.from(commonName, 'utf8'))])]),
  ]);
  const now = new Date(Date.now() - 60_000);
  const later = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const tbs = derSeq([
    derTlv(0xa0, derInt(Buffer.from([0x02]))),
    derInt(crypto.randomBytes(8)),
    sha256WithRsaAlg,
    dn,
    derSeq([derUtcTime(now), derUtcTime(later)]),
    dn,
    spkiDer,
  ]);
  const sig = crypto.sign('sha256', tbs, privateKey);
  const certDer = derSeq([tbs, sha256WithRsaAlg, derBitString(sig)]);
  const b64 = certDer.toString('base64').match(/.{1,64}/g)!.join('\n');
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
  return { keyPem, certPem };
}

// --- Real Local Loopback SSH2 Server Helper ---
async function startLoopbackSshServer(params: {
  readonly expectedUser: string;
  readonly expectedPassword: string;
  readonly commandOutputs: Readonly<Record<string, string>>;
}): Promise<{
  readonly port: number;
  readonly hostKeySha256: string;
  readonly executedCommands: string[];
  close(): Promise<void>;
}> {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const hostKeyPem = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
  const parsed = ssh2.utils.parseKey(hostKeyPem);
  if (parsed instanceof Error || Array.isArray(parsed)) {
    throw new Error('Failed to parse generated loopback SSH host key.');
  }
  const pubKeyBlob = parsed.getPublicSSH();
  const hostKeySha256 = computeSshHostKeySha256(pubKeyBlob);
  const executedCommands: string[] = [];

  const server = new ssh2.Server({ hostKeys: [hostKeyPem] }, (client) => {
    client.on('authentication', (ctx) => {
      if (
        ctx.method === 'password' &&
        ctx.username === params.expectedUser &&
        ctx.password === params.expectedPassword
      ) {
        ctx.accept();
      } else {
        ctx.reject(['password']);
      }
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('exec', (acceptExec, _rejectExec, info) => {
          const cmd = info.command;
          executedCommands.push(cmd);
          const stream = acceptExec();
          let matched = '';
          for (const [needle, output] of Object.entries(params.commandOutputs)) {
            if (cmd.includes(needle)) {
              matched = output;
              break;
            }
          }
          stream.write(matched);
          stream.exit(0);
          stream.end();
        });
      });
    });
    client.on('error', () => {
      // Expected on rejected host key / aborted socket tests
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind loopback SSH server.');
  }

  return {
    port: addr.port,
    hostKeySha256,
    executedCommands,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
}

describe('Stage 8L — Authoritative 11-Adapter Verification Contract & Tier Honesty', () => {
  it('enforces exact 11/11 implemented counts with honest separated verification tiers (0 staging, 0 live vendor)', () => {
    const registry = createDefaultInfrastructureRegistry();
    const all = registry.listAdapters();
    const implemented = all.filter((a) => a.executable && a.implementationStatus === 'implemented');
    const planned = all.filter((a) => !a.executable);
    assert.equal(all.length, 11);
    assert.equal(implemented.length, 11);
    assert.equal(planned.length, 0);

    let unitCount = 0;
    let mockCount = 0;
    let loopbackCount = 0;
    let stagingCount = 0;
    let vendorCount = 0;

    const loopbackIds: string[] = [];
    for (const adapter of implemented) {
      const vs = adapter.verificationStatus;
      assert.ok(vs, `Adapter ${adapter.id} must declare verificationStatus`);
      assert.ok(
        vs.verificationTier === 'mock_verified' || vs.verificationTier === 'loopback_verified',
        `Adapter ${adapter.id} must have mock_verified or loopback_verified tier`
      );
      assert.equal(vs.stagingVerified, false, `${adapter.id} must not claim stagingVerified`);
      assert.equal(
        vs.realVendorIntegrationTested,
        false,
        `${adapter.id} must not claim realVendorIntegrationTested`
      );
      assert.equal(
        vs.lastSuccessfulValidationAt,
        null,
        `${adapter.id} must not fabricate lastSuccessfulValidationAt`
      );
      assert.ok(
        Array.isArray(vs.supportedVendorVersions) && vs.supportedVendorVersions.length > 0,
        `${adapter.id} must list supportedVendorVersions`
      );

      if (vs.unitTested) unitCount++;
      if (vs.mockIntegrationTested) mockCount++;
      if (vs.loopbackIntegrationTested) {
        loopbackCount++;
        loopbackIds.push(adapter.id);
      }
      if (vs.stagingVerified) stagingCount++;
      if (vs.realVendorIntegrationTested) vendorCount++;
    }

    assert.equal(unitCount, 11);
    assert.equal(mockCount, 11);
    assert.equal(loopbackCount, 3);
    assert.deepEqual(loopbackIds.sort(), [
      'identity_infra_audit',
      'linux_host_audit',
      'network_device_audit',
    ]);
    assert.equal(stagingCount, 0);
    assert.equal(vendorCount, 0);

    // Verify PLATFORM_FAMILIES matches implemented vendor specs without unimplemented vendor claims
    const storageFam = PLATFORM_FAMILIES.find((f) => f.id === 'storage_backup');
    assert.ok(storageFam);
    assert.ok(!storageFam.exampleProducts.some((p) => /TrueNAS|Synology/i.test(p)));
    const secFam = PLATFORM_FAMILIES.find((f) => f.id === 'security_products');
    assert.ok(secFam);
    assert.ok(!secFam.exampleProducts.some((p) => /Wazuh/i.test(p)));
  });
});

describe('Stage 8L — Real Local Loopback Protocol Server Tests (SSH2 + TLS)', () => {
  it('validates and collects Linux host posture over a real loopback ssh2.Server with strict SHA-256 host-key pinning', async () => {
    const sshSecret = 'Stage8L-Ssh-Pass-Secret-9981';
    const srv = await startLoopbackSshServer({
      expectedUser: 'sova-audit',
      expectedPassword: sshSecret,
      commandOutputs: {
        'os-release': 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nVERSION_ID="24.04"\n',
        'uname -a': 'Linux srv-loopback 6.8.0-45-generic x86_64 GNU/Linux\n',
        sshd_config: 'PermitRootLogin yes\nPasswordAuthentication no\n',
        sysctl: 'net.ipv4.ip_forward = 0\n',
        systemctl: 'ssh.service loaded active running\n',
        'ss -tuln': 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n',
        ufw: 'Status: active\n',
      },
    });

    try {
      const adapter = createLinuxHostAuditAdapter({
        connectHostOverride: '127.0.0.1',
      });
      const profile = makeProfile({
        id: 'prof_linux_loopback',
        adapterId: 'linux_host_audit',
        platformFamily: 'linux',
        connectionMethod: 'ssh',
        targetHost: 'linux-loopback.stage8l.example',
        port: srv.port,
        sshHostKeyRef: {
          algorithm: 'rsa-sha2-256',
          fingerprintSha256: srv.hostKeySha256,
          enrolledAt: new Date().toISOString(),
          strictHostKeyChecking: true,
        },
      });
      const cred: ResolvedCredentialSecret = {
        referenceId: 'cred_linux_lb',
        category: 'ssh_password',
        username: 'sova-audit',
        secretValue: sshSecret,
      };

      const val = await adapter.validateConnection(
        makeCtx(profile, { credentialSecret: cred, operation: 'validate_connection' })
      );
      assert.equal(val.success, true, `Expected loopback SSH validation pass: ${val.message}`);
      assert.equal(val.platformIdentity?.product, 'Ubuntu 24.04.1 LTS');

      const res = await adapter.collectEvidence(
        makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_config' })
      );
      assert.equal(res.status, 'completed');
      assert.equal(res.executionStatus, 'collection_successful');
      assert.ok(res.evidence.length >= 4);
      assert.ok(res.findings.some((f) => f.ruleId === 'LIN-BASE-SSH-ROOT-LOGIN'));
      assert.ok(!JSON.stringify(res).includes(sshSecret), 'SSH password must never leak into output');

      // Failure Mode #5: Incorrect SSH host key MUST fail closed against real loopback ssh2.Server
      const wrongFpProfile: InfrastructureConnectionProfile = {
        ...profile,
        sshHostKeyRef: {
          algorithm: 'rsa-sha2-256',
          fingerprintSha256: 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
          enrolledAt: new Date().toISOString(),
          strictHostKeyChecking: true,
        },
      };
      const badFpVal = await adapter.validateConnection(
        makeCtx(wrongFpProfile, { credentialSecret: cred, operation: 'validate_connection' })
      );
      assert.equal(badFpVal.success, false);
      assert.equal(badFpVal.code, 'SSH_HOST_KEY_MISMATCH');

      // Failure Mode #1: Invalid SSH credentials against real loopback ssh2.Server
      const badCredVal = await adapter.validateConnection(
        makeCtx(profile, {
          credentialSecret: { ...cred, secretValue: 'Wrong-Pass-Do-Not-Leak-4411' },
          operation: 'validate_connection',
        })
      );
      assert.equal(badCredVal.success, false);
      assert.equal(badCredVal.code, 'AUTHENTICATION_FAILED');
      assert.ok(!JSON.stringify(badCredVal).includes('Wrong-Pass-Do-Not-Leak-4411'));
    } finally {
      await srv.close();
    }
  });

  it('validates and collects Cisco IOS-XE network device posture over a real loopback ssh2.Server', async () => {
    const netSecret = 'Stage8L-Cisco-RO-Secret-7722';
    const srv = await startLoopbackSshServer({
      expectedUser: 'net-ro',
      expectedPassword: netSecret,
      commandOutputs: {
        'show version': 'Cisco IOS XE Software, Version 17.09.04a\n',
        'show ip interface brief': 'GigabitEthernet0/0 192.0.2.1 YES manual up up\n',
        'show ip http server status': 'HTTP server status: Enabled\nHTTP secure server status: Enabled\n',
        'show ntp status': 'Clock is synchronized, stratum 2\n',
        'show logging': 'Trap logging: level informational\n',
      },
    });

    try {
      const adapter = createNetworkDeviceAuditAdapter({
        sshConnectHostOverride: '127.0.0.1',
      });
      const profile = makeProfile({
        id: 'prof_cisco_loopback',
        adapterId: 'network_device_audit',
        platformFamily: 'network_devices',
        connectionMethod: 'ssh',
        vendor: 'cisco_ios_xe',
        targetHost: 'core-sw1.stage8l.example',
        port: srv.port,
        sshHostKeyRef: {
          algorithm: 'rsa-sha2-256',
          fingerprintSha256: srv.hostKeySha256,
          enrolledAt: new Date().toISOString(),
          strictHostKeyChecking: true,
        },
      });
      const cred: ResolvedCredentialSecret = {
        referenceId: 'cred_cisco_lb',
        category: 'ssh_password',
        username: 'net-ro',
        secretValue: netSecret,
      };

      const val = await adapter.validateConnection(
        makeCtx(profile, { credentialSecret: cred, operation: 'validate_connection' })
      );
      assert.equal(val.success, true, `Expected Cisco SSH loopback validation pass: ${val.message}`);

      const res = await adapter.collectEvidence(
        makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_config' })
      );
      assert.equal(res.status, 'completed');
      assert.ok(res.findings.some((f) => f.ruleId === 'NET-BASE-PLAINTEXT-MGMT'));
      assert.ok(srv.executedCommands.every((c) => c.startsWith('show ')));
      assert.ok(!JSON.stringify(res).includes(netSecret));
    } finally {
      await srv.close();
    }
  });

  it('rejects an untrusted self-signed TLS certificate over a real loopback tls.createServer (Failure Mode #4)', async () => {
    const { keyPem, certPem } = generateSelfSignedCertPem('dc1.stage8l.example');
    const tlsServer = tls.createServer({ key: keyPem, cert: certPem }, (socket) => {
      socket.on('error', () => {
        // Expected on client-side TLS rejection
      });
    });

    await new Promise<void>((resolve, reject) => {
      tlsServer.once('error', reject);
      tlsServer.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = tlsServer.address();
    assert.ok(addr && typeof addr !== 'string');

    try {
      const ldapsSecret = 'Stage8L-Ldaps-Bind-Secret-5544';
      const adapter = createIdentityInfraAdapter({
        ldapsConnectHostOverride: '127.0.0.1',
      });
      const profile = makeProfile({
        id: 'prof_ldaps_untrusted_tls',
        adapterId: 'identity_infra_audit',
        platformFamily: 'identity_infrastructure',
        connectionMethod: 'ldaps',
        vendor: 'active_directory',
        targetHost: 'dc1.stage8l.example',
        port: addr.port,
      });

      const val = await adapter.validateConnection(
        makeCtx(profile, {
          credentialSecret: {
            referenceId: 'cred_ldaps_tls',
            category: 'windows_username_password',
            username: 'CN=sova-ro,DC=stage8l,DC=example',
            secretValue: ldapsSecret,
          },
          operation: 'validate_connection',
        })
      );

      assert.equal(val.success, false, 'Untrusted self-signed TLS cert MUST fail closed');
      assert.equal(val.code, 'CONNECTION_FAILED');
      assert.match(val.message, /TLS certificate verification failed/i);
      assert.ok(!JSON.stringify(val).includes(ldapsSecret));
    } finally {
      await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
    }
  });
});

describe('Stage 8L — Comprehensive 12 Failure & Permission Modes', () => {
  it('handles HTTP 401 (invalid/expired creds), HTTP 403 (insufficient permissions), and HTTP 429 (rate limiting) cleanly on https_rest_baseline', async () => {
    const tokenSecret = 'Bearer-Stage8L-Secret-123456';
    const profile = makeProfile({
      id: 'prof_https_modes',
      adapterId: 'https_rest_baseline',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'https_rest',
      targetHost: 'api.stage8l.example',
      adapterConfig: { healthPath: '/health', metadataPath: '/metadata' },
    });
    const cred: ResolvedCredentialSecret = {
      referenceId: 'cred_https_1',
      category: 'api_token',
      secretValue: tokenSecret,
    };

    // Mode 1 & 2: Invalid / expired credentials (HTTP 401)
    const adapter401 = createHttpsRestBaselineAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: mockHttp(() => httpResp(401, '{"error":"token_expired"}')),
    });
    const val401 = await adapter401.validateConnection(
      makeCtx(profile, { credentialSecret: cred, operation: 'validate_connection' })
    );
    assert.equal(val401.success, false);
    assert.equal(val401.code, 'AUTHENTICATION_FAILED');
    const col401 = await adapter401.collectEvidence(
      makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_metadata' })
    );
    assert.equal(col401.status, 'failed');
    assert.equal(col401.errorCode, 'AUTHENTICATION_FAILED');
    assert.ok(!JSON.stringify(col401).includes(tokenSecret));

    // Mode 3: Insufficient read-only permissions (HTTP 403) — MUST NOT false pass
    const adapter403 = createHttpsRestBaselineAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: mockHttp(() => httpResp(403, '{"error":"forbidden"}')),
    });
    const val403 = await adapter403.validateConnection(
      makeCtx(profile, { credentialSecret: cred, operation: 'validate_connection' })
    );
    assert.equal(val403.success, false);
    assert.equal(val403.code, 'INSUFFICIENT_PERMISSIONS');
    assert.equal(val403.executionStatus, 'insufficient_evidence');
    const col403 = await adapter403.collectEvidence(
      makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_metadata' })
    );
    assert.equal(col403.status, 'failed');
    assert.equal(col403.executionStatus, 'insufficient_evidence');
    assert.equal(col403.errorCode, 'INSUFFICIENT_PERMISSIONS');

    // Mode 9: API Rate Limiting (HTTP 429)
    const adapter429 = createHttpsRestBaselineAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: mockHttp(() =>
        httpResp(429, '{"error":"rate_limited"}', {
          'content-type': 'application/json',
          'retry-after': '30',
        })
      ),
    });
    const val429 = await adapter429.validateConnection(
      makeCtx(profile, { credentialSecret: cred, operation: 'validate_connection' })
    );
    assert.equal(val429.success, false);
    assert.equal(val429.code, 'RATE_LIMITED');
    assert.match(val429.message, /429/);
    const col429 = await adapter429.collectEvidence(
      makeCtx(profile, { credentialSecret: cred, operation: 'collect_readonly_metadata' })
    );
    assert.equal(col429.status, 'failed');
    assert.equal(col429.errorCode, 'RATE_LIMITED');
  });

  it('rejects expired authorization records and scope mismatches in InfrastructureAdapterManager (Failure Mode #2 & Security Regression)', async () => {
    const registry = createDefaultInfrastructureRegistry();
    const credentials = new CredentialManager();
    const profiles = new ConnectionProfileStore({ registry, credentials });
    const manager = new InfrastructureAdapterManager({ registry, credentials, profiles });

    const created = profiles.create({
      displayName: 'Scope Auth Check',
      adapterId: 'https_rest_baseline',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'https_rest',
      targetHost: 'alpha.stage8l.example',
      authorizationScope: 'alpha.stage8l.example',
    });

    // Expired authorization
    const expiredAuth = makeAuth(created, {
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });
    const expiredRes = await manager.validateConnection({
      profile: created,
      authorization: expiredAuth,
    });
    assert.equal(expiredRes.success, false);
    assert.match(expiredRes.message, /expired/i);

    // Scope mismatch (authorization is for beta.stage8l.example, target is alpha.stage8l.example)
    const wrongScopeAuth = makeAuth(created, { targetScope: 'beta.stage8l.example' });
    const wrongScopeRes = await manager.validateConnection({
      profile: created,
      authorization: wrongScopeAuth,
    });
    assert.equal(wrongScopeRes.success, false);
    assert.match(wrongScopeRes.message, /scope/i);
  });

  it('enforces TLS verification rejection when disabled in config (Failure Mode #4)', async () => {
    const adapter = createHttpsRestBaselineAdapter({ dnsResolver: PUBLIC_DNS });
    const insecureProfile = makeProfile({
      id: 'prof_insecure_tls',
      adapterId: 'https_rest_baseline',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'https_rest',
      targetHost: 'api.stage8l.example',
      tlsSettings: { verifyCertificates: false, allowSelfSigned: false },
    });
    const res = await adapter.validateConnection(
      makeCtx(insecureProfile, { operation: 'validate_connection' })
    );
    assert.equal(res.success, false);
    assert.equal(res.code, 'TLS_VERIFICATION_REQUIRED');

    const winrmCheck = validateWinRmTransportConfig({
      host: 'win1.stage8l.example',
      port: 5985,
      useHttps: false as unknown as true,
      verifyServerCertificate: false as unknown as true,
      authMethod: 'windows_username_password',
      connectTimeoutMs: 5000,
      operationTimeoutMs: 5000,
    });
    assert.equal(winrmCheck.valid, false);
    assert.ok(winrmCheck.errors.length >= 3);
  });

  it('explicitly returns unsupported for unknown vendors across multi-vendor adapters (Failure Mode #6)', async () => {
    const cases = [
      {
        adapter: createNetworkDeviceAuditAdapter({ dnsResolver: PUBLIC_DNS }),
        profile: makeProfile({
          id: 'u_net',
          adapterId: 'network_device_audit',
          platformFamily: 'network_devices',
          connectionMethod: 'https_rest',
          vendor: 'palo_alto_panos',
          targetHost: 'fw.stage8l.example',
        }),
      },
      {
        adapter: createCloudPostureAdapter({ dnsResolver: PUBLIC_DNS }),
        profile: makeProfile({
          id: 'u_cld',
          adapterId: 'cloud_posture_audit',
          platformFamily: 'cloud_platforms',
          connectionMethod: 'https_rest',
          vendor: 'oracle_cloud',
          targetHost: 'oci.stage8l.example',
        }),
      },
      {
        adapter: createStorageBackupAuditAdapter({ dnsResolver: PUBLIC_DNS }),
        profile: makeProfile({
          id: 'u_str',
          adapterId: 'storage_backup_audit',
          platformFamily: 'storage_backup',
          connectionMethod: 'https_rest',
          vendor: 'truenas_scale',
          targetHost: 'nas.stage8l.example',
        }),
      },
      {
        adapter: createIdentityInfraAdapter({ dnsResolver: PUBLIC_DNS }),
        profile: makeProfile({
          id: 'u_id',
          adapterId: 'identity_infra_audit',
          platformFamily: 'identity_infrastructure',
          connectionMethod: 'https_rest',
          vendor: 'okta_cloud',
          targetHost: 'id.stage8l.example',
        }),
      },
      {
        adapter: createSecurityProductAdapter({ dnsResolver: PUBLIC_DNS }),
        profile: makeProfile({
          id: 'u_sec',
          adapterId: 'security_product_audit',
          platformFamily: 'security_products',
          connectionMethod: 'https_rest',
          vendor: 'wazuh_siem',
          targetHost: 'siem.stage8l.example',
        }),
      },
    ];

    for (const c of cases) {
      const val = await c.adapter.validateConnection(
        makeCtx(c.profile, { operation: 'validate_connection' })
      );
      assert.equal(val.success, false);
      assert.equal(val.executionStatus, 'unsupported');
      assert.equal(val.code, 'UNSUPPORTED_VENDOR');
    }
  });

  it('handles unreachable targets (DNS failure), timeouts, malformed responses, pagination failures, and cancellation (Failure Modes #7, #8, #10, #11, #12)', async () => {
    const cred: ResolvedCredentialSecret = {
      referenceId: 'cred_fail_modes',
      category: 'api_token',
      secretValue: 'Stage8L-FailMode-Token-9012',
    };

    // Mode 7: Unreachable target (DNS resolution error)
    const unreachableDns: DnsResolverAdapter = {
      resolve4: async () => {
        throw new Error('ENOTFOUND unreachable.stage8l.example');
      },
      resolve6: async () => [],
    };
    const k8sUnreach = createContainerOrchestrationAdapter({ dnsResolver: unreachableDns });
    const k8sProfile = makeProfile({
      id: 'prof_k8s_modes',
      adapterId: 'container_orchestration_audit',
      platformFamily: 'containers_orchestration',
      connectionMethod: 'https_rest',
      targetHost: 'k8s.stage8l.example',
      port: 6443,
    });
    const unreachVal = await k8sUnreach.validateConnection(
      makeCtx(k8sProfile, { credentialSecret: cred, operation: 'validate_connection' })
    );
    assert.equal(unreachVal.success, false);
    assert.equal(unreachVal.failedStage, 'reachability');
    assert.ok(!JSON.stringify(unreachVal).includes(cred.secretValue));

    // Mode 8: Timeout
    const k8sTimeout = createContainerOrchestrationAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: mockHttp(() => {
        throw new SafeNetworkError('REQUEST_TIMEOUT', 504, 'Target request timed out after 1000ms.');
      }),
    });
    const timeoutVal = await k8sTimeout.validateConnection(
      makeCtx(k8sProfile, { credentialSecret: cred, operation: 'validate_connection' })
    );
    assert.equal(timeoutVal.success, false);
    assert.equal(timeoutVal.code, 'REQUEST_TIMEOUT');

    // Mode 10a: Malformed JSON response on Kubernetes & vSphere
    const malformedK8s = createContainerOrchestrationAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: mockHttp(() => httpResp(200, '<<<not-valid-json>>>')),
    });
    const malformedVal = await malformedK8s.validateConnection(
      makeCtx(k8sProfile, { credentialSecret: cred, operation: 'validate_connection' })
    );
    assert.equal(malformedVal.success, false);
    assert.equal(malformedVal.code, 'MALFORMED_RESPONSE');

    const malformedVm = createVmwareEsxiVcenterAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: mockHttp(() => httpResp(200, 'NOT_JSON')),
    });
    const vmProfile = makeProfile({
      id: 'prof_vm_malformed',
      adapterId: 'vmware_esxi_vcenter',
      platformFamily: 'vmware',
      connectionMethod: 'https_rest',
      targetHost: 'vcenter.stage8l.example',
    });
    const vmVal = await malformedVm.validateConnection(
      makeCtx(vmProfile, {
        credentialSecret: {
          referenceId: 'c_vm',
          category: 'windows_username_password',
          username: 'ro@vsphere.local',
          secretValue: 'Vm-Secret-4433',
        },
        operation: 'validate_connection',
      })
    );
    assert.equal(vmVal.success, false);
    assert.equal(vmVal.code, 'MALFORMED_RESPONSE');
    assert.ok(!JSON.stringify(vmVal).includes('Vm-Secret-4433'));

    // Mode 10b: Malformed non-BER bytes on LDAPS
    const badBerSocketFactory: LdapsTlsSocketFactory = () => {
      const ee = new EventEmitter() as unknown as tls.TLSSocket;
      Object.assign(ee, {
        destroyed: false,
        writable: true,
        write: () => {
          setImmediate(() => ee.emit('data', Buffer.from([0xff, 0x00, 0xde, 0xad])));
          return true;
        },
        end: () => ee,
        destroy: () => {
          (ee as unknown as { destroyed: boolean }).destroyed = true;
          return ee;
        },
      });
      setImmediate(() => ee.emit('secureConnect'));
      return ee;
    };
    const ldapsBadBer = new LdapsReadOnlyTransport({
      config: {
        host: 'dc.stage8l.example',
        port: 636,
        useTls: true,
        verifyServerCertificate: true,
        connectTimeoutMs: 3000,
        queryTimeoutMs: 3000,
      },
      credential: {
        referenceId: 'c_ldap',
        category: 'windows_username_password',
        username: 'CN=ro,DC=example',
        secretValue: 'Ldap-Secret-8811',
      },
      tlsSocketFactory: badBerSocketFactory,
      connectHostOverride: '127.0.0.1',
    });
    await assert.rejects(() => ldapsBadBer.connectAndBind(), (err: unknown) => {
      const e = err as { code?: string };
      return e.code === 'MALFORMED_LDAP_RESPONSE';
    });
    await ldapsBadBer.unbindAndClose();

    // Mode 11: Pagination failure mid-stream (page 1 ok, page 2 HTTP 500)
    let pageCalls = 0;
    const pagedRes = await paginateReadOnlyJson<{ name: string }>({
      initialPath: '/api/v1/pods?limit=2',
      maxPages: 5,
      maxItems: 100,
      fetchPage: async () => {
        pageCalls++;
        if (pageCalls === 1) {
          return {
            statusCode: 200,
            body: JSON.stringify({
              items: [{ name: 'pod-a' }, { name: 'pod-b' }],
              metadata: { continue: 'page2-tok' },
            }),
          };
        }
        return { statusCode: 500, body: '{"error":"internal_server_error"}' };
      },
      extractPage: (parsed) => ({
        items: (parsed.items as { name: string }[]) ?? [],
        nextPath:
          (parsed.metadata as { continue?: string } | undefined)?.continue
            ? '/api/v1/pods?limit=2&continue=page2-tok'
            : null,
      }),
    });
    assert.equal(pagedRes.pagesFetched, 2);
    assert.equal(pagedRes.lastStatusCode, 500);
    assert.equal(pagedRes.items.length, 2);

    // Mode 12: Cancellation during collection (AbortController)
    const abortCtrl = new AbortController();
    abortCtrl.abort();
    const k8sAbort = createContainerOrchestrationAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: mockHttp(() => httpResp(200, '{"gitVersion":"v1.30.1"}')),
    });
    const abortRes = await k8sAbort.collectEvidence(
      makeCtx(k8sProfile, {
        credentialSecret: cred,
        signal: abortCtrl.signal,
        operation: 'collect_readonly_metadata',
      })
    );
    assert.equal(abortRes.status, 'failed');
    assert.equal(abortRes.errorCode, 'ABORTED');
  });

  it('guarantees WinRM shell Delete cleanup even when command execution fails (Failure Mode #12 / Cleanup)', async () => {
    const soapActions: string[] = [];
    const winrmTransport = new WinRmHttpsReadOnlyTransport({
      config: {
        host: 'win-cleanup.stage8l.example',
        port: 5986,
        useHttps: true,
        verifyServerCertificate: true,
        authMethod: 'windows_username_password',
        connectTimeoutMs: 4000,
        operationTimeoutMs: 4000,
      },
      credential: {
        referenceId: 'c_win_clean',
        category: 'windows_username_password',
        username: 'audit-ro',
        secretValue: 'WinRm-Clean-Secret-3344',
      },
      dnsResolver: PUBLIC_DNS,
      transport: mockHttp((req) => {
        const body = req.body ?? '';
        if (body.includes('transfer/Create')) {
          soapActions.push('Create');
          return httpResp(
            200,
            '<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SHELL-8L-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>'
          );
        }
        if (body.includes('windows/shell/Command')) {
          soapActions.push('Command');
          return httpResp(200, '<s:Envelope><s:Body><rsp:Malformed/></s:Body></s:Envelope>');
        }
        if (body.includes('transfer/Delete')) {
          soapActions.push('Delete');
          return httpResp(200, '<s:Envelope><s:Body/></s:Envelope>');
        }
        return httpResp(500, '');
      }),
    });

    await assert.rejects(
      () =>
        winrmTransport.executeAllowlistedOperation('os_info', {
          os_info: {
            id: 'os_info',
            script: 'Get-ComputerInfo | ConvertTo-Json',
            description: 'Read-only OS info',
            readOnly: true,
          },
        }),
      /CommandId/i
    );
    assert.deepEqual(soapActions, ['Create', 'Command', 'Delete']);
  });
});

describe('Stage 8L — Security Regressions & Zero Cross-Target Evidence Leakage', () => {
  it('isolates concurrent multi-target evidence collection with zero cross-target leakage and valid SHA-256 digests', async () => {
    const secretA = 'Alpha-Secret-Token-11111';
    const secretB = 'Beta-Secret-Token-22222';
    const markerA = 'MARKER_ALPHA_ONLY_9001';
    const markerB = 'MARKER_BETA_ONLY_9002';

    const sharedTransport = mockHttp((req) => {
      if (req.url.hostname === 'alpha.stage8l.example') {
        return httpResp(
          200,
          JSON.stringify({
            product: 'AlphaGateway',
            version: '1.0',
            marker: markerA,
            echoedSecret: secretA,
          }),
          { 'content-type': 'application/json', server: 'AlphaGW/1.0' }
        );
      }
      if (req.url.hostname === 'beta.stage8l.example') {
        return httpResp(
          200,
          JSON.stringify({
            product: 'BetaGateway',
            version: '2.0',
            marker: markerB,
            echoedSecret: secretB,
          }),
          { 'content-type': 'application/json', server: 'BetaGW/2.0' }
        );
      }
      return httpResp(404, '{}');
    });

    const adapter = createHttpsRestBaselineAdapter({
      dnsResolver: PUBLIC_DNS,
      transport: sharedTransport,
    });

    const profileA = makeProfile({
      id: 'prof_alpha',
      adapterId: 'https_rest_baseline',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'https_rest',
      targetHost: 'alpha.stage8l.example',
      adapterConfig: { metadataPath: '/meta' },
    });
    const profileB = makeProfile({
      id: 'prof_beta',
      adapterId: 'https_rest_baseline',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'https_rest',
      targetHost: 'beta.stage8l.example',
      adapterConfig: { metadataPath: '/meta' },
    });

    const [resA, resB] = await Promise.all([
      adapter.collectEvidence(
        makeCtx(profileA, {
          credentialSecret: {
            referenceId: 'cred_a',
            category: 'api_token',
            secretValue: secretA,
          },
          operation: 'collect_readonly_metadata',
        })
      ),
      adapter.collectEvidence(
        makeCtx(profileB, {
          credentialSecret: {
            referenceId: 'cred_b',
            category: 'api_token',
            secretValue: secretB,
          },
          operation: 'collect_readonly_metadata',
        })
      ),
    ]);

    assert.equal(resA.status, 'completed');
    assert.equal(resB.status, 'completed');
    assert.equal(resA.assetId, 'asset_prof_alpha');
    assert.equal(resB.assetId, 'asset_prof_beta');

    const jsonA = JSON.stringify(resA);
    const jsonB = JSON.stringify(resB);

    // Zero cross-target data leakage
    assert.ok(jsonA.includes(markerA));
    assert.ok(!jsonA.includes(markerB), 'Target A result MUST NOT contain Target B data');
    assert.ok(jsonB.includes(markerB));
    assert.ok(!jsonB.includes(markerA), 'Target B result MUST NOT contain Target A data');

    // Zero secret leakage
    assert.ok(!jsonA.includes(secretA) && !jsonA.includes(secretB));
    assert.ok(!jsonB.includes(secretA) && !jsonB.includes(secretB));

    // Evidence SHA-256 integrity verified for every item
    for (const ev of [...resA.evidence, ...resB.evidence]) {
      const expected = crypto
        .createHash('sha256')
        .update(JSON.stringify(ev.content), 'utf8')
        .digest('hex');
      assert.equal(ev.integrity.algorithm, 'sha256');
      assert.equal(ev.integrity.digest, expected);
    }
  });

  it('enforces read-only safety guards across Kubernetes, SSH, WinRM, and LDAPS', async () => {
    // Kubernetes blocks /secrets and /exec
    assert.throws(() => assertSafeKubernetesReadOnlyPath('/api/v1/secrets'), /prohibited/i);
    assert.throws(
      () => assertSafeKubernetesReadOnlyPath('/api/v1/namespaces/default/pods/p1/exec'),
      /prohibited/i
    );

    // SSH blocks non-allowlisted and mutating commands
    const ssh = new SshReadOnlyTransport({
      config: {
        host: 'linux.stage8l.example',
        port: 22,
        username: 'audit',
        authMethod: 'ssh_password',
        hostKey: {
          algorithm: 'ssh-ed25519',
          fingerprintSha256: VALID_SSH_FP,
          enrolledAt: new Date().toISOString(),
          strictHostKeyChecking: true,
        },
        connectTimeoutMs: 3000,
        commandTimeoutMs: 3000,
        strictHostKeyChecking: true,
        allowUnknownHostKeys: false,
      },
      credential: {
        referenceId: 'c_ssh',
        category: 'ssh_password',
        username: 'audit',
        secretValue: 'Pass-123',
      },
      connector: async () => ({
        info: {
          connectedAddress: '93.184.216.34',
          verifiedHostKeyFingerprint: VALID_SSH_FP,
          latencyMs: 1,
        },
        execRaw: async () => ({ stdout: '', stderr: '', exitCode: 0, truncated: false }),
        close: async () => {},
      }),
      dnsResolver: PUBLIC_DNS,
    });
    await ssh.connect();
    await assert.rejects(
      () =>
        ssh.executeAllowlistedCommand('mutating_cmd', {
          mutating_cmd: {
            id: 'mutating_cmd',
            command: 'rm -rf /tmp/test',
            description: 'Forbidden mutation',
            readOnly: true,
          },
        }),
      /read-only safety inspection/i
    );
    await ssh.close();

    // WinRM blocks mutating PowerShell cmdlets
    const winrm = new WinRmHttpsReadOnlyTransport({
      config: {
        host: 'win.stage8l.example',
        port: 5986,
        useHttps: true,
        verifyServerCertificate: true,
        authMethod: 'windows_username_password',
        connectTimeoutMs: 3000,
        operationTimeoutMs: 3000,
      },
      credential: {
        referenceId: 'c_w',
        category: 'windows_username_password',
        username: 'audit',
        secretValue: 'Pass-123',
      },
      dnsResolver: PUBLIC_DNS,
      transport: mockHttp(() => httpResp(200, '<s:Envelope/>')),
    });
    await assert.rejects(
      () =>
        winrm.executeAllowlistedOperation('bad_ps', {
          bad_ps: {
            id: 'bad_ps',
            script: 'Set-NetFirewallProfile -Enabled False',
            description: 'Forbidden mutation',
            readOnly: true,
          },
        }),
      /read-only cmdlet safety/i
    );

    // LDAPS blocks forbidden credential attributes (unicodePwd, userPassword)
    const ldaps = new LdapsReadOnlyTransport({
      config: {
        host: 'dc.stage8l.example',
        port: 636,
        useTls: true,
        verifyServerCertificate: true,
        connectTimeoutMs: 3000,
        queryTimeoutMs: 3000,
      },
      credential: {
        referenceId: 'c_l',
        category: 'windows_username_password',
        username: 'CN=ro',
        secretValue: 'Pass-123',
      },
      tlsSocketFactory: () => {
        const ee = new EventEmitter() as unknown as tls.TLSSocket;
        Object.assign(ee, {
          destroyed: false,
          writable: true,
          write: () => {
            const bindOk = Buffer.from([
              0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            ]);
            setImmediate(() => ee.emit('data', bindOk));
            return true;
          },
          end: () => ee,
          destroy: () => {
            (ee as unknown as { destroyed: boolean }).destroyed = true;
            return ee;
          },
        });
        setImmediate(() => ee.emit('secureConnect'));
        return ee;
      },
      connectHostOverride: '127.0.0.1',
    });
    await ldaps.connectAndBind();
    await assert.rejects(
      () =>
        ldaps.searchReadOnly({
          baseDn: 'DC=stage8l,DC=example',
          scope: 'sub',
          attributes: ['sAMAccountName', 'unicodePwd'],
        }),
      /prohibited/i
    );
    await ldaps.unbindAndClose();

    // Ensure createWindowsHostAuditAdapter is wired with Stage 8L verification tier
    const winAdapter = createWindowsHostAuditAdapter({ dnsResolver: PUBLIC_DNS });
    assert.equal(winAdapter.verificationStatus?.verificationTier, 'mock_verified');
    assert.equal(winAdapter.verificationStatus?.realVendorIntegrationTested, false);
  });
});
