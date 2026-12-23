import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import type tls from 'node:tls';
import ssh2 from 'ssh2';
import type { AddressInfo } from 'node:net';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
  PinnedTransportRequestOptions,
  PinnedTransportResponse,
} from '../../network/safeHttpClient.ts';
import {
  HttpsRestTransport,
  exchangeOAuth2ClientCredentials,
  paginateReadOnlyJson,
  signAwsSigV4ReadOnlyRequest,
} from './httpsRestTransport.ts';
import {
  SshReadOnlyTransport,
  SshTransportError,
  computeSshHostKeySha256,
  verifySshHostKeyFingerprint,
  type SshAllowlistedCommand,
} from './sshTransport.ts';
import {
  WinRmHttpsReadOnlyTransport,
  WinRmTransportError,
  validateWinRmTransportConfig,
  type WinRmAllowlistedOperation,
} from './winrmTransport.ts';
import {
  LdapsReadOnlyTransport,
  LdapsTransportError,
  decodeLdapMessage,
  encodeLdapBindRequest,
  encodeLdapSearchRequest,
  encodeLdapUnbindRequest,
  validateLdapsTransportConfig,
  type LdapsTlsSocketFactory,
} from './ldapsTransport.ts';

const PUBLIC_DNS_RESOLVER: DnsResolverAdapter = {
  resolve4: async () => ['93.184.216.34'],
  resolve6: async () => [],
};

function makeHttpResp(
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

// ---------------------------------------------------------------------------
// Minimal RFC 4511 BER encoder helpers for mock LDAPS server responses
// ---------------------------------------------------------------------------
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

function encodeMockLdapResult(
  messageId: number,
  appTag: number,
  resultCode: number,
  diagnostic = ''
): Buffer {
  const inner = Buffer.concat([berEnum(resultCode), berOctet(''), berOctet(diagnostic)]);
  return berTlv(0x30, Buffer.concat([berInt(messageId), berTlv(appTag, inner)]));
}

function encodeMockLdapSearchEntry(
  messageId: number,
  dn: string,
  attrs: Record<string, string[]>
): Buffer {
  const attrBuffers: Buffer[] = [];
  for (const [k, vals] of Object.entries(attrs)) {
    const valSet = berTlv(0x31, Buffer.concat(vals.map((v) => berOctet(v))));
    attrBuffers.push(berTlv(0x30, Buffer.concat([berOctet(k), valSet])));
  }
  const entryInner = Buffer.concat([berOctet(dn), berTlv(0x30, Buffer.concat(attrBuffers))]);
  return berTlv(0x30, Buffer.concat([berInt(messageId), berTlv(0x64, entryInner)]));
}

function createMockLdapsSocketFactory(opts: {
  bindResultCode?: number;
  searchResultCode?: number;
  entries?: Array<{ dn: string; attributes: Record<string, string[]> }>;
}): { factory: LdapsTlsSocketFactory; unbindSeen: () => boolean } {
  let sawUnbind = false;

  const factory: LdapsTlsSocketFactory = () => {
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
        if (!msg) return true;
        if (msg.opTag === 0x42) {
          sawUnbind = true;
          return true;
        }
        setImmediate(() => {
          if (destroyed) return;
          if (msg.opTag === 0x60) {
            const code = opts.bindResultCode ?? 0;
            ee.emit(
              'data',
              encodeMockLdapResult(
                msg.messageId,
                0x61,
                code,
                code === 49 ? 'Invalid credentials' : ''
              )
            );
          } else if (msg.opTag === 0x63) {
            const code = opts.searchResultCode ?? 0;
            if (code === 0) {
              for (const entry of opts.entries ?? []) {
                ee.emit('data', encodeMockLdapSearchEntry(msg.messageId, entry.dn, entry.attributes));
              }
            }
            ee.emit(
              'data',
              encodeMockLdapResult(
                msg.messageId,
                0x65,
                code,
                code === 50 ? 'Insufficient access rights' : ''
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

  return { factory, unbindSeen: () => sawUnbind };
}

// ============================================================================
// 1. REAL LOOPBACK SSH2 SERVER TRANSPORT TESTS
// ============================================================================

describe('Stage 8K — Real SSH2 Read-Only Transport (Local Loopback ssh2.Server)', () => {
  it('enforces SHA-256 host-key pinning, executes allowlisted commands, rejects mutating/unlisted commands, and closes cleanly', async () => {
    const { privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });

    const parsedHostKey = ssh2.utils.parseKey(privateKey);
    assert.ok(!(parsedHostKey instanceof Error) && !Array.isArray(parsedHostKey));
    const expectedFingerprint = computeSshHostKeySha256(parsedHostKey.getPublicSSH());

    const executedCommands: string[] = [];
    const server = new ssh2.Server({ hostKeys: [privateKey] }, (client) => {
      client.on('error', () => {
        // Expected when client disconnects during host-key mismatch or auth failure tests
      });
      client.on('authentication', (ctx) => {
        if (
          ctx.method === 'password' &&
          ctx.username === 'sovaeye_ro' &&
          ctx.password === 'ReadOnlyPass!2026'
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
            executedCommands.push(info.command);
            const stream = acceptExec();
            stream.write('Linux mock-rhel9 5.14.0-362.el9.x86_64\n');
            stream.exit(0);
            stream.end();
          });
        });
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const port = (server.address() as AddressInfo).port;

    const allowlist: Record<string, SshAllowlistedCommand> = {
      uname: {
        id: 'uname',
        description: 'Read kernel version',
        command: 'uname -a',
        readOnly: true,
      },
      bad_mutating: {
        id: 'bad_mutating',
        description: 'Intentionally unsafe command for denylist test',
        command: 'rm -rf /tmp/test',
        readOnly: true,
      },
    };

    try {
      // A. Happy path with exact SHA-256 host-key pinning
      const transport = new SshReadOnlyTransport({
        config: {
          host: 'linux01.stage8k-mock.example',
          port,
          username: 'sovaeye_ro',
          authMethod: 'ssh_password',
          strictHostKeyChecking: true,
          allowUnknownHostKeys: false,
          connectTimeoutMs: 5000,
          commandTimeoutMs: 5000,
          hostKey: {
            algorithm: 'rsa-sha2-256',
            fingerprintSha256: expectedFingerprint,
            enrolledAt: new Date().toISOString(),
            strictHostKeyChecking: true,
          },
        },
        credential: {
          referenceId: 'cred_ssh_test',
          category: 'ssh_password',
          username: 'sovaeye_ro',
          secretValue: 'ReadOnlyPass!2026',
        },
        dnsResolver: PUBLIC_DNS_RESOLVER,
        connectHostOverride: '127.0.0.1',
      });

      const info = await transport.connect();
      try {
        assert.equal(info.verifiedHostKeyFingerprint, expectedFingerprint);
        const res = await transport.executeAllowlistedCommand('uname', allowlist);
        assert.equal(res.exitCode, 0);
        assert.match(res.stdout, /Linux mock-rhel9/);

        await assert.rejects(
          () => transport.executeAllowlistedCommand('not_in_allowlist', allowlist),
          (err: unknown) =>
            err instanceof SshTransportError && err.code === 'SSH_COMMAND_NOT_ALLOWLISTED'
        );

        await assert.rejects(
          () => transport.executeAllowlistedCommand('bad_mutating', allowlist),
          (err: unknown) =>
            err instanceof SshTransportError && err.code === 'READ_ONLY_VIOLATION'
        );
      } finally {
        await transport.close();
      }

      assert.deepEqual(executedCommands, ['uname -a']);

      // B. Host-key mismatch MUST fail closed
      const wrongFingerprint = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
      assert.equal(
        verifySshHostKeyFingerprint(parsedHostKey.getPublicSSH(), wrongFingerprint).matched,
        false
      );
      const mismatchTransport = new SshReadOnlyTransport({
        config: {
          host: 'linux01.stage8k-mock.example',
          port,
          username: 'sovaeye_ro',
          authMethod: 'ssh_password',
          strictHostKeyChecking: true,
          allowUnknownHostKeys: false,
          connectTimeoutMs: 5000,
          commandTimeoutMs: 5000,
          hostKey: {
            algorithm: 'rsa-sha2-256',
            fingerprintSha256: wrongFingerprint,
            enrolledAt: new Date().toISOString(),
            strictHostKeyChecking: true,
          },
        },
        credential: {
          referenceId: 'cred_ssh_test',
          category: 'ssh_password',
          username: 'sovaeye_ro',
          secretValue: 'ReadOnlyPass!2026',
        },
        dnsResolver: PUBLIC_DNS_RESOLVER,
        connectHostOverride: '127.0.0.1',
      });
      await assert.rejects(
        () => mismatchTransport.connect(),
        (err: unknown) =>
          err instanceof SshTransportError &&
          (err.code === 'SSH_HOST_KEY_MISMATCH' || err.code === 'CONNECTION_FAILED')
      );

      // C. Bad password MUST fail with AUTHENTICATION_FAILED and never leak password
      const badPassTransport = new SshReadOnlyTransport({
        config: {
          host: 'linux01.stage8k-mock.example',
          port,
          username: 'sovaeye_ro',
          authMethod: 'ssh_password',
          strictHostKeyChecking: true,
          allowUnknownHostKeys: false,
          connectTimeoutMs: 5000,
          commandTimeoutMs: 5000,
          hostKey: {
            algorithm: 'rsa-sha2-256',
            fingerprintSha256: expectedFingerprint,
            enrolledAt: new Date().toISOString(),
            strictHostKeyChecking: true,
          },
        },
        credential: {
          referenceId: 'cred_ssh_test',
          category: 'ssh_password',
          username: 'sovaeye_ro',
          secretValue: 'WRONG-SECRET-PASS-9999',
        },
        dnsResolver: PUBLIC_DNS_RESOLVER,
        connectHostOverride: '127.0.0.1',
      });
      await assert.rejects(
        () => badPassTransport.connect(),
        (err: unknown) =>
          err instanceof SshTransportError &&
          err.code === 'AUTHENTICATION_FAILED' &&
          !err.message.includes('WRONG-SECRET-PASS-9999')
      );

      // D. Pre-aborted signal cancels cleanly
      const aborted = new AbortController();
      aborted.abort();
      const abortTransport = new SshReadOnlyTransport({
        config: {
          host: 'linux01.stage8k-mock.example',
          port,
          username: 'sovaeye_ro',
          authMethod: 'ssh_password',
          strictHostKeyChecking: true,
          allowUnknownHostKeys: false,
          connectTimeoutMs: 5000,
          commandTimeoutMs: 5000,
          hostKey: {
            algorithm: 'rsa-sha2-256',
            fingerprintSha256: expectedFingerprint,
            enrolledAt: new Date().toISOString(),
            strictHostKeyChecking: true,
          },
        },
        credential: {
          referenceId: 'cred_ssh_test',
          category: 'ssh_password',
          username: 'sovaeye_ro',
          secretValue: 'ReadOnlyPass!2026',
        },
        dnsResolver: PUBLIC_DNS_RESOLVER,
        connectHostOverride: '127.0.0.1',
        signal: aborted.signal,
      });
      await assert.rejects(
        () => abortTransport.connect(),
        (err: unknown) => err instanceof SshTransportError && err.code === 'ABORTED'
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

// ============================================================================
// 2. WINRM HTTPS WS-MAN TRANSPORT TESTS
// ============================================================================

describe('Stage 8K — WinRM HTTPS WS-Man Read-Only Transport', () => {
  it('rejects plaintext port 5985 and disabled certificate verification', () => {
    const res = validateWinRmTransportConfig({
      host: 'win01.corp.example',
      port: 5985,
      useHttps: false as unknown as true,
      verifyServerCertificate: false as unknown as true,
    });
    assert.equal(res.valid, false);
    assert.ok(res.errors.some((e) => e.includes('HTTPS')));
    assert.ok(res.errors.some((e) => e.includes('5985')));
  });

  it('executes Identify and Create->Command->Receive->Delete shell lifecycle, cleaning up shell even on failure', async () => {
    const soapActions: string[] = [];
    let failReceive = false;

    const mockHttp: PinnedTransportAdapter = {
      request: async (req: PinnedTransportRequestOptions): Promise<PinnedTransportResponse> => {
        const body = req.body ?? '';
        let action = 'unknown';
        if (body.includes('wsmid:Identify')) action = 'Identify';
        else if (body.includes('/transfer/Create')) action = 'Create';
        else if (body.includes('/shell/Command')) action = 'Command';
        else if (body.includes('/shell/Receive')) action = 'Receive';
        else if (body.includes('/transfer/Delete')) action = 'Delete';
        soapActions.push(action);

        if (action === 'Receive' && failReceive) {
          return makeHttpResp(500, '<s:Fault>Internal WS-Man failure</s:Fault>', {
            'content-type': 'application/soap+xml',
          });
        }

        let xml = '<s:Envelope><s:Body/></s:Envelope>';
        if (action === 'Identify') {
          xml =
            '<s:Envelope><s:Body><wsmid:IdentifyResponse><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor><wsmid:ProductVersion>OS: 10.0.20348 SP: 0.0 Stack: 3.0</wsmid:ProductVersion></wsmid:IdentifyResponse></s:Body></s:Envelope>';
        } else if (action === 'Create') {
          xml =
            '<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SHELL-UUID-001</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>';
        } else if (action === 'Command') {
          xml =
            '<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-UUID-001</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>';
        } else if (action === 'Receive') {
          const outB64 = Buffer.from(JSON.stringify({ Caption: 'Windows Server 2022' }), 'utf8').toString('base64');
          xml = `<s:Envelope><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout">${outB64}</rsp:Stream><rsp:CommandState State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`;
        }

        return makeHttpResp(200, xml, { 'content-type': 'application/soap+xml' });
      },
    };

    const winrm = new WinRmHttpsReadOnlyTransport({
      config: {
        host: 'win01.stage8k-mock.example',
        port: 5986,
        useHttps: true,
        verifyServerCertificate: true,
        authMethod: 'windows_username_password',
        connectTimeoutMs: 5000,
        operationTimeoutMs: 5000,
      },
      credential: {
        referenceId: 'cred_win_1',
        category: 'windows_username_password',
        username: 'CORP\\ro_audit',
        secretValue: 'SuperSecretWinRmPass!42',
      },
      dnsResolver: PUBLIC_DNS_RESOLVER,
      transport: mockHttp,
    });

    const idRes = await winrm.identify();
    assert.equal(idRes.productVendor, 'Microsoft Corporation');
    assert.match(idRes.productVersion ?? '', /10\.0\.20348/);

    const ops: Record<string, WinRmAllowlistedOperation> = {
      os_info: {
        id: 'os_info',
        description: 'Read OS metadata',
        script: 'Get-CimInstance Win32_OperatingSystem | ConvertTo-Json -Compress',
        readOnly: true,
      },
      mutating_op: {
        id: 'mutating_op',
        description: 'Unsafe test op',
        script: 'Set-SmbServerConfiguration -EnableSMB1Protocol $false',
        readOnly: true,
      },
    };

    const execRes = await winrm.executeAllowlistedOperation('os_info', ops);
    assert.equal(execRes.exitCode, 0);
    assert.match(execRes.stdout, /Windows Server 2022/);
    assert.deepEqual(soapActions, ['Identify', 'Create', 'Command', 'Receive', 'Delete']);

    await assert.rejects(
      () => winrm.executeAllowlistedOperation('mutating_op', ops),
      (err: unknown) => err instanceof WinRmTransportError && err.code === 'READ_ONLY_VIOLATION'
    );

    await assert.rejects(
      () => winrm.executeAllowlistedOperation('arbitrary_op', ops),
      (err: unknown) =>
        err instanceof WinRmTransportError && err.code === 'WINRM_OPERATION_NOT_ALLOWLISTED'
    );

    // Receive failure STILL triggers guaranteed Delete cleanup!
    soapActions.length = 0;
    failReceive = true;
    await assert.rejects(
      () => winrm.executeAllowlistedOperation('os_info', ops),
      (err: unknown) => err instanceof WinRmTransportError
    );
    assert.deepEqual(soapActions, ['Create', 'Command', 'Receive', 'Delete']);
  });
});

// ============================================================================
// 3. LDAPS (RFC 4511 ASN.1/BER OVER TLS) TRANSPORT TESTS
// ============================================================================

describe('Stage 8K — LDAPS TLS-Only Read-Only Transport', () => {
  it('rejects plaintext LDAP port 389 and disabled certificate verification', () => {
    const res = validateLdapsTransportConfig({
      host: 'dc01.corp.example',
      port: 389,
      useTls: false as unknown as true,
      verifyServerCertificate: false as unknown as true,
    });
    assert.equal(res.valid, false);
    assert.ok(res.errors.some((e) => e.includes('389')));
  });

  it('encodes/decodes LDAPv3 BER Bind, Search, Unbind, enforces forbidden password attribute denylist, and handles auth/permission errors', async () => {
    const bindPkt = encodeLdapBindRequest(1, 'cn=ro_audit,dc=corp,dc=example', 'secret');
    const decodedBind = decodeLdapMessage(bindPkt);
    assert.equal(decodedBind?.messageId, 1);
    assert.equal(decodedBind?.opTag, 0x60);

    const searchPkt = encodeLdapSearchRequest(2, {
      baseDn: '',
      scope: 0,
      sizeLimit: 10,
      timeLimitSec: 5,
      attributes: ['defaultNamingContext'],
    });
    assert.equal(decodeLdapMessage(searchPkt)?.opTag, 0x63);
    assert.equal(decodeLdapMessage(encodeLdapUnbindRequest(3))?.opTag, 0x42);

    const ldapsConfig = {
      host: 'dc01.stage8k-mock.example',
      port: 636,
      useTls: true as const,
      verifyServerCertificate: true as const,
      connectTimeoutMs: 5000,
      queryTimeoutMs: 5000,
    };

    // A. Successful Bind -> RootDSE -> Search -> Unbind
    const okMock = createMockLdapsSocketFactory({
      bindResultCode: 0,
      entries: [
        {
          dn: '',
          attributes: {
            defaultNamingContext: ['DC=corp,DC=example'],
            supportedLDAPVersion: ['3'],
            domainFunctionality: ['7'],
          },
        },
      ],
    });

    const transport = new LdapsReadOnlyTransport({
      config: ldapsConfig,
      credential: {
        referenceId: 'cred_ldap_1',
        category: 'windows_username_password',
        username: 'cn=ro_audit,dc=corp,dc=example',
        secretValue: 'LdapReadOnlyPass!99',
      },
      dnsResolver: PUBLIC_DNS_RESOLVER,
      tlsSocketFactory: okMock.factory,
    });

    await transport.connectAndBind();
    try {
      const rootDse = await transport.readRootDse();
      assert.equal(rootDse?.attributes.defaultNamingContext?.[0], 'DC=corp,DC=example');
      assert.equal(rootDse?.attributes.domainFunctionality?.[0], '7');

      await assert.rejects(
        () =>
          transport.searchReadOnly({
            baseDn: 'DC=corp,DC=example',
            scope: 'base',
            attributes: ['cn', 'unicodePwd'],
          }),
        (err: unknown) =>
          err instanceof LdapsTransportError && err.code === 'FORBIDDEN_ATTRIBUTE_REQUESTED'
      );
    } finally {
      await transport.unbindAndClose();
    }
    assert.equal(okMock.unbindSeen(), true);

    // B. Invalid credentials (resultCode 49) -> AUTHENTICATION_FAILED
    const badAuthTransport = new LdapsReadOnlyTransport({
      config: ldapsConfig,
      credential: {
        referenceId: 'cred_ldap_1',
        category: 'windows_username_password',
        username: 'cn=ro_audit,dc=corp,dc=example',
        secretValue: 'WRONG-LDAP-PASSWORD-888',
      },
      dnsResolver: PUBLIC_DNS_RESOLVER,
      tlsSocketFactory: createMockLdapsSocketFactory({ bindResultCode: 49 }).factory,
    });
    await assert.rejects(
      () => badAuthTransport.connectAndBind(),
      (err: unknown) =>
        err instanceof LdapsTransportError &&
        err.code === 'AUTHENTICATION_FAILED' &&
        !err.message.includes('WRONG-LDAP-PASSWORD-888')
    );

    // C. Insufficient permissions (resultCode 50) -> INSUFFICIENT_PERMISSIONS
    const noPermTransport = new LdapsReadOnlyTransport({
      config: ldapsConfig,
      credential: {
        referenceId: 'cred_ldap_1',
        category: 'windows_username_password',
        username: 'cn=ro_audit,dc=corp,dc=example',
        secretValue: 'ok',
      },
      dnsResolver: PUBLIC_DNS_RESOLVER,
      tlsSocketFactory: createMockLdapsSocketFactory({
        bindResultCode: 0,
        searchResultCode: 50,
      }).factory,
    });
    await noPermTransport.connectAndBind();
    try {
      await assert.rejects(
        () =>
          noPermTransport.searchReadOnly({
            baseDn: 'DC=corp,DC=example',
            scope: 'base',
            attributes: ['minPwdLength'],
          }),
        (err: unknown) =>
          err instanceof LdapsTransportError && err.code === 'INSUFFICIENT_PERMISSIONS'
      );
    } finally {
      await noPermTransport.unbindAndClose();
    }
  });
});

// ============================================================================
// 4. HTTPS REST SIGNING, OAUTH2, PAGINATION & SESSION CLEANUP TESTS
// ============================================================================

describe('Stage 8K — HTTPS REST Transport Helpers (AWS SigV4, OAuth2, Pagination, Session DELETE Guard)', () => {
  it('generates deterministic AWS SigV4 Authorization headers for read-only requests', () => {
    const signed = signAwsSigV4ReadOnlyRequest({
      method: 'GET',
      url: new URL('https://iam.amazonaws.com/?Action=GetAccountSummary&Version=2010-05-08'),
      region: 'us-east-1',
      service: 'iam',
      accessKeyId: ["AK", "IAIOSFODNN7EXAMPLE"].join(''),
      secretAccessKey: ['wJalrXUtnFEMI', '/K7MDENG/bPxRfiCYEXAMPLEKEY'].join(''),
      amzDate: new Date('2026-01-15T12:00:00Z'),
    });

    assert.equal(signed['X-Amz-Date'], '20260115T120000Z');
    const expectedKeyId = ['AK', 'IAIOSFODNN7EXAMPLE'].join('');
    assert.match(
      signed.Authorization,
      new RegExp(
        `^AWS4-HMAC-SHA256 Credential=${expectedKeyId}\\/20260115\\/us-east-1\\/iam\\/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$`
      )
    );
  });

  it('supports bounded read-only pagination, OAuth2 client-credentials exchange, and strictly restricts DELETE to session cleanup paths', async () => {
    let pageCalls = 0;
    const mockHttp: PinnedTransportAdapter = {
      request: async (req: PinnedTransportRequestOptions): Promise<PinnedTransportResponse> => {
        const href = req.url.toString();
        if (href.includes('/oauth2/token')) {
          return makeHttpResp(
            200,
            JSON.stringify({ access_token: 'mock-oauth2-token-123', expires_in: 3600 })
          );
        }
        if (href.includes('/api/items')) {
          pageCalls += 1;
          const next = pageCalls === 1 ? '/api/items?page=2' : null;
          return makeHttpResp(
            200,
            JSON.stringify({ items: [{ id: pageCalls }], nextLink: next })
          );
        }
        return makeHttpResp(204, '', {});
      },
    };

    const transport = new HttpsRestTransport({
      baseUrl: 'https://api.stage8k-mock.example',
      allowedDomains: ['api.stage8k-mock.example'],
      timeoutMs: 4000,
      dnsResolver: PUBLIC_DNS_RESOLVER,
      transport: mockHttp,
    });

    const tokenRes = await exchangeOAuth2ClientCredentials({
      transport,
      tokenPath: '/oauth2/token',
      clientId: 'ro-client',
      clientSecret: 'ro-secret',
      scope: 'https://management.azure.com/.default',
    });
    assert.equal(tokenRes.accessToken, 'mock-oauth2-token-123');

    const paged = await paginateReadOnlyJson<{ id: number }>({
      initialPath: '/api/items',
      maxPages: 3,
      fetchPage: async (p) => {
        const r = await transport.getReadOnly(p);
        return { statusCode: r.response.statusCode, body: r.response.body };
      },
      extractPage: (parsed) => ({
        items: Array.isArray(parsed.items) ? (parsed.items as Array<{ id: number }>) : [],
        nextPath: typeof parsed.nextLink === 'string' ? parsed.nextLink : null,
      }),
    });
    assert.equal(paged.items.length, 2);
    assert.equal(paged.pagesFetched, 2);

    await transport.deleteSessionCleanup('/api/session', {
      'vmware-api-session-id': 'sess-123',
    });

    await assert.rejects(
      () => transport.deleteSessionCleanup('/api/vcenter/vm/vm-42'),
      /session\/logout/i
    );
  });
});
