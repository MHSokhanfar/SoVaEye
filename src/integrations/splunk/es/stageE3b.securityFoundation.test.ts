import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import express from 'express';
import http from 'node:http';
import {
  SPLUNK_ES_CA_CERT_PATH_ENV_VAR,
  SafeNetworkError,
  defaultPinnedTransport,
  isVerifiedTlsCaTrustHandle,
  loadServerManagedSplunkEsCaBundle,
  safeHttpRequest,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type ScopedTlsCaTrustHandle,
} from '../../../network/safeHttpClient.ts';
import {
  SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_PORTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR,
  SPLUNK_ES_OPERATION_POLICIES,
  buildSafeHttpOptionsForSplunkEsRequest,
  classifySplunkEsApiOperation,
  classifySplunkEsDestination,
  loadSplunkEsTrustedNetworkPolicy,
  resolveAndValidateSplunkEsEndpoint,
  summarizeSplunkEsNetworkPolicy,
  validateSplunkEsApiPath,
  validateSplunkEsBaseEndpointUrl,
  validateSplunkEsHttpMethod,
  validateSplunkEsQueryParams,
  validateSplunkEsRequestPolicy,
} from './splunkEsSecurity.ts';
import {
  SPLUNK_ES_NOTABLE_PROVIDER_TYPE,
  SPLUNK_ES_RESERVED_PROVIDER_TYPES,
  SPLUNK_ES_RISK_HEC_PROVIDER_TYPE,
  evaluateSplunkDeadLetterLoopGuard,
  sanitizeSplunkErrorMessage,
  scrubSplunkSecrets,
  scrubSplunkSecretsInObject,
} from '../splunkSecurity.ts';
import {
  SPLUNK_HEC_PROVIDER_TYPE,
  SplunkIntegrationError,
} from '../types.ts';
import {
  PLANNED_FUTURE_DELIVERY_PROVIDERS,
  SUPPORTED_DELIVERY_PROVIDER_TYPES,
} from '../../delivery/types.ts';
import {
  redactSecretString,
  redactSecretsInObject,
} from '../../../infrastructure/credentialManager.ts';
import {
  PERMISSION_CATALOG,
  SPLUNK_ES_PERMISSION_KEYS,
  SYSTEM_ROLES,
} from '../../../iam/permissionCatalog.ts';
import { IamService } from '../../../iam/iamService.ts';
import { createRbacGuards } from '../../../iam/rbacMiddleware.ts';
import { AuditLogService } from '../../../ops/auditLog.ts';
import { MIGRATIONS, OperationalDatabase } from '../../../ops/database.ts';

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `sovaeye-e3b-${prefix}-`));
}

function cleanupDir(dir: string): void {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Ignore cleanup errors on temp dirs
  }
}

function makeDnsResolver(
  records: Record<string, { v4?: string[]; v6?: string[]; err?: Error }>
): { resolver: DnsResolverAdapter; calls: Array<{ type: 'A' | 'AAAA'; hostname: string }> } {
  const calls: Array<{ type: 'A' | 'AAAA'; hostname: string }> = [];
  const resolver: DnsResolverAdapter = {
    async resolve4(hostname: string) {
      calls.push({ type: 'A', hostname });
      const entry = records[hostname];
      if (!entry) throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
      if (entry.err) throw entry.err;
      if (!entry.v4 || entry.v4.length === 0) {
        throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
      }
      return [...entry.v4];
    },
    async resolve6(hostname: string) {
      calls.push({ type: 'AAAA', hostname });
      const entry = records[hostname];
      if (!entry) throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
      if (entry.err) throw entry.err;
      if (!entry.v6 || entry.v6.length === 0) {
        throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
      }
      return [...entry.v6];
    },
  };
  return { resolver, calls };
}

function makeRecordingTransport(
  handler?: (opts: PinnedTransportRequestOptions) => {
    statusCode?: number;
    headers?: Record<string, string>;
    body?: string;
  }
): { transport: PinnedTransportAdapter; requests: PinnedTransportRequestOptions[] } {
  const requests: PinnedTransportRequestOptions[] = [];
  const transport: PinnedTransportAdapter = {
    async request(opts: PinnedTransportRequestOptions) {
      requests.push(opts);
      const custom = handler ? handler(opts) : {};
      return {
        statusCode: custom.statusCode ?? 200,
        headers: custom.headers ?? { 'content-type': 'application/json' },
        setCookieHeaders: [],
        body: custom.body ?? '{"ok":true}',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    },
  };
  return { transport, requests };
}

/**
 * Generates an ephemeral internal enterprise CA + leaf certificate signed by that CA
 * using OpenSSL for real TLS handshake verification without storing any key material in source.
 */
function generateEphemeralInternalPki(
  dir: string,
  serverHostname: string
): {
  caCertPath: string;
  caKeyPath: string;
  serverCertPem: string;
  serverKeyPem: string;
} {
  const caKeyPath = path.join(dir, 'internal-ca.key');
  const caCertPath = path.join(dir, 'internal-ca.pem');
  const serverKeyPath = path.join(dir, 'server.key');
  const serverCsrPath = path.join(dir, 'server.csr');
  const serverCertPath = path.join(dir, 'server.pem');
  const extPath = path.join(dir, 'server-ext.cnf');

  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '2',
      '-keyout',
      caKeyPath,
      '-out',
      caCertPath,
      '-subj',
      '/CN=SoVaEye Test Internal Root CA',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
    ],
    { stdio: 'pipe' }
  );

  execFileSync(
    'openssl',
    [
      'req',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      serverKeyPath,
      '-out',
      serverCsrPath,
      '-subj',
      `/CN=${serverHostname}`,
    ],
    { stdio: 'pipe' }
  );

  fs.writeFileSync(
    extPath,
    [
      'basicConstraints=CA:FALSE',
      'keyUsage=digitalSignature,keyEncipherment',
      'extendedKeyUsage=serverAuth',
      `subjectAltName=DNS:${serverHostname}`,
    ].join('\n'),
    'utf8'
  );

  execFileSync(
    'openssl',
    [
      'x509',
      '-req',
      '-in',
      serverCsrPath,
      '-CA',
      caCertPath,
      '-CAkey',
      caKeyPath,
      '-CAcreateserial',
      '-out',
      serverCertPath,
      '-days',
      '2',
      '-extfile',
      extPath,
    ],
    { stdio: 'pipe' }
  );

  return {
    caCertPath,
    caKeyPath,
    serverCertPem: fs.readFileSync(serverCertPath, 'utf8'),
    serverKeyPem: fs.readFileSync(serverKeyPath, 'utf8'),
  };
}

describe('Stage E3-B [1]: Safe HTTP Client PUT/PATCH authorization & Server-Managed Internal CA', () => {
  it('blocks PUT and PATCH without explicit server-side methodAuthorization while preserving GET/HEAD/OPTIONS/POST/DELETE', async () => {
    const { resolver } = makeDnsResolver({
      'api.example.com': { v4: ['93.184.216.34'] },
    });
    const { transport, requests } = makeRecordingTransport();

    // Existing callers using default methods continue to work identically
    for (const defaultMethod of ['GET', 'HEAD', 'OPTIONS', 'POST', 'DELETE'] as const) {
      const resp = await safeHttpRequest('https://api.example.com/resource', {
        method: defaultMethod,
        dnsResolver: resolver,
        transport,
      });
      assert.equal(resp.statusCode, 200);
    }
    assert.equal(requests.length, 5);

    // PUT and PATCH are blocked fail-closed when methodAuthorization is absent
    for (const extMethod of ['PUT', 'PATCH'] as const) {
      await assert.rejects(
        () =>
          safeHttpRequest('https://api.example.com/resource', {
            method: extMethod,
            body: '{"status":"closed"}',
            dnsResolver: resolver,
            transport,
          }),
        (err: unknown) => {
          assert.ok(err instanceof SafeNetworkError);
          assert.equal(err.code, 'METHOD_NOT_AUTHORIZED');
          assert.equal(err.statusCode, 403);
          return true;
        }
      );
    }

    // PUT blocked when methodAuthorization only permits PATCH
    await assert.rejects(
      () =>
        safeHttpRequest('https://api.example.com/resource', {
          method: 'PUT',
          methodAuthorization: { scope: 'splunk_es_rest', allowedMethods: ['PATCH'] },
          dnsResolver: resolver,
          transport,
        }),
      (err: unknown) => {
        assert.ok(err instanceof SafeNetworkError);
        assert.equal(err.code, 'METHOD_NOT_AUTHORIZED');
        return true;
      }
    );

    // PUT blocked when scope is invalid/unapproved
    await assert.rejects(
      () =>
        safeHttpRequest('https://api.example.com/resource', {
          method: 'PUT',
          methodAuthorization: {
            scope: 'arbitrary_caller' as unknown as 'splunk_es_rest',
            allowedMethods: ['PUT'],
          },
          dnsResolver: resolver,
          transport,
        }),
      (err: unknown) => {
        assert.ok(err instanceof SafeNetworkError);
        assert.equal(err.code, 'METHOD_NOT_AUTHORIZED');
        return true;
      }
    );

    // PUT and PATCH succeed with valid explicit splunk_es_rest methodAuthorization
    for (const extMethod of ['PUT', 'PATCH'] as const) {
      const resp = await safeHttpRequest('https://api.example.com/resource', {
        method: extMethod,
        methodAuthorization: {
          scope: 'splunk_es_rest',
          allowedMethods: ['PUT', 'PATCH'],
        },
        body: '{"disposition":"benign_positive"}',
        dnsResolver: resolver,
        transport,
      });
      assert.equal(resp.statusCode, 200);
      assert.equal(requests[requests.length - 1].method, extMethod);
      assert.equal(requests[requests.length - 1].pinnedAddress.address, '93.184.216.34');
    }
  });

  it('preserves redirect non-following, mixed DNS rejection, header sanitization, and 64 KB body cap on PUT/PATCH', async () => {
    // Mixed DNS (public + private) must be rejected even with PUT authorization
    const { resolver: mixedDns } = makeDnsResolver({
      'mixed.example.com': { v4: ['93.184.216.34', '10.0.0.5'] },
    });
    const { transport } = makeRecordingTransport();
    await assert.rejects(
      () =>
        safeHttpRequest('https://mixed.example.com/update', {
          method: 'PATCH',
          methodAuthorization: { scope: 'splunk_es_rest', allowedMethods: ['PATCH'] },
          dnsResolver: mixedDns,
          transport,
        }),
      (err: unknown) => {
        assert.ok(err instanceof SafeNetworkError);
        assert.equal(err.code, 'PROHIBITED_DESTINATION');
        return true;
      }
    );

    // PUT/PATCH never follow redirects even if followRedirects is not explicitly false
    const { resolver: goodDns } = makeDnsResolver({
      'es-cloud.example.com': { v4: ['93.184.216.34'] },
    });
    const { transport: redirectTransport, requests: redirReqs } = makeRecordingTransport(
      () => ({
        statusCode: 307,
        headers: { location: 'https://evil.example.com/steal' },
        body: '',
      })
    );
    const resp = await safeHttpRequest('https://es-cloud.example.com/update', {
      method: 'PATCH',
      methodAuthorization: { scope: 'splunk_es_rest', allowedMethods: ['PATCH'] },
      followRedirects: true,
      dnsResolver: goodDns,
      transport: redirectTransport,
    });
    assert.equal(resp.statusCode, 307);
    assert.equal(resp.redirectChain.length, 0);
    assert.equal(redirReqs.length, 1);

    // Header CRLF injection is rejected
    await assert.rejects(
      () =>
        safeHttpRequest('https://es-cloud.example.com/update', {
          method: 'GET',
          headers: { 'X-Test': 'ok\r\nX-Injected: bad' },
          dnsResolver: goodDns,
          transport,
        }),
      (err: unknown) => {
        assert.ok(err instanceof SafeNetworkError);
        assert.equal(err.code, 'INVALID_URL');
        return true;
      }
    );

    // 64 KB body cap remains enforced in defaultPinnedTransport on PATCH
    await assert.rejects(
      () =>
        defaultPinnedTransport.request({
          url: new URL('https://es-cloud.example.com/update'),
          method: 'PATCH',
          headers: {},
          body: 'x'.repeat(65_537),
          originalHostname: 'es-cloud.example.com',
          port: 443,
          protocol: 'https:',
          isIpLiteral: false,
          pinnedAddress: { address: '93.184.216.34', family: 4 },
          timeoutMs: 2000,
          maxResponseBytes: 4096,
          truncateOnLimit: false,
        }),
      (err: unknown) => {
        assert.ok(err instanceof SafeNetworkError);
        assert.equal(err.code, 'INVALID_URL');
        assert.match(err.publicMessage, /64 KB/);
        return true;
      }
    );
  });

  it('validates server-managed CA bundle (missing, invalid PEM, private key rejection, directory, empty, valid) and verifies real TLS handshake with rejectUnauthorized: true', async () => {
    const dir = createTempDir('ca-bundle');
    try {
      // 1. No CA configured -> configured: false, handle: null
      const noneRes = loadServerManagedSplunkEsCaBundle({});
      assert.equal(noneRes.configured, false);
      assert.equal(noneRes.handle, null);
      assert.equal(noneRes.certificateCount, 0);

      // 2. Missing file -> fails closed
      assert.throws(
        () =>
          loadServerManagedSplunkEsCaBundle({
            [SPLUNK_ES_CA_CERT_PATH_ENV_VAR]: path.join(dir, 'does-not-exist.pem'),
          }),
        (err: unknown) =>
          err instanceof SafeNetworkError && err.code === 'INVALID_TLS_CA_CONFIG'
      );

      // 3. Directory path (not a regular file / unreadable as file) -> fails closed
      assert.throws(
        () =>
          loadServerManagedSplunkEsCaBundle({
            [SPLUNK_ES_CA_CERT_PATH_ENV_VAR]: dir,
          }),
        (err: unknown) =>
          err instanceof SafeNetworkError && err.code === 'INVALID_TLS_CA_CONFIG'
      );

      // 4. Invalid PEM garbage -> fails closed
      const badPemPath = path.join(dir, 'bad.pem');
      fs.writeFileSync(badPemPath, 'NOT A CERTIFICATE AT ALL', 'utf8');
      assert.throws(
        () =>
          loadServerManagedSplunkEsCaBundle({
            [SPLUNK_ES_CA_CERT_PATH_ENV_VAR]: badPemPath,
          }),
        (err: unknown) =>
          err instanceof SafeNetworkError && err.code === 'INVALID_TLS_CA_CONFIG'
      );

      // 5. Corrupted X.509 base64 inside PEM markers -> fails closed
      const corruptX509Path = path.join(dir, 'corrupt.pem');
      fs.writeFileSync(
        corruptX509Path,
        '-----BEGIN CERTIFICATE-----\nQUJDREVGR0hJSktMTU5PUA==\n-----END CERTIFICATE-----\n',
        'utf8'
      );
      assert.throws(
        () =>
          loadServerManagedSplunkEsCaBundle({
            [SPLUNK_ES_CA_CERT_PATH_ENV_VAR]: corruptX509Path,
          }),
        (err: unknown) =>
          err instanceof SafeNetworkError && err.code === 'INVALID_TLS_CA_CONFIG'
      );

      // 6. Generate real ephemeral PKI and verify private-key rejection + valid CA loading
      const pki = generateEphemeralInternalPki(dir, 'es-internal.corp.example');

      const caPlusKeyPath = path.join(dir, 'ca-with-key.pem');
      fs.writeFileSync(
        caPlusKeyPath,
        `${fs.readFileSync(pki.caCertPath, 'utf8')}\n${fs.readFileSync(pki.caKeyPath, 'utf8')}`,
        'utf8'
      );
      assert.throws(
        () =>
          loadServerManagedSplunkEsCaBundle({
            [SPLUNK_ES_CA_CERT_PATH_ENV_VAR]: caPlusKeyPath,
          }),
        (err: unknown) =>
          err instanceof SafeNetworkError &&
          err.code === 'INVALID_TLS_CA_CONFIG' &&
          !err.publicMessage.includes('BEGIN') &&
          /private key/i.test(err.publicMessage)
      );

      // 7. Read failure simulation (unreadable file when non-root or control char path)
      assert.throws(
        () =>
          loadServerManagedSplunkEsCaBundle({
            [SPLUNK_ES_CA_CERT_PATH_ENV_VAR]: `${pki.caCertPath}\0evil`,
          }),
        (err: unknown) =>
          err instanceof SafeNetworkError && err.code === 'INVALID_TLS_CA_CONFIG'
      );

      // 8. Valid CA bundle loads cleanly and hides raw PEM from handle serialization
      const loaded = loadServerManagedSplunkEsCaBundle({
        [SPLUNK_ES_CA_CERT_PATH_ENV_VAR]: pki.caCertPath,
      });
      assert.equal(loaded.configured, true);
      assert.equal(loaded.certificateCount, 1);
      assert.ok(loaded.handle);
      assert.equal(isVerifiedTlsCaTrustHandle(loaded.handle), true);
      assert.equal(JSON.stringify(loaded.handle).includes('BEGIN CERTIFICATE'), false);

      // 9. Forged / untrusted CA handle from API input is rejected fail-closed
      const forgedHandle: ScopedTlsCaTrustHandle = {
        scope: 'splunk_es_rest',
        certificateCount: 1,
        bundleFingerprintSha256: loaded.bundleFingerprintSha256!,
      };
      assert.equal(isVerifiedTlsCaTrustHandle(forgedHandle), false);

      const { resolver } = makeDnsResolver({
        'es-internal.corp.example': { v4: ['93.184.216.34'] },
      });
      const { transport } = makeRecordingTransport();
      await assert.rejects(
        () =>
          safeHttpRequest('https://es-internal.corp.example:8089/services/server/info', {
            method: 'GET',
            tlsCaTrust: forgedHandle,
            dnsResolver: resolver,
            transport,
          }),
        (err: unknown) =>
          err instanceof SafeNetworkError && err.code === 'TLS_CA_NOT_AUTHORIZED'
      );

      // 10. Real local HTTPS server signed by our ephemeral internal CA:
      // - Default TLS (no custom CA) MUST FAIL (rejectUnauthorized: true)
      // - Verified server-managed CA handle MUST SUCCEED
      // - Wrong hostname MUST STILL FAIL even with valid CA handle (hostname verification intact)
      const server = https.createServer(
        { cert: pki.serverCertPem, key: pki.serverKeyPem },
        (req, res) => {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ method: req.method, ok: true }));
        }
      );

      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      const port = addr.port;

      try {
        // Without custom CA: default TLS fails closed (untrusted self-signed CA)
        await assert.rejects(
          () =>
            defaultPinnedTransport.request({
              url: new URL(`https://es-internal.corp.example:${port}/services/server/info`),
              method: 'GET',
              headers: {},
              originalHostname: 'es-internal.corp.example',
              port,
              protocol: 'https:',
              isIpLiteral: false,
              pinnedAddress: { address: '127.0.0.1', family: 4 },
              timeoutMs: 3000,
              maxResponseBytes: 8192,
              truncateOnLimit: false,
            }),
          (err: unknown) =>
            err instanceof SafeNetworkError &&
            err.code === 'CONNECTION_FAILED' &&
            /TLS certificate verification failed/i.test(err.publicMessage)
        );

        // Even if someone forces an arbitrary `rejectUnauthorized: false` property on options,
        // TLS verification remains unconditionally mandatory!
        await assert.rejects(
          () =>
            defaultPinnedTransport.request({
              url: new URL(`https://es-internal.corp.example:${port}/services/server/info`),
              method: 'GET',
              headers: {},
              originalHostname: 'es-internal.corp.example',
              port,
              protocol: 'https:',
              isIpLiteral: false,
              pinnedAddress: { address: '127.0.0.1', family: 4 },
              timeoutMs: 3000,
              maxResponseBytes: 8192,
              truncateOnLimit: false,
              ...({ rejectUnauthorized: false } as Record<string, unknown>),
            }),
          (err: unknown) =>
            err instanceof SafeNetworkError && err.code === 'CONNECTION_FAILED'
        );

        // With verified server-managed CA handle: succeeds over pinned TLS!
        const okResp = await defaultPinnedTransport.request({
          url: new URL(`https://es-internal.corp.example:${port}/services/server/info`),
          method: 'PATCH',
          headers: {},
          body: '{"status":"in_progress"}',
          originalHostname: 'es-internal.corp.example',
          port,
          protocol: 'https:',
          isIpLiteral: false,
          pinnedAddress: { address: '127.0.0.1', family: 4 },
          timeoutMs: 3000,
          maxResponseBytes: 8192,
          truncateOnLimit: false,
          tlsCaTrust: loaded.handle!,
        });
        assert.equal(okResp.statusCode, 200);
        assert.deepEqual(JSON.parse(okResp.body), { method: 'PATCH', ok: true });

        // With valid CA handle but mismatched hostname: STILL FAILS (SAN verification enforced)
        await assert.rejects(
          () =>
            defaultPinnedTransport.request({
              url: new URL(`https://wrong-host.corp.example:${port}/services/server/info`),
              method: 'GET',
              headers: {},
              originalHostname: 'wrong-host.corp.example',
              port,
              protocol: 'https:',
              isIpLiteral: false,
              pinnedAddress: { address: '127.0.0.1', family: 4 },
              timeoutMs: 3000,
              maxResponseBytes: 8192,
              truncateOnLimit: false,
              tlsCaTrust: loaded.handle!,
            }),
          (err: unknown) =>
            err instanceof SafeNetworkError &&
            err.code === 'CONNECTION_FAILED' &&
            err.message === 'ERR_TLS_CERT_ALTNAME_INVALID'
        );
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    } finally {
      cleanupDir(dir);
    }
  });
});

describe('Stage E3-B [2]: Splunk ES Security Policy (Endpoints, DNS, Paths, Query Params, Methods)', () => {
  it('enforces separate server-managed ES host/CIDR/port policies, HTTPS, and fail-closed defaults', () => {
    // Empty ES env is fail-closed even if HEC env vars exist
    const emptyPolicy = loadSplunkEsTrustedNetworkPolicy({
      SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'hec.example.com',
    });
    assert.throws(
      () => validateSplunkEsBaseEndpointUrl('https://hec.example.com:8089', emptyPolicy),
      (err: unknown) =>
        err instanceof SplunkIntegrationError &&
        err.code === 'SPLUNK_ES_HOST_NOT_ALLOWLISTED'
    );

    // Internal ES hosts require RFC1918 CIDRs
    assert.throws(
      () =>
        loadSplunkEsTrustedNetworkPolicy({
          [SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR]: 'splunk-es.corp.internal',
        }),
      (err: unknown) =>
        err instanceof SplunkIntegrationError &&
        err.code === 'SPLUNK_ES_INVALID_NETWORK_POLICY'
    );

    // Rejects loopback/metadata CIDRs
    for (const badCidr of ['127.0.0.0/8', '169.254.0.0/16', '0.0.0.0/0', '8.8.8.0/24']) {
      assert.throws(
        () =>
          loadSplunkEsTrustedNetworkPolicy({
            [SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR]: 'splunk-es.corp.internal',
            [SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR]: badCidr,
          }),
        SplunkIntegrationError
      );
    }

    const policy = loadSplunkEsTrustedNetworkPolicy({
      [SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR]: 'es-stack.splunkcloud.com,.secops.example.com',
      [SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR]: 'splunk-es.corp.internal,.soc.local',
      [SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR]: '10.20.0.0/16,192.168.50.0/24',
    });

    const summary = summarizeSplunkEsNetworkPolicy(policy);
    assert.equal(summary.tlsVerificationRequired, true);
    assert.equal(summary.redirectsAllowed, false);
    assert.deepEqual(summary.allowedPorts, [8089, 443]);
    assert.equal(summary.privateDestinationsEnabled, true);
    assert.equal(summary.customCaConfigured, false);

    // Valid Splunk Cloud & On-Premises endpoints
    const cloud = validateSplunkEsBaseEndpointUrl('https://es-stack.splunkcloud.com:8089', policy);
    assert.equal(cloud.destinationScope, 'public_https');
    assert.equal(cloud.deploymentTarget, 'splunk_cloud');
    assert.equal(cloud.port, 8089);

    const onPrem = validateSplunkEsBaseEndpointUrl('https://splunk-es.corp.internal:8089', policy);
    assert.equal(onPrem.destinationScope, 'approved_internal_https');
    assert.equal(onPrem.deploymentTarget, 'on_premises');

    // Reject HTTP, embedded creds, fragments, query strings, embedded path, IP literals, loopback, unapproved hosts, unapproved ports
    const invalidEndpoints: Array<[string, string]> = [
      ['http://es-stack.splunkcloud.com:8089', 'SPLUNK_ES_HTTPS_REQUIRED'],
      ['https://admin:secret@es-stack.splunkcloud.com:8089', 'SPLUNK_ES_EMBEDDED_CREDENTIALS_FORBIDDEN'],
      ['https://es-stack.splunkcloud.com:8089/#frag', 'SPLUNK_ES_FRAGMENT_FORBIDDEN'],
      ['https://es-stack.splunkcloud.com:8089/?output_mode=json', 'SPLUNK_ES_QUERY_FORBIDDEN_IN_BASE_URL'],
      ['https://es-stack.splunkcloud.com:8089/services/server/info', 'SPLUNK_ES_INVALID_BASE_PATH'],
      ['https://10.20.1.5:8089', 'SPLUNK_ES_IP_LITERAL_FORBIDDEN'],
      ['https://[::1]:8089', 'SPLUNK_ES_IP_LITERAL_FORBIDDEN'],
      ['https://localhost:8089', 'SPLUNK_ES_DESTINATION_REJECTED'],
      ['https://metadata.google.internal:8089', 'SPLUNK_ES_DESTINATION_REJECTED'],
      ['https://splunkes:8089', 'SPLUNK_ES_DESTINATION_REJECTED'],
      ['https://evil.example.com:8089', 'SPLUNK_ES_HOST_NOT_ALLOWLISTED'],
      ['https://es-stack.splunkcloud.com:22', 'SPLUNK_ES_PORT_NOT_APPROVED'],
      ['https://es-stack.splunkcloud.com:8088', 'SPLUNK_ES_PORT_NOT_APPROVED'],
    ];

    for (const [url, expectedCode] of invalidEndpoints) {
      const classified = classifySplunkEsDestination(url, policy);
      assert.equal(classified.classification, 'rejected', `Expected rejected for ${url}`);
      assert.equal(classified.errorCode, expectedCode, `Unexpected code for ${url}`);
    }

    // Custom approved port via server env var works
    const customPortPolicy = loadSplunkEsTrustedNetworkPolicy({
      [SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR]: 'es-stack.splunkcloud.com',
      [SPLUNK_ES_ALLOWED_PORTS_ENV_VAR]: '8089,8443',
    });
    assert.equal(
      validateSplunkEsBaseEndpointUrl('https://es-stack.splunkcloud.com:8443', customPortPolicy).port,
      8443
    );
  });

  it('validates DNS A/AAAA records, rejects mixed answers, rejects IPv6 ULA & loopback, and pins validated IP', async () => {
    const policy = loadSplunkEsTrustedNetworkPolicy({
      [SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR]: 'es-cloud.splunkcloud.com',
      [SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR]: 'es-onprem.corp.internal',
      [SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR]: '10.20.0.0/16',
    });

    // Public host resolving cleanly to public IPv4 + IPv6
    const { resolver: goodDns } = makeDnsResolver({
      'es-cloud.splunkcloud.com': {
        v4: ['93.184.216.34'],
        v6: ['2606:2800:220:1:248:1893:25c8:1946'],
      },
      'es-onprem.corp.internal': { v4: ['10.20.5.12'] },
    });
    const pubResolved = await resolveAndValidateSplunkEsEndpoint(
      'https://es-cloud.splunkcloud.com:8089',
      policy,
      { dnsResolver: goodDns }
    );
    assert.equal(pubResolved.resolution.pinnedAddress.address, '93.184.216.34');
    assert.equal(pubResolved.resolution.resolvedScope, 'public');

    const privResolved = await resolveAndValidateSplunkEsEndpoint(
      'https://es-onprem.corp.internal:8089',
      policy,
      { dnsResolver: goodDns }
    );
    assert.equal(privResolved.resolution.pinnedAddress.address, '10.20.5.12');
    assert.equal(privResolved.resolution.resolvedScope, 'approved_private_rfc1918');

    // Mixed DNS answer (approved RFC1918 + unapproved 192.168.1.5) -> rejected
    const { resolver: mixedPrivateDns } = makeDnsResolver({
      'es-onprem.corp.internal': { v4: ['10.20.5.12', '192.168.1.5'] },
    });
    await assert.rejects(
      () =>
        resolveAndValidateSplunkEsEndpoint('https://es-onprem.corp.internal:8089', policy, {
          dnsResolver: mixedPrivateDns,
        }),
      (err: unknown) =>
        err instanceof SafeNetworkError && err.code === 'PROHIBITED_DESTINATION'
    );

    // Public ES host resolving to private RFC1918 or metadata IP -> rejected
    const { resolver: rebindDns } = makeDnsResolver({
      'es-cloud.splunkcloud.com': { v4: ['10.20.5.12'] },
    });
    await assert.rejects(
      () =>
        resolveAndValidateSplunkEsEndpoint('https://es-cloud.splunkcloud.com:8089', policy, {
          dnsResolver: rebindDns,
        }),
      (err: unknown) =>
        err instanceof SafeNetworkError && err.code === 'PROHIBITED_DESTINATION'
    );

    // Internal host resolving to IPv6 ULA -> rejected with UNSUPPORTED_PRIVATE_IPV6_POLICY
    const { resolver: ulaDns } = makeDnsResolver({
      'es-onprem.corp.internal': { v6: ['fd00:ec2::254'] },
    });
    await assert.rejects(
      () =>
        resolveAndValidateSplunkEsEndpoint('https://es-onprem.corp.internal:8089', policy, {
          dnsResolver: ulaDns,
        }),
      (err: unknown) =>
        err instanceof SafeNetworkError && err.code === 'UNSUPPORTED_PRIVATE_IPV6_POLICY'
    );
  });

  it('enforces capability-based API path allowlist, rejects arbitrary /services/* paths, validates query params, and enforces per-operation HTTP methods', () => {
    // Verify all 5 capability categories exist and are disabled for execution in E3-B
    const capabilities = new Set(
      Object.values(SPLUNK_ES_OPERATION_POLICIES).map((p) => p.capability)
    );
    assert.deepEqual(
      [...capabilities].sort(),
      [
        'connectivity_discovery',
        'correlation_search_admin',
        'mission_control_findings_investigations',
        'notable_incident_review',
        'notable_read_search',
      ]
    );
    for (const op of Object.values(SPLUNK_ES_OPERATION_POLICIES)) {
      assert.equal(op.enabledInStageE3B, false);
    }

    // Approved paths classify accurately with distinct RBAC permissions
    assert.equal(
      classifySplunkEsApiOperation('/services/server/info', 'GET').requiredPermission,
      'splunk_es.view'
    );
    assert.equal(
      classifySplunkEsApiOperation('/services/search/jobs/1700000000.123/results', 'GET')
        .requiredPermission,
      'splunk_es.notables.view'
    );
    assert.equal(
      classifySplunkEsApiOperation('/services/notable_update', 'POST').requiredPermission,
      'splunk_es.notables.manage'
    );
    assert.equal(
      classifySplunkEsApiOperation(
        '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches',
        'GET'
      ).requiredPermission,
      'splunk_es.correlation_searches.view'
    );
    assert.equal(
      classifySplunkEsApiOperation(
        '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/SoVaEye_Critical',
        'POST'
      ).requiredPermission,
      'splunk_es.correlation_searches.deploy'
    );
    assert.equal(
      classifySplunkEsApiOperation(
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-12345',
        'PATCH'
      ).requiredPermission,
      'splunk_es.investigations.manage'
    );
    assert.equal(
      classifySplunkEsApiOperation(
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-12345',
        'POST'
      ).requiredPermission,
      'splunk_es.investigations.manage'
    );

    // Arbitrary /services/* paths, traversal, and encoded separators are REJECTED
    const blockedPaths = [
      '/services/admin/users',
      '/services/data/inputs/script',
      '/services/server/control/restart',
      '/services/search/jobs/export',
      '/services/search/jobs/oneshot',
      '/services/search/jobs/control',
      '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/_reload',
      '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/_acl',
      '/services/apps/local/search',
      '/services/server/info/../admin/users',
      '/services/server/info%2f..%2fadmin',
      '/services//server/info',
      '/services/server/info?output_mode=json',
      '/servicesNS/nobody/missioncontrol/public/v2/findings/bad/segment',
    ];
    for (const p of blockedPaths) {
      assert.throws(() => validateSplunkEsApiPath(p), SplunkIntegrationError, `Should reject ${p}`);
    }

    // Method policy enforcement
    assert.throws(
      () => validateSplunkEsHttpMethod('POST', 'es_server_info'),
      (err: unknown) =>
        err instanceof SplunkIntegrationError &&
        err.code === 'SPLUNK_ES_METHOD_NOT_PERMITTED'
    );
    assert.throws(
      () => validateSplunkEsHttpMethod('DELETE', 'es_mc_finding_update'),
      (err: unknown) =>
        err instanceof SplunkIntegrationError &&
        err.code === 'SPLUNK_ES_METHOD_NOT_PERMITTED'
    );
    const patchCheck = validateSplunkEsHttpMethod('PATCH', 'es_mc_finding_update');
    assert.equal(patchCheck.method, 'PATCH');
    assert.equal(patchCheck.requiredPermission, 'splunk_es.notables.manage');
    assert.deepEqual(patchCheck.methodAuthorization, {
      scope: 'splunk_es_rest',
      allowedMethods: ['PUT', 'PATCH'],
    });

    // Strict query parameter validation & raw SPL rejection
    const validSearchParams = validateSplunkEsQueryParams('es_search_job_results', {
      output_mode: 'json',
      count: 50,
      offset: 0,
    });
    assert.deepEqual(validSearchParams, { output_mode: 'json', count: '50', offset: '0' });

    assert.throws(
      () => validateSplunkEsQueryParams('es_server_info', { output_mode: 'xml' }),
      SplunkIntegrationError
    );
    assert.throws(
      () => validateSplunkEsQueryParams('es_server_info', { unexpected: '1' }),
      (err: unknown) =>
        err instanceof SplunkIntegrationError &&
        err.code === 'SPLUNK_ES_QUERY_PARAM_NOT_ALLOWED'
    );
    for (const forbiddenKey of ['search', 'spl', 'q', 'eval', 'command']) {
      assert.throws(
        () =>
          validateSplunkEsQueryParams('es_search_job_create_readonly', {
            [forbiddenKey]: '| inputlookup notable',
          }),
        (err: unknown) =>
          err instanceof SplunkIntegrationError &&
          err.code === 'SPLUNK_ES_QUERY_PARAM_PROHIBITED'
      );
    }

    // End-to-end request policy & safeHttpRequest options enforce no redirects
    const policy = loadSplunkEsTrustedNetworkPolicy({
      [SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR]: 'es-cloud.splunkcloud.com',
    });
    const validatedReq = validateSplunkEsRequestPolicy({
      baseUrl: 'https://es-cloud.splunkcloud.com:8089',
      apiPath: '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv_001',
      method: 'PATCH',
      operationId: 'es_mc_investigation_update',
      policy,
    });
    const safeOpts = buildSafeHttpOptionsForSplunkEsRequest(validatedReq, policy);
    assert.equal(safeOpts.followRedirects, false);
    assert.equal(safeOpts.maxRedirects, 0);
    assert.equal(safeOpts.allowProtocolDowngrade, false);
    assert.deepEqual(safeOpts.allowedDomains, ['es-cloud.splunkcloud.com']);
    assert.equal(safeOpts.privateNetworkPolicy, undefined);
  });
});

describe('Stage E3-B [3]: Bearer, Session-Key, PEM & Nested JSON Secret Redaction', () => {
  it('redacts Bearer tokens, Splunk tokens, session keys, PEM private keys, mixed-case headers, nested JSON, and malicious error echoes without corrupting benign diagnostics', () => {
    const bearerJwt =
      ["eyJ", "hbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdmNfZXMiLCJpc3MiOiJzcGx1bmsifQ.SuperSecretSig987654321"].join('');
    const splunkSession = '7a9b8c6d5e4f3a2b1c0d9e8f7a6b5c4d^session';
    const hecToken = '11223344-5566-7788-99aa-bbccddeeff00';
    const apiToken = 'es_tok_99887766554433221100aabb';
    const pemKey = [
      ["-----BEGIN", " RSA PRIVATE KEY-----"].join(''),
      'MIIEowIBAAKCAQEA7FakePrivateKeyMaterialLineOne1234567890',
      'FakePrivateKeyMaterialLineTwo0987654321abcdef',
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');

    // Mixed-case Authorization headers
    const mixedCaseBearer = scrubSplunkSecrets(
      `Upstream rejected aUtHoRiZaTiOn: bEaReR ${bearerJwt} with HTTP 401`
    );
    assert.equal(mixedCaseBearer.includes(bearerJwt), false);
    assert.ok(mixedCaseBearer.includes('[REDACTED_BEARER_TOKEN]'));

    const mixedCaseSplunk = scrubSplunkSecrets(
      `Collector rejected aUtHoRiZaTiOn: sPlUnK ${hecToken}`
    );
    assert.equal(mixedCaseSplunk.includes(hecToken), false);
    assert.ok(mixedCaseSplunk.includes('[REDACTED_SPLUNK_HEC_TOKEN]'));

    // Splunk XML & JSON session keys
    const xmlEcho = scrubSplunkSecrets(
      `<response><sessionKey>${splunkSession}</sessionKey></response>`
    );
    assert.equal(xmlEcho.includes(splunkSession), false);
    assert.ok(xmlEcho.includes('[REDACTED_SPLUNK_SESSION_KEY]'));

    const kvSession = redactSecretString(
      `Cookie splunkd_8089=${splunkSession}; sessionKey="${splunkSession}"`
    );
    assert.equal(kvSession.includes(splunkSession), false);
    assert.ok(kvSession.includes('[REDACTED_SPLUNK_SESSION_KEY]'));

    // Standalone JWT & API tokens
    const rawJwtEcho = scrubSplunkSecrets(`Malicious echo: ${bearerJwt} and es_api_token=${apiToken}`);
    assert.equal(rawJwtEcho.includes(bearerJwt), false);
    assert.equal(rawJwtEcho.includes(apiToken), false);

    // Multiline PEM private key block
    const pemEcho = scrubSplunkSecrets(`TLS config error:\n${pemKey}\nend`);
    assert.equal(pemEcho.includes('FakePrivateKeyMaterialLineOne'), false);
    assert.ok(pemEcho.includes('[REDACTED_PRIVATE_KEY]'));

    // Nested JSON error response payload
    const maliciousJson = {
      status: 401,
      error: {
        message: `Rejected Authorization: Bearer ${bearerJwt}`,
        sessionKey: splunkSession,
        nested: {
          esApiToken: apiToken,
          headers: {
            Authorization: `Splunk ${hecToken}`,
            'X-Api-Key': apiToken,
          },
          privateKey: pemKey,
          safeDiagnostic: 'Splunk ES REST endpoint returned HTTP 401 Unauthorized.',
        },
      },
    };
    const scrubbedObj = scrubSplunkSecretsInObject(maliciousJson, [bearerJwt, splunkSession]);
    const serialized = JSON.stringify(scrubbedObj);
    assert.equal(serialized.includes(bearerJwt), false);
    assert.equal(serialized.includes(splunkSession), false);
    assert.equal(serialized.includes(hecToken), false);
    assert.equal(serialized.includes(apiToken), false);
    assert.equal(serialized.includes('FakePrivateKeyMaterialLineOne'), false);
    assert.equal(
      scrubbedObj.error.nested.safeDiagnostic,
      'Splunk ES REST endpoint returned HTTP 401 Unauthorized.'
    );

    // Sanitized error messages also scrub array of known secrets
    const errMsg = sanitizeSplunkErrorMessage(
      new Error(`HTTP 403 echoing ${bearerJwt} and ${splunkSession}`),
      [bearerJwt, splunkSession]
    );
    assert.equal(errMsg.includes(bearerJwt), false);
    assert.equal(errMsg.includes(splunkSession), false);

    // Benign diagnostic messages preserved
    const benign =
      'Splunk Enterprise Security capability check completed in 38 ms with HTTP 200.';
    assert.equal(redactSecretString(benign), benign);
    assert.equal(redactSecretsInObject({ message: benign }).message, benign);
  });
});

describe('Stage E3-B [4]: IAM / RBAC Seven Splunk ES Permissions & Additive Migration v9', () => {
  it('registers all 9 splunk_es.* permissions, enforces strict separation of duties, and restricts correlation_searches.deploy to Super Admin by default', () => {
    assert.equal(SPLUNK_ES_PERMISSION_KEYS.length, 9);
    assert.equal(PERMISSION_CATALOG.length, 83);

    const byKey = new Map(PERMISSION_CATALOG.map((p) => [p.key, p]));
    for (const key of SPLUNK_ES_PERMISSION_KEYS) {
      const def = byKey.get(key);
      assert.ok(def, `Missing permission ${key}`);
      assert.equal(def.domain, 'splunk_es');
    }

    assert.equal(byKey.get('splunk_es.view')?.isSensitive, false);
    assert.equal(byKey.get('splunk_es.manage')?.isSensitive, true);
    assert.equal(byKey.get('splunk_es.notables.view')?.isSensitive, false);
    assert.equal(byKey.get('splunk_es.notables.manage')?.isSensitive, true);
    assert.equal(byKey.get('splunk_es.investigations.view')?.isSensitive, false);
    assert.equal(byKey.get('splunk_es.investigations.manage')?.isSensitive, true);
    assert.equal(byKey.get('splunk_es.rba.manage')?.isSensitive, true);
    assert.equal(byKey.get('splunk_es.correlation_searches.view')?.isSensitive, false);
    assert.equal(byKey.get('splunk_es.correlation_searches.deploy')?.isSensitive, true);

    const roleBySlug = new Map(SYSTEM_ROLES.map((r) => [r.slug, new Set(r.permissions)]));

    // Super Admin has all 7
    const superPerms = roleBySlug.get('super_admin')!;
    for (const k of SPLUNK_ES_PERMISSION_KEYS) {
      assert.equal(superPerms.has(k), true, `super_admin should have ${k}`);
    }

    // Administrator has splunk.manage (HEC) but ZERO splunk_es.* (proves no inheritance from splunk.manage)
    const adminPerms = roleBySlug.get('administrator')!;
    assert.equal(adminPerms.has('splunk.manage'), true);
    for (const k of SPLUNK_ES_PERMISSION_KEYS) {
      assert.equal(adminPerms.has(k), false, `administrator must NOT have ${k} by default`);
    }

    // Integration Operator: ONLY splunk_es.view and splunk_es.manage (no deploy, no RBA, no notables)
    const intOpPerms = roleBySlug.get('integration_operator')!;
    assert.equal(intOpPerms.has('splunk_es.view'), true);
    assert.equal(intOpPerms.has('splunk_es.manage'), true);
    assert.equal(intOpPerms.has('splunk_es.correlation_searches.deploy'), false);
    assert.equal(intOpPerms.has('splunk_es.correlation_searches.view'), false);
    assert.equal(intOpPerms.has('splunk_es.rba.manage'), false);
    assert.equal(intOpPerms.has('splunk_es.notables.view'), false);
    assert.equal(intOpPerms.has('splunk_es.notables.manage'), false);

    // SOC Analyst: ONLY splunk_es.view, splunk_es.notables.view, and splunk_es.investigations.view (read-only)
    const analystPerms = roleBySlug.get('soc_analyst')!;
    assert.equal(analystPerms.has('splunk_es.view'), true);
    assert.equal(analystPerms.has('splunk_es.notables.view'), true);
    assert.equal(analystPerms.has('splunk_es.investigations.view'), true);
    assert.equal(analystPerms.has('splunk_es.manage'), false);
    assert.equal(analystPerms.has('splunk_es.notables.manage'), false);
    assert.equal(analystPerms.has('splunk_es.investigations.manage'), false);
    assert.equal(analystPerms.has('splunk_es.rba.manage'), false);
    assert.equal(analystPerms.has('splunk_es.correlation_searches.view'), false);
    assert.equal(analystPerms.has('splunk_es.correlation_searches.deploy'), false);

    // Other roles (security_manager, auditor, viewer): ZERO splunk_es.* by default
    for (const slug of ['security_manager', 'auditor', 'viewer'] as const) {
      const perms = roleBySlug.get(slug)!;
      for (const k of SPLUNK_ES_PERMISSION_KEYS) {
        assert.equal(perms.has(k), false, `${slug} must NOT have ${k} by default`);
      }
    }

    // Only Super Admin has splunk_es.correlation_searches.deploy by default
    const deployHolders = SYSTEM_ROLES.filter((r) =>
      r.permissions.includes('splunk_es.correlation_searches.deploy')
    ).map((r) => r.slug);
    assert.deepEqual(deployHolders, ['super_admin']);
  });

  it('runs additive Migration v9 cleanly on fresh DB and upgrades existing v8 DB preserving users, custom roles, and non-inheritance from splunk.manage', () => {
    const dir = createTempDir('migration-v9');
    const freshPath = path.join(dir, 'fresh.sqlite');
    const upgradePath = path.join(dir, 'upgrade-v8.sqlite');

    try {
      // A. Fresh database
      const freshDb = new OperationalDatabase({ dbPath: freshPath });
      assert.ok(freshDb.getSchemaVersion() >= 9);
      const migrationV9 = MIGRATIONS.find((m) => m.version === 9)!;
      assert.ok(migrationV9);
      // Migration v9 itself remained IAM-only and did not create ES integration tables
      assert.equal(/CREATE\s+TABLE[\s\S]*splunk_es_integrations/i.test(migrationV9.sql), false);

      const freshAudit = new AuditLogService(freshDb);
      const freshIam = new IamService({ db: freshDb, auditLog: freshAudit, env: { NODE_ENV: 'test' } });
      assert.equal(freshIam.listPermissions().length, 83);
      // Repeated reopen & re-seeding must not duplicate permissions
      freshDb.reopen();
      const freshIam2 = new IamService({ db: freshDb, auditLog: new AuditLogService(freshDb), env: { NODE_ENV: 'test' } });
      assert.equal(freshIam2.listPermissions().length, 83);
      assert.equal(freshDb.getTableCounts().iam_permissions, 83);
      freshDb.close();

      // B. Simulate an existing v8 database (before Migration v9 existed)
      const rawV8 = new DatabaseSync(upgradePath);
      rawV8.exec('PRAGMA foreign_keys = ON;');
      rawV8.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY,
          name TEXT NOT NULL,
          applied_at TEXT NOT NULL
        );
      `);
      for (const m of MIGRATIONS.filter((m) => m.version <= 8)) {
        rawV8.exec(m.sql);
        rawV8
          .prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)')
          .run(m.version, m.name, '2026-12-10T00:00:00.000Z');
      }
      // Seed pre-v9 permissions (only non-splunk_es) and system roles + custom HEC-only role + existing user
      for (const p of PERMISSION_CATALOG.filter((p) => p.domain !== 'splunk_es')) {
        rawV8
          .prepare(
            'INSERT INTO iam_permissions (key, domain, name, description, is_sensitive) VALUES (?, ?, ?, ?, ?)'
          )
          .run(p.key, p.domain, p.name, p.description, p.isSensitive ? 1 : 0);
      }
      for (const r of SYSTEM_ROLES) {
        rawV8
          .prepare(
            "INSERT INTO iam_roles (id, name, slug, description, is_system, is_protected, created_at, updated_at, created_by) VALUES (?, ?, ?, ?, 1, 1, '2026-12-10T00:00:00Z', '2026-12-10T00:00:00Z', 'system')"
          )
          .run(r.id, r.name, r.slug, r.description);
        for (const permKey of r.permissions.filter((k) => !k.startsWith('splunk_es.'))) {
          rawV8
            .prepare(
              "INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by) VALUES (?, ?, '2026-12-10T00:00:00Z', 'system')"
            )
            .run(r.id, permKey);
        }
      }
      // Custom HEC-only role with splunk.manage
      rawV8
        .prepare(
          "INSERT INTO iam_roles (id, name, slug, description, is_system, is_protected, created_at, updated_at, created_by) VALUES ('role_custom_hec', 'HEC Admin', 'hec_admin', 'Custom HEC role', 0, 0, '2026-12-10T00:00:00Z', '2026-12-10T00:00:00Z', 'owner')"
        )
        .run();
      rawV8
        .prepare(
          "INSERT INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by) VALUES ('role_custom_hec', 'splunk.manage', '2026-12-10T00:00:00Z', 'owner')"
        )
        .run();
      rawV8
        .prepare(
          "INSERT INTO iam_users (id, username, email, display_name, password_hash, password_version, status, must_change_password, failed_login_attempts, password_changed_at, created_at, updated_at, created_by) VALUES ('usr_existing_hec', 'hec.ops', 'hec@example.com', 'HEC Ops', 'hash', 'scrypt-v1', 'active', 0, 0, '2026-12-10T00:00:00Z', '2026-12-10T00:00:00Z', '2026-12-10T00:00:00Z', 'owner')"
        )
        .run();
      rawV8
        .prepare(
          "INSERT INTO iam_user_roles (user_id, role_id, assigned_at, assigned_by) VALUES ('usr_existing_hec', 'role_custom_hec', '2026-12-10T00:00:00Z', 'owner')"
        )
        .run();
      rawV8
        .prepare("UPDATE iam_bootstrap_state SET is_bootstrapped = 1 WHERE id = 1")
        .run();
      rawV8.close();

      // Open with OperationalDatabase -> runs Migration v9+ automatically!
      const upgradedDb = new OperationalDatabase({ dbPath: upgradePath });
      assert.ok(upgradedDb.getSchemaVersion() >= 12);
      assert.equal(upgradedDb.getTableCounts().iam_permissions, 83);

      // Verify Migration v9/v12 granted system roles BEFORE IamService runs
      const conn = upgradedDb.getConnection();
      const customRolePerms = (
        conn
          .prepare('SELECT permission_key FROM iam_role_permissions WHERE role_id = ?')
          .all('role_custom_hec') as Array<{ permission_key: string }>
      ).map((r) => r.permission_key);
      assert.deepEqual(customRolePerms, ['splunk.manage']);

      const superEsPerms = (
        conn
          .prepare(
            "SELECT permission_key FROM iam_role_permissions WHERE role_id = 'role_sys_super_admin' AND permission_key LIKE 'splunk_es.%'"
          )
          .all() as Array<{ permission_key: string }>
      ).map((r) => r.permission_key);
      assert.equal(superEsPerms.length, 9);

      const intOpEsPerms = (
        conn
          .prepare(
            "SELECT permission_key FROM iam_role_permissions WHERE role_id = 'role_sys_integration_operator' AND permission_key LIKE 'splunk_es.%' ORDER BY permission_key ASC"
          )
          .all() as Array<{ permission_key: string }>
      ).map((r) => r.permission_key);
      assert.deepEqual(intOpEsPerms, ['splunk_es.manage', 'splunk_es.view']);

      const analystEsPerms = (
        conn
          .prepare(
            "SELECT permission_key FROM iam_role_permissions WHERE role_id = 'role_sys_soc_analyst' AND permission_key LIKE 'splunk_es.%' ORDER BY permission_key ASC"
          )
          .all() as Array<{ permission_key: string }>
      ).map((r) => r.permission_key);
      assert.deepEqual(analystEsPerms, [
        'splunk_es.investigations.view',
        'splunk_es.notables.view',
        'splunk_es.view',
      ]);

      // Initialize IamService and confirm existing user & custom role preserved intact
      const upgradedIam = new IamService({
        db: upgradedDb,
        auditLog: new AuditLogService(upgradedDb),
        env: { NODE_ENV: 'test' },
      });
      const hecUser = upgradedIam.getUserById('usr_existing_hec');
      assert.equal(hecUser.username, 'hec.ops');
      assert.equal(hecUser.permissions.includes('splunk.manage'), true);
      assert.equal(hecUser.permissions.includes('splunk_es.manage'), false);
      assert.equal(hecUser.permissions.includes('splunk_es.view'), false);

      upgradedDb.close();
    } finally {
      cleanupDir(dir);
    }
  });

  it('enforces fail-closed RBAC middleware checks for Splunk ES permissions across roles', async () => {
    const db = new OperationalDatabase({ dbPath: ':memory:' });
    const audit = new AuditLogService(db);
    const iam = new IamService({ db, auditLog: audit, env: { NODE_ENV: 'test' } });

    const superSession = iam.bootstrapSuperAdmin(
      {
        username: 'super.owner',
        displayName: 'Super Owner',
        password: 'SovaEye#Owner!2026Strong',
      },
      'cli'
    );
    const roles = iam.listRoles();
    const adminRole = roles.find((r) => r.slug === 'administrator')!;
    const intOpRole = roles.find((r) => r.slug === 'integration_operator')!;
    const analystRole = roles.find((r) => r.slug === 'soc_analyst')!;

    const adminUser = iam.createUser(superSession.actor, {
      username: 'org.admin',
      displayName: 'Org Admin',
      password: 'SovaEye#Admin!2026Strong',
      roleIds: [adminRole.id],
      mustChangePassword: false,
    });
    const intOpUser = iam.createUser(superSession.actor, {
      username: 'int.op',
      displayName: 'Integration Op',
      password: 'SovaEye#IntOp!2026Strong',
      roleIds: [intOpRole.id],
      mustChangePassword: false,
    });
    const analystUser = iam.createUser(superSession.actor, {
      username: 'soc.analyst',
      displayName: 'SOC Analyst',
      password: 'SovaEye#SocAn!2026Strong',
      roleIds: [analystRole.id],
      mustChangePassword: false,
    });

    const adminSession = iam.login({ username: adminUser.username, password: 'SovaEye#Admin!2026Strong' });
    const intOpSession = iam.login({ username: intOpUser.username, password: 'SovaEye#IntOp!2026Strong' });
    const analystSession = iam.login({ username: analystUser.username, password: 'SovaEye#SocAn!2026Strong' });

    const rbac = createRbacGuards(iam, audit);
    const app = express();
    app.get(
      '/test/es/view',
      rbac.requirePermission('splunk_es.view'),
      (_req, res) => res.json({ ok: true })
    );
    app.post(
      '/test/es/manage',
      rbac.requirePermission('splunk_es.manage'),
      (_req, res) => res.json({ ok: true })
    );
    app.get(
      '/test/es/notables',
      rbac.requirePermission('splunk_es.notables.view'),
      (_req, res) => res.json({ ok: true })
    );
    app.post(
      '/test/es/deploy',
      rbac.requirePermission('splunk_es.correlation_searches.deploy'),
      (_req, res) => res.json({ ok: true })
    );

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    const baseUrl = `http://127.0.0.1:${address.port}`;

    try {
      // Unauthenticated -> 401 fail closed
      const unauth = await fetch(`${baseUrl}/test/es/view`);
      assert.equal(unauth.status, 401);

      // Administrator (has splunk.manage) MUST NOT inherit splunk_es.manage or deploy
      const adminManage = await fetch(`${baseUrl}/test/es/manage`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSession.sessionToken}` },
      });
      assert.equal(adminManage.status, 403);

      const adminDeploy = await fetch(`${baseUrl}/test/es/deploy`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSession.sessionToken}` },
      });
      assert.equal(adminDeploy.status, 403);

      // Integration Operator: allowed splunk_es.manage, DENIED splunk_es.correlation_searches.deploy & splunk_es.notables.view
      const intOpManage = await fetch(`${baseUrl}/test/es/manage`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${intOpSession.sessionToken}` },
      });
      assert.equal(intOpManage.status, 200);

      const intOpDeploy = await fetch(`${baseUrl}/test/es/deploy`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${intOpSession.sessionToken}` },
      });
      assert.equal(intOpDeploy.status, 403);

      const intOpNotables = await fetch(`${baseUrl}/test/es/notables`, {
        headers: { Authorization: `Bearer ${intOpSession.sessionToken}` },
      });
      assert.equal(intOpNotables.status, 403);

      // SOC Analyst: allowed splunk_es.notables.view, DENIED splunk_es.manage & deploy
      const analystNotables = await fetch(`${baseUrl}/test/es/notables`, {
        headers: { Authorization: `Bearer ${analystSession.sessionToken}` },
      });
      assert.equal(analystNotables.status, 200);

      const analystManage = await fetch(`${baseUrl}/test/es/manage`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${analystSession.sessionToken}` },
      });
      assert.equal(analystManage.status, 403);

      // Super Admin: allowed correlation_searches.deploy
      const superDeploy = await fetch(`${baseUrl}/test/es/deploy`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${superSession.sessionToken}` },
      });
      assert.equal(superDeploy.status, 200);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
    }
  });
});

describe('Stage E3-B [5]: Dead-Letter Loop Protection for HEC & Reserved Splunk ES Providers', () => {
  it('blocks dead-lettered ES providers, blocks all dead-letters targeting ES Notable/Risk channels, fails closed on unknown providers, and preserves existing Slack/Webhook HEC behavior', () => {
    // Reserved identifiers exist in policy & planned list, NOT registered as supported providers in E3-B
    assert.deepEqual([...SPLUNK_ES_RESERVED_PROVIDER_TYPES], [
      'splunk_es_notable',
      'splunk_es_risk_hec',
    ]);
    assert.ok(PLANNED_FUTURE_DELIVERY_PROVIDERS.includes('splunk_es_notable'));
    assert.ok(PLANNED_FUTURE_DELIVERY_PROVIDERS.includes('splunk_es_risk_hec'));
    assert.equal(
      (SUPPORTED_DELIVERY_PROVIDER_TYPES as readonly string[]).includes('splunk_es_notable'),
      false
    );
    assert.equal(
      (SUPPORTED_DELIVERY_PROVIDER_TYPES as readonly string[]).includes('splunk_es_risk_hec'),
      false
    );

    // Non-dead-letter events are never blocked by the dead-letter guard
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('finding.created', {
        providerType: SPLUNK_ES_NOTABLE_PROVIDER_TYPE,
      }),
      null
    );

    // Existing splunk_hec dead-letter blocked
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
      }),
      'loop_guard_splunk_dead_letter'
    );

    // Reserved ES providers blocked by providerType and by logical destination prefixes
    for (const esProvider of SPLUNK_ES_RESERVED_PROVIDER_TYPES) {
      assert.equal(
        evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
          providerType: esProvider,
          originalEventType: 'finding.created',
        }),
        'loop_guard_splunk_dead_letter'
      );
    }
    for (const destPrefix of ['splunk-es://es_1', 'splunk-es-notable://es_1', 'splunk-es-risk://es_1']) {
      assert.equal(
        evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
          providerType: 'generic_https_webhook',
          destinationUrl: destPrefix,
        }),
        'loop_guard_splunk_dead_letter'
      );
    }

    // ANY dead-letter targeting ES Notable or ES Risk channels is unconditionally blocked
    for (const targetChannel of [
      SPLUNK_ES_NOTABLE_PROVIDER_TYPE,
      SPLUNK_ES_RISK_HEC_PROVIDER_TYPE,
    ] as const) {
      for (const sourceProvider of [
        'generic_https_webhook',
        'slack_incoming_webhook',
        'splunk_hec',
        'splunk_es_notable',
        'splunk_es_risk_hec',
        'unknown_provider',
      ]) {
        assert.equal(
          evaluateSplunkDeadLetterLoopGuard(
            'delivery.dead_lettered',
            { providerType: sourceProvider, originalEventType: 'finding.created' },
            { targetChannel }
          ),
          'loop_guard_splunk_es_dead_letter'
        );
      }
    }

    // Existing Slack and Generic Webhook non-nested dead-letters still allowed for Splunk HEC
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
        providerType: 'slack_incoming_webhook',
        originalEventType: 'assessment.completed',
      }),
      null
    );
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
        providerType: 'generic_https_webhook',
        originalEventType: 'finding.created',
      }),
      null
    );

    // Nested dead-letter still blocked
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
        providerType: 'slack_incoming_webhook',
        originalEventType: 'delivery.dead_lettered',
      }),
      'loop_guard_nested_dead_letter'
    );

    // Unknown or missing provider types fail safely
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
        providerType: 'unvetted_siem_provider',
        originalEventType: 'finding.created',
      }),
      'loop_guard_unknown_provider_dead_letter'
    );
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
        originalEventType: 'finding.created',
      }),
      'loop_guard_unknown_provider_dead_letter'
    );
  });
});
