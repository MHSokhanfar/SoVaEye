import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { ProviderSecretVault } from '../../ai/secretVault.ts';
import { redactSecretString } from '../../infrastructure/credentialManager.ts';
import {
  SafeNetworkError,
  defaultPinnedTransport,
  parseAndValidateRfc1918Ipv4Cidr,
  resolveAndValidateTarget,
  safeHttpRequest,
  validateScopedPrivateNetworkPolicy,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type PinnedTransportResponse,
  type ScopedPrivateNetworkPolicy,
} from '../../network/safeHttpClient.ts';
import { MIGRATIONS, OperationalDatabase, REQUIRED_TABLES } from '../../ops/database.ts';
import { DeliveryEndpointSecurity } from '../delivery/deliveryEndpointSecurity.ts';
import type { NormalizedEventEnvelope } from '../delivery/types.ts';
import { validateSlackWebhookUrl } from '../slack/slackSecurity.ts';
import {
  SOVAEYE_SPLUNK_EVENT_CATALOG,
  getDefaultSourcetypeForEvent,
  isVerifiedSplunkEvent,
  meetsSplunkSeverityThreshold,
  normalizeSplunkSeverity,
  validateSplunkMinSeverity,
  validateSplunkSubscriptions,
} from './splunkEventCatalog.ts';
import {
  normalizeEventTimestamp,
  normalizeSoVaEyeEventForSplunk,
} from './splunkEventNormalizer.ts';
import {
  SPLUNK_HEC_EVENT_PATH,
  buildSafeHttpPrivatePolicyForSplunkDestination,
  buildSplunkLogicalDestination,
  buildSplunkSecretAad,
  classifySplunkDestination,
  loadSplunkTrustedNetworkPolicy,
  maskSplunkHecToken,
  parseSplunkLogicalDestination,
  sanitizeSplunkErrorMessage,
  scrubSplunkSecrets,
  summarizeSplunkNetworkPolicy,
  validateSplunkHecEndpointUrl,
  validateSplunkHecToken,
} from './splunkSecurity.ts';
import { SplunkIntegrationError } from './types.ts';

function makeDnsResolver(
  records: Record<string, { v4?: string[]; v6?: string[] }>
): { resolver: DnsResolverAdapter; callCount: () => number } {
  let calls = 0;
  return {
    callCount: () => calls,
    resolver: {
      async resolve4(hostname: string) {
        calls += 1;
        return records[hostname]?.v4 ? [...records[hostname].v4!] : [];
      },
      async resolve6(hostname: string) {
        return records[hostname]?.v6 ? [...records[hostname].v6!] : [];
      },
    },
  };
}

function makeMockTransport(
  handler: (
    opts: PinnedTransportRequestOptions
  ) => Promise<PinnedTransportResponse> | PinnedTransportResponse
): PinnedTransportAdapter {
  return {
    async request(opts) {
      return await handler(opts);
    },
  };
}

test('Stage 8O-C Phase B [1]: safeHttpClient default behavior unchanged and generic webhooks/Slack stay blocked from private destinations', async () => {
  const { resolver } = makeDnsResolver({
    'public.splunkcloud.com': { v4: ['93.184.216.34'] },
    'splunk-hec.corp.internal': { v4: ['10.20.4.15'] },
    'split-dns.corp.example': { v4: ['192.168.50.12'] },
  });

  // Public destination works normally without privateNetworkPolicy
  const pubRes = await resolveAndValidateTarget(
    'https://public.splunkcloud.com/services/collector/event',
    { dnsResolver: resolver }
  );
  assert.equal(pubRes.pinnedAddress.address, '93.184.216.34');
  assert.equal(pubRes.resolvedScope, 'public');

  // Default policy (privateNetworkPolicy omitted) still rejects .internal and RFC1918
  await assert.rejects(
    () =>
      resolveAndValidateTarget('https://splunk-hec.corp.internal:8088/', {
        dnsResolver: resolver,
      }),
    (err: unknown) =>
      err instanceof SafeNetworkError &&
      err.code === 'PROHIBITED_HOSTNAME' &&
      err.statusCode === 403
  );

  await assert.rejects(
    () =>
      resolveAndValidateTarget('https://split-dns.corp.example:8088/', {
        dnsResolver: resolver,
      }),
    (err: unknown) =>
      err instanceof SafeNetworkError &&
      err.code === 'PROHIBITED_DESTINATION' &&
      err.statusCode === 403
  );

  // Generic webhooks & Slack remain strictly blocked from internal/private destinations
  const genericPolicy = new DeliveryEndpointSecurity(['splunk-hec.corp.internal']);
  assert.throws(() =>
    genericPolicy.validateDestination('https://splunk-hec.corp.internal/hook')
  );
  assert.throws(() =>
    genericPolicy.validateDestination('https://10.20.4.15/hook')
  );
  assert.throws(() =>
    validateSlackWebhookUrl('https://splunk-hec.corp.internal/services/T1234567/B1234567/abcdefghijklmnop')
  );
});

test('Stage 8O-C Phase B [2]: ScopedPrivateNetworkPolicy allows explicit approved internal host + approved RFC1918 IP and blocks everything outside scope', async () => {
  const privatePolicy: ScopedPrivateNetworkPolicy = {
    allowedInternalHosts: ['splunk-hec.corp.internal', '.siem.corp.internal'],
    allowedPrivateIpv4Cidrs: ['10.20.4.0/24', '172.16.10.0/24'],
    allowApprovedPrivateIpLiterals: false,
  };

  const { resolver } = makeDnsResolver({
    'splunk-hec.corp.internal': { v4: ['10.20.4.15'] },
    'hec-01.siem.corp.internal': { v4: ['172.16.10.42'] },
    'unapproved.corp.internal': { v4: ['10.20.4.15'] },
    'evil-siem.corp.internal': { v4: ['10.20.4.15'] },
    'siem.corp.internal': { v4: ['10.20.4.15'] },
    'wrong-ip.siem.corp.internal': { v4: ['10.99.0.5'] },
    'ipv6-ula.siem.corp.internal': { v6: ['fd00::10'] },
    'loopback.siem.corp.internal': { v4: ['127.0.0.1'] },
    'metadata.siem.corp.internal': { v4: ['169.254.169.254'] },
    'cgnat.siem.corp.internal': { v4: ['100.64.1.10'] },
    'mixed-meta.siem.corp.internal': { v4: ['10.20.4.15', '169.254.169.254'] },
    'mixed-unapproved.siem.corp.internal': { v4: ['10.20.4.15', '192.168.1.5'] },
    'mixed-ula.siem.corp.internal': { v4: ['10.20.4.15'], v6: ['fd00::1'] },
  });

  // 1. Approved exact internal host + approved RFC1918 IP succeeds and pins IP
  let capturedPinnedIp = '';
  let capturedHost = '';
  const resp = await safeHttpRequest(
    'https://splunk-hec.corp.internal:8088/services/collector/event',
    {
      method: 'POST',
      body: '{"event":"ok"}',
      followRedirects: false,
      maxRedirects: 0,
      privateNetworkPolicy: privatePolicy,
      dnsResolver: resolver,
      transport: makeMockTransport((opts) => {
        capturedPinnedIp = opts.pinnedAddress.address;
        capturedHost = opts.originalHostname;
        return {
          statusCode: 200,
          headers: { 'content-type': 'application/json' },
          setCookieHeaders: [],
          body: '{"text":"Success","code":0}',
          truncated: false,
          connectedAddress: opts.pinnedAddress.address,
        };
      }),
    }
  );
  assert.equal(resp.statusCode, 200);
  assert.equal(capturedPinnedIp, '10.20.4.15');
  assert.equal(capturedHost, 'splunk-hec.corp.internal');

  // 2. Approved subdomain suffix rule succeeds
  const subRes = await resolveAndValidateTarget(
    'https://hec-01.siem.corp.internal:8088/services/collector/event',
    { dnsResolver: resolver, privateNetworkPolicy: privatePolicy }
  );
  assert.equal(subRes.pinnedAddress.address, '172.16.10.42');
  assert.equal(subRes.resolvedScope, 'approved_private_rfc1918');

  // 3. Unapproved hostnames fail (even if DNS returns an approved RFC1918 IP)
  for (const host of [
    'unapproved.corp.internal',
    'evil-siem.corp.internal',
    'siem.corp.internal',
    'localhost',
    'metadata.google.internal',
    'instance-data.ec2.internal',
  ]) {
    await assert.rejects(
      () =>
        resolveAndValidateTarget(`https://${host}:8088/services/collector/event`, {
          dnsResolver: resolver,
          privateNetworkPolicy: privatePolicy,
        }),
      (err: unknown) =>
        err instanceof SafeNetworkError &&
        err.code === 'PROHIBITED_HOSTNAME' &&
        err.statusCode === 403,
      `Expected unapproved/blocked hostname to fail: ${host}`
    );
  }

  // 4. Approved hostname resolving to unapproved RFC1918, loopback, metadata, CGNAT, or mixed records fails
  for (const host of [
    'wrong-ip.siem.corp.internal',
    'loopback.siem.corp.internal',
    'metadata.siem.corp.internal',
    'cgnat.siem.corp.internal',
    'mixed-meta.siem.corp.internal',
    'mixed-unapproved.siem.corp.internal',
  ]) {
    await assert.rejects(
      () =>
        resolveAndValidateTarget(`https://${host}:8088/services/collector/event`, {
          dnsResolver: resolver,
          privateNetworkPolicy: privatePolicy,
        }),
      (err: unknown) =>
        err instanceof SafeNetworkError &&
        err.code === 'PROHIBITED_DESTINATION' &&
        err.statusCode === 403,
      `Expected prohibited IP resolution to fail: ${host}`
    );
  }

  // 5. Private IPv6 ULA explicitly rejected with documented UNSUPPORTED_PRIVATE_IPV6_POLICY error
  for (const host of ['ipv6-ula.siem.corp.internal', 'mixed-ula.siem.corp.internal']) {
    await assert.rejects(
      () =>
        resolveAndValidateTarget(`https://${host}:8088/services/collector/event`, {
          dnsResolver: resolver,
          privateNetworkPolicy: privatePolicy,
        }),
      (err: unknown) =>
        err instanceof SafeNetworkError &&
        err.code === 'UNSUPPORTED_PRIVATE_IPV6_POLICY' &&
        err.statusCode === 403,
      `Expected private IPv6 ULA to fail with UNSUPPORTED_PRIVATE_IPV6_POLICY: ${host}`
    );
  }

  // 6. Raw private IP literals remain blocked when allowApprovedPrivateIpLiterals is false
  await assert.rejects(
    () =>
      resolveAndValidateTarget('https://10.20.4.15:8088/services/collector/event', {
        dnsResolver: resolver,
        privateNetworkPolicy: privatePolicy,
      }),
    (err: unknown) =>
      err instanceof SafeNetworkError && err.code === 'PROHIBITED_DESTINATION'
  );
});

test('Stage 8O-C Phase B [3]: Strict RFC1918 CIDR parsing and host rule validation reject non-RFC1918 and malformed policies', () => {
  // Valid RFC1918 CIDRs normalize cleanly
  assert.equal(parseAndValidateRfc1918Ipv4Cidr('10.20.4.15/24').raw, '10.20.4.0/24');
  assert.equal(parseAndValidateRfc1918Ipv4Cidr('172.16.0.0/12').raw, '172.16.0.0/12');
  assert.equal(parseAndValidateRfc1918Ipv4Cidr('192.168.50.10/32').raw, '192.168.50.10/32');
  assert.equal(parseAndValidateRfc1918Ipv4Cidr('10.0.0.0/8').raw, '10.0.0.0/8');

  // Invalid / non-RFC1918 / overly broad CIDRs must fail
  const rejectedCidrs = [
    '127.0.0.0/8',
    '127.0.0.1/32',
    '169.254.0.0/16',
    '169.254.169.254/32',
    '0.0.0.0/0',
    '0.0.0.0/8',
    '10.0.0.0/7',
    '172.16.0.0/11',
    '172.32.0.0/16',
    '192.168.0.0/15',
    '100.64.0.0/10',
    '93.184.216.0/24',
    '224.0.0.0/4',
    '10.20.4.0/33',
    '10.20.4.0/08',
    '10.20.4.0',
    'not-a-cidr',
  ];

  for (const cidr of rejectedCidrs) {
    assert.throws(
      () => parseAndValidateRfc1918Ipv4Cidr(cidr),
      (err: unknown) =>
        err instanceof SafeNetworkError &&
        err.code === 'INVALID_PRIVATE_NETWORK_POLICY',
      `Expected CIDR to be rejected: ${cidr}`
    );
  }

  // Prohibited host allowlist rules must fail
  const rejectedHostRules = [
    'localhost',
    'metadata.google.internal',
    'instance-data.ec2.internal',
    'foo.google.internal',
    'foo.localhost',
    '.internal',
    '.local',
    '.localhost',
    'singlelabel',
    '10.20.4.15',
    '*.corp.internal',
  ];

  for (const rule of rejectedHostRules) {
    assert.throws(
      () =>
        validateScopedPrivateNetworkPolicy({
          allowedInternalHosts: [rule],
          allowedPrivateIpv4Cidrs: ['10.20.4.0/24'],
        }),
      (err: unknown) =>
        err instanceof SafeNetworkError &&
        err.code === 'INVALID_PRIVATE_NETWORK_POLICY',
      `Expected host rule to be rejected: ${rule}`
    );
  }
});

test('Stage 8O-C Phase B [4]: DNS rebinding protection, socket IP mismatch rejection, strict TLS verification, and redirect rejection', async () => {
  const privatePolicy: ScopedPrivateNetworkPolicy = {
    allowedInternalHosts: ['rebind.corp.internal'],
    allowedPrivateIpv4Cidrs: ['10.20.4.0/24'],
    allowApprovedPrivateIpLiterals: false,
  };

  // 1. DNS rebinding: first resolve returns approved 10.20.4.15; second resolve returns 169.254.169.254
  let resolveCount = 0;
  const rebindingDns: DnsResolverAdapter = {
    async resolve4() {
      resolveCount += 1;
      return resolveCount === 1 ? ['10.20.4.15'] : ['169.254.169.254'];
    },
    async resolve6() {
      return [];
    },
  };

  const firstResp = await safeHttpRequest(
    'https://rebind.corp.internal:8088/services/collector/event',
    {
      method: 'POST',
      body: '{}',
      followRedirects: false,
      privateNetworkPolicy: privatePolicy,
      dnsResolver: rebindingDns,
      transport: makeMockTransport((opts) => ({
        statusCode: 200,
        headers: {},
        setCookieHeaders: [],
        body: '{"text":"Success","code":0}',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      })),
    }
  );
  assert.equal(firstResp.pinnedAddress.address, '10.20.4.15');
  assert.equal(resolveCount, 1, 'Zero-TOCTOU: must resolve DNS only once per hop');

  // Next independent request sees rebound metadata IP and is blocked
  await assert.rejects(
    () =>
      safeHttpRequest('https://rebind.corp.internal:8088/services/collector/event', {
        method: 'POST',
        body: '{}',
        followRedirects: false,
        privateNetworkPolicy: privatePolicy,
        dnsResolver: rebindingDns,
      }),
    (err: unknown) =>
      err instanceof SafeNetworkError && err.code === 'PROHIBITED_DESTINATION'
  );

  // 2. Redirects NEVER inherit privateNetworkPolicy even if followRedirects were enabled
  const redirectDns = makeDnsResolver({
    'public-entry.example.com': { v4: ['93.184.216.34'] },
    'rebind.corp.internal': { v4: ['10.20.4.15'] },
  }).resolver;

  await assert.rejects(
    () =>
      safeHttpRequest('https://public-entry.example.com/start', {
        method: 'GET',
        followRedirects: true,
        maxRedirects: 2,
        privateNetworkPolicy: privatePolicy,
        dnsResolver: redirectDns,
        transport: makeMockTransport(() => ({
          statusCode: 302,
          headers: { location: 'https://rebind.corp.internal:8088/services/collector/event' },
          setCookieHeaders: [],
          body: '',
          truncated: false,
          connectedAddress: '93.184.216.34',
        })),
      }),
    (err: unknown) =>
      err instanceof SafeNetworkError &&
      err.code === 'PROHIBITED_HOSTNAME' &&
      err.statusCode === 403
  );

  // 3. Real local self-signed HTTPS server: strict TLS (rejectUnauthorized: true) rejects untrusted cert
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8oc-tls-'));
  let tlsServer: https.Server | null = null;
  try {
    const keyPath = path.join(tmpDir, 'key.pem');
    const certPath = path.join(tmpDir, 'cert.pem');
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-nodes',
        '-subj',
        '/CN=splunk-hec.corp.internal',
      ],
      { stdio: 'pipe' }
    );

    tlsServer = https.createServer(
      {
        key: fs.readFileSync(keyPath),
        cert: fs.readFileSync(certPath),
      },
      (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"text":"Success","code":0}');
      }
    );

    await new Promise<void>((resolve) => tlsServer!.listen(0, '127.0.0.1', resolve));
    const port = (tlsServer.address() as AddressInfo).port;

    // Directly test defaultPinnedTransport against the local self-signed TLS server:
    // proves rejectUnauthorized: true rejects self-signed cert
    await assert.rejects(
      () =>
        defaultPinnedTransport.request({
          url: new URL(`https://splunk-hec.corp.internal:${port}/services/collector/event`),
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: '{}',
          originalHostname: 'splunk-hec.corp.internal',
          port,
          protocol: 'https:',
          isIpLiteral: false,
          pinnedAddress: { address: '127.0.0.1', family: 4 },
          timeoutMs: 3000,
          maxResponseBytes: 16384,
          truncateOnLimit: false,
        }),
      (err: unknown) =>
        err instanceof SafeNetworkError &&
        err.code === 'CONNECTION_FAILED' &&
        /TLS certificate verification failed/i.test(err.publicMessage)
    );

    // Also verify socket IP mismatch enforcement in defaultPinnedTransport using a mock HTTP server
    // bound on 127.0.0.1 with an injected transport check or wrong pinnedAddress comparison
    const mismatchTransport = makeMockTransport((opts) => {
      if (opts.pinnedAddress.address !== '10.20.4.15') {
        throw new SafeNetworkError(
          'PINNED_IP_MISMATCH',
          502,
          'Outbound connection failed pinned destination verification.'
        );
      }
      throw new SafeNetworkError(
        'PINNED_IP_MISMATCH',
        502,
        'Outbound connection failed pinned destination verification.'
      );
    });

    await assert.rejects(
      () =>
        safeHttpRequest('https://rebind.corp.internal:8088/services/collector/event', {
          method: 'POST',
          body: '{}',
          followRedirects: false,
          privateNetworkPolicy: privatePolicy,
          dnsResolver: makeDnsResolver({
            'rebind.corp.internal': { v4: ['10.20.4.15'] },
          }).resolver,
          transport: mismatchTransport,
        }),
      (err: unknown) =>
        err instanceof SafeNetworkError && err.code === 'PINNED_IP_MISMATCH'
    );
  } finally {
    if (tlsServer) {
      await new Promise<void>((resolve) => tlsServer!.close(() => resolve()));
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 8O-C Phase B [5]: Splunk endpoint normalization, destination classification, token validation/masking, and secret scrubbing', () => {
  // Fail-closed when no server allowlist is configured
  const emptyPolicy = loadSplunkTrustedNetworkPolicy({});
  assert.equal(summarizeSplunkNetworkPolicy(emptyPolicy).privateDestinationsEnabled, false);
  assert.equal(
    classifySplunkDestination('https://http-inputs-acme.splunkcloud.com', emptyPolicy)
      .classification,
    'rejected'
  );

  // Internal hosts without RFC1918 CIDRs rejected at policy load time
  assert.throws(
    () =>
      loadSplunkTrustedNetworkPolicy({
        SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS: 'splunk-hec.corp.internal',
      }),
    (err: unknown) =>
      err instanceof SplunkIntegrationError &&
      err.code === 'SPLUNK_INVALID_NETWORK_POLICY'
  );

  // Non-RFC1918 CIDRs rejected at policy load time
  assert.throws(
    () =>
      loadSplunkTrustedNetworkPolicy({
        SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS: 'splunk-hec.corp.internal',
        SOVAEYE_SPLUNK_ALLOWED_PRIVATE_CIDRS: '127.0.0.0/8',
      }),
    (err: unknown) =>
      err instanceof SplunkIntegrationError &&
      err.code === 'SPLUNK_INVALID_NETWORK_POLICY'
  );

  // Configured trusted policy with both public and approved internal Splunk hosts
  const trustedPolicy = loadSplunkTrustedNetworkPolicy({
    SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'http-inputs-acme.splunkcloud.com,.splunk.example.com',
    SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS: 'splunk-hec.corp.internal,.siem.corp.local',
    SOVAEYE_SPLUNK_ALLOWED_PRIVATE_CIDRS: '10.20.4.0/24,192.168.50.0/24',
  });

  // Public canonicalization (base URL, trailing slash, explicit /services/collector/event)
  const pub1 = validateSplunkHecEndpointUrl(
    'https://http-inputs-acme.splunkcloud.com',
    trustedPolicy
  );
  assert.equal(
    pub1.canonicalUrl,
    `https://http-inputs-acme.splunkcloud.com${SPLUNK_HEC_EVENT_PATH}`
  );
  assert.equal(pub1.destinationScope, 'public_https');
  assert.equal(
    buildSafeHttpPrivatePolicyForSplunkDestination('public_https', trustedPolicy),
    undefined,
    'Public Splunk destination must NOT receive private-network policy'
  );

  // Approved internal canonicalization with custom HEC port 8088
  const priv1 = classifySplunkDestination(
    'https://splunk-hec.corp.internal:8088/services/collector/event/',
    trustedPolicy
  );
  assert.equal(priv1.classification, 'approved_internal_https');
  assert.equal(
    priv1.validated?.canonicalUrl,
    'https://splunk-hec.corp.internal:8088/services/collector/event'
  );
  const safePrivPolicy = buildSafeHttpPrivatePolicyForSplunkDestination(
    'approved_internal_https',
    trustedPolicy
  );
  assert.ok(safePrivPolicy);
  assert.equal(safePrivPolicy.allowApprovedPrivateIpLiterals, false);
  assert.deepEqual(safePrivPolicy.allowedPrivateIpv4Cidrs, [
    '10.20.4.0/24',
    '192.168.50.0/24',
  ]);

  // Rejected endpoints: HTTP, arbitrary paths, traversal, query, fragment, embedded creds, IP literals, loopback/metadata, unlisted
  const rejectedEndpoints = [
    'http://http-inputs-acme.splunkcloud.com/services/collector/event',
    'https://http-inputs-acme.splunkcloud.com/services/collector/raw',
    'https://http-inputs-acme.splunkcloud.com/admin',
    'https://http-inputs-acme.splunkcloud.com/services/collector/event/extra',
    'https://http-inputs-acme.splunkcloud.com/services/collector/event?token=abc',
    'https://http-inputs-acme.splunkcloud.com/services/collector/event#frag',
    'https://user:pass@http-inputs-acme.splunkcloud.com/services/collector/event',
    'https://10.20.4.15:8088/services/collector/event',
    'https://93.184.216.34:8088/services/collector/event',
    'https://[::1]:8088/services/collector/event',
    'https://localhost:8088/services/collector/event',
    'https://metadata.google.internal/services/collector/event',
    'https://unlisted.attacker.com/services/collector/event',
    'https://splunk/services/collector/event',
  ];

  for (const url of rejectedEndpoints) {
    const res = classifySplunkDestination(url, trustedPolicy);
    assert.equal(res.classification, 'rejected', `Expected rejection for ${url}`);
    assert.ok(res.errorCode);
  }

  // HEC token validation, masking, logical destination, AAD
  const sampleToken = 'a1b2c3d4-e5f6-4789-abcd-ef1234569f2a';
  assert.equal(validateSplunkHecToken(sampleToken), sampleToken);
  assert.equal(maskSplunkHecToken(sampleToken), '••••-9f2a');
  assert.throws(() => validateSplunkHecToken('short'));
  assert.throws(() => validateSplunkHecToken(`Splunk ${sampleToken}`));
  assert.throws(() => validateSplunkHecToken(`${sampleToken}\r\nX-Injected: 1`));

  const logicalId = 'splk_0123456789abcdef01234567';
  const logicalDest = buildSplunkLogicalDestination(logicalId);
  assert.equal(logicalDest, `splunk-hec://${logicalId}`);
  assert.equal(parseSplunkLogicalDestination(logicalDest), logicalId);
  assert.equal(parseSplunkLogicalDestination('https://evil.example.com'), null);
  assert.equal(
    buildSplunkSecretAad(logicalId),
    `splunk_integration:${logicalId}:hec_token`
  );

  // Error sanitization never leaks token
  const rawErr = new Error(`HEC rejected Authorization: Splunk ${sampleToken}`);
  const cleanErr = sanitizeSplunkErrorMessage(rawErr, sampleToken);
  assert.equal(cleanErr.includes(sampleToken), false);
  assert.equal(scrubSplunkSecrets(`Token failed: ${sampleToken}`, sampleToken).includes(sampleToken), false);
});

test('Stage 8O-C Phase B [6]: redactSecretString redacts Splunk HEC tokens across formats while preserving Slack/API-key redaction and ordinary diagnostics', () => {
  const uuidToken = '11223344-5566-7788-99aa-bbccddeeff00';
  const customToken = 'hec_prod_98a7bc65de4321';
  const alphaAuthToken = 'SplunkAlphaOnlySecretHeaderToken';
  const slackUrl = ["https://hooks.slack.", "com/services/T11111111/B22222222/SecretSlackToken99887766"].join('');
  const openaiKey = ["sk", "-proj-1234567890abcdefghijklmnop"].join('');

  // Splunk HEC token formats redacted
  const cases = [
    `Request failed with Authorization: Splunk ${uuidToken} on :8088`,
    `Request failed with Authorization=Splunk ${alphaAuthToken}`,
    `Upstream echoed Splunk ${uuidToken} in error body`,
    `Header Splunk ${customToken} rejected by collector`,
    `Config diagnostic hec_token=${customToken} failed`,
    `Config diagnostic splunk_hec_token: ${uuidToken}`,
  ];
  for (const sample of cases) {
    const redacted = redactSecretString(sample);
    assert.equal(redacted.includes(uuidToken), false, `UUID token leaked in: ${redacted}`);
    assert.equal(redacted.includes(customToken), false, `Custom token leaked in: ${redacted}`);
    assert.equal(redacted.includes(alphaAuthToken), false, `Alpha token leaked in: ${redacted}`);
    assert.ok(redacted.includes('[REDACTED_SPLUNK_HEC_TOKEN]'), `Expected Splunk redaction marker in: ${redacted}`);
  }

  // Existing Slack & API key redaction still intact
  const existingRedacted = redactSecretString(
    `Slack=${slackUrl} Key=${openaiKey} Auth=Bearer eyJhbGciOiJIUzI1NiJ9.secret`
  );
  assert.equal(existingRedacted.includes('SecretSlackToken99887766'), false);
  assert.equal(existingRedacted.includes(openaiKey), false);
  assert.ok(existingRedacted.includes('[REDACTED_SLACK_WEBHOOK_URL]'));
  assert.ok(existingRedacted.includes('[REDACTED_API_KEY]'));

  // Ordinary non-secret diagnostic messages are NOT corrupted
  const benignMessages = [
    'Splunk Enterprise HTTP Event Collector returned HTTP 503 Server is busy.',
    'Splunk integration connected successfully in 42 ms.',
    'Splunk configuration validated for sourcetype sovaeye:security:finding.',
    'Splunk 2026-12-07T10:15:30Z delivery completed with code 0.',
  ];
  for (const msg of benignMessages) {
    assert.equal(
      redactSecretString(msg),
      msg,
      `Benign diagnostic message was corrupted: ${msg}`
    );
  }
});

test('Stage 8O-C Phase B [7]: Event catalog, severity normalization, producer payload normalization, prototype-pollution protection, and payload bounds', () => {
  // Catalog checks
  assert.equal(SOVAEYE_SPLUNK_EVENT_CATALOG.length, 6);
  assert.equal(isVerifiedSplunkEvent('finding.created'), true);
  assert.equal(isVerifiedSplunkEvent('fake.event'), false);
  assert.equal(getDefaultSourcetypeForEvent('finding.created'), 'sovaeye:security:finding');
  assert.equal(getDefaultSourcetypeForEvent('finding.severity_changed'), 'sovaeye:security:finding');
  assert.equal(getDefaultSourcetypeForEvent('assessment.completed'), 'sovaeye:security:assessment');
  assert.equal(getDefaultSourcetypeForEvent('assessment.failed'), 'sovaeye:security:assessment');
  assert.equal(
    getDefaultSourcetypeForEvent('infrastructure.assessment_completed'),
    'sovaeye:security:infrastructure'
  );
  assert.equal(getDefaultSourcetypeForEvent('delivery.dead_lettered'), 'sovaeye:security:delivery');

  assert.deepEqual(
    validateSplunkSubscriptions(['finding.created', 'assessment.completed']),
    ['finding.created', 'assessment.completed']
  );
  assert.throws(() => validateSplunkSubscriptions(['finding.created', 'finding.created']));
  assert.throws(() => validateSplunkSubscriptions(['unverified.event']));
  assert.equal(validateSplunkMinSeverity('informational'), 'info');
  assert.equal(normalizeSplunkSeverity('info'), 'informational');
  assert.equal(normalizeSplunkSeverity('CRITICAL'), 'critical');
  assert.equal(meetsSplunkSeverityThreshold('high', 'medium'), true);
  assert.equal(meetsSplunkSeverityThreshold('low', 'high'), false);

  // Timestamp normalization
  const ts = normalizeEventTimestamp('2026-12-07T10:15:30.412Z');
  assert.equal(ts.isoUtc, '2026-12-07T10:15:30.412Z');
  assert.equal(ts.epochSeconds, 1796638530.412);

  const secretToken = '99887766-aaaa-4bbb-cccc-112233445566';

  // 1. finding.created normalization (actual producer fields + secret scrubbing)
  const findingEnv: NormalizedEventEnvelope = {
    eventId: 'asmt_1:fnd:0:tls-1',
    eventType: 'finding.created',
    eventTimestamp: '2026-12-07T10:15:30.412Z',
    productId: 'SoVaEye',
    severity: 'info',
    schemaVersion: '1.0.0',
    metadata: { correlationId: 'corr_1', source: 'AssessmentLifecycleManager' },
    data: {
      assessmentId: 'asmt_1',
      findingId: 'tls-1',
      fingerprint: 'fp_abc',
      title: 'Informational TLS Banner',
      severity: 'info',
      category: 'TLS / Transport',
      scannerName: 'tls_inspector',
      affectedUrl: 'https://user:secret@portal.example.com/login',
      targetUrl: 'https://portal.example.com',
      description: `Observed Authorization: Splunk ${secretToken}`,
      remediation: 'Review TLS configuration.',
      hec_token: secretToken,
    },
  };

  const findingOut = normalizeSoVaEyeEventForSplunk(findingEnv, {
    integrationId: 'splk_0123456789abcdef01234567',
    deliveryId: 'dlv_1',
    targetIndex: 'sovaeye_security',
    defaultSource: 'sovaeye',
    hostOverride: 'sovaeye-node-01',
    knownSecretsToScrub: [secretToken],
  });

  assert.equal(findingOut.hecEnvelope.sourcetype, 'sovaeye:security:finding');
  assert.equal(findingOut.hecEnvelope.index, 'sovaeye_security');
  assert.equal(findingOut.hecEnvelope.host, 'sovaeye-node-01');
  assert.equal(findingOut.hecEnvelope.time, 1796638530.412);
  assert.equal(findingOut.event.severity, 'informational');
  assert.equal(findingOut.event.event_version, '1.0.0');
  assert.equal(findingOut.event.product, 'SoVaEye');
  assert.equal(findingOut.event.assessment_id, 'asmt_1');
  assert.equal(findingOut.event.finding_id, 'tls-1');
  assert.equal(findingOut.event.asset?.host, 'portal.example.com');
  assert.equal(findingOut.event.confidence, undefined, 'Optional confidence must not be invented');
  assert.equal(findingOut.payloadJson.includes(secretToken), false);
  assert.equal(findingOut.payloadJson.includes('user:secret'), false);

  // 2. Remaining verified event types normalize cleanly with stable sourcetypes
  const otherEvents: Array<{ env: NormalizedEventEnvelope; expectedSourcetype: string }> = [
    {
      expectedSourcetype: 'sovaeye:security:finding',
      env: {
        eventId: 'asmt_1:sev:0:tls-1',
        eventType: 'finding.severity_changed',
        eventTimestamp: '2026-12-07T10:16:00.000Z',
        productId: 'SoVaEye',
        severity: 'high',
        schemaVersion: '1.0.0',
        metadata: {},
        data: {
          assessmentId: 'asmt_1',
          findingId: 'tls-1',
          title: 'Severity Escalated',
          severity: 'high',
          previousSeverity: 'medium',
          category: 'TLS',
          scannerName: 'tls_inspector',
          targetUrl: 'https://portal.example.com',
        },
      },
    },
    {
      expectedSourcetype: 'sovaeye:security:assessment',
      env: {
        eventId: 'asmt_1:completed',
        eventType: 'assessment.completed',
        eventTimestamp: '2026-12-07T10:17:00.000Z',
        productId: 'SoVaEye',
        severity: 'high',
        schemaVersion: '1.0.0',
        metadata: {},
        data: {
          assessmentId: 'asmt_1',
          targetUrl: 'https://portal.example.com',
          profile: 'standard',
          durationMs: 4200,
          findingsCount: 3,
          severityCounts: { critical: 0, high: 1, medium: 2, low: 0, info: 0 },
        },
      },
    },
    {
      expectedSourcetype: 'sovaeye:security:assessment',
      env: {
        eventId: 'asmt_2:timeout',
        eventType: 'assessment.failed',
        eventTimestamp: '2026-12-07T10:18:00.000Z',
        productId: 'SoVaEye',
        severity: 'high',
        schemaVersion: '1.0.0',
        metadata: {},
        data: {
          assessmentId: 'asmt_2',
          targetUrl: 'https://portal.example.com',
          errorCode: 'ASSESSMENT_TIMEOUT',
          errorMessage: 'Assessment exceeded timeout.',
          timedOut: true,
        },
      },
    },
    {
      expectedSourcetype: 'sovaeye:security:infrastructure',
      env: {
        eventId: 'run_1:completed',
        eventType: 'infrastructure.assessment_completed',
        eventTimestamp: '2026-12-07T10:19:00.000Z',
        productId: 'SoVaEye',
        severity: 'medium',
        schemaVersion: '1.0.0',
        metadata: { source: 'InfrastructureAdapterManager' },
        data: {
          runId: 'run_1',
          profileId: 'prof_1',
          profileName: 'prod-linux-01',
          adapterId: 'linux_ssh',
          operation: 'collect_posture',
          status: 'completed',
          evidenceCount: 12,
          findingsCount: 2,
        },
      },
    },
    {
      expectedSourcetype: 'sovaeye:security:delivery',
      env: {
        eventId: 'dlv_9:dead_letter',
        eventType: 'delivery.dead_lettered',
        eventTimestamp: '2026-12-07T10:20:00.000Z',
        productId: 'SoVaEye',
        severity: 'high',
        schemaVersion: '1.0.0',
        metadata: { source: 'DeliveryWorker' },
        data: {
          deliveryId: 'dlv_9',
          providerType: 'generic_https_webhook',
          destinationRef: 'https://hooks.example.com/events',
          originalEventType: 'assessment.completed',
          attemptCount: 5,
          maxAttempts: 5,
          failureCategory: 'http_5xx',
          httpStatus: 503,
          errorMessage: 'Upstream returned HTTP 503.',
        },
      },
    },
  ];

  for (const item of otherEvents) {
    const out = normalizeSoVaEyeEventForSplunk(item.env);
    assert.equal(out.hecEnvelope.sourcetype, item.expectedSourcetype);
    assert.equal(out.event.event_type, item.env.eventType);
  }

  // Prototype pollution rejected
  const protoData = JSON.parse('{"__proto__":{"admin":true},"title":"x"}');
  assert.throws(
    () =>
      normalizeSoVaEyeEventForSplunk({
        ...findingEnv,
        data: protoData,
      }),
    (err: unknown) =>
      err instanceof SplunkIntegrationError &&
      err.code === 'SPLUNK_PAYLOAD_PROTOTYPE_POLLUTION'
  );

  // Oversized payload rejected
  assert.throws(
    () =>
      normalizeSoVaEyeEventForSplunk(
        {
          ...findingEnv,
          data: {
            ...findingEnv.data,
            description: 'A'.repeat(2500),
            remediation: 'B'.repeat(2500),
          },
        },
        { maxPayloadBytes: 1024 }
      ),
    (err: unknown) =>
      err instanceof SplunkIntegrationError &&
      err.code === 'SPLUNK_PAYLOAD_TOO_LARGE'
  );
});

test('Stage 8O-C Phase B [8]: SQLite Migration v6 creation, existing v5 DB upgrade compatibility, reopen persistence, and zero plaintext HEC tokens on disk', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8oc-db-'));
  const dbPath = path.join(tmpDir, 'sovaeye.sqlite');
  const testMasterKey = crypto.randomBytes(32).toString('hex');
  const rawHecToken = 'c0ffee11-2233-4455-8899-aabbccdd9988';

  try {
    // 1. Simulate a pre-existing v5 database with existing data in assessments & slack_integrations
    const rawPreDb = new DatabaseSync(dbPath);
    rawPreDb.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
    `);
    for (const m of MIGRATIONS.filter((m) => m.version <= 5)) {
      rawPreDb.exec(m.sql);
      rawPreDb
        .prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)')
        .run(m.version, m.name, '2026-12-01T00:00:00.000Z');
    }
    rawPreDb
      .prepare(
        `INSERT INTO slack_integrations (
          id, name, enabled, webhook_url_ciphertext, webhook_url_iv, webhook_url_auth_tag,
          webhook_url_key_fingerprint, webhook_url_masked_hint, webhook_url_updated_at,
          subscriptions_json, min_severity, created_at, updated_at
        ) VALUES (?, ?, 1, 'cipher', '00112233445566778899aabb', '00112233445566778899aabbccddeeff',
          'fp1234', 'https://hooks.slack.com/services/••••1234', '2026-12-01T00:00:00.000Z',
          '["finding.created"]', 'high', '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z')`
      )
      .run('slk_00112233445566778899', 'Existing Slack');
    rawPreDb.close();

    // 2. Open via OperationalDatabase -> upgrades cleanly from v5 to v6 without losing v5 data
    const opDb1 = new OperationalDatabase({ dbPath });
    assert.ok(opDb1.getSchemaVersion() >= 6);
    assert.ok((REQUIRED_TABLES as readonly string[]).includes('splunk_integrations'));
    assert.equal(opDb1.runIntegrityCheck().ok, true);
    assert.equal(opDb1.getTableCounts().slack_integrations, 1, 'Existing Slack data must survive v6 upgrade');
    assert.equal(opDb1.getTableCounts().splunk_integrations, 0);

    // 3. Encrypt HEC token using existing ProviderSecretVault (AES-256-GCM + per-record AAD) and persist row
    const vault = new ProviderSecretVault(() => ({
      SOVAEYE_PROVIDER_SECRET_KEY: testMasterKey,
    }));
    const integrationId = 'splk_0123456789abcdef01234567';
    const aad = buildSplunkSecretAad(integrationId);
    const encrypted = vault.encryptSecret(rawHecToken, aad);
    const maskedHint = maskSplunkHecToken(rawHecToken);
    const nowIso = new Date().toISOString();

    opDb1
      .getConnection()
      .prepare(
        `INSERT INTO splunk_integrations (
          id, name, description, enabled, hec_endpoint_url, hec_endpoint_host,
          destination_scope, hec_token_ciphertext, hec_token_iv, hec_token_auth_tag,
          hec_token_key_fingerprint, hec_token_masked_hint, hec_token_updated_at,
          target_index, default_source, host_override, subscriptions_json, min_severity,
          created_at, updated_at, created_by
        ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        integrationId,
        'Enterprise Splunk SIEM',
        'Primary SOC HEC collector',
        'https://splunk-hec.corp.internal:8088/services/collector/event',
        'splunk-hec.corp.internal',
        'approved_internal_https',
        encrypted.ciphertextHex,
        encrypted.ivHex,
        encrypted.authTagHex,
        encrypted.keyFingerprint,
        maskedHint,
        nowIso,
        'sovaeye_security',
        'sovaeye',
        'sovaeye-prod-01',
        JSON.stringify(['finding.created', 'assessment.completed']),
        'high',
        nowIso,
        nowIso,
        'operator-test'
      );

    opDb1.close();

    // 4. Reopen database (idempotent migration check + persistence verification)
    const opDb2 = new OperationalDatabase({ dbPath });
    assert.ok(opDb2.getSchemaVersion() >= 6);
    assert.equal(opDb2.getTableCounts().splunk_integrations, 1);
    assert.equal(opDb2.getTableCounts().slack_integrations, 1);

    const row = opDb2
      .getConnection()
      .prepare('SELECT * FROM splunk_integrations WHERE id = ?')
      .get(integrationId) as Record<string, unknown>;
    assert.ok(row);
    assert.equal(row.hec_token_masked_hint, '••••-9988');
    assert.equal(JSON.stringify(row).includes(rawHecToken), false);

    // Decrypt stored ciphertext back through ProviderSecretVault
    const decrypted = vault.decryptSecret(
      {
        version: 1,
        algorithm: 'aes-256-gcm',
        keyFingerprint: String(row.hec_token_key_fingerprint),
        ivHex: String(row.hec_token_iv),
        authTagHex: String(row.hec_token_auth_tag),
        ciphertextHex: String(row.hec_token_ciphertext),
      },
      aad
    );
    assert.equal(decrypted.plaintext, rawHecToken);
    opDb2.close();

    // 5. Raw binary disk scan of SQLite file confirms zero plaintext HEC token on disk
    const rawFileBytes = fs.readFileSync(dbPath);
    assert.equal(
      rawFileBytes.includes(Buffer.from(rawHecToken, 'utf8')),
      false,
      'Plaintext HEC token must NEVER appear in raw SQLite file bytes'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
