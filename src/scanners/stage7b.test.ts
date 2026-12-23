import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AssessmentRequestError,
  IMPLEMENTED_NATIVE_SCANNERS,
  PLANNED_SCANNER_MODULES,
  SANDBOX_TARGET_URL,
  authPostureScanner,
  cookieSecurityScanner,
  corsSecurityScanner,
  createDefaultScannerRegistry,
  dnsSecurityPostureScanner,
  executeAssessmentPlan,
  fileInclusionPostureScanner,
  httpMethodsSecurityScanner,
  jwtSecurityScanner,
  prepareAssessmentPlan,
  securityTxtPolicyScanner,
  ssrfPostureScanner,
  tlsCertificateSecurityScanner,
  validateScheduledAuthorization,
  type AuthorizedTargetContext,
  type ScannerExecutionContext,
  type ValidatedHttpResponse,
} from './index.ts';
import type { ScheduledAuthorizationRecord } from '../types/sovaeye.ts';

function toBase64Url(obj: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function makeFakeJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  sig = 'dummysig1234567890'
): string {
  return `${toBase64Url(header)}.${toBase64Url(payload)}.${sig}`;
}

function makeTarget(url = 'https://app.example.test/'): AuthorizedTargetContext {
  const parsedUrl = new URL(url);
  return {
    url: parsedUrl.toString(),
    parsedUrl,
    hostname: parsedUrl.hostname.toLowerCase(),
    protocol: parsedUrl.protocol === 'https:' ? 'https:' : 'http:',
    allowedDomains: [parsedUrl.hostname.toLowerCase()],
    authorizationConfirmed: true,
    isSandbox: false,
  };
}

function makeResponse(overrides: Partial<ValidatedHttpResponse> = {}): ValidatedHttpResponse {
  return {
    url: overrides.url ?? 'https://app.example.test/',
    statusCode: overrides.statusCode ?? 200,
    headers: overrides.headers ?? {},
    setCookieHeaders: overrides.setCookieHeaders,
    body: overrides.body ?? '<html><body>OK</body></html>',
    contentType: overrides.contentType ?? 'text/html; charset=utf-8',
    fetchedAt: overrides.fetchedAt ?? '2026-11-26T12:00:00.000Z',
  };
}

function makeContext(
  overrides: Partial<ScannerExecutionContext> & {
    response?: Partial<ValidatedHttpResponse>;
    targetUrl?: string;
    moduleSettings?: Record<string, unknown>;
  } = {}
): ScannerExecutionContext {
  const primaryResponse = overrides.primaryResponse ?? makeResponse(overrides.response);
  const target = overrides.target ?? makeTarget(overrides.targetUrl ?? primaryResponse.url);
  return {
    target,
    primaryResponse,
    responses: overrides.responses ?? [primaryResponse],
    discoveredEndpoints: overrides.discoveredEndpoints ?? [
      { url: primaryResponse.url, method: 'GET', source: 'target' },
    ],
    crawl: overrides.crawl ?? null,
    securityTxt: overrides.securityTxt,
    httpMethods: overrides.httpMethods,
    tlsCertificate: overrides.tlsCertificate,
    dnsSnapshot: overrides.dnsSnapshot,
    config: overrides.config ?? {
      profile: 'passive',
      passiveMode: true,
      readOnly: true,
      safeTestMode: true,
      maxDepth: 1,
      maxRequests: 1,
      requestTimeoutMs: 9000,
      moduleSettings: overrides.moduleSettings ?? {},
    },
    signal: overrides.signal ?? new AbortController().signal,
    log: () => undefined,
  };
}

/* -------------------------------------------------------------------------- */
/* 1. jwt_security                                                            */
/* -------------------------------------------------------------------------- */
test('jwt_security detects alg:none, missing exp, sensitive claims, and redacts raw tokens', async () => {
  const riskyJwt = makeFakeJwt(
    { alg: 'none', typ: 'JWT' },
    { sub: 'u1', email: 'alice@example.test', passwordHash: 'secret-value' },
    ''
  );
  const res = await jwtSecurityScanner.execute(
    makeContext({
      response: {
        headers: { authorization: `Bearer ${riskyJwt}` },
        body: `<script>localStorage.setItem('access_token', "${riskyJwt}");</script>`,
      },
    })
  );
  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('JWT-001'));
  assert.ok(ids.includes('JWT-003'));
  assert.ok(ids.includes('JWT-004'));
  assert.ok(ids.includes('JWT-005'));
  // Ensure full raw JWT is never leaked in evidence
  assert.equal(JSON.stringify(res.findings).includes(riskyJwt), false);

  // Hardened RS256 token with short TTL and clean claims: only JWT-001 (presence), no weak alg/missing exp/sensitive claim
  const nowSec = Math.floor(Date.now() / 1000);
  const cleanJwt = makeFakeJwt(
    { alg: 'RS256', typ: 'JWT' },
    { sub: 'u1', iat: nowSec, exp: nowSec + 900 },
    'validRS256SignatureBytes'
  );
  const rs256Res = await jwtSecurityScanner.execute(
    makeContext({ response: { body: `token=${cleanJwt}` } })
  );
  assert.deepEqual(
    rs256Res.findings.map((f) => f.id),
    ['JWT-001']
  );

  // Page without exposed JWTs or Web Storage token writes produces zero findings
  const cleanPage = await jwtSecurityScanner.execute(
    makeContext({ response: { body: '<main>Public landing page</main>' } })
  );
  assert.equal(cleanPage.findings.length, 0);

  // Malformed JWT-like strings do not crash
  const malformedRes = await jwtSecurityScanner.execute(
    makeContext({ response: { body: 'eyJINVALID!!!.eyJBROKEN!!!.sig' } })
  );
  assert.equal(malformedRes.findings.length, 0);

  // Cancellation
  const ac = new AbortController();
  ac.abort();
  const aborted = await jwtSecurityScanner.execute(
    makeContext({ response: { body: riskyJwt }, signal: ac.signal })
  );
  assert.equal(aborted.findings.length, 0);
});

/* -------------------------------------------------------------------------- */
/* 2. auth_posture                                                            */
/* -------------------------------------------------------------------------- */
test('auth_posture detects insecure login form, missing CSRF, Basic over HTTP, and passes hardened page', async () => {
  const res = await authPostureScanner.execute(
    makeContext({
      targetUrl: 'http://app.example.test/login',
      response: {
        url: 'http://app.example.test/login',
        headers: {
          'www-authenticate': 'Basic realm="Admin"',
          'cache-control': 'public, max-age=3600',
        },
        setCookieHeaders: ['sessionid=abc123; Path=/'],
        body: '<form method="POST" action="http://app.example.test/login"><input type="password" name="pw"></form><form method="GET" action="/signin"><input type="password" name="pwd"></form>',
      },
    })
  );
  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('AUTH-001'));
  assert.ok(ids.includes('AUTH-002'));
  assert.ok(ids.includes('AUTH-003'));
  assert.ok(ids.includes('AUTH-004'));
  assert.ok(ids.includes('AUTH-005'));
  assert.ok(ids.includes('AUTH-006'));

  // Hardened login form over HTTPS with CSRF and no-store has zero Medium/High/Critical findings
  const hardened = await authPostureScanner.execute(
    makeContext({
      targetUrl: 'https://app.example.test/login',
      response: {
        url: 'https://app.example.test/login',
        headers: { 'cache-control': 'no-store, private' },
        setCookieHeaders: ['__Host-session=abc; Secure; HttpOnly; SameSite=Strict; Path=/'],
        body: '<form method="POST" action="/login"><input type="hidden" name="csrf_token" value="xyz"><input type="password" name="pw"></form>',
      },
    })
  );
  assert.equal(
    hardened.findings.filter((f) => f.severity !== 'Informational').length,
    0
  );

  // Non-auth static page produces zero findings
  const nonAuth = await authPostureScanner.execute(
    makeContext({
      targetUrl: 'https://app.example.test/about',
      response: {
        url: 'https://app.example.test/about',
        body: '<main>About our platform</main>',
      },
    })
  );
  assert.equal(nonAuth.findings.length, 0);

  // Cancellation
  const ac = new AbortController();
  ac.abort();
  const aborted = await authPostureScanner.execute(makeContext({ signal: ac.signal }));
  assert.equal(aborted.findings.length, 0);
});

/* -------------------------------------------------------------------------- */
/* 3. ssrf_posture                                                            */
/* -------------------------------------------------------------------------- */
test('ssrf_posture detects URL-fetch parameters and webhook endpoints, respects custom params, and stays silent on clean pages', async () => {
  const res = await ssrfPostureScanner.execute(
    makeContext({
      response: {
        body: '<a href="/api/proxy?target_url=https://partner.example/feed">Fetch</a><a href="/api/webhooks/test?webhook_url=https://hooks.example.test/cb&custom_cb=https://cb.example.test">Hook</a>',
      },
      moduleSettings: { customParameterNames: ['custom_cb'], maxFindingsPerResponse: 5 },
    })
  );
  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('SSRF-001'));
  assert.ok(ids.includes('SSRF-002'));
  assert.ok(ids.includes('SSRF-003'));

  const clean = await ssrfPostureScanner.execute(
    makeContext({ response: { body: '<a href="/about?page=2">About</a>' } })
  );
  assert.equal(clean.findings.length, 0);

  const ac = new AbortController();
  ac.abort();
  const aborted = await ssrfPostureScanner.execute(makeContext({ signal: ac.signal }));
  assert.equal(aborted.findings.length, 0);
});

/* -------------------------------------------------------------------------- */
/* 4. file_inclusion_posture                                                  */
/* -------------------------------------------------------------------------- */
test('file_inclusion_posture detects filesystem error leaks and path parameters, stays silent when clean', async () => {
  const res = await fileInclusionPostureScanner.execute(
    makeContext({
      response: {
        body: 'Warning: include(/var/www/html/views/home.php): failed to open stream <a href="/download?file=report.pdf">Download</a>',
      },
    })
  );
  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('LFI-001'));
  assert.ok(ids.includes('LFI-002'));

  const clean = await fileInclusionPostureScanner.execute(
    makeContext({ response: { body: '<p>Welcome to our site</p>' } })
  );
  assert.equal(clean.findings.length, 0);

  const ac = new AbortController();
  ac.abort();
  const aborted = await fileInclusionPostureScanner.execute(makeContext({ signal: ac.signal }));
  assert.equal(aborted.findings.length, 0);
});

/* -------------------------------------------------------------------------- */
/* 5. security_txt_policy                                                     */
/* -------------------------------------------------------------------------- */
test('security_txt_policy evaluates missing, malformed, expired, and valid RFC 9116 policies', async () => {
  // Missing
  const missing = await securityTxtPolicyScanner.execute(
    makeContext({
      securityTxt: {
        checkedUrls: ['https://app.example.test/.well-known/security.txt'],
        present: false,
        url: null,
        statusCode: 404,
        contentType: 'text/plain',
        body: '',
        fetchedAt: '2026-11-26T12:00:00.000Z',
      },
    })
  );
  assert.ok(missing.findings.some((f) => f.id === 'SECTXT-001'));

  // Missing Contact + Expired + Missing Canonical
  const bad = await securityTxtPolicyScanner.execute(
    makeContext({
      securityTxt: {
        checkedUrls: ['https://app.example.test/.well-known/security.txt'],
        present: true,
        url: 'https://app.example.test/.well-known/security.txt',
        statusCode: 200,
        contentType: 'text/plain',
        body: 'Expires: 2020-01-01T00:00:00Z\n',
        fetchedAt: '2026-11-26T12:00:00.000Z',
      },
      moduleSettings: { requireCanonical: true },
    })
  );
  const badIds = bad.findings.map((f) => f.id);
  assert.ok(badIds.includes('SECTXT-002'));
  assert.ok(badIds.includes('SECTXT-004'));
  assert.ok(badIds.includes('SECTXT-005'));

  // Valid RFC 9116 policy
  const futureIso = new Date(Date.now() + 180 * 24 * 60 * 60 * 1000).toISOString();
  const valid = await securityTxtPolicyScanner.execute(
    makeContext({
      securityTxt: {
        checkedUrls: ['https://app.example.test/.well-known/security.txt'],
        present: true,
        url: 'https://app.example.test/.well-known/security.txt',
        statusCode: 200,
        contentType: 'text/plain; charset=utf-8',
        body: `Contact: mailto:security@example.test\nExpires: ${futureIso}\nCanonical: https://app.example.test/.well-known/security.txt\n`,
        fetchedAt: '2026-11-26T12:00:00.000Z',
      },
      moduleSettings: { requireCanonical: true },
    })
  );
  assert.equal(valid.findings.length, 0);

  // Missing snapshot -> graceful insufficient-evidence observation, no crash
  const noSnapshot = await securityTxtPolicyScanner.execute(makeContext());
  assert.ok(noSnapshot.findings.every((f) => f.id === 'SECTXT-000'));
});

/* -------------------------------------------------------------------------- */
/* 6. cookie_security                                                         */
/* -------------------------------------------------------------------------- */
test('cookie_security flags missing Secure/HttpOnly/SameSite/prefix violations and passes hardened cookies', async () => {
  const weak = await cookieSecurityScanner.execute(
    makeContext({
      response: {
        setCookieHeaders: [
          'session_id=tok123; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT',
          '__Host-auth=tok456; Domain=app.example.test; Path=/admin; SameSite=None',
        ],
      },
    })
  );
  const weakIds = weak.findings.map((f) => f.id);
  assert.ok(weakIds.includes('CK-001'));
  assert.ok(weakIds.includes('CK-002'));
  assert.ok(weakIds.includes('CK-003'));
  assert.ok(weakIds.includes('CK-004'));
  assert.ok(weakIds.includes('CK-005'));

  const hardened = await cookieSecurityScanner.execute(
    makeContext({
      response: {
        setCookieHeaders: [
          '__Host-session=tok789; Path=/; Secure; HttpOnly; SameSite=Strict',
        ],
      },
      moduleSettings: { strictSameSitePolicy: 'Strict' },
    })
  );
  assert.equal(hardened.findings.length, 0);
});

/* -------------------------------------------------------------------------- */
/* 7. cors_security                                                           */
/* -------------------------------------------------------------------------- */
test('cors_security flags wildcard+credentials, null origin, missing Vary: Origin, and passes trusted origin with Vary', async () => {
  const crit = await corsSecurityScanner.execute(
    makeContext({
      response: {
        headers: {
          'access-control-allow-origin': '*',
          'access-control-allow-credentials': 'true',
        },
      },
    })
  );
  assert.ok(crit.findings.some((f) => f.id === 'CORS-001' && f.severity === 'High'));

  const nullOrigin = await corsSecurityScanner.execute(
    makeContext({
      response: {
        headers: {
          'access-control-allow-origin': 'null',
          'access-control-allow-credentials': 'true',
        },
      },
    })
  );
  assert.ok(nullOrigin.findings.some((f) => f.id === 'CORS-003'));

  const trusted = await corsSecurityScanner.execute(
    makeContext({
      response: {
        headers: {
          'access-control-allow-origin': 'https://portal.example.test',
          'access-control-allow-credentials': 'true',
          vary: 'Origin, Accept-Encoding',
        },
      },
      moduleSettings: { trustedOrigins: ['https://portal.example.test'] },
    })
  );
  assert.equal(trusted.findings.length, 0);
});

/* -------------------------------------------------------------------------- */
/* 8. http_methods_security                                                   */
/* -------------------------------------------------------------------------- */
test('http_methods_security flags TRACE and risky methods and respects allowedMethodsBaseline', async () => {
  const risky = await httpMethodsSecurityScanner.execute(
    makeContext({
      httpMethods: {
        url: 'https://app.example.test/',
        optionsStatusCode: 200,
        allowHeader: 'GET, HEAD, OPTIONS, TRACE, DELETE',
        accessControlAllowMethods: 'GET, POST',
        fetchedAt: '2026-11-26T12:00:00.000Z',
      },
      moduleSettings: {
        allowedMethodsBaseline: ['GET', 'HEAD', 'OPTIONS'],
        flagOptionsDisclosure: true,
      },
    })
  );
  const ids = risky.findings.map((f) => f.id);
  assert.ok(ids.includes('METH-001'));
  assert.ok(ids.includes('METH-002'));
  assert.ok(ids.includes('METH-003'));
  assert.ok(ids.includes('METH-004'));

  const clean = await httpMethodsSecurityScanner.execute(
    makeContext({
      httpMethods: {
        url: 'https://app.example.test/',
        optionsStatusCode: 204,
        allowHeader: 'GET, HEAD, OPTIONS',
        accessControlAllowMethods: null,
        fetchedAt: '2026-11-26T12:00:00.000Z',
      },
      moduleSettings: {
        allowedMethodsBaseline: ['GET', 'HEAD', 'OPTIONS'],
        flagOptionsDisclosure: false,
      },
    })
  );
  assert.equal(clean.findings.length, 0);
});

/* -------------------------------------------------------------------------- */
/* 9. tls_certificate_security                                                */
/* -------------------------------------------------------------------------- */
test('tls_certificate_security reports expired/self-signed/mismatch/deprecated TLS, handles unavailable evidence honestly, and passes hardened TLS 1.3', async () => {
  const weakTls = await tlsCertificateSecurityScanner.execute(
    makeContext({
      tlsCertificate: {
        available: true,
        hostname: 'app.example.test',
        protocol: 'TLSv1.1',
        cipherName: 'AES128-SHA',
        authorized: false,
        authorizationError: 'DEPTH_ZERO_SELF_SIGNED_CERT',
        selfSigned: true,
        subject: { CN: 'other.example.test' },
        issuer: { CN: 'other.example.test' },
        subjectAltName: 'DNS:other.example.test',
        validFrom: '2020-01-01T00:00:00.000Z',
        validTo: '2022-01-01T00:00:00.000Z',
        signatureAlgorithm: 'sha1WithRSAEncryption',
        inspectedAt: '2026-11-26T12:00:00.000Z',
      },
    })
  );
  const ids = weakTls.findings.map((f) => f.id);
  assert.ok(ids.includes('TLS-001'));
  assert.ok(ids.includes('TLS-002'));
  assert.ok(ids.includes('TLS-003'));
  assert.ok(ids.includes('TLS-004'));

  const missingMeta = await tlsCertificateSecurityScanner.execute(
    makeContext({
      tlsCertificate: {
        available: true,
        hostname: 'app.example.test',
        protocol: 'TLSv1.3',
        authorized: true,
        subject: { CN: 'app.example.test' },
        issuer: { CN: 'Test CA' },
        subjectAltName: null,
        validFrom: '2026-01-01T00:00:00.000Z',
        validTo: new Date(Date.now() + 90 * 86400 * 1000).toISOString(),
        inspectedAt: '2026-11-26T12:00:00.000Z',
      },
    })
  );
  assert.ok(missingMeta.findings.some((f) => f.id === 'TLS-005'));

  const unavailable = await tlsCertificateSecurityScanner.execute(
    makeContext({
      tlsCertificate: {
        available: false,
        hostname: 'app.example.test',
        protocol: null,
        authorized: false,
        unavailableReason: 'No live TLS handshake in sandbox',
        inspectedAt: '2026-11-26T12:00:00.000Z',
      },
    })
  );
  assert.equal(unavailable.findings.length, 1);
  assert.equal(unavailable.findings[0].id, 'TLS-INSUFFICIENT');
  assert.equal(unavailable.findings[0].severity, 'Informational');

  const futureExpiry = new Date(Date.now() + 180 * 24 * 60 * 60 * 1000).toISOString();
  const hardened = await tlsCertificateSecurityScanner.execute(
    makeContext({
      tlsCertificate: {
        available: true,
        hostname: 'app.example.test',
        protocol: 'TLSv1.3',
        cipherName: 'TLS_AES_256_GCM_SHA384',
        authorized: true,
        selfSigned: false,
        subject: { CN: 'app.example.test' },
        issuer: { CN: "Let's Encrypt R10" },
        subjectAltName: 'DNS:app.example.test',
        validFrom: '2026-01-01T00:00:00.000Z',
        validTo: futureExpiry,
        signatureAlgorithm: 'sha256WithRSAEncryption',
        inspectedAt: '2026-11-26T12:00:00.000Z',
      },
    })
  );
  assert.equal(hardened.findings.length, 0);
});

/* -------------------------------------------------------------------------- */
/* 10. dns_security_posture                                                   */
/* -------------------------------------------------------------------------- */
test('dns_security_posture flags missing/weak SPF, DMARC, DKIM, CAA, handles unavailable evidence honestly, and passes hardened DNS', async () => {
  const weakDns = await dnsSecurityPostureScanner.execute(
    makeContext({
      dnsSnapshot: {
        available: true,
        domain: 'app.example.test',
        txtRecords: ['v=spf1 +all'],
        dmarcRecords: ['v=DMARC1; p=none'],
        dkimRecords: { selector1: [] },
        caaRecords: [],
        inspectedAt: '2026-11-26T12:00:00.000Z',
      },
      moduleSettings: { dkimSelectors: ['selector1'] },
    })
  );
  const ids = weakDns.findings.map((f) => f.id);
  assert.ok(ids.includes('DNS-002'));
  assert.ok(ids.includes('DNS-004'));
  assert.ok(ids.includes('DNS-005'));
  assert.ok(ids.includes('DNS-006'));

  const unavailable = await dnsSecurityPostureScanner.execute(
    makeContext({
      dnsSnapshot: {
        available: false,
        domain: 'app.example.test',
        unavailableReason: 'Offline local sandbox',
        txtRecords: [],
        dmarcRecords: [],
        dkimRecords: {},
        caaRecords: [],
        inspectedAt: '2026-11-26T12:00:00.000Z',
      },
    })
  );
  assert.equal(unavailable.findings.length, 1);
  assert.equal(unavailable.findings[0].id, 'DNS-INSUFFICIENT');

  const hardened = await dnsSecurityPostureScanner.execute(
    makeContext({
      dnsSnapshot: {
        available: true,
        domain: 'app.example.test',
        txtRecords: ['v=spf1 include:_spf.example.test -all'],
        dmarcRecords: ['v=DMARC1; p=reject; rua=mailto:dmarc@example.test'],
        dkimRecords: { selector1: ['v=DKIM1; k=rsa; p=MIIBIj...'] },
        caaRecords: ['0 issue "letsencrypt.org"'],
        inspectedAt: '2026-11-26T12:00:00.000Z',
      },
      moduleSettings: { expectedDmarcPolicy: 'reject', dkimSelectors: ['selector1'] },
    })
  );
  assert.equal(hardened.findings.length, 0);
});

/* -------------------------------------------------------------------------- */
/* 11. Registry, string_list validation, fieldErrors, and alias resolution    */
/* -------------------------------------------------------------------------- */
test('Stage 7B/7G registry exposes 19 executable and 0 planned modules, validates string_list and fieldErrors, and resolves aliases', () => {
  const registry = createDefaultScannerRegistry();
  assert.equal(IMPLEMENTED_NATIVE_SCANNERS.length, 19);
  assert.equal(PLANNED_SCANNER_MODULES.length, 0);

  // Alias resolution for custom_security_txt_policy -> security_txt_policy
  assert.equal(registry.get('custom_security_txt_policy')?.id, 'security_txt_policy');

  // string_list valid
  const validDkim = registry.validateModuleSettings('dns_security_posture', {
    dkimSelectors: ['selector1', 'google'],
    expectedDmarcPolicy: 'reject',
    expectedOrganizationDomain: 'example.com',
  });
  assert.equal(validDkim.valid, true);
  assert.deepEqual(validDkim.normalized.dkimSelectors, ['selector1', 'google']);

  // string_list invalid pattern & over maxItems -> populates fieldErrors
  const invalidDkim = registry.validateModuleSettings('dns_security_posture', {
    dkimSelectors: ['bad selector!', 'a', 'b', 'c', 'd', 'e'],
    expectedDmarcPolicy: 'none',
  });
  assert.equal(invalidDkim.valid, false);
  assert.ok((invalidDkim.fieldErrors.dkimSelectors?.length ?? 0) >= 1);
  assert.ok((invalidDkim.fieldErrors.expectedDmarcPolicy?.length ?? 0) >= 1);
});

/* -------------------------------------------------------------------------- */
/* 12. Scheduled Authorization Safety Enforcement                             */
/* -------------------------------------------------------------------------- */
test('Scheduled execution strictly requires valid non-expired ScheduledAuthorizationRecord matching target, profile, and enabled modules', async () => {
  const registry = createDefaultScannerRegistry();
  const futureExpiry = new Date(Date.now() + 3_600_000).toISOString();
  const pastExpiry = new Date(Date.now() - 60_000).toISOString();
  const allImplementedIds = IMPLEMENTED_NATIVE_SCANNERS.map((s) => s.id);

  const validRecord: ScheduledAuthorizationRecord = {
    id: 'auth-test-1',
    targetScope: SANDBOX_TARGET_URL,
    organizationOrProject: 'SoVaEye Defensive Lab',
    allowedProfile: 'passive',
    expiresAt: futureExpiry,
    authorizingUser: 'security-lead@example.test',
    permittedModules: allImplementedIds,
    createdAt: new Date().toISOString(),
  };

  // Direct validator checks
  assert.equal(
    validateScheduledAuthorization(validRecord, {
      targetUrl: SANDBOX_TARGET_URL,
      profile: 'passive',
      requestedModuleIds: allImplementedIds,
    }).valid,
    true
  );

  // Missing record blocked (even if caller tries passing authorizationConfirmed: true)
  assert.throws(
    () =>
      prepareAssessmentPlan(registry, {
        targetUrl: SANDBOX_TARGET_URL,
        profile: 'passive',
        scheduledRun: true,
        authorizationConfirmed: true,
      }),
    (err: unknown) =>
      err instanceof AssessmentRequestError &&
      err.statusCode === 403 &&
      err.code === 'SCHEDULED_AUTHORIZATION_REQUIRED'
  );

  // Expired record blocked
  assert.throws(
    () =>
      prepareAssessmentPlan(registry, {
        targetUrl: SANDBOX_TARGET_URL,
        profile: 'passive',
        scheduledRun: true,
        authorizationRecord: { ...validRecord, expiresAt: pastExpiry },
      }),
    (err: unknown) =>
      err instanceof AssessmentRequestError &&
      err.statusCode === 403 &&
      err.code === 'AUTHORIZATION_EXPIRED'
  );

  // Target scope mismatch blocked
  assert.throws(
    () =>
      prepareAssessmentPlan(registry, {
        targetUrl: 'https://other.example.test',
        profile: 'passive',
        scheduledRun: true,
        authorizationRecord: validRecord,
      }),
    (err: unknown) =>
      err instanceof AssessmentRequestError &&
      err.statusCode === 403 &&
      err.code === 'AUTHORIZATION_SCOPE_MISMATCH'
  );

  // Profile mismatch blocked
  assert.throws(
    () =>
      prepareAssessmentPlan(registry, {
        targetUrl: SANDBOX_TARGET_URL,
        profile: 'standard',
        scheduledRun: true,
        authorizationRecord: validRecord,
      }),
    (err: unknown) =>
      err instanceof AssessmentRequestError &&
      err.statusCode === 403 &&
      err.code === 'AUTHORIZATION_PROFILE_MISMATCH'
  );

  // Unpermitted module blocked
  assert.throws(
    () =>
      prepareAssessmentPlan(registry, {
        targetUrl: SANDBOX_TARGET_URL,
        profile: 'passive',
        scheduledRun: true,
        authorizationRecord: {
          ...validRecord,
          permittedModules: ['security_headers'],
        },
      }),
    (err: unknown) =>
      err instanceof AssessmentRequestError &&
      err.statusCode === 403 &&
      err.code === 'AUTHORIZATION_MODULE_MISMATCH'
  );

  // Valid scheduled authorization succeeds on local sandbox without touching external network
  const validPlan = prepareAssessmentPlan(registry, {
    targetUrl: SANDBOX_TARGET_URL,
    profile: 'passive',
    scheduledRun: true,
    authorizationRecord: validRecord,
  });
  const report = await executeAssessmentPlan({
    registry,
    plan: validPlan,
    validatePublicTarget: async () => {
      throw new Error('Sandbox must not invoke public DNS validation');
    },
    fetchValidatedResponse: async () => {
      throw new Error('Sandbox must not invoke network fetch');
    },
  });
  assert.equal(report.scan_statistics.scanners_executed.length, 19);
  assert.equal(report.scan_statistics.scanners_unavailable?.length, 0);
  assert.ok(report.findings.length >= 10);
});
