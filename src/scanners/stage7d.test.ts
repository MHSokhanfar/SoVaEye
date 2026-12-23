import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import {
  SANDBOX_TARGET_URL,
  createDefaultScannerRegistry,
  executeAssessmentPlan,
  normalizeFinding,
  prepareAssessmentPlan,
  securityHeadersScanner,
  sensitiveInfoExposureScanner,
  websocketSecurityScanner,
  corsSecurityScanner,
  httpMethodsSecurityScanner,
  jwtSecurityScanner,
  securityTxtPolicyScanner,
  tlsCertificateSecurityScanner,
  dnsSecurityPostureScanner,
  type ScannerExecutionContext,
  type ValidatedHttpResponse,
} from './index.ts';
import { safeHttpRequest, SafeNetworkError } from '../network/safeHttpClient.ts';

function makeResponse(overrides: Partial<ValidatedHttpResponse> = {}): ValidatedHttpResponse {
  const headers: Record<string, string> = overrides.headers
    ? { ...overrides.headers }
    : {
        'content-type': 'text/html; charset=utf-8',
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'; object-src 'none'",
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'referrer-policy': 'strict-origin-when-cross-origin',
      };
  return {
    url: 'https://example.test/',
    statusCode: 200,
    headers,
    body: '<!doctype html><html><body>ok</body></html>',
    contentType: headers['content-type'] || 'text/html; charset=utf-8',
    fetchedAt: new Date().toISOString(),
    ...overrides,
  };
}

function makeContext(
  overrides: Partial<ScannerExecutionContext> = {},
  moduleSettings: Record<string, unknown> = {}
): ScannerExecutionContext {
  const primary = overrides.primaryResponse ?? makeResponse();
  const parsedUrl = new URL(primary.url);
  return {
    target: overrides.target ?? {
      url: primary.url,
      parsedUrl,
      hostname: parsedUrl.hostname,
      protocol: parsedUrl.protocol === 'http:' ? 'http:' : 'https:',
      allowedDomains: [parsedUrl.hostname],
      authorizationConfirmed: true,
      isSandbox: false,
    },
    primaryResponse: primary,
    responses: overrides.responses ?? [primary],
    redirectResponses: overrides.redirectResponses ?? primary.redirectResponses,
    discoveredEndpoints: overrides.discoveredEndpoints ?? [
      { url: primary.url, source: 'target' },
    ],
    crawl: overrides.crawl ?? null,
    securityTxt: overrides.securityTxt,
    httpMethods: overrides.httpMethods,
    tlsCertificate: overrides.tlsCertificate,
    dnsSnapshot: overrides.dnsSnapshot,
    activeScannerIds: overrides.activeScannerIds,
    config: overrides.config ?? {
      profile: 'passive',
      passiveMode: true,
      readOnly: true,
      safeTestMode: false,
      maxDepth: 1,
      maxRequests: 10,
      requestTimeoutMs: 5000,
      moduleSettings,
    },
    signal: overrides.signal ?? new AbortController().signal,
    log: overrides.log ?? (() => {}),
  };
}

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

// ============================================================================
// 1. Scanner A — security_headers (Stage 7D Verified)
// ============================================================================

test('Stage 7D — security_headers evaluates multi-response contexts, redirect hops, Report-Only CSP, sensitive Cache-Control, legacy headers, and duplicate header conflicts', async () => {
  const mainResp = makeResponse({
    url: 'https://app.example.test/',
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'strict-transport-security': 'max-age=600',
      'content-security-policy-report-only': "default-src 'self' 'unsafe-inline' *",
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'ALLOW-FROM https://legacy.example.test',
      'referrer-policy': 'unsafe-url',
      'permissions-policy': 'camera=(*), geolocation=*',
      'cross-origin-opener-policy': 'invalid-policy',
      'cross-origin-resource-policy': 'same-origin',
      'cross-origin-embedder-policy': 'require-corp',
      'x-xss-protection': '1; mode=block',
    },
    headerValues: {
      'x-frame-options': ['DENY', 'ALLOW-FROM https://legacy.example.test'],
    },
  });

  const accountResp = makeResponse({
    url: 'https://app.example.test/account/profile',
    headers: {
      'content-type': 'application/json',
      'strict-transport-security': 'max-age=31536000',
      'content-security-policy': "default-src 'self'; frame-ancestors 'self'",
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'set-cookie': 'session=abc; Secure; HttpOnly',
      'cache-control': 'public, max-age=3600',
    },
  });

  const redirectResponses = [
    {
      url: 'https://app.example.test/start',
      location: 'http://app.example.test/insecure',
      statusCode: 302,
      headers: {
        location: 'http://app.example.test/insecure',
      },
    },
  ];

  const duplicateCspResp = makeResponse({
    url: 'https://app.example.test/dup-csp',
    headers: {
      'content-type': 'text/html',
      'strict-transport-security': 'max-age=31536000',
      'content-security-policy': "default-src 'self'; default-src 'none'",
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer',
    },
  });

  const result = await securityHeadersScanner.execute(
    makeContext(
      {
        primaryResponse: mainResp,
        responses: [mainResp, accountResp, duplicateCspResp],
        redirectResponses,
      },
      { auditOptionalIsolationHeaders: false }
    )
  );

  const ids = result.findings.map((f) => f.id);
  assert.ok(ids.includes('HDR-011'), 'short HSTS max-age should emit HDR-011');
  const hdr001 = result.findings.find((f) => f.id === 'HDR-001');
  assert.ok(hdr001, 'Report-Only CSP without enforced CSP should emit HDR-001');
  assert.equal(hdr001.evidence.report_only_present, true, 'HDR-001 must distinguish Report-Only CSP');
  assert.ok(ids.includes('HDR-012'), 'duplicate/malformed enforced CSP should emit HDR-012');
  assert.ok(ids.includes('HDR-013'), 'misconfigured Report-Only CSP should emit HDR-013');
  assert.ok(ids.includes('HDR-014'), 'deprecated ALLOW-FROM X-Frame-Options should emit HDR-014');
  assert.ok(ids.includes('HDR-007'), 'unsafe-url Referrer-Policy should emit HDR-007');
  assert.ok(ids.includes('HDR-008'), 'wildcard Permissions-Policy should emit HDR-008');
  assert.ok(ids.includes('HDR-016'), 'legacy X-XSS-Protection should emit HDR-016');
  assert.ok(ids.includes('HDR-017'), 'conflicting duplicate X-Frame-Options should emit HDR-017');
  assert.ok(ids.includes('HDR-019'), 'invalid COOP header should emit HDR-019');
  assert.ok(ids.includes('HDR-015'), 'sensitive /account/profile with public cache-control should emit HDR-015');
  assert.ok(ids.includes('HDR-021'), 'HTTPS redirect hop without HSTS should emit HDR-021');
  assert.ok(ids.includes('HDR-022'), 'HTTPS->HTTP downgrade redirect should emit HDR-022');
});

test('Stage 7D — security_headers optional isolation audit and non-sensitive Cache-Control restraint', async () => {
  const cleanPublicResp = makeResponse({
    url: 'https://docs.example.test/about',
    headers: {
      'content-type': 'text/html',
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer',
      'cache-control': 'public, max-age=600',
    },
  });

  const defaultRes = await securityHeadersScanner.execute(
    makeContext({ primaryResponse: cleanPublicResp })
  );
  assert.equal(defaultRes.findings.length, 0, 'Non-sensitive hardened response should emit 0 findings by default');

  const strictRes = await securityHeadersScanner.execute(
    makeContext({ primaryResponse: cleanPublicResp }, { auditOptionalIsolationHeaders: true })
  );
  const ids = strictRes.findings.map((f) => f.id);
  assert.ok(ids.includes('HDR-018'), 'Optional missing Permissions-Policy emits HDR-018 when enabled');
  assert.ok(ids.includes('HDR-020'), 'Optional missing COOP/CORP emits HDR-020 when enabled');
  assert.equal(ids.includes('HDR-015'), false, 'Non-sensitive public page must not trigger HDR-015');
});

// ============================================================================
// 2. Scanner B — sensitive_info_exposure (Stage 7D Verified)
// ============================================================================

test('Stage 7D — sensitive_info_exposure detects multi-response secrets/debug/paths/internal hosts with strict redaction and placeholder resistance', async () => {
  const synthAwsKey = ["AK", "IAIOSFODNN7EXAMPLE"].join('');
  const synthGithubPat = ["ghp", "_1234567890abcdef1234567890abcdef1234"].join('');
  const synthDbUri = ["postg", "res://app_admin:SuperSecretPass987!@db.internal.corp:5432/prod"].join('');
  const synthAssignedSecret = 'sk_custom_9f8e7d6c5b4a3210fedcba';
  const synthRedirectToken = 'ey_redacted_redirect_token_9876543210abc';

  const page1 = makeResponse({
    url: 'https://app.example.test/',
    headers: {
      'content-type': 'text/html',
      server: 'Apache/2.4.57 (Ubuntu)',
      'x-powered-by': 'Express 4.18.2',
    },
    body: [
      '<p>Version v10.0.1.2 release notes. Placeholder api_key = "YOUR_API_KEY_EXAMPLE_0000"</p>',
      `<script>const cfg = { aws: "${synthAwsKey}", gh: "${synthGithubPat}", api_key: "${synthAssignedSecret}" };</script>`,
      `<pre>Traceback (most recent call last):\n  File "/var/www/app/server.py", line 42\nSQLSTATE[42S02]: Base table not found\n${synthDbUri}</pre>`,
      '<!-- internal backend: 10.24.8.15 / auth.service.internal -->',
    ].join('\n'),
  });

  const page2 = makeResponse({
    url: 'https://app.example.test/static/app.js',
    headers: {
      'content-type': 'application/javascript',
      server: 'nginx',
    },
    body: 'console.log("ok");\n//# sourceMappingURL=app.js.map\n',
  });

  const redirectResponses = [
    {
      url: 'https://app.example.test/oauth/callback',
      location: `https://app.example.test/done?access_token=${synthRedirectToken}`,
      statusCode: 302,
      headers: {
        location: `https://app.example.test/done?access_token=${synthRedirectToken}`,
      },
    },
  ];

  const result = await sensitiveInfoExposureScanner.execute(
    makeContext({
      primaryResponse: page1,
      responses: [page1, page2],
      redirectResponses,
    })
  );

  const ids = result.findings.map((f) => f.id);
  assert.ok(ids.includes('EXP-HDR-001'), 'X-Powered-By emits EXP-HDR-001');
  assert.ok(ids.includes('EXP-HDR-002'), 'Versioned/OS Server banner emits EXP-HDR-002');
  assert.ok(ids.includes('EXP-KEY-001'), 'High-confidence secrets emit EXP-KEY-001');
  assert.ok(ids.includes('EXP-SEC-001'), 'Suspicious assignment / redirect token emits EXP-SEC-001');
  assert.ok(ids.includes('EXP-TRACE-001'), 'Python traceback emits EXP-TRACE-001');
  assert.ok(ids.includes('EXP-DB-001'), 'SQLSTATE DB error emits EXP-DB-001');
  assert.ok(ids.includes('EXP-IP-001'), 'Internal IP/hostname emits EXP-IP-001');
  assert.ok(ids.includes('EXP-PATH-001'), 'Server filesystem path emits EXP-PATH-001');
  assert.ok(ids.includes('EXP-DBG-001'), 'Source map reference emits EXP-DBG-001');

  // Strict redaction invariant: raw secret strings must NEVER appear anywhere in output
  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes(synthAwsKey), false, 'Raw AWS key must be redacted');
  assert.equal(serialized.includes(synthGithubPat), false, 'Raw GitHub PAT must be redacted');
  assert.equal(serialized.includes('SuperSecretPass987!'), false, 'Raw DB password must be redacted');
  assert.equal(serialized.includes(synthAssignedSecret), false, 'Raw assigned secret must be redacted');
  assert.equal(serialized.includes(synthRedirectToken), false, 'Raw redirect token must be redacted');

  // Benign bare server: nginx + placeholder + version number must produce 0 findings
  const benign = makeResponse({
    url: 'https://clean.example.test/',
    headers: { 'content-type': 'text/html', server: 'nginx' },
    body: '<p>Release v10.0.1.2 — set api_key = "YOUR_API_KEY_HERE_123456"</p>',
  });
  const benignRes = await sensitiveInfoExposureScanner.execute(
    makeContext({ primaryResponse: benign })
  );
  assert.equal(benignRes.findings.length, 0, 'Benign page with bare nginx, version string, and placeholder must emit 0 findings');
});

// ============================================================================
// 3. Scanner C — websocket_security (Stage 7D Verified)
// ============================================================================

test('Stage 7D — websocket_security inspects multi-response endpoints, ignores HTML comments, redacts query tokens, inspects 101 handshakes, and flags insufficient evidence honestly', async () => {
  const synthWsToken = 'ws_secret_bearer_token_998877665544';
  const htmlResp = makeResponse({
    url: 'https://realtime.example.test/',
    body: `
      <!-- ws://commented-out.example.test/socket -->
      <script>
        const a = new WebSocket("ws://realtime.example.test/feed?token=${synthWsToken}");
        const b = new WebSocket("wss://realtime.example.test/live");
      </script>
    `,
  });

  const handshakeResp = makeResponse({
    url: 'https://realtime.example.test/live',
    statusCode: 101,
    headers: {
      upgrade: 'websocket',
      connection: 'Upgrade',
      'sec-websocket-accept': 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=',
      'access-control-allow-origin': '*',
      'set-cookie': 'ws_session=abc123; Path=/',
    },
    body: '',
  });

  const res = await websocketSecurityScanner.execute(
    makeContext({
      primaryResponse: htmlResp,
      responses: [htmlResp, handshakeResp],
      crawl: {
        pages: [htmlResp, handshakeResp],
        endpoints: ['https://realtime.example.test/'],
        forms: [],
        cookies: [],
        websocketEndpoints: ['wss://realtime.example.test/crawl-socket'],
      },
    })
  );

  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('WS-TLS-001'), 'ws:// endpoint emits WS-TLS-001');
  assert.ok(ids.includes('WS-AUTH-001'), 'WS query token emits WS-AUTH-001');
  assert.ok(ids.includes('WS-CORS-001'), '101 handshake with ACAO:* emits WS-CORS-001');
  assert.ok(ids.includes('WS-CK-001'), '101 handshake with weak Set-Cookie emits WS-CK-001');
  assert.ok(ids.includes('WS-PROTO-001'), '101 handshake missing Vary:Origin / subprotocol emits WS-PROTO-001');

  const serialized = JSON.stringify(res);
  assert.equal(serialized.includes('commented-out.example.test'), false, 'HTML comments must be ignored');
  assert.equal(serialized.includes(synthWsToken), false, 'Raw WS query token must be redacted');

  // wss:// without 101 handshake must emit WS-INSUFFICIENT with insufficient_evidence
  const wssOnlyResp = makeResponse({
    url: 'https://wssonly.example.test/',
    body: '<script>new WebSocket("wss://wssonly.example.test/stream");</script>',
  });
  const wssOnlyRes = await websocketSecurityScanner.execute(
    makeContext({ primaryResponse: wssOnlyResp })
  );
  assert.equal(wssOnlyRes.findings.length, 1);
  assert.equal(wssOnlyRes.findings[0].id, 'WS-INSUFFICIENT');
  assert.equal(wssOnlyRes.findings[0].result_status, 'insufficient_evidence');
  assert.ok(wssOnlyRes.findings[0].limitations && wssOnlyRes.findings[0].limitations.length > 20);
});

// ============================================================================
// 4. Deferred Fix 5A — CORS Duplicate Suppression (HDR-009 vs CORS-001)
// ============================================================================

test('Stage 7D (5A) — Orchestrator prevents duplicate wildcard+credentials CORS finding between security_headers (HDR-009) and cors_security (CORS-001)', async () => {
  const registry = createDefaultScannerRegistry();
  const plan = prepareAssessmentPlan(registry, {
    targetUrl: SANDBOX_TARGET_URL,
    profile: 'passive',
    authorizationConfirmed: true,
  });

  const reportBoth = await executeAssessmentPlan({
    registry,
    plan,
    validatePublicTarget: async () => new URL(SANDBOX_TARGET_URL),
    fetchValidatedResponse: async () => {
      throw new Error('Sandbox must not make network calls');
    },
  });

  const idsBoth = reportBoth.findings.map((f) => f.id);
  assert.ok(idsBoth.includes('CORS-001'), 'cors_security owns CORS-001 when active');
  assert.equal(idsBoth.includes('HDR-009'), false, 'security_headers must suppress HDR-009 when cors_security is active');

  // When cors_security is disabled, security_headers emits HDR-009 fallback
  const planNoCors = prepareAssessmentPlan(registry, {
    targetUrl: SANDBOX_TARGET_URL,
    profile: 'passive',
    authorizationConfirmed: true,
    disabledPlugins: ['cors_security'],
  });
  const reportNoCors = await executeAssessmentPlan({
    registry,
    plan: planNoCors,
    validatePublicTarget: async () => new URL(SANDBOX_TARGET_URL),
    fetchValidatedResponse: async () => {
      throw new Error('Sandbox must not make network calls');
    },
  });
  const idsNoCors = reportNoCors.findings.map((f) => f.id);
  assert.equal(idsNoCors.includes('CORS-001'), false);
  assert.ok(idsNoCors.includes('HDR-009'), 'security_headers emits HDR-009 fallback when cors_security is disabled');
});

// ============================================================================
// 5. Deferred Fix 5B — Zero Finding ID Collisions Across All 13 Scanners
// ============================================================================

test('Stage 7D/7G (5B) — Automated finding ID collision check across all 19 scanner modules', () => {
  const modulesDir = path.resolve(process.cwd(), 'src/scanners/modules');
  const files = fs
    .readdirSync(modulesDir)
    .filter((f) => f.endsWith('Scanner.ts'))
    .sort();

  assert.equal(files.length, 19);

  const globalSeen = new Map<string, string>();
  const idPattern = /\bid:\s*['"]([A-Z0-9]+-[A-Z0-9-]+)['"]/g;

  for (const file of files) {
    const content = fs.readFileSync(path.join(modulesDir, file), 'utf8');
    const perFileSeen = new Set<string>();
    let match: RegExpExecArray | null;
    while ((match = idPattern.exec(content)) !== null) {
      const findingId = match[1];
      assert.equal(
        perFileSeen.has(findingId),
        false,
        `Duplicate finding ID '${findingId}' emitted multiple times in ${file}`
      );
      perFileSeen.add(findingId);

      const prevFile = globalSeen.get(findingId);
      assert.equal(
        prevFile,
        undefined,
        `Cross-scanner finding ID collision '${findingId}' between ${prevFile} and ${file}`
      );
      globalSeen.set(findingId, file);
    }
  }

  assert.ok(globalSeen.size >= 50, `Expected >= 50 distinct finding IDs, got ${globalSeen.size}`);
});

test('Stage 7D (5B) — Distinct finding IDs for CORS-004/006 and SECTXT-004/004B/005/006/007/008', async () => {
  // CORS-004 (missing Vary) vs CORS-006 (unverified credentialed origin)
  const corsRes = await corsSecurityScanner.execute(
    makeContext({
      primaryResponse: makeResponse({
        headers: {
          'access-control-allow-origin': 'https://partner.example.net',
          'access-control-allow-credentials': 'true',
        },
      }),
    })
  );
  const corsIds = corsRes.findings.map((f) => f.id);
  assert.ok(corsIds.includes('CORS-004'));
  assert.ok(corsIds.includes('CORS-006'));

  // SECTXT-006 (HTML), SECTXT-007 (invalid Contact), SECTXT-008 (invalid Expires), SECTXT-004B (expiring soon)
  const htmlSecTxt = await securityTxtPolicyScanner.execute(
    makeContext({
      securityTxt: {
        checkedUrls: ['https://example.test/.well-known/security.txt'],
        present: true,
        url: 'https://example.test/.well-known/security.txt',
        statusCode: 200,
        body: '<!doctype html><html><body>Not found</body></html>',
        fetchedAt: new Date().toISOString(),
      },
    })
  );
  assert.deepEqual(
    htmlSecTxt.findings.map((f) => f.id),
    ['SECTXT-006']
  );

  const soonDate = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
  const expiringSecTxt = await securityTxtPolicyScanner.execute(
    makeContext({
      securityTxt: {
        checkedUrls: ['https://example.test/.well-known/security.txt'],
        present: true,
        url: 'https://example.test/.well-known/security.txt',
        statusCode: 200,
        body: `Contact: not-a-valid-uri\nExpires: ${soonDate}\nMalformedLineWithoutColon\n`,
        fetchedAt: new Date().toISOString(),
      },
    })
  );
  const stIds = expiringSecTxt.findings.map((f) => f.id);
  assert.ok(stIds.includes('SECTXT-007'));
  assert.ok(stIds.includes('SECTXT-004B'));
  assert.ok(stIds.includes('SECTXT-005'));

  const badExpiresSecTxt = await securityTxtPolicyScanner.execute(
    makeContext({
      securityTxt: {
        checkedUrls: ['https://example.test/.well-known/security.txt'],
        present: true,
        url: 'https://example.test/.well-known/security.txt',
        statusCode: 200,
        body: 'Contact: mailto:sec@example.test\nExpires: not-a-timestamp\n',
        fetchedAt: new Date().toISOString(),
      },
    })
  );
  assert.ok(badExpiresSecTxt.findings.some((f) => f.id === 'SECTXT-008'));
});

// ============================================================================
// 6. Deferred Fix 5C — http_methods_security insufficient_evidence
// ============================================================================

test('Stage 7D (5C) — http_methods_security emits explicit METH-INSUFFICIENT when Allow/OPTIONS metadata is absent', async () => {
  const res = await httpMethodsSecurityScanner.execute(
    makeContext({
      httpMethods: {
        url: 'https://example.test/',
        optionsStatusCode: 405,
        allowHeader: null,
        publicHeader: null,
        accessControlAllowMethods: null,
        fetchedAt: new Date().toISOString(),
      },
    })
  );
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].id, 'METH-INSUFFICIENT');
  assert.equal(res.findings[0].result_status, 'insufficient_evidence');
  assert.ok(res.findings[0].limitations && res.findings[0].limitations.length > 20);
});

// ============================================================================
// 7. Deferred Fix 5D — jwt_security Edge Cases & Signature Limitation
// ============================================================================

test('Stage 7D (5D) — jwt_security handles expired exp, future nbf, invalid numeric claims, iss/aud validation, malformed segments, and declares signature limitation', async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const expiredFutureJwt = `${b64url({ alg: 'RS256', typ: 'JWT' })}.${b64url({
    sub: 'user-1',
    exp: nowSec - 3600,
    nbf: nowSec + 3600,
  })}.sig1234567890`;

  const invalidClaimsJwt = `${b64url({ alg: 'RS256', typ: 'JWT' })}.${b64url({
    sub: 'user-2',
    exp: 'not-a-timestamp',
    iat: 'bad-iat',
    iss: 12345,
    aud: '',
  })}.sig9876543210`;

  const malformedJwt = 'eyJhbGciOiJSUzI1NiJ9.!!!not_valid_json!!!.sig';

  const resp = makeResponse({
    url: 'https://auth.example.test/session',
    headers: {
      'content-type': 'application/json',
      'set-cookie': `t1=${expiredFutureJwt}; Secure; HttpOnly`,
    },
    body: JSON.stringify({
      token2: invalidClaimsJwt,
      broken: malformedJwt,
    }),
  });

  const res = await jwtSecurityScanner.execute(
    makeContext({ primaryResponse: resp }, { requireIssuerAndAudience: true })
  );

  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('JWT-006'), 'expired exp emits JWT-006');
  assert.ok(ids.includes('JWT-007'), 'future nbf emits JWT-007');
  assert.ok(ids.includes('JWT-008'), 'invalid non-numeric exp/iat emits JWT-008');
  assert.ok(ids.includes('JWT-009'), 'missing/invalid iss/aud emits JWT-009');

  for (const f of res.findings) {
    assert.ok(
      f.limitations && f.limitations.toLowerCase().includes('signature'),
      `Finding ${f.id} must declare passive signature verification limitation`
    );
  }
});

// ============================================================================
// 8. Deferred Fix 5E — tls_certificate_security Weak Cipher & Date/SigAlg
// ============================================================================

test('Stage 7D (5E) — tls_certificate_security evaluates weak/legacy cipher suites (TLS-007) without fabricating absent cipher metadata', async () => {
  const futureDate = new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toUTCString();
  const pastDate = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toUTCString();
  const nowIso = new Date().toISOString();

  // Weak/non-PFS cipher AES128-SHA
  const weakCipherRes = await tlsCertificateSecurityScanner.execute(
    makeContext({
      tlsCertificate: {
        available: true,
        hostname: 'tls.example.test',
        protocol: 'TLSv1.2',
        cipherName: 'AES128-SHA',
        authorized: true,
        selfSigned: false,
        validFrom: pastDate,
        validTo: futureDate,
        signatureAlgorithm: 'sha256WithRSAEncryption',
        inspectedAt: nowIso,
      },
    })
  );
  assert.ok(weakCipherRes.findings.some((f) => f.id === 'TLS-007'));

  // Strong TLS 1.3 cipher with complete X.509 metadata passes cleanly
  const strongTlsRes = await tlsCertificateSecurityScanner.execute(
    makeContext({
      tlsCertificate: {
        available: true,
        hostname: 'tls.example.test',
        protocol: 'TLSv1.3',
        cipherName: 'TLS_AES_256_GCM_SHA384',
        authorized: true,
        selfSigned: false,
        subject: { CN: 'tls.example.test' },
        issuer: { CN: 'Trusted Example CA' },
        subjectAltName: 'DNS:tls.example.test',
        validFrom: pastDate,
        validTo: futureDate,
        signatureAlgorithm: 'sha256WithRSAEncryption',
        inspectedAt: nowIso,
      },
    })
  );
  assert.equal(strongTlsRes.findings.length, 0);

  // Absent cipherName must NOT fabricate TLS-007
  const noCipherRes = await tlsCertificateSecurityScanner.execute(
    makeContext({
      tlsCertificate: {
        available: true,
        hostname: 'tls.example.test',
        protocol: 'TLSv1.2',
        authorized: true,
        selfSigned: false,
        validFrom: pastDate,
        validTo: futureDate,
        inspectedAt: nowIso,
      },
    })
  );
  assert.equal(
    noCipherRes.findings.some((f) => f.id === 'TLS-007'),
    false,
    'Absent cipherName must not fabricate TLS-007'
  );

  // Expiring soon (TLS-001B), not yet valid (TLS-001C), weak sigalg (TLS-006)
  const soonValidTo = new Date(Date.now() + 5 * 24 * 60 * 60 * 1000).toUTCString();
  const futureValidFrom = new Date(Date.now() + 2 * 24 * 60 * 60 * 1000).toUTCString();
  const edgeTlsRes = await tlsCertificateSecurityScanner.execute(
    makeContext({
      tlsCertificate: {
        available: true,
        hostname: 'edge.example.test',
        protocol: 'TLSv1.3',
        cipherName: 'TLS_AES_256_GCM_SHA384',
        authorized: true,
        selfSigned: false,
        validFrom: futureValidFrom,
        validTo: soonValidTo,
        signatureAlgorithm: 'sha1WithRSAEncryption',
        inspectedAt: nowIso,
      },
    })
  );
  const edgeIds = edgeTlsRes.findings.map((f) => f.id);
  assert.ok(edgeIds.includes('TLS-001B'), 'Expiring soon emits TLS-001B');
  assert.ok(edgeIds.includes('TLS-001C'), 'Not yet valid emits TLS-001C');
  assert.ok(edgeIds.includes('TLS-006'), 'Weak SHA-1 signature algorithm emits TLS-006');

  const unparseableDateRes = await tlsCertificateSecurityScanner.execute(
    makeContext({
      tlsCertificate: {
        available: true,
        hostname: 'bad-date.example.test',
        protocol: 'TLSv1.3',
        cipherName: 'TLS_AES_256_GCM_SHA384',
        authorized: true,
        selfSigned: false,
        validFrom: pastDate,
        validTo: 'not-a-valid-date',
        inspectedAt: nowIso,
      },
    })
  );
  assert.ok(unparseableDateRes.findings.some((f) => f.id === 'TLS-005B'));
});

// ============================================================================
// 9. Deferred Fix 5F — dns_security_posture CAA Error/Timeout & Parent Inheritance
// ============================================================================

test('Stage 7D (5F) — dns_security_posture separates CAA error/timeout (DNS-008) from missing CAA (DNS-006), supports parent CAA inheritance, and separates multiple SPF (DNS-007)', async () => {
  const nowIso = new Date().toISOString();

  // CAA timeout -> DNS-008 insufficient_evidence, NOT DNS-006
  const timeoutRes = await dnsSecurityPostureScanner.execute(
    makeContext({
      dnsSnapshot: {
        available: true,
        domain: 'app.example.test',
        txtRecords: ['v=spf1 -all', 'v=spf1 include:_spf.example.test -all'],
        dmarcRecords: ['v=DMARC1; p=reject;'],
        dkimRecords: {},
        caaRecords: [],
        caaStatus: 'timeout',
        caaError: 'DNS CAA query timed out after 3500ms',
        inspectedAt: nowIso,
      },
    })
  );
  const timeoutIds = timeoutRes.findings.map((f) => f.id);
  assert.ok(timeoutIds.includes('DNS-007'), 'Multiple SPF records emit DNS-007');
  assert.ok(timeoutIds.includes('DNS-008'), 'CAA timeout emits DNS-008');
  assert.equal(timeoutIds.includes('DNS-006'), false, 'CAA timeout must NOT emit false-positive DNS-006');
  const dns008 = timeoutRes.findings.find((f) => f.id === 'DNS-008')!;
  assert.equal(dns008.result_status, 'insufficient_evidence');

  // Subdomain inheriting CAA from parent domain -> suppresses DNS-006
  const inheritedRes = await dnsSecurityPostureScanner.execute(
    makeContext({
      dnsSnapshot: {
        available: true,
        domain: 'api.example.test',
        txtRecords: ['v=spf1 -all'],
        dmarcRecords: ['v=DMARC1; p=reject;'],
        dkimRecords: {},
        caaRecords: [],
        caaStatus: 'empty',
        parentDomain: 'example.test',
        parentCaaRecords: ['0 issue "letsencrypt.org"'],
        parentCaaStatus: 'ok',
        inspectedAt: nowIso,
      },
    })
  );
  assert.equal(
    inheritedRes.findings.some((f) => f.id === 'DNS-006'),
    false,
    'Parent domain CAA inheritance must suppress false-positive DNS-006'
  );

  // Subdomain with empty parent CAA -> emits DNS-006
  const missingBothRes = await dnsSecurityPostureScanner.execute(
    makeContext({
      dnsSnapshot: {
        available: true,
        domain: 'api.example.test',
        txtRecords: ['v=spf1 -all'],
        dmarcRecords: ['v=DMARC1; p=reject;'],
        dkimRecords: {},
        caaRecords: [],
        caaStatus: 'empty',
        parentDomain: 'example.test',
        parentCaaRecords: [],
        parentCaaStatus: 'empty',
        inspectedAt: nowIso,
      },
    })
  );
  assert.ok(missingBothRes.findings.some((f) => f.id === 'DNS-006'));
});

// ============================================================================
// 10. Finding Normalization & safeHttpClient Redirect/Header Capture
// ============================================================================

test('Stage 7D (Section 6) — normalizeFinding populates result_status, bounded redacted_evidence_excerpt, evidence_references, and limitations', () => {
  const normalized = normalizeFinding(
    {
      id: 'TEST-001',
      title: 'Test Finding',
      category: 'Test',
      severity: 'High',
      status: 'Confirmed',
      confidence: 'High',
      summary: 'Summary',
      business_impact: 'Impact',
      remediation: 'Fix',
      affected_url: 'https://example.test/',
      references: ['https://owasp.org/'],
      cvss_score: 7.5,
      evidence: { key: 'val' },
      evidence_references: ['https://example.test/ [header:test]'],
      redacted_evidence_excerpt: 'A'.repeat(450),
      limitations: 'Passive metadata only.',
    },
    securityHeadersScanner
  );

  assert.equal(normalized.result_status, 'fail');
  assert.deepEqual(normalized.evidence_references, ['https://example.test/ [header:test]']);
  assert.ok(normalized.redacted_evidence_excerpt && normalized.redacted_evidence_excerpt.length <= 300);
  assert.equal(normalized.limitations, 'Passive metadata only.');
});

test('Stage 7D + Stage 7C — safeHttpRequest captures redirectResponses and multi-value headerValues while enforcing SSRF blocks', async () => {
  let hop = 0;
  const res = await safeHttpRequest('https://public.example.test/start', {
    dnsResolver: {
      resolve4: async () => ['93.184.216.34'],
      resolve6: async () => [],
    },
    transport: {
      request: async ({ url, pinnedAddress }) => {
        hop += 1;
        if (hop === 1) {
          assert.equal(url.pathname, '/start');
          return {
            statusCode: 302,
            headers: { location: '/final' } as Record<string, string>,
            headerValues: { location: ['/final'] } as Record<string, string[]>,
            setCookieHeaders: [],
            body: '',
            truncated: false,
            connectedAddress: pinnedAddress.address,
          };
        }
        return {
          statusCode: 200,
          headers: { 'x-frame-options': 'DENY, SAMEORIGIN' } as Record<string, string>,
          headerValues: { 'x-frame-options': ['DENY', 'SAMEORIGIN'] } as Record<string, string[]>,
          setCookieHeaders: [],
          body: 'ok',
          truncated: false,
          connectedAddress: pinnedAddress.address,
        };
      },
    },
  });

  assert.equal(res.statusCode, 200);
  assert.equal(res.redirectResponses?.length, 1);
  assert.equal(res.redirectResponses?.[0].statusCode, 302);
  assert.equal(res.redirectResponses?.[0].location, '/final');
  assert.deepEqual(res.headerValues?.['x-frame-options'], ['DENY', 'SAMEORIGIN']);

  // Still blocks redirect to private IP
  await assert.rejects(
    () =>
      safeHttpRequest('https://public.example.test/ssrf', {
        dnsResolver: {
          resolve4: async (host: string) =>
            host === 'internal.local' ? ['10.0.0.5'] : ['93.184.216.34'],
          resolve6: async () => [],
        },
        transport: {
          request: async ({ pinnedAddress }) => ({
            statusCode: 302,
            headers: { location: 'https://internal.local/secret' },
            headerValues: { location: ['https://internal.local/secret'] },
            setCookieHeaders: [],
            body: '',
            truncated: false,
            connectedAddress: pinnedAddress.address,
          }),
        },
      }),
    (err: unknown) => err instanceof SafeNetworkError
  );
});
