import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  INERT_XSS_CANARY_REGEX,
  classifyReflectionContext,
  xssPostureScanner,
  type ScannerExecutionContext,
  type ValidatedHttpResponse,
} from './index.ts';

function makeResponse(overrides: Partial<ValidatedHttpResponse> = {}): ValidatedHttpResponse {
  return {
    url: 'https://app.example.com/search',
    statusCode: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'content-security-policy': "default-src 'self'; object-src 'none'; base-uri 'self'",
    },
    setCookieHeaders: [],
    body: '<!doctype html><html><body><h1>Search</h1></body></html>',
    contentType: 'text/html; charset=utf-8',
    fetchedAt: '2026-12-03T00:00:00.000Z',
    ...overrides,
  };
}

function makeContext(
  overrides: Partial<ScannerExecutionContext> & {
    moduleSettings?: Record<string, unknown>;
    targetUrl?: string;
  } = {}
): ScannerExecutionContext {
  const url = overrides.targetUrl ?? overrides.primaryResponse?.url ?? 'https://app.example.com/search';
  const parsedUrl = new URL(url);
  const primaryResponse = overrides.primaryResponse ?? makeResponse({ url });
  return {
    target: {
      url,
      parsedUrl,
      hostname: parsedUrl.hostname,
      protocol: parsedUrl.protocol === 'https:' ? 'https:' : 'http:',
      allowedDomains: [parsedUrl.hostname],
      authorizationConfirmed: true,
      isSandbox: false,
    },
    primaryResponse,
    responses: overrides.responses ?? [primaryResponse],
    redirectResponses: [],
    discoveredEndpoints: [{ url, method: 'GET', source: 'target' }],
    crawl: null,
    clientSourceEvidence: overrides.clientSourceEvidence ?? null,
    xssCanarySnapshot: overrides.xssCanarySnapshot ?? null,
    activeScannerIds: overrides.activeScannerIds ?? ['security_headers', 'xss_posture'],
    config: {
      profile: 'passive',
      passiveMode: true,
      readOnly: true,
      safeTestMode: true,
      maxDepth: 1,
      maxRequests: 5,
      requestTimeoutMs: 9000,
      moduleSettings: overrides.moduleSettings ?? {},
    },
    signal: overrides.signal ?? new AbortController().signal,
    log: () => undefined,
  };
}

describe('xss_posture scanner (Stage 7F)', () => {
  it('declares hybrid safe metadata, verified completeness, and inert canary regex', () => {
    assert.equal(xssPostureScanner.id, 'xss_posture');
    assert.equal(xssPostureScanner.executionMode, 'hybrid');
    assert.equal(xssPostureScanner.passiveOnly, false);
    assert.equal(xssPostureScanner.completeness, 'verified');
    assert.equal(typeof xssPostureScanner.execute, 'function');
    assert.equal(INERT_XSS_CANARY_REGEX.test('sovaeyexss1a2b3c4d'), true);
    assert.equal(INERT_XSS_CANARY_REGEX.test('<script>alert(1)</script>'), false);
    assert.equal(INERT_XSS_CANARY_REGEX.test('abc"onmouseover=1'), false);
  });

  it('accurately classifies reflection output contexts', () => {
    const marker = 'sovaeyexss998877';

    const htmlBody = `<p>Showing results for ${marker}</p>`;
    assert.equal(
      classifyReflectionContext(htmlBody, htmlBody.indexOf(marker), 'text/html'),
      'html_text'
    );

    const quotedAttr = `<input type="text" value="${marker}" />`;
    assert.equal(
      classifyReflectionContext(quotedAttr, quotedAttr.indexOf(marker), 'text/html'),
      'html_attribute_quoted'
    );

    const unquotedAttr = `<div data-q=${marker} class="box"></div>`;
    assert.equal(
      classifyReflectionContext(unquotedAttr, unquotedAttr.indexOf(marker), 'text/html'),
      'html_attribute_unquoted'
    );

    const eventHandler = `<button onclick="track('${marker}')">Go</button>`;
    assert.equal(
      classifyReflectionContext(eventHandler, eventHandler.indexOf(marker), 'text/html'),
      'html_event_handler'
    );

    const urlAttr = `<a href="${marker}">Link</a>`;
    assert.equal(
      classifyReflectionContext(urlAttr, urlAttr.indexOf(marker), 'text/html'),
      'url_attribute'
    );

    const jsString = `<script>const q = "${marker}";</script>`;
    assert.equal(
      classifyReflectionContext(jsString, jsString.indexOf(marker), 'text/html'),
      'javascript_string'
    );

    const jsCode = `<script>window.currentFilter = ${marker};</script>`;
    assert.equal(
      classifyReflectionContext(jsCode, jsCode.indexOf(marker), 'text/html'),
      'javascript_code'
    );

    const jsonResp = `{"query":"${marker}"}`;
    assert.equal(
      classifyReflectionContext(jsonResp, jsonResp.indexOf(marker), 'application/json'),
      'json_or_plain_text'
    );
  });

  it('emits XSS-001 when unencoded HTML metacharacters from query input are reflected raw', async () => {
    const url = 'https://app.example.com/search?q=<b>promo</b>';
    const result = await xssPostureScanner.execute(
      makeContext({
        targetUrl: url,
        primaryResponse: makeResponse({
          url,
          body: '<html><body><p>Results for <b>promo</b></p></body></html>',
        }),
      })
    );

    const xss001 = result.findings.find((f) => f.id === 'XSS-001');
    assert.ok(xss001, 'Expected XSS-001 for unencoded HTML metacharacters reflected raw');
    assert.equal(xss001.severity, 'High');
    assert.equal(xss001.result_status, 'fail');
  });

  it('does NOT emit XSS-001 or XSS-002 when reflected HTML metacharacters are properly HTML-encoded', async () => {
    const url = 'https://app.example.com/search?q=<b>promo</b>';
    const result = await xssPostureScanner.execute(
      makeContext({
        targetUrl: url,
        primaryResponse: makeResponse({
          url,
          body: '<html><body><p>Results for &lt;b&gt;promo&lt;/b&gt;</p></body></html>',
        }),
      })
    );

    assert.equal(result.findings.find((f) => f.id === 'XSS-001'), undefined);
    assert.equal(result.findings.find((f) => f.id === 'XSS-002'), undefined);
  });

  it('emits XSS-002 (never XSS-001) for inert alphanumeric canary reflection and rejects unsafe markers', async () => {
    const marker = 'sovaeyexss11223344';
    const result = await xssPostureScanner.execute(
      makeContext({
        xssCanarySnapshot: {
          probed: true,
          fetchedAt: '2026-12-03T00:00:00.000Z',
          probes: [
            {
              url: `https://app.example.com/search?q=${marker}`,
              parameterName: 'q',
              marker,
              statusCode: 200,
              contentType: 'text/html; charset=utf-8',
              reflected: true,
              responseBody: `<html><body><script>const q = "${marker}";</script></body></html>`,
            },
            {
              // Unsafe marker must be ignored by INERT_XSS_CANARY_REGEX
              url: 'https://app.example.com/search?bad=<script>',
              parameterName: 'bad',
              marker: '<script>alert(1)</script>',
              statusCode: 200,
              contentType: 'text/html',
              reflected: true,
              responseBody: '<html><body><script>alert(1)</script></body></html>',
            },
          ],
        },
      })
    );

    assert.equal(result.findings.find((f) => f.id === 'XSS-001'), undefined, 'Inert alphanumeric canary must never emit XSS-001');
    const xss002 = result.findings.find((f) => f.id === 'XSS-002');
    assert.ok(xss002, 'Expected XSS-002 for inert canary reflection in JS string context');
    assert.equal(xss002.result_status, 'warning');
    assert.match(xss002.summary, /does NOT prove executable XSS/i);
  });

  it('detects XSS-003 DOM sinks with source-to-sink correlation while avoiding DOMPurify and comment false positives', async () => {
    const vulnerableSource = `
      function showBanner() {
        const q = new URLSearchParams(window.location.search).get('q');
        document.getElementById('out').innerHTML = q;
      }
      // document.write('commented out sink should be ignored')
      function safeRender(html) {
        document.getElementById('safe').innerHTML = DOMPurify.sanitize(html);
      }
    `;

    const result = await xssPostureScanner.execute(
      makeContext({
        clientSourceEvidence: {
          source: 'uploaded',
          filename: 'search-banner.js',
          content: vulnerableSource,
        },
      })
    );

    const xss003 = result.findings.find((f) => f.id === 'XSS-003');
    assert.ok(xss003, 'Expected XSS-003 for unsanitized innerHTML sink with URLSearchParams source');
    assert.equal(xss003.severity, 'High');
    assert.equal(xss003.confidence, 'Medium');
    const sinks = (xss003.evidence?.sinks as Array<{ sink: string }>) ?? [];
    assert.equal(sinks.length, 1, 'Commented document.write and DOMPurify-sanitized innerHTML must be excluded');
    assert.match(sinks[0].sink, /innerHTML/i);

    // Purely sanitized source must produce zero XSS-003 findings
    const safeOnly = await xssPostureScanner.execute(
      makeContext({
        clientSourceEvidence: {
          source: 'uploaded',
          filename: 'safe.js',
          content: `
            // el.innerHTML = location.hash;
            el.innerHTML = DOMPurify.sanitize(userHtml);
          `,
        },
      })
    );
    assert.equal(safeOnly.findings.find((f) => f.id === 'XSS-003'), undefined);
  });

  it('detects XSS-004 stored-content and unescaped template indicators passively', async () => {
    const result = await xssPostureScanner.execute(
      makeContext({
        clientSourceEvidence: {
          source: 'uploaded',
          filename: 'profile.hbs',
          content: '<section class="bio">{{{userBio}}}</section>',
          storedContentSamples: ['<div class="comment"><img src=x onerror="track()"></div>'],
        },
      })
    );

    const xss004 = result.findings.find((f) => f.id === 'XSS-004');
    assert.ok(xss004, 'Expected XSS-004 for unescaped template expression and stored raw HTML event handler');
    assert.equal(xss004.severity, 'Medium');
    assert.equal(xss004.result_status, 'warning');
  });

  it('emits fallback XSS-005 ONLY when security_headers is inactive and suppresses it when security_headers is active', async () => {
    const noCspResponse = makeResponse({
      headers: { 'content-type': 'text/html; charset=utf-8' },
    });

    const withSecurityHeaders = await xssPostureScanner.execute(
      makeContext({
        primaryResponse: noCspResponse,
        activeScannerIds: ['security_headers', 'xss_posture'],
      })
    );
    assert.equal(
      withSecurityHeaders.findings.find((f) => f.id === 'XSS-005'),
      undefined,
      'XSS-005 must NOT duplicate security_headers when security_headers is active'
    );

    const standalone = await xssPostureScanner.execute(
      makeContext({
        primaryResponse: noCspResponse,
        activeScannerIds: ['xss_posture'],
      })
    );
    const xss005 = standalone.findings.find((f) => f.id === 'XSS-005');
    assert.ok(xss005, 'Expected standalone fallback XSS-005 when security_headers is inactive');
    assert.equal(xss005.severity, 'Medium');
    assert.equal(xss005.result_status, 'warning');
  });

  it('emits honest XSS-006 insufficient_evidence when no reflection, sinks, stored indicators, or standalone CSP gap exist', async () => {
    const result = await xssPostureScanner.execute(makeContext());
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].id, 'XSS-006');
    assert.equal(result.findings[0].result_status, 'insufficient_evidence');
    assert.equal(result.findings[0].severity, 'Informational');
  });

  it('redacts secrets in excerpts, enforces determinism, respects config toggles, and supports abort cancellation', async () => {
    const secretSource = `
      const token = "Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.signature";
      const key = "api_key=sk_live${''}_9876543210SECRET";
      document.getElementById('app').innerHTML = location.search + token;
    `;
    const ctx = makeContext({
      clientSourceEvidence: {
        source: 'uploaded',
        filename: 'app.js',
        content: secretSource,
      },
    });
    const r1 = await xssPostureScanner.execute(ctx);
    const r2 = await xssPostureScanner.execute(ctx);
    assert.deepEqual(r1.findings, r2.findings);

    const serialized = JSON.stringify(r1.findings);
    assert.ok(!serialized.includes('eyJhbGciOiJIUzI1NiJ9'), 'Bearer JWT must be redacted');
    assert.ok(!serialized.includes(["sk_live", "_9876543210SECRET"].join('')), 'API key must be redacted');

    const disabledSinks = await xssPostureScanner.execute(
      makeContext({
        clientSourceEvidence: {
          source: 'uploaded',
          filename: 'app.js',
          content: secretSource,
        },
        moduleSettings: { inspectDomSinks: false, inspectStoredContentIndicators: false },
      })
    );
    assert.equal(disabledSinks.findings.find((f) => f.id === 'XSS-003'), undefined);
    assert.ok(disabledSinks.findings.some((f) => f.id === 'XSS-006'));

    const ac = new AbortController();
    ac.abort();
    const aborted = await xssPostureScanner.execute(makeContext({ signal: ac.signal }));
    assert.equal(aborted.findings.length, 0);
  });
});
