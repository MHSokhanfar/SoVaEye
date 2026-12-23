import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
  ValidatedHttpResponse,
  ValidatedRedirectHop,
} from '../types.ts';

const SAFE_REFERRER_POLICIES = new Set([
  'no-referrer',
  'same-origin',
  'strict-origin',
  'strict-origin-when-cross-origin',
]);

const WEAK_REFERRER_POLICIES = new Set([
  'unsafe-url',
  'no-referrer-when-downgrade',
  'origin',
  'origin-when-cross-origin',
]);

const VALID_COOP_VALUES = new Set([
  'same-origin',
  'same-origin-allow-popups',
  'unsafe-none',
]);

const VALID_CORP_VALUES = new Set(['same-origin', 'same-site', 'cross-origin']);

const VALID_COEP_VALUES = new Set(['require-corp', 'credentialless', 'unsafe-none']);

const SENSITIVE_URL_PATTERN =
  /\/(login|signin|sign-in|auth|oauth|sso|token|session|account|profile|admin|settings|billing|checkout|password|reset)\b/i;

const PRIVACY_CRITICAL_PERMISSIONS = [
  'camera',
  'microphone',
  'geolocation',
  'payment',
  'usb',
  'serial',
  'bluetooth',
  'hid',
  'display-capture',
];

function getHeaderOccurrences(
  headers: Readonly<Record<string, string>>,
  headerValues: Readonly<Record<string, readonly string[]>> | undefined,
  name: string
): string[] {
  const lower = name.toLowerCase();
  const rawList = headerValues?.[lower];
  if (Array.isArray(rawList) && rawList.length > 0) {
    return rawList.map((v) => String(v).trim()).filter(Boolean);
  }
  const single = headers[lower];
  return single && single.trim() ? [single.trim()] : [];
}

function parseHstsDirectives(raw: string): {
  maxAge: number | null;
  malformedMaxAge: boolean;
  includeSubDomains: boolean;
  preload: boolean;
} {
  let maxAge: number | null = null;
  let malformedMaxAge = false;
  let includeSubDomains = false;
  let preload = false;

  for (const part of raw.split(';')) {
    const token = part.trim();
    if (!token) continue;
    const eqIdx = token.indexOf('=');
    const key = (eqIdx === -1 ? token : token.slice(0, eqIdx)).trim().toLowerCase();
    const val = eqIdx === -1 ? '' : token.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '');

    if (key === 'max-age') {
      if (!/^\d+$/.test(val)) {
        malformedMaxAge = true;
      } else {
        const parsed = Number(val);
        if (Number.isSafeInteger(parsed)) {
          maxAge = parsed;
        } else {
          malformedMaxAge = true;
        }
      }
    } else if (key === 'includesubdomains') {
      includeSubDomains = true;
    } else if (key === 'preload') {
      preload = true;
    }
  }

  return { maxAge, malformedMaxAge, includeSubDomains, preload };
}

function parseCspDirectives(raw: string): {
  directives: Map<string, string[]>;
  malformedDirectives: string[];
} {
  const directives = new Map<string, string[]>();
  const malformedDirectives: string[] = [];

  for (const segment of raw.split(';')) {
    const trimmed = segment.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    const name = parts[0]?.toLowerCase() ?? '';
    if (!/^[a-z0-9-]+$/.test(name)) {
      malformedDirectives.push(trimmed.slice(0, 60));
      continue;
    }
    const existing = directives.get(name);
    const values = parts.slice(1);
    if (existing) {
      // Duplicate directive within same policy (RFC/W3C says first wins, subsequent ignored)
      malformedDirectives.push(`duplicate:${name}`);
    } else {
      directives.set(name, values);
    }
  }

  return { directives, malformedDirectives };
}

function isSensitiveResponse(response: ValidatedHttpResponse): boolean {
  const url = response.url || '';
  if (SENSITIVE_URL_PATTERN.test(url)) return true;
  if (Array.isArray(response.setCookieHeaders) && response.setCookieHeaders.length > 0) {
    return true;
  }
  const headers = response.headers || {};
  if (headers['authorization'] || headers['www-authenticate']) return true;
  const body = (response.body || '').slice(0, 40_000);
  if (/type\s*=\s*['"]password['"]/i.test(body)) return true;
  return false;
}

function isCacheControlRestrictive(cacheControl: string): boolean {
  const lower = cacheControl.toLowerCase();
  const tokens = lower.split(',').map((t) => t.trim());
  const hasNoStore = tokens.includes('no-store');
  if (!hasNoStore) return false;
  if (tokens.includes('public')) return false;
  return true;
}

const PASSIVE_SCOPE_LIMITATION =
  'Evaluated passively against observed HTTP response headers in this snapshot; additional endpoints or CDN routes outside sampled responses may differ.';

export const securityHeadersScanner: ScannerPlugin = {
  id: 'security_headers',
  name: 'HTTP Security Headers',
  category: 'HTTP Security Headers',
  version: '1.0.0',
  description:
    'Comprehensively evaluates HSTS, enforced vs Report-Only CSP, X-Content-Type-Options, clickjacking headers, Referrer-Policy, Permissions-Policy, COOP/CORP/COEP, sensitive-response Cache-Control, legacy headers, duplicate conflicts, and redirect hops across validated responses.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  completeness: 'verified',
  configurationSchema: {
    minHstsMaxAgeSeconds: {
      type: 'number',
      label: 'Minimum HSTS max-age (Seconds)',
      description: 'Minimum Strict-Transport-Security max-age before flagging short HSTS duration.',
      default: 15768000,
      min: 86400,
      max: 63072000,
    },
    requireHstsIncludeSubDomains: {
      type: 'boolean',
      label: 'Require HSTS includeSubDomains',
      description: 'Flag HSTS policies that omit the includeSubDomains directive.',
      default: false,
    },
    auditOptionalIsolationHeaders: {
      type: 'boolean',
      label: 'Report Missing Optional Hardening Headers',
      description:
        'Emit informational findings when Permissions-Policy or COOP/CORP/COEP isolation headers are absent (malformed or weak values are always checked when present).',
      default: false,
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const minHstsMaxAge =
      typeof settings.minHstsMaxAgeSeconds === 'number' &&
      Number.isFinite(settings.minHstsMaxAgeSeconds)
        ? Math.max(86400, Math.min(63072000, Math.floor(settings.minHstsMaxAgeSeconds)))
        : 15768000;
    const requireIncludeSubDomains = settings.requireHstsIncludeSubDomains === true;
    const auditOptionalMissing = settings.auditOptionalIsolationHeaders === true;

    // Delegate CORS wildcard+credentials exclusively to cors_security when active
    const corsScannerActive = Array.isArray(context.activeScannerIds)
      ? context.activeScannerIds.includes('cors_security')
      : false;

    const responses: readonly ValidatedHttpResponse[] =
      context.responses && context.responses.length > 0
        ? context.responses
        : [context.primaryResponse];

    const redirectHops: readonly ValidatedRedirectHop[] =
      context.redirectResponses ?? context.primaryResponse.redirectResponses ?? [];

    const findings: ScannerFindingDraft[] = [];
    const evaluatedUrls: string[] = [];
    let reportOnlyObserved = false;

    // 1. Evaluate intermediate redirect hops separately from final responses
    for (const hop of redirectHops) {
      if (context.signal.aborted) break;
      const hopUrl = hop.url || context.target.url;
      let hopProtocol: string = context.target.protocol;
      try {
        hopProtocol = new URL(hopUrl).protocol;
      } catch {
        // Ignore unparseable redirect URL
      }

      if (hopProtocol === 'https:') {
        const hstsVals = getHeaderOccurrences(hop.headers, hop.headerValues, 'strict-transport-security');
        if (hstsVals.length === 0) {
          findings.push({
            id: 'HDR-021',
            title: 'Missing Strict-Transport-Security on HTTPS Redirect Hop',
            category: 'HTTP Security Headers',
            severity: 'Low',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: hopUrl,
            result_status: 'warning',
            summary: `Intermediate HTTPS ${hop.statusCode} redirect response did not emit Strict-Transport-Security.`,
            evidence: {
              redirect_status: hop.statusCode,
              location: hop.location,
              'strict-transport-security': null,
            },
            evidence_references: [hopUrl, `redirect[${hop.statusCode}].headers.strict-transport-security`],
            limitations:
              'Evaluated on intermediate redirect hop headers only; final response headers are reported separately.',
            business_impact:
              'HTTPS redirects without HSTS fail to prime browser HSTS caches on initial entry paths.',
            remediation:
              'Include Strict-Transport-Security on all HTTPS responses including 3xx redirect responses.',
            references: ['https://www.rfc-editor.org/rfc/rfc6797#section-7.2'],
            cvss_score: 2.6,
          });
        }
      }

      if (hop.location && /^http:\/\//i.test(hop.location.trim())) {
        findings.push({
          id: 'HDR-022',
          title: 'Redirect Response Targets Plaintext HTTP Location',
          category: 'HTTP Security Headers',
          severity: 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: hopUrl,
          result_status: 'fail',
          summary: `HTTP ${hop.statusCode} redirect points to an unencrypted http:// Location header.`,
          evidence: {
            redirect_status: hop.statusCode,
            location: hop.location.slice(0, 200),
          },
          evidence_references: [hopUrl, `redirect[${hop.statusCode}].headers.location`],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact:
            'Redirects to plaintext HTTP expose requests or cookies sent along the redirect chain to interception.',
          remediation: 'Update redirect targets to use https:// exclusively.',
          references: ['https://owasp.org/www-project-secure-headers/'],
          cvss_score: 4.8,
        });
      }
    }

    // 2. Evaluate all collected HTTP responses
    for (const response of responses) {
      if (context.signal.aborted) break;
      const targetUrl = response.url || context.target.url;
      evaluatedUrls.push(targetUrl);

      const headersObj = response.headers || {};
      const headerValues = response.headerValues;
      let respProtocol: string = context.target.protocol;
      try {
        respProtocol = new URL(targetUrl).protocol;
      } catch {
        // Keep context.target.protocol fallback
      }

      // Check conflicting duplicate emissions for single-value security headers
      const singleValueSecurityHeaders = [
        'strict-transport-security',
        'x-content-type-options',
        'x-frame-options',
        'referrer-policy',
        'cross-origin-opener-policy',
        'cross-origin-resource-policy',
        'cross-origin-embedder-policy',
      ];
      const conflictingHeaders: Array<{ header: string; values: string[] }> = [];
      for (const hdrName of singleValueSecurityHeaders) {
        const occ = getHeaderOccurrences(headersObj, headerValues, hdrName);
        if (occ.length > 1) {
          const uniqueNorm = new Set(occ.map((v) => v.toLowerCase()));
          if (uniqueNorm.size > 1) {
            conflictingHeaders.push({ header: hdrName, values: occ });
          }
        }
      }
      if (conflictingHeaders.length > 0) {
        findings.push({
          id: 'HDR-017',
          title: 'Conflicting Duplicate Security Header Values Detected',
          category: 'HTTP Security Headers',
          severity: 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary: `Response emitted conflicting duplicate values for security header(s): ${conflictingHeaders
            .map((c) => c.header)
            .join(', ')}.`,
          evidence: { conflicting_headers: conflictingHeaders },
          evidence_references: conflictingHeaders.map((c) => `response.headers.${c.header}`),
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact:
            'Browsers and proxies handle duplicate conflicting headers inconsistently, undermining security policy enforcement.',
          remediation:
            'Ensure reverse proxies, CDNs, and application servers emit one authoritative value per security header.',
          references: ['https://owasp.org/www-project-secure-headers/'],
          cvss_score: 4.3,
          cwe_ids: ['CWE-436'],
        });
      }

      // 2a. Content-Security-Policy (enforced) vs Content-Security-Policy-Report-Only
      const cspOccurrences = getHeaderOccurrences(headersObj, headerValues, 'content-security-policy');
      const csp = cspOccurrences[0] || headersObj['content-security-policy'] || '';
      const cspReportOnlyOccurrences = getHeaderOccurrences(
        headersObj,
        headerValues,
        'content-security-policy-report-only'
      );
      const cspReportOnly =
        cspReportOnlyOccurrences[0] || headersObj['content-security-policy-report-only'] || '';
      if (cspReportOnly) {
        reportOnlyObserved = true;
      }

      if (!csp) {
        findings.push({
          id: 'HDR-001',
          title: 'Missing Content-Security-Policy (CSP) Header',
          category: 'HTTP Security Headers',
          severity: 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary: cspReportOnly
            ? 'Response lacks an enforced Content-Security-Policy header (only Content-Security-Policy-Report-Only is present, which does not block attacks).'
            : 'The HTTP response does not include an enforced Content-Security-Policy header.',
          evidence: {
            observed_headers: Object.keys(headersObj).sort(),
            report_only_present: Boolean(cspReportOnly),
          },
          evidence_references: [
            targetUrl,
            cspReportOnly
              ? 'response.headers.content-security-policy-report-only'
              : 'response.headers',
          ],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact:
            'Without enforced CSP, browsers lack defense-in-depth restrictions on script execution and framing.',
          remediation:
            "Configure an enforced nonce-based Content-Security-Policy restricting default-src to 'self' and frame-ancestors 'none'.",
          references: ['https://owasp.org/www-project-secure-headers/#content-security-policy'],
          cvss_score: 5.3,
          cwe_ids: ['CWE-693'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      } else {
        const parsedCsp = parseCspDirectives(csp);
        const scriptSrc = parsedCsp.directives.get('script-src') ?? [];
        const defaultSrc = parsedCsp.directives.get('default-src') ?? [];
        const styleSrc = parsedCsp.directives.get('style-src') ?? [];
        const objectSrc = parsedCsp.directives.get('object-src') ?? [];

        const hasUnsafeInline =
          csp.toLowerCase().includes("'unsafe-inline'") ||
          scriptSrc.includes("'unsafe-inline'") ||
          styleSrc.includes("'unsafe-inline'");
        const hasUnsafeEval =
          csp.toLowerCase().includes("'unsafe-eval'") || scriptSrc.includes("'unsafe-eval'");
        const hasWildcardScript =
          scriptSrc.includes('*') ||
          (scriptSrc.length === 0 && defaultSrc.includes('*')) ||
          scriptSrc.some((t) => /^(data:|blob:)$/i.test(t));
        const hasWildcardObject = objectSrc.includes('*');

        if (hasUnsafeInline || hasUnsafeEval || hasWildcardScript || hasWildcardObject) {
          findings.push({
            id: 'HDR-002',
            title: 'Permissive Content-Security-Policy Directives Detected',
            category: 'HTTP Security Headers',
            severity: hasWildcardScript || hasUnsafeEval ? 'Medium' : 'Low',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: hasWildcardScript || hasUnsafeEval ? 'fail' : 'warning',
            summary:
              'Enforced CSP allows unsafe or overly broad directives (such as unsafe-inline, unsafe-eval, wildcard *, or data:/blob: script sources).',
            evidence: {
              'content-security-policy': csp.slice(0, 300),
              has_unsafe_inline: hasUnsafeInline,
              has_unsafe_eval: hasUnsafeEval,
              has_wildcard_script_source: hasWildcardScript,
            },
            evidence_references: [targetUrl, 'response.headers.content-security-policy'],
            limitations: PASSIVE_SCOPE_LIMITATION,
            business_impact: 'Reduces CSP script-execution protections against XSS.',
            remediation:
              "Replace 'unsafe-inline', 'unsafe-eval', and wildcards with strict cryptographic nonces or hashes.",
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
            ],
            cvss_score: hasWildcardScript || hasUnsafeEval ? 4.3 : 3.7,
            cwe_ids: ['CWE-693'],
          });
        }

        const multipleCspPolicies = cspOccurrences.length > 1;
        if (parsedCsp.directives.size === 0 || parsedCsp.malformedDirectives.length > 0 || multipleCspPolicies) {
          findings.push({
            id: 'HDR-012',
            title: 'Malformed or Duplicate Content-Security-Policy Directives',
            category: 'HTTP Security Headers',
            severity: 'Low',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: 'warning',
            summary:
              parsedCsp.directives.size === 0
                ? 'Content-Security-Policy header is empty or contains no parseable directives.'
                : 'Content-Security-Policy contains duplicate or malformed directive syntax.',
            evidence: {
              policy_count: cspOccurrences.length,
              malformed_directives: parsedCsp.malformedDirectives,
              policy_excerpt: csp.slice(0, 200),
            },
            evidence_references: [targetUrl, 'response.headers.content-security-policy'],
            limitations: PASSIVE_SCOPE_LIMITATION,
            business_impact:
              'Browsers ignore invalid or duplicated directives, which can silently weaken intended CSP rules.',
            remediation:
              'Consolidate CSP into a single valid header without duplicate directive names.',
            references: ['https://www.w3.org/TR/CSP3/'],
            cvss_score: 2.6,
          });
        }
      }

      if (cspReportOnly) {
        const parsedRo = parseCspDirectives(cspReportOnly);
        const hasReportingTarget =
          parsedRo.directives.has('report-uri') || parsedRo.directives.has('report-to');
        if (parsedRo.directives.size === 0 || parsedRo.malformedDirectives.length > 0 || !hasReportingTarget) {
          findings.push({
            id: 'HDR-013',
            title: 'Misconfigured Content-Security-Policy-Report-Only Header',
            category: 'HTTP Security Headers',
            severity: 'Informational',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: 'warning',
            summary: !hasReportingTarget
              ? 'Content-Security-Policy-Report-Only omits both report-to and report-uri directives, so violation reports have no destination.'
              : 'Content-Security-Policy-Report-Only contains malformed or duplicate directives.',
            evidence: {
              'content-security-policy-report-only': cspReportOnly.slice(0, 250),
              has_reporting_target: hasReportingTarget,
              malformed_directives: parsedRo.malformedDirectives,
            },
            evidence_references: [targetUrl, 'response.headers.content-security-policy-report-only'],
            limitations: PASSIVE_SCOPE_LIMITATION,
            business_impact:
              'A misconfigured Report-Only CSP fails to collect violation telemetry prior to enforcement.',
            remediation:
              'Specify a valid report-to or report-uri endpoint and verify directive syntax before promoting to enforced CSP.',
            references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy-Report-Only'],
            cvss_score: 0.0,
          });
        }
      }

      // 2b. Strict-Transport-Security (HTTPS responses only)
      const hsts = headersObj['strict-transport-security'];
      if (respProtocol === 'https:') {
        if (!hsts) {
          findings.push({
            id: 'HDR-003',
            title: 'Missing Strict-Transport-Security (HSTS) Header',
            category: 'HTTP Security Headers',
            severity: 'Medium',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: 'fail',
            summary: 'HTTPS response does not include Strict-Transport-Security.',
            evidence: { 'strict-transport-security': null },
            evidence_references: [targetUrl, 'response.headers.strict-transport-security'],
            limitations: PASSIVE_SCOPE_LIMITATION,
            business_impact: 'Initial connections may occur over unencrypted HTTP before redirect.',
            remediation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains.',
            references: ['https://owasp.org/www-project-secure-headers/#http-strict-transport-security'],
            cvss_score: 4.8,
            cwe_ids: ['CWE-319'],
          });
        } else {
          const parsedHsts = parseHstsDirectives(hsts);
          if (parsedHsts.malformedMaxAge || parsedHsts.maxAge === null || parsedHsts.maxAge === 0) {
            findings.push({
              id: 'HDR-010',
              title: 'Invalid or Disabled Strict-Transport-Security (HSTS) Policy',
              category: 'HTTP Security Headers',
              severity: 'Medium',
              status: 'Confirmed',
              confidence: 'High',
              affected_url: targetUrl,
              result_status: 'fail',
              summary:
                parsedHsts.maxAge === 0
                  ? 'Strict-Transport-Security sets max-age=0, which instructs browsers to clear HSTS pinning immediately.'
                  : 'Strict-Transport-Security omits a valid integer max-age directive.',
              evidence: {
                'strict-transport-security': hsts,
                parsed_max_age: parsedHsts.maxAge,
                malformed_max_age: parsedHsts.malformedMaxAge,
              },
              evidence_references: [targetUrl, 'response.headers.strict-transport-security'],
              limitations: PASSIVE_SCOPE_LIMITATION,
              business_impact:
                'An invalid or zero-duration HSTS header provides no protection against SSL stripping attacks.',
              remediation:
                'Set Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS endpoints.',
              references: ['https://www.rfc-editor.org/rfc/rfc6797'],
              cvss_score: 4.8,
              cwe_ids: ['CWE-319'],
            });
          } else if (
            parsedHsts.maxAge < minHstsMaxAge ||
            (requireIncludeSubDomains && !parsedHsts.includeSubDomains)
          ) {
            findings.push({
              id: 'HDR-011',
              title: 'Weak Strict-Transport-Security (HSTS) Configuration',
              category: 'HTTP Security Headers',
              severity: 'Low',
              status: 'Confirmed',
              confidence: 'High',
              affected_url: targetUrl,
              result_status: 'warning',
              summary:
                parsedHsts.maxAge < minHstsMaxAge
                  ? `HSTS max-age=${parsedHsts.maxAge}s is shorter than the recommended baseline (${minHstsMaxAge}s).`
                  : 'HSTS header omits the includeSubDomains directive required by policy.',
              evidence: {
                'strict-transport-security': hsts,
                max_age_seconds: parsedHsts.maxAge,
                required_min_max_age_seconds: minHstsMaxAge,
                include_subdomains: parsedHsts.includeSubDomains,
              },
              evidence_references: [targetUrl, 'response.headers.strict-transport-security'],
              limitations: PASSIVE_SCOPE_LIMITATION,
              business_impact:
                'Short HSTS lifetimes or omitted subdomain coverage leave windows where downgrade attacks can succeed.',
              remediation:
                'Increase max-age to at least 31536000 (1 year) and add includeSubDomains once all subdomains support HTTPS.',
              references: ['https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html'],
              cvss_score: 3.1,
            });
          }
        }
      }

      // 2c. X-Content-Type-Options
      const xctoOccurrences = getHeaderOccurrences(headersObj, headerValues, 'x-content-type-options');
      const xcto = headersObj['x-content-type-options'] || '';
      const validXcto =
        xctoOccurrences.length > 0
          ? xctoOccurrences.every((v) => v.toLowerCase() === 'nosniff')
          : xcto.trim().toLowerCase() === 'nosniff';
      if (!xcto || !validXcto) {
        findings.push({
          id: 'HDR-004',
          title: 'Missing or Invalid X-Content-Type-Options Header',
          category: 'HTTP Security Headers',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: "X-Content-Type-Options is missing or not set to 'nosniff'.",
          evidence: { 'x-content-type-options': xcto || null },
          evidence_references: [targetUrl, 'response.headers.x-content-type-options'],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact: 'Browsers may MIME-sniff responses into unintended executable types.',
          remediation: 'Set X-Content-Type-Options: nosniff on all responses.',
          references: ['https://owasp.org/www-project-secure-headers/#x-content-type-options'],
          cvss_score: 3.1,
          cwe_ids: ['CWE-16'],
        });
      }

      // 2d. Clickjacking protection (X-Frame-Options & CSP frame-ancestors)
      const xfoRaw = (headersObj['x-frame-options'] || '').trim();
      const xfoUpper = xfoRaw.toUpperCase();
      const cspParsedForFraming = csp ? parseCspDirectives(csp) : null;
      const frameAncestors = cspParsedForFraming?.directives.get('frame-ancestors');
      const hasFrameAncestors = Boolean(frameAncestors && frameAncestors.length > 0);

      if (!xfoRaw && !hasFrameAncestors) {
        findings.push({
          id: 'HDR-005',
          title: 'Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)',
          category: 'HTTP Security Headers',
          severity: 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary: 'Neither X-Frame-Options nor CSP frame-ancestors was observed.',
          evidence: { 'x-frame-options': null, csp_has_frame_ancestors: false },
          evidence_references: [targetUrl, 'response.headers.x-frame-options', 'response.headers.content-security-policy'],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact: 'Pages may be embedded inside untrusted cross-origin frames.',
          remediation: "Add CSP frame-ancestors 'none' and X-Frame-Options: DENY.",
          references: [
            'https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html',
          ],
          cvss_score: 4.3,
          cwe_ids: ['CWE-1021'],
        });
      } else if (xfoRaw) {
        const isDeprecatedAllowFrom = xfoUpper.startsWith('ALLOW-FROM');
        const isInvalidToken =
          xfoUpper !== 'DENY' && xfoUpper !== 'SAMEORIGIN' && !isDeprecatedAllowFrom;
        const conflictsWithCsp =
          hasFrameAncestors &&
          frameAncestors?.includes("'none'") &&
          xfoUpper !== 'DENY';

        if (isDeprecatedAllowFrom || isInvalidToken || conflictsWithCsp) {
          findings.push({
            id: 'HDR-014',
            title: 'Malformed, Deprecated, or Conflicting X-Frame-Options Policy',
            category: 'HTTP Security Headers',
            severity: isInvalidToken ? 'Medium' : 'Low',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: isInvalidToken ? 'fail' : 'warning',
            summary: isDeprecatedAllowFrom
              ? 'X-Frame-Options uses deprecated ALLOW-FROM syntax ignored by modern browsers.'
              : conflictsWithCsp
                ? `X-Frame-Options (${xfoRaw}) conflicts with CSP frame-ancestors 'none'.`
                : `X-Frame-Options contains unrecognized value '${xfoRaw}'.`,
            evidence: {
              'x-frame-options': xfoRaw,
              csp_frame_ancestors: frameAncestors ?? null,
            },
            evidence_references: [targetUrl, 'response.headers.x-frame-options'],
            limitations: PASSIVE_SCOPE_LIMITATION,
            business_impact:
              'Invalid or conflicting framing directives can cause browsers to ignore X-Frame-Options clickjacking protections.',
            remediation:
              "Use X-Frame-Options: DENY (or SAMEORIGIN) alongside CSP frame-ancestors 'none' or 'self'.",
            references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options'],
            cvss_score: isInvalidToken ? 4.3 : 2.6,
            cwe_ids: ['CWE-1021'],
          });
        }
      }

      // 2e. CORS fallback only when cors_security scanner is NOT active (Section 5A)
      if (
        !corsScannerActive &&
        headersObj['access-control-allow-origin'] === '*' &&
        headersObj['access-control-allow-credentials'] === 'true'
      ) {
        findings.push({
          id: 'HDR-009',
          title: 'Overly Permissive CORS Policy with Credentials Enabled',
          category: 'HTTP Security Headers',
          severity: 'High',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary:
            'Access-Control-Allow-Origin is "*" with Access-Control-Allow-Credentials: true.',
          evidence: {
            'access-control-allow-origin': '*',
            'access-control-allow-credentials': 'true',
          },
          evidence_references: [
            targetUrl,
            'response.headers.access-control-allow-origin',
            'response.headers.access-control-allow-credentials',
          ],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact: 'Cross-origin credential policy is misconfigured.',
          remediation:
            'Use an explicit allowlist of trusted origins when credentials are enabled.',
          references: ['https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny'],
          cvss_score: 7.5,
          cwe_ids: ['CWE-942'],
        });
      }

      // 2f. Referrer-Policy (missing or weak/malformed)
      const referrerRaw = (headersObj['referrer-policy'] || '').trim();
      if (!referrerRaw) {
        findings.push({
          id: 'HDR-006',
          title: 'Missing Referrer-Policy Header',
          category: 'HTTP Security Headers',
          severity: 'Informational',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: 'Referrer-Policy header was not present.',
          evidence: { 'referrer-policy': null },
          evidence_references: [targetUrl, 'response.headers.referrer-policy'],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact: 'Browser defaults govern Referer header disclosure.',
          remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin.',
          references: ['https://owasp.org/www-project-secure-headers/'],
          cvss_score: 0.0,
        });
      } else {
        const policyTokens = referrerRaw
          .split(',')
          .map((t) => t.trim().toLowerCase())
          .filter(Boolean);
        const effectiveToken = policyTokens[policyTokens.length - 1] ?? '';
        const isWeak = WEAK_REFERRER_POLICIES.has(effectiveToken);
        const isRecognized = SAFE_REFERRER_POLICIES.has(effectiveToken) || isWeak;
        if (!isRecognized || isWeak) {
          findings.push({
            id: 'HDR-007',
            title: 'Weak or Invalid Referrer-Policy Configuration',
            category: 'HTTP Security Headers',
            severity: effectiveToken === 'unsafe-url' ? 'Low' : 'Informational',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: 'warning',
            summary: !isRecognized
              ? `Referrer-Policy contains unrecognized value '${referrerRaw}'.`
              : `Referrer-Policy resolves to '${effectiveToken}', which may leak URL paths or full URLs in cross-origin Referer headers.`,
            evidence: {
              'referrer-policy': referrerRaw,
              effective_policy: effectiveToken || null,
              recognized: isRecognized,
            },
            evidence_references: [targetUrl, 'response.headers.referrer-policy'],
            limitations: PASSIVE_SCOPE_LIMITATION,
            business_impact:
              'Permissive referrer policies can expose sensitive query parameters or route paths to third-party sites.',
            remediation:
              'Set Referrer-Policy: strict-origin-when-cross-origin (or no-referrer / same-origin).',
            references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy'],
            cvss_score: effectiveToken === 'unsafe-url' ? 3.1 : 0.0,
          });
        }
      }

      // 2g. Permissions-Policy (evaluated whenever present; missing gated by config)
      const permPolicy = (headersObj['permissions-policy'] || '').trim();
      if (permPolicy) {
        const lowerPerm = permPolicy.toLowerCase();
        const wildcardFeatures = PRIVACY_CRITICAL_PERMISSIONS.filter((feat) =>
          new RegExp(`\\b${feat}\\s*=\\s*\\*`, 'i').test(lowerPerm)
        );
        const malformedPerm = !permPolicy.includes('=');
        if (wildcardFeatures.length > 0 || malformedPerm) {
          findings.push({
            id: 'HDR-008',
            title: 'Permissive or Malformed Permissions-Policy Header',
            category: 'HTTP Security Headers',
            severity: 'Low',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: 'warning',
            summary: malformedPerm
              ? 'Permissions-Policy header does not follow valid feature=allowlist structured syntax.'
              : `Permissions-Policy enables wildcard (*) access for sensitive browser API(s): ${wildcardFeatures.join(', ')}.`,
            evidence: {
              'permissions-policy': permPolicy.slice(0, 250),
              wildcard_features: wildcardFeatures,
              malformed: malformedPerm,
            },
            evidence_references: [targetUrl, 'response.headers.permissions-policy'],
            limitations: PASSIVE_SCOPE_LIMITATION,
            business_impact:
              'Unrestricted wildcard feature policies allow embedded cross-origin iframes to request sensitive device APIs.',
            remediation:
              'Explicitly disable unused browser features (e.g. camera=(), microphone=(), geolocation=()).',
            references: ['https://w3c.github.io/webappsec-permissions-policy/'],
            cvss_score: 2.6,
          });
        }
      } else if (auditOptionalMissing) {
        findings.push({
          id: 'HDR-018',
          title: 'Missing Permissions-Policy Header',
          category: 'HTTP Security Headers',
          severity: 'Informational',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: 'Response does not specify a Permissions-Policy header restricting sensitive browser APIs.',
          evidence: { 'permissions-policy': null },
          evidence_references: [targetUrl, 'response.headers'],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact: 'Defense-in-depth restrictions on browser hardware/sensor APIs are not declared.',
          remediation:
            'Publish a Permissions-Policy restricting unused features such as camera=(), microphone=(), geolocation=().',
          references: ['https://owasp.org/www-project-secure-headers/#permissions-policy'],
          cvss_score: 0.0,
        });
      }

      // 2h. Cross-Origin Isolation Headers (COOP, CORP, COEP)
      const coop = (headersObj['cross-origin-opener-policy'] || '').trim().toLowerCase();
      const corp = (headersObj['cross-origin-resource-policy'] || '').trim().toLowerCase();
      const coep = (headersObj['cross-origin-embedder-policy'] || '').trim().toLowerCase();
      const isolationIssues: string[] = [];

      if (coop && !VALID_COOP_VALUES.has(coop)) {
        isolationIssues.push(`invalid Cross-Origin-Opener-Policy '${coop}'`);
      } else if (coop === 'unsafe-none' && (coep === 'require-corp' || coep === 'credentialless')) {
        isolationIssues.push(
          "Cross-Origin-Opener-Policy 'unsafe-none' breaks crossOriginIsolated context alongside strict COEP"
        );
      }
      if (corp && !VALID_CORP_VALUES.has(corp)) {
        isolationIssues.push(`invalid Cross-Origin-Resource-Policy '${corp}'`);
      }
      if (coep && !VALID_COEP_VALUES.has(coep)) {
        isolationIssues.push(`invalid Cross-Origin-Embedder-Policy '${coep}'`);
      }

      if (isolationIssues.length > 0) {
        findings.push({
          id: 'HDR-019',
          title: 'Invalid or Conflicting Cross-Origin Isolation Headers',
          category: 'HTTP Security Headers',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: `Cross-origin isolation header issue(s): ${isolationIssues.join('; ')}.`,
          evidence: {
            'cross-origin-opener-policy': coop || null,
            'cross-origin-resource-policy': corp || null,
            'cross-origin-embedder-policy': coep || null,
            issues: isolationIssues,
          },
          evidence_references: [
            targetUrl,
            'response.headers.cross-origin-opener-policy',
            'response.headers.cross-origin-resource-policy',
            'response.headers.cross-origin-embedder-policy',
          ],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact:
            'Invalid or inconsistent COOP/CORP/COEP values prevent full process isolation and Spectre mitigations.',
          remediation:
            'Configure valid directives such as Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-origin where compatible.',
          references: ['https://web.dev/articles/coop-coep'],
          cvss_score: 2.0,
        });
      } else if (auditOptionalMissing && (!coop || !corp || !coep)) {
        const missingIso = [
          !coop ? 'Cross-Origin-Opener-Policy' : null,
          !corp ? 'Cross-Origin-Resource-Policy' : null,
          !coep ? 'Cross-Origin-Embedder-Policy' : null,
        ].filter(Boolean);
        findings.push({
          id: 'HDR-020',
          title: 'Missing Cross-Origin Isolation Headers',
          category: 'HTTP Security Headers',
          severity: 'Informational',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: `Optional browser process-isolation header(s) absent: ${missingIso.join(', ')}.`,
          evidence: { missing_isolation_headers: missingIso },
          evidence_references: [targetUrl, 'response.headers'],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact:
            'Without COOP/CORP/COEP, cross-origin process isolation boundaries rely solely on legacy origin defaults.',
          remediation:
            'Consider deploying Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-origin where application embedding allows.',
          references: ['https://owasp.org/www-project-secure-headers/'],
          cvss_score: 0.0,
        });
      }

      // 2i. Cache-Control on Sensitive Responses ONLY
      if (isSensitiveResponse(response)) {
        const cacheControl = (headersObj['cache-control'] || '').trim();
        if (!cacheControl || !isCacheControlRestrictive(cacheControl)) {
          findings.push({
            id: 'HDR-015',
            title: 'Insufficient Cache-Control on Sensitive Response',
            category: 'HTTP Security Headers',
            severity: 'Medium',
            status: 'Potential Risk',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: 'warning',
            summary: cacheControl
              ? `Sensitive response sets Cache-Control '${cacheControl}' without non-public 'no-store'.`
              : 'Sensitive response omits Cache-Control: no-store.',
            evidence: {
              'cache-control': cacheControl || null,
              pragma: headersObj['pragma'] || null,
              sensitive_reason: SENSITIVE_URL_PATTERN.test(targetUrl)
                ? 'sensitive_endpoint_path'
                : 'auth_cookie_or_form_indicator',
            },
            evidence_references: [targetUrl, 'response.headers.cache-control'],
            limitations: PASSIVE_SCOPE_LIMITATION,
            business_impact:
              'Shared proxies or browser disk caches may retain sensitive account/authentication payloads across sessions.',
            remediation:
              'Set Cache-Control: no-store, private (and Pragma: no-cache if supporting legacy clients) on all sensitive and authenticated responses.',
            references: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses'],
            cvss_score: 4.3,
            cwe_ids: ['CWE-525'],
          });
        }
      }

      // 2j. Legacy / Deprecated Security Headers
      const legacyObserved: Record<string, string> = {};
      if (headersObj['public-key-pins']) {
        legacyObserved['public-key-pins'] = headersObj['public-key-pins'];
      }
      if (headersObj['public-key-pins-report-only']) {
        legacyObserved['public-key-pins-report-only'] = headersObj['public-key-pins-report-only'];
      }
      if (headersObj['x-webkit-csp']) {
        legacyObserved['x-webkit-csp'] = headersObj['x-webkit-csp'];
      }
      if (headersObj['x-content-security-policy']) {
        legacyObserved['x-content-security-policy'] = headersObj['x-content-security-policy'];
      }
      if (
        headersObj['x-xss-protection'] &&
        headersObj['x-xss-protection'].trim() !== '0'
      ) {
        legacyObserved['x-xss-protection'] = headersObj['x-xss-protection'];
      }

      if (Object.keys(legacyObserved).length > 0) {
        findings.push({
          id: 'HDR-016',
          title: 'Deprecated or Legacy Security Header(s) Observed',
          category: 'HTTP Security Headers',
          severity: legacyObserved['public-key-pins'] ? 'Low' : 'Informational',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: `Response emits deprecated or legacy security header(s): ${Object.keys(legacyObserved).join(', ')}.`,
          evidence: { legacy_headers: legacyObserved },
          evidence_references: Object.keys(legacyObserved).map((k) => `response.headers.${k}`),
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact:
            'Legacy headers such as non-zero X-XSS-Protection, X-WebKit-CSP, and HPKP are deprecated or removed in modern browsers and can introduce side-channel risks.',
          remediation:
            'Remove deprecated HPKP/X-WebKit-CSP headers, set X-XSS-Protection: 0 (or remove it), and rely on strict Content-Security-Policy.',
          references: ['https://owasp.org/www-project-secure-headers/#x-xss-protection'],
          cvss_score: legacyObserved['public-key-pins'] ? 2.6 : 0.0,
        });
      }
    }

    return {
      findings,
      metadata: {
        evaluated_urls: evaluatedUrls,
        redirect_hops_evaluated: redirectHops.length,
        report_only_csp_observed: reportOnlyObserved,
        active_cors_delegated: corsScannerActive,
      },
    };
  },
};
