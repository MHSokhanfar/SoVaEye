import type {
  DiscoveredEndpoint,
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
} from '../types.ts';
import { extractRawSetCookieHeaders, parseSetCookie } from './cookieParsing.ts';

const FORM_TAG_PATTERN = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
const INPUT_TAG_PATTERN = /<input\b([^>]*)>/gi;
const AUTH_LINK_PATTERN =
  /(?:href|action|['"])(\/?(?:login|signin|sign-in|auth|authenticate|oauth|token|session|account\/login|admin\/login)(?:[/?#][^'"\s<>]*)?)['"]/gi;

const CSRF_INDICATOR_PATTERN =
  /(csrf|xsrf|_token|authenticity_token|__requestverificationtoken|antiforgery|nonce)/i;

const PASSWORD_FIELD_PATTERN = /type\s*=\s*['"]?password['"]?/i;

function readHtmlAttribute(attrString: string, attrName: string): string | null {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const m = attrString.match(re);
  if (!m) return null;
  return (m[1] ?? m[2] ?? m[3] ?? '').trim();
}

export const authPostureScanner: ScannerPlugin = {
  id: 'auth_posture',
  name: 'Authentication & Session Posture',
  category: 'Authentication and Authorization',
  version: '1.0.0',
  description:
    'Passively inspects HTML authentication forms, anti-CSRF indicators, session cookie flags, exposed authentication endpoints, and auth response cache/header configuration without submitting credentials.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  configurationSchema: {
    flagMissingCsrf: {
      type: 'boolean',
      label: 'Check Anti-CSRF Indicators',
      description: 'Flag state-changing or authentication forms lacking observable CSRF token inputs.',
      default: true,
    },
    loginPathHints: {
      type: 'string_list',
      label: 'Additional Auth Path Hints',
      description: 'Extra URL path fragments treated as authentication endpoints during passive review.',
      default: [],
      maxItems: 10,
      maxLength: 64,
      placeholder: 'e.g. /sso, /portal/signin',
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const flagMissingCsrf = settings.flagMissingCsrf !== false;
    const extraHints = Array.isArray(settings.loginPathHints)
      ? settings.loginPathHints.map((h) => String(h).trim().toLowerCase()).filter(Boolean)
      : [];

    const findings: ScannerFindingDraft[] = [];
    const discoveredEndpoints: DiscoveredEndpoint[] = [];
    const responses = context.responses.length > 0 ? context.responses : [context.primaryResponse];

    for (const response of responses) {
      if (context.signal.aborted) break;
      const pageUrl = response.url || context.target.url;
      const body = (response.body || '').slice(0, 200_000);
      const headers = response.headers || {};

      let parsedPageUrl: URL | null = null;
      try {
        parsedPageUrl = new URL(pageUrl);
      } catch {
        parsedPageUrl = context.target.parsedUrl;
      }

      // 1. Inspect <form> elements passively
      FORM_TAG_PATTERN.lastIndex = 0;
      let formMatch: RegExpExecArray | null;
      let formIndex = 0;
      let hasAuthForm = false;

      while ((formMatch = FORM_TAG_PATTERN.exec(body)) !== null) {
        if (context.signal.aborted) break;
        formIndex += 1;
        const formAttrs = formMatch[1] || '';
        const formInner = formMatch[2] || '';
        const rawAction = readHtmlAttribute(formAttrs, 'action') || '';
        const method = (readHtmlAttribute(formAttrs, 'method') || 'GET').toUpperCase();
        const hasPasswordInput = PASSWORD_FIELD_PATTERN.test(formInner);

        let resolvedAction = pageUrl;
        if (rawAction) {
          try {
            resolvedAction = new URL(rawAction, pageUrl).toString();
          } catch {
            resolvedAction = rawAction;
          }
        }

        const actionLower = resolvedAction.toLowerCase();
        const isLoginAction =
          hasPasswordInput ||
          /(login|signin|sign-in|auth|session|password)/i.test(actionLower) ||
          extraHints.some((h) => actionLower.includes(h));

        if (isLoginAction) {
          hasAuthForm = true;
          discoveredEndpoints.push({ url: resolvedAction, method, source: 'html' });
        }

        // Check plaintext transport or GET method on password/auth forms
        if (hasPasswordInput) {
          const submitsOverHttp =
            resolvedAction.toLowerCase().startsWith('http://') ||
            (parsedPageUrl?.protocol === 'http:' && !resolvedAction.toLowerCase().startsWith('https://'));

          if (submitsOverHttp) {
            findings.push({
              id: 'AUTH-001',
              title: 'Authentication Form Submits Credentials Over Unencrypted HTTP',
              category: 'Authentication and Authorization',
              severity: 'High',
              status: 'Confirmed',
              confidence: 'High',
              affected_url: resolvedAction,
              summary: `A form containing a password field on ${pageUrl} submits over unencrypted HTTP (${resolvedAction}).`,
              evidence: {
                page_url: pageUrl,
                form_index: formIndex,
                form_action: resolvedAction,
                form_method: method,
                has_password_input: true,
              },
              business_impact:
                'Credentials transmitted over plaintext HTTP can be intercepted or altered on untrusted networks.',
              remediation:
                'Serve all login pages and form action endpoints exclusively over HTTPS with HSTS enabled.',
              references: [
                'https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html',
              ],
              cvss_score: 7.4,
              cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
              cwe_ids: ['CWE-319'],
              owasp_categories: ['A02:2021-Cryptographic Failures', 'A07:2021-Identification and Authentication Failures'],
            });
          }

          if (method === 'GET') {
            findings.push({
              id: 'AUTH-002',
              title: 'Password Form Configured with HTTP GET Method',
              category: 'Authentication and Authorization',
              severity: 'High',
              status: 'Confirmed',
              confidence: 'High',
              affected_url: resolvedAction,
              summary: `Password form #${formIndex} uses HTTP GET, which places credentials in URL query strings, browser history, and server logs.`,
              evidence: {
                page_url: pageUrl,
                form_index: formIndex,
                form_action: resolvedAction,
                form_method: method,
              },
              business_impact:
                'User passwords may be logged in proxies, web server access logs, and browser history.',
              remediation: 'Change the form method attribute to POST over HTTPS.',
              references: ['https://cwe.mitre.org/data/definitions/598.html'],
              cvss_score: 6.5,
              cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N',
              cwe_ids: ['CWE-598'],
              owasp_categories: ['A07:2021-Identification and Authentication Failures'],
            });
          }
        }

        // Check missing observable anti-CSRF token on POST / auth forms
        if (flagMissingCsrf && (method === 'POST' || isLoginAction)) {
          INPUT_TAG_PATTERN.lastIndex = 0;
          let hasCsrfInput = CSRF_INDICATOR_PATTERN.test(formInner);
          if (!hasCsrfInput) {
            let inputMatch: RegExpExecArray | null;
            while ((inputMatch = INPUT_TAG_PATTERN.exec(formInner)) !== null) {
              const nameAttr = readHtmlAttribute(inputMatch[1] || '', 'name') || '';
              if (CSRF_INDICATOR_PATTERN.test(nameAttr)) {
                hasCsrfInput = true;
                break;
              }
            }
          }
          if (!hasCsrfInput) {
            findings.push({
              id: 'AUTH-003',
              title: 'Authentication or State-Changing Form Missing Observable Anti-CSRF Indicator',
              category: 'Authentication and Authorization',
              severity: 'Medium',
              status: 'Potential Risk',
              confidence: 'Medium',
              affected_url: resolvedAction,
              summary: `Form #${formIndex} (${method} ${resolvedAction}) did not include a recognizable hidden anti-CSRF token input in static HTML.`,
              evidence: {
                page_url: pageUrl,
                form_index: formIndex,
                form_method: method,
                form_action: resolvedAction,
                is_auth_form: isLoginAction,
                csrf_input_observed: false,
              },
              business_impact:
                'If the backend does not enforce synchronizer tokens, custom headers, or strict SameSite cookies, attackers may forge cross-site form submissions.',
              remediation:
                'Include cryptographically random per-session anti-CSRF tokens validated server-side and set SameSite=Lax or Strict on session cookies.',
              references: [
                'https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html',
              ],
              cvss_score: 5.4,
              cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N',
              cwe_ids: ['CWE-352'],
              owasp_categories: ['A01:2021-Broken Access Control'],
            });
          }
        }
      }

      // 2. Inspect authentication/session cookies
      const rawCookies = extractRawSetCookieHeaders(response);
      for (const rawCookie of rawCookies) {
        const parsed = parseSetCookie(rawCookie);
        if (!parsed || !parsed.isSessionLike) continue;
        const missingFlags: string[] = [];
        if (!parsed.httpOnly) missingFlags.push('HttpOnly');
        if (!parsed.secure) missingFlags.push('Secure');
        if (!parsed.sameSite) missingFlags.push('SameSite');

        if (missingFlags.length > 0) {
          findings.push({
            id: 'AUTH-004',
            title: `Authentication/Session Cookie '${parsed.name}' Missing Security Flags`,
            category: 'Authentication and Authorization',
            severity: 'Medium',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: pageUrl,
            summary: `Session-like cookie '${parsed.name}' is set without ${missingFlags.join(', ')}.`,
            evidence: {
              cookie_name: parsed.name,
              missing_attributes: missingFlags,
              httponly: parsed.httpOnly,
              secure: parsed.secure,
              samesite: parsed.sameSite,
            },
            business_impact:
              'Weak session cookie flags increase exposure to script-based token theft, plaintext interception, or cross-site request forgery.',
            remediation: `Set HttpOnly, Secure, and SameSite=Lax (or Strict) attributes on cookie '${parsed.name}'.`,
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#cookies',
            ],
            cvss_score: 5.4,
            cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N',
            cwe_ids: ['CWE-614', 'CWE-1004'],
            owasp_categories: ['A07:2021-Identification and Authentication Failures'],
          });
        }
      }

      // 3. Exposed authentication endpoints referenced in markup/scripts
      AUTH_LINK_PATTERN.lastIndex = 0;
      const authLinks = new Set<string>();
      let linkMatch: RegExpExecArray | null;
      while ((linkMatch = AUTH_LINK_PATTERN.exec(body)) !== null) {
        const candidate = linkMatch[1];
        if (!candidate) continue;
        try {
          const resolved = new URL(candidate, pageUrl).toString();
          authLinks.add(resolved);
          discoveredEndpoints.push({ url: resolved, source: 'html' });
        } catch {
          // Ignore malformed relative href
        }
      }
      if (authLinks.size > 0) {
        const authList = Array.from(authLinks).slice(0, 10);
        findings.push({
          id: 'AUTH-005',
          title: 'Publicly Referenced Authentication Endpoints Discovered',
          category: 'Authentication and Authorization',
          severity: 'Informational',
          status: 'Informational Observation',
          confidence: 'High',
          affected_url: authList[0],
          summary: `Observed ${authList.length} authentication endpoint reference(s) in response content.`,
          evidence: {
            endpoints: authList,
            page_url: pageUrl,
          },
          business_impact:
            'Exposed authentication endpoints are high-value targets for credential stuffing and brute-force attacks if rate limiting and MFA are absent.',
          remediation:
            'Ensure all authentication endpoints enforce rate limiting, account lockout protections, TLS, and MFA where applicable.',
          references: [
            'https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html',
          ],
          cvss_score: 0.0,
          cwe_ids: ['CWE-287'],
          owasp_categories: ['A07:2021-Identification and Authentication Failures'],
        });
      }

      // 4. Insecure authentication response configuration (Basic over HTTP or missing no-store on auth page)
      const wwwAuth = headers['www-authenticate'] || '';
      if (/^basic\b/i.test(wwwAuth) && parsedPageUrl?.protocol === 'http:') {
        findings.push({
          id: 'AUTH-006',
          title: 'HTTP Basic Authentication Challenged Over Unencrypted HTTP',
          category: 'Authentication and Authorization',
          severity: 'High',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: pageUrl,
          summary: 'WWW-Authenticate: Basic header was observed on an unencrypted HTTP response.',
          evidence: {
            'www-authenticate': wwwAuth.slice(0, 160),
            protocol: parsedPageUrl.protocol,
          },
          business_impact:
            'HTTP Basic sends Base64-encoded credentials on every request; over HTTP they are readable in plaintext.',
          remediation: 'Enforce HTTPS before issuing any authentication challenge.',
          references: ['https://datatracker.ietf.org/doc/html/rfc7617'],
          cvss_score: 7.4,
          cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
          cwe_ids: ['CWE-319'],
          owasp_categories: ['A02:2021-Cryptographic Failures'],
        });
      }

      const cacheControl = (headers['cache-control'] || '').toLowerCase();
      if (
        (hasAuthForm || /(login|signin|auth|session)/i.test(pageUrl)) &&
        !cacheControl.includes('no-store')
      ) {
        findings.push({
          id: 'AUTH-007',
          title: 'Authentication Page Missing Cache-Control: no-store Directive',
          category: 'Authentication and Authorization',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: pageUrl,
          summary:
            'Response containing authentication controls does not specify Cache-Control: no-store.',
          evidence: {
            'cache-control': headers['cache-control'] || null,
            has_auth_form: hasAuthForm,
          },
          business_impact:
            'Shared caches or browser history may retain sensitive authentication responses or anti-CSRF tokens.',
          remediation:
            'Set Cache-Control: no-store, max-age=0 and Pragma: no-cache on authentication endpoints and pages.',
          references: ['https://cwe.mitre.org/data/definitions/525.html'],
          cvss_score: 3.1,
          cwe_ids: ['CWE-525'],
          owasp_categories: ['A07:2021-Identification and Authentication Failures'],
        });
      }
    }

    return { findings, discoveredEndpoints };
  },
};
