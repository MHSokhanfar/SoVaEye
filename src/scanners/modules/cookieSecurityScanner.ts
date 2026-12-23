import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
} from '../types.ts';
import { extractRawSetCookieHeaders, parseSetCookie } from './cookieParsing.ts';

export const cookieSecurityScanner: ScannerPlugin = {
  id: 'cookie_security',
  name: 'Cookie Security',
  category: 'Cookie Security',
  version: '1.0.0',
  description:
    'Inspects actual Set-Cookie response headers for missing Secure, HttpOnly, and SameSite attributes, overly broad domain/path scope, and session cookie configuration weaknesses.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  configurationSchema: {
    strictSameSitePolicy: {
      type: 'enum',
      label: 'Minimum SameSite Policy',
      description: 'Expected SameSite baseline for session and security-relevant cookies.',
      enum: ['Lax', 'Strict'],
      default: 'Lax',
    },
    checkNonSessionCookies: {
      type: 'boolean',
      label: 'Audit Non-Session Cookies',
      description: 'Also inspect non-session cookies for missing Secure and SameSite attributes.',
      default: true,
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const requiredSameSite = settings.strictSameSitePolicy === 'Strict' ? 'Strict' : 'Lax';
    const checkNonSession = settings.checkNonSessionCookies !== false;

    const findings: ScannerFindingDraft[] = [];
    const responses = context.responses.length > 0 ? context.responses : [context.primaryResponse];

    for (const response of responses) {
      if (context.signal.aborted) break;
      const targetUrl = response.url || context.target.url;
      const rawCookies = extractRawSetCookieHeaders(response);
      if (rawCookies.length === 0) continue;

      let targetHostname = context.target.hostname;
      try {
        targetHostname = new URL(targetUrl).hostname.toLowerCase();
      } catch {
        // Keep context.target.hostname
      }

      for (const rawCookie of rawCookies) {
        if (context.signal.aborted) break;
        const parsed = parseSetCookie(rawCookie);
        if (!parsed) continue;
        if (!parsed.isSessionLike && !checkNonSession) continue;

        const sameSiteLower = parsed.sameSite ? parsed.sameSite.toLowerCase() : null;

        // 1. Missing Secure attribute
        if (!parsed.secure) {
          findings.push({
            id: 'CK-001',
            title: `Cookie '${parsed.name}' Missing Secure Attribute`,
            category: 'Cookie Security',
            severity: parsed.isSessionLike ? 'Medium' : 'Low',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            summary: `Set-Cookie header for '${parsed.name}' omits the Secure attribute.`,
            evidence: {
              cookie_name: parsed.name,
              is_session_like: parsed.isSessionLike,
              secure: false,
              httponly: parsed.httpOnly,
              samesite: parsed.sameSite,
            },
            business_impact:
              'Cookies without Secure may be transmitted over unencrypted HTTP connections and intercepted in transit.',
            remediation: `Add the Secure attribute to cookie '${parsed.name}' and serve the application exclusively over HTTPS.`,
            references: ['https://owasp.org/www-community/controls/SecureCookieAttribute'],
            cvss_score: parsed.isSessionLike ? 5.4 : 3.1,
            cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N',
            cwe_ids: ['CWE-614'],
            owasp_categories: ['A02:2021-Cryptographic Failures'],
          });
        }

        // 2. Missing HttpOnly on session/auth cookies
        if (parsed.isSessionLike && !parsed.httpOnly) {
          findings.push({
            id: 'CK-002',
            title: `Session Cookie '${parsed.name}' Missing HttpOnly Attribute`,
            category: 'Cookie Security',
            severity: 'Medium',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            summary: `Session-like cookie '${parsed.name}' is accessible to client-side scripts because HttpOnly is absent.`,
            evidence: {
              cookie_name: parsed.name,
              is_session_like: true,
              httponly: false,
              secure: parsed.secure,
            },
            business_impact:
              'If an XSS vulnerability occurs, client-side scripts can read document.cookie and exfiltrate session identifiers.',
            remediation: `Set the HttpOnly attribute on cookie '${parsed.name}'.`,
            references: ['https://owasp.org/www-community/HttpOnly'],
            cvss_score: 5.4,
            cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N',
            cwe_ids: ['CWE-1004'],
            owasp_categories: ['A07:2021-Identification and Authentication Failures'],
          });
        }

        // 3. SameSite=None without Secure (Invalid/Insecure)
        if (sameSiteLower === 'none' && !parsed.secure) {
          findings.push({
            id: 'CK-005',
            title: `Cookie '${parsed.name}' Sets SameSite=None Without Secure`,
            category: 'Cookie Security',
            severity: 'High',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            summary: `Cookie '${parsed.name}' specifies SameSite=None without the mandatory Secure attribute.`,
            evidence: {
              cookie_name: parsed.name,
              samesite: parsed.sameSite,
              secure: false,
            },
            business_impact:
              'Cross-site cookies without Secure are rejected by modern browsers or exposed on plaintext links in legacy clients.',
            remediation: `Either add Secure alongside SameSite=None (and Partitioned where applicable) or change SameSite to ${requiredSameSite}.`,
            references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value'],
            cvss_score: 6.5,
            cwe_ids: ['CWE-614', 'CWE-1275'],
            owasp_categories: ['A05:2021-Security Misconfiguration'],
          });
        } else if (
          !sameSiteLower ||
          (requiredSameSite === 'Strict' && sameSiteLower !== 'strict') ||
          (requiredSameSite === 'Lax' && sameSiteLower === 'none' && parsed.isSessionLike)
        ) {
          findings.push({
            id: 'CK-003',
            title: !sameSiteLower
              ? `Cookie '${parsed.name}' Missing SameSite Attribute`
              : `Cookie '${parsed.name}' Uses Weaker SameSite Policy (${parsed.sameSite})`,
            category: 'Cookie Security',
            severity: parsed.isSessionLike ? 'Medium' : 'Low',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            summary: !sameSiteLower
              ? `Cookie '${parsed.name}' does not explicitly specify a SameSite attribute.`
              : `Cookie '${parsed.name}' uses SameSite=${parsed.sameSite}, which is weaker than configured baseline '${requiredSameSite}'.`,
            evidence: {
              cookie_name: parsed.name,
              observed_samesite: parsed.sameSite,
              required_samesite: requiredSameSite,
              is_session_like: parsed.isSessionLike,
            },
            business_impact:
              'Omitting or weakening SameSite reduces browser-enforced CSRF mitigation for cross-site requests.',
            remediation: `Explicitly set SameSite=${requiredSameSite} on cookie '${parsed.name}'.`,
            references: ['https://owasp.org/www-community/SameSite'],
            cvss_score: parsed.isSessionLike ? 4.3 : 2.6,
            cwe_ids: ['CWE-1275'],
            owasp_categories: ['A01:2021-Broken Access Control'],
          });
        }

        // 4. Overly broad cookie scope or cookie prefix contract violation
        const domainClean = parsed.domain ? parsed.domain.replace(/^\./, '').toLowerCase() : null;
        const isParentDomainScope =
          Boolean(domainClean) &&
          domainClean !== targetHostname &&
          targetHostname.endsWith(`.${domainClean}`);
        const violatesHostPrefix =
          parsed.name.startsWith('__Host-') &&
          (!parsed.secure || Boolean(parsed.domain) || parsed.path !== '/');
        const violatesSecurePrefix = parsed.name.startsWith('__Secure-') && !parsed.secure;

        if (isParentDomainScope || violatesHostPrefix || violatesSecurePrefix) {
          findings.push({
            id: 'CK-004',
            title: `Insecure Scope or Prefix Violation on Cookie '${parsed.name}'`,
            category: 'Cookie Security',
            severity: 'Low',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            summary: isParentDomainScope
              ? `Cookie '${parsed.name}' specifies parent Domain='${parsed.domain}', exposing it across sibling subdomains.`
              : `Cookie '${parsed.name}' violates RFC 6265bis cookie prefix constraints (__Host- / __Secure-).`,
            evidence: {
              cookie_name: parsed.name,
              domain: parsed.domain,
              path: parsed.path,
              target_hostname: targetHostname,
              parent_domain_scope: isParentDomainScope,
              violates_host_prefix: violatesHostPrefix,
              violates_secure_prefix: violatesSecurePrefix,
            },
            business_impact:
              'Overly broad Domain scoping allows compromised sibling subdomains to read or overwrite session cookies.',
            remediation:
              'Omit the Domain attribute for host-only scoping (or use the __Host- prefix with Secure and Path=/).',
            references: ['https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis'],
            cvss_score: 3.1,
            cwe_ids: ['CWE-1275'],
            owasp_categories: ['A05:2021-Security Misconfiguration'],
          });
        }
      }
    }

    return { findings };
  },
};
