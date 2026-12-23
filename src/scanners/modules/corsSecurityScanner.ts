import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
} from '../types.ts';

export const corsSecurityScanner: ScannerPlugin = {
  id: 'cors_security',
  name: 'CORS Security',
  category: 'CORS Security',
  version: '1.0.0',
  description:
    'Inspects validated HTTP response headers for wildcard origins, null origin trust, unsafe credential combinations, origin reflection/Vary issues, and inconsistent CORS directives.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  configurationSchema: {
    trustedOrigins: {
      type: 'string_list',
      label: 'Trusted Allowed Origins',
      description: 'Explicitly trusted origins (e.g. https://app.example.com) that should not be flagged as untrusted.',
      default: [],
      maxItems: 15,
      maxLength: 128,
      placeholder: 'https://app.example.com',
    },
    flagNullOrigin: {
      type: 'boolean',
      label: 'Flag Access-Control-Allow-Origin: null',
      description: 'Report responses that trust the sandboxed "null" origin.',
      default: true,
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const trustedOrigins = new Set(
      (Array.isArray(settings.trustedOrigins) ? settings.trustedOrigins : [])
        .map((o) => String(o).trim().toLowerCase())
        .filter(Boolean)
    );
    const flagNullOrigin = settings.flagNullOrigin !== false;

    const findings: ScannerFindingDraft[] = [];
    const responses = context.responses.length > 0 ? context.responses : [context.primaryResponse];

    for (const response of responses) {
      if (context.signal.aborted) break;
      const targetUrl = response.url || context.target.url;
      const headers = response.headers || {};

      const acao = (headers['access-control-allow-origin'] || '').trim();
      const acac = (headers['access-control-allow-credentials'] || '').trim().toLowerCase();
      const acah = (headers['access-control-allow-headers'] || '').trim();
      const acam = (headers['access-control-allow-methods'] || '').trim();
      const vary = (headers['vary'] || '').toLowerCase();
      const credentialsEnabled = acac === 'true';

      if (!acao && !acac && !acah && !acam) {
        continue;
      }

      // 1. Wildcard origin + credentials (High, Confirmed)
      if (acao === '*' && credentialsEnabled) {
        findings.push({
          id: 'CORS-001',
          title: 'Unsafe Wildcard CORS Origin Combined with Credentials Enabled',
          category: 'CORS Security',
          severity: 'High',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          summary:
            'Response emits Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.',
          evidence: {
            'access-control-allow-origin': acao,
            'access-control-allow-credentials': acac,
          },
          business_impact:
            'Indicates an insecure cross-origin trust configuration that violates Fetch/CORS specifications and risks credentialed exposure if converted to naive origin reflection.',
          remediation:
            'Replace "*" with a strict server-side allowlist of trusted origins and emit Vary: Origin.',
          references: [
            'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS/Errors/CORSNotSupportingCredentials',
          ],
          cvss_score: 7.5,
          cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
          cwe_ids: ['CWE-942'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      } else if (acao === '*') {
        // 2. Broad wildcard origin (Informational/Low, Confirmed)
        findings.push({
          id: 'CORS-002',
          title: 'Wildcard Access-Control-Allow-Origin (*) Configured',
          category: 'CORS Security',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          summary: 'Response allows any cross-origin website to read the response body via ACAO: *.',
          evidence: {
            'access-control-allow-origin': '*',
            'access-control-allow-credentials': acac || null,
          },
          business_impact:
            'While safe for strictly public static content, wildcard CORS on private or user-specific endpoints leaks data to arbitrary origins.',
          remediation:
            'Confirm this endpoint serves exclusively non-sensitive public data; otherwise restrict Access-Control-Allow-Origin to explicit trusted origins.',
          references: ['https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny'],
          cvss_score: 3.1,
          cwe_ids: ['CWE-942'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      }

      // 3. Null origin trusted
      if (flagNullOrigin && acao.toLowerCase() === 'null') {
        findings.push({
          id: 'CORS-003',
          title: 'CORS Policy Explicitly Trusts the "null" Origin',
          category: 'CORS Security',
          severity: credentialsEnabled ? 'High' : 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          summary: `Response returns Access-Control-Allow-Origin: null${credentialsEnabled ? ' with credentials enabled' : ''}.`,
          evidence: {
            'access-control-allow-origin': acao,
            'access-control-allow-credentials': acac || null,
          },
          business_impact:
            'Any attacker-controlled page can generate a "null" origin via a sandboxed iframe, enabling cross-origin reads.',
          remediation:
            'Never allow "null" in Access-Control-Allow-Origin; restrict CORS strictly to explicitly verified HTTPS origins.',
          references: ['https://portswigger.net/web-security/cors'],
          cvss_score: credentialsEnabled ? 7.5 : 5.3,
          cwe_ids: ['CWE-942'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      }

      // 4. Specific origin without Vary: Origin or outside trustedOrigins
      if (acao && acao !== '*' && acao.toLowerCase() !== 'null') {
        const acaoLower = acao.toLowerCase();
        const isSameOrigin = acaoLower === context.target.parsedUrl.origin.toLowerCase();
        const isExplicitlyTrusted = trustedOrigins.has(acaoLower);
        const varyIncludesOrigin = vary
          .split(',')
          .map((v) => v.trim())
          .includes('origin');

        if (!varyIncludesOrigin) {
          findings.push({
            id: 'CORS-004',
            title: 'Dynamic/Specific CORS Origin Returned Without Vary: Origin Header',
            category: 'CORS Security',
            severity: 'Low',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            summary: `Response sets Access-Control-Allow-Origin: ${acao} without including Origin in the Vary header.`,
            evidence: {
              'access-control-allow-origin': acao,
              vary: headers['vary'] || null,
              'access-control-allow-credentials': acac || null,
            },
            business_impact:
              'Intermediate caches or CDNs may cache and serve CORS headers intended for one origin to other origins.',
            remediation: 'Add Vary: Origin whenever Access-Control-Allow-Origin is not "*".',
            references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS#access-control-allow-origin'],
            cvss_score: 3.1,
            cwe_ids: ['CWE-942'],
            owasp_categories: ['A05:2021-Security Misconfiguration'],
          });
        }

        if (!isSameOrigin && !isExplicitlyTrusted && credentialsEnabled) {
          findings.push({
            id: 'CORS-006',
            title: 'Cross-Origin Credentialed Access Granted to Unverified Origin',
            category: 'CORS Security',
            severity: 'Medium',
            status: 'Potential Risk',
            confidence: 'Medium',
            affected_url: targetUrl,
            result_status: 'warning',
            summary: `Response grants credentialed CORS access to '${acao}', which is outside the target origin and configured trustedOrigins allowlist.`,
            evidence: {
              'access-control-allow-origin': acao,
              'access-control-allow-credentials': 'true',
              configured_trusted_origins: Array.from(trustedOrigins),
            },
            limitations:
              'Evaluated passively from observed ACAO response headers without sending active spoofed Origin probe requests.',
            business_impact:
              'If Access-Control-Allow-Origin reflects untrusted request origins with credentials enabled, cross-origin authenticated reads become possible.',
            remediation:
              'Verify that origin matching uses exact allowlist comparison (no suffix/prefix/regex bypasses) and record approved origins explicitly.',
            references: ['https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny'],
            cvss_score: 6.5,
            cwe_ids: ['CWE-942'],
            owasp_categories: ['A05:2021-Security Misconfiguration'],
          });
        }
      }

      // 5. Inconsistent CORS configuration
      const hasMultipleOrigins = acao.includes(',');
      const credsWithoutOrigin = credentialsEnabled && !acao;
      const wildcardHeadersWithCreds = credentialsEnabled && acah === '*';

      if (hasMultipleOrigins || credsWithoutOrigin || wildcardHeadersWithCreds) {
        findings.push({
          id: 'CORS-005',
          title: 'Inconsistent or Malformed CORS Header Configuration',
          category: 'CORS Security',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          summary: hasMultipleOrigins
            ? 'Access-Control-Allow-Origin contains multiple comma-separated origins, which browsers reject.'
            : credsWithoutOrigin
              ? 'Access-Control-Allow-Credentials: true is set without an Access-Control-Allow-Origin header.'
              : 'Access-Control-Allow-Headers: * is combined with Access-Control-Allow-Credentials: true.',
          evidence: {
            'access-control-allow-origin': acao || null,
            'access-control-allow-credentials': acac || null,
            'access-control-allow-headers': acah || null,
            has_multiple_origins: hasMultipleOrigins,
            credentials_without_origin: credsWithoutOrigin,
            wildcard_headers_with_credentials: wildcardHeadersWithCreds,
          },
          business_impact:
            'Inconsistent CORS headers indicate ad-hoc header assembly across proxies/backends and often break security assumptions.',
          remediation:
            'Centralize CORS header emission in a single middleware using explicit origin, method, and header allowlists.',
          references: ['https://fetch.spec.whatwg.org/#http-cors-protocol'],
          cvss_score: 2.6,
          cwe_ids: ['CWE-942'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      }
    }

    return { findings };
  },
};
