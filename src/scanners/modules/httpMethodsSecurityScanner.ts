import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
} from '../types.ts';

const RISKY_METHODS = new Set([
  'PUT',
  'DELETE',
  'CONNECT',
  'PROPFIND',
  'PROPPATCH',
  'MKCOL',
  'COPY',
  'MOVE',
  'LOCK',
  'UNLOCK',
]);

const TRACE_METHODS = new Set(['TRACE', 'TRACK']);

function parseMethodList(raw: string | null | undefined): string[] {
  if (!raw || !raw.trim()) return [];
  return Array.from(
    new Set(
      raw
        .split(',')
        .map((m) => m.trim().toUpperCase())
        .filter((m) => /^[A-Z]+$/.test(m))
    )
  );
}

export const httpMethodsSecurityScanner: ScannerPlugin = {
  id: 'http_methods_security',
  name: 'HTTP Methods Security',
  category: 'HTTP Methods Security',
  version: '1.0.0',
  description:
    'Inspects read-only Allow, Public, and Access-Control-Allow-Methods metadata for TRACE/TRACK exposure, unnecessary or risky HTTP methods, and header consistency without sending state-changing requests.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  configurationSchema: {
    allowedMethodsBaseline: {
      type: 'string_list',
      label: 'Expected Safe Methods Baseline',
      description: 'HTTP methods expected on standard endpoints (methods outside this list are flagged).',
      default: ['GET', 'HEAD', 'OPTIONS', 'POST'],
      maxItems: 10,
      maxLength: 16,
      pattern: '^[A-Za-z]{3,16}$',
      placeholder: 'e.g. GET, HEAD, OPTIONS',
    },
    flagOptionsDisclosure: {
      type: 'boolean',
      label: 'Report Allow Header Disclosure',
      description: 'Emit an informational observation whenever an endpoint advertises its Allow method list.',
      default: false,
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const baselineRaw = Array.isArray(settings.allowedMethodsBaseline)
      ? settings.allowedMethodsBaseline
      : ['GET', 'HEAD', 'OPTIONS', 'POST'];
    const baselineSet = new Set(baselineRaw.map((m) => String(m).trim().toUpperCase()).filter(Boolean));
    const flagDisclosure = settings.flagOptionsDisclosure === true;

    const targetUrl = context.httpMethods?.url || context.primaryResponse.url || context.target.url;
    const primaryHeaders = context.primaryResponse.headers || {};

    const allowHeader =
      context.httpMethods?.allowHeader ?? primaryHeaders['allow'] ?? null;
    const publicHeader =
      context.httpMethods?.publicHeader ?? primaryHeaders['public'] ?? null;
    const corsMethodsHeader =
      context.httpMethods?.accessControlAllowMethods ??
      primaryHeaders['access-control-allow-methods'] ??
      null;

    const allowMethods = parseMethodList(allowHeader);
    const publicMethods = parseMethodList(publicHeader);
    const corsMethods = parseMethodList(corsMethodsHeader);
    const allAdvertised = Array.from(new Set([...allowMethods, ...publicMethods, ...corsMethods]));

    if (allAdvertised.length === 0) {
      const optionsObserved =
        context.httpMethods !== null &&
        context.httpMethods !== undefined &&
        context.httpMethods.optionsStatusCode !== null;
      return {
        findings: [
          {
            id: 'METH-INSUFFICIENT',
            title: 'Insufficient HTTP Methods Evidence in Assessment Context',
            category: 'HTTP Methods Security',
            severity: 'Informational',
            status: 'Informational Observation',
            confidence: 'Low',
            affected_url: targetUrl,
            result_status: 'insufficient_evidence',
            summary: optionsObserved
              ? `OPTIONS request returned HTTP ${context.httpMethods?.optionsStatusCode} without Allow, Public, or Access-Control-Allow-Methods headers; allowed HTTP methods could not be determined passively.`
              : 'No Allow, Public, Access-Control-Allow-Methods, or OPTIONS snapshot headers were observed; supported HTTP methods remain unverified.',
            evidence: {
              options_snapshot_present: Boolean(context.httpMethods),
              options_status_code: context.httpMethods?.optionsStatusCode ?? null,
              allow_header: allowHeader,
              public_header: publicHeader,
              access_control_allow_methods: corsMethodsHeader,
            },
            evidence_references: [targetUrl, 'http_methods_snapshot'],
            limitations:
              'Passive OPTIONS header inspection does not send active state-changing PUT/DELETE/TRACE probes when method advertisement headers are omitted.',
            business_impact:
              'No vulnerability confirmed; server method configuration could not be verified from response metadata alone.',
            remediation:
              'Verify server-side HTTP method allowlists manually or configure explicit Allow headers on OPTIONS responses.',
            references: ['https://datatracker.ietf.org/doc/html/rfc9110#section-9.3.7'],
            cvss_score: 0.0,
          },
        ],
      };
    }

    const findings: ScannerFindingDraft[] = [];

    // 1. Unexpected TRACE / TRACK support
    const traceExposed = allAdvertised.filter((m) => TRACE_METHODS.has(m));
    if (traceExposed.length > 0) {
      findings.push({
        id: 'METH-001',
        title: `Diagnostic HTTP Method (${traceExposed.join(', ')}) Advertised`,
        category: 'HTTP Methods Security',
        severity: 'Medium',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: targetUrl,
        summary: `Server advertises diagnostic method(s) [${traceExposed.join(', ')}] in HTTP response metadata.`,
        evidence: {
          advertised_trace_methods: traceExposed,
          allow_header: allowHeader,
          public_header: publicHeader,
          access_control_allow_methods: corsMethodsHeader,
          options_status_code: context.httpMethods?.optionsStatusCode ?? null,
        },
        business_impact:
          'Enabled TRACE/TRACK methods can echo request headers back to callers and weaken defense-in-depth against Cross-Site Tracing and diagnostic leakage.',
        remediation:
          'Disable HTTP TRACE and TRACK globally at the reverse proxy and application server layers.',
        references: ['https://owasp.org/www-community/attacks/Cross_Site_Tracing'],
        cvss_score: 5.3,
        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
        cwe_ids: ['CWE-693'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
    }

    // 2. Unnecessary or risky HTTP methods advertised outside baseline
    const unexpectedMethods = allAdvertised.filter(
      (m) => !TRACE_METHODS.has(m) && (RISKY_METHODS.has(m) || !baselineSet.has(m))
    );
    if (unexpectedMethods.length > 0) {
      const hasWebDavOrWrite = unexpectedMethods.some((m) => RISKY_METHODS.has(m));
      findings.push({
        id: 'METH-002',
        title: 'Potentially Unnecessary HTTP Methods Advertised',
        category: 'HTTP Methods Security',
        severity: hasWebDavOrWrite ? 'Medium' : 'Low',
        status: 'Potential Risk',
        confidence: 'High',
        affected_url: targetUrl,
        summary: `Endpoint advertises HTTP method(s) [${unexpectedMethods.join(', ')}] outside the expected safe baseline [${Array.from(baselineSet).join(', ')}].`,
        evidence: {
          unexpected_methods: unexpectedMethods,
          all_advertised_methods: allAdvertised,
          expected_baseline: Array.from(baselineSet),
          allow_header: allowHeader,
          access_control_allow_methods: corsMethodsHeader,
        },
        business_impact:
          'Advertising unused write or WebDAV methods widens attack surface if authentication or authorization controls are misconfigured.',
        remediation:
          'Restrict allowed HTTP verbs per route to the minimum required set and return 405 Method Not Allowed for all others.',
        references: [
          'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods',
        ],
        cvss_score: hasWebDavOrWrite ? 4.3 : 2.6,
        cwe_ids: ['CWE-749'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
    }

    // 3. Allow header vs Access-Control-Allow-Methods consistency
    if (allowMethods.length > 0 && corsMethods.length > 0) {
      const allowSet = new Set(allowMethods);
      const corsOnly = corsMethods.filter((m) => !allowSet.has(m));
      if (corsOnly.length > 0) {
        findings.push({
          id: 'METH-003',
          title: 'Inconsistency Between Allow and Access-Control-Allow-Methods Headers',
          category: 'HTTP Methods Security',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          summary: `Access-Control-Allow-Methods advertises method(s) [${corsOnly.join(', ')}] not listed in the Allow header.`,
          evidence: {
            allow_methods: allowMethods,
            cors_methods: corsMethods,
            cors_only_methods: corsOnly,
          },
          business_impact:
            'Mismatched CORS and route-level Allow headers indicate inconsistent method governance across reverse proxies and application handlers.',
          remediation:
            'Align Access-Control-Allow-Methods strictly with the HTTP methods actually enabled on the route.',
          references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Allow'],
          cvss_score: 2.0,
          cwe_ids: ['CWE-16'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      }
    }

    // 4. Optional informational Allow header disclosure
    if (flagDisclosure && allowMethods.length > 0) {
      findings.push({
        id: 'METH-004',
        title: 'HTTP Allow Method List Disclosed',
        category: 'HTTP Methods Security',
        severity: 'Informational',
        status: 'Informational Observation',
        confidence: 'High',
        affected_url: targetUrl,
        summary: `Endpoint discloses supported HTTP methods via Allow: ${allowMethods.join(', ')}.`,
        evidence: {
          allow_header: allowHeader,
          methods: allowMethods,
        },
        business_impact: 'Provides passive enumeration of supported HTTP verbs on this route.',
        remediation: 'Confirm only strictly necessary methods are permitted on public endpoints.',
        references: ['https://datatracker.ietf.org/doc/html/rfc9110#section-10.2.1'],
        cvss_score: 0.0,
      });
    }

    return { findings };
  },
};
