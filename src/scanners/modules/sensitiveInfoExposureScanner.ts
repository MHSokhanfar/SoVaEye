import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
  ValidatedHttpResponse,
} from '../types.ts';

const MAX_BODY_INSPECT_CHARS = 200_000;

const VERSIONED_SERVER_PATTERN = /\/[0-9]+(?:\.[0-9]+)*|\([^)]*(?:ubuntu|debian|centos|alpine|win|red hat|freebsd|unix|openssl|php)[^)]*\)/i;

const PLACEHOLDER_VALUE_PATTERN =
  /^(?:your[_-]?|my[_-]?|example|sample|test[_-]?|dummy|fake|placeholder|changeme|replace[_-]?me|xxxx+|0000+|12345|abcdef|<[^>]+>|\$\{[^}]+\})/i;

interface SecretRule {
  label: string;
  severity: 'Critical' | 'High';
  regex: RegExp;
}

const HIGH_CONFIDENCE_SECRET_RULES: readonly SecretRule[] = [
  {
    label: 'PEM Private Key Material',
    severity: 'Critical',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
  },
  {
    label: 'AWS Access Key ID',
    severity: 'High',
    regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
  },
  {
    label: 'GitHub Personal Access Token',
    severity: 'Critical',
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{30,80}|github_pat_[A-Za-z0-9_]{30,90})\b/g,
  },
  {
    label: 'Stripe Live Secret Key',
    severity: 'Critical',
    regex: /\b([sr]k_live_[A-Za-z0-9]{16,64})\b/g,
  },
  {
    label: 'Slack API Token',
    severity: 'High',
    regex: /\b(xox[baprs]-[0-9]{8,16}-[0-9A-Za-z-]{10,48})\b/g,
  },
  {
    label: 'Google Cloud API Key',
    severity: 'High',
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
  },
  {
    label: 'Database URI with Embedded Credentials',
    severity: 'Critical',
    regex: /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/@'"]{1,40}:[^@\s/'"]{3,80}@[^\s'"<>]{3,120})/gi,
  },
];

const SUSPICIOUS_ASSIGNMENT_PATTERN =
  /\b(api_?key|client_?secret|secret_?key|auth_?token|access_?token|private_?key|db_?password|signing_?secret)\b\s*[:=]\s*['"]([A-Za-z0-9_\-\/.+=]{16,120})['"]/gi;

const STACK_TRACE_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'Python Traceback', regex: /Traceback \(most recent call last\):/ },
  { label: 'Java Exception Stack', regex: /\b(?:java|javax|org\.springframework)\.[A-Za-z0-9_.]+Exception\b[\s\S]{0,160}\bat\s+[A-Za-z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)/ },
  { label: 'Node.js Stack Trace', regex: /\b[A-Za-z]*Error:\s[^\r\n]{1,120}\r?\n\s+at\s+(?:Object\.|[A-Za-z0-9_<>.]+\s+\()?[^\r\n]{1,120}\.(?:js|ts|mjs|cjs):\d+:\d+/ },
  { label: 'ASP.NET / CLR Trace', regex: /Server Error in '\/' Application|System\.[A-Za-z.]+Exception:\s[^\r\n]{1,120}/ },
  { label: 'PHP Error Location', regex: /(?:Fatal error|Parse error|Warning):\s[^\r\n]{1,120}\sin\s+\/[^\s]{2,120}\son line\s+\d+/i },
];

const DB_ERROR_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'SQLSTATE Error', regex: /\bSQLSTATE\[[0-9A-Z]{5}\]/i },
  { label: 'MySQL Syntax Error', regex: /You have an error in your SQL syntax/i },
  { label: 'PostgreSQL Query Error', regex: /pg_query\(\):|PSQLException|ERROR:\s+syntax error at or near/i },
  { label: 'Oracle Database Error', regex: /\bORA-\d{5}:/ },
  { label: 'MSSQL Syntax Error', regex: /Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server/i },
  { label: 'SQLite Error', regex: /\bSQLite(?:Exception|3::query)/i },
];

const INTERNAL_IPV4_PATTERN =
  /(?<![\d.])((?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3})(?![\d.])/g;

const INTERNAL_HOSTNAME_PATTERN =
  /\b([a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?(?:\.[a-z0-9-]+)*\.(?:internal|corp|intranet|localdomain))\b/gi;

const FILESYSTEM_PATH_PATTERN =
  /(?:\/(?:var\/www|srv\/|opt\/app|home\/[a-z0-9_-]{1,24}|Users\/[a-z0-9_-]{1,24})\/[^\s'"<>]{2,80}|[A-Z]:\\(?:inetpub|Users\\[^\\\s'"<>]{1,24}|var\\www)\\[^\s'"<>]{2,80})/g;

const SOURCE_MAP_PATTERN = /\/\/[#@]\s*sourceMappingURL\s*=\s*([^\s'"]{3,140})/gi;
const DIRECTORY_LISTING_PATTERN = /<title>\s*Index of \/[^\n<]{0,80}<\/title>[\s\S]{0,600}Parent Directory/i;
const ENV_DUMP_PATTERN = /^(?:APP_KEY|DB_PASSWORD|AWS_SECRET_ACCESS_KEY|JWT_SECRET|DATABASE_URL)\s*=\s*([^\r\n]{6,120})$/gm;

function redactSecretValue(raw: string): string {
  const clean = raw.trim();
  if (/^-----BEGIN\s+[A-Z0-9 ]+PRIVATE KEY-----/i.test(clean)) {
    return `${clean} [REDACTED_KEY_MATERIAL]`;
  }
  if (/^[a-z0-9+]+:\/\//i.test(clean) && clean.includes('@')) {
    return clean.replace(/:\/\/[^@]+@/, '://[REDACTED_CREDENTIALS]@').slice(0, 120);
  }
  const visiblePrefix = clean.length > 10 ? clean.slice(0, 4) : '';
  return `${visiblePrefix}[REDACTED:${clean.length}chars]`;
}

function redactContextSnippet(snippet: string): string {
  return snippet
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 180);
}

function isPlaceholderSecret(val: string): boolean {
  const clean = val.trim();
  if (clean.length < 8) return true;
  if (PLACEHOLDER_VALUE_PATTERN.test(clean)) return true;
  if (/^(.)\1{5,}$/.test(clean)) return true;
  return false;
}

function isValidIpv4Octets(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    const n = Number(p);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

const PASSIVE_SCOPE_LIMITATION =
  'Evaluated passively on fetched HTTP response headers and bounded body snippets (max 200 KB per response); files outside crawled paths are not inspected.';

export const sensitiveInfoExposureScanner: ScannerPlugin = {
  id: 'sensitive_info_exposure',
  name: 'Sensitive Information Exposure',
  category: 'Sensitive Information Exposure',
  version: '2.0.0',
  description:
    'Passively inspects HTTP response headers, redirect hops, and bounded bodies for runtime/server version banners, redacted secrets/API keys/PEM keys/DB URIs, stack traces, database errors, internal IPs/hostnames, filesystem paths, source maps, and directory listings.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  completeness: 'verified',
  configurationSchema: {
    inspectInternalIps: {
      type: 'boolean',
      label: 'Flag Internal RFC1918 IP & Hostname Leaks',
      description: 'Report RFC1918 IPv4 addresses and .internal/.corp hostnames observed in headers or body content.',
      default: true,
    },
    inspectSourceMaps: {
      type: 'boolean',
      label: 'Flag Source Map & Debug Artifacts',
      description: 'Report client-side sourceMappingURL pointers and directory listing/env exposure indicators.',
      default: true,
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const inspectInternalIps = settings.inspectInternalIps !== false;
    const inspectSourceMaps = settings.inspectSourceMaps !== false;

    const responses: readonly ValidatedHttpResponse[] =
      context.responses && context.responses.length > 0
        ? context.responses
        : [context.primaryResponse];

    const findings: ScannerFindingDraft[] = [];

    for (const response of responses) {
      if (context.signal.aborted) break;
      const headersObj = response.headers || {};
      const targetUrl = response.url || context.target.url;
      const body = (response.body || '').slice(0, MAX_BODY_INSPECT_CHARS);

      // 1. Runtime technology disclosure via X-Powered-By & framework headers
      const disclosedRuntimeHeaders: Record<string, string> = {};
      for (const hdr of [
        'x-powered-by',
        'x-aspnet-version',
        'x-aspnetmvc-version',
        'x-generator',
        'x-runtime',
      ]) {
        if (headersObj[hdr]) {
          disclosedRuntimeHeaders[hdr] = headersObj[hdr];
        }
      }
      if (Object.keys(disclosedRuntimeHeaders).length > 0) {
        const primaryVal =
          disclosedRuntimeHeaders['x-powered-by'] ||
          Object.values(disclosedRuntimeHeaders)[0];
        findings.push({
          id: 'EXP-HDR-001',
          title: 'Technology Metadata Disclosed via Runtime Response Header',
          category: 'Sensitive Information Exposure',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: `Response discloses runtime metadata: ${primaryVal}.`,
          evidence: disclosedRuntimeHeaders,
          evidence_references: Object.keys(disclosedRuntimeHeaders).map(
            (k) => `response.headers.${k}`
          ),
          limitations: PASSIVE_SCOPE_LIMITATION,
          redacted_evidence_excerpt: Object.entries(disclosedRuntimeHeaders)
            .map(([k, v]) => `${k}: ${v}`)
            .join('; ')
            .slice(0, 180),
          business_impact: 'Aids passive framework and runtime version fingerprinting.',
          remediation:
            'Remove X-Powered-By, X-AspNet-Version, and X-Generator headers in production.',
          references: ['https://owasp.org/www-project-secure-headers/'],
          cvss_score: 2.6,
          cwe_ids: ['CWE-200'],
        });
      }

      // 2. Server version / OS banner disclosure (only when version or OS details exist!)
      const serverHdr = (headersObj['server'] || '').trim();
      if (serverHdr && VERSIONED_SERVER_PATTERN.test(serverHdr)) {
        findings.push({
          id: 'EXP-HDR-002',
          title: 'Web Server Version or OS Banner Disclosed in Server Header',
          category: 'Sensitive Information Exposure',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: `Server header discloses detailed version or platform banner: '${serverHdr}'.`,
          evidence: { server: serverHdr },
          evidence_references: [targetUrl, 'response.headers.server'],
          limitations: PASSIVE_SCOPE_LIMITATION,
          redacted_evidence_excerpt: `server: ${serverHdr.slice(0, 120)}`,
          business_impact:
            'Exact server version banners assist attackers in identifying software-specific CVEs.',
          remediation:
            'Configure the web server/proxy to omit version tokens and OS identifiers from the Server header.',
          references: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server'],
          cvss_score: 2.6,
          cwe_ids: ['CWE-200'],
        });
      }

      // 3. High-confidence credentials / API keys / private key material (STRICTLY REDACTED)
      const confirmedSecrets: Array<{ type: string; redacted: string; location: string; severity: 'Critical' | 'High' }> = [];
      const seenRedacted = new Set<string>();
      for (const rule of HIGH_CONFIDENCE_SECRET_RULES) {
        rule.regex.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = rule.regex.exec(body)) !== null) {
          const rawVal = match[1] || match[0];
          if (rule.label !== 'PEM Private Key Material' && isPlaceholderSecret(rawVal)) {
            continue;
          }
          const redacted = redactSecretValue(rawVal);
          if (seenRedacted.has(redacted)) continue;
          seenRedacted.add(redacted);
          confirmedSecrets.push({
            type: rule.label,
            redacted,
            location: 'response_body',
            severity: rule.severity,
          });
          if (confirmedSecrets.length >= 10) break;
        }
        if (confirmedSecrets.length >= 10) break;
      }

      if (confirmedSecrets.length > 0) {
        const hasCritical = confirmedSecrets.some((s) => s.severity === 'Critical');
        findings.push({
          id: 'EXP-KEY-001',
          title: 'High-Confidence Credential or Private Key Material Exposed in Response',
          category: 'Sensitive Information Exposure',
          severity: hasCritical ? 'Critical' : 'High',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary: `Detected ${confirmedSecrets.length} high-confidence credential/key indicator(s): ${Array.from(
            new Set(confirmedSecrets.map((s) => s.type))
          ).join(', ')}. Raw secrets are redacted.`,
          evidence: {
            secret_count: confirmedSecrets.length,
            findings_redacted: confirmedSecrets.map((s) => ({
              type: s.type,
              location: s.location,
              redacted_sample: s.redacted,
            })),
          },
          evidence_references: [targetUrl, 'response_body.redacted_secret_patterns'],
          redacted_evidence_excerpt: confirmedSecrets
            .map((s) => `${s.type}: ${s.redacted}`)
            .join(' | ')
            .slice(0, 200),
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact:
            'Exposed cloud access keys, private keys, or database credentials can grant unauthorized access to backend infrastructure and customer data.',
          remediation:
            'Immediately revoke and rotate the exposed credentials, purge secrets from client bundles and templates, and move secrets into server-side secret managers.',
          references: ['https://cwe.mitre.org/data/definitions/798.html'],
          cvss_score: hasCritical ? 9.1 : 7.5,
          cwe_ids: ['CWE-798', 'CWE-200'],
          owasp_categories: ['A02:2021-Cryptographic Failures'],
        });
      }

      // 4. Suspicious hardcoded secret/token assignments (Potential Risk, redacted)
      const suspiciousAssignments: Array<{ key: string; redacted: string }> = [];
      SUSPICIOUS_ASSIGNMENT_PATTERN.lastIndex = 0;
      let assignMatch: RegExpExecArray | null;
      while ((assignMatch = SUSPICIOUS_ASSIGNMENT_PATTERN.exec(body)) !== null) {
        const keyName = assignMatch[1];
        const rawSecret = assignMatch[2];
        if (isPlaceholderSecret(rawSecret)) continue;
        const redacted = redactSecretValue(rawSecret);
        if (seenRedacted.has(redacted)) continue;
        seenRedacted.add(redacted);
        suspiciousAssignments.push({ key: keyName, redacted });
        if (suspiciousAssignments.length >= 8) break;
      }

      // Also check redirect locations or headers for secret/token query parameters
      const urlSecretParams: string[] = [];
      for (const hop of context.redirectResponses ?? []) {
        if (hop.location && /[?&](?:access_token|id_token|api_key|apikey|secret|token)=[^&\s]{8,}/i.test(hop.location)) {
          urlSecretParams.push(
            hop.location.replace(/([?&](?:access_token|id_token|api_key|apikey|secret|token)=)[^&\s]+/gi, '$1[REDACTED]')
          );
        }
      }

      if (suspiciousAssignments.length > 0 || urlSecretParams.length > 0) {
        findings.push({
          id: 'EXP-SEC-001',
          title: 'Potential Hardcoded Secret or Token Assignment Exposed',
          category: 'Sensitive Information Exposure',
          severity: 'Medium',
          status: 'Potential Risk',
          confidence: 'Medium',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: `Observed ${suspiciousAssignments.length} suspicious credential-like assignment(s)${
            urlSecretParams.length > 0 ? ` and ${urlSecretParams.length} sensitive redirect token query parameter(s)` : ''
          }. Values are redacted pending manual verification.`,
          evidence: {
            suspicious_assignments: suspiciousAssignments,
            redacted_redirect_urls: urlSecretParams,
          },
          evidence_references: [targetUrl, 'response_body.secret_assignments'],
          redacted_evidence_excerpt: suspiciousAssignments
            .map((a) => `${a.key}=${a.redacted}`)
            .concat(urlSecretParams)
            .join(' | ')
            .slice(0, 200),
          limitations: `${PASSIVE_SCOPE_LIMITATION} Pattern-matched secret assignments may represent public client identifiers and require human review.`,
          business_impact:
            'If these tokens represent sensitive credentials or bearer secrets, client exposure may allow unauthorized API access.',
          remediation:
            'Audit each flagged assignment and move any confidential tokens off client-visible responses; pass tokens in Authorization headers rather than URL query parameters.',
          references: ['https://cwe.mitre.org/data/definitions/200.html'],
          cvss_score: 5.3,
          cwe_ids: ['CWE-200'],
        });
      }

      // 5. Stack traces & framework debug pages
      const stackMatches = STACK_TRACE_PATTERNS.filter((p) => p.regex.test(body)).map((p) => p.label);
      if (stackMatches.length > 0) {
        findings.push({
          id: 'EXP-TRACE-001',
          title: 'Application Stack Trace or Debug Exception Disclosed',
          category: 'Sensitive Information Exposure',
          severity: 'High',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary: `Response body contains raw application stack trace indicators: ${stackMatches.join(', ')}.`,
          evidence: {
            detected_trace_types: stackMatches,
          },
          evidence_references: [targetUrl, 'response_body.stack_trace'],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact:
            'Stack traces expose internal code paths, library versions, file structures, and unhandled error conditions.',
          remediation:
            'Disable debug error rendering in production and return generic error pages with correlation IDs.',
          references: ['https://cwe.mitre.org/data/definitions/209.html'],
          cvss_score: 5.3,
          cwe_ids: ['CWE-209'],
        });
      }

      // 6. Database error disclosure
      const dbMatches = DB_ERROR_PATTERNS.filter((p) => p.regex.test(body)).map((p) => p.label);
      if (dbMatches.length > 0) {
        findings.push({
          id: 'EXP-DB-001',
          title: 'Verbose Database Error Message Disclosed',
          category: 'Sensitive Information Exposure',
          severity: 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary: `Response discloses database engine error signatures: ${dbMatches.join(', ')}.`,
          evidence: {
            detected_db_errors: dbMatches,
          },
          evidence_references: [targetUrl, 'response_body.database_error'],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact:
            'Database error disclosures reveal SQL dialects, table/column structures, and query construction details.',
          remediation:
            'Log database exceptions securely server-side and return standardized error messages without SQL diagnostics.',
          references: ['https://cwe.mitre.org/data/definitions/209.html'],
          cvss_score: 5.3,
          cwe_ids: ['CWE-209'],
        });
      }

      // 7. Internal RFC1918 IP & internal hostname leaks
      if (inspectInternalIps) {
        const internalIps = new Set<string>();
        const internalHosts = new Set<string>();

        const inspectTextForInternal = (text: string) => {
          INTERNAL_IPV4_PATTERN.lastIndex = 0;
          let ipMatch: RegExpExecArray | null;
          while ((ipMatch = INTERNAL_IPV4_PATTERN.exec(text)) !== null) {
            const candidate = ipMatch[1];
            const idx = ipMatch.index;
            const prefix = text.slice(Math.max(0, idx - 12), idx);
            // Skip clear software version strings like "v10.0.1.2" or "version 10.2.0.1"
            if (/(?:v|version[\s:=]*)$/i.test(prefix)) continue;
            if (isValidIpv4Octets(candidate)) {
              internalIps.add(candidate);
              if (internalIps.size >= 8) break;
            }
          }

          INTERNAL_HOSTNAME_PATTERN.lastIndex = 0;
          let hostMatch: RegExpExecArray | null;
          while ((hostMatch = INTERNAL_HOSTNAME_PATTERN.exec(text)) !== null) {
            const h = hostMatch[1].toLowerCase();
            if (!h.endsWith('.sovaeye.local')) {
              internalHosts.add(h);
              if (internalHosts.size >= 8) break;
            }
          }
        };

        inspectTextForInternal(body);
        for (const [hdrName, hdrVal] of Object.entries(headersObj)) {
          if (hdrVal && hdrName !== 'date') {
            inspectTextForInternal(hdrVal);
          }
        }

        if (internalIps.size > 0 || internalHosts.size > 0) {
          findings.push({
            id: 'EXP-IP-001',
            title: 'Internal IP Address or Private Hostname Disclosed',
            category: 'Sensitive Information Exposure',
            severity: 'Low',
            status: 'Potential Risk',
            confidence: 'Medium',
            affected_url: targetUrl,
            result_status: 'warning',
            summary: `Observed internal network identifier(s) (${[
              ...Array.from(internalIps),
              ...Array.from(internalHosts),
            ]
              .slice(0, 5)
              .join(', ')}) in response headers or body.`,
            evidence: {
              internal_ips: Array.from(internalIps),
              internal_hostnames: Array.from(internalHosts),
            },
            evidence_references: [targetUrl, 'response.internal_network_indicators'],
            limitations: `${PASSIVE_SCOPE_LIMITATION} Numeric patterns can occasionally correspond to build identifiers or telemetry metadata.`,
            business_impact:
              'Leaked RFC1918 IP addresses and internal DNS names assist attackers in mapping internal infrastructure topology.',
            remediation:
              'Strip internal upstream host/IP headers at the ingress proxy and remove internal service names from public responses.',
            references: ['https://cwe.mitre.org/data/definitions/200.html'],
            cvss_score: 3.1,
            cwe_ids: ['CWE-200'],
          });
        }
      }

      // 8. Internal filesystem path disclosures
      FILESYSTEM_PATH_PATTERN.lastIndex = 0;
      const fsPaths = new Set<string>();
      let pathMatch: RegExpExecArray | null;
      while ((pathMatch = FILESYSTEM_PATH_PATTERN.exec(body)) !== null) {
        fsPaths.add(pathMatch[0].slice(0, 100));
        if (fsPaths.size >= 6) break;
      }
      if (fsPaths.size > 0) {
        findings.push({
          id: 'EXP-PATH-001',
          title: 'Internal Server Filesystem Path Disclosed',
          category: 'Sensitive Information Exposure',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: `Response exposes server filesystem path(s): ${Array.from(fsPaths).slice(0, 3).join(', ')}.`,
          evidence: {
            filesystem_paths: Array.from(fsPaths),
          },
          evidence_references: [targetUrl, 'response_body.filesystem_paths'],
          limitations: PASSIVE_SCOPE_LIMITATION,
          business_impact:
            'Reveals server directory structure and operating system layout useful for path traversal targeting.',
          remediation:
            'Sanitize error output and remove absolute server directory paths from HTTP responses.',
          references: ['https://cwe.mitre.org/data/definitions/209.html'],
          cvss_score: 3.1,
          cwe_ids: ['CWE-209'],
        });
      }

      // 9. Source map pointers, directory listings, and .env configuration exposure
      if (inspectSourceMaps) {
        const debugArtifacts: string[] = [];
        const sourceMaps: string[] = [];
        SOURCE_MAP_PATTERN.lastIndex = 0;
        let smMatch: RegExpExecArray | null;
        while ((smMatch = SOURCE_MAP_PATTERN.exec(body)) !== null) {
          sourceMaps.push(smMatch[1].slice(0, 120));
          if (sourceMaps.length >= 5) break;
        }
        if (sourceMaps.length > 0) debugArtifacts.push('source_map_references');

        const hasDirListing = DIRECTORY_LISTING_PATTERN.test(body);
        if (hasDirListing) debugArtifacts.push('directory_listing');

        ENV_DUMP_PATTERN.lastIndex = 0;
        const envMatches: string[] = [];
        let envMatch: RegExpExecArray | null;
        while ((envMatch = ENV_DUMP_PATTERN.exec(body)) !== null) {
          envMatches.push(redactContextSnippet(envMatch[0].replace(/=.*/, '=[REDACTED]')));
          if (envMatches.length >= 5) break;
        }
        if (envMatches.length > 0) debugArtifacts.push('dotenv_config_dump');

        if (debugArtifacts.length > 0) {
          const isHighRiskDebug = hasDirListing || envMatches.length > 0;
          findings.push({
            id: 'EXP-DBG-001',
            title: isHighRiskDebug
              ? 'Debug Configuration Dump or Directory Listing Exposed'
              : 'Client-Side JavaScript Source Map Reference Exposed',
            category: 'Sensitive Information Exposure',
            severity: isHighRiskDebug ? 'High' : 'Informational',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: isHighRiskDebug ? 'fail' : 'warning',
            summary: isHighRiskDebug
              ? `Detected high-risk debug artifact(s): ${debugArtifacts.join(', ')}.`
              : `Observed ${sourceMaps.length} sourceMappingURL pointer(s) referencing unminified client source maps.`,
            evidence: {
              artifact_types: debugArtifacts,
              source_map_urls: sourceMaps,
              directory_listing_detected: hasDirListing,
              redacted_env_keys: envMatches,
            },
            evidence_references: [targetUrl, 'response_body.debug_artifacts'],
            limitations: PASSIVE_SCOPE_LIMITATION,
            business_impact: isHighRiskDebug
              ? 'Public .env dumps or open directory listings expose configuration variables and non-public server files.'
              : 'Publicly reachable source maps allow third parties to inspect original unminified client source code and internal comments.',
            remediation: isHighRiskDebug
              ? 'Disable autoindex directory listings and block public web access to .env/configuration files immediately.'
              : 'Strip sourceMappingURL comments from production public bundles or restrict .map files to internal symbol servers.',
            references: ['https://cwe.mitre.org/data/definitions/540.html'],
            cvss_score: isHighRiskDebug ? 7.5 : 0.0,
            cwe_ids: ['CWE-540'],
          });
        }
      }
    }

    return { findings };
  },
};
