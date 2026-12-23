import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
} from '../types.ts';

const VALID_CONTACT_SCHEME = /^(mailto:|https:\/\/|tel:)/i;
const DIRECTIVE_LINE_PATTERN = /^([A-Za-z][A-Za-z0-9-]*)\s*:\s*(.+)$/;
const KNOWN_RFC9116_FIELDS = new Set([
  'contact',
  'expires',
  'encryption',
  'acknowledgments',
  'acknowledgements',
  'preferred-languages',
  'canonical',
  'policy',
  'hiring',
  'csaf',
]);

export const securityTxtPolicyScanner: ScannerPlugin = {
  id: 'security_txt_policy',
  name: 'RFC 9116 security.txt Policy',
  category: 'Security Disclosure Posture',
  version: '1.0.0',
  description:
    'Inspects the authorized origin security.txt snapshot for presence, required Contact and Expires directives, expiration validity, and RFC 9116 formatting compliance.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  aliases: ['custom_security_txt_policy'],
  configurationSchema: {
    expirationWarningDays: {
      type: 'number',
      label: 'Expiration Warning Threshold (Days)',
      description: 'Warn when security.txt Expires timestamp is within this many days of expiring.',
      default: 30,
      min: 1,
      max: 180,
    },
    requireCanonical: {
      type: 'boolean',
      label: 'Require Canonical Directive',
      description: 'Flag security.txt files that omit the recommended RFC 9116 Canonical field.',
      default: false,
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const warningDays =
      typeof settings.expirationWarningDays === 'number' &&
      Number.isFinite(settings.expirationWarningDays)
        ? Math.max(1, Math.min(180, Math.floor(settings.expirationWarningDays)))
        : 30;
    const requireCanonical = settings.requireCanonical === true;

    const snapshot = context.securityTxt;
    const defaultUrl = `${context.target.parsedUrl.origin}/.well-known/security.txt`;

    if (!snapshot) {
      return {
        findings: [
          {
            id: 'SECTXT-000',
            title: 'Insufficient security.txt Snapshot Evidence',
            category: 'Security Disclosure Posture',
            severity: 'Informational',
            status: 'Informational Observation',
            confidence: 'Low',
            affected_url: defaultUrl,
            result_status: 'insufficient_evidence',
            summary:
              'No security.txt snapshot was supplied in the current assessment context; unable to verify RFC 9116 disclosure posture.',
            evidence: {
              snapshot_available: false,
              expected_location: defaultUrl,
            },
            limitations: 'Central security.txt snapshot was not collected for this assessment.',
            business_impact: 'No vulnerability confirmed; evidence was not collected.',
            remediation:
              'Provide or enable authorized /.well-known/security.txt retrieval within target scope.',
            references: ['https://www.rfc-editor.org/rfc/rfc9116'],
            cvss_score: 0.0,
          },
        ],
      };
    }

    if (!snapshot.present) {
      return {
        findings: [
          {
            id: 'SECTXT-001',
            title: 'Missing RFC 9116 security.txt Disclosure Policy',
            category: 'Security Disclosure Posture',
            severity: 'Informational',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: snapshot.checkedUrls[0] || defaultUrl,
            summary:
              'Neither /.well-known/security.txt nor /security.txt returned a valid security disclosure policy.',
            evidence: {
              checked_urls: [...snapshot.checkedUrls],
              http_status: snapshot.statusCode,
              present: false,
            },
            business_impact:
              'External security researchers lack a standardized, machine-readable contact channel to report vulnerabilities responsibly.',
            remediation:
              'Publish an RFC 9116-compliant /.well-known/security.txt file with Contact and Expires directives.',
            references: ['https://www.rfc-editor.org/rfc/rfc9116'],
            cvss_score: 0.0,
            cwe_ids: ['CWE-1059'],
            owasp_categories: ['A05:2021-Security Misconfiguration'],
          },
        ],
      };
    }

    const policyUrl = snapshot.url || defaultUrl;
    const body = snapshot.body || '';
    const findings: ScannerFindingDraft[] = [];

    // Strip PGP signed wrapper headers if present while tracking formatting
    const rawLines = body.replace(/\r\n/g, '\n').split('\n');
    const fields: Record<string, string[]> = {};
    const malformedLines: string[] = [];
    let inPgpSignature = false;

    for (const rawLine of rawLines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      if (line.startsWith('-----BEGIN PGP SIGNATURE-----')) {
        inPgpSignature = true;
        continue;
      }
      if (line.startsWith('-----END PGP SIGNATURE-----')) {
        inPgpSignature = false;
        continue;
      }
      if (inPgpSignature || line.startsWith('-----BEGIN PGP SIGNED MESSAGE-----') || /^Hash:\s+/i.test(line)) {
        continue;
      }

      const match = line.match(DIRECTIVE_LINE_PATTERN);
      if (!match) {
        if (malformedLines.length < 5) malformedLines.push(line.slice(0, 100));
        continue;
      }
      const key = match[1].toLowerCase();
      const val = match[2].trim();
      if (!fields[key]) fields[key] = [];
      fields[key].push(val);
    }

    // Detect HTML error page mistakenly served with HTTP 200
    const looksLikeHtml = /<(!doctype|html|head|body)\b/i.test(body);
    if (looksLikeHtml) {
      findings.push({
        id: 'SECTXT-006',
        title: 'Invalid security.txt Format (HTML Document Returned)',
        category: 'Security Disclosure Posture',
        severity: 'Low',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: policyUrl,
        result_status: 'warning',
        summary: `Endpoint ${policyUrl} returned HTML markup instead of a plain-text RFC 9116 security.txt policy.`,
        evidence: {
          url: policyUrl,
          content_type: snapshot.contentType || null,
          sample_snippet: body.slice(0, 120),
        },
        business_impact:
          'Automated disclosure parsers cannot extract security contacts when HTML is returned for security.txt.',
        remediation:
          'Serve /.well-known/security.txt with Content-Type: text/plain; charset=utf-8 and valid RFC 9116 directives.',
        references: ['https://www.rfc-editor.org/rfc/rfc9116#section-3'],
        cvss_score: 0.0,
        cwe_ids: ['CWE-1059'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
      return { findings };
    }

    // 1. Required Contact directive
    const contacts = fields['contact'] || [];
    if (contacts.length === 0) {
      findings.push({
        id: 'SECTXT-002',
        title: 'security.txt Missing Required Contact Directive',
        category: 'Security Disclosure Posture',
        severity: 'Low',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: policyUrl,
        summary: 'Published security.txt does not contain a required Contact directive.',
        evidence: { url: policyUrl, observed_fields: Object.keys(fields) },
        business_impact:
          'Researchers cannot determine how to reach the security response team.',
        remediation:
          'Add at least one Contact: directive using mailto:, https://, or tel: URI syntax.',
        references: ['https://www.rfc-editor.org/rfc/rfc9116#section-2.5.3'],
        cvss_score: 2.0,
        cwe_ids: ['CWE-1059'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
    } else {
      const invalidContacts = contacts.filter((c) => !VALID_CONTACT_SCHEME.test(c));
      if (invalidContacts.length > 0) {
        findings.push({
          id: 'SECTXT-007',
          title: 'security.txt Contact Directive Uses Invalid URI Format',
          category: 'Security Disclosure Posture',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: policyUrl,
          result_status: 'warning',
          summary: `One or more Contact values omit required URI schemes (mailto:, https://, or tel:).`,
          evidence: { url: policyUrl, invalid_contacts: invalidContacts },
          business_impact:
            'Malformed Contact fields break automated disclosure tooling and violate RFC 9116.',
          remediation:
            'Format Contact values as full URIs (for example Contact: mailto:security@example.com or Contact: https://example.com/security).',
          references: ['https://www.rfc-editor.org/rfc/rfc9116#section-2.5.3'],
          cvss_score: 0.0,
        });
      }
    }

    // 2. Required Expires directive
    const expiresList = fields['expires'] || [];
    if (expiresList.length === 0) {
      findings.push({
        id: 'SECTXT-003',
        title: 'security.txt Missing Required Expires Directive',
        category: 'Security Disclosure Posture',
        severity: 'Low',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: policyUrl,
        summary: 'Published security.txt omits the mandatory RFC 9116 Expires directive.',
        evidence: { url: policyUrl, observed_fields: Object.keys(fields) },
        business_impact:
          'Without an Expires timestamp, consumers cannot determine whether security contact metadata is still maintained.',
        remediation:
          'Add an ISO-8601 Expires: directive (for example Expires: 2027-12-31T23:59:59.000Z) and renew it before expiry.',
        references: ['https://www.rfc-editor.org/rfc/rfc9116#section-2.5.5'],
        cvss_score: 2.0,
        cwe_ids: ['CWE-1059'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
    } else {
      const rawExp = expiresList[0];
      const expDate = new Date(rawExp);
      if (Number.isNaN(expDate.getTime())) {
        findings.push({
          id: 'SECTXT-008',
          title: 'security.txt Contains Invalid Expires Timestamp',
          category: 'Security Disclosure Posture',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: policyUrl,
          result_status: 'warning',
          summary: `Expires directive value '${rawExp}' is not a valid RFC 3339 / ISO-8601 date.`,
          evidence: { url: policyUrl, expires_value: rawExp },
          business_impact: 'Parsers cannot evaluate policy freshness when Expires is unparseable.',
          remediation:
            'Use an RFC 3339 timestamp with timezone offset (e.g. 2027-12-31T23:59:59Z).',
          references: ['https://www.rfc-editor.org/rfc/rfc9116#section-2.5.5'],
          cvss_score: 0.0,
        });
      } else {
        const nowMs = Date.now();
        const diffDays = Math.floor((expDate.getTime() - nowMs) / 86_400_000);
        if (expDate.getTime() <= nowMs) {
          findings.push({
            id: 'SECTXT-004',
            title: 'security.txt Policy Has Expired',
            category: 'Security Disclosure Posture',
            severity: 'Low',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: policyUrl,
            result_status: 'warning',
            summary: `security.txt Expires directive (${expDate.toISOString()}) is in the past.`,
            evidence: {
              url: policyUrl,
              expires_at: expDate.toISOString(),
              expired: true,
            },
            business_impact:
              'RFC 9116 states consumers should consider expired security.txt files stale and potentially untrustworthy.',
            remediation:
              'Review security contact details and update the Expires directive to a valid future timestamp (under 1 year recommended).',
            references: ['https://www.rfc-editor.org/rfc/rfc9116#section-2.5.5'],
            cvss_score: 2.0,
          });
        } else if (diffDays <= warningDays) {
          findings.push({
            id: 'SECTXT-004B',
            title: 'security.txt Policy Expiring Soon',
            category: 'Security Disclosure Posture',
            severity: 'Informational',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: policyUrl,
            result_status: 'warning',
            summary: `security.txt Expires directive (${expDate.toISOString()}) expires in ${diffDays} day(s) (threshold: ${warningDays} days).`,
            evidence: {
              url: policyUrl,
              expires_at: expDate.toISOString(),
              days_remaining: diffDays,
              warning_threshold_days: warningDays,
            },
            business_impact:
              'An approaching expiration may soon invalidate automated vulnerability disclosure discovery.',
            remediation: 'Schedule a review and renew the security.txt Expires timestamp.',
            references: ['https://www.rfc-editor.org/rfc/rfc9116#section-2.5.5'],
            cvss_score: 0.0,
          });
        }
      }
    }

    // 3. Formatting issues / unknown fields / optional Canonical check
    const unknownFields = Object.keys(fields).filter((k) => !KNOWN_RFC9116_FIELDS.has(k));
    if (malformedLines.length > 0 || (requireCanonical && !(fields['canonical']?.length > 0))) {
      findings.push({
        id: 'SECTXT-005',
        title: 'security.txt Formatting or Recommended Field Issue',
        category: 'Security Disclosure Posture',
        severity: 'Informational',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: policyUrl,
        summary:
          malformedLines.length > 0
            ? `Found ${malformedLines.length} malformed non-directive line(s) in security.txt.`
            : 'Configured policy requires a Canonical directive, which was not present in security.txt.',
        evidence: {
          url: policyUrl,
          malformed_lines: malformedLines,
          unknown_fields: unknownFields,
          canonical_present: Boolean(fields['canonical']?.length),
        },
        business_impact:
          'Formatting deviations may cause strict RFC 9116 parsers to reject or misinterpret disclosure instructions.',
        remediation:
          'Ensure every non-comment line follows RFC 9116 Key: Value syntax and include Canonical: https://<domain>/.well-known/security.txt.',
        references: ['https://www.rfc-editor.org/rfc/rfc9116'],
        cvss_score: 0.0,
      });
    }

    return { findings };
  },
};
