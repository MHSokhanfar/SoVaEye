import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
} from '../types.ts';

function parseDmarcTags(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const part of record.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    tags[trimmed.slice(0, eq).trim().toLowerCase()] = trimmed.slice(eq + 1).trim();
  }
  return tags;
}

function countSpfLookupMechanisms(spf: string): number {
  const tokens = spf.split(/\s+/).slice(1);
  let count = 0;
  for (const tok of tokens) {
    const clean = tok.replace(/^[+\-~?]/, '').toLowerCase();
    if (
      clean.startsWith('include:') ||
      clean === 'a' ||
      clean.startsWith('a:') ||
      clean.startsWith('a/') ||
      clean === 'mx' ||
      clean.startsWith('mx:') ||
      clean.startsWith('mx/') ||
      clean === 'ptr' ||
      clean.startsWith('ptr:') ||
      clean.startsWith('exists:') ||
      clean.startsWith('redirect=')
    ) {
      count += 1;
    }
  }
  return count;
}

export const dnsSecurityPostureScanner: ScannerPlugin = {
  id: 'dns_security_posture',
  name: 'DNS Security Posture',
  category: 'DNS Security',
  version: '1.0.0',
  description:
    'Inspects validated DNS snapshots (without brute-force enumeration) for missing or weak SPF and DMARC records, missing DKIM records for explicitly known selectors, and unsafe DNS posture.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  configurationSchema: {
    expectedDmarcPolicy: {
      type: 'enum',
      label: 'Expected DMARC Policy',
      description: 'Minimum DMARC enforcement policy expected on the domain.',
      enum: ['quarantine', 'reject'],
      default: 'quarantine',
    },
    dkimSelectors: {
      type: 'string_list',
      label: 'Known DKIM Selectors (Optional)',
      description:
        'Explicitly known DKIM selectors to verify (never enumerates arbitrary selectors; max 5).',
      default: [],
      maxItems: 5,
      maxLength: 63,
      pattern: '^[a-zA-Z0-9._-]{1,63}$',
      placeholder: 'e.g. selector1, google',
    },
    expectedOrganizationDomain: {
      type: 'string',
      label: 'Expected Organization Domain (Optional)',
      description: 'Optional override domain label documented in evidence when assessing a subdomain.',
      default: '',
      maxLength: 128,
      placeholder: 'e.g. example.com',
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const expectedDmarcPolicy =
      settings.expectedDmarcPolicy === 'reject' ? 'reject' : 'quarantine';
    const configuredSelectors = Array.isArray(settings.dkimSelectors)
      ? settings.dkimSelectors.map((s) => String(s).trim()).filter(Boolean)
      : [];
    const expectedOrgDomain =
      typeof settings.expectedOrganizationDomain === 'string'
        ? settings.expectedOrganizationDomain.trim()
        : '';

    const targetUrl = context.target.url;
    const dnsSnap = context.dnsSnapshot;

    if (!dnsSnap || !dnsSnap.available) {
      return {
        findings: [
          {
            id: 'DNS-INSUFFICIENT',
            title: 'Insufficient DNS Snapshot Evidence in Assessment Context',
            category: 'DNS Security',
            severity: 'Informational',
            status: 'Informational Observation',
            confidence: 'Low',
            affected_url: targetUrl,
            result_status: 'insufficient_evidence',
            summary:
              dnsSnap?.unavailableReason ||
              'DNS record snapshots were not available for this target; SPF/DMARC/DKIM posture was not fabricated.',
            evidence: {
              dns_snapshot_available: false,
              reason: dnsSnap?.unavailableReason || 'no_dns_snapshot_supplied',
              hostname: context.target.hostname,
            },
            limitations: 'Non-enumerating DNS snapshot was unavailable in this execution context.',
            business_impact: 'No vulnerability confirmed; DNS telemetry was unavailable.',
            remediation:
              'Run against an authorized public hostname where non-enumerating DNS TXT/DMARC/CAA lookups are permitted.',
            references: ['https://www.rfc-editor.org/rfc/rfc7208', 'https://www.rfc-editor.org/rfc/rfc7489'],
            cvss_score: 0.0,
          },
        ],
      };
    }

    const findings: ScannerFindingDraft[] = [];
    const domain = dnsSnap.domain || context.target.hostname;
    const txtRecords = Array.isArray(dnsSnap.txtRecords) ? dnsSnap.txtRecords : [];
    const dmarcRecords = Array.isArray(dnsSnap.dmarcRecords) ? dnsSnap.dmarcRecords : [];
    const dkimMap = dnsSnap.dkimRecords || {};
    const caaRecords = Array.isArray(dnsSnap.caaRecords) ? dnsSnap.caaRecords : [];

    // 1. SPF evaluation
    const spfRecords = txtRecords.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
    if (spfRecords.length === 0) {
      findings.push({
        id: 'DNS-001',
        title: `Missing SPF TXT Record on '${domain}'`,
        category: 'DNS Security',
        severity: 'Medium',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: targetUrl,
        summary: `No v=spf1 TXT record was observed for domain '${domain}'.`,
        evidence: {
          domain,
          expected_organization_domain: expectedOrgDomain || null,
          txt_record_count: txtRecords.length,
          spf_records: [],
        },
        business_impact:
          'Without SPF, receiving mail servers cannot verify which hosts are authorized to send mail for the domain, increasing spoofing risk.',
        remediation:
          'Publish a single SPF TXT record authorizing legitimate mail senders and ending with -all (or ~all during rollout).',
        references: ['https://www.rfc-editor.org/rfc/rfc7208'],
        cvss_score: 4.3,
        cwe_ids: ['CWE-290'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
    } else {
      if (spfRecords.length > 1) {
        findings.push({
          id: 'DNS-007',
          title: `Multiple SPF TXT Records Published on '${domain}'`,
          category: 'DNS Security',
          severity: 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary: `Observed ${spfRecords.length} v=spf1 TXT records; RFC 7208 mandates a PermError when multiple SPF records exist.`,
          evidence: { domain, spf_records: spfRecords },
          business_impact:
            'Mail receivers treat multiple SPF records as a permanent error (PermError), effectively disabling SPF enforcement.',
          remediation: 'Merge all authorized mail senders into a single valid v=spf1 TXT record.',
          references: ['https://www.rfc-editor.org/rfc/rfc7208#section-3.2'],
          cvss_score: 4.3,
          cwe_ids: ['CWE-290'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      }

      const primarySpf = spfRecords[0].trim();
      const lowerSpf = primarySpf.toLowerCase();
      const hasPlusAll = /(?:^|\s)\+all(?:\s|$)/i.test(primarySpf) || /(?:^|\s)all(?:\s|$)/i.test(primarySpf);
      const hasNeutralAll = /(?:^|\s)\?all(?:\s|$)/i.test(primarySpf);
      const hasPtr = /(?:^|\s)[+\-~?]?ptr(?::|\s|$)/i.test(primarySpf);
      const lookupCount = countSpfLookupMechanisms(primarySpf);

      if (hasPlusAll || hasNeutralAll || hasPtr || lookupCount > 10) {
        const issues: string[] = [];
        if (hasPlusAll) issues.push('permits all senders (+all / all)');
        if (hasNeutralAll) issues.push('uses neutral ?all policy');
        if (hasPtr) issues.push('uses deprecated ptr mechanism');
        if (lookupCount > 10) issues.push(`exceeds RFC 7208 10-DNS-lookup limit (${lookupCount} mechanisms)`);

        findings.push({
          id: 'DNS-002',
          title: `Weak or Misconfigured SPF Policy on '${domain}'`,
          category: 'DNS Security',
          severity: hasPlusAll ? 'High' : 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          summary: `SPF record on '${domain}' has policy weaknesses: ${issues.join('; ')}.`,
          evidence: {
            domain,
            spf_record: primarySpf,
            issues,
            dns_lookup_mechanisms: lookupCount,
            has_plus_all: hasPlusAll,
            has_neutral_all: hasNeutralAll,
            has_deprecated_ptr: hasPtr,
          },
          business_impact:
            'Permissive (+all/?all) or broken (>10 lookups) SPF records allow unauthorized senders to spoof the domain.',
          remediation:
            'Tighten the SPF qualifier to -all (or ~all), remove deprecated ptr mechanisms, and keep DNS-querying mechanisms at or below 10.',
          references: ['https://www.rfc-editor.org/rfc/rfc7208'],
          cvss_score: hasPlusAll ? 6.5 : 4.3,
          cwe_ids: ['CWE-290'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      }
    }

    // 2. DMARC evaluation
    const validDmarc = dmarcRecords.filter((r) => /^v=DMARC1\b/i.test(r.trim()));
    if (validDmarc.length === 0) {
      findings.push({
        id: 'DNS-003',
        title: `Missing DMARC Policy Record (_dmarc.${domain})`,
        category: 'DNS Security',
        severity: 'Medium',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: targetUrl,
        summary: `No v=DMARC1 TXT record was observed at _dmarc.${domain}.`,
        evidence: {
          domain,
          dmarc_query: `_dmarc.${domain}`,
          dmarc_records: dmarcRecords,
        },
        business_impact:
          'Without DMARC, receiving mail providers have no alignment enforcement policy or aggregate spoof reporting.',
        remediation: `Publish a TXT record at _dmarc.${domain} starting with v=DMARC1; p=${expectedDmarcPolicy}; rua=mailto:dmarc@${domain}.`,
        references: ['https://www.rfc-editor.org/rfc/rfc7489'],
        cvss_score: 4.3,
        cwe_ids: ['CWE-290'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
    } else {
      const record = validDmarc[0].trim();
      const tags = parseDmarcTags(record);
      const policy = (tags['p'] || '').toLowerCase();
      const pct = tags['pct'] !== undefined ? Number(tags['pct']) : 100;

      const policyWeak =
        !policy ||
        policy === 'none' ||
        (expectedDmarcPolicy === 'reject' && policy === 'quarantine');
      const partialPct = Number.isFinite(pct) && pct < 100;

      if (policyWeak || partialPct) {
        findings.push({
          id: 'DNS-004',
          title: `Weak DMARC Enforcement Policy on '${domain}'`,
          category: 'DNS Security',
          severity: policy === 'none' || !policy ? 'Medium' : 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          summary: `DMARC record specifies p=${policy || 'missing'}${partialPct ? ` with pct=${pct}%` : ''}, below expected enforcement '${expectedDmarcPolicy}'.`,
          evidence: {
            domain,
            dmarc_record: record,
            observed_policy: policy || null,
            expected_policy: expectedDmarcPolicy,
            pct,
          },
          business_impact:
            'A monitoring-only (p=none) or partial-percentage DMARC policy does not instruct receivers to quarantine or reject spoofed emails.',
          remediation: `Advance the DMARC policy to p=${expectedDmarcPolicy} with pct=100 once legitimate mail flows pass SPF/DKIM alignment.`,
          references: ['https://www.rfc-editor.org/rfc/rfc7489'],
          cvss_score: policy === 'none' || !policy ? 4.3 : 2.6,
          cwe_ids: ['CWE-290'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      }
    }

    // 3. DKIM evaluation strictly for explicitly known/provided selectors
    const selectorsToCheck = Array.from(
      new Set([...configuredSelectors, ...Object.keys(dkimMap)])
    );
    for (const selector of selectorsToCheck) {
      if (context.signal.aborted) break;
      const records = dkimMap[selector] || [];
      const hasValidDkim = records.some((r) => /v=DKIM1/i.test(r) || /\bp=[A-Za-z0-9+/=]{16,}/.test(r));
      if (!hasValidDkim) {
        findings.push({
          id: 'DNS-005',
          title: `Missing or Empty DKIM Record for Known Selector '${selector}'`,
          category: 'DNS Security',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          summary: `Configured DKIM selector '${selector}._domainkey.${domain}' did not return a valid DKIM public key record.`,
          evidence: {
            domain,
            selector,
            dkim_host: `${selector}._domainkey.${domain}`,
            observed_records: records,
          },
          business_impact:
            'Missing or revoked DKIM selector keys prevent cryptographic verification of signed outbound messages.',
          remediation: `Publish a valid DKIM TXT record with a >=2048-bit RSA or Ed25519 public key at ${selector}._domainkey.${domain}.`,
          references: ['https://www.rfc-editor.org/rfc/rfc6376'],
          cvss_score: 3.1,
          cwe_ids: ['CWE-290'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      }
    }

    // 4. CAA posture with explicit error/timeout distinction & RFC 8659 parent-domain inheritance
    if (dnsSnap.caaStatus === 'error' || dnsSnap.caaStatus === 'timeout') {
      findings.push({
        id: 'DNS-008',
        title: `DNS CAA Lookup Unverified on '${domain}' (${dnsSnap.caaStatus})`,
        category: 'DNS Security',
        severity: 'Informational',
        status: 'Informational Observation',
        confidence: 'Low',
        affected_url: targetUrl,
        result_status: 'insufficient_evidence',
        summary: `DNS CAA lookup for '${domain}' encountered a ${dnsSnap.caaStatus} condition (${dnsSnap.caaError || 'resolver failure'}); missing-CAA status cannot be concluded.`,
        evidence: {
          domain,
          caa_status: dnsSnap.caaStatus,
          caa_error: dnsSnap.caaError || null,
        },
        limitations: 'CAA resolver lookup did not complete cleanly; record presence remains unverified.',
        business_impact: 'No vulnerability confirmed; DNS CAA query did not succeed.',
        remediation:
          'Verify authoritative DNS connectivity for CAA queries and re-run DNS verification.',
        references: ['https://www.rfc-editor.org/rfc/rfc8659'],
        cvss_score: 0.0,
      });
    } else if (dnsSnap.caaRecords !== undefined && caaRecords.length === 0) {
      const parentHasCaa =
        Boolean(dnsSnap.parentDomain) &&
        Array.isArray(dnsSnap.parentCaaRecords) &&
        dnsSnap.parentCaaRecords.length > 0;

      if (!parentHasCaa) {
        findings.push({
          id: 'DNS-006',
          title: `Missing DNS CAA Record on '${domain}'`,
          category: 'DNS Security',
          severity: 'Informational',
          status: 'Informational Observation',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: dnsSnap.parentDomain
            ? `No DNS CAA records were observed on '${domain}' or its parent domain '${dnsSnap.parentDomain}'.`
            : `No DNS Certification Authority Authorization (CAA) records were observed for '${domain}'.`,
          evidence: {
            domain,
            caa_records: [],
            caa_status: dnsSnap.caaStatus || 'empty',
            parent_domain_checked: dnsSnap.parentDomain || null,
            parent_caa_records: dnsSnap.parentCaaRecords || [],
          },
          limitations: dnsSnap.parentDomain
            ? `Checked '${domain}' and parent '${dnsSnap.parentDomain}' only; deeper CNAME/delegation chains were not crawled.`
            : 'Checked the target domain directly; subdomain-level CAA delegation was not enumerated.',
          business_impact:
            'Without CAA records, any publicly trusted Certificate Authority is permitted to issue certificates for the domain.',
          remediation:
            'Publish DNS CAA records restricting TLS certificate issuance strictly to authorized CAs.',
          references: ['https://www.rfc-editor.org/rfc/rfc8659'],
          cvss_score: 0.0,
          cwe_ids: ['CWE-16'],
          owasp_categories: ['A05:2021-Security Misconfiguration'],
        });
      }
    }

    return { findings };
  },
};
