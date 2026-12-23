import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
} from '../types.ts';

const WEAK_SIGNATURE_PATTERN = /(md2|md4|md5|sha1|sha-1)/i;
const DEPRECATED_TLS_PROTOCOLS = new Set(['sslv2', 'sslv3', 'tlsv1', 'tlsv1.0', 'tlsv1.1']);
const BROKEN_CIPHER_PATTERN = /(?:^|[-_])(NULL|EXPORT|EXP|DES|3DES|RC4|RC2|IDEA|SEED|MD5|ANON|ADH|AECDH)(?:$|[-_])/i;
const STRONG_AEAD_PFS_PATTERN = /(?:TLS_AES_|TLS_CHACHA20_|(?:ECDHE|DHE)[^]*(?:GCM|POLY1305|CCM))/i;
const NON_PFS_OR_CBC_PATTERN = /(?:^TLS_RSA_|^AES(?:128|256)-|CBC|DES-CBC3|-SHA$)/i;

function matchDnsPattern(pattern: string, hostname: string): boolean {
  const p = pattern.trim().toLowerCase();
  const h = hostname.trim().toLowerCase();
  if (!p || !h) return false;
  if (p === h) return true;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // .example.com
    const hostParts = h.split('.');
    const patternParts = p.split('.');
    return hostParts.length === patternParts.length && h.endsWith(suffix);
  }
  return false;
}

function certificateMatchesHostname(
  hostname: string,
  subjectAltName?: string | null,
  subjectCn?: string | null
): boolean {
  const sanEntries: string[] = [];
  if (subjectAltName) {
    for (const part of subjectAltName.split(',')) {
      const trimmed = part.trim();
      if (/^DNS:/i.test(trimmed)) {
        sanEntries.push(trimmed.slice(4).trim());
      } else if (/^IP Address:/i.test(trimmed)) {
        sanEntries.push(trimmed.slice(11).trim());
      }
    }
  }
  if (sanEntries.length > 0) {
    return sanEntries.some((entry) => matchDnsPattern(entry, hostname));
  }
  if (subjectCn) {
    return matchDnsPattern(subjectCn, hostname);
  }
  return false;
}

export const tlsCertificateSecurityScanner: ScannerPlugin = {
  id: 'tls_certificate_security',
  name: 'TLS Certificate Security',
  category: 'TLS Security',
  version: '1.0.0',
  description:
    'Inspects validated TLS connection certificate snapshots for expiration, hostname mismatch, certificate chain issues, weak signature algorithms, deprecated TLS protocols, and missing certificate metadata.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  configurationSchema: {
    expiryWarningDays: {
      type: 'number',
      label: 'Certificate Expiry Warning (Days)',
      description: 'Emit a warning when a valid certificate expires within this many days.',
      default: 30,
      min: 7,
      max: 180,
    },
    minimumTlsVersion: {
      type: 'enum',
      label: 'Minimum TLS Protocol Version',
      description: 'Lowest acceptable negotiated TLS protocol version.',
      enum: ['TLSv1.2', 'TLSv1.3'],
      default: 'TLSv1.2',
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const warningDays =
      typeof settings.expiryWarningDays === 'number' &&
      Number.isFinite(settings.expiryWarningDays)
        ? Math.max(7, Math.min(180, Math.floor(settings.expiryWarningDays)))
        : 30;
    const minimumTls = settings.minimumTlsVersion === 'TLSv1.3' ? 'TLSv1.3' : 'TLSv1.2';

    const targetUrl = context.target.url;

    // Plaintext HTTP target
    if (context.target.protocol !== 'https:') {
      return {
        findings: [
          {
            id: 'TLS-000',
            title: 'Target Served Over Unencrypted HTTP (No TLS)',
            category: 'TLS Security',
            severity: 'High',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            summary: `Target URL '${targetUrl}' uses plaintext http:// without TLS transport encryption.`,
            evidence: { protocol: context.target.protocol, tls_enabled: false },
            business_impact:
              'Traffic between clients and the server is vulnerable to passive interception and active tampering.',
            remediation:
              'Enable HTTPS with a valid CA-signed TLS certificate, redirect HTTP to HTTPS, and enable HSTS.',
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
            ],
            cvss_score: 7.4,
            cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
            cwe_ids: ['CWE-319'],
            owasp_categories: ['A02:2021-Cryptographic Failures'],
          },
        ],
      };
    }

    const cert = context.tlsCertificate;
    if (!cert || !cert.available) {
      return {
        findings: [
          {
            id: 'TLS-INSUFFICIENT',
            title: 'Insufficient TLS Certificate Evidence in Assessment Context',
            category: 'TLS Security',
            severity: 'Informational',
            status: 'Informational Observation',
            confidence: 'Low',
            affected_url: targetUrl,
            result_status: 'insufficient_evidence',
            summary:
              cert?.unavailableReason ||
              'Trustworthy TLS peer certificate metadata was not available in the current assessment context; certificate validity was not inferred.',
            evidence: {
              tls_snapshot_available: false,
              reason: cert?.unavailableReason || 'no_tls_snapshot_supplied',
              hostname: context.target.hostname,
            },
            limitations:
              'No live peer TLS handshake snapshot was available; protocol/cipher/chain trust were not evaluated.',
            business_impact: 'No vulnerability confirmed; TLS handshake inspection did not occur.',
            remediation:
              'Run against an authorized live HTTPS endpoint where the central TLS snapshot collector can inspect the peer certificate.',
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
            ],
            cvss_score: 0.0,
          },
        ],
      };
    }

    const findings: ScannerFindingDraft[] = [];
    const subjectCn = cert.subject?.CN || null;

    // 1. Missing certificate metadata
    const missingMetadata: string[] = [];
    if (!cert.subject || Object.keys(cert.subject).length === 0) missingMetadata.push('subject');
    if (!cert.issuer || Object.keys(cert.issuer).length === 0) missingMetadata.push('issuer');
    if (!cert.validFrom) missingMetadata.push('validFrom');
    if (!cert.validTo) missingMetadata.push('validTo');
    if (!cert.subjectAltName) missingMetadata.push('subjectAltName');

    if (missingMetadata.length > 0) {
      findings.push({
        id: 'TLS-005',
        title: 'TLS Certificate Missing Expected Metadata Fields',
        category: 'TLS Security',
        severity: 'Low',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: targetUrl,
        summary: `Observed TLS certificate snapshot lacks expected metadata field(s): ${missingMetadata.join(', ')}.`,
        evidence: {
          missing_fields: missingMetadata,
          subject: cert.subject || null,
          issuer: cert.issuer || null,
          subject_alt_name: cert.subjectAltName || null,
        },
        business_impact:
          'Modern TLS clients require Subject Alternative Name (SAN) and complete validity metadata to verify server identity.',
        remediation:
          'Issue an X.509v3 certificate containing complete Subject, Issuer, validity dates, and DNS SAN entries.',
        references: ['https://datatracker.ietf.org/doc/html/rfc5280'],
        cvss_score: 3.1,
        cwe_ids: ['CWE-295'],
        owasp_categories: ['A02:2021-Cryptographic Failures'],
      });
    }

    // 2. Expiration & near-expiration checks
    if (cert.validTo) {
      const validToDate = new Date(cert.validTo);
      const validFromDate = cert.validFrom ? new Date(cert.validFrom) : null;
      const nowMs = Date.now();

      if (Number.isNaN(validToDate.getTime())) {
        findings.push({
          id: 'TLS-005B',
          title: 'TLS Certificate Contains Unparseable Expiration Metadata',
          category: 'TLS Security',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'Medium',
          affected_url: targetUrl,
          result_status: 'warning',
          summary: `TLS certificate validTo value '${cert.validTo}' could not be parsed as a valid timestamp.`,
          evidence: { valid_to: cert.validTo },
          business_impact: 'Certificate expiry cannot be reliably monitored.',
          remediation: 'Inspect the deployed X.509 certificate dates and reissue if malformed.',
          references: ['https://datatracker.ietf.org/doc/html/rfc5280'],
          cvss_score: 2.0,
          cwe_ids: ['CWE-295'],
        });
      } else if (validToDate.getTime() <= nowMs) {
        findings.push({
          id: 'TLS-001',
          title: 'TLS Certificate Has Expired',
          category: 'TLS Security',
          severity: 'High',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary: `TLS certificate for '${cert.hostname}' expired on ${validToDate.toISOString()}.`,
          evidence: {
            hostname: cert.hostname,
            valid_from: cert.validFrom || null,
            valid_to: validToDate.toISOString(),
            expired: true,
          },
          business_impact:
            'Browsers and API clients reject expired certificates, causing service outages or pressuring users to bypass TLS warnings.',
          remediation:
            'Immediately renew and deploy a valid TLS certificate and automate renewal (e.g. via ACME).',
          references: ['https://cwe.mitre.org/data/definitions/298.html'],
          cvss_score: 7.4,
          cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
          cwe_ids: ['CWE-298'],
          owasp_categories: ['A02:2021-Cryptographic Failures'],
        });
      } else {
        const daysRemaining = Math.floor((validToDate.getTime() - nowMs) / 86_400_000);
        if (daysRemaining <= warningDays) {
          findings.push({
            id: 'TLS-001B',
            title: 'TLS Certificate Expiring Soon',
            category: 'TLS Security',
            severity: 'Medium',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: 'warning',
            summary: `TLS certificate for '${cert.hostname}' expires in ${daysRemaining} day(s) (${validToDate.toISOString()}), within the ${warningDays}-day warning window.`,
            evidence: {
              hostname: cert.hostname,
              valid_to: validToDate.toISOString(),
              days_remaining: daysRemaining,
              warning_threshold_days: warningDays,
            },
            business_impact:
              'Impending certificate expiration risks unplanned TLS failures and downtime.',
            remediation: 'Renew the certificate and verify automated rotation before expiration.',
            references: ['https://cwe.mitre.org/data/definitions/298.html'],
            cvss_score: 4.3,
            cwe_ids: ['CWE-298'],
            owasp_categories: ['A02:2021-Cryptographic Failures'],
          });
        }
      }

      if (validFromDate && !Number.isNaN(validFromDate.getTime()) && validFromDate.getTime() > nowMs) {
        findings.push({
          id: 'TLS-001C',
          title: 'TLS Certificate Not Yet Valid',
          category: 'TLS Security',
          severity: 'High',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary: `TLS certificate validity begins in the future (${validFromDate.toISOString()}).`,
          evidence: {
            hostname: cert.hostname,
            valid_from: validFromDate.toISOString(),
          },
          business_impact: 'TLS clients reject certificates whose NotBefore date is in the future.',
          remediation: 'Verify server clock synchronization and reissue a currently valid certificate.',
          references: ['https://cwe.mitre.org/data/definitions/298.html'],
          cvss_score: 6.5,
          cwe_ids: ['CWE-298'],
        });
      }
    }

    // 3. Hostname mismatch
    const hostMatches = certificateMatchesHostname(
      cert.hostname || context.target.hostname,
      cert.subjectAltName,
      subjectCn
    );
    const hasMismatchError = Boolean(
      cert.authorizationError &&
        /ERR_TLS_CERT_ALTNAME_INVALID|HOSTNAME|ALTNAME/i.test(cert.authorizationError)
    );
    if ((cert.subjectAltName || subjectCn) && (!hostMatches || hasMismatchError)) {
      findings.push({
        id: 'TLS-002',
        title: 'TLS Certificate Hostname Mismatch',
        category: 'TLS Security',
        severity: 'High',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: targetUrl,
        summary: `Presented TLS certificate does not match target hostname '${cert.hostname}'.`,
        evidence: {
          target_hostname: cert.hostname,
          subject_cn: subjectCn,
          subject_alt_name: cert.subjectAltName || null,
          authorization_error: cert.authorizationError || null,
        },
        business_impact:
          'Hostname mismatches prevent clients from authenticating server identity and indicate misconfigured SNI or certificates.',
        remediation: `Deploy a certificate whose Subject Alternative Name (SAN) includes '${cert.hostname}'.`,
        references: ['https://cwe.mitre.org/data/definitions/297.html'],
        cvss_score: 7.4,
        cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
        cwe_ids: ['CWE-297'],
        owasp_categories: ['A02:2021-Cryptographic Failures'],
      });
    }

    // 4. Certificate chain / trust issues
    if (!cert.authorized || cert.selfSigned) {
      findings.push({
        id: 'TLS-003',
        title: cert.selfSigned
          ? 'Self-Signed TLS Certificate Observed'
          : 'TLS Certificate Chain Validation Failure',
        category: 'TLS Security',
        severity: 'High',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: targetUrl,
        summary: cert.selfSigned
          ? 'Peer presented a self-signed TLS certificate not trusted by standard public CAs.'
          : `TLS certificate chain failed trust validation (${cert.authorizationError || 'untrusted chain'}).`,
        evidence: {
          authorized: cert.authorized,
          authorization_error: cert.authorizationError || null,
          self_signed: Boolean(cert.selfSigned),
          chain_length: cert.chainLength ?? null,
          issuer: cert.issuer || null,
        },
        business_impact:
          'Untrusted or incomplete certificate chains expose clients to man-in-the-middle risks and cause strict clients to fail connections.',
        remediation:
          'Deploy a certificate issued by a trusted Certificate Authority and serve the complete intermediate certificate chain.',
        references: ['https://cwe.mitre.org/data/definitions/295.html'],
        cvss_score: 7.4,
        cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
        cwe_ids: ['CWE-295'],
        owasp_categories: ['A02:2021-Cryptographic Failures'],
      });
    }

    // 5. Weak signature algorithm, deprecated TLS protocol, or weak negotiated cipher suite
    const sigAlg = cert.signatureAlgorithm || '';
    if (sigAlg && WEAK_SIGNATURE_PATTERN.test(sigAlg)) {
      findings.push({
        id: 'TLS-006',
        title: `Weak TLS Certificate Signature Algorithm (${sigAlg})`,
        category: 'TLS Security',
        severity: 'High',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: targetUrl,
        result_status: 'fail',
        summary: `TLS certificate uses deprecated/weak signature algorithm '${sigAlg}'.`,
        evidence: {
          signature_algorithm: sigAlg,
          protocol: cert.protocol,
        },
        business_impact:
          'MD5 and SHA-1 certificate signatures are cryptographically broken and susceptible to collision attacks.',
        remediation:
          'Reissue the certificate using SHA-256 (or SHA-384/ECDSA) signature algorithms.',
        references: ['https://cwe.mitre.org/data/definitions/327.html'],
        cvss_score: 7.4,
        cwe_ids: ['CWE-327'],
        owasp_categories: ['A02:2021-Cryptographic Failures'],
      });
    }

    const proto = (cert.protocol || '').trim();
    const protoLower = proto.toLowerCase();
    const isBelowMinimum =
      DEPRECATED_TLS_PROTOCOLS.has(protoLower) ||
      (minimumTls === 'TLSv1.3' && protoLower === 'tlsv1.2');
    if (proto && isBelowMinimum) {
      const isDeprecated = DEPRECATED_TLS_PROTOCOLS.has(protoLower);
      findings.push({
        id: 'TLS-004',
        title: isDeprecated
          ? `Deprecated TLS Protocol Negotiated (${proto})`
          : `TLS Protocol Below Configured Policy (${proto} < ${minimumTls})`,
        category: 'TLS Security',
        severity: isDeprecated ? 'High' : 'Low',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: targetUrl,
        result_status: isDeprecated ? 'fail' : 'warning',
        summary: `Connection negotiated '${proto}', below configured minimum '${minimumTls}'.`,
        evidence: {
          negotiated_protocol: proto,
          minimum_required_protocol: minimumTls,
          cipher: cert.cipherName || null,
        },
        business_impact:
          'Legacy TLS versions lack modern AEAD ciphers and are vulnerable to protocol downgrade attacks.',
        remediation: `Configure the TLS terminator to require ${minimumTls} or newer and disable SSLv3/TLS 1.0/TLS 1.1.`,
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
        ],
        cvss_score: isDeprecated ? 7.4 : 2.6,
        cwe_ids: ['CWE-327'],
        owasp_categories: ['A02:2021-Cryptographic Failures'],
      });
    }

    // 6. Cipher-suite classification strictly from observed negotiated cipherName (never fabricated)
    const cipherName = (cert.cipherName || '').trim();
    if (cipherName) {
      const isBrokenCipher = BROKEN_CIPHER_PATTERN.test(cipherName);
      const isStrongAead = STRONG_AEAD_PFS_PATTERN.test(cipherName);
      const isWeakLegacy = !isStrongAead && NON_PFS_OR_CBC_PATTERN.test(cipherName);

      if (isBrokenCipher || isWeakLegacy) {
        findings.push({
          id: 'TLS-007',
          title: isBrokenCipher
            ? `Broken or Legacy TLS Cipher Suite Negotiated (${cipherName})`
            : `Weak or Non-Forward-Secret TLS Cipher Suite Negotiated (${cipherName})`,
          category: 'TLS Security',
          severity: isBrokenCipher ? 'High' : 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: targetUrl,
          result_status: 'fail',
          summary: isBrokenCipher
            ? `Single TLS handshake negotiated broken/deprecated cipher '${cipherName}'.`
            : `Single TLS handshake negotiated legacy CBC or static RSA cipher '${cipherName}' without modern AEAD/PFS guarantees.`,
          evidence: {
            cipher_name: cipherName,
            protocol: cert.protocol || null,
            classification: isBrokenCipher ? 'broken_legacy_cipher' : 'non_aead_or_static_kex',
          },
          limitations:
            'Evaluates only the cipher suite negotiated during the inspected handshake rather than full multi-cipher enumeration.',
          business_impact:
            'Weak ciphers or non-PFS key exchanges expose encrypted sessions to cryptanalytic downgrade or historical key compromise.',
          remediation:
            'Prefer TLS 1.3 cipher suites and ECDHE+AEAD (AES-GCM / ChaCha20-Poly1305) ciphers while disabling RC4, 3DES, CBC-SHA1, and static RSA suites.',
          references: [
            'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
          ],
          cvss_score: isBrokenCipher ? 7.4 : 5.3,
          cwe_ids: ['CWE-326', 'CWE-327'],
          owasp_categories: ['A02:2021-Cryptographic Failures'],
        });
      }
    }

    return { findings };
  },
};
