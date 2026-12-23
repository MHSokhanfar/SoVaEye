import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
} from '../types.ts';

const JWT_CANDIDATE_PATTERN =
  /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{6,})\.(eyJ[A-Za-z0-9_-]{6,})\.([A-Za-z0-9_-]*)(?![A-Za-z0-9_-])/g;

const BROWSER_STORAGE_TOKEN_PATTERN =
  /\b(localStorage|sessionStorage)\.setItem\s*\(\s*['"`]([^'"`]*(?:jwt|token|auth|access_token|id_token|refresh_token|bearer)[^'"`]*)['"`]/gi;

const DEFAULT_SENSITIVE_CLAIMS = [
  'password',
  'passwd',
  'secret',
  'api_key',
  'apikey',
  'private_key',
  'ssn',
  'credit_card',
  'card_number',
  'cvv',
];

const WEAK_ALGORITHMS = new Set(['none', 'hs1', 'rs1', 'md5']);

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  try {
    const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const jsonStr = Buffer.from(normalized + pad, 'base64').toString('utf8');
    const parsed = JSON.parse(jsonStr);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function redactJwt(headerSeg: string, payloadSeg: string, sigSeg: string): string {
  const sigPreview = sigSeg ? `[REDACTED:${sigSeg.length}chars]` : '[EMPTY_SIGNATURE]';
  return `${headerSeg.slice(0, 12)}...${payloadSeg.slice(0, 12)}...${sigPreview}`;
}

export interface InspectedJwtMetadata {
  readonly redactedToken: string;
  readonly alg: string;
  readonly weakAlgorithmOrUnsigned: boolean;
  readonly missingExp: boolean;
  readonly expired: boolean;
  readonly sensitiveClaimKeys: string[];
}

/**
 * Shared passive JWT metadata analyzer reused by api_security when inspecting
 * OpenAPI specification examples without duplicating jwt_security HTTP response findings.
 */
export function inspectJwtTokensInText(
  content: string,
  maxTokens = 5
): InspectedJwtMetadata[] {
  const results: InspectedJwtMetadata[] = [];
  const seen = new Set<string>();
  const nowSec = Math.floor(Date.now() / 1000);
  const pattern = new RegExp(JWT_CANDIDATE_PATTERN.source, 'g');
  let match: RegExpExecArray | null;

  while ((match = pattern.exec(content)) !== null) {
    if (results.length >= maxTokens) break;
    const [full, headerSeg, payloadSeg, sigSeg] = match;
    if (seen.has(full)) continue;
    const header = decodeBase64UrlJson(headerSeg);
    const payload = decodeBase64UrlJson(payloadSeg);
    if (!header || !payload) continue;
    seen.add(full);

    const alg = typeof header.alg === 'string' ? header.alg : 'unknown';
    const algLower = alg.toLowerCase();
    const payloadKeys = Object.keys(payload);
    const sensitiveClaimKeys = payloadKeys.filter((k) => {
      const lower = k.toLowerCase();
      return DEFAULT_SENSITIVE_CLAIMS.some(
        (needle) => lower === needle || (needle.length >= 3 && lower.includes(needle))
      );
    });

    results.push({
      redactedToken: redactJwt(headerSeg, payloadSeg, sigSeg),
      alg,
      weakAlgorithmOrUnsigned: WEAK_ALGORITHMS.has(algLower) || sigSeg.length === 0,
      missingExp: payload.exp === undefined,
      expired: typeof payload.exp === 'number' && Number.isFinite(payload.exp) && payload.exp <= nowSec,
      sensitiveClaimKeys,
    });
  }

  return results;
}

export const jwtSecurityScanner: ScannerPlugin = {
  id: 'jwt_security',
  name: 'JWT Security',
  category: 'JWT Security',
  version: '1.0.0',
  description:
    'Passively inspects validated HTTP responses for exposed JWTs, weak algorithm indicators, missing expiration claims, sensitive payload claims, and unsafe browser token storage patterns.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  configurationSchema: {
    maxTokensPerResponse: {
      type: 'number',
      label: 'Max Tokens Per Response',
      description: 'Maximum distinct JWT tokens analyzed per HTTP response.',
      default: 10,
      min: 1,
      max: 25,
    },
    flagMissingExpiration: {
      type: 'boolean',
      label: 'Flag Missing Expiration (exp)',
      description: 'Report accessible JWTs that omit the standard exp expiration claim.',
      default: true,
    },
    sensitiveClaimNames: {
      type: 'string_list',
      label: 'Additional Sensitive Claim Names',
      description: 'Extra JWT payload claim keys to flag if exposed in accessible responses.',
      default: [],
      maxItems: 15,
      maxLength: 64,
      placeholder: 'e.g. tax_id, internal_secret',
    },
    requireIssuerAndAudience: {
      type: 'boolean',
      label: 'Require iss and aud Claims',
      description: 'Report observed JWTs that omit either iss (issuer) or aud (audience) claims.',
      default: false,
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const maxTokens =
      typeof settings.maxTokensPerResponse === 'number' &&
      Number.isFinite(settings.maxTokensPerResponse)
        ? Math.max(1, Math.min(25, Math.floor(settings.maxTokensPerResponse)))
        : 10;
    const flagMissingExpiration = settings.flagMissingExpiration !== false;
    const requireIssAud = settings.requireIssuerAndAudience === true;
    const extraClaims = Array.isArray(settings.sensitiveClaimNames)
      ? settings.sensitiveClaimNames.map((c) => String(c).trim().toLowerCase()).filter(Boolean)
      : [];
    const sensitiveClaimSet = new Set([...DEFAULT_SENSITIVE_CLAIMS, ...extraClaims]);

    const findings: ScannerFindingDraft[] = [];
    const responses = context.responses.length > 0 ? context.responses : [context.primaryResponse];

    for (const response of responses) {
      if (context.signal.aborted) break;
      const targetUrl = response.url || context.target.url;

      // Combine searchable sources with location tagging
      const sources: Array<{ location: string; content: string }> = [
        { location: 'response_body', content: response.body || '' },
      ];
      for (const [hdrName, hdrVal] of Object.entries(response.headers || {})) {
        if (hdrVal && hdrVal.includes('eyJ')) {
          sources.push({ location: `header:${hdrName}`, content: hdrVal });
        }
      }

      const seenTokens = new Set<string>();
      let analyzedCount = 0;

      for (const src of sources) {
        if (context.signal.aborted || analyzedCount >= maxTokens) break;
        JWT_CANDIDATE_PATTERN.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = JWT_CANDIDATE_PATTERN.exec(src.content)) !== null) {
          if (context.signal.aborted || analyzedCount >= maxTokens) break;
          const [full, headerSeg, payloadSeg, sigSeg] = match;
          if (seenTokens.has(full)) continue;

          const header = decodeBase64UrlJson(headerSeg);
          const payload = decodeBase64UrlJson(payloadSeg);
          if (!header || !payload) continue;

          seenTokens.add(full);
          analyzedCount += 1;

          const alg = typeof header.alg === 'string' ? header.alg : 'unknown';
          const algLower = alg.toLowerCase();
          const redacted = redactJwt(headerSeg, payloadSeg, sigSeg);
          const payloadKeys = Object.keys(payload);

          const signatureLimitation =
            'Passive metadata inspection only; cryptographic JWT signature verification against server signing keys was not performed.';

          // 1. Exposed JWT in accessible response content
          findings.push({
            id: 'JWT-001',
            title: 'JWT Token Exposed in Accessible HTTP Response',
            category: 'JWT Security',
            severity: 'Medium',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: targetUrl,
            result_status: 'fail',
            summary: `An accessible JWT token (alg=${alg}) was observed in ${src.location}.`,
            evidence: {
              location: src.location,
              redacted_token: redacted,
              header_alg: alg,
              header_typ: typeof header.typ === 'string' ? header.typ : null,
              claim_keys: payloadKeys.slice(0, 20),
              signature_verified: false,
            },
            redacted_evidence_excerpt: redacted,
            limitations: signatureLimitation,
            business_impact:
              'Tokens embedded in public markup, scripts, or cacheable responses risk unintended disclosure and session replay.',
            remediation:
              'Deliver authentication tokens strictly via HttpOnly, Secure cookies or authenticated API exchanges with Cache-Control: no-store.',
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html',
            ],
            cvss_score: 5.3,
            cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
            cwe_ids: ['CWE-200'],
            owasp_categories: ['A02:2021-Cryptographic Failures', 'A07:2021-Identification and Authentication Failures'],
          });

          // 2. Weak token algorithm or empty signature indicator
          if (WEAK_ALGORITHMS.has(algLower) || sigSeg.length === 0) {
            findings.push({
              id: 'JWT-002',
              title: 'Weak or Unsigned JWT Algorithm Configuration Observed',
              category: 'JWT Security',
              severity: 'High',
              status: 'Confirmed',
              confidence: 'High',
              affected_url: targetUrl,
              result_status: 'fail',
              summary:
                sigSeg.length === 0
                  ? `Observable JWT uses alg='${alg}' with an empty signature segment.`
                  : `Observable JWT declares weak or unauthenticated algorithm '${alg}'.`,
              evidence: {
                location: src.location,
                redacted_token: redacted,
                header_alg: alg,
                signature_present: sigSeg.length > 0,
              },
              redacted_evidence_excerpt: redacted,
              limitations: signatureLimitation,
              business_impact:
                'Unsigned or weak JWT algorithms undermine token integrity and may allow unauthorized claim modification if accepted server-side.',
              remediation:
                'Enforce explicit strong asymmetric (RS256/ES256/EdDSA) or vetted HS256 algorithms server-side and reject alg=none or empty signatures.',
              references: ['https://datatracker.ietf.org/doc/html/rfc8725'],
              cvss_score: 7.5,
              cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
              cwe_ids: ['CWE-347'],
              owasp_categories: ['A07:2021-Identification and Authentication Failures'],
            });
          }

          // 3. Expiration (exp), Not-Before (nbf), and Issued-At (iat) claim validation
          const nowSec = Math.floor(Date.now() / 1000);
          const invalidTimeClaims: string[] = [];
          if (payload.exp !== undefined && (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp))) {
            invalidTimeClaims.push('exp');
          }
          if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf))) {
            invalidTimeClaims.push('nbf');
          }
          if (payload.iat !== undefined && (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat))) {
            invalidTimeClaims.push('iat');
          }

          if (invalidTimeClaims.length > 0) {
            findings.push({
              id: 'JWT-008',
              title: 'JWT Contains Invalid Non-Numeric NumericDate Claim(s)',
              category: 'JWT Security',
              severity: 'Medium',
              status: 'Confirmed',
              confidence: 'High',
              affected_url: targetUrl,
              result_status: 'fail',
              summary: `Observed JWT uses invalid non-numeric value(s) for RFC 7519 NumericDate claim(s): ${invalidTimeClaims.join(', ')}.`,
              evidence: {
                location: src.location,
                redacted_token: redacted,
                invalid_numeric_claims: invalidTimeClaims,
              },
              redacted_evidence_excerpt: redacted,
              limitations: signatureLimitation,
              business_impact:
                'Malformed temporal claims can bypass naive expiration checks or cause inconsistent authorization decisions.',
              remediation:
                'Emit integer UNIX epoch seconds for exp, nbf, and iat claims per RFC 7519 and reject non-numeric claims during verification.',
              references: ['https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.4'],
              cvss_score: 5.3,
              cwe_ids: ['CWE-613'],
            });
          } else if (typeof payload.exp === 'number' && payload.exp <= nowSec) {
            findings.push({
              id: 'JWT-006',
              title: 'Expired JWT (exp) Exposed in HTTP Response',
              category: 'JWT Security',
              severity: 'Low',
              status: 'Confirmed',
              confidence: 'High',
              affected_url: targetUrl,
              result_status: 'warning',
              summary: `Observed JWT expired on ${new Date(payload.exp * 1000).toISOString()} (${nowSec - Math.floor(payload.exp)}s ago).`,
              evidence: {
                location: src.location,
                redacted_token: redacted,
                exp: payload.exp,
                expired_at: new Date(payload.exp * 1000).toISOString(),
              },
              redacted_evidence_excerpt: redacted,
              limitations: signatureLimitation,
              business_impact:
                'Leaving stale or expired JWTs in accessible responses/scripts still leaks embedded claims and invites replay if servers fail to enforce exp.',
              remediation:
                'Remove stale tokens from public responses and verify strict server-side exp validation.',
              references: ['https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.4'],
              cvss_score: 2.6,
              cwe_ids: ['CWE-613'],
            });
          } else if (flagMissingExpiration && payload.exp === undefined) {
            findings.push({
              id: 'JWT-003',
              title: 'JWT Token Missing Expiration (exp) Claim',
              category: 'JWT Security',
              severity: 'Medium',
              status: 'Confirmed',
              confidence: 'High',
              affected_url: targetUrl,
              result_status: 'fail',
              summary: 'Observed JWT payload does not include an exp (expiration time) claim.',
              evidence: {
                location: src.location,
                redacted_token: redacted,
                has_exp: false,
                has_iat: payload.iat !== undefined,
                claim_keys: payloadKeys.slice(0, 20),
              },
              redacted_evidence_excerpt: redacted,
              limitations: signatureLimitation,
              business_impact:
                'Tokens without expiration timestamps remain valid indefinitely unless explicit server-side revocation lists are maintained.',
              remediation:
                'Include a short-lived exp claim on all issued JWTs and enforce strict expiration validation on every protected endpoint.',
              references: ['https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.4'],
              cvss_score: 5.3,
              cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
              cwe_ids: ['CWE-613'],
              owasp_categories: ['A07:2021-Identification and Authentication Failures'],
            });
          }

          if (typeof payload.nbf === 'number' && Number.isFinite(payload.nbf) && payload.nbf > nowSec + 300) {
            findings.push({
              id: 'JWT-007',
              title: 'JWT Not-Before (nbf) Claim Set in the Future',
              category: 'JWT Security',
              severity: 'Informational',
              status: 'Informational Observation',
              confidence: 'High',
              affected_url: targetUrl,
              result_status: 'warning',
              summary: `Observed JWT has an nbf claim active in the future (${new Date(payload.nbf * 1000).toISOString()}).`,
              evidence: {
                location: src.location,
                redacted_token: redacted,
                nbf: payload.nbf,
                active_at: new Date(payload.nbf * 1000).toISOString(),
              },
              redacted_evidence_excerpt: redacted,
              limitations: signatureLimitation,
              business_impact:
                'Tokens issued with unexpected future nbf timestamps indicate clock skew or pre-provisioned credentials.',
              remediation:
                'Synchronize token issuer clocks via NTP and verify nbf enforcement on resource servers.',
              references: ['https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.5'],
              cvss_score: 0.0,
            });
          }

          // 3b. Missing/empty/ambiguous iss & aud claims
          const issVal = payload.iss;
          const audVal = payload.aud;
          const invalidIss =
            (issVal !== undefined && (typeof issVal !== 'string' || !issVal.trim())) ||
            (requireIssAud && issVal === undefined);
          const invalidAud =
            (audVal !== undefined &&
              ((typeof audVal === 'string' && !audVal.trim()) ||
                (Array.isArray(audVal) && (audVal.length === 0 || audVal.some((a) => typeof a !== 'string' || !a.trim()))) ||
                (typeof audVal !== 'string' && !Array.isArray(audVal)))) ||
            (requireIssAud && audVal === undefined);

          if (invalidIss || invalidAud) {
            findings.push({
              id: 'JWT-009',
              title: 'Missing, Empty, or Ambiguous JWT Issuer/Audience (iss/aud) Claims',
              category: 'JWT Security',
              severity: 'Low',
              status: 'Confirmed',
              confidence: 'High',
              affected_url: targetUrl,
              result_status: 'warning',
              summary: `Observed JWT has invalid or missing issuer/audience scoping (${[
                invalidIss ? 'iss' : null,
                invalidAud ? 'aud' : null,
              ]
                .filter(Boolean)
                .join(', ')}).`,
              evidence: {
                location: src.location,
                redacted_token: redacted,
                invalid_or_missing_iss: invalidIss,
                invalid_or_missing_aud: invalidAud,
              },
              redacted_evidence_excerpt: redacted,
              limitations: signatureLimitation,
              business_impact:
                'Tokens lacking explicit issuer and audience validation increase cross-service token confusion and replay risks.',
              remediation:
                'Set non-empty iss and specific aud claims on issued tokens and validate both against expected identifiers server-side.',
              references: ['https://datatracker.ietf.org/doc/html/rfc8725#section-3.9'],
              cvss_score: 3.1,
              cwe_ids: ['CWE-287'],
            });
          }

          // 4. Sensitive claims exposed in accessible payload
          const matchedSensitiveKeys = payloadKeys.filter((k) => {
            const lower = k.toLowerCase();
            if (sensitiveClaimSet.has(lower)) return true;
            return Array.from(sensitiveClaimSet).some(
              (needle) => needle.length >= 3 && lower.includes(needle)
            );
          });
          if (matchedSensitiveKeys.length > 0) {
            findings.push({
              id: 'JWT-004',
              title: 'Sensitive Claims Exposed in Unencrypted JWT Payload',
              category: 'JWT Security',
              severity: 'High',
              status: 'Confirmed',
              confidence: 'High',
              affected_url: targetUrl,
              result_status: 'fail',
              summary: `Base64-decoded JWT payload exposes sensitive claim key(s): ${matchedSensitiveKeys.join(', ')}.`,
              evidence: {
                location: src.location,
                redacted_token: redacted,
                sensitive_claim_keys: matchedSensitiveKeys,
              },
              redacted_evidence_excerpt: redacted,
              limitations: signatureLimitation,
              business_impact:
                'Standard JWS JWT payloads are Base64URL-encoded rather than encrypted; any party with token access can read embedded sensitive fields.',
              remediation:
                'Remove secrets, passwords, and sensitive PII from JWT payloads, or use JWE encryption and minimal opaque subject identifiers.',
              references: ['https://datatracker.ietf.org/doc/html/rfc8725#section-3.11'],
              cvss_score: 7.5,
              cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
              cwe_ids: ['CWE-312', 'CWE-200'],
              owasp_categories: ['A02:2021-Cryptographic Failures'],
            });
          }
        }
      }

      // 5. Potentially unsafe browser token storage patterns in scripts
      const body = response.body || '';
      BROWSER_STORAGE_TOKEN_PATTERN.lastIndex = 0;
      const storageMatches: Array<{ storage: string; key: string }> = [];
      let sMatch: RegExpExecArray | null;
      while ((sMatch = BROWSER_STORAGE_TOKEN_PATTERN.exec(body)) !== null) {
        if (storageMatches.length >= 5) break;
        storageMatches.push({ storage: sMatch[1], key: sMatch[2] });
      }
      if (storageMatches.length > 0) {
        findings.push({
          id: 'JWT-005',
          title: 'Potentially Unsafe Browser Web Storage Token Pattern Detected',
          category: 'JWT Security',
          severity: 'Medium',
          status: 'Potential Risk',
          confidence: 'Medium',
          affected_url: targetUrl,
          summary: `Client-side script stores authentication/token key(s) in Web Storage (${storageMatches
            .map((m) => `${m.storage}['${m.key}']`)
            .join(', ')}).`,
          evidence: {
            storage_writes: storageMatches,
          },
          business_impact:
            'Tokens persisted in localStorage or sessionStorage are readable by any JavaScript executing in the page origin, increasing exposure if XSS occurs.',
          remediation:
            'Prefer HttpOnly, Secure, SameSite cookies for session tokens or keep short-lived tokens in isolated in-memory closures with strict CSP.',
          references: [
            'https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage',
          ],
          cvss_score: 5.4,
          cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
          cwe_ids: ['CWE-922'],
          owasp_categories: ['A07:2021-Identification and Authentication Failures'],
        });
      }
    }

    return { findings };
  },
};
