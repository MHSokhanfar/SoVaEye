import type {
  DiscoveredEndpoint,
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
  ValidatedHttpResponse,
} from '../types.ts';

const WEBSOCKET_URL_PATTERN = /wss?:\/\/[^\s"'<>`\\)]+/gi;
const RELATIVE_WS_HINT_PATTERN =
  /(?:new\s+WebSocket\s*\(\s*['"`]([^'"`\s]+)['"`]|\bio\s*\(\s*['"`]([^'"`\s]+)['"`]|['"`](\/(?:ws|websocket|socket\.io|realtime|stream)[A-Za-z0-9/_-]*)['"`])/gi;
const HTML_COMMENT_PATTERN = /<!--[\s\S]*?-->/g;
const SENSITIVE_QUERY_PARAM_PATTERN =
  /([?&](?:token|jwt|auth|access_token|id_token|api_key|apikey|secret|session)=)([^&\s#]+)/gi;

const PASSIVE_WS_LIMITATION =
  'Evaluated passively against HTML/script markup, discovered crawl endpoints, and HTTP headers present in this snapshot. Active WebSocket upgrade probing, CSWSH Origin enforcement verification, and frame-level authentication testing were not executed.';

function redactSensitiveQueryParams(rawUrl: string): { redacted: string; matchedKeys: string[] } {
  const matchedKeys: string[] = [];
  const redacted = rawUrl.replace(
    SENSITIVE_QUERY_PARAM_PATTERN,
    (_full, prefix: string, _val: string) => {
      const key = prefix.slice(1, -1);
      if (!matchedKeys.includes(key)) matchedKeys.push(key);
      return `${prefix}[REDACTED]`;
    }
  );
  return { redacted, matchedKeys };
}

function isHandshakeResponse(response: ValidatedHttpResponse): boolean {
  const headers = response.headers || {};
  return (
    response.statusCode === 101 ||
    (headers['upgrade'] || '').toLowerCase() === 'websocket' ||
    Boolean(headers['sec-websocket-accept'])
  );
}

export const websocketSecurityScanner: ScannerPlugin = {
  id: 'websocket_security',
  name: 'WebSocket Security',
  category: 'WebSocket',
  version: '2.0.0',
  description:
    'Passively inspects multi-page response markup, scripts, and handshake/upgrade headers for plaintext ws:// endpoints, wss:// endpoint discovery, token query exposure, handshake security headers, and explicit insufficient-evidence reporting when no live handshake was observed.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  completeness: 'verified',
  configurationSchema: {
    maxFindingsPerPage: {
      type: 'number',
      description: 'Maximum plaintext ws:// endpoint findings emitted per response.',
      default: 3,
      min: 1,
      max: 20,
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const maxSetting = context.config.moduleSettings?.maxFindingsPerPage;
    const maxPerPage =
      typeof maxSetting === 'number' && Number.isFinite(maxSetting)
        ? Math.max(1, Math.min(20, Math.floor(maxSetting)))
        : 3;

    const responses: readonly ValidatedHttpResponse[] =
      context.responses && context.responses.length > 0
        ? context.responses
        : [context.primaryResponse];

    const findings: ScannerFindingDraft[] = [];
    const discoveredEndpoints: DiscoveredEndpoint[] = [];
    const seenDiscovered = new Set<string>();
    const wssEndpoints: string[] = [];
    const relativeHints: string[] = [];
    let observedHandshake = false;

    const addDiscovered = (url: string, source: DiscoveredEndpoint['source']) => {
      if (!url) return;
      const safeUrl = /^wss?:\/\//i.test(url) ? redactSensitiveQueryParams(url).redacted : url;
      if (seenDiscovered.has(safeUrl)) return;
      seenDiscovered.add(safeUrl);
      discoveredEndpoints.push({ url: safeUrl, source });
    };

    // Include any crawl-discovered WebSocket endpoints first if provided
    if (Array.isArray(context.crawl?.websocketEndpoints)) {
      for (const wsEp of context.crawl.websocketEndpoints) {
        const safeWsEp = redactSensitiveQueryParams(wsEp).redacted;
        addDiscovered(safeWsEp, 'crawl');
        if (safeWsEp.toLowerCase().startsWith('wss://')) {
          wssEndpoints.push(safeWsEp);
        }
      }
    }

    for (const response of responses) {
      if (context.signal.aborted) break;
      const respUrl = redactSensitiveQueryParams(response.url || context.target.url).redacted;
      const rawBody = (response.body || '').slice(0, 200_000);
      const bodyWithoutHtmlComments = rawBody.replace(HTML_COMMENT_PATTERN, '');

      // 1. Absolute ws:// and wss:// URL discovery
      WEBSOCKET_URL_PATTERN.lastIndex = 0;
      const rawMatches = bodyWithoutHtmlComments.match(WEBSOCKET_URL_PATTERN) || [];
      const uniqueWsUrls = Array.from(new Set(rawMatches));

      for (const wsUrl of uniqueWsUrls) {
        const safeWsUrl = redactSensitiveQueryParams(wsUrl).redacted;
        addDiscovered(safeWsUrl, 'script');
        if (safeWsUrl.toLowerCase().startsWith('wss://')) {
          wssEndpoints.push(safeWsUrl);
        }
      }

      // 2. Relative WebSocket client initialization hints
      RELATIVE_WS_HINT_PATTERN.lastIndex = 0;
      let relMatch: RegExpExecArray | null;
      while ((relMatch = RELATIVE_WS_HINT_PATTERN.exec(bodyWithoutHtmlComments)) !== null) {
        const candidate = (relMatch[1] || relMatch[2] || relMatch[3] || '').trim();
        if (!candidate || /^wss?:\/\//i.test(candidate)) continue;
        if (!relativeHints.includes(candidate)) {
          relativeHints.push(candidate);
          try {
            const resolved = new URL(candidate, respUrl).toString();
            addDiscovered(resolved, 'script');
          } catch {
            addDiscovered(candidate, 'script');
          }
        }
        if (relativeHints.length >= 10) break;
      }

      // 3. Plaintext ws:// findings (respecting maxPerPage)
      let pageFindingsCount = 0;
      for (const ws of uniqueWsUrls) {
        if (pageFindingsCount >= maxPerPage) break;
        if (ws.toLowerCase().startsWith('ws://')) {
          const { redacted } = redactSensitiveQueryParams(ws);
          findings.push({
            id: 'WS-TLS-001',
            title: 'Unencrypted WebSocket Endpoint (ws://) Referenced',
            category: 'WebSocket',
            severity: 'High',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: redacted,
            result_status: 'fail',
            summary: 'Page references a plaintext ws:// WebSocket endpoint without TLS encryption.',
            evidence: {
              websocket_url: redacted,
              tls_enabled: false,
              source_page: respUrl,
            },
            evidence_references: [redacted, respUrl],
            limitations: PASSIVE_WS_LIMITATION,
            business_impact:
              'Plaintext WebSocket traffic lacks transport confidentiality and integrity and can be intercepted or tampered with on the network.',
            remediation: 'Upgrade all WebSocket endpoints to TLS-encrypted wss://.',
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#websockets',
            ],
            cvss_score: 7.4,
            cwe_ids: ['CWE-319'],
          });
          pageFindingsCount += 1;
        }
      }

      // 4. Sensitive tokens passed in WebSocket URI query strings (strictly redacted)
      for (const ws of uniqueWsUrls) {
        if (findings.length >= maxPerPage && pageFindingsCount >= maxPerPage) break;
        const { redacted, matchedKeys } = redactSensitiveQueryParams(ws);
        if (matchedKeys.length > 0 && findings.length < maxPerPage) {
          findings.push({
            id: 'WS-AUTH-001',
            title: 'Authentication Token Passed in WebSocket URL Query String',
            category: 'WebSocket',
            severity: 'Medium',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: redacted,
            result_status: 'fail',
            summary: `WebSocket URL passes sensitive authentication parameter(s) [${matchedKeys.join(', ')}] in the query string.`,
            evidence: {
              redacted_websocket_url: redacted,
              sensitive_query_keys: matchedKeys,
              source_page: respUrl,
            },
            evidence_references: [respUrl, 'websocket.query_parameters'],
            redacted_evidence_excerpt: redacted.slice(0, 180),
            limitations: PASSIVE_WS_LIMITATION,
            business_impact:
              'Tokens in WebSocket URL query strings risk exposure in server logs, proxy caches, and browser history.',
            remediation:
              'Authenticate WebSocket sessions via short-lived one-time tickets or HttpOnly Secure cookies / authorization protocols rather than long-lived URL tokens.',
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html',
            ],
            cvss_score: 5.3,
            cwe_ids: ['CWE-598'],
          });
        }
      }

      // 5. Observed WebSocket HTTP 101 / Upgrade handshake header analysis
      if (isHandshakeResponse(response)) {
        observedHandshake = true;
        const headers = response.headers || {};
        const acao = (headers['access-control-allow-origin'] || '').trim();
        const acac = (headers['access-control-allow-credentials'] || '').trim().toLowerCase();
        const vary = (headers['vary'] || '').toLowerCase();

        if (acao === '*' || acao.toLowerCase() === 'null') {
          findings.push({
            id: 'WS-CORS-001',
            title: 'Permissive Cross-Origin Headers on WebSocket Upgrade Endpoint',
            category: 'WebSocket',
            severity: acao === '*' && acac === 'true' ? 'High' : 'Medium',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: respUrl,
            result_status: 'fail',
            summary: `WebSocket handshake endpoint sets Access-Control-Allow-Origin: ${acao}, indicating weak cross-origin trust posture.`,
            evidence: {
              status_code: response.statusCode,
              upgrade: headers['upgrade'] || null,
              'access-control-allow-origin': acao,
              'access-control-allow-credentials': acac || null,
            },
            evidence_references: [respUrl, 'response.headers.access-control-allow-origin'],
            limitations: PASSIVE_WS_LIMITATION,
            business_impact:
              'If the server also omits strict Origin header checks during upgrade, arbitrary websites can initiate Cross-Site WebSocket Hijacking (CSWSH).',
            remediation:
              'Validate the HTTP Origin header strictly on the server before returning 101 Switching Protocols and avoid wildcard/null CORS headers.',
            references: ['https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking'],
            cvss_score: acao === '*' && acac === 'true' ? 7.5 : 5.4,
            cwe_ids: ['CWE-346'],
          });
        }

        const wsCookies =
          response.setCookieHeaders && response.setCookieHeaders.length > 0
            ? response.setCookieHeaders
            : headers['set-cookie']
              ? [headers['set-cookie']]
              : [];
        const weakWsCookies = wsCookies.filter((cookie) => {
          const lower = cookie.toLowerCase();
          return !lower.includes('httponly') || !lower.includes('secure');
        });
        if (weakWsCookies.length > 0) {
          findings.push({
            id: 'WS-CK-001',
            title: 'WebSocket Handshake Issues Cookie Missing Security Attributes',
            category: 'WebSocket',
            severity: 'Medium',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: respUrl,
            result_status: 'fail',
            summary:
              'WebSocket upgrade response issues Set-Cookie header(s) missing Secure or HttpOnly flags.',
            evidence: {
              cookie_count: weakWsCookies.length,
              cookie_names: weakWsCookies.map((c) => c.split('=')[0]?.trim() || 'cookie'),
            },
            evidence_references: [respUrl, 'response.headers.set-cookie'],
            limitations: PASSIVE_WS_LIMITATION,
            business_impact:
              'Session cookies without Secure/HttpOnly/SameSite attributes increase Cross-Site WebSocket Hijacking and token theft exposure.',
            remediation:
              'Set Secure, HttpOnly, and SameSite=Strict (or Lax) on all cookies associated with WebSocket endpoints.',
            references: [
              'https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html',
            ],
            cvss_score: 5.3,
            cwe_ids: ['CWE-614', 'CWE-1004'],
          });
        }

        if (!headers['sec-websocket-protocol'] && !vary.includes('origin')) {
          findings.push({
            id: 'WS-PROTO-001',
            title: 'WebSocket Handshake Missing Vary: Origin and Subprotocol Negotiation Metadata',
            category: 'WebSocket',
            severity: 'Informational',
            status: 'Informational Observation',
            confidence: 'Medium',
            affected_url: respUrl,
            result_status: 'warning',
            summary:
              'Observed WebSocket handshake response omits both Sec-WebSocket-Protocol negotiation and Vary: Origin metadata.',
            evidence: {
              status_code: response.statusCode,
              sec_websocket_accept_present: Boolean(headers['sec-websocket-accept']),
              sec_websocket_protocol: headers['sec-websocket-protocol'] || null,
              vary: headers['vary'] || null,
            },
            evidence_references: [respUrl, 'response.headers'],
            limitations: PASSIVE_WS_LIMITATION,
            business_impact:
              'Origin-dependent upgrade responses without Vary: Origin risk intermediate caching issues; verify Origin allowlisting explicitly.',
            remediation:
              'Enforce server-side Origin header validation during upgrade and validate allowed Sec-WebSocket-Protocol subprotocols.',
            references: ['https://datatracker.ietf.org/doc/html/rfc6455'],
            cvss_score: 0.0,
          });
        }
      }
    }

    // 6. When encrypted wss:// or relative WS endpoints are discovered WITHOUT an observed handshake,
    // emit explicit insufficient_evidence rather than fabricating CSWSH / auth pass or fail.
    const uniqueWss = Array.from(new Set(wssEndpoints));
    const safeTargetUrl = redactSensitiveQueryParams(context.target.url).redacted;
    if (
      !observedHandshake &&
      (uniqueWss.length > 0 || relativeHints.length > 0) &&
      findings.length < maxPerPage
    ) {
      findings.push({
        id: 'WS-INSUFFICIENT',
        title: 'WebSocket Endpoints Discovered Without Observable Upgrade Handshake',
        category: 'WebSocket',
        severity: 'Informational',
        status: 'Informational Observation',
        confidence: 'Low',
        affected_url: uniqueWss[0] || discoveredEndpoints[0]?.url || safeTargetUrl,
        result_status: 'insufficient_evidence',
        summary: `Passively discovered ${uniqueWss.length} wss:// reference(s) and ${relativeHints.length} relative WebSocket hint(s), but no HTTP 101 Switching Protocols handshake was observed; Origin/CSWSH and WebSocket authentication enforcement could not be verified passively.`,
        evidence: {
          wss_endpoints: uniqueWss.slice(0, 10),
          relative_websocket_hints: relativeHints.slice(0, 10),
          handshake_observed: false,
        },
        evidence_references: uniqueWss.length > 0 ? uniqueWss.slice(0, 5) : [safeTargetUrl],
        limitations: PASSIVE_WS_LIMITATION,
        business_impact:
          'No vulnerability confirmed from discovery alone; server-side Origin checking and WebSocket authorization require handshake inspection.',
        remediation:
          'Verify that the WebSocket gateway enforces strict Origin allowlists and session/token authorization on every upgrade request.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html',
        ],
        cvss_score: 0.0,
      });
    }

    return {
      findings,
      discoveredEndpoints,
      metadata: {
        handshake_observed: observedHandshake,
        wss_endpoints_discovered: uniqueWss.length,
        relative_hints_discovered: relativeHints.length,
      },
    };
  },
};
