import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
} from '../types.ts';

const URL_FETCH_PARAMS = new Set([
  'url',
  'uri',
  'target',
  'target_url',
  'dest',
  'destination',
  'fetch',
  'fetch_url',
  'proxy',
  'proxy_url',
  'feed',
  'feed_url',
  'image_url',
  'img_url',
  'avatar_url',
  'endpoint',
  'source_url',
  'src_url',
  'load_url',
  'remote_url',
  'site',
  'host',
]);

const WEBHOOK_CALLBACK_PARAMS = new Set([
  'webhook',
  'webhook_url',
  'callback',
  'callback_url',
  'notify_url',
  'notification_url',
  'hook',
  'hook_url',
  'ping_url',
  'return_url',
  'redirect_uri',
  'postback',
  'postback_url',
]);

const SERVER_FETCH_ENDPOINT_PATTERN =
  /['"`](\/[a-z0-9_/-]*(?:proxy|fetch|webhook|callback|import-url|url-preview|link-preview|screenshot|render-url|oembed)[a-z0-9_/-]*(?:\?[^'"`\s<>]*)?)['"`]/gi;

const URL_CANDIDATE_PATTERN =
  /(?:href|action|src)\s*=\s*['"]([^'"<>]+)['"]/gi;

const FORM_INPUT_NAME_PATTERN =
  /<input\b[^>]*\bname\s*=\s*['"]([^'"]+)['"][^>]*>/gi;

export const ssrfPostureScanner: ScannerPlugin = {
  id: 'ssrf_posture',
  name: 'SSRF Posture',
  category: 'SSRF',
  version: '1.0.0',
  description:
    'Passively identifies URL-fetching parameters, webhook/callback inputs, and server-side URL processing endpoints that require strict outbound allowlisting without issuing internal probes.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  configurationSchema: {
    maxFindingsPerResponse: {
      type: 'number',
      label: 'Max Findings Per Response',
      description: 'Maximum SSRF posture findings emitted per inspected response.',
      default: 10,
      min: 1,
      max: 25,
    },
    customParameterNames: {
      type: 'string_list',
      label: 'Custom URL Parameter Names',
      description: 'Additional query or form parameter names to flag as potential URL-fetching inputs.',
      default: [],
      maxItems: 15,
      maxLength: 64,
      placeholder: 'e.g. upstream, origin_uri',
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const maxPerResp =
      typeof settings.maxFindingsPerResponse === 'number' &&
      Number.isFinite(settings.maxFindingsPerResponse)
        ? Math.max(1, Math.min(25, Math.floor(settings.maxFindingsPerResponse)))
        : 10;
    const customParams = Array.isArray(settings.customParameterNames)
      ? settings.customParameterNames.map((p) => String(p).trim().toLowerCase()).filter(Boolean)
      : [];
    const urlFetchSet = new Set([...URL_FETCH_PARAMS, ...customParams]);

    const findings: ScannerFindingDraft[] = [];
    const responses = context.responses.length > 0 ? context.responses : [context.primaryResponse];

    for (const response of responses) {
      if (context.signal.aborted) break;
      const baseUrl = response.url || context.target.url;
      const body = (response.body || '').slice(0, 200_000);
      let emittedForResp = 0;

      // Collect candidate URLs from response URL, discovered endpoints, and HTML attributes
      const candidateUrls = new Set<string>([baseUrl]);
      for (const ep of context.discoveredEndpoints || []) {
        if (ep?.url) candidateUrls.add(ep.url);
      }

      URL_CANDIDATE_PATTERN.lastIndex = 0;
      let attrMatch: RegExpExecArray | null;
      while ((attrMatch = URL_CANDIDATE_PATTERN.exec(body)) !== null) {
        const raw = attrMatch[1];
        if (!raw || raw.startsWith('#') || /^javascript:/i.test(raw)) continue;
        try {
          candidateUrls.add(new URL(raw, baseUrl).toString());
        } catch {
          // Skip malformed URLs
        }
      }

      const flaggedUrlParams = new Map<string, { url: string; param: string; sample: string }>();
      const flaggedWebhookParams = new Map<string, { url: string; param: string; sample: string }>();

      for (const candidate of candidateUrls) {
        if (context.signal.aborted) break;
        let parsed: URL;
        try {
          parsed = new URL(candidate);
        } catch {
          continue;
        }
        for (const [paramName, paramVal] of parsed.searchParams.entries()) {
          const lower = paramName.toLowerCase();
          const hasUrlValue = /^https?:\/\//i.test(paramVal.trim());
          if (WEBHOOK_CALLBACK_PARAMS.has(lower)) {
            const key = `${parsed.origin}${parsed.pathname}?${lower}`;
            if (!flaggedWebhookParams.has(key)) {
              flaggedWebhookParams.set(key, {
                url: candidate,
                param: paramName,
                sample: paramVal.slice(0, 120),
              });
            }
          } else if (urlFetchSet.has(lower) || (hasUrlValue && lower.length <= 32)) {
            const key = `${parsed.origin}${parsed.pathname}?${lower}`;
            if (!flaggedUrlParams.has(key)) {
              flaggedUrlParams.set(key, {
                url: candidate,
                param: paramName,
                sample: paramVal.slice(0, 120),
              });
            }
          }
        }
      }

      // Inspect HTML form input names for URL / webhook fields
      FORM_INPUT_NAME_PATTERN.lastIndex = 0;
      let inputMatch: RegExpExecArray | null;
      while ((inputMatch = FORM_INPUT_NAME_PATTERN.exec(body)) !== null) {
        const name = (inputMatch[1] || '').trim();
        const lower = name.toLowerCase();
        if (WEBHOOK_CALLBACK_PARAMS.has(lower)) {
          const key = `form:${baseUrl}:${lower}`;
          if (!flaggedWebhookParams.has(key)) {
            flaggedWebhookParams.set(key, { url: baseUrl, param: name, sample: '<form input>' });
          }
        } else if (urlFetchSet.has(lower)) {
          const key = `form:${baseUrl}:${lower}`;
          if (!flaggedUrlParams.has(key)) {
            flaggedUrlParams.set(key, { url: baseUrl, param: name, sample: '<form input>' });
          }
        }
      }

      for (const item of flaggedUrlParams.values()) {
        if (emittedForResp >= maxPerResp) break;
        emittedForResp += 1;
        findings.push({
          id: 'SSRF-001',
          title: `Potential SSRF-Prone URL Parameter '${item.param}' Observed`,
          category: 'SSRF',
          severity: 'Medium',
          status: 'Potential Risk',
          confidence: 'Medium',
          affected_url: item.url,
          summary: `Parameter '${item.param}' accepts or references a URL value and warrants server-side outbound allowlist review.`,
          evidence: {
            parameter: item.param,
            observed_value: item.sample,
            detection_method: 'passive_parameter_review',
          },
          business_impact:
            'If the server fetches user-supplied URLs without scheme/host allowlists and private-IP blocking, attackers may reach internal services or cloud metadata endpoints.',
          remediation:
            'Validate URL schemes (https only), enforce explicit domain allowlists, resolve and block RFC1918/loopback/link-local IPs at the transport layer, and disable unvalidated redirects.',
          references: [
            'https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html',
          ],
          cvss_score: 5.3,
          cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
          cwe_ids: ['CWE-918'],
          owasp_categories: ['A10:2021-Server-Side Request Forgery (SSRF)'],
        });
      }

      for (const item of flaggedWebhookParams.values()) {
        if (emittedForResp >= maxPerResp) break;
        emittedForResp += 1;
        findings.push({
          id: 'SSRF-002',
          title: `Webhook / Callback Parameter '${item.param}' Observed`,
          category: 'SSRF',
          severity: 'Medium',
          status: 'Potential Risk',
          confidence: 'Medium',
          affected_url: item.url,
          summary: `Observed webhook or callback parameter '${item.param}' which commonly triggers outbound server-side HTTP requests.`,
          evidence: {
            parameter: item.param,
            observed_value: item.sample,
            detection_method: 'passive_webhook_parameter_review',
          },
          business_impact:
            'Unvalidated webhook destinations can expose internal network services or leak sensitive metadata via server-initiated requests.',
          remediation:
            'Restrict webhook targets to verified HTTPS domains, block private/reserved IP ranges after DNS resolution, and sign outbound webhook payloads.',
          references: [
            'https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html',
          ],
          cvss_score: 5.3,
          cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
          cwe_ids: ['CWE-918'],
          owasp_categories: ['A10:2021-Server-Side Request Forgery (SSRF)'],
        });
      }

      // 3. Server-side URL processing endpoint indicators in scripts/markup
      SERVER_FETCH_ENDPOINT_PATTERN.lastIndex = 0;
      const endpointIndicators = new Set<string>();
      let epMatch: RegExpExecArray | null;
      while ((epMatch = SERVER_FETCH_ENDPOINT_PATTERN.exec(body)) !== null) {
        if (endpointIndicators.size >= 8) break;
        const pathRef = epMatch[1];
        if (!pathRef) continue;
        try {
          endpointIndicators.add(new URL(pathRef, baseUrl).toString());
        } catch {
          endpointIndicators.add(pathRef);
        }
      }

      if (endpointIndicators.size > 0 && emittedForResp < maxPerResp) {
        const list = Array.from(endpointIndicators);
        findings.push({
          id: 'SSRF-003',
          title: 'Server-Side URL Processing Endpoint Indicator Detected',
          category: 'SSRF',
          severity: 'Low',
          status: 'Potential Risk',
          confidence: 'Low',
          affected_url: list[0],
          summary: `Response references ${list.length} endpoint path(s) suggestive of server-side URL fetching or webhook processing.`,
          evidence: {
            endpoints: list,
            source_url: baseUrl,
          },
          business_impact:
            'Endpoints performing URL proxying, previews, or imports require strict egress filtering to prevent SSRF.',
          remediation:
            'Audit referenced endpoints to confirm egress network isolation, DNS-pinned IP validation, and strict target allowlists.',
          references: ['https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/'],
          cvss_score: 3.7,
          cwe_ids: ['CWE-918'],
          owasp_categories: ['A10:2021-Server-Side Request Forgery (SSRF)'],
        });
      }
    }

    return { findings };
  },
};
