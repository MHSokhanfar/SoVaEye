import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
  ValidatedHttpResponse,
} from '../types.ts';
import {
  MAX_SPEC_INPUT_BYTES,
  redactSecretsInString,
  redactUrlSecrets,
} from './specSafety.ts';

const MAX_BODY_INSPECT_CHARS = 200_000;
export const INERT_XSS_CANARY_REGEX = /^[a-z0-9]{12,24}$/;

const XSS_PASSIVE_LIMITATION =
  'Evaluated passively against observed HTTP responses, optional supplied static client source evidence, and (only if explicitly enabled under the standard profile) inert alphanumeric reflection markers. Reflection or DOM sink presence does not by itself prove executable XSS; no script payloads, event handlers, or persistent submissions were sent.';

const SENSITIVE_PARAM_NAMES = new Set([
  'token',
  'jwt',
  'auth',
  'access_token',
  'id_token',
  'refresh_token',
  'api_key',
  'apikey',
  'secret',
  'password',
  'passwd',
  'pwd',
  'key',
  'session',
  'session_id',
  'sid',
  'csrf',
  'csrf_token',
  'state',
  'code',
]);

const IGNORED_PASSIVE_VALUES = new Set([
  'true',
  'false',
  'null',
  'none',
  'auto',
  'default',
  'asc',
  'desc',
  'home',
  'index',
  'login',
  'page',
  'list',
  'view',
  'edit',
  'http',
  'https',
  'json',
  'html',
  'text',
  'utf8',
  'utf-8',
]);

export type ReflectionOutputContext =
  | 'html_text'
  | 'html_attribute_quoted'
  | 'html_attribute_unquoted'
  | 'html_event_handler'
  | 'url_attribute'
  | 'javascript_string'
  | 'javascript_code'
  | 'json_or_plain_text';

interface ReflectionFindingDetail {
  readonly url: string;
  readonly parameter: string;
  readonly source: 'passive_query' | 'inert_canary';
  readonly context: ReflectionOutputContext;
  readonly unencodedSpecialChars: boolean;
  readonly excerpt: string;
}

interface DomSinkMatch {
  readonly sink: string;
  readonly sourceLabel: string;
  readonly correlatedSources: string[];
  readonly excerpt: string;
}

interface StoredContentIndicator {
  readonly indicator: string;
  readonly sourceLabel: string;
  readonly excerpt: string;
}

const DOM_SINK_RULES: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'Element.innerHTML assignment', regex: /\.\s*innerHTML\s*(?:\+?=)/g },
  { label: 'Element.outerHTML assignment', regex: /\.\s*outerHTML\s*(?:\+?=)/g },
  { label: 'document.write / writeln', regex: /\bdocument\.(?:write|writeln)\s*\(/g },
  { label: 'Element.insertAdjacentHTML', regex: /\.\s*insertAdjacentHTML\s*\(/g },
  { label: 'React dangerouslySetInnerHTML', regex: /\bdangerouslySetInnerHTML\s*(?:=|:)/g },
  { label: 'Vue v-html / Angular [innerHTML]', regex: /(?:\bv-html\s*=|\[innerHTML\]\s*=)/g },
  { label: 'jQuery .html() sink', regex: /\$\([^)]{1,80}\)\s*\.\s*html\s*\([^)]+\)/g },
  { label: 'Dynamic eval / Function execution', regex: /\b(?:eval\s*\(|new\s+Function\s*\()/g },
  {
    label: 'DOM URL navigation sink (location assignment)',
    regex: /\b(?:window\.)?location(?:\.href\s*=|\.(?:assign|replace)\s*\()/g,
  },
];

const DOM_UNTRUSTED_SOURCE_RULES: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'location.search', regex: /\b(?:window\.)?location\.search\b/ },
  { label: 'location.hash', regex: /\b(?:window\.)?location\.hash\b/ },
  { label: 'location.href', regex: /\b(?:window\.)?location\.href\b/ },
  { label: 'document.URL', regex: /\bdocument\.URL\b/ },
  { label: 'document.referrer', regex: /\bdocument\.referrer\b/ },
  { label: 'URLSearchParams', regex: /\bnew\s+URLSearchParams\b/ },
  { label: 'window.name', regex: /\bwindow\.name\b/ },
  { label: 'postMessage event.data', regex: /\b(?:event|evt|e|msg)\.data\b/ },
];

const UNESCAPED_TEMPLATE_RULES: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'Handlebars/Mustache raw triple-stache {{{...}}}', regex: /\{\{\{\s*[A-Za-z0-9_.-]{1,60}\s*\}\}\}/g },
  { label: 'Jinja2/Django/Twig |safe raw filter', regex: /\{\{\s*[A-Za-z0-9_.-]{1,60}\s*\|\s*safe\b/g },
  { label: 'EJS unescaped output <%- ... %>', regex: /<%-\s*[^%]{1,80}%>/g },
  { label: 'Thymeleaf unescaped th:utext', regex: /\bth:utext\s*=\s*['"][^'"]{1,80}['"]/g },
  { label: 'Razor @Html.Raw unescaped output', regex: /@Html\.Raw\s*\(/g },
];

const STORED_HTML_SCRIPT_INDICATOR_RULES: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'Raw <script> tag inside stored content', regex: /<script\b[^>]*>[\s\S]{0,160}<\/script>/i },
  { label: 'Inline event handler in stored markup', regex: /<[a-z][a-z0-9]{0,16}\b[^>]{0,140}\bon(?:error|load|click|mouseover|focus|mouseenter)\s*=/i },
  { label: 'javascript: URI in stored content', regex: /\b(?:href|src|action)\s*=\s*['"]?\s*javascript:/i },
  { label: 'Raw <svg>/<iframe srcdoc> in stored content', regex: /<(?:svg\b[^>]*on[a-z]+\s*=|iframe\b[^>]*srcdoc\s*=)/i },
];

function stripCodeComments(code: string): string {
  // Remove HTML comments, single-line // comments (excluding http:// / https://), and /* ... */ block comments
  return code
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/(^|[^:\\])\/\/[^\r\n]*/g, '$1 ');
}

function htmlEncode(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function hasSpecialXssChars(value: string): boolean {
  return /[<>"'`]|javascript:/i.test(value);
}

function isLikelyHtmlContent(contentType: string, body: string): boolean {
  const ct = (contentType || '').toLowerCase();
  if (ct.includes('html') || ct.includes('xhtml') || ct.includes('svg') || ct.includes('xml')) {
    return true;
  }
  if (!ct && /<(?:!doctype\s+html|html|head|body|div|script|input|form|a\b)/i.test(body.slice(0, 1200))) {
    return true;
  }
  return false;
}

/**
 * Classifies the exact HTML / Attribute / URL / JavaScript output context at `matchIndex`
 * inside a bounded HTML/response document.
 */
export function classifyReflectionContext(
  body: string,
  matchIndex: number,
  contentType: string
): ReflectionOutputContext {
  if (!isLikelyHtmlContent(contentType, body)) {
    const ct = (contentType || '').toLowerCase();
    if (ct.includes('javascript') || ct.includes('ecmascript')) {
      return isInsideQuotedJsString(body, 0, matchIndex) ? 'javascript_string' : 'javascript_code';
    }
    return 'json_or_plain_text';
  }

  const before = body.slice(0, matchIndex);

  // 1. Check whether we are inside a <script>...</script> block
  const lastScriptOpen = before.toLowerCase().lastIndexOf('<script');
  const lastScriptClose = before.toLowerCase().lastIndexOf('</script');
  if (lastScriptOpen !== -1 && lastScriptOpen > lastScriptClose) {
    const scriptTagEnd = before.indexOf('>', lastScriptOpen);
    if (scriptTagEnd !== -1 && scriptTagEnd < matchIndex) {
      return isInsideQuotedJsString(body, scriptTagEnd + 1, matchIndex)
        ? 'javascript_string'
        : 'javascript_code';
    }
  }

  // 2. Check whether we are inside an HTML tag <tag ...>
  const lastLt = before.lastIndexOf('<');
  const lastGt = before.lastIndexOf('>');
  if (lastLt !== -1 && lastLt > lastGt) {
    const tagFragment = before.slice(lastLt);
    // Look for the nearest attribute assignment `attrName = ...` supporting nested quotes in JS event handlers
    const attrMatch = /([a-zA-Z0-9_:-]+)\s*=\s*(?:"[^"<>]*$|'[^'<>]*$|[^\s'"<>]*$)/.exec(tagFragment);
    if (attrMatch) {
      const attrName = attrMatch[1].toLowerCase();
      const afterEq = tagFragment.slice(attrMatch.index + attrMatch[1].length).replace(/^\s*=\s*/, '');
      const quote = afterEq.startsWith('"') || afterEq.startsWith("'") ? afterEq[0] : '';
      if (/^on[a-z]{2,24}$/.test(attrName)) {
        return 'html_event_handler';
      }
      if (/^(?:href|src|action|formaction|data|poster|cite|xlink:href)$/.test(attrName)) {
        return 'url_attribute';
      }
      return quote ? 'html_attribute_quoted' : 'html_attribute_unquoted';
    }
    return 'html_attribute_unquoted';
  }

  return 'html_text';
}

function isInsideQuotedJsString(body: string, startIndex: number, targetIndex: number): boolean {
  let quote: '"' | "'" | '`' | null = null;
  let escaped = false;
  for (let i = startIndex; i < targetIndex; i++) {
    const ch = body[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (quote === null) {
      if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
      }
    } else if (ch === quote) {
      quote = null;
    }
  }
  return quote !== null;
}

function buildSafeExcerpt(body: string, index: number, matchLen: number): string {
  const start = Math.max(0, index - 40);
  const end = Math.min(body.length, index + matchLen + 60);
  return redactSecretsInString(body.slice(start, end).replace(/\s+/g, ' ').trim()).slice(0, 180);
}

function isSanitizedInlineWrap(code: string, matchIndex: number): boolean {
  const windowSlice = code.slice(matchIndex, Math.min(code.length, matchIndex + 160));
  const stmtEndIdx = windowSlice.search(/[;\r\n]/);
  const statement = stmtEndIdx === -1 ? windowSlice : windowSlice.slice(0, stmtEndIdx);
  return /\bDOMPurify\.sanitize\s*\(|\bsanitizeHtml\s*\(|\bescapeHtml\s*\(/i.test(statement);
}

function extractInlineScripts(html: string): string[] {
  const scripts: string[] = [];
  const regex = /<script\b(?![^>]*\btype\s*=\s*['"]application\/(?:ld\+)?json['"])[^>]*>([\s\S]{1,40000}?)<\/script>/gi;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(html)) !== null) {
    const content = (match[1] || '').trim();
    if (content) scripts.push(content);
    if (scripts.length >= 20) break;
  }
  return scripts;
}

function analyzeDomSinksInCode(
  rawCode: string,
  sourceLabel: string,
  out: DomSinkMatch[]
): void {
  const cleaned = stripCodeComments(rawCode);
  const correlatedSources: string[] = [];
  for (const srcRule of DOM_UNTRUSTED_SOURCE_RULES) {
    if (srcRule.regex.test(cleaned)) {
      correlatedSources.push(srcRule.label);
    }
  }

  for (const sinkRule of DOM_SINK_RULES) {
    sinkRule.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = sinkRule.regex.exec(cleaned)) !== null) {
      if (isSanitizedInlineWrap(cleaned, match.index)) {
        continue;
      }
      // Avoid flagging static literal location.href = "/dashboard" with no dynamic variable/source
      if (sinkRule.label.includes('location assignment')) {
        const rhs = cleaned.slice(match.index + match[0].length, match.index + match[0].length + 60).trim();
        if (/^['"`]\/[A-Za-z0-9/_.-]*['"`]/.test(rhs)) {
          continue;
        }
      }
      out.push({
        sink: sinkRule.label,
        sourceLabel,
        correlatedSources: [...correlatedSources],
        excerpt: buildSafeExcerpt(cleaned, match.index, match[0].length),
      });
      if (out.length >= 15) return;
    }
  }
}

function evaluateStandaloneCspForXss(
  responses: readonly ValidatedHttpResponse[]
): Array<{ url: string; issue: string; excerpt: string }> {
  const issues: Array<{ url: string; issue: string; excerpt: string }> = [];
  for (const resp of responses) {
    if (!isLikelyHtmlContent(resp.contentType, resp.body || '')) continue;
    const headers = resp.headers || {};
    const csp = (headers['content-security-policy'] || '').trim();
    const cspRo = (headers['content-security-policy-report-only'] || '').trim();
    const safeUrl = redactUrlSecrets(resp.url);

    if (!csp) {
      issues.push({
        url: safeUrl,
        issue: cspRo
          ? 'HTML response defines only Content-Security-Policy-Report-Only without an enforced CSP.'
          : 'HTML response lacks an enforced Content-Security-Policy header for XSS defense-in-depth.',
        excerpt: cspRo
          ? `content-security-policy-report-only: ${cspRo.slice(0, 120)}`
          : 'content-security-policy: (missing)',
      });
      continue;
    }

    const lower = csp.toLowerCase();
    const hasNonceOrHash = /'nonce-[^']+'|'sha(?:256|384|512)-[^']+'/i.test(csp);
    const scriptDirectiveMatch = /(?:^|;)\s*(script-src|default-src)\s+([^;]+)/i.exec(lower);
    const scriptVal = scriptDirectiveMatch ? scriptDirectiveMatch[2] : lower;
    const weakDirectives: string[] = [];
    if (scriptVal.includes("'unsafe-inline'") && !hasNonceOrHash) {
      weakDirectives.push("'unsafe-inline' without nonce/hash");
    }
    if (scriptVal.includes("'unsafe-eval'")) {
      weakDirectives.push("'unsafe-eval'");
    }
    if (/(?:^|\s)\*(?:\s|$)/.test(scriptVal)) {
      weakDirectives.push('wildcard (*) script source');
    }
    if (/\bdata:/i.test(scriptVal)) {
      weakDirectives.push('data: script source');
    }

    if (weakDirectives.length > 0) {
      issues.push({
        url: safeUrl,
        issue: `Enforced CSP allows weak script execution directives (${weakDirectives.join(', ')}).`,
        excerpt: `content-security-policy: ${csp.slice(0, 140)}`,
      });
    }
  }
  return issues;
}

export const xssPostureScanner: ScannerPlugin = {
  id: 'xss_posture',
  name: 'XSS Posture',
  category: 'Cross-Site Scripting (XSS)',
  version: '1.0.0',
  description:
    'Evaluates Cross-Site Scripting (XSS) posture via passive context-aware reflection analysis (HTML, attribute, URL, and JS contexts), static DOM sink inspection, stored-content risk indicators on supplied/observed evidence, non-duplicating CSP fallback analysis, and optional standard-profile inert alphanumeric marker verification.',
  enabledByDefault: true,
  passiveOnly: false,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Medium',
  executionMode: 'hybrid',
  completeness: 'verified',
  configurationSchema: {
    enableInertCanaryProbe: {
      type: 'boolean',
      label: 'Enable Inert Alphanumeric Marker Probe (Standard Profile)',
      description:
        'Under the standard profile only, allows the orchestrator to send up to 3 bounded, IP-pinned read-only GET requests with an inert alphanumeric marker (zero HTML/JS characters) on existing query parameters.',
      default: false,
    },
    inspectDomSinks: {
      type: 'boolean',
      label: 'Inspect Client-Side DOM Sinks',
      description:
        'Analyze observed inline scripts and supplied static client source evidence for potentially unsafe DOM sinks (innerHTML, document.write, dangerouslySetInnerHTML, eval).',
      default: true,
    },
    inspectStoredContentIndicators: {
      type: 'boolean',
      label: 'Inspect Stored-Content XSS Indicators',
      description:
        'Inspect already-supplied stored-content samples and observed responses for raw unescaped templates or script/event-handler markup (read-only; never submits payloads).',
      default: true,
    },
    maxSourceBytes: {
      type: 'number',
      label: 'Max Static Source Evidence Size (Bytes)',
      description: 'Maximum untrusted client source evidence size accepted for static DOM sink inspection.',
      default: MAX_SPEC_INPUT_BYTES,
      min: 4096,
      max: MAX_SPEC_INPUT_BYTES,
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const inspectDomSinks = settings.inspectDomSinks !== false;
    const inspectStoredContentIndicators = settings.inspectStoredContentIndicators !== false;
    const maxSourceBytes =
      typeof settings.maxSourceBytes === 'number' && Number.isFinite(settings.maxSourceBytes)
        ? Math.max(4096, Math.min(MAX_SPEC_INPUT_BYTES, Math.floor(settings.maxSourceBytes)))
        : MAX_SPEC_INPUT_BYTES;

    const securityHeadersActive = Array.isArray(context.activeScannerIds)
      ? context.activeScannerIds.includes('security_headers')
      : false;

    const findings: ScannerFindingDraft[] = [];
    const primaryUrl = redactUrlSecrets(context.target.url);

    const responses: readonly ValidatedHttpResponse[] =
      context.responses && context.responses.length > 0
        ? context.responses
        : [context.primaryResponse];

    const unencodedReflections: ReflectionFindingDetail[] = [];
    const contextSensitiveReflections: ReflectionFindingDetail[] = [];
    const encodedSafeReflectionsCount = { count: 0 };
    const domSinks: DomSinkMatch[] = [];
    const storedIndicators: StoredContentIndicator[] = [];
    let clientSourceProvided = false;
    let clientSourceTruncated = false;

    // 1. Passive Query Parameter Reflection Analysis across observed responses
    for (const resp of responses) {
      if (context.signal.aborted) break;
      const body = (resp.body || '').slice(0, MAX_BODY_INSPECT_CHARS);
      const safeUrl = redactUrlSecrets(resp.url || context.target.url);
      const isHtml = isLikelyHtmlContent(resp.contentType, body);

      try {
        const parsed = new URL(resp.url || context.target.url);
        for (const [paramName, rawVal] of Array.from(parsed.searchParams.entries())) {
          if (context.signal.aborted) break;
          if (SENSITIVE_PARAM_NAMES.has(paramName.toLowerCase())) continue;
          const val = rawVal.trim();
          if (val.length < 4 || val.length > 160) continue;
          if (/^\d+$/.test(val) || IGNORED_PASSIVE_VALUES.has(val.toLowerCase())) continue;

          const hasSpecial = hasSpecialXssChars(val);
          const rawIdx = body.indexOf(val);

          if (rawIdx !== -1) {
            const outputCtx = classifyReflectionContext(body, rawIdx, resp.contentType);
            const excerpt = buildSafeExcerpt(body, rawIdx, val.length);

            if (hasSpecial && outputCtx !== 'json_or_plain_text') {
              unencodedReflections.push({
                url: safeUrl,
                parameter: paramName,
                source: 'passive_query',
                context: outputCtx,
                unencodedSpecialChars: true,
                excerpt,
              });
            } else if (
              outputCtx === 'javascript_code' ||
              outputCtx === 'javascript_string' ||
              outputCtx === 'html_attribute_unquoted' ||
              outputCtx === 'html_event_handler' ||
              outputCtx === 'url_attribute'
            ) {
              contextSensitiveReflections.push({
                url: safeUrl,
                parameter: paramName,
                source: 'passive_query',
                context: outputCtx,
                unencodedSpecialChars: hasSpecial,
                excerpt,
              });
            } else if (outputCtx === 'html_text' && isHtml) {
              const nosniff = (resp.headers?.['x-content-type-options'] || '').toLowerCase() === 'nosniff';
              const hasCharset = /charset\s*=/i.test(resp.contentType || '');
              if (!nosniff && !hasCharset) {
                contextSensitiveReflections.push({
                  url: safeUrl,
                  parameter: paramName,
                  source: 'passive_query',
                  context: outputCtx,
                  unencodedSpecialChars: false,
                  excerpt,
                });
              }
            }
          } else if (hasSpecial) {
            // Check whether special characters were properly HTML-encoded
            const encoded = htmlEncode(val);
            const encIdx = body.indexOf(encoded);
            if (encIdx !== -1) {
              const encCtx = classifyReflectionContext(body, encIdx, resp.contentType);
              // HTML encoding is safe in html_text and html_attribute_quoted,
              // but insufficient in javascript_* / url_attribute / html_event_handler / html_attribute_unquoted!
              if (
                encCtx === 'javascript_code' ||
                encCtx === 'javascript_string' ||
                encCtx === 'html_event_handler' ||
                encCtx === 'html_attribute_unquoted' ||
                (encCtx === 'url_attribute' && /^javascript:/i.test(val))
              ) {
                contextSensitiveReflections.push({
                  url: safeUrl,
                  parameter: paramName,
                  source: 'passive_query',
                  context: encCtx,
                  unencodedSpecialChars: false,
                  excerpt: buildSafeExcerpt(body, encIdx, encoded.length),
                });
              } else {
                encodedSafeReflectionsCount.count += 1;
              }
            }
          }
        }
      } catch {
        // Ignore unparseable response URL
      }

      // 2. Inspect observed inline scripts for DOM sinks
      if (inspectDomSinks && isHtml) {
        const inlineScripts = extractInlineScripts(body);
        for (let i = 0; i < inlineScripts.length; i++) {
          analyzeDomSinksInCode(
            inlineScripts[i],
            `${safeUrl} (inline <script> #${i + 1})`,
            domSinks
          );
        }
      }

      // 3. Passive stored-content indicator check in observed HTML/JSON responses (strictly read-only)
      if (inspectStoredContentIndicators) {
        for (const tmplRule of UNESCAPED_TEMPLATE_RULES) {
          tmplRule.regex.lastIndex = 0;
          const m = tmplRule.regex.exec(body);
          if (m) {
            storedIndicators.push({
              indicator: tmplRule.label,
              sourceLabel: `${safeUrl} (response body)`,
              excerpt: buildSafeExcerpt(body, m.index, m[0].length),
            });
          }
        }

        // Check JSON fields named comment/bio/bioHtml/description/message/body/content for raw script/event-handler markup
        const ctLower = (resp.contentType || '').toLowerCase();
        if (ctLower.includes('json') && /"(?:comment|bio|message|post|review|note|profile|content|html)"\s*:/i.test(body)) {
          for (const rule of STORED_HTML_SCRIPT_INDICATOR_RULES) {
            const m = rule.regex.exec(body);
            if (m) {
              storedIndicators.push({
                indicator: rule.label,
                sourceLabel: `${safeUrl} (observed JSON user-content field)`,
                excerpt: buildSafeExcerpt(body, m.index, m[0].length),
              });
              break;
            }
          }
        }
      }
    }

    // 4. Inert Alphanumeric Canary Probe Analysis (standard profile opt-in or unit-test snapshot)
    let inertProbesInspected = 0;
    if (context.xssCanarySnapshot?.probed && Array.isArray(context.xssCanarySnapshot.probes)) {
      for (const probe of context.xssCanarySnapshot.probes) {
        if (context.signal.aborted) break;
        // Enforce strict inert alphanumeric marker contract
        if (!INERT_XSS_CANARY_REGEX.test(probe.marker)) continue;
        inertProbesInspected += 1;
        if (!probe.reflected || !probe.responseBody) continue;

        const boundedBody = probe.responseBody.slice(0, MAX_BODY_INSPECT_CHARS);
        const idx = boundedBody.indexOf(probe.marker);
        if (idx === -1) continue;

        const outputCtx = classifyReflectionContext(boundedBody, idx, probe.contentType);
        const safeProbeUrl = redactUrlSecrets(probe.url);
        const excerpt = buildSafeExcerpt(boundedBody, idx, probe.marker.length);

        // Never emit XSS-001 (confirmed unencoded) solely from an inert alphanumeric marker!
        // Always report context-sensitive reflection concern under XSS-002.
        if (outputCtx !== 'json_or_plain_text') {
          contextSensitiveReflections.push({
            url: safeProbeUrl,
            parameter: probe.parameterName,
            source: 'inert_canary',
            context: outputCtx,
            unencodedSpecialChars: false,
            excerpt,
          });
        }
      }
    }

    // 5. Supplied Static Client Source Evidence & Stored-Content Samples (Bounded & Safe)
    if (context.clientSourceEvidence) {
      const rawContent = String(context.clientSourceEvidence.content ?? '');
      const contentBytes = Buffer.byteLength(rawContent, 'utf8');
      if (contentBytes > 0 && (inspectDomSinks || inspectStoredContentIndicators)) {
        clientSourceProvided = true;
        if (contentBytes > maxSourceBytes) {
          clientSourceTruncated = true;
        }
        const boundedSource = rawContent.slice(0, maxSourceBytes);
        const label = context.clientSourceEvidence.filename
          ? `client_source:${context.clientSourceEvidence.filename.replace(/[^A-Za-z0-9._/-]/g, '').slice(0, 80)}`
          : `client_source:${context.clientSourceEvidence.source || 'uploaded'}`;

        if (inspectDomSinks) {
          analyzeDomSinksInCode(boundedSource, label, domSinks);
        }
        if (inspectStoredContentIndicators) {
          for (const tmplRule of UNESCAPED_TEMPLATE_RULES) {
            tmplRule.regex.lastIndex = 0;
            const m = tmplRule.regex.exec(boundedSource);
            if (m) {
              storedIndicators.push({
                indicator: tmplRule.label,
                sourceLabel: label,
                excerpt: buildSafeExcerpt(boundedSource, m.index, m[0].length),
              });
            }
          }
        }
      }

      if (
        inspectStoredContentIndicators &&
        Array.isArray(context.clientSourceEvidence.storedContentSamples)
      ) {
        for (let i = 0; i < Math.min(20, context.clientSourceEvidence.storedContentSamples.length); i++) {
          const sample = String(context.clientSourceEvidence.storedContentSamples[i] ?? '').slice(0, 16_384);
          if (!sample.trim()) continue;
          clientSourceProvided = true;
          for (const rule of STORED_HTML_SCRIPT_INDICATOR_RULES) {
            const m = rule.regex.exec(sample);
            if (m) {
              storedIndicators.push({
                indicator: rule.label,
                sourceLabel: `stored_content_sample #${i + 1}`,
                excerpt: buildSafeExcerpt(sample, m.index, m[0].length),
              });
              break;
            }
          }
        }
      }
    }

    // 6. CSP Evaluation — STRICTLY FALLBACK ONLY when security_headers is NOT active (zero duplication!)
    const standaloneCspIssues = !securityHeadersActive
      ? evaluateStandaloneCspForXss(responses)
      : [];

    // 7. Emit Findings (each XSS-001..XSS-006 literal appears EXACTLY ONCE)

    // XSS-001: Unencoded reflected input with HTML/attribute/JS/URL metacharacters
    if (unencodedReflections.length > 0) {
      const primary = unencodedReflections[0];
      const contexts = Array.from(new Set(unencodedReflections.map((r) => r.context)));
      findings.push({
        id: 'XSS-001',
        title: 'Unencoded User Input Reflected in HTML, Attribute, URL, or Script Context',
        category: 'Cross-Site Scripting (XSS)',
        severity: 'High',
        status: 'Potential Risk',
        confidence: 'High',
        affected_url: primary.url,
        result_status: 'fail',
        summary: `Observed ${unencodedReflections.length} unencoded reflection(s) containing raw HTML/script/attribute metacharacters from parameter '${primary.parameter}' in ${contexts.join(', ')} output context(s).`,
        evidence: {
          reflections: unencodedReflections.slice(0, 8),
          contexts,
        },
        evidence_references: unencodedReflections
          .slice(0, 8)
          .map((r) => `${r.url} [param:${r.parameter} -> ${r.context}]`),
        redacted_evidence_excerpt: `${primary.context} (param '${primary.parameter}'): ${primary.excerpt}`,
        limitations: XSS_PASSIVE_LIMITATION,
        business_impact:
          'Reflecting unencoded metacharacters into HTML, attribute, URL, or JavaScript output can allow arbitrary client-side script execution, session hijacking, and unauthorized user actions.',
        remediation:
          'Apply strict context-aware output encoding (HTML entity encoding for body text, attribute encoding for quoted attributes, JSON/JS-string escaping for script data, and http/https scheme allowlisting for URLs) using an auto-escaping template engine.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/79.html',
        ],
        cvss_score: 7.4,
        cwe_ids: ['CWE-79'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // XSS-002: Context-sensitive output encoding concern (passive JS/URL/unquoted-attr reflection or inert marker)
    if (contextSensitiveReflections.length > 0) {
      const primary = contextSensitiveReflections[0];
      const contexts = Array.from(new Set(contextSensitiveReflections.map((r) => r.context)));
      const hasInertMarker = contextSensitiveReflections.some((r) => r.source === 'inert_canary');
      findings.push({
        id: 'XSS-002',
        title: 'Context-Sensitive Output Encoding Concern on Reflected Input',
        category: 'Cross-Site Scripting (XSS)',
        severity: 'Medium',
        status: 'Potential Risk',
        confidence: 'Medium',
        affected_url: primary.url,
        result_status: 'warning',
        summary: hasInertMarker
          ? `Inert alphanumeric marker for parameter '${primary.parameter}' was reflected into ${contexts.join(', ')} output context(s). Marker reflection confirms user input reaches this output sink but does NOT prove executable XSS; verify context-appropriate output encoding.`
          : `User-controlled parameter '${primary.parameter}' is reflected in context-sensitive output (${contexts.join(', ')}) where standard HTML-entity encoding alone is insufficient to prevent script injection.`,
        evidence: {
          reflections: contextSensitiveReflections.slice(0, 8),
          contexts,
          inert_marker_used: hasInertMarker,
        },
        evidence_references: contextSensitiveReflections
          .slice(0, 8)
          .map((r) => `${r.url} [param:${r.parameter} -> ${r.context}]`),
        redacted_evidence_excerpt: `${primary.context} (param '${primary.parameter}'): ${primary.excerpt}`,
        limitations:
          'Inert marker or passive reflection confirms input reaches the rendered context, not that executable JavaScript injection is possible. Verify context-specific server/client encoding and browser execution boundaries.',
        business_impact:
          'Output contexts such as JavaScript strings, unquoted attributes, event handlers, and URL attributes require specialized encoding or scheme allowlisting to prevent DOM/reflected XSS.',
        remediation:
          'Avoid interpolating request parameters directly into JavaScript blocks, inline event handlers, or unquoted HTML attributes; serialize server data via safe JSON script tags (`type="application/json"`) and validate URL schemes strictly to https:/http:.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
        ],
        cvss_score: 5.4,
        cwe_ids: ['CWE-79', 'CWE-116'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // XSS-003: Potentially unsafe client-side DOM sink indicator
    if (domSinks.length > 0) {
      const hasSourceCorrelation = domSinks.some((d) => d.correlatedSources.length > 0);
      const uniqueSinks = Array.from(new Set(domSinks.map((d) => d.sink)));
      const uniqueSources = Array.from(new Set(domSinks.flatMap((d) => d.correlatedSources)));
      const primary = domSinks[0];
      findings.push({
        id: 'XSS-003',
        title: hasSourceCorrelation
          ? 'Potentially Unsafe DOM Sink Correlated with Untrusted Client Source'
          : 'Potentially Unsafe Client-Side DOM Sink Indicator',
        category: 'Cross-Site Scripting (XSS)',
        severity: hasSourceCorrelation ? 'High' : 'Medium',
        status: 'Potential Risk',
        confidence: hasSourceCorrelation ? 'Medium' : 'Low',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: hasSourceCorrelation
          ? `Detected ${domSinks.length} potentially unsafe DOM sink usage(s) (${uniqueSinks.slice(0, 4).join(', ')}) alongside untrusted client source access (${uniqueSources.slice(0, 4).join(', ')}). Sink presence requires data-flow review and does not by itself prove exploitability.`
          : `Detected ${domSinks.length} potentially unsafe DOM sink usage(s) (${uniqueSinks.slice(0, 4).join(', ')}) in inspected client code. Static sink detection alone cannot prove untrusted input reaches the sink without sanitization.`,
        evidence: {
          sink_count: domSinks.length,
          sinks: domSinks.slice(0, 10),
          correlated_sources: uniqueSources,
          source_truncated: clientSourceTruncated,
        },
        evidence_references: Array.from(
          new Set(domSinks.map((d) => `${d.sourceLabel} -> ${d.sink}`))
        ).slice(0, 8),
        redacted_evidence_excerpt: `${primary.sink} (${primary.sourceLabel}): ${primary.excerpt}`,
        limitations:
          'Static DOM sink scanning cannot prove full runtime data-flow taint or confirm absence of upstream sanitization libraries. Review actual input flow to each sink.',
        business_impact:
          'Passing unsanitized URL, hash, referrer, or postMessage data into HTML/script DOM sinks leads to DOM-based Cross-Site Scripting.',
        remediation:
          'Prefer safe text sinks (`textContent`, `innerText`) over `innerHTML`/`outerHTML`/`document.write`. When rendering rich HTML is required, sanitize strictly with an up-to-date allowlist sanitizer (e.g., DOMPurify) and Trusted Types.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html',
        ],
        cvss_score: hasSourceCorrelation ? 6.5 : 4.7,
        cwe_ids: ['CWE-79'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // XSS-004: Stored-content XSS risk indicator (read-only analysis of already-supplied/observed evidence)
    if (storedIndicators.length > 0) {
      const primary = storedIndicators[0];
      const labels = Array.from(new Set(storedIndicators.map((s) => s.indicator)));
      findings.push({
        id: 'XSS-004',
        title: 'Stored-Content or Unescaped Template XSS Risk Indicator',
        category: 'Cross-Site Scripting (XSS)',
        severity: 'Medium',
        status: 'Potential Risk',
        confidence: 'Medium',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Identified ${storedIndicators.length} stored-content or unescaped template rendering indicator(s) (${labels.slice(0, 4).join(', ')}) in already-supplied or observed read-only evidence.`,
        evidence: {
          indicator_count: storedIndicators.length,
          indicators: storedIndicators.slice(0, 10),
          persistent_payloads_submitted: 0,
        },
        evidence_references: storedIndicators
          .slice(0, 8)
          .map((s) => `${s.sourceLabel} [${s.indicator}]`),
        redacted_evidence_excerpt: `${primary.indicator} (${primary.sourceLabel}): ${primary.excerpt}`,
        limitations:
          'Evaluated strictly against already-supplied stored-content samples and passive responses. SoVaEye never submits persistent payloads, stores test data, or accesses other users’ records.',
        business_impact:
          'Rendering persisted user-supplied content through raw/unescaped templates or allowing executable HTML/event handlers in stored fields exposes every viewer to stored XSS.',
        remediation:
          'Remove raw/unescaped template directives for untrusted data, apply strict server-side HTML sanitization before rendering rich text, and enforce a nonce-based Content-Security-Policy.',
        references: [
          'https://owasp.org/www-community/attacks/xss/#stored-xss-attacks',
        ],
        cvss_score: 6.1,
        cwe_ids: ['CWE-79'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // XSS-005: Weak/missing CSP relevant to XSS (ONLY when security_headers is NOT active!)
    if (!securityHeadersActive && standaloneCspIssues.length > 0) {
      const primary = standaloneCspIssues[0];
      findings.push({
        id: 'XSS-005',
        title: 'Missing or Weak Content-Security-Policy Relevant to XSS Mitigation',
        category: 'Cross-Site Scripting (XSS)',
        severity: 'Medium',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: primary.url,
        result_status: 'warning',
        summary: `${primary.issue} (Evaluated by xss_posture because security_headers is not active in this scan.)`,
        evidence: {
          csp_issues: standaloneCspIssues.slice(0, 6),
          fallback_mode: true,
        },
        evidence_references: standaloneCspIssues.slice(0, 6).map((i) => `${i.url} [response.headers.content-security-policy]`),
        redacted_evidence_excerpt: primary.excerpt,
        limitations:
          'A strong CSP is a defense-in-depth mitigation and does not by itself prove XSS is impossible; conversely, a weak CSP does not prove an injection sink exists.',
        business_impact:
          'Without a strict nonce- or hash-based Content-Security-Policy, any reflected, stored, or DOM XSS flaw can execute inline scripts freely.',
        remediation:
          'Deploy an enforced Content-Security-Policy using strict nonces/hashes (`script-src \'nonce-...\' \'strict-dynamic\'`), removing `\'unsafe-inline\'`, `\'unsafe-eval\'`, and wildcard script sources.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html',
        ],
        cvss_score: 4.8,
        cwe_ids: ['CWE-693', 'CWE-79'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
    }

    // XSS-006: Honest insufficient_evidence when no XSS reflection, DOM sink, stored-content, or standalone CSP evidence exists
    const hasAssessedEvidence =
      unencodedReflections.length > 0 ||
      contextSensitiveReflections.length > 0 ||
      encodedSafeReflectionsCount.count > 0 ||
      domSinks.length > 0 ||
      storedIndicators.length > 0 ||
      standaloneCspIssues.length > 0 ||
      clientSourceProvided ||
      inertProbesInspected > 0;

    if (!hasAssessedEvidence) {
      findings.push({
        id: 'XSS-006',
        title: 'Insufficient Evidence for Full XSS Posture Verification',
        category: 'Cross-Site Scripting (XSS)',
        severity: 'Informational',
        status: 'Informational Observation',
        confidence: 'Low',
        affected_url: primaryUrl,
        result_status: 'insufficient_evidence',
        summary:
          'No reflected query parameters, inert marker probe responses, client-side source evidence, or DOM sink indicators were present in this passive snapshot. Absence of inline sinks does not represent a complete DOM-XSS or reflected-XSS assessment.',
        evidence: {
          responses_inspected: responses.length,
          client_source_provided: false,
          inert_canary_probes_run: inertProbesInspected,
          csp_delegated_to_security_headers: securityHeadersActive,
        },
        evidence_references: [primaryUrl, 'xss.evidence.absent'],
        redacted_evidence_excerpt: `Inspected ${responses.length} passive response(s); 0 reflected parameters, 0 client source files, and 0 inert probes.`,
        limitations:
          'Provide client-side JS/HTML source evidence in the Workbench Offline Evidence panel for static DOM-XSS review, or opt into bounded inert alphanumeric marker probing under the standard profile on authorized endpoints with query parameters.',
        business_impact:
          'No vulnerability confirmed; reflected, stored, and client-bundle DOM XSS posture remain unverified without additional authorized evidence.',
        remediation:
          'Attach front-end source/template evidence for static DOM sink review and verify context-aware output encoding across dynamic endpoints.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
        ],
        cvss_score: 0.0,
      });
    }

    return {
      findings,
      metadata: {
        responses_inspected: responses.length,
        unencoded_reflections: unencodedReflections.length,
        context_sensitive_reflections: contextSensitiveReflections.length,
        encoded_safe_reflections: encodedSafeReflectionsCount.count,
        dom_sinks_detected: domSinks.length,
        stored_content_indicators: storedIndicators.length,
        inert_canary_probes_inspected: inertProbesInspected,
        client_source_provided: clientSourceProvided,
        csp_delegated_to_security_headers: securityHeadersActive,
      },
    };
  },
};
