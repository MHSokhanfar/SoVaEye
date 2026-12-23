import type {
  DiscoveredEndpoint,
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
  ValidatedHttpResponse,
} from '../types.ts';
import { inspectJwtTokensInText } from './jwtSecurityScanner.ts';
import {
  MAX_SPEC_INPUT_BYTES,
  SpecValidationError,
  findRedactedSecretsInText,
  isPlainRecord,
  parseUntrustedStructuredSpec,
  redactSecretsInString,
  redactUrlSecrets,
  resolveLocalJsonPointer,
  validateLocalRefOnly,
} from './specSafety.ts';

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'trace'] as const;
const STATE_CHANGING_METHODS = new Set(['post', 'put', 'patch', 'delete']);

const API_DOCS_HTML_SIGNATURES: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'Swagger UI', regex: /swagger-ui(?:-bundle)?\.js|SwaggerUIBundle\s*\(/i },
  { label: 'ReDoc', regex: /redoc\.standalone\.js|<redoc\b/i },
  { label: 'RapiDoc', regex: /rapidoc-min\.js|<rapi-doc\b/i },
  { label: 'Stoplight Elements', regex: /@stoplight\/elements|<elements-api\b/i },
  { label: 'Scalar API Reference', regex: /@scalar\/api-reference/i },
];

const API_DOC_PATH_HINT_REGEX =
  /['"`](\/(?:openapi|swagger|api-docs|v[1-9]\/api-docs|docs\/api|swagger-ui|redoc)[A-Za-z0-9/_.-]*(?:\.(?:json|ya?ml))?)['"`]/gi;

const API_ENDPOINT_HINT_REGEX =
  /['"`](\/(?:api|rest|v[1-9])\/[A-Za-z0-9/_{}.-]{1,100})['"`]/gi;

const SENSITIVE_PATH_PATTERN =
  /(?:^|\/)(?:admin|internal|debug|metrics|actuator|roles|permissions|privileges|audit|config|system|keys|tokens|secrets|impersonate|bulk|export|backup|billing|payouts)(?:\/|$)/i;

const OBJECT_ID_PARAM_PATTERN =
  /\{([A-Za-z0-9_-]*(?:id|uuid|guid|slug|key|number|account|user|order|invoice|customer|record|tenant|org|member|project)[A-Za-z0-9_-]*)\}/gi;

const SENSITIVE_SCHEMA_PROP_PATTERN =
  /^(?:password|passwd|password_?hash|hashed_?password|secret|client_?secret|private_?key|api_?key|apikey|ssn|social_?security|credit_?card|card_?number|cvv|cvc|access_?token|refresh_?token|session_?token|auth_?token|salt|mfa_?secret|totp_?secret|tax_?id|bank_?account|routing_?number)$/i;

const ERROR_DISCLOSURE_PROP_PATTERN =
  /^(?:stack|stack_?trace|trace|exception|inner_?exception|sql|sql_?query|debug|debug_?info|debug_?message|raw_?error)$/i;

const PAGINATION_PARAM_NAMES = new Set([
  'limit',
  'pagesize',
  'page_size',
  'perpage',
  'per_page',
  'maxresults',
  'max_results',
  'top',
  'size',
  'count',
  'take',
  'first',
  'max_items',
  'maxitems',
]);

const API_STATIC_LIMITATION =
  'Evaluated passively against provided or observed OpenAPI/Swagger metadata and collected HTTP responses. Static specification analysis cannot prove runtime authentication, object-level/function-level authorization, or gateway enforcement; authorized runtime verification is required.';

interface OperationRecord {
  path: string;
  method: string;
  operationId: string;
  deprecated: boolean;
  hasExplicitSecurity: boolean;
  security: unknown[];
  parameters: Record<string, unknown>[];
  requestBody: Record<string, unknown> | null;
  responses: Record<string, unknown>;
}

function isLikelyOpenApiObject(doc: Record<string, unknown>): {
  valid: boolean;
  specType: 'openapi3' | 'swagger2' | null;
  version: string | null;
} {
  if (typeof doc.openapi === 'string' && /^3\.\d+(?:\.\d+)?/.test(doc.openapi.trim())) {
    return { valid: true, specType: 'openapi3', version: doc.openapi.trim() };
  }
  if (typeof doc.swagger === 'string' && /^2\.0(?:\.\d+)?/.test(doc.swagger.trim())) {
    return { valid: true, specType: 'swagger2', version: doc.swagger.trim() };
  }
  return { valid: false, specType: null, version: null };
}

function isApiLikeResponse(response: ValidatedHttpResponse): boolean {
  const ct = (response.contentType || response.headers['content-type'] || '').toLowerCase();
  const urlPath = (() => {
    try {
      return new URL(response.url).pathname.toLowerCase();
    } catch {
      return response.url.toLowerCase();
    }
  })();
  return (
    ct.includes('application/json') ||
    ct.includes('application/problem+json') ||
    ct.includes('application/vnd.api+json') ||
    /\/(?:api|v[1-9])\b/.test(urlPath)
  );
}

function hasRateLimitHeaders(headers: Readonly<Record<string, string>>): boolean {
  for (const key of Object.keys(headers)) {
    const lower = key.toLowerCase();
    if (
      lower === 'ratelimit' ||
      lower.startsWith('ratelimit-') ||
      lower.startsWith('x-ratelimit-') ||
      lower.startsWith('x-rate-limit-') ||
      lower === 'retry-after'
    ) {
      return true;
    }
  }
  return false;
}

function collectExternalRefs(doc: Record<string, unknown>, maxRefs = 20): string[] {
  const rejected: string[] = [];
  const seen = new Set<string>();
  let visited = 0;

  const walk = (node: unknown, depth: number) => {
    if (depth > 28 || visited > 12_000 || rejected.length >= maxRefs) return;
    if (!node || typeof node !== 'object') return;
    visited += 1;

    if (Array.isArray(node)) {
      for (const item of node.slice(0, 500)) {
        walk(item, depth + 1);
      }
      return;
    }

    const rec = node as Record<string, unknown>;
    if (typeof rec.$ref === 'string') {
      const check = validateLocalRefOnly(rec.$ref);
      if (!check.safe) {
        const safeRef = redactUrlSecrets(rec.$ref).slice(0, 160);
        if (!seen.has(safeRef)) {
          seen.add(safeRef);
          rejected.push(safeRef);
        }
      }
    }
    for (const val of Object.values(rec)) {
      walk(val, depth + 1);
    }
  };

  walk(doc, 0);
  return rejected;
}

function resolveMaybeRef(
  root: Record<string, unknown>,
  candidate: unknown
): Record<string, unknown> | null {
  if (!isPlainRecord(candidate)) return null;
  if (typeof candidate.$ref === 'string') {
    return resolveLocalJsonPointer(root, candidate.$ref);
  }
  return candidate;
}

function extractSchemaPropertyNames(
  root: Record<string, unknown>,
  schemaNode: unknown,
  depth = 0,
  visitedSchemas = new Set<unknown>()
): string[] {
  if (depth > 8 || !schemaNode || typeof schemaNode !== 'object') return [];
  const resolved = resolveMaybeRef(root, schemaNode);
  if (!resolved || visitedSchemas.has(resolved)) return [];
  visitedSchemas.add(resolved);

  const props: string[] = [];
  if (isPlainRecord(resolved.properties)) {
    for (const [propName, propSchema] of Object.entries(resolved.properties)) {
      props.push(propName);
      props.push(...extractSchemaPropertyNames(root, propSchema, depth + 1, visitedSchemas));
    }
  }
  if (resolved.items) {
    props.push(...extractSchemaPropertyNames(root, resolved.items, depth + 1, visitedSchemas));
  }
  for (const combiner of ['allOf', 'oneOf', 'anyOf'] as const) {
    if (Array.isArray(resolved[combiner])) {
      for (const sub of (resolved[combiner] as unknown[]).slice(0, 10)) {
        props.push(...extractSchemaPropertyNames(root, sub, depth + 1, visitedSchemas));
      }
    }
  }
  return props;
}

function schemaReturnsArray(root: Record<string, unknown>, schemaNode: unknown, depth = 0): boolean {
  if (depth > 5 || !schemaNode) return false;
  const resolved = resolveMaybeRef(root, schemaNode);
  if (!resolved) return false;
  if (resolved.type === 'array') return true;
  if (isPlainRecord(resolved.properties)) {
    for (const [key, propSchema] of Object.entries(resolved.properties)) {
      if (/^(?:items|data|results|records|entries|list|rows)$/i.test(key)) {
        const sub = resolveMaybeRef(root, propSchema);
        if (sub?.type === 'array') return true;
      }
    }
  }
  return false;
}

function collectJsonErrorDisclosureKeys(bodyText: string): string[] {
  const trimmed = bodyText.trim();
  if (!trimmed.startsWith('{')) return [];
  try {
    const parsed = JSON.parse(trimmed);
    if (!isPlainRecord(parsed)) return [];
    const matched: string[] = [];
    const inspectObj = (obj: Record<string, unknown>, depth: number) => {
      if (depth > 4) return;
      for (const [k, v] of Object.entries(obj)) {
        if (ERROR_DISCLOSURE_PROP_PATTERN.test(k) && v !== null && v !== undefined && String(v).trim() !== '') {
          if (!matched.includes(k)) matched.push(k);
        }
        if (isPlainRecord(v)) inspectObj(v, depth + 1);
      }
    };
    inspectObj(parsed, 0);
    return matched;
  } catch {
    return [];
  }
}

export const apiSecurityScanner: ScannerPlugin = {
  id: 'api_security',
  name: 'API Security',
  category: 'API Security',
  version: '1.0.0',
  description:
    'Assesses REST/HTTP API security posture from OpenAPI 3.x / Swagger 2.0 specifications and observed API responses, covering inventory, authentication, potential BOLA/BFLA indicators, request/response schemas, secret redaction, versioning, and rate-limiting without duplicating sibling scanner findings.',
  enabledByDefault: true,
  passiveOnly: false,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'hybrid',
  completeness: 'verified',
  configurationSchema: {
    enableBoundedSpecDiscovery: {
      type: 'boolean',
      label: 'Enable Bounded Read-Only Spec Discovery (Standard Profile)',
      description:
        'Under the standard profile only, allows the orchestrator to send up to 3 read-only IP-pinned GET requests to standard OpenAPI/Swagger paths (/openapi.json, /swagger.json, /v3/api-docs).',
      default: false,
    },
    flagMissingRateLimitHeaders: {
      type: 'boolean',
      label: 'Audit Rate-Limiting Posture',
      description:
        'Flag API specifications and observed API responses lacking documented 429 responses or standard rate-limit headers.',
      default: true,
    },
    flagDeprecatedEndpoints: {
      type: 'boolean',
      label: 'Audit Deprecated Endpoints & Version Lifecycle',
      description:
        'Report deprecated operations still published in active specifications or coexisting legacy major API versions.',
      default: true,
    },
    maxSpecBytes: {
      type: 'number',
      label: 'Max Specification Input Size (Bytes)',
      description: 'Maximum untrusted OpenAPI/Swagger payload size accepted for parsing.',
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
    const flagRateLimits = settings.flagMissingRateLimitHeaders !== false;
    const flagDeprecated = settings.flagDeprecatedEndpoints !== false;
    const maxSpecBytes =
      typeof settings.maxSpecBytes === 'number' && Number.isFinite(settings.maxSpecBytes)
        ? Math.max(4096, Math.min(MAX_SPEC_INPUT_BYTES, Math.floor(settings.maxSpecBytes)))
        : MAX_SPEC_INPUT_BYTES;

    const activeScanners = new Set(context.activeScannerIds ?? []);
    const responses: readonly ValidatedHttpResponse[] = [
      ...(context.responses && context.responses.length > 0
        ? context.responses
        : [context.primaryResponse]),
      ...(context.apiDiscovery?.observedApiResponses ?? []),
    ];

    const findings: ScannerFindingDraft[] = [];
    const discoveredEndpoints: DiscoveredEndpoint[] = [];
    const seenDiscovered = new Set<string>();

    const addEndpoint = (url: string, method?: string, source: DiscoveredEndpoint['source'] = 'html') => {
      const safe = redactUrlSecrets(url);
      const key = `${method || 'GET'}:${safe}`;
      if (!safe || seenDiscovered.has(key)) return;
      seenDiscovered.add(key);
      discoveredEndpoints.push({ url: safe, method, source });
    };

    // 1. Collect candidate specifications (explicit input, bounded discovery, or JSON/YAML primary response)
    interface CandidateSpec {
      source: 'uploaded' | 'discovered' | 'inline';
      url: string;
      input: string | Record<string, unknown>;
      isPublicHttpExposed: boolean;
    }

    const candidateSpecs: CandidateSpec[] = [];

    if (context.apiSpecification) {
      const specInput = context.apiSpecification;
      const rawOrObj =
        specInput.rawContent !== undefined
          ? specInput.rawContent
          : specInput.parsedDocument;
      if (rawOrObj !== undefined) {
        candidateSpecs.push({
          source: specInput.source,
          url: redactUrlSecrets(specInput.url || context.target.url),
          input: rawOrObj,
          isPublicHttpExposed: specInput.source === 'discovered',
        });
      }
    }

    if (context.apiDiscovery?.discoveredSpecs) {
      for (const discovered of context.apiDiscovery.discoveredSpecs.slice(0, 3)) {
        candidateSpecs.push({
          source: 'discovered',
          url: redactUrlSecrets(discovered.url),
          input: discovered.body,
          isPublicHttpExposed: true,
        });
        addEndpoint(discovered.url, 'GET', 'crawl');
      }
    }

    // Check observed HTTP responses for inline OpenAPI/Swagger documents, Swagger UI/ReDoc, API hints, error leaks, and rate-limit headers
    const observedDocIndicators: Array<{ url: string; indicator: string }> = [];
    const observedApiResponses: ValidatedHttpResponse[] = [];
    const passiveApiPathHints = new Set<string>();

    for (const resp of responses) {
      if (context.signal.aborted) break;
      const respUrl = redactUrlSecrets(resp.url || context.target.url);
      const body = (resp.body || '').slice(0, MAX_SPEC_INPUT_BYTES);

      // Detect interactive API documentation pages (Swagger UI, ReDoc, RapiDoc, etc.)
      for (const sig of API_DOCS_HTML_SIGNATURES) {
        if (sig.regex.test(body)) {
          observedDocIndicators.push({ url: respUrl, indicator: sig.label });
        }
      }

      // Detect referenced OpenAPI/Swagger doc URLs in HTML/JS
      API_DOC_PATH_HINT_REGEX.lastIndex = 0;
      let docMatch: RegExpExecArray | null;
      while ((docMatch = API_DOC_PATH_HINT_REGEX.exec(body)) !== null) {
        const hint = docMatch[1];
        observedDocIndicators.push({ url: respUrl, indicator: `Referenced spec path ${hint}` });
        try {
          addEndpoint(new URL(hint, respUrl).toString(), 'GET', 'html');
        } catch {
          // Ignore invalid relative hint
        }
        if (observedDocIndicators.length >= 10) break;
      }

      // Detect passive /api/ or /v1/ endpoint hints in markup/scripts
      API_ENDPOINT_HINT_REGEX.lastIndex = 0;
      let epMatch: RegExpExecArray | null;
      while ((epMatch = API_ENDPOINT_HINT_REGEX.exec(body)) !== null) {
        const hint = epMatch[1];
        passiveApiPathHints.add(hint);
        try {
          addEndpoint(new URL(hint, respUrl).toString(), 'GET', 'html');
        } catch {
          // Ignore invalid hint
        }
        if (passiveApiPathHints.size >= 25) break;
      }

      // Check if an observed HTTP response is itself an OpenAPI / Swagger JSON/YAML spec
      const trimmed = body.trim();
      const looksLikeSpecBody =
        (trimmed.startsWith('{') && /"(?:openapi|swagger)"\s*:/i.test(trimmed.slice(0, 600))) ||
        (/^(?:openapi|swagger)\s*:\s*['"]?[23]\./m.test(trimmed.slice(0, 600)));

      if (looksLikeSpecBody && !candidateSpecs.some((c) => c.url === respUrl)) {
        candidateSpecs.push({
          source: 'discovered',
          url: respUrl,
          input: body,
          isPublicHttpExposed: true,
        });
      } else if (isApiLikeResponse(resp)) {
        observedApiResponses.push(resp);
      }
    }

    if (context.apiDiscovery?.discoveredDocsUrls) {
      for (const docUrl of context.apiDiscovery.discoveredDocsUrls) {
        observedDocIndicators.push({
          url: redactUrlSecrets(docUrl),
          indicator: 'Accessible API documentation route',
        });
      }
    }

    // Track spec-level vs response-level coverage
    let validSpecsAnalyzed = 0;
    let validationErrorsEmitted = 0;
    let totalSpecOperations = 0;
    let specHasRateLimitContract = false;
    let emittedDocExposure = false;
    const specValidationFailures: Array<{
      url: string;
      source: CandidateSpec['source'];
      code: string;
      message: string;
      severity: 'Medium' | 'Low';
      cvss: number;
      extraEvidence: Record<string, unknown>;
    }> = [];
    const publicSpecExposures: Array<{
      url: string;
      specType: 'openapi3' | 'swagger2';
      specVersion: string | null;
      format: 'json' | 'yaml' | 'object';
      pathCount: number;
    }> = [];
    const allSpecErrorLeakOps: Array<{ url: string; operation: string; properties: string[] }> = [];

    const delegatedControls = {
      cors: activeScanners.has('cors_security') ? 'delegated_to_cors_security' : 'not_active',
      tls: activeScanners.has('tls_certificate_security')
        ? 'delegated_to_tls_certificate_security'
        : 'not_active',
      security_headers: activeScanners.has('security_headers')
        ? 'delegated_to_security_headers'
        : 'not_active',
      jwt_http_responses: activeScanners.has('jwt_security')
        ? 'delegated_to_jwt_security'
        : 'not_active',
      http_methods: activeScanners.has('http_methods_security')
        ? 'delegated_to_http_methods_security'
        : 'not_active',
      sensitive_http_leaks: activeScanners.has('sensitive_info_exposure')
        ? 'delegated_to_sensitive_info_exposure'
        : 'not_active',
    };

    // 2. Analyze each candidate OpenAPI / Swagger specification
    for (const candidate of candidateSpecs) {
      if (context.signal.aborted) break;

      let parsedDoc: Record<string, unknown>;
      let detectedFormat: 'json' | 'yaml' | 'object';
      let rawTextForSecretScan = '';

      try {
        const parsed = parseUntrustedStructuredSpec(candidate.input, {
          maxBytes: maxSpecBytes,
          allowYaml: true,
        });
        parsedDoc = parsed.document;
        detectedFormat = parsed.detectedFormat;
        rawTextForSecretScan =
          typeof candidate.input === 'string' ? candidate.input : JSON.stringify(parsedDoc);
      } catch (err) {
        validationErrorsEmitted += 1;
        const errCode = err instanceof SpecValidationError ? err.code : 'PARSE_ERROR';
        const safeMsg =
          err instanceof Error
            ? redactSecretsInString(err.message).slice(0, 220)
            : 'Invalid OpenAPI/Swagger specification input.';
        specValidationFailures.push({
          url: candidate.url,
          source: candidate.source,
          code: errCode,
          message: safeMsg,
          severity: errCode === 'PROTOTYPE_POLLUTION_REJECTED' ? 'Medium' : 'Low',
          cvss: errCode === 'PROTOTYPE_POLLUTION_REJECTED' ? 5.3 : 2.0,
          extraEvidence: { max_allowed_bytes: maxSpecBytes },
        });
        continue;
      }

      const specCheck = isLikelyOpenApiObject(parsedDoc);
      if (!specCheck.valid || !specCheck.specType || !isPlainRecord(parsedDoc.paths)) {
        validationErrorsEmitted += 1;
        specValidationFailures.push({
          url: candidate.url,
          source: candidate.source,
          code: 'UNSUPPORTED_SPEC_STRUCTURE',
          message:
            'Provided API specification does not conform to OpenAPI 3.x or Swagger 2.0 with a valid top-level paths object.',
          severity: 'Low',
          cvss: 0.0,
          extraEvidence: {
            detected_format: detectedFormat,
            has_openapi_field: typeof parsedDoc.openapi === 'string',
            has_swagger_field: typeof parsedDoc.swagger === 'string',
            has_paths_object: isPlainRecord(parsedDoc.paths),
          },
        });
        continue;
      }

      validSpecsAnalyzed += 1;
      const specType = specCheck.specType;

      // Record public specification exposure for consolidated API-SEC-001 emission
      if (candidate.isPublicHttpExposed) {
        publicSpecExposures.push({
          url: candidate.url,
          specType,
          specVersion: specCheck.version,
          format: detectedFormat,
          pathCount: Object.keys(parsedDoc.paths).length,
        });
      }

      // External $ref rejection check (API-SEC-003)
      const externalRefs = collectExternalRefs(parsedDoc);
      if (externalRefs.length > 0) {
        findings.push({
          id: 'API-SEC-003',
          title: 'Prohibited External or Non-Local $ref Reference in API Specification',
          category: 'API Security',
          severity: 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: candidate.url,
          result_status: 'fail',
          summary: `Detected ${externalRefs.length} non-local $ref pointer(s) referencing external URLs or filesystem paths. External references were blocked and never fetched.`,
          evidence: {
            blocked_external_refs: externalRefs.slice(0, 10),
            external_fetching_performed: false,
          },
          evidence_references: [candidate.url, 'api_spec.$ref'],
          redacted_evidence_excerpt: externalRefs.slice(0, 3).join(', ').slice(0, 200),
          limitations:
            'External and relative file $ref values are strictly rejected without network or filesystem resolution to prevent SSRF and local file disclosure.',
          business_impact:
            'Automated API gateways, code generators, or validators that dereference external $ref URIs can suffer SSRF, supply-chain schema poisoning, or local file exfiltration.',
          remediation:
            'Bundle all reusable schemas internally under #/components/schemas (OpenAPI 3.x) or #/definitions (Swagger 2.0) and disable external $ref resolution in tooling.',
          references: ['https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/'],
          cvss_score: 5.3,
          cwe_ids: ['CWE-918'],
          owasp_categories: ['API7:2023-Server Side Request Forgery'],
        });
      }

      // Collect server URLs / schemes
      const serverUrls: string[] = [];
      if (specType === 'openapi3' && Array.isArray(parsedDoc.servers)) {
        for (const srv of (parsedDoc.servers as unknown[]).slice(0, 20)) {
          if (isPlainRecord(srv) && typeof srv.url === 'string' && srv.url.trim()) {
            serverUrls.push(redactUrlSecrets(srv.url.trim()));
          }
        }
      } else if (specType === 'swagger2') {
        const host = typeof parsedDoc.host === 'string' ? parsedDoc.host.trim() : '';
        const basePath = typeof parsedDoc.basePath === 'string' ? parsedDoc.basePath.trim() : '';
        const schemes = Array.isArray(parsedDoc.schemes)
          ? (parsedDoc.schemes as unknown[]).map((s) => String(s).toLowerCase())
          : [];
        for (const sch of schemes.slice(0, 5)) {
          if (sch === 'http' || sch === 'https') {
            serverUrls.push(`${sch}://${host || context.target.hostname}${basePath}`);
          }
        }
      }

      const plaintextServers = serverUrls.filter((u) => /^http:\/\//i.test(u));

      // Collect security schemes
      const rawSchemes =
        specType === 'openapi3'
          ? isPlainRecord(parsedDoc.components) && isPlainRecord(parsedDoc.components.securitySchemes)
            ? parsedDoc.components.securitySchemes
            : {}
          : isPlainRecord(parsedDoc.securityDefinitions)
            ? parsedDoc.securityDefinitions
            : {};

      const schemeEntries = Object.entries(rawSchemes).filter(([, v]) => isPlainRecord(v)) as Array<
        [string, Record<string, unknown>]
      >;
      const globalSecurity = Array.isArray(parsedDoc.security) ? parsedDoc.security : [];

      // Collect operations from paths (bounded to 500 operations)
      const operations: OperationRecord[] = [];
      const versionTags = new Set<string>();
      const deprecatedOps: string[] = [];

      for (const [rawPath, pathItemVal] of Object.entries(parsedDoc.paths)) {
        if (operations.length >= 500) break;
        const pathItem = resolveMaybeRef(parsedDoc, pathItemVal);
        if (!pathItem) continue;

        const verMatch = rawPath.match(/\/(v\d+(?:\.\d+)?)\b/i);
        if (verMatch) versionTags.add(verMatch[1].toLowerCase());

        const pathLevelParams = Array.isArray(pathItem.parameters)
          ? (pathItem.parameters as unknown[])
              .map((p) => resolveMaybeRef(parsedDoc, p))
              .filter((p): p is Record<string, unknown> => p !== null)
          : [];

        for (const method of HTTP_METHODS) {
          const opRaw = pathItem[method];
          if (!isPlainRecord(opRaw)) continue;
          if (operations.length >= 500) break;

          const opParams = Array.isArray(opRaw.parameters)
            ? (opRaw.parameters as unknown[])
                .map((p) => resolveMaybeRef(parsedDoc, p))
                .filter((p): p is Record<string, unknown> => p !== null)
            : [];

          const reqBody = resolveMaybeRef(parsedDoc, opRaw.requestBody);
          const opResponses = isPlainRecord(opRaw.responses) ? opRaw.responses : {};
          const hasExplicitSecurity = Object.prototype.hasOwnProperty.call(opRaw, 'security');
          const opSecurity = hasExplicitSecurity && Array.isArray(opRaw.security)
            ? (opRaw.security as unknown[])
            : globalSecurity;

          const opLabel = `${method.toUpperCase()} ${rawPath}`;
          const isDeprecated = opRaw.deprecated === true;
          if (isDeprecated) deprecatedOps.push(opLabel);

          operations.push({
            path: rawPath,
            method: method.toUpperCase(),
            operationId:
              typeof opRaw.operationId === 'string' && opRaw.operationId.trim()
                ? opRaw.operationId.trim()
                : opLabel,
            deprecated: isDeprecated,
            hasExplicitSecurity,
            security: opSecurity,
            parameters: [...pathLevelParams, ...opParams],
            requestBody: reqBody,
            responses: opResponses,
          });

          try {
            const baseOrigin =
              serverUrls[0] && /^https?:\/\//i.test(serverUrls[0])
                ? serverUrls[0]
                : context.target.parsedUrl.origin;
            addEndpoint(new URL(rawPath, baseOrigin).toString(), method.toUpperCase(), 'script');
          } catch {
            addEndpoint(rawPath, method.toUpperCase(), 'script');
          }
        }
      }

      totalSpecOperations += operations.length;

      // Helper: does an operation have at least one non-empty security requirement object?
      const isOpAuthenticated = (op: OperationRecord): boolean =>
        op.security.some((req) => isPlainRecord(req) && Object.keys(req).length > 0);

      // 2B-1. Missing global authentication / security schemes (API-SEC-004)
      const authenticatedOps = operations.filter(isOpAuthenticated);
      const unauthenticatedOps = operations.filter((op) => !isOpAuthenticated(op));

      if (schemeEntries.length === 0 || (operations.length > 0 && authenticatedOps.length === 0)) {
        findings.push({
          id: 'API-SEC-004',
          title: 'API Specification Lacks Authentication Schemes or Security Requirements',
          category: 'API Security',
          severity: 'High',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: candidate.url,
          result_status: 'fail',
          summary:
            schemeEntries.length === 0
              ? `API specification defines zero security schemes across ${operations.length} documented operation(s).`
              : `API specification defines ${schemeEntries.length} security scheme(s), but none of the ${operations.length} documented operation(s) require authentication.`,
          evidence: {
            spec_type: specType,
            security_scheme_count: schemeEntries.length,
            total_operations: operations.length,
            authenticated_operations: authenticatedOps.length,
            sample_unauthenticated_operations: unauthenticatedOps
              .slice(0, 8)
              .map((o) => `${o.method} ${o.path}`),
          },
          evidence_references: [
            candidate.url,
            specType === 'openapi3' ? 'components.securitySchemes' : 'securityDefinitions',
            'security',
          ],
          limitations: API_STATIC_LIMITATION,
          business_impact:
            'Undocumented or missing API authentication requirements increase the likelihood of unauthenticated access to sensitive business endpoints.',
          remediation:
            'Define strong authentication schemes (OAuth 2.0 / OIDC or short-lived Bearer JWT over HTTPS) in components.securitySchemes and apply global security by default.',
          references: ['https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/'],
          cvss_score: 7.5,
          cwe_ids: ['CWE-306'],
          owasp_categories: ['API2:2023-Broken Authentication'],
        });
      } else if (unauthenticatedOps.length > 0) {
        // 2B-2. Inconsistent authentication requirements across operations (API-SEC-005)
        const nonPublicUnauthOps = unauthenticatedOps.filter(
          (op) =>
            STATE_CHANGING_METHODS.has(op.method.toLowerCase()) ||
            !/^\/(?:health|healthz|ready|readyz|ping|status|version|public|login|signin|oauth|token|jwks|\.well-known)(?:\/|$)/i.test(
              op.path
            )
        );
        if (nonPublicUnauthOps.length > 0) {
          findings.push({
            id: 'API-SEC-005',
            title: 'Inconsistent Authentication Requirements Across API Operations',
            category: 'API Security',
            severity: 'Medium',
            status: 'Potential Risk',
            confidence: 'High',
            affected_url: candidate.url,
            result_status: 'warning',
            summary: `${nonPublicUnauthOps.length} of ${operations.length} documented operation(s) omit authentication or explicitly override global security with security: [].`,
            evidence: {
              authenticated_operations: authenticatedOps.length,
              unauthenticated_non_public_operations: nonPublicUnauthOps
                .slice(0, 12)
                .map((o) => ({
                  operation: `${o.method} ${o.path}`,
                  explicit_empty_override: o.hasExplicitSecurity && o.security.length === 0,
                })),
            },
            evidence_references: [candidate.url, 'paths.*.security'],
            limitations: API_STATIC_LIMITATION,
            business_impact:
              'Inconsistent per-operation security overrides frequently leave state-changing or data-bearing API endpoints exposed without authentication.',
            remediation:
              'Enforce authentication globally in the OpenAPI contract and explicitly audit and justify any operation overriding security: [].',
            references: ['https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/'],
            cvss_score: 5.3,
            cwe_ids: ['CWE-306', 'CWE-862'],
            owasp_categories: ['API2:2023-Broken Authentication'],
          });
        }
      }

      // 2B-3. Weak or insecure authentication configuration indicators (API-SEC-006)
      const weakAuthIssues: string[] = [];
      for (const [schemeName, schemeObj] of schemeEntries) {
        const sType = String(schemeObj.type || '').toLowerCase();
        const sScheme = String(schemeObj.scheme || '').toLowerCase();
        const sIn = String(schemeObj.in || '').toLowerCase();

        if (sType === 'apikey' && sIn === 'query') {
          weakAuthIssues.push(`Scheme '${schemeName}' transmits API key in URL query string (in: query)`);
        }
        if ((sType === 'http' && sScheme === 'basic') || sType === 'basic') {
          if (plaintextServers.length > 0) {
            weakAuthIssues.push(
              `Scheme '${schemeName}' uses HTTP Basic authentication alongside plaintext http:// server URL(s)`
            );
          } else {
            weakAuthIssues.push(
              `Scheme '${schemeName}' uses static HTTP Basic authentication (verify MFA/token rotation and strict HTTPS)`
            );
          }
        }
        if (sType === 'oauth2') {
          const flows = isPlainRecord(schemeObj.flows) ? schemeObj.flows : null;
          const legacyFlow = typeof schemeObj.flow === 'string' ? schemeObj.flow.toLowerCase() : '';
          if ((flows && isPlainRecord(flows.implicit)) || legacyFlow === 'implicit') {
            weakAuthIssues.push(
              `Scheme '${schemeName}' configures deprecated OAuth 2.0 Implicit grant flow`
            );
          }
          if ((flows && isPlainRecord(flows.password)) || legacyFlow === 'password') {
            weakAuthIssues.push(
              `Scheme '${schemeName}' configures legacy OAuth 2.0 Resource Owner Password Credentials flow`
            );
          }
        }
      }

      // Check query parameters named token / api_key / access_token / jwt in operations
      const queryTokenOps: string[] = [];
      for (const op of operations) {
        for (const p of op.parameters) {
          const pIn = String(p.in || '').toLowerCase();
          const pName = String(p.name || '').toLowerCase();
          if (
            pIn === 'query' &&
            /^(?:token|jwt|access_?token|id_?token|api_?key|apikey|auth|secret|password)$/.test(pName)
          ) {
            queryTokenOps.push(`${op.method} ${op.path} (?${pName})`);
          }
        }
      }
      if (queryTokenOps.length > 0) {
        weakAuthIssues.push(
          `Operations accept credentials/tokens in URL query parameters: ${queryTokenOps.slice(0, 5).join(', ')}`
        );
      }
      if (plaintextServers.length > 0) {
        weakAuthIssues.push(
          `API specification publishes plaintext http:// server endpoint(s): ${plaintextServers.slice(0, 4).join(', ')}`
        );
      }

      if (weakAuthIssues.length > 0) {
        const highRiskAuth =
          plaintextServers.length > 0 ||
          queryTokenOps.length > 0 ||
          weakAuthIssues.some((i) => i.includes('in: query') || i.includes('Implicit'));
        findings.push({
          id: 'API-SEC-006',
          title: 'Weak or Insecure API Authentication or Token Transport Configuration',
          category: 'API Security',
          severity: highRiskAuth ? 'High' : 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: candidate.url,
          result_status: 'fail',
          summary: `Detected ${weakAuthIssues.length} weak authentication or credential-transport configuration indicator(s) in the API specification.`,
          evidence: {
            issues: weakAuthIssues,
            plaintext_servers: plaintextServers,
            query_token_operations: queryTokenOps.slice(0, 10),
            delegated_tls_scanner: delegatedControls.tls,
          },
          evidence_references: [candidate.url, 'components.securitySchemes', 'servers'],
          redacted_evidence_excerpt: weakAuthIssues.slice(0, 2).join('; ').slice(0, 220),
          limitations: API_STATIC_LIMITATION,
          business_impact:
            'Tokens passed in URL query strings leak into logs/referrers, deprecated OAuth2 flows expose tokens to browser interception, and plaintext HTTP exposes credentials in transit.',
          remediation:
            'Require HTTPS-only server URLs, pass Bearer/API credentials strictly via Authorization headers, and replace OAuth2 Implicit/ROPC flows with Authorization Code + PKCE.',
          references: [
            'https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics',
            'https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/',
          ],
          cvss_score: highRiskAuth ? 7.4 : 5.3,
          cwe_ids: ['CWE-598', 'CWE-319', 'CWE-287'],
          owasp_categories: ['API2:2023-Broken Authentication'],
        });
      }

      // 2B-4. Hardcoded secrets & weak JWTs embedded inside the API specification (API-SEC-007)
      // Reuses verified inspectJwtTokensInText() from jwtSecurityScanner without duplicating HTTP response findings!
      const specSecrets = findRedactedSecretsInText(rawTextForSecretScan, 8);
      const specJwts = inspectJwtTokensInText(rawTextForSecretScan, 5);
      const riskySpecJwts = specJwts.filter(
        (j) => j.weakAlgorithmOrUnsigned || j.missingExp || j.sensitiveClaimKeys.length > 0 || j.expired
      );

      if (specSecrets.length > 0 || specJwts.length > 0) {
        const hasCriticalOrWeakJwt =
          specSecrets.some((s) => s.type.includes('Private Key') || s.type.includes('Stripe') || s.type.includes('GitHub')) ||
          riskySpecJwts.some((j) => j.weakAlgorithmOrUnsigned || j.sensitiveClaimKeys.length > 0);
        findings.push({
          id: 'API-SEC-007',
          title: 'Embedded Credential, Secret, or JWT Example Detected in API Specification',
          category: 'API Security',
          severity: hasCriticalOrWeakJwt ? 'High' : 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: candidate.url,
          result_status: 'fail',
          summary: `Found ${specSecrets.length} redacted secret/credential pattern(s) and ${specJwts.length} embedded JWT example(s) (${riskySpecJwts.length} with weak alg/exp/sensitive claims) inside the API specification. All raw token material is redacted.`,
          evidence: {
            redacted_secrets: specSecrets,
            redacted_spec_jwts: specJwts.map((j) => ({
              redacted_token: j.redactedToken,
              alg: j.alg,
              weak_or_unsigned: j.weakAlgorithmOrUnsigned,
              missing_exp: j.missingExp,
              expired: j.expired,
              sensitive_claim_keys: j.sensitiveClaimKeys,
            })),
            reused_jwt_logic: 'jwtSecurityScanner.inspectJwtTokensInText',
            http_response_jwt_ownership: delegatedControls.jwt_http_responses,
          },
          evidence_references: [candidate.url, 'api_spec.examples'],
          redacted_evidence_excerpt: [
            ...specSecrets.map((s) => `${s.type}: ${s.redacted}`),
            ...specJwts.map((j) => `JWT(${j.alg}): ${j.redactedToken}`),
          ]
            .slice(0, 3)
            .join(' | ')
            .slice(0, 220),
          limitations: `${API_STATIC_LIMITATION} Cryptographic JWT signature verification against server signing keys was not performed; live HTTP response JWT checks remain owned by jwt_security.`,
          business_impact:
            'Real or reusable credentials embedded in OpenAPI examples, defaults, or descriptions can be harvested by anyone with access to API documentation or repositories.',
          remediation:
            'Replace all credential examples in OpenAPI/Swagger specs with synthetic non-secret placeholders and immediately rotate any real tokens or keys that were committed.',
          references: ['https://cwe.mitre.org/data/definitions/798.html'],
          cvss_score: hasCriticalOrWeakJwt ? 7.5 : 5.3,
          cwe_ids: ['CWE-798', 'CWE-200'],
          owasp_categories: ['API2:2023-Broken Authentication'],
        });
      }

      // 2C-1. Potential Broken Object-Level Authorization (BOLA / IDOR) indicators (API-SEC-008)
      const bolaCandidates: Array<{
        operation: string;
        objectParams: string[];
        reasons: string[];
      }> = [];

      for (const op of operations) {
        OBJECT_ID_PARAM_PATTERN.lastIndex = 0;
        const objParams: string[] = [];
        let m: RegExpExecArray | null;
        while ((m = OBJECT_ID_PARAM_PATTERN.exec(op.path)) !== null) {
          objParams.push(m[1]);
        }
        if (objParams.length === 0) continue;

        const reasons: string[] = [];
        const hasAuth = isOpAuthenticated(op);
        if (!hasAuth) {
          reasons.push('no documented security requirement');
        }
        const has403 = Object.prototype.hasOwnProperty.call(op.responses, '403');
        if (!has403) {
          reasons.push('omits documented 403 Forbidden authorization response');
        }
        const hasSequentialIntId = op.parameters.some((p) => {
          if (String(p.in || '').toLowerCase() !== 'path') return false;
          if (!objParams.includes(String(p.name || ''))) return false;
          const pSchema = resolveMaybeRef(parsedDoc, p.schema) ?? p;
          return String(pSchema.type || '').toLowerCase() === 'integer';
        });
        if (hasSequentialIntId) {
          reasons.push('uses sequential integer object identifier');
        }

        if (!hasAuth || (hasSequentialIntId && !has403) || (STATE_CHANGING_METHODS.has(op.method.toLowerCase()) && !has403)) {
          bolaCandidates.push({
            operation: `${op.method} ${op.path}`,
            objectParams: objParams,
            reasons,
          });
        }
      }

      if (bolaCandidates.length > 0) {
        findings.push({
          id: 'API-SEC-008',
          title: 'Potential Broken Object-Level Authorization (BOLA) Exposure Indicators',
          category: 'API Security',
          severity: 'Medium',
          status: 'Potential Risk',
          confidence: 'Medium',
          affected_url: candidate.url,
          result_status: 'warning',
          summary: `Identified ${bolaCandidates.length} parameterized object-access operation(s) exhibiting static BOLA/IDOR risk indicators (missing auth, missing 403 contract, or sequential integer IDs).`,
          evidence: {
            candidate_count: bolaCandidates.length,
            candidates: bolaCandidates.slice(0, 12),
            runtime_enforcement_tested: false,
          },
          evidence_references: [candidate.url, ...bolaCandidates.slice(0, 4).map((c) => c.operation)],
          redacted_evidence_excerpt: bolaCandidates
            .slice(0, 3)
            .map((c) => `${c.operation} (${c.reasons.join(', ')})`)
            .join('; ')
            .slice(0, 220),
          limitations:
            'Static OpenAPI specification analysis cannot prove whether runtime object-level ownership checks are enforced on the backend; treat as a prioritized authorization review warning.',
          business_impact:
            'If object-level ownership checks are missing at runtime, authenticated or unauthenticated callers could read, modify, or delete records belonging to other tenants or users.',
          remediation:
            'Enforce server-side subject/tenant ownership verification on every object-ID lookup, document 403 Forbidden responses, and prefer non-guessable UUIDv4/ULID resource identifiers.',
          references: ['https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/'],
          cvss_score: 6.5,
          cwe_ids: ['CWE-639'],
          owasp_categories: ['API1:2023-Broken Object Level Authorization'],
        });
      }

      // 2C-2. Potential Broken Function-Level Authorization (BFLA) / Privileged Endpoints (API-SEC-009)
      const bflaCandidates: Array<{ operation: string; reason: string }> = [];
      for (const op of operations) {
        const isPrivilegedPath = SENSITIVE_PATH_PATTERN.test(op.path);
        const isDestructive = op.method === 'DELETE';
        const hasAuth = isOpAuthenticated(op);

        // Check for wildcard or absent OAuth2 scopes on privileged routes
        const declaredScopes: string[] = [];
        for (const reqObj of op.security) {
          if (!isPlainRecord(reqObj)) continue;
          for (const val of Object.values(reqObj)) {
            if (Array.isArray(val)) {
              for (const s of val) declaredScopes.push(String(s));
            }
          }
        }
        const hasWildcardScope = declaredScopes.some((s) => s === '*' || s.endsWith(':*') || s === 'all');

        if (isPrivilegedPath && !hasAuth) {
          bflaCandidates.push({
            operation: `${op.method} ${op.path}`,
            reason: 'privileged/administrative endpoint lacks documented authentication',
          });
        } else if (isPrivilegedPath && hasWildcardScope) {
          bflaCandidates.push({
            operation: `${op.method} ${op.path}`,
            reason: `overly broad wildcard scope (${declaredScopes.filter((s) => s.includes('*') || s === 'all').join(', ')})`,
          });
        } else if (isPrivilegedPath && !Object.prototype.hasOwnProperty.call(op.responses, '403')) {
          bflaCandidates.push({
            operation: `${op.method} ${op.path}`,
            reason: 'privileged endpoint lacks documented 403 Forbidden role-enforcement contract',
          });
        } else if (isDestructive && !hasAuth) {
          bflaCandidates.push({
            operation: `${op.method} ${op.path}`,
            reason: 'DELETE operation lacks documented authentication/authorization requirements',
          });
        }
      }

      if (bflaCandidates.length > 0) {
        const hasUnauthAdmin = bflaCandidates.some((c) => c.reason.includes('lacks documented authentication'));
        findings.push({
          id: 'API-SEC-009',
          title: 'Potential Broken Function-Level Authorization (BFLA) or Privileged Route Exposure',
          category: 'API Security',
          severity: hasUnauthAdmin ? 'High' : 'Medium',
          status: 'Potential Risk',
          confidence: 'Medium',
          affected_url: candidate.url,
          result_status: 'warning',
          summary: `Detected ${bflaCandidates.length} administrative, privileged, or destructive operation(s) lacking explicit least-privilege authorization contracts.`,
          evidence: {
            candidate_count: bflaCandidates.length,
            candidates: bflaCandidates.slice(0, 12),
            runtime_enforcement_tested: false,
          },
          evidence_references: [candidate.url, ...bflaCandidates.slice(0, 4).map((c) => c.operation)],
          redacted_evidence_excerpt: bflaCandidates
            .slice(0, 3)
            .map((c) => `${c.operation}: ${c.reason}`)
            .join('; ')
            .slice(0, 220),
          limitations:
            'Static OpenAPI documentation cannot prove whether runtime RBAC/ABAC middleware rejects unauthorized callers; verify role enforcement via authorized runtime testing.',
          business_impact:
            'Missing or overly broad function-level authorization allows regular users or external callers to invoke administrative or destructive API actions.',
          remediation:
            'Separate administrative APIs onto restricted gateways/scopes, enforce explicit deny-by-default RBAC middleware on every controller, and replace wildcard scopes with granular permissions.',
          references: ['https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/'],
          cvss_score: hasUnauthAdmin ? 7.5 : 5.4,
          cwe_ids: ['CWE-285', 'CWE-862'],
          owasp_categories: ['API5:2023-Broken Function Level Authorization'],
        });
      }

      // 2D-1. Input & Request Validation weaknesses (API-SEC-010)
      const schemaWeaknesses: Array<{ operation: string; issue: string }> = [];
      for (const op of operations) {
        const methodLower = op.method.toLowerCase();
        if (methodLower === 'post' || methodLower === 'put' || methodLower === 'patch') {
          if (specType === 'openapi3') {
            if (!op.requestBody) {
              schemaWeaknesses.push({
                operation: `${op.method} ${op.path}`,
                issue: 'missing requestBody schema definition',
              });
            } else if (isPlainRecord(op.requestBody.content)) {
              const contentTypes = Object.keys(op.requestBody.content);
              const unsafeCts = contentTypes.filter(
                (ct) => ct === '*/*' || ct.toLowerCase() === 'text/plain' || ct.toLowerCase().includes('xml')
              );
              if (unsafeCts.length > 0) {
                schemaWeaknesses.push({
                  operation: `${op.method} ${op.path}`,
                  issue: `permissive or unsafe request content-type (${unsafeCts.join(', ')})`,
                });
              }
              for (const [ct, mediaVal] of Object.entries(op.requestBody.content)) {
                const media = resolveMaybeRef(parsedDoc, mediaVal);
                const schema = media ? resolveMaybeRef(parsedDoc, media.schema) : null;
                if (!schema) {
                  schemaWeaknesses.push({
                    operation: `${op.method} ${op.path}`,
                    issue: `content-type '${ct}' lacks a request schema`,
                  });
                  continue;
                }
                if (schema.additionalProperties === true) {
                  schemaWeaknesses.push({
                    operation: `${op.method} ${op.path}`,
                    issue: 'request schema allows additionalProperties: true (mass-assignment risk)',
                  });
                } else if (
                  schema.type === 'object' &&
                  (!isPlainRecord(schema.properties) || Object.keys(schema.properties).length === 0)
                ) {
                  schemaWeaknesses.push({
                    operation: `${op.method} ${op.path}`,
                    issue: 'unconstrained free-form object request schema with no declared properties',
                  });
                }
              }
            }
          } else {
            // Swagger 2.0 body param check
            const bodyParams = op.parameters.filter((p) => String(p.in || '').toLowerCase() === 'body');
            if (bodyParams.length === 0) {
              schemaWeaknesses.push({
                operation: `${op.method} ${op.path}`,
                issue: 'missing Swagger 2.0 body parameter schema',
              });
            } else {
              for (const bp of bodyParams) {
                const schema = resolveMaybeRef(parsedDoc, bp.schema);
                if (!schema || schema.additionalProperties === true) {
                  schemaWeaknesses.push({
                    operation: `${op.method} ${op.path}`,
                    issue: 'Swagger 2.0 body schema missing or permits additionalProperties: true',
                  });
                }
              }
            }
          }
        }

        // Check unconstrained query/path string or numeric parameters
        let unconstrainedParams = 0;
        for (const p of op.parameters) {
          const pIn = String(p.in || '').toLowerCase();
          if (pIn !== 'query' && pIn !== 'path') continue;
          const pSchema = resolveMaybeRef(parsedDoc, p.schema) ?? p;
          const pType = String(pSchema.type || '').toLowerCase();
          if (
            pType === 'string' &&
            pSchema.maxLength === undefined &&
            pSchema.pattern === undefined &&
            !Array.isArray(pSchema.enum) &&
            pSchema.format === undefined
          ) {
            unconstrainedParams += 1;
          } else if (
            (pType === 'integer' || pType === 'number') &&
            pSchema.minimum === undefined &&
            pSchema.maximum === undefined &&
            !Array.isArray(pSchema.enum)
          ) {
            unconstrainedParams += 1;
          }
        }
        if (unconstrainedParams >= 2) {
          schemaWeaknesses.push({
            operation: `${op.method} ${op.path}`,
            issue: `${unconstrainedParams} query/path parameter(s) lack maxLength, pattern, enum, or numeric bounds`,
          });
        }
      }

      if (schemaWeaknesses.length > 0) {
        findings.push({
          id: 'API-SEC-010',
          title: 'Missing or Overly Permissive API Request Schema & Input Validation',
          category: 'API Security',
          severity: 'Medium',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: candidate.url,
          result_status: 'warning',
          summary: `Detected ${schemaWeaknesses.length} input/schema validation weakness(es) across API operations (missing schemas, additionalProperties: true, permissive content-types, or unbounded parameters).`,
          evidence: {
            weakness_count: schemaWeaknesses.length,
            weaknesses: schemaWeaknesses.slice(0, 15),
          },
          evidence_references: [candidate.url, 'paths.*.requestBody', 'paths.*.parameters'],
          redacted_evidence_excerpt: schemaWeaknesses
            .slice(0, 3)
            .map((w) => `${w.operation}: ${w.issue}`)
            .join('; ')
            .slice(0, 220),
          limitations: API_STATIC_LIMITATION,
          business_impact:
            'Overly permissive request schemas enable mass assignment (BOPLA), injection/parser abuse, and resource exhaustion via oversized inputs.',
          remediation:
            'Define strict schemas with additionalProperties: false, explicit property allowlists, maxLength/pattern/min/max constraints, and strict application/json content-type enforcement.',
          references: ['https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/'],
          cvss_score: 5.3,
          cwe_ids: ['CWE-20', 'CWE-915'],
          owasp_categories: ['API3:2023-Broken Object Property Level Authorization'],
        });
      }

      // 2D-2. Missing pagination / collection size constraints (API-SEC-011)
      const unboundedListOps: string[] = [];
      for (const op of operations) {
        if (op.method !== 'GET') continue;
        const okResp =
          resolveMaybeRef(parsedDoc, op.responses['200']) ??
          resolveMaybeRef(parsedDoc, op.responses['201']);
        if (!okResp) continue;

        let returnsArray = false;
        if (specType === 'openapi3' && isPlainRecord(okResp.content)) {
          for (const mediaVal of Object.values(okResp.content)) {
            const media = resolveMaybeRef(parsedDoc, mediaVal);
            if (media?.schema && schemaReturnsArray(parsedDoc, media.schema)) {
              returnsArray = true;
              break;
            }
          }
        } else if (specType === 'swagger2' && okResp.schema) {
          returnsArray = schemaReturnsArray(parsedDoc, okResp.schema);
        }

        if (!returnsArray) continue;

        const paginationParam = op.parameters.find((p) =>
          PAGINATION_PARAM_NAMES.has(String(p.name || '').toLowerCase())
        );
        if (!paginationParam) {
          unboundedListOps.push(`${op.method} ${op.path} (no pagination parameter)`);
        } else {
          const pSchema = resolveMaybeRef(parsedDoc, paginationParam.schema) ?? paginationParam;
          if (pSchema.maximum === undefined) {
            unboundedListOps.push(
              `${op.method} ${op.path} (parameter '${String(paginationParam.name)}' lacks maximum cap)`
            );
          }
        }
      }

      if (unboundedListOps.length > 0) {
        findings.push({
          id: 'API-SEC-011',
          title: 'API Collection Endpoints Missing Pagination or Page-Size Upper Bounds',
          category: 'API Security',
          severity: 'Low',
          status: 'Potential Risk',
          confidence: 'Medium',
          affected_url: candidate.url,
          result_status: 'warning',
          summary: `${unboundedListOps.length} collection GET operation(s) return array payloads without bounded pagination limits.`,
          evidence: {
            unbounded_operations: unboundedListOps.slice(0, 12),
          },
          evidence_references: [candidate.url, 'paths.*.get.parameters'],
          limitations: API_STATIC_LIMITATION,
          business_impact:
            'Unbounded collection queries can cause high database/memory load (Unrestricted Resource Consumption) and bulk data scraping.',
          remediation:
            'Require cursor or page-size pagination parameters with strict server-enforced maximum caps (for example maximum: 100).',
          references: ['https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/'],
          cvss_score: 3.7,
          cwe_ids: ['CWE-770'],
          owasp_categories: ['API4:2023-Unrestricted Resource Consumption'],
        });
      }

      // 2E-1. Sensitive response properties & excessive data exposure (API-SEC-012)
      const sensitiveResponseExposures: Array<{ operation: string; properties: string[] }> = [];
      const specErrorLeakOps: Array<{ operation: string; properties: string[] }> = [];

      for (const op of operations) {
        for (const [statusCode, respVal] of Object.entries(op.responses)) {
          const respObj = resolveMaybeRef(parsedDoc, respVal);
          if (!respObj) continue;

          if (statusCode === '429') {
            specHasRateLimitContract = true;
          }
          if (isPlainRecord(respObj.headers)) {
            const hdrNames = Object.keys(respObj.headers).map((h) => h.toLowerCase());
            if (hdrNames.some((h) => h.includes('ratelimit') || h.includes('rate-limit') || h === 'retry-after')) {
              specHasRateLimitContract = true;
            }
          }

          const propNames: string[] = [];
          if (specType === 'openapi3' && isPlainRecord(respObj.content)) {
            for (const mediaVal of Object.values(respObj.content)) {
              const media = resolveMaybeRef(parsedDoc, mediaVal);
              if (media?.schema) {
                propNames.push(...extractSchemaPropertyNames(parsedDoc, media.schema));
              }
            }
          } else if (specType === 'swagger2' && respObj.schema) {
            propNames.push(...extractSchemaPropertyNames(parsedDoc, respObj.schema));
          }

          const uniqueProps = Array.from(new Set(propNames));
          if (/^2\d\d$/.test(statusCode)) {
            const matchedSensitive = uniqueProps.filter((p) => SENSITIVE_SCHEMA_PROP_PATTERN.test(p));
            if (matchedSensitive.length > 0) {
              sensitiveResponseExposures.push({
                operation: `${op.method} ${op.path} (${statusCode})`,
                properties: matchedSensitive,
              });
            }
          } else if (/^[45]\d\d$/.test(statusCode) || statusCode === 'default') {
            const matchedErrorLeak = uniqueProps.filter((p) => ERROR_DISCLOSURE_PROP_PATTERN.test(p));
            if (matchedErrorLeak.length > 0) {
              specErrorLeakOps.push({
                operation: `${op.method} ${op.path} (${statusCode})`,
                properties: matchedErrorLeak,
              });
            }
          }
        }
      }

      if (sensitiveResponseExposures.length > 0) {
        findings.push({
          id: 'API-SEC-012',
          title: 'Sensitive Data Properties Documented in API Response Schemas',
          category: 'API Security',
          severity: 'Medium',
          status: 'Potential Risk',
          confidence: 'High',
          affected_url: candidate.url,
          result_status: 'warning',
          summary: `${sensitiveResponseExposures.length} API response schema(s) expose sensitive credential, secret, or high-sensitivity PII property names.`,
          evidence: {
            exposed_response_schemas: sensitiveResponseExposures.slice(0, 12),
          },
          evidence_references: [candidate.url, 'paths.*.responses.2xx'],
          redacted_evidence_excerpt: sensitiveResponseExposures
            .slice(0, 3)
            .map((e) => `${e.operation}: [${e.properties.join(', ')}]`)
            .join('; ')
            .slice(0, 220),
          limitations: API_STATIC_LIMITATION,
          business_impact:
            'Returning internal secrets, password hashes, or sensitive PII in general API DTOs causes Excessive Data Exposure even when clients hide fields in the UI.',
          remediation:
            'Use minimal purpose-built response DTOs that exclude credentials, password hashes, internal tokens, and unnecessary PII fields at the serialization layer.',
          references: ['https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/'],
          cvss_score: 5.3,
          cwe_ids: ['CWE-200', 'CWE-213'],
          owasp_categories: ['API3:2023-Broken Object Property Level Authorization'],
        });
      }

      if (specErrorLeakOps.length > 0) {
        for (const item of specErrorLeakOps) {
          allSpecErrorLeakOps.push({
            url: candidate.url,
            operation: item.operation,
            properties: item.properties,
          });
        }
      }

      // 2A & 2F. Deprecated endpoints & API version lifecycle (API-SEC-014)
      if (flagDeprecated && (deprecatedOps.length > 0 || versionTags.size > 1)) {
        findings.push({
          id: 'API-SEC-014',
          title: 'Deprecated API Operations or Multiple Coexisting Legacy API Versions',
          category: 'API Security',
          severity: 'Low',
          status: 'Confirmed',
          confidence: 'High',
          affected_url: candidate.url,
          result_status: 'warning',
          summary: [
            deprecatedOps.length > 0
              ? `${deprecatedOps.length} operation(s) are marked deprecated: true in the active specification`
              : null,
            versionTags.size > 1
              ? `multiple API versions coexist (${Array.from(versionTags).sort().join(', ')})`
              : null,
          ]
            .filter(Boolean)
            .join('; ') + '.',
          evidence: {
            deprecated_operations: deprecatedOps.slice(0, 15),
            detected_api_versions: Array.from(versionTags).sort(),
          },
          evidence_references: [candidate.url, 'paths.*.deprecated'],
          limitations: API_STATIC_LIMITATION,
          business_impact:
            'Retained deprecated endpoints and legacy API versions often lag behind current authentication, rate-limiting, and validation controls (Improper Inventory Management).',
          remediation:
            'Publish explicit Sunset headers and decommissioning schedules for deprecated operations and retire legacy major API versions once clients migrate.',
          references: ['https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/'],
          cvss_score: 3.1,
          cwe_ids: ['CWE-1059'],
          owasp_categories: ['API9:2023-Improper Inventory Management'],
        });
      }
    }

    // 3. Emit consolidated spec validation errors (API-SEC-002)
    if (specValidationFailures.length > 0) {
      const primaryFailure = specValidationFailures[0];
      const highestSeverity = specValidationFailures.some((f) => f.severity === 'Medium')
        ? 'Medium'
        : 'Low';
      const highestCvss = Math.max(...specValidationFailures.map((f) => f.cvss));
      findings.push({
        id: 'API-SEC-002',
        title: 'Invalid, Malformed, or Policy-Rejected API Specification Input',
        category: 'API Security',
        severity: highestSeverity,
        status: 'Confirmed',
        confidence: 'High',
        affected_url: primaryFailure.url,
        result_status: 'warning',
        summary: `API specification could not be safely parsed or validated (${primaryFailure.code}): ${primaryFailure.message}`,
        evidence: {
          validation_error_code: primaryFailure.code,
          source: primaryFailure.source,
          ...primaryFailure.extraEvidence,
          failure_count: specValidationFailures.length,
        },
        evidence_references: [primaryFailure.url, `api_spec.validation.${primaryFailure.code}`],
        redacted_evidence_excerpt: primaryFailure.message,
        limitations:
          'Untrusted OpenAPI/Swagger inputs are strictly bounded by size, nesting depth, safe JSON_SCHEMA YAML parsing, and prototype-pollution guards.',
        business_impact:
          'Malformed or unsafe API definitions prevent automated security review and may indicate schema governance or parser-safety risks.',
        remediation:
          'Validate API specifications against the official OpenAPI 3.x or Swagger 2.0 JSON Schema, remove forbidden keys or custom YAML tags, and keep specs within safe size bounds.',
        references: ['https://spec.openapis.org/oas/latest.html'],
        cvss_score: highestCvss,
        cwe_ids: ['CWE-20'],
      });
    }

    // 4. Emit consolidated public API specification / interactive docs exposure (API-SEC-001)
    if (publicSpecExposures.length > 0 || observedDocIndicators.length > 0) {
      emittedDocExposure = true;
      const firstSpec = publicSpecExposures[0];
      const primaryUrl = firstSpec ? firstSpec.url : observedDocIndicators[0].url;
      const docIndicatorSummary = Array.from(
        new Set(observedDocIndicators.map((d) => d.indicator))
      )
        .slice(0, 4)
        .join(', ');
      findings.push({
        id: 'API-SEC-001',
        title: 'Publicly Accessible OpenAPI/Swagger Specification or Interactive Documentation',
        category: 'API Security',
        severity: 'Informational',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: firstSpec
          ? `An OpenAPI/Swagger specification (${firstSpec.specType === 'openapi3' ? `OpenAPI ${firstSpec.specVersion}` : `Swagger ${firstSpec.specVersion}`}) is publicly accessible at ${firstSpec.url}${
              observedDocIndicators.length > 0 ? ` alongside documentation indicators (${docIndicatorSummary})` : ''
            }.`
          : `Observed ${observedDocIndicators.length} interactive API documentation or specification exposure indicator(s): ${docIndicatorSummary}.`,
        evidence: {
          public_specs: publicSpecExposures.slice(0, 5),
          indicators: observedDocIndicators.slice(0, 10),
        },
        evidence_references: Array.from(
          new Set([
            ...publicSpecExposures.map((s) => s.url),
            ...observedDocIndicators.map((d) => d.url),
          ])
        ).slice(0, 5),
        limitations: API_STATIC_LIMITATION,
        business_impact:
          'Publicly exposed internal or administrative API specifications and interactive Swagger UI / ReDoc portals accelerate reconnaissance of undocumented parameters, schemas, and privileged routes.',
        remediation:
          'Restrict non-public OpenAPI/Swagger specifications and interactive documentation consoles to authenticated internal networks or separate public developer portals.',
        references: ['https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/'],
        cvss_score: 0.0,
        cwe_ids: ['CWE-200'],
        owasp_categories: ['API9:2023-Improper Inventory Management'],
      });
    }

    // 5. Observed API HTTP responses: JSON error disclosure & rate-limit headers
    const apiResponsesMissingRateLimits: string[] = [];
    const observedErrorDisclosures: Array<{
      url: string;
      statusCode: number;
      keys: string[];
      excerpt: string;
    }> = [];
    for (const apiResp of observedApiResponses) {
      if (context.signal.aborted) break;
      const safeUrl = redactUrlSecrets(apiResp.url || context.target.url);
      if (!hasRateLimitHeaders(apiResp.headers)) {
        apiResponsesMissingRateLimits.push(safeUrl);
      }
      if (apiResp.statusCode >= 400) {
        const leakKeys = collectJsonErrorDisclosureKeys(apiResp.body || '');
        if (leakKeys.length > 0) {
          observedErrorDisclosures.push({
            url: safeUrl,
            statusCode: apiResp.statusCode,
            keys: leakKeys,
            excerpt: redactSecretsInString((apiResp.body || '').slice(0, 180)),
          });
        }
      }
    }

    // Emit consolidated error disclosure finding (API-SEC-013)
    if (allSpecErrorLeakOps.length > 0 || observedErrorDisclosures.length > 0) {
      const firstObserved = observedErrorDisclosures[0];
      const primaryUrl = firstObserved ? firstObserved.url : allSpecErrorLeakOps[0].url;
      findings.push({
        id: 'API-SEC-013',
        title: 'API Error Schema or Observed Error Response Discloses Internal Diagnostic Fields',
        category: 'API Security',
        severity: 'Medium',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: primaryUrl,
        result_status: firstObserved ? 'fail' : 'warning',
        summary: firstObserved
          ? `Observed HTTP ${firstObserved.statusCode} JSON API error response includes verbose diagnostic key(s): ${firstObserved.keys.join(', ')}${
              allSpecErrorLeakOps.length > 0
                ? `, and ${allSpecErrorLeakOps.length} error schema(s) declare diagnostic fields`
                : ''
            }.`
          : `${allSpecErrorLeakOps.length} error response schema(s) declare diagnostic fields such as stack traces, exceptions, or SQL details.`,
        evidence: {
          observed_error_responses: observedErrorDisclosures.slice(0, 5).map((o) => ({
            url: o.url,
            status_code: o.statusCode,
            disclosed_error_keys: o.keys,
          })),
          error_schemas: allSpecErrorLeakOps.slice(0, 10),
          sensitive_info_scanner_active: activeScanners.has('sensitive_info_exposure'),
        },
        evidence_references: [
          primaryUrl,
          firstObserved ? 'response.body.json_error' : 'paths.*.responses.4xx_5xx',
        ],
        redacted_evidence_excerpt: firstObserved
          ? firstObserved.excerpt
          : allSpecErrorLeakOps
              .slice(0, 3)
              .map((e) => `${e.operation}: [${e.properties.join(', ')}]`)
              .join('; ')
              .slice(0, 220),
        limitations: API_STATIC_LIMITATION,
        business_impact:
          'Verbose API error payloads leak internal class names, file paths, query structures, and stack traces to untrusted clients.',
        remediation:
          'Adopt RFC 9457 Problem Details (application/problem+json) with opaque correlation IDs and log detailed diagnostics server-side only.',
        references: ['https://datatracker.ietf.org/doc/html/rfc9457'],
        cvss_score: 5.3,
        cwe_ids: ['CWE-209'],
        owasp_categories: ['API8:2023-Security Misconfiguration'],
      });
    }

    // 5. Rate-limiting posture (API-SEC-015)
    if (
      flagRateLimits &&
      ((validSpecsAnalyzed > 0 && !specHasRateLimitContract) ||
        apiResponsesMissingRateLimits.length > 0)
    ) {
      findings.push({
        id: 'API-SEC-015',
        title: 'Missing API Rate-Limiting Contract or Response Header Indicators',
        category: 'API Security',
        severity: 'Low',
        status: 'Potential Risk',
        confidence: 'Medium',
        affected_url: apiResponsesMissingRateLimits[0] || candidateSpecs[0]?.url || context.target.url,
        result_status: 'warning',
        summary:
          validSpecsAnalyzed > 0 && !specHasRateLimitContract
            ? 'Analyzed API specification does not document HTTP 429 Too Many Requests responses or RateLimit headers, and observed API responses lacked rate-limiting headers.'
            : `${apiResponsesMissingRateLimits.length} observed API response(s) omit standard RateLimit / X-RateLimit / Retry-After headers.`,
        evidence: {
          spec_documents_rate_limits: validSpecsAnalyzed > 0 ? specHasRateLimitContract : null,
          api_responses_missing_headers: apiResponsesMissingRateLimits.slice(0, 8),
          rate_limit_stress_tested: false,
        },
        evidence_references: [
          apiResponsesMissingRateLimits[0] || candidateSpecs[0]?.url || context.target.url,
          'api.rate_limiting',
        ],
        limitations:
          'Passive header and specification inspection cannot prove whether upstream WAF/gateway rate limiting is enforced silently without advertising headers; brute-force or load testing was not performed.',
        business_impact:
          'Without API throttling and quota controls, endpoints are exposed to credential stuffing, scraping, and resource exhaustion.',
        remediation:
          'Enforce per-client and per-route API rate limits at the API gateway and expose standardized RateLimit-* / Retry-After headers and 429 contracts.',
        references: ['https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/'],
        cvss_score: 3.7,
        cwe_ids: ['CWE-770'],
        owasp_categories: ['API4:2023-Unrestricted Resource Consumption'],
      });
    }

    // 6. Honest Insufficient Evidence when no API specification, no validation error, and no API HTTP responses were available
    if (
      validSpecsAnalyzed === 0 &&
      validationErrorsEmitted === 0 &&
      observedApiResponses.length === 0 &&
      !emittedDocExposure
    ) {
      findings.push({
        id: 'API-SEC-016',
        title: 'Insufficient Evidence to Assess Full API Security Posture',
        category: 'API Security',
        severity: 'Informational',
        status: 'Informational Observation',
        confidence: 'Low',
        affected_url: context.target.url,
        result_status: 'insufficient_evidence',
        summary:
          passiveApiPathHints.size > 0
            ? `Passively detected ${passiveApiPathHints.size} API path reference(s) (${Array.from(passiveApiPathHints).slice(0, 4).join(', ')}), but no OpenAPI/Swagger specification or live API response evidence was available to evaluate authentication, authorization, request schemas, or rate-limiting controls.`
            : 'No OpenAPI/Swagger specification, API documentation, or API JSON response evidence was present in this assessment snapshot.',
        evidence: {
          specs_analyzed: 0,
          observed_api_responses: 0,
          passive_api_path_hints: Array.from(passiveApiPathHints).slice(0, 10),
          delegated_controls: delegatedControls,
        },
        evidence_references: [context.target.url, 'api_spec.absent'],
        limitations:
          'Provide an OpenAPI 3.x / Swagger 2.0 specification (JSON or YAML) or enable bounded read-only discovery under the standard profile to perform full API security assessment. No API behavior was invented.',
        business_impact:
          'No vulnerability confirmed; API authentication, authorization, and schema posture remain unverified without API specification or response evidence.',
        remediation:
          'Supply the service OpenAPI/Swagger specification in the Workbench API Evidence panel or point the assessment at an authorized API endpoint.',
        references: ['https://owasp.org/API-Security/'],
        cvss_score: 0.0,
      });
    }

    return {
      findings,
      discoveredEndpoints,
      metadata: {
        specs_analyzed: validSpecsAnalyzed,
        total_spec_operations: totalSpecOperations,
        observed_api_responses: observedApiResponses.length,
        passive_api_path_hints: passiveApiPathHints.size,
        delegated_controls: delegatedControls,
      },
    };
  },
};
