import type {
  DiscoveredEndpoint,
  GraphqlGatewayConfigEvidence,
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
  ValidatedHttpResponse,
} from '../types.ts';
import {
  MAX_SPEC_INPUT_BYTES,
  SpecValidationError,
  isPlainRecord,
  parseUntrustedStructuredSpec,
  redactSecretsInString,
  redactUrlSecrets,
} from './specSafety.ts';

const MAX_GRAPHQL_TYPES = 500;
const MAX_GRAPHQL_FIELDS = 2_000;

const GRAPHQL_IDE_SIGNATURES: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'GraphiQL IDE', regex: /GraphiQL\.createFetcher|<title>\s*GraphiQL\s*<\/title>|graphiql\.min\.js/i },
  { label: 'GraphQL Playground', regex: /GraphQLPlayground\.init|<title>\s*GraphQL Playground\s*<\/title>/i },
  { label: 'Apollo Sandbox / Studio Embed', regex: /embeddable-sandbox\.cdn\.apollographql\.com|new\s+EmbeddedSandbox/i },
  { label: 'Altair GraphQL Client', regex: /altair-graphql/i },
];

const GRAPHQL_ENDPOINT_HINT_REGEX =
  /['"`]((?:https?:\/\/[^\s'"`]+)?\/(?:api\/)?(?:v\d+\/)?graphql(?:\/[A-Za-z0-9_-]*)?)['"`]/gi;

const BUILTIN_SCALARS = new Set(['Int', 'Float', 'String', 'Boolean', 'ID']);

const PAGINATION_ARG_NAMES = new Set([
  'first',
  'last',
  'limit',
  'take',
  'pagesize',
  'page_size',
  'perpage',
  'per_page',
  'after',
  'before',
  'offset',
  'cursor',
  'page',
  'maxresults',
]);

const AUTH_DIRECTIVE_PATTERN =
  /^@(?:auth|authenticated|hasrole|haspermission|requireauth|requiresauth|authorize|permission|permissions|roles|scope|scopes|guard|protected|private|isauthenticated)$/i;

const SENSITIVE_FIELD_PATTERN =
  /^(?:password|passwd|password_?hash|hashed_?password|secret|client_?secret|private_?key|api_?key|apikey|ssn|social_?security|credit_?card|card_?number|cvv|access_?token|refresh_?token|salt|mfa_?secret|totp_?secret|internal_?notes|secret_?key)$/i;

const ADMIN_OPERATION_PATTERN =
  /^(?:admin|allUsers|listAllUsers|systemConfig|debug|internal|auditLogs|exportUsers|dump|diagnostics|serverStatus|metrics|tenants|allOrders)/i;

const SENSITIVE_MUTATION_PATTERN =
  /^(?:delete|remove|drop|purge|grant|revoke|promote|demote|setRole|updateRole|assignRole|createAdmin|resetPassword|changePassword|transfer|refund|impersonate|updateConfig|updateSettings|updatePermissions|bulk|export|deactivate|suspend)/i;

const OBJECT_LOOKUP_QUERY_PATTERN =
  /^(?:user|account|order|invoice|customer|profile|record|document|project|payment|transaction|organization|tenant|ticket|message|file)$/i;

const SENSITIVE_NESTED_FIELD_PATTERN =
  /^(?:email|phone|phoneNumber|address|billingAddress|salary|compensation|role|roles|permissions|apiKeys|payments|orders|invoices|auditLogs|taxId)$/i;

const GRAPHQL_LIMITATION =
  'Evaluated passively against provided GraphQL SDL/introspection schema evidence, gateway configuration metadata, and collected HTTP responses. No GraphQL mutations, deep/expensive queries, authentication bypass attempts, or production data enumeration were executed.';

interface ParsedGraphqlField {
  name: string;
  returnTypeName: string;
  isList: boolean;
  args: string[];
  directives: string[];
}

interface ParsedGraphqlType {
  name: string;
  kind: 'OBJECT' | 'INTERFACE' | 'INPUT_OBJECT' | 'UNION' | 'ENUM' | 'SCALAR';
  fields: ParsedGraphqlField[];
  directives: string[];
}

interface ParsedGraphqlSchema {
  sourceFormat: 'sdl' | 'introspection_json';
  queryTypeName: string;
  mutationTypeName: string | null;
  subscriptionTypeName: string | null;
  types: Map<string, ParsedGraphqlType>;
  totalFields: number;
}

function unwrapIntrospectionType(typeRef: unknown): { name: string; isList: boolean } {
  let isList = false;
  let cursor: unknown = typeRef;
  for (let depth = 0; depth < 8; depth++) {
    if (!isPlainRecord(cursor)) break;
    const kind = String(cursor.kind || '').toUpperCase();
    if (kind === 'LIST') isList = true;
    if (typeof cursor.name === 'string' && cursor.name.trim()) {
      return { name: cursor.name.trim(), isList };
    }
    cursor = cursor.ofType;
  }
  return { name: 'Unknown', isList };
}

function parseIntrospectionSchema(rawInput: string | Record<string, unknown>, maxBytes: number): ParsedGraphqlSchema {
  const { document } = parseUntrustedStructuredSpec(rawInput, { maxBytes, allowYaml: false });

  // Accept { data: { __schema: ... } }, { __schema: ... }, or direct { queryType, types }
  let schemaNode: Record<string, unknown> | null = null;
  if (isPlainRecord(document.data) && isPlainRecord(document.data.__schema)) {
    schemaNode = document.data.__schema;
  } else if (isPlainRecord(document.__schema)) {
    schemaNode = document.__schema;
  } else if (Array.isArray(document.types)) {
    schemaNode = document;
  }

  if (!schemaNode || !Array.isArray(schemaNode.types)) {
    throw new SpecValidationError(
      'INVALID_STRUCTURE',
      'GraphQL introspection JSON must contain __schema.types array.'
    );
  }

  const queryTypeName =
    isPlainRecord(schemaNode.queryType) && typeof schemaNode.queryType.name === 'string'
      ? schemaNode.queryType.name
      : 'Query';
  const mutationTypeName =
    isPlainRecord(schemaNode.mutationType) && typeof schemaNode.mutationType.name === 'string'
      ? schemaNode.mutationType.name
      : null;
  const subscriptionTypeName =
    isPlainRecord(schemaNode.subscriptionType) && typeof schemaNode.subscriptionType.name === 'string'
      ? schemaNode.subscriptionType.name
      : null;

  const types = new Map<string, ParsedGraphqlType>();
  let totalFields = 0;

  for (const rawType of (schemaNode.types as unknown[]).slice(0, MAX_GRAPHQL_TYPES)) {
    if (!isPlainRecord(rawType)) continue;
    const name = typeof rawType.name === 'string' ? rawType.name.trim() : '';
    if (!name || name.startsWith('__')) continue;
    const kindRaw = String(rawType.kind || 'OBJECT').toUpperCase();
    const kind = (['OBJECT', 'INTERFACE', 'INPUT_OBJECT', 'UNION', 'ENUM', 'SCALAR'].includes(kindRaw)
      ? kindRaw
      : 'OBJECT') as ParsedGraphqlType['kind'];

    const fields: ParsedGraphqlField[] = [];
    if (Array.isArray(rawType.fields)) {
      for (const rawField of rawType.fields as unknown[]) {
        if (totalFields >= MAX_GRAPHQL_FIELDS) break;
        if (!isPlainRecord(rawField) || typeof rawField.name !== 'string') continue;
        const unwrapped = unwrapIntrospectionType(rawField.type);
        const args = Array.isArray(rawField.args)
          ? (rawField.args as unknown[])
              .filter(isPlainRecord)
              .map((a) => String(a.name || '').trim())
              .filter(Boolean)
          : [];
        fields.push({
          name: rawField.name.trim(),
          returnTypeName: unwrapped.name,
          isList: unwrapped.isList,
          args,
          directives: [],
        });
        totalFields += 1;
      }
    }

    types.set(name, { name, kind, fields, directives: [] });
  }

  if (types.size === 0) {
    throw new SpecValidationError(
      'INVALID_STRUCTURE',
      'GraphQL introspection JSON contains zero non-introspection user types.'
    );
  }

  return {
    sourceFormat: 'introspection_json',
    queryTypeName,
    mutationTypeName,
    subscriptionTypeName,
    types,
    totalFields,
  };
}

function stripGraphqlCommentsAndStrings(raw: string): string {
  // Remove block strings """...""" and line comments #...
  return raw
    .replace(/"""[\s\S]*?"""/g, ' ')
    .replace(/#[^\r\n]*/g, '');
}

/**
 * Bounded, deterministic GraphQL SDL parser supporting object/interface/input types,
 * arguments, list return types, and directives without eval or external dependencies.
 */
function parseGraphqlSdl(rawSdl: string, maxBytes: number): ParsedGraphqlSchema {
  const bytes = Buffer.byteLength(rawSdl, 'utf8');
  if (bytes === 0 || !rawSdl.trim()) {
    throw new SpecValidationError('INVALID_STRUCTURE', 'GraphQL SDL input is empty.');
  }
  if (bytes > maxBytes) {
    throw new SpecValidationError(
      'INPUT_TOO_LARGE',
      `GraphQL SDL (${bytes} bytes) exceeds maximum safe size (${maxBytes} bytes).`
    );
  }

  const cleaned = stripGraphqlCommentsAndStrings(rawSdl);

  // Verify balanced braces and parentheses first
  let braceDepth = 0;
  let parenDepth = 0;
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (ch === '{') braceDepth += 1;
    else if (ch === '}') {
      braceDepth -= 1;
      if (braceDepth < 0) {
        throw new SpecValidationError('PARSE_ERROR', 'Malformed GraphQL SDL: unexpected closing brace "}".');
      }
    } else if (ch === '(') parenDepth += 1;
    else if (ch === ')') {
      parenDepth -= 1;
      if (parenDepth < 0) {
        throw new SpecValidationError('PARSE_ERROR', 'Malformed GraphQL SDL: unexpected closing parenthesis ")".');
      }
    }
  }
  if (braceDepth !== 0 || parenDepth !== 0) {
    throw new SpecValidationError(
      'PARSE_ERROR',
      'Malformed GraphQL SDL: unbalanced braces or parentheses.'
    );
  }

  let queryTypeName = 'Query';
  let mutationTypeName: string | null = null;
  let subscriptionTypeName: string | null = null;

  // Optional schema { query: ..., mutation: ... } block
  const schemaBlockMatch = cleaned.match(/\bschema\s*\{([\s\S]*?)\}/);
  if (schemaBlockMatch) {
    const qm = schemaBlockMatch[1].match(/\bquery\s*:\s*([A-Za-z_][A-Za-z0-9_]*)/);
    const mm = schemaBlockMatch[1].match(/\bmutation\s*:\s*([A-Za-z_][A-Za-z0-9_]*)/);
    const sm = schemaBlockMatch[1].match(/\bsubscription\s*:\s*([A-Za-z_][A-Za-z0-9_]*)/);
    if (qm) queryTypeName = qm[1];
    if (mm) mutationTypeName = mm[1];
    if (sm) subscriptionTypeName = sm[1];
  }

  const types = new Map<string, ParsedGraphqlType>();
  let totalFields = 0;

  const typeBlockRegex =
    /\b(type|interface|input|enum)\s+([A-Za-z_][A-Za-z0-9_]*)([^{]*)\{([\s\S]*?)\}/g;
  let typeMatch: RegExpExecArray | null;

  while ((typeMatch = typeBlockRegex.exec(cleaned)) !== null) {
    if (types.size >= MAX_GRAPHQL_TYPES) break;
    const rawKind = typeMatch[1];
    const typeName = typeMatch[2];
    const headerTail = typeMatch[3] || '';
    const body = typeMatch[4] || '';

    const kind: ParsedGraphqlType['kind'] =
      rawKind === 'interface'
        ? 'INTERFACE'
        : rawKind === 'input'
          ? 'INPUT_OBJECT'
          : rawKind === 'enum'
            ? 'ENUM'
            : 'OBJECT';

    const typeDirectives = (headerTail.match(/@[A-Za-z_][A-Za-z0-9_]*/g) || []).map((d) => d.trim());
    const fields: ParsedGraphqlField[] = [];

    if (kind === 'OBJECT' || kind === 'INTERFACE' || kind === 'INPUT_OBJECT') {
      // Split fields line by line (after flattening multi-line argument parentheses)
      const normalizedBody = body.replace(/\(([^)]*)\)/g, (_full, inside: string) => {
        return `(${inside.replace(/[\r\n]+/g, ' ')})`;
      });
      const lines = normalizedBody.split(/[\r\n]+/).map((l) => l.trim()).filter(Boolean);
      for (const line of lines) {
        if (totalFields >= MAX_GRAPHQL_FIELDS) break;
        const fieldMatch = line.match(
          /^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([^\s@]+)(.*)$/
        );
        if (!fieldMatch) continue;
        const fieldName = fieldMatch[1];
        const rawArgs = fieldMatch[2] || '';
        const rawReturnType = fieldMatch[3];
        const trailing = fieldMatch[4] || '';

        const isList = rawReturnType.includes('[');
        const returnTypeName = rawReturnType.replace(/[\[\]!]/g, '').trim();
        const args = rawArgs
          ? rawArgs
              .split(',')
              .map((a) => a.trim().split(':')[0]?.trim() || '')
              .filter(Boolean)
          : [];
        const directives = (trailing.match(/@[A-Za-z_][A-Za-z0-9_]*/g) || []).map((d) => d.trim());

        fields.push({
          name: fieldName,
          returnTypeName,
          isList,
          args,
          directives,
        });
        totalFields += 1;
      }
    }

    types.set(typeName, { name: typeName, kind, fields, directives: typeDirectives });
  }

  if (types.size === 0) {
    throw new SpecValidationError(
      'INVALID_STRUCTURE',
      'Malformed GraphQL SDL: no valid type, interface, input, or enum definitions found.'
    );
  }

  if (!mutationTypeName && types.has('Mutation')) {
    mutationTypeName = 'Mutation';
  }
  if (!subscriptionTypeName && types.has('Subscription')) {
    subscriptionTypeName = 'Subscription';
  }

  return {
    sourceFormat: 'sdl',
    queryTypeName,
    mutationTypeName,
    subscriptionTypeName,
    types,
    totalFields,
  };
}

function detectRecursiveTypeCycles(schema: ParsedGraphqlSchema): string[] {
  const objectTypes = new Map<string, ParsedGraphqlType>();
  for (const [name, t] of schema.types.entries()) {
    if (t.kind === 'OBJECT' || t.kind === 'INTERFACE') {
      objectTypes.set(name, t);
    }
  }

  const cycles: string[] = [];
  const seenCycleKeys = new Set<string>();

  for (const startName of objectTypes.keys()) {
    if (cycles.length >= 8) break;
    // Bounded DFS looking for cycles back to startName or along path
    const stack: Array<{ node: string; path: string[] }> = [{ node: startName, path: [startName] }];
    const visitedInRun = new Set<string>();

    while (stack.length > 0 && cycles.length < 8) {
      const current = stack.pop()!;
      const t = objectTypes.get(current.node);
      if (!t) continue;

      for (const field of t.fields) {
        const target = field.returnTypeName;
        if (BUILTIN_SCALARS.has(target) || !objectTypes.has(target)) continue;

        const existingIdx = current.path.indexOf(target);
        if (existingIdx !== -1) {
          const cycleNodes = [...current.path.slice(existingIdx), target];
          const canonical = cycleNodes.slice(0, -1).sort().join('->');
          if (!seenCycleKeys.has(canonical)) {
            seenCycleKeys.add(canonical);
            cycles.push(cycleNodes.join(' -> '));
          }
          continue;
        }

        if (current.path.length < 6 && !visitedInRun.has(`${current.node}:${target}`)) {
          visitedInRun.add(`${current.node}:${target}`);
          stack.push({ node: target, path: [...current.path, target] });
        }
      }
    }
  }

  return cycles;
}

function analyzeSampleQuery(rawQuery: string, maxBytes: number): {
  valid: boolean;
  error?: string;
  depth: number;
  aliasCount: number;
  operationCount: number;
} {
  const bytes = Buffer.byteLength(rawQuery, 'utf8');
  if (bytes > maxBytes) {
    return {
      valid: false,
      error: `Sample query (${bytes} bytes) exceeds maximum safe size (${maxBytes} bytes).`,
      depth: 0,
      aliasCount: 0,
      operationCount: 0,
    };
  }
  const stripped = rawQuery
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/#[^\r\n]*/g, '');

  let depth = 0;
  let maxDepth = 0;
  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (ch === '{') {
      depth += 1;
      if (depth > maxDepth) maxDepth = depth;
    } else if (ch === '}') {
      depth -= 1;
      if (depth < 0) {
        return { valid: false, error: 'Malformed GraphQL query: unexpected "}".', depth: 0, aliasCount: 0, operationCount: 0 };
      }
    }
  }
  if (depth !== 0 || maxDepth === 0) {
    return {
      valid: false,
      error: depth !== 0 ? 'Malformed GraphQL query: unbalanced braces.' : 'Malformed GraphQL query: missing selection set.',
      depth: 0,
      aliasCount: 0,
      operationCount: 0,
    };
  }

  // Count field aliases (pattern: `aliasName: fieldName` outside argument parentheses)
  const withoutArgs = stripped.replace(/\([^)]*\)/g, '()');
  const aliasMatches = withoutArgs.match(/\b[A-Za-z_][A-Za-z0-9_]*\s*:\s*[A-Za-z_][A-Za-z0-9_]*/g) || [];
  const opMatches = withoutArgs.match(/\b(?:query|mutation|subscription)\b/g) || [];

  return {
    valid: true,
    depth: maxDepth,
    aliasCount: aliasMatches.length,
    operationCount: Math.max(1, opMatches.length),
  };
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

export const graphqlSecurityScanner: ScannerPlugin = {
  id: 'graphql_security',
  name: 'GraphQL Security',
  category: 'GraphQL',
  version: '1.0.0',
  description:
    'Assesses GraphQL security posture from SDL/introspection schemas, gateway configuration evidence, sample queries, and observed GraphQL HTTP responses, covering introspection exposure, recursive depth, unbounded lists, sensitive fields/mutations, authorization indicators, error leaks, batching/aliases, and honest insufficient-evidence reporting.',
  enabledByDefault: true,
  passiveOnly: false,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'hybrid',
  completeness: 'verified',
  configurationSchema: {
    enableBoundedEndpointDiscovery: {
      type: 'boolean',
      label: 'Enable Bounded Read-Only Endpoint Probe (Standard Profile)',
      description:
        'Under the standard profile only, allows the orchestrator to send bounded read-only GET {__typename} / OPTIONS requests to /graphql via safeHttpClient (never sends mutations or expensive queries).',
      default: false,
    },
    maxRecommendedQueryDepth: {
      type: 'number',
      label: 'Max Recommended Query Depth',
      description: 'Threshold above which sample GraphQL query nesting depth is flagged.',
      default: 6,
      min: 2,
      max: 20,
    },
    maxRecommendedAliases: {
      type: 'number',
      label: 'Max Recommended Aliases Per Query',
      description: 'Threshold above which repeated aliases in sample queries indicate amplification risk.',
      default: 5,
      min: 1,
      max: 25,
    },
    maxSchemaBytes: {
      type: 'number',
      label: 'Max Schema Input Size (Bytes)',
      description: 'Maximum untrusted GraphQL SDL or introspection JSON input size accepted.',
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
    const maxDepthThreshold =
      typeof settings.maxRecommendedQueryDepth === 'number' &&
      Number.isFinite(settings.maxRecommendedQueryDepth)
        ? Math.max(2, Math.min(20, Math.floor(settings.maxRecommendedQueryDepth)))
        : 6;
    const maxAliasesThreshold =
      typeof settings.maxRecommendedAliases === 'number' &&
      Number.isFinite(settings.maxRecommendedAliases)
        ? Math.max(1, Math.min(25, Math.floor(settings.maxRecommendedAliases)))
        : 5;
    const maxSchemaBytes =
      typeof settings.maxSchemaBytes === 'number' && Number.isFinite(settings.maxSchemaBytes)
        ? Math.max(4096, Math.min(MAX_SPEC_INPUT_BYTES, Math.floor(settings.maxSchemaBytes)))
        : MAX_SPEC_INPUT_BYTES;

    const findings: ScannerFindingDraft[] = [];
    const discoveredEndpoints: DiscoveredEndpoint[] = [];
    const seenEndpoints = new Set<string>();

    const addEndpoint = (url: string, source: DiscoveredEndpoint['source'] = 'html') => {
      const safe = redactUrlSecrets(url);
      if (!safe || seenEndpoints.has(safe)) return;
      seenEndpoints.add(safe);
      discoveredEndpoints.push({ url: safe, method: 'POST', source });
    };

    const evidenceInput = context.graphqlEvidence ?? null;
    const discovery = context.graphqlDiscovery ?? null;
    const gatewayConfig: GraphqlGatewayConfigEvidence | null = evidenceInput?.gatewayConfig ?? null;

    const primaryUrl = redactUrlSecrets(
      evidenceInput?.endpointUrl ||
        discovery?.detectedEndpoints?.[0] ||
        context.target.url
    );

    if (evidenceInput?.endpointUrl) {
      addEndpoint(evidenceInput.endpointUrl, 'target');
    }
    for (const ep of discovery?.detectedEndpoints ?? []) {
      addEndpoint(ep, 'crawl');
    }

    // 1. Collect all observed HTTP responses to inspect for GraphQL endpoints, IDEs, errors, batching, and headers
    const allResponses: ValidatedHttpResponse[] = [
      ...(context.responses && context.responses.length > 0
        ? context.responses
        : [context.primaryResponse]),
      ...(evidenceInput?.observedResponses ?? []),
      ...(discovery?.observedResponses ?? []),
    ];

    const detectedIdeIndicators: Array<{ url: string; label: string }> = [];
    const graphqlHttpResponses: ValidatedHttpResponse[] = [];
    const passiveEndpointHints = new Set<string>();
    let observedIntrospectionResponseUrl: string | null = null;
    let inlineIntrospectionJson: Record<string, unknown> | null = null;

    for (const resp of allResponses) {
      if (context.signal.aborted) break;
      const respUrl = redactUrlSecrets(resp.url || context.target.url);
      const body = (resp.body || '').slice(0, MAX_SPEC_INPUT_BYTES);
      const ct = (resp.contentType || resp.headers['content-type'] || '').toLowerCase();

      // Detect GraphQL IDE exposures (GraphiQL, Playground, Apollo Sandbox)
      for (const sig of GRAPHQL_IDE_SIGNATURES) {
        if (sig.regex.test(body)) {
          detectedIdeIndicators.push({ url: respUrl, label: sig.label });
          addEndpoint(respUrl, 'html');
        }
      }

      // Passive endpoint hints in HTML/JS
      GRAPHQL_ENDPOINT_HINT_REGEX.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = GRAPHQL_ENDPOINT_HINT_REGEX.exec(body)) !== null) {
        const hint = match[1];
        passiveEndpointHints.add(hint);
        try {
          addEndpoint(new URL(hint, respUrl).toString(), 'html');
        } catch {
          addEndpoint(hint, 'html');
        }
        if (passiveEndpointHints.size >= 10) break;
      }

      // Check if response looks like a GraphQL JSON response
      const urlHasGraphql = /\/graphql\b/i.test(respUrl);
      const isGraphqlCt = ct.includes('application/graphql-response+json') || ct.includes('application/graphql');
      const trimmed = body.trim();
      const looksLikeGraphqlJson =
        (trimmed.startsWith('{') || trimmed.startsWith('[')) &&
        (isGraphqlCt ||
          urlHasGraphql ||
          /"__schema"\s*:/.test(trimmed.slice(0, 1200)) ||
          /"errors"\s*:\s*\[\s*\{[^}]*"(?:locations|path|extensions|message)"/.test(trimmed.slice(0, 1200)));

      if (looksLikeGraphqlJson || isGraphqlCt || (urlHasGraphql && ct.includes('json'))) {
        graphqlHttpResponses.push(resp);
        addEndpoint(respUrl, 'crawl');

        if (/"__schema"\s*:/.test(trimmed)) {
          observedIntrospectionResponseUrl = respUrl;
          try {
            const parsed = parseUntrustedStructuredSpec(trimmed, {
              maxBytes: maxSchemaBytes,
              allowYaml: false,
            });
            inlineIntrospectionJson = parsed.document;
          } catch {
            // Handled below if explicit introspection fails
          }
        }
      }
    }

    // 2. Parse GraphQL schema evidence (introspection JSON or SDL)
    let parsedSchema: ParsedGraphqlSchema | null = null;
    let validationErrorCount = 0;

    const recordValidationError = (code: string, message: string, sourceKind: string) => {
      validationErrorCount += 1;
      const safeMsg = redactSecretsInString(message).slice(0, 220);
      findings.push({
        id: 'GRAPHQL-SEC-002',
        title: 'Invalid, Malformed, or Policy-Rejected GraphQL Schema or Query Evidence',
        category: 'GraphQL',
        severity: code === 'PROTOTYPE_POLLUTION_REJECTED' ? 'Medium' : 'Low',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `GraphQL ${sourceKind} input could not be safely parsed (${code}): ${safeMsg}`,
        evidence: {
          validation_error_code: code,
          source_kind: sourceKind,
          max_allowed_bytes: maxSchemaBytes,
        },
        evidence_references: [primaryUrl, `graphql.${sourceKind}.validation`],
        redacted_evidence_excerpt: safeMsg,
        limitations:
          'Untrusted GraphQL SDL, introspection JSON, and query inputs enforce strict size limits, safe parsing, and prototype-pollution guards.',
        business_impact:
          'Malformed or oversized GraphQL artifacts prevent automated posture assessment and may indicate schema pipeline or parser safety issues.',
        remediation:
          'Validate GraphQL SDL/introspection artifacts before export, remove forbidden keys, and enforce strict payload size limits.',
        references: ['https://spec.graphql.org/'],
        cvss_score: code === 'PROTOTYPE_POLLUTION_REJECTED' ? 5.3 : 2.0,
        cwe_ids: ['CWE-20'],
      });
    };

    if (evidenceInput?.introspectionJson !== undefined) {
      try {
        parsedSchema = parseIntrospectionSchema(evidenceInput.introspectionJson, maxSchemaBytes);
      } catch (err) {
        recordValidationError(
          err instanceof SpecValidationError ? err.code : 'PARSE_ERROR',
          err instanceof Error ? err.message : 'Malformed introspection JSON.',
          'introspection_json'
        );
      }
    } else if (evidenceInput?.schemaSdl !== undefined) {
      try {
        parsedSchema = parseGraphqlSdl(evidenceInput.schemaSdl, maxSchemaBytes);
      } catch (err) {
        recordValidationError(
          err instanceof SpecValidationError ? err.code : 'PARSE_ERROR',
          err instanceof Error ? err.message : 'Malformed GraphQL SDL.',
          'schema_sdl'
        );
      }
    } else if (discovery?.introspectionData) {
      try {
        parsedSchema = parseIntrospectionSchema(discovery.introspectionData, maxSchemaBytes);
      } catch {
        // Ignore non-schema probe payload
      }
    } else if (inlineIntrospectionJson) {
      try {
        parsedSchema = parseIntrospectionSchema(inlineIntrospectionJson, maxSchemaBytes);
      } catch {
        // Ignore partial non-schema body
      }
    }

    // 3. Introspection exposure (GRAPHQL-SEC-001) — ONLY when direct evidence confirms it!
    const introspectionEvidenceReasons: string[] = [];
    if (gatewayConfig?.introspectionEnabled === true) {
      introspectionEvidenceReasons.push('gateway configuration reports introspectionEnabled: true');
    }
    if (discovery?.introspectionEnabled === true) {
      introspectionEvidenceReasons.push('bounded read-only discovery observed live __schema introspection');
    }
    if (observedIntrospectionResponseUrl) {
      introspectionEvidenceReasons.push(`observed HTTP response containing __schema payload at ${observedIntrospectionResponseUrl}`);
    }
    if (detectedIdeIndicators.length > 0) {
      introspectionEvidenceReasons.push(
        `exposed interactive GraphQL IDE (${Array.from(new Set(detectedIdeIndicators.map((i) => i.label))).join(', ')})`
      );
    }

    if (introspectionEvidenceReasons.length > 0) {
      findings.push({
        id: 'GRAPHQL-SEC-001',
        title: 'GraphQL Schema Introspection or Interactive IDE Exposed',
        category: 'GraphQL',
        severity: 'Medium',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: observedIntrospectionResponseUrl || detectedIdeIndicators[0]?.url || primaryUrl,
        result_status: 'fail',
        summary: `Evidence confirms GraphQL introspection or interactive schema explorer exposure: ${introspectionEvidenceReasons.join('; ')}.`,
        evidence: {
          introspection_confirmed_by: introspectionEvidenceReasons,
          ide_indicators: detectedIdeIndicators.slice(0, 6),
        },
        evidence_references: [
          observedIntrospectionResponseUrl || detectedIdeIndicators[0]?.url || primaryUrl,
          'graphql.introspection',
        ],
        redacted_evidence_excerpt: introspectionEvidenceReasons.join('; ').slice(0, 220),
        limitations: GRAPHQL_LIMITATION,
        business_impact:
          'Production introspection and public GraphQL IDEs expose the complete object graph, mutations, and internal field names to unauthorized users.',
        remediation:
          'Disable GraphQL introspection and interactive playgrounds (GraphiQL/Apollo Sandbox) in production environments or gate them behind authenticated internal access.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html'],
        cvss_score: 5.3,
        cwe_ids: ['CWE-200'],
        owasp_categories: ['API8:2023-Security Misconfiguration'],
      });
    }

    // 4. Schema-based checks (when a valid SDL or introspection schema was parsed)
    let recursiveCycles: string[] = [];
    const unboundedListFields: string[] = [];
    const sensitiveFields: string[] = [];
    const adminQueries: string[] = [];
    const unguardedSensitiveMutations: string[] = [];
    const potentialObjectOrFieldAuthGaps: string[] = [];

    if (parsedSchema && !context.signal.aborted) {
      // 4A. Recursive query depth cycles
      recursiveCycles = detectRecursiveTypeCycles(parsedSchema);

      const queryType = parsedSchema.types.get(parsedSchema.queryTypeName);
      const mutationType = parsedSchema.mutationTypeName
        ? parsedSchema.types.get(parsedSchema.mutationTypeName)
        : undefined;

      for (const [typeName, typeDef] of parsedSchema.types.entries()) {
        if (typeDef.kind !== 'OBJECT' && typeDef.kind !== 'INTERFACE') continue;
        const typeHasAuthDirective = typeDef.directives.some((d) => AUTH_DIRECTIVE_PATTERN.test(d));

        for (const field of typeDef.fields) {
          const fieldHasAuthDirective =
            typeHasAuthDirective || field.directives.some((d) => AUTH_DIRECTIVE_PATTERN.test(d));
          const coord = `${typeName}.${field.name}`;

          // Unbounded list fields returning object/interface types without pagination args
          if (
            field.isList &&
            !BUILTIN_SCALARS.has(field.returnTypeName) &&
            parsedSchema.types.get(field.returnTypeName)?.kind !== 'ENUM'
          ) {
            const hasPagination = field.args.some((a) => PAGINATION_ARG_NAMES.has(a.toLowerCase()));
            if (!hasPagination) {
              unboundedListFields.push(`${coord}: [${field.returnTypeName}]`);
            }
          }

          // Sensitive field names across any object type
          if (SENSITIVE_FIELD_PATTERN.test(field.name)) {
            sensitiveFields.push(coord);
          }

          // Field-level auth gap indicators on non-root sensitive fields
          if (
            typeName !== parsedSchema.queryTypeName &&
            typeName !== parsedSchema.mutationTypeName &&
            SENSITIVE_NESTED_FIELD_PATTERN.test(field.name) &&
            !fieldHasAuthDirective
          ) {
            potentialObjectOrFieldAuthGaps.push(`${coord} (sensitive field without @auth directive)`);
          }
        }
      }

      // Root Query checks: admin queries & direct ID object lookup queries
      if (queryType) {
        const queryTypeHasAuth = queryType.directives.some((d) => AUTH_DIRECTIVE_PATTERN.test(d));
        for (const qField of queryType.fields) {
          const hasAuth =
            queryTypeHasAuth || qField.directives.some((d) => AUTH_DIRECTIVE_PATTERN.test(d));
          if (ADMIN_OPERATION_PATTERN.test(qField.name)) {
            adminQueries.push(`Query.${qField.name}${hasAuth ? '' : ' (no auth directive)'}`);
          }
          const takesIdArg = qField.args.some((a) => /^(?:id|.*Id|uuid|accountId|userId|orderId)$/i.test(a));
          if (OBJECT_LOOKUP_QUERY_PATTERN.test(qField.name) && takesIdArg && !hasAuth) {
            potentialObjectOrFieldAuthGaps.push(
              `Query.${qField.name}(${qField.args.join(', ')}) (direct object lookup without auth directive)`
            );
          }
        }
      }

      // Root Mutation checks: sensitive mutations without documented auth directives
      if (mutationType) {
        const mutTypeHasAuth = mutationType.directives.some((d) => AUTH_DIRECTIVE_PATTERN.test(d));
        for (const mField of mutationType.fields) {
          const hasAuth =
            mutTypeHasAuth || mField.directives.some((d) => AUTH_DIRECTIVE_PATTERN.test(d));
          if (SENSITIVE_MUTATION_PATTERN.test(mField.name) && !hasAuth) {
            unguardedSensitiveMutations.push(`Mutation.${mField.name}`);
          }
        }
      }
    }

    // 5. Analyze sample queries (depth, alias amplification, malformed queries)
    const excessiveDepthQueries: Array<{ index: number; depth: number }> = [];
    const excessiveAliasQueries: Array<{ index: number; aliasCount: number }> = [];

    if (Array.isArray(evidenceInput?.sampleQueries)) {
      for (let i = 0; i < Math.min(20, evidenceInput.sampleQueries.length); i++) {
        if (context.signal.aborted) break;
        const q = String(evidenceInput.sampleQueries[i] ?? '');
        const qAnalysis = analyzeSampleQuery(q, maxSchemaBytes);
        if (!qAnalysis.valid) {
          recordValidationError('PARSE_ERROR', qAnalysis.error || 'Malformed GraphQL query.', 'sample_query');
          continue;
        }
        if (qAnalysis.depth > maxDepthThreshold) {
          excessiveDepthQueries.push({ index: i + 1, depth: qAnalysis.depth });
        }
        if (qAnalysis.aliasCount >= maxAliasesThreshold) {
          excessiveAliasQueries.push({ index: i + 1, aliasCount: qAnalysis.aliasCount });
        }
      }
    }

    // Emit GRAPHQL-SEC-003: Recursive / Excessive Query Depth Risk
    if (recursiveCycles.length > 0 || excessiveDepthQueries.length > 0) {
      const depthLimitedInConfig =
        typeof gatewayConfig?.maxDepth === 'number' && gatewayConfig.maxDepth > 0;
      if (!depthLimitedInConfig || excessiveDepthQueries.length > 0) {
        findings.push({
          id: 'GRAPHQL-SEC-003',
          title: 'GraphQL Recursive Type Cycles or Excessive Query Depth Risk',
          category: 'GraphQL',
          severity: 'Medium',
          status: 'Potential Risk',
          confidence: 'High',
          affected_url: primaryUrl,
          result_status: 'warning',
          summary: [
            recursiveCycles.length > 0
              ? `Schema object graph contains ${recursiveCycles.length} recursive cycle(s) (${recursiveCycles.slice(0, 3).join('; ')})`
              : null,
            excessiveDepthQueries.length > 0
              ? `${excessiveDepthQueries.length} sample query(s) exceed recommended depth threshold (${maxDepthThreshold})`
              : null,
          ]
            .filter(Boolean)
            .join('; ') + '.',
          evidence: {
            recursive_cycles: recursiveCycles.slice(0, 8),
            excessive_depth_queries: excessiveDepthQueries,
            configured_max_depth: gatewayConfig?.maxDepth ?? null,
            dos_testing_performed: false,
          },
          evidence_references: [primaryUrl, 'graphql.schema.type_graph'],
          redacted_evidence_excerpt: recursiveCycles.slice(0, 3).join('; ').slice(0, 220),
          limitations: `${GRAPHQL_LIMITATION} Static cycle detection does not test runtime query-depth rejection; verify server-side depth limiting directly.`,
          business_impact:
            'Cyclic object relationships without strict query-depth limits allow deeply nested queries to cause exponential resolver fan-out and denial of service.',
          remediation:
            'Enforce a strict server-side maximum query depth rule (typically 5–8 levels) and query-cost/complexity budgeting before execution.',
          references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#query-limiting-depth-amount'],
          cvss_score: 5.3,
          cwe_ids: ['CWE-400', 'CWE-674'],
          owasp_categories: ['API4:2023-Unrestricted Resource Consumption'],
        });
      }
    }

    // Emit GRAPHQL-SEC-004: Unbounded List & Pagination Patterns
    if (unboundedListFields.length > 0) {
      findings.push({
        id: 'GRAPHQL-SEC-004',
        title: 'Unbounded GraphQL List Fields Missing Pagination Constraints',
        category: 'GraphQL',
        severity: 'Medium',
        status: 'Potential Risk',
        confidence: 'High',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Identified ${unboundedListFields.length} GraphQL list field(s) returning object collections without pagination arguments (first/last/limit/after).`,
        evidence: {
          unbounded_list_count: unboundedListFields.length,
          unbounded_list_fields: unboundedListFields.slice(0, 15),
        },
        evidence_references: [primaryUrl, 'graphql.schema.list_fields'],
        redacted_evidence_excerpt: unboundedListFields.slice(0, 4).join(', ').slice(0, 220),
        limitations: GRAPHQL_LIMITATION,
        business_impact:
          'Unbounded list resolvers combined with nested object selections can amplify database queries and trigger memory/CPU exhaustion.',
        remediation:
          'Adopt Relay cursor pagination (first/after) or mandatory bounded limit arguments with strict server-enforced maximums on every collection field.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#query-limiting-depth-amount'],
        cvss_score: 5.3,
        cwe_ids: ['CWE-770'],
        owasp_categories: ['API4:2023-Unrestricted Resource Consumption'],
      });
    }

    // Emit GRAPHQL-SEC-005: Missing Depth / Complexity Limit Configuration Evidence
    const explicitMissingDepth = gatewayConfig !== null && (gatewayConfig.maxDepth === null || gatewayConfig.maxDepth === 0);
    const explicitMissingComplexity =
      gatewayConfig !== null && (gatewayConfig.maxComplexity === null || gatewayConfig.maxComplexity === 0);
    const schemaWithoutRuntimeConfig = parsedSchema !== null && gatewayConfig === null;

    if (explicitMissingDepth || explicitMissingComplexity || schemaWithoutRuntimeConfig) {
      findings.push({
        id: 'GRAPHQL-SEC-005',
        title:
          explicitMissingDepth || explicitMissingComplexity
            ? 'GraphQL Gateway Configuration Missing Query Depth or Complexity Limits'
            : 'Runtime GraphQL Query Depth & Complexity Enforcement Unverified (Schema-Only Evidence)',
        category: 'GraphQL',
        severity: explicitMissingDepth || explicitMissingComplexity ? 'Medium' : 'Informational',
        status:
          explicitMissingDepth || explicitMissingComplexity
            ? 'Confirmed'
            : 'Informational Observation',
        confidence: explicitMissingDepth || explicitMissingComplexity ? 'High' : 'Low',
        affected_url: primaryUrl,
        result_status:
          explicitMissingDepth || explicitMissingComplexity ? 'warning' : 'insufficient_evidence',
        summary:
          explicitMissingDepth || explicitMissingComplexity
            ? `Provided GraphQL gateway configuration lacks enforced limits (${[
                explicitMissingDepth ? 'maxDepth unset/disabled' : null,
                explicitMissingComplexity ? 'maxComplexity unset/disabled' : null,
              ]
                .filter(Boolean)
                .join(', ')}).`
            : 'GraphQL schema evidence was analyzed, but no gateway runtime configuration was supplied; runtime query depth, complexity, and persisted-query controls cannot be claimed from schema documentation alone.',
        evidence: {
          gateway_config_provided: gatewayConfig !== null,
          max_depth: gatewayConfig?.maxDepth ?? null,
          max_complexity: gatewayConfig?.maxComplexity ?? null,
          persisted_queries_only: gatewayConfig?.persistedQueriesOnly ?? null,
        },
        evidence_references: [primaryUrl, 'graphql.gateway_config'],
        limitations:
          'Runtime query depth and complexity limits cannot be inferred solely from GraphQL SDL or introspection documentation. Provide gateway configuration evidence to verify enforcement.',
        business_impact:
          'Absence of validated query depth, complexity cost analysis, and persisted-query allowlists exposes GraphQL APIs to query amplification and DoS.',
        remediation:
          'Configure server-side depth limits, static query complexity analysis, execution timeouts, and persisted queries for production clients.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html'],
        cvss_score: explicitMissingDepth || explicitMissingComplexity ? 5.3 : 0.0,
        cwe_ids: ['CWE-400'],
      });
    }

    // Emit GRAPHQL-SEC-006: Sensitive Schema Fields & Administrative Operations
    if (sensitiveFields.length > 0 || adminQueries.length > 0) {
      findings.push({
        id: 'GRAPHQL-SEC-006',
        title: 'Sensitive Data Fields or Administrative Operations Exposed in GraphQL Schema',
        category: 'GraphQL',
        severity: 'Medium',
        status: 'Potential Risk',
        confidence: 'High',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Schema exposes ${sensitiveFields.length} sensitive field name(s) and ${adminQueries.length} administrative/debug root query operation(s).`,
        evidence: {
          sensitive_fields: sensitiveFields.slice(0, 15),
          admin_operations: adminQueries.slice(0, 15),
        },
        evidence_references: [primaryUrl, 'graphql.schema.sensitive_fields'],
        redacted_evidence_excerpt: [...sensitiveFields, ...adminQueries].slice(0, 4).join(', ').slice(0, 220),
        limitations: `${GRAPHQL_LIMITATION} Presence in schema metadata does not prove unauthenticated runtime access; verify field resolvers and schema separation.`,
        business_impact:
          'Exposing internal credentials, PII, or administrative queries in a shared client-facing GraphQL graph increases blast radius if resolver authorization fails.',
        remediation:
          'Remove secret/credential fields from GraphQL types entirely and isolate administrative operations into a separate authenticated admin schema or gateway.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#access-control'],
        cvss_score: 5.3,
        cwe_ids: ['CWE-200', 'CWE-285'],
      });
    }

    // Emit GRAPHQL-SEC-007: Sensitive Mutations Without Documented Auth Directives
    if (unguardedSensitiveMutations.length > 0) {
      findings.push({
        id: 'GRAPHQL-SEC-007',
        title: 'Sensitive GraphQL Mutations Lack Documented Authentication/Authorization Directives',
        category: 'GraphQL',
        severity: 'Medium',
        status: 'Potential Risk',
        confidence: 'Medium',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `${unguardedSensitiveMutations.length} privileged or state-changing mutation(s) (${unguardedSensitiveMutations.slice(0, 5).join(', ')}) lack schema-level authentication/authorization directives.`,
        evidence: {
          unguarded_mutations: unguardedSensitiveMutations.slice(0, 15),
          schema_source_format: parsedSchema?.sourceFormat ?? null,
          mutations_executed: false,
        },
        evidence_references: [primaryUrl, 'graphql.schema.mutations'],
        redacted_evidence_excerpt: unguardedSensitiveMutations.slice(0, 4).join(', ').slice(0, 220),
        limitations:
          'Static SDL/introspection inspection cannot prove runtime authorization bypass because authentication/RBAC may be enforced inside resolver code or middleware. No mutations were sent.',
        business_impact:
          'If privileged mutations lack server-side authentication and role checks at runtime, unauthorized callers could alter accounts, roles, or system state.',
        remediation:
          'Enforce explicit authentication and role-based authorization on every mutation resolver (and declare schema directives such as @auth/@hasRole for auditable policy-as-code).',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#access-control'],
        cvss_score: 6.5,
        cwe_ids: ['CWE-862'],
        owasp_categories: ['API5:2023-Broken Function Level Authorization'],
      });
    }

    // Emit GRAPHQL-SEC-008: Potential Object-Level & Field-Level Authorization Weaknesses
    if (potentialObjectOrFieldAuthGaps.length > 0) {
      findings.push({
        id: 'GRAPHQL-SEC-008',
        title: 'Potential Object-Level or Field-Level Authorization Weaknesses in GraphQL Schema',
        category: 'GraphQL',
        severity: 'Medium',
        status: 'Potential Risk',
        confidence: 'Medium',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Identified ${potentialObjectOrFieldAuthGaps.length} direct object-ID lookup query or sensitive nested field(s) lacking documented field-level authorization directives.`,
        evidence: {
          indicator_count: potentialObjectOrFieldAuthGaps.length,
          indicators: potentialObjectOrFieldAuthGaps.slice(0, 15),
          runtime_bypass_tested: false,
        },
        evidence_references: [primaryUrl, 'graphql.schema.field_authorization'],
        redacted_evidence_excerpt: potentialObjectOrFieldAuthGaps.slice(0, 3).join('; ').slice(0, 220),
        limitations:
          'Schema structure alone cannot confirm an authorization bypass; resolvers or business-logic services may enforce ownership and field permissions dynamically.',
        business_impact:
          'GraphQL graphs often allow traversing to sensitive child fields from public parent nodes if authorization is checked only on root queries rather than per-object/per-field.',
        remediation:
          'Enforce object-ownership and field-level authorization inside the domain/business logic layer invoked by every resolver, not solely on top-level queries.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#access-control'],
        cvss_score: 5.4,
        cwe_ids: ['CWE-639', 'CWE-863'],
        owasp_categories: ['API1:2023-Broken Object Level Authorization'],
      });
    }

    // 6. Inspect observed GraphQL HTTP responses for error disclosure, batching, CSRF content-type, and rate-limits
    const errorDisclosureSignals: string[] = [];
    let observedBatchResponse = false;
    const unsafeMethodOrCtSignals: string[] = [];
    const responsesMissingRateLimit: string[] = [];

    for (const gResp of graphqlHttpResponses) {
      if (context.signal.aborted) break;
      const gUrl = redactUrlSecrets(gResp.url || primaryUrl);
      const body = (gResp.body || '').slice(0, MAX_SPEC_INPUT_BYTES);
      const trimmed = body.trim();
      const ct = (gResp.contentType || gResp.headers['content-type'] || '').toLowerCase();

      if (!hasRateLimitHeaders(gResp.headers)) {
        responsesMissingRateLimit.push(gUrl);
      }

      // Check permissive/CSRF-prone headers or content-types
      const allowHdr = (gResp.headers['allow'] || '').toUpperCase();
      if (allowHdr.includes('GET') && !gResp.headers['x-content-type-options']) {
        unsafeMethodOrCtSignals.push(`GET allowed on ${gUrl} without strict CSRF/content-type safeguards`);
      }
      if (ct.includes('text/plain') || ct.includes('application/x-www-form-urlencoded')) {
        unsafeMethodOrCtSignals.push(`GraphQL response uses permissive content-type '${ct}' at ${gUrl}`);
      }

      if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
        try {
          const parsed = JSON.parse(trimmed);
          if (Array.isArray(parsed) && parsed.length >= 2 && parsed.some((item) => isPlainRecord(item) && ('data' in item || 'errors' in item))) {
            observedBatchResponse = true;
          }
          const entries = Array.isArray(parsed) ? parsed : [parsed];
          for (const entry of entries.slice(0, 10)) {
            if (!isPlainRecord(entry) || !Array.isArray(entry.errors)) continue;
            for (const errItem of (entry.errors as unknown[]).slice(0, 10)) {
              if (!isPlainRecord(errItem)) continue;
              const msg = String(errItem.message || '');
              if (/Did you mean\s+["'][^"']+["']/i.test(msg)) {
                errorDisclosureSignals.push('GraphQL field-suggestion leak ("Did you mean ...")');
              }
              if (/\b(?:SQLSTATE|SELECT\s+.+\s+FROM|Prisma|Sequelize|TypeORM|pg_query|ORA-\d{5})\b/i.test(msg)) {
                errorDisclosureSignals.push('Database/ORM diagnostic leaked inside GraphQL error message');
              }
              const ext = isPlainRecord(errItem.extensions) ? errItem.extensions : null;
              if (ext) {
                const exc = isPlainRecord(ext.exception) ? ext.exception : null;
                if (
                  exc?.stacktrace ||
                  ext.stacktrace ||
                  ext.stack ||
                  ext.debugMessage ||
                  /\bat\s+[A-Za-z0-9_.$]+\s+\([^\)]+:\d+:\d+\)/.test(JSON.stringify(ext))
                ) {
                  errorDisclosureSignals.push('Stack trace or debug exception exposed in GraphQL error extensions');
                }
              }
            }
          }
        } catch {
          // Non-JSON body
        }
      }
    }

    // Emit GRAPHQL-SEC-009: Error Disclosure / Stack Traces / Field Suggestions
    const uniqueErrorSignals = Array.from(new Set(errorDisclosureSignals));
    if (uniqueErrorSignals.length > 0) {
      const hasStackTrace = uniqueErrorSignals.some((s) => s.toLowerCase().includes('stack trace'));
      findings.push({
        id: 'GRAPHQL-SEC-009',
        title: 'GraphQL Error Responses Disclose Schema Suggestions or Stack Traces',
        category: 'GraphQL',
        severity: hasStackTrace ? 'High' : 'Medium',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: graphqlHttpResponses[0]?.url ? redactUrlSecrets(graphqlHttpResponses[0].url) : primaryUrl,
        result_status: 'fail',
        summary: `Observed GraphQL error response(s) leaking internal details: ${uniqueErrorSignals.join('; ')}.`,
        evidence: {
          disclosure_signals: uniqueErrorSignals,
        },
        evidence_references: [
          graphqlHttpResponses[0]?.url ? redactUrlSecrets(graphqlHttpResponses[0].url) : primaryUrl,
          'graphql.response.errors',
        ],
        redacted_evidence_excerpt: uniqueErrorSignals.join('; ').slice(0, 220),
        limitations: GRAPHQL_LIMITATION,
        business_impact:
          'Field suggestions allow attackers to enumerate hidden schema names even when introspection is disabled, and stack traces reveal internal file paths and implementation details.',
        remediation:
          'Disable production debug/stacktrace error formatting (e.g. includeStacktraceInErrorResponses: false) and disable or mask GraphQL field-suggestion hints.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html'],
        cvss_score: hasStackTrace ? 6.5 : 5.3,
        cwe_ids: ['CWE-209'],
        owasp_categories: ['API8:2023-Security Misconfiguration'],
      });
    }

    // Emit GRAPHQL-SEC-010: Batching & Alias Amplification Indicators
    if (
      observedBatchResponse ||
      gatewayConfig?.batchingEnabled === true ||
      excessiveAliasQueries.length > 0
    ) {
      const reasons: string[] = [];
      if (observedBatchResponse) reasons.push('observed array-batched GraphQL HTTP response');
      if (gatewayConfig?.batchingEnabled === true) reasons.push('gateway configuration permits array query batching');
      if (excessiveAliasQueries.length > 0) {
        reasons.push(
          `${excessiveAliasQueries.length} sample query(s) use >= ${maxAliasesThreshold} aliases (max observed: ${Math.max(
            ...excessiveAliasQueries.map((q) => q.aliasCount)
          )})`
        );
      }

      findings.push({
        id: 'GRAPHQL-SEC-010',
        title: 'GraphQL Query Batching or Alias Amplification Risk Indicator',
        category: 'GraphQL',
        severity: 'Medium',
        status: observedBatchResponse || gatewayConfig?.batchingEnabled ? 'Confirmed' : 'Potential Risk',
        confidence: 'High',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Detected GraphQL amplification risk indicator(s): ${reasons.join('; ')}.`,
        evidence: {
          observed_batch_response: observedBatchResponse,
          gateway_batching_enabled: gatewayConfig?.batchingEnabled ?? null,
          excessive_alias_queries: excessiveAliasQueries,
          amplification_attack_executed: false,
        },
        evidence_references: [primaryUrl, 'graphql.batching_and_aliases'],
        redacted_evidence_excerpt: reasons.join('; ').slice(0, 220),
        limitations: GRAPHQL_LIMITATION,
        business_impact:
          'Unrestricted HTTP batching and field aliasing allow multiple resolver executions per HTTP request, bypassing naive per-request rate limits.',
        remediation:
          'Disable HTTP array batching or cap batch size strictly, enforce maximum alias counts per document, and apply cost-based rate limiting rather than HTTP request counting alone.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html#batching-attacks'],
        cvss_score: 5.3,
        cwe_ids: ['CWE-770'],
        owasp_categories: ['API4:2023-Unrestricted Resource Consumption'],
      });
    }

    // Emit GRAPHQL-SEC-011: HTTP Method / Content-Type / Rate-Limiting Posture
    const missingRateLimit =
      gatewayConfig?.rateLimitConfigured === false || responsesMissingRateLimit.length > 0;
    if (unsafeMethodOrCtSignals.length > 0 || missingRateLimit) {
      findings.push({
        id: 'GRAPHQL-SEC-011',
        title: 'GraphQL HTTP Method, Content-Type, or Rate-Limiting Posture Weakness',
        category: 'GraphQL',
        severity: unsafeMethodOrCtSignals.length > 0 ? 'Medium' : 'Low',
        status: unsafeMethodOrCtSignals.length > 0 ? 'Confirmed' : 'Potential Risk',
        confidence: 'Medium',
        affected_url: responsesMissingRateLimit[0] || primaryUrl,
        result_status: 'warning',
        summary: [
          unsafeMethodOrCtSignals.length > 0
            ? `Permissive GraphQL HTTP handling observed (${unsafeMethodOrCtSignals.slice(0, 2).join('; ')})`
            : null,
          missingRateLimit
            ? 'GraphQL endpoint lacks rate-limiting configuration or RateLimit response headers'
            : null,
        ]
          .filter(Boolean)
          .join('; ') + '.',
        evidence: {
          method_or_content_type_signals: unsafeMethodOrCtSignals,
          responses_missing_rate_limit_headers: responsesMissingRateLimit.slice(0, 6),
          gateway_rate_limit_configured: gatewayConfig?.rateLimitConfigured ?? null,
        },
        evidence_references: [responsesMissingRateLimit[0] || primaryUrl, 'graphql.http_controls'],
        limitations:
          'Passive response and configuration inspection cannot detect silent upstream WAF throttling; no brute-force or CSRF mutation tests were executed.',
        business_impact:
          'Accepting CSRF-prone content types or GET mutations enables Cross-Site Request Forgery, while missing rate limits increase abuse and scraping exposure.',
        remediation:
          'Require application/json with CSRF preflight enforcement (reject text/plain and form-encoded mutations), restrict GET to persisted read-only queries, and apply cost-aware rate limiting.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html'],
        cvss_score: unsafeMethodOrCtSignals.length > 0 ? 5.3 : 3.7,
        cwe_ids: ['CWE-352', 'CWE-770'],
      });
    }

    // 7. Honest Insufficient Evidence (GRAPHQL-SEC-012) when zero schema, gateway config, query, or GraphQL response evidence exists
    const hasAnyEvidence =
      parsedSchema !== null ||
      validationErrorCount > 0 ||
      gatewayConfig !== null ||
      graphqlHttpResponses.length > 0 ||
      detectedIdeIndicators.length > 0 ||
      discovery?.introspectionEnabled !== null && discovery?.introspectionEnabled !== undefined ||
      (Array.isArray(evidenceInput?.sampleQueries) && evidenceInput.sampleQueries.length > 0);

    if (!hasAnyEvidence) {
      findings.push({
        id: 'GRAPHQL-SEC-012',
        title: 'Insufficient Evidence to Assess GraphQL Security Posture',
        category: 'GraphQL',
        severity: 'Informational',
        status: 'Informational Observation',
        confidence: 'Low',
        affected_url:
          passiveEndpointHints.size > 0
            ? (() => {
                try {
                  return new URL(Array.from(passiveEndpointHints)[0], context.target.url).toString();
                } catch {
                  return primaryUrl;
                }
              })()
            : primaryUrl,
        result_status: 'insufficient_evidence',
        summary:
          passiveEndpointHints.size > 0
            ? `Passively detected GraphQL endpoint reference(s) (${Array.from(passiveEndpointHints).slice(0, 4).join(', ')}), but no GraphQL schema SDL, introspection JSON, gateway configuration, or GraphQL HTTP response was available. Introspection status, depth limits, and authorization posture cannot be claimed without evidence.`
            : 'No GraphQL endpoint responses, SDL schema, introspection JSON, or GraphQL configuration evidence was present in this assessment snapshot.',
        evidence: {
          schema_parsed: false,
          graphql_responses_observed: 0,
          passive_endpoint_hints: Array.from(passiveEndpointHints).slice(0, 8),
          introspection_status: 'unknown',
        },
        evidence_references: [primaryUrl, 'graphql.evidence.absent'],
        limitations:
          'Provide a GraphQL SDL schema, introspection JSON export, or observed GraphQL response evidence in the Workbench panel (or enable bounded read-only discovery under the standard profile). Introspection and runtime limits are never assumed without evidence.',
        business_impact:
          'No vulnerability confirmed; GraphQL introspection, query-depth limits, and mutation authorization remain unverified without schema or endpoint evidence.',
        remediation:
          'Supply the service GraphQL schema SDL or introspection artifact for passive security posture analysis.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html'],
        cvss_score: 0.0,
      });
    }

    return {
      findings,
      discoveredEndpoints,
      metadata: {
        schema_parsed: parsedSchema !== null,
        schema_format: parsedSchema?.sourceFormat ?? null,
        types_analyzed: parsedSchema?.types.size ?? 0,
        fields_analyzed: parsedSchema?.totalFields ?? 0,
        graphql_responses_observed: graphqlHttpResponses.length,
        passive_endpoint_hints: passiveEndpointHints.size,
      },
    };
  },
};
