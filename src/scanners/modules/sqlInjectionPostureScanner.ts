import type {
  DiscoveredEndpoint,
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
  resolveLocalJsonPointer,
  validateLocalRefOnly,
} from './specSafety.ts';

const MAX_RESPONSE_INSPECT_CHARS = 200_000;
const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'] as const;

const SQLI_STATIC_LIMITATION =
  'Evaluated passively against provided/discovered OpenAPI/Swagger specifications and observed HTTP responses. Zero SQL payloads, database probes, or data extraction queries were sent. OpenAPI schemas and parameter names cannot prove SQL injection or confirm parameterized query usage; database error strings may occasionally occur in documentation or debug fixtures.';

// High-confidence SQL syntax / execution error signatures mapped to database engine
const SQL_ERROR_SIGNATURES: ReadonlyArray<{
  engine: string;
  label: string;
  regex: RegExp;
}> = [
  {
    engine: 'MySQL / MariaDB',
    label: 'MySQL SQL syntax error',
    regex: /You have an error in your SQL syntax;\s*check the manual that corresponds to your (?:MySQL|MariaDB)/i,
  },
  {
    engine: 'MySQL / MariaDB',
    label: 'MySQL query/column execution error',
    regex: /\b(?:Unknown column '[^']{1,60}' in '(?:where|field|order) clause'|mysqli?_(?:query|fetch|prepare)\(\):|Warning:\s*mysql_)/i,
  },
  {
    engine: 'PostgreSQL',
    label: 'PostgreSQL syntax/query error',
    regex: /\b(?:PSQLException|pg_query\(\):|ERROR:\s+syntax error at or near\s+"[^"]{0,40}"|ERROR:\s+unterminated quoted string at or near|ERROR:\s+invalid input syntax for type\s+[a-z0-9_]+)/i,
  },
  {
    engine: 'PostgreSQL',
    label: 'PostgreSQL relation/column error',
    regex: /ERROR:\s+(?:relation|column)\s+"[^"]{1,60}"\s+does not exist/i,
  },
  {
    engine: 'Microsoft SQL Server',
    label: 'MSSQL syntax/driver error',
    regex: /(?:Unclosed quotation mark after the character string|Incorrect syntax near '[^']{0,40}'|Microsoft OLE DB Provider for SQL Server|\[Microsoft\]\[ODBC SQL Server Driver\]|Msg\s+\d{3,5},\s+Level\s+1[56],\s+State\s+\d+)/i,
  },
  {
    engine: 'Oracle Database',
    label: 'Oracle SQL execution error',
    regex: /\bORA-(?:00900|00904|00907|00911|00918|00920|00923|00933|00936|00942|01756|01789|01790|01843|06512):/i,
  },
  {
    engine: 'SQLite',
    label: 'SQLite query error',
    regex: /\b(?:SQLITE_ERROR|SQLiteException|SQLite3::query|sqlite3\.OperationalError:\s*(?:near|no such|unrecognized))/i,
  },
  {
    engine: 'Generic SQL / ODBC / JDBC',
    label: 'SQLSTATE database driver error',
    regex: /\bSQLSTATE\[(?:42000|42601|42S02|42S22|22P02|22007|HY000|07002)\]/i,
  },
];

// Database engine / ORM / driver implementation disclosure (separate from SQL syntax errors)
const DB_IMPLEMENTATION_PATTERNS: ReadonlyArray<{
  technology: string;
  regex: RegExp;
}> = [
  { technology: 'PDO / PHP DB Driver', regex: /\bPDOException\b/ },
  { technology: 'Python psycopg2 Driver', regex: /\bpsycopg2\.(?:errors|ProgrammingError|OperationalError|DataError)\b/ },
  { technology: 'Python MySQLdb / PyMySQL', regex: /\b(?:MySQLdb|pymysql\.err)\.(?:ProgrammingError|OperationalError)\b/ },
  { technology: 'Prisma ORM', regex: /\bPrismaClient(?:KnownRequestError|ValidationError|UnknownRequestError)\b/ },
  { technology: 'Sequelize ORM', regex: /\bSequelizeDatabaseError\b/ },
  { technology: 'TypeORM', regex: /\bQueryFailedError:\s+[^\r\n]{4,120}/ },
  { technology: 'Hibernate / JPA', regex: /\borg\.hibernate\.exception\.(?:SQLGrammarException|DataException|GenericJDBCException)\b/ },
  { technology: 'ActiveRecord (Rails)', regex: /\bActiveRecord::StatementInvalid\b/ },
  { technology: '.NET SqlClient', regex: /\b(?:System|Microsoft)\.Data\.SqlClient\.SqlException\b/ },
  { technology: 'JDBC Driver', regex: /\bjava\.sql\.SQL(?:SyntaxError)?Exception\b/ },
  { technology: 'Database Engine Version Disclosure', regex: /\b(?:PostgreSQL|MySQL|MariaDB|SQLite|Oracle Database|Microsoft SQL Server)\s+\d+\.\d+(?:\.\d+)?\b/i },
];

const DB_DISCLOSURE_HEADERS = [
  'x-db-engine',
  'x-database',
  'x-database-version',
  'x-sql-debug',
  'x-query-time',
] as const;

// Benign documentation / tutorial context heuristic to suppress false positives
const DOC_EXAMPLE_CONTEXT_REGEX =
  /\b(?:example\s+error|for\s+example|documentation|troubleshooting\s+guide|sample\s+output|error\s+reference|tutorial)\b/i;

// High-risk raw SQL / dynamic expression / clause parameter names
const RAW_QUERY_PARAM_REGEX =
  /^(?:raw_?sql|sql|sql_?query|sql_?expr|where|where_?clause|having|group_?by|groupby|order_?by|orderby|select_?fields|select|columns|table|table_?name|schema_?name|query_?expr|filter_?expr|expression|cql|hql|jpql|oql)$/i;

// Filter / sort / search parameter names requiring strict allowlist/enum validation
const FILTER_SORT_PARAM_REGEX =
  /^(?:sort|sort_?by|sort_?dir|sort_?order|order|direction|filter|filters|search|search_?query|q|query|keyword|keywords|field|fields|criteria|predicate)$/i;

// Database-facing endpoint path indicators
const DB_OPERATION_PATH_REGEX =
  /(?:^|\/)(?:users?|accounts?|orders?|invoices?|customers?|products?|items?|records?|reports?|exports?|search|query|filter|transactions?|payments?|logs?|audit|employees?|patients?|tickets?|articles?|posts?|comments?|catalog|inventory)(?:\/|$)/i;

// Error response schema property names indicating verbose DB implementation exposure
const DB_ERROR_SCHEMA_PROP_REGEX =
  /^(?:sql|sql_?query|sql_?state|sqlstate|db_?error|database_?error|query_?string|orm_?error|driver_?error|db_?engine|db_?version|raw_?sql|pg_?error|mysql_?error)$/i;

interface SpecParameterEntry {
  operation: string;
  path: string;
  method: string;
  name: string;
  location: 'query' | 'path' | 'header' | 'body';
  schema: Record<string, unknown> | null;
  description: string;
  required: boolean;
}

function isLikelyOpenApiDoc(doc: Record<string, unknown>): boolean {
  const hasOpenApi = typeof doc.openapi === 'string' && /^3\./.test(doc.openapi.trim());
  const hasSwagger = typeof doc.swagger === 'string' && /^2\./.test(doc.swagger.trim());
  return (hasOpenApi || hasSwagger) && isPlainRecord(doc.paths);
}

function resolveSchema(
  root: Record<string, unknown>,
  raw: unknown,
  blockedRefs: Set<string>
): Record<string, unknown> | null {
  if (!isPlainRecord(raw)) return null;
  if (typeof raw.$ref === 'string') {
    const check = validateLocalRefOnly(raw.$ref);
    if (!check.safe) {
      blockedRefs.add(raw.$ref);
      return null;
    }
    return resolveLocalJsonPointer(root, raw.$ref);
  }
  return raw;
}

function hasStrongConstraint(schema: Record<string, unknown> | null): boolean {
  if (!schema) return false;
  if (Array.isArray(schema.enum) && schema.enum.length > 0) return true;
  if (typeof schema.const === 'string' || typeof schema.const === 'number' || typeof schema.const === 'boolean') {
    return true;
  }
  const type = typeof schema.type === 'string' ? schema.type.toLowerCase() : '';
  if (type === 'integer' || type === 'number' || type === 'boolean') return true;
  if (typeof schema.pattern === 'string' && schema.pattern.trim().length > 0) return true;
  if (
    typeof schema.format === 'string' &&
    /^(?:uuid|guid|int32|int64|date|date-time|email|ipv4|ipv6|ulid)$/i.test(schema.format.trim())
  ) {
    return true;
  }
  return false;
}

function hasAnyValidationBound(schema: Record<string, unknown> | null): boolean {
  if (!schema) return false;
  if (hasStrongConstraint(schema)) return true;
  if (typeof schema.maxLength === 'number' && schema.maxLength > 0) return true;
  if (typeof schema.minLength === 'number' && schema.minLength > 0) return true;
  if (typeof schema.maximum === 'number' || typeof schema.minimum === 'number') return true;
  if (typeof schema.maxItems === 'number' && schema.maxItems > 0) return true;
  return false;
}

function isDocumentationExampleExcerpt(body: string, matchIndex: number, statusCode: number): boolean {
  // Real HTTP 5xx or JSON API error payloads are not documentation examples
  if (statusCode >= 500) return false;
  const windowStart = Math.max(0, matchIndex - 220);
  const windowEnd = Math.min(body.length, matchIndex + 220);
  const surrounding = body.slice(windowStart, windowEnd);
  if (DOC_EXAMPLE_CONTEXT_REGEX.test(surrounding)) {
    return true;
  }
  // Inside <code> or <pre class="example"> inside a 200 HTML docs page mentioning "example"
  if (
    statusCode === 200 &&
    /<(?:code|pre)[^>]*class=["'][^"']*(?:example|doc|sample)[^"']*["']/i.test(surrounding)
  ) {
    return true;
  }
  return false;
}

function extractSafeExcerpt(text: string, index: number, matchLen: number): string {
  const start = Math.max(0, index - 40);
  const end = Math.min(text.length, index + matchLen + 80);
  const raw = text.slice(start, end).replace(/\s+/g, ' ').trim();
  return redactSecretsInString(raw).slice(0, 180);
}

function collectSpecParameters(
  doc: Record<string, unknown>,
  blockedRefs: Set<string>
): {
  parameters: SpecParameterEntry[];
  operationsCount: number;
  dbErrorSchemaProps: Array<{ operation: string; statusCode: string; property: string }>;
} {
  const parameters: SpecParameterEntry[] = [];
  const dbErrorSchemaProps: Array<{ operation: string; statusCode: string; property: string }> = [];
  let operationsCount = 0;

  const pathsObj = isPlainRecord(doc.paths) ? doc.paths : {};
  for (const [pathKey, rawPathItem] of Object.entries(pathsObj)) {
    if (!isPlainRecord(rawPathItem)) continue;

    const pathLevelParams = Array.isArray(rawPathItem.parameters) ? rawPathItem.parameters : [];

    for (const method of HTTP_METHODS) {
      const rawOp = rawPathItem[method];
      if (!isPlainRecord(rawOp)) continue;
      operationsCount += 1;
      const opLabel = `${method.toUpperCase()} ${pathKey}`;

      const opParams = Array.isArray(rawOp.parameters) ? rawOp.parameters : [];
      const mergedRawParams = [...pathLevelParams, ...opParams];
      const seenParamKey = new Set<string>();

      for (const rawParam of mergedRawParams) {
        const resolvedParam = resolveSchema(doc, rawParam, blockedRefs);
        if (!resolvedParam) continue;
        const name = typeof resolvedParam.name === 'string' ? resolvedParam.name.trim() : '';
        const rawIn = typeof resolvedParam.in === 'string' ? resolvedParam.in.toLowerCase() : '';
        if (!name) continue;

        if (rawIn === 'query' || rawIn === 'path' || rawIn === 'header') {
          const dedupe = `${rawIn}:${name}`;
          if (seenParamKey.has(dedupe)) continue;
          seenParamKey.add(dedupe);
          const schemaObj = resolveSchema(doc, resolvedParam.schema, blockedRefs) ?? (
            typeof resolvedParam.type === 'string' ? resolvedParam : null
          );
          parameters.push({
            operation: opLabel,
            path: pathKey,
            method: method.toUpperCase(),
            name,
            location: rawIn,
            schema: schemaObj,
            description: typeof resolvedParam.description === 'string' ? resolvedParam.description : '',
            required: resolvedParam.required === true,
          });
        } else if (rawIn === 'body') {
          // Swagger 2.0 body parameter
          const bodySchema = resolveSchema(doc, resolvedParam.schema, blockedRefs);
          extractBodyProperties(doc, bodySchema, opLabel, pathKey, method.toUpperCase(), parameters, blockedRefs);
        }
      }

      // OpenAPI 3.x requestBody properties
      const reqBody = resolveSchema(doc, rawOp.requestBody, blockedRefs);
      if (reqBody && isPlainRecord(reqBody.content)) {
        for (const mediaVal of Object.values(reqBody.content)) {
          if (!isPlainRecord(mediaVal)) continue;
          const bodySchema = resolveSchema(doc, mediaVal.schema, blockedRefs);
          extractBodyProperties(doc, bodySchema, opLabel, pathKey, method.toUpperCase(), parameters, blockedRefs);
        }
      }

      // Inspect 4xx / 5xx error response schemas for database error property modeling
      if (isPlainRecord(rawOp.responses)) {
        for (const [statusCode, rawResp] of Object.entries(rawOp.responses)) {
          if (!/^(?:4\d\d|5\d\d|default)$/i.test(statusCode)) continue;
          const resolvedResp = resolveSchema(doc, rawResp, blockedRefs);
          if (!resolvedResp) continue;
          const schemasToInspect: Array<Record<string, unknown> | null> = [];
          if (isPlainRecord(resolvedResp.content)) {
            for (const mediaVal of Object.values(resolvedResp.content)) {
              if (isPlainRecord(mediaVal)) {
                schemasToInspect.push(resolveSchema(doc, mediaVal.schema, blockedRefs));
              }
            }
          } else if (resolvedResp.schema) {
            schemasToInspect.push(resolveSchema(doc, resolvedResp.schema, blockedRefs));
          }
          for (const errSchema of schemasToInspect) {
            if (!errSchema || !isPlainRecord(errSchema.properties)) continue;
            for (const propName of Object.keys(errSchema.properties)) {
              if (DB_ERROR_SCHEMA_PROP_REGEX.test(propName)) {
                dbErrorSchemaProps.push({ operation: opLabel, statusCode, property: propName });
              }
            }
          }
        }
      }
    }
  }

  return { parameters, operationsCount, dbErrorSchemaProps };
}

function extractBodyProperties(
  doc: Record<string, unknown>,
  schema: Record<string, unknown> | null,
  operation: string,
  path: string,
  method: string,
  out: SpecParameterEntry[],
  blockedRefs: Set<string>,
  depth = 0
): void {
  if (!schema || depth > 3) return;
  if (isPlainRecord(schema.properties)) {
    const requiredSet = new Set(
      Array.isArray(schema.required) ? schema.required.map((r) => String(r)) : []
    );
    for (const [propName, rawProp] of Object.entries(schema.properties)) {
      const resolvedProp = resolveSchema(doc, rawProp, blockedRefs);
      out.push({
        operation,
        path,
        method,
        name: propName,
        location: 'body',
        schema: resolvedProp,
        description:
          resolvedProp && typeof resolvedProp.description === 'string'
            ? resolvedProp.description
            : '',
        required: requiredSet.has(propName),
      });
      if (resolvedProp && isPlainRecord(resolvedProp.properties)) {
        extractBodyProperties(doc, resolvedProp, operation, path, method, out, blockedRefs, depth + 1);
      }
    }
  }
}

export const sqlInjectionPostureScanner: ScannerPlugin = {
  id: 'sql_injection_posture',
  name: 'SQL Injection Posture',
  category: 'SQL Injection',
  version: '1.0.0',
  description:
    'Passively evaluates OpenAPI/Swagger specifications and observed HTTP responses for database-specific SQL error disclosures, risky filter/sort/raw-query parameter design, unconstrained database inputs, and database implementation details. Zero SQL payloads or database queries are sent.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  completeness: 'verified',
  configurationSchema: {
    inspectOpenApiSpecs: {
      type: 'boolean',
      label: 'Analyze OpenAPI/Swagger Specifications',
      description:
        'Inspect attached or discovered OpenAPI/Swagger specs for risky filter/sort/raw-query parameters, missing constraints, and database error schemas.',
      default: true,
    },
    inspectResponseErrors: {
      type: 'boolean',
      label: 'Inspect Observed Responses for SQL Errors',
      description:
        'Detect recognizable database-specific SQL syntax/driver errors and DB implementation banners in collected HTTP responses.',
      default: true,
    },
    flagUnconstrainedQueryParams: {
      type: 'boolean',
      label: 'Flag Unconstrained Database Parameters',
      description:
        'Report free-form string query/path/body parameters lacking type, enum, pattern, format, or maxLength bounds on database-facing operations.',
      default: true,
    },
    maxSpecBytes: {
      type: 'number',
      label: 'Max Specification Input Size (Bytes)',
      description: 'Maximum untrusted OpenAPI/Swagger payload size accepted for static analysis.',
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
    const inspectOpenApiSpecs = settings.inspectOpenApiSpecs !== false;
    const inspectResponseErrors = settings.inspectResponseErrors !== false;
    const flagUnconstrainedQueryParams = settings.flagUnconstrainedQueryParams !== false;
    const maxSpecBytes =
      typeof settings.maxSpecBytes === 'number' && Number.isFinite(settings.maxSpecBytes)
        ? Math.max(4096, Math.min(MAX_SPEC_INPUT_BYTES, Math.floor(settings.maxSpecBytes)))
        : MAX_SPEC_INPUT_BYTES;

    const findings: ScannerFindingDraft[] = [];
    const discoveredEndpoints: DiscoveredEndpoint[] = [];
    const primaryUrl = redactUrlSecrets(context.target.url);

    // Aggregate all available read-only HTTP responses
    const allResponses: ValidatedHttpResponse[] = [];
    const seenRespUrls = new Set<string>();
    const addResponse = (resp?: ValidatedHttpResponse | null) => {
      if (!resp) return;
      const key = `${resp.url}#${resp.statusCode}#${(resp.body || '').length}`;
      if (seenRespUrls.has(key)) return;
      seenRespUrls.add(key);
      allResponses.push(resp);
    };
    if (context.responses && context.responses.length > 0) {
      for (const r of context.responses) addResponse(r);
    } else {
      addResponse(context.primaryResponse);
    }
    if (context.apiDiscovery?.observedApiResponses) {
      for (const r of context.apiDiscovery.observedApiResponses) addResponse(r);
    }

    // 1. Inspect Observed HTTP Responses for SQL Errors (SQLI-001) & DB Implementation Disclosure (SQLI-004)
    const sqlErrorMatches: Array<{
      url: string;
      statusCode: number;
      engine: string;
      label: string;
      excerpt: string;
    }> = [];
    const dbImplMatches: Array<{
      url: string;
      source: string;
      technology: string;
      excerpt: string;
    }> = [];
    const observedRiskyUrlParams: Array<{
      url: string;
      parameter: string;
      classification: 'raw_query' | 'filter_sort';
    }> = [];

    for (const resp of allResponses) {
      if (context.signal.aborted) break;
      const safeUrl = redactUrlSecrets(resp.url || context.target.url);
      const body = (resp.body || '').slice(0, MAX_RESPONSE_INSPECT_CHARS);
      const headers = resp.headers || {};

      // Check URL query parameters passively
      try {
        const parsed = new URL(resp.url || context.target.url);
        for (const [paramName] of Array.from(parsed.searchParams.entries())) {
          if (RAW_QUERY_PARAM_REGEX.test(paramName)) {
            observedRiskyUrlParams.push({
              url: safeUrl,
              parameter: paramName,
              classification: 'raw_query',
            });
          } else if (FILTER_SORT_PARAM_REGEX.test(paramName)) {
            observedRiskyUrlParams.push({
              url: safeUrl,
              parameter: paramName,
              classification: 'filter_sort',
            });
          }
        }
      } catch {
        // Ignore unparseable URL
      }

      if (!inspectResponseErrors) continue;

      // Database-specific SQL error signatures
      for (const sig of SQL_ERROR_SIGNATURES) {
        const match = sig.regex.exec(body);
        if (!match) continue;
        if (isDocumentationExampleExcerpt(body, match.index, resp.statusCode)) {
          continue;
        }
        sqlErrorMatches.push({
          url: safeUrl,
          statusCode: resp.statusCode,
          engine: sig.engine,
          label: sig.label,
          excerpt: extractSafeExcerpt(body, match.index, match[0].length),
        });
        break; // At most one primary signature per response to keep evidence focused
      }

      // Database implementation headers
      for (const hdr of DB_DISCLOSURE_HEADERS) {
        if (headers[hdr]) {
          dbImplMatches.push({
            url: safeUrl,
            source: `response.headers.${hdr}`,
            technology: `Header ${hdr}`,
            excerpt: redactSecretsInString(`${hdr}: ${headers[hdr]}`).slice(0, 140),
          });
        }
      }

      // Database implementation/ORM/driver strings in body
      for (const pat of DB_IMPLEMENTATION_PATTERNS) {
        const match = pat.regex.exec(body);
        if (!match) continue;
        if (isDocumentationExampleExcerpt(body, match.index, resp.statusCode)) {
          continue;
        }
        dbImplMatches.push({
          url: safeUrl,
          source: 'response.body',
          technology: pat.technology,
          excerpt: extractSafeExcerpt(body, match.index, match[0].length),
        });
        if (dbImplMatches.length >= 10) break;
      }
    }

    // 2. Parse & Analyze OpenAPI/Swagger Specifications (Reusing specSafety.ts)
    const specCandidates: Array<{ sourceLabel: string; url: string; raw: string | Record<string, unknown> }> = [];
    if (inspectOpenApiSpecs) {
      if (context.apiSpecification) {
        const raw = context.apiSpecification.rawContent ?? context.apiSpecification.parsedDocument;
        if (raw !== undefined) {
          specCandidates.push({
            sourceLabel: context.apiSpecification.source || 'uploaded',
            url: redactUrlSecrets(context.apiSpecification.url || context.target.url),
            raw,
          });
        }
      }
      if (context.apiDiscovery?.discoveredSpecs) {
        for (const disc of context.apiDiscovery.discoveredSpecs) {
          specCandidates.push({
            sourceLabel: 'discovered',
            url: redactUrlSecrets(disc.url),
            raw: disc.body,
          });
        }
      }
    }

    let validSpecsAnalyzed = 0;
    let totalSpecOperations = 0;
    let totalSpecParameters = 0;
    const specValidationErrors: Array<{ url: string; code: string; message: string }> = [];
    const blockedRefs = new Set<string>();
    const riskySpecParams: Array<{
      operation: string;
      location: string;
      name: string;
      classification: 'raw_query' | 'filter_sort';
      reason: string;
    }> = [];
    const unconstrainedParams: Array<{
      operation: string;
      location: string;
      name: string;
      type: string;
    }> = [];
    const dbErrorSchemaFindings: Array<{
      operation: string;
      statusCode: string;
      property: string;
    }> = [];
    let specMissingAllValidation = false;

    for (const candidate of specCandidates) {
      if (context.signal.aborted) break;
      try {
        const parsed = parseUntrustedStructuredSpec(candidate.raw, {
          maxBytes: maxSpecBytes,
          allowYaml: true,
        });
        if (!isLikelyOpenApiDoc(parsed.document)) {
          specValidationErrors.push({
            url: candidate.url,
            code: 'INVALID_STRUCTURE',
            message: 'Document does not contain valid OpenAPI 3.x or Swagger 2.0 paths metadata.',
          });
          continue;
        }
        validSpecsAnalyzed += 1;

        const { parameters, operationsCount, dbErrorSchemaProps } = collectSpecParameters(
          parsed.document,
          blockedRefs
        );
        totalSpecOperations += operationsCount;
        totalSpecParameters += parameters.length;
        dbErrorSchemaFindings.push(...dbErrorSchemaProps);

        // Register discovered API paths (bounded)
        if (isPlainRecord(parsed.document.paths)) {
          for (const pathKey of Object.keys(parsed.document.paths).slice(0, 25)) {
            try {
              const epUrl = new URL(pathKey.replace(/\{[^}]+\}/g, 'sample'), context.target.url).toString();
              discoveredEndpoints.push({ url: epUrl, source: 'script' });
            } catch {
              // Ignore invalid path template
            }
          }
        }

        let constrainedParamCount = 0;
        for (const param of parameters) {
          const strong = hasStrongConstraint(param.schema);
          const anyBound = hasAnyValidationBound(param.schema);
          if (anyBound) constrainedParamCount += 1;

          const paramType =
            param.schema && typeof param.schema.type === 'string'
              ? param.schema.type.toLowerCase()
              : 'unspecified';

          // Check raw SQL / dynamic expression / clause parameter design
          const rawExprDocHint =
            /\b(?:raw\s+sql|sql\s+(?:query|expression|where|clause)|order\s+by\s+clause|dynamic\s+where)\b/i.test(
              param.description
            );
          if (RAW_QUERY_PARAM_REGEX.test(param.name) || rawExprDocHint) {
            if (!strong) {
              riskySpecParams.push({
                operation: param.operation,
                location: param.location,
                name: param.name,
                classification: 'raw_query',
                reason: rawExprDocHint
                  ? 'Documented raw SQL/expression input without strict allowlist enum.'
                  : 'Parameter name indicates raw SQL, clause, column, or table selector without enum/pattern restriction.',
              });
            }
            continue;
          }

          if (FILTER_SORT_PARAM_REGEX.test(param.name) && !strong) {
            riskySpecParams.push({
              operation: param.operation,
              location: param.location,
              name: param.name,
              classification: 'filter_sort',
              reason:
                'Filter, sort, or search parameter lacks strict enum or regex pattern allowlist.',
            });
            continue;
          }

          // Unconstrained user-controlled inputs on database-related operations
          const isDbOp =
            DB_OPERATION_PATH_REGEX.test(param.path) ||
            param.location === 'path' ||
            param.location === 'query';
          if (
            flagUnconstrainedQueryParams &&
            isDbOp &&
            (paramType === 'string' || paramType === 'unspecified') &&
            !anyBound
          ) {
            unconstrainedParams.push({
              operation: param.operation,
              location: param.location,
              name: param.name,
              type: paramType,
            });
          }
        }

        if (parameters.length >= 2 && constrainedParamCount === 0) {
          specMissingAllValidation = true;
        }
      } catch (err: unknown) {
        if (err instanceof SpecValidationError) {
          specValidationErrors.push({
            url: candidate.url,
            code: err.code,
            message: err.message,
          });
        } else {
          specValidationErrors.push({
            url: candidate.url,
            code: 'PARSE_ERROR',
            message: 'Unable to safely parse API specification for SQL injection posture analysis.',
          });
        }
      }
    }

    // 3. Emit Findings (each SQLI-001..SQLI-006 literal appears EXACTLY ONCE)

    // SQLI-001: Database-specific SQL error disclosure
    if (sqlErrorMatches.length > 0) {
      const engines = Array.from(new Set(sqlErrorMatches.map((m) => m.engine)));
      const primary = sqlErrorMatches[0];
      const sensitiveInfoActive = Array.isArray(context.activeScannerIds)
        ? context.activeScannerIds.includes('sensitive_info_exposure')
        : false;
      findings.push({
        id: 'SQLI-001',
        title: 'Database-Specific SQL Error Signature Disclosed in HTTP Response',
        category: 'SQL Injection',
        severity: 'High',
        status: 'Potential Risk',
        confidence: primary.statusCode >= 500 ? 'High' : 'Medium',
        affected_url: primary.url,
        result_status: 'fail',
        summary: `Observed ${sqlErrorMatches.length} database-specific SQL error signature(s) (${engines.join(', ')}) in collected HTTP response(s), indicating raw SQL error propagation and elevated SQL injection attack surface.`,
        evidence: {
          detected_engines: engines,
          matches: sqlErrorMatches.slice(0, 6),
          correlated_with_sensitive_info_scanner: sensitiveInfoActive,
        },
        evidence_references: Array.from(
          new Set(sqlErrorMatches.map((m) => `${m.url} [${m.engine}]`))
        ).slice(0, 8),
        redacted_evidence_excerpt: `${primary.engine} (${primary.label}): ${primary.excerpt}`,
        limitations: SQLI_STATIC_LIMITATION,
        business_impact:
          'Exposing raw database syntax or execution errors reveals backend SQL engine details, table/column structure, and often correlates with unparameterized query construction.',
        remediation:
          'Use parameterized queries / prepared statements (or typed ORM query builders) for all user-supplied values, disable verbose SQL error rendering in production, and return generic client error payloads.',
        references: [
          'https://owasp.org/Top10/A03_2021-Injection/',
          'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
        ],
        cvss_score: 7.5,
        cwe_ids: ['CWE-89', 'CWE-209'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // SQLI-002: Risky query, filter, sort, or raw-expression parameter design
    const totalRiskyParams = riskySpecParams.length + observedRiskyUrlParams.length;
    if (totalRiskyParams > 0) {
      const hasRawQuery =
        riskySpecParams.some((p) => p.classification === 'raw_query') ||
        observedRiskyUrlParams.some((p) => p.classification === 'raw_query');
      const sampleList = [
        ...riskySpecParams.slice(0, 8).map((p) => `${p.operation} [${p.location}:${p.name}]`),
        ...observedRiskyUrlParams.slice(0, 6).map((p) => `URL query '${p.parameter}' (${p.url})`),
      ];
      findings.push({
        id: 'SQLI-002',
        title: hasRawQuery
          ? 'Risky Raw-Query, Clause, or Dynamic Expression Parameter Design'
          : 'Unrestricted Filter, Sort, or Search Query Parameter Design',
        category: 'SQL Injection',
        severity: hasRawQuery ? 'High' : 'Medium',
        status: 'Potential Risk',
        confidence: hasRawQuery ? 'Medium' : 'Low',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Identified ${totalRiskyParams} database query/filter/sort/expression parameter(s) without strict allowlist enums (${sampleList.slice(0, 4).join(', ')}). Dynamic column, table, ORDER BY, or WHERE clause identifiers cannot be bound via standard SQL value placeholders and require strict server-side allowlisting.`,
        evidence: {
          has_raw_query_parameters: hasRawQuery,
          spec_parameters: riskySpecParams.slice(0, 15),
          observed_url_parameters: observedRiskyUrlParams.slice(0, 10),
        },
        evidence_references: sampleList.slice(0, 8),
        redacted_evidence_excerpt: sampleList.slice(0, 4).join('; ').slice(0, 180),
        limitations: SQLI_STATIC_LIMITATION,
        business_impact:
          'Unrestricted sort, filter, column, or raw expression parameters frequently lead to SQL injection in ORDER BY, GROUP BY, or dynamic WHERE builders even in applications that otherwise use parameterized values.',
        remediation:
          'Replace free-form sort/filter/column inputs with strict server-side allowlists (and mirror them as OpenAPI enum schemas). Never interpolate user input directly into SQL identifiers or clauses.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/89.html',
        ],
        cvss_score: hasRawQuery ? 6.8 : 4.8,
        cwe_ids: ['CWE-89', 'CWE-20'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // SQLI-003: Unconstrained user-controlled query/path/body inputs in OpenAPI spec
    if (unconstrainedParams.length > 0) {
      const sampleItems = unconstrainedParams
        .slice(0, 8)
        .map((p) => `${p.operation} [${p.location}:${p.name} (${p.type})]`);
      findings.push({
        id: 'SQLI-003',
        title: 'Unconstrained User-Controlled Inputs on Database-Facing API Operations',
        category: 'SQL Injection',
        severity: 'Medium',
        status: 'Potential Risk',
        confidence: 'Low',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Found ${unconstrainedParams.length} string or untyped input parameter(s) across OpenAPI operations with no enum, pattern, format, or maxLength validation constraints.`,
        evidence: {
          unconstrained_parameter_count: unconstrainedParams.length,
          parameters: unconstrainedParams.slice(0, 20),
        },
        evidence_references: sampleItems.slice(0, 8),
        redacted_evidence_excerpt: sampleItems.slice(0, 4).join('; ').slice(0, 180),
        limitations: SQLI_STATIC_LIMITATION,
        business_impact:
          'Lack of schema-level input typing, format, and length bounds widens injection attack surface if backend handlers concatenate or unsafely coerce request values.',
        remediation:
          'Constrain API parameters with explicit types, formats (uuid, int64, date-time), regex patterns, enum allowlists, and maxLength bounds, and enforce parameterized queries server-side.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html',
        ],
        cvss_score: 4.3,
        cwe_ids: ['CWE-20', 'CWE-89'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // SQLI-004: Database implementation, driver, ORM, or DB error schema disclosure
    if (dbImplMatches.length > 0 || dbErrorSchemaFindings.length > 0) {
      const techs = Array.from(new Set(dbImplMatches.map((m) => m.technology)));
      const schemaRefs = dbErrorSchemaFindings
        .slice(0, 8)
        .map((s) => `${s.operation} (${s.statusCode}) -> ${s.property}`);
      const excerptParts = [
        ...dbImplMatches.slice(0, 2).map((m) => `${m.technology}: ${m.excerpt}`),
        ...schemaRefs.slice(0, 2),
      ];
      findings.push({
        id: 'SQLI-004',
        title: 'Database Implementation, Driver, or Verbose DB Error Schema Disclosed',
        category: 'SQL Injection',
        severity: dbImplMatches.length > 0 ? 'Medium' : 'Low',
        status: 'Potential Risk',
        confidence: dbImplMatches.length > 0 ? 'High' : 'Medium',
        affected_url: dbImplMatches[0]?.url || primaryUrl,
        result_status: 'warning',
        summary:
          dbImplMatches.length > 0 && dbErrorSchemaFindings.length > 0
            ? `Observed database implementation/driver details (${techs.join(', ')}) in HTTP responses and ${dbErrorSchemaFindings.length} OpenAPI error schema property(ies) modeling database error internals.`
            : dbImplMatches.length > 0
              ? `Observed ${dbImplMatches.length} database driver, ORM, or engine implementation disclosure(s) (${techs.join(', ')}) in collected HTTP response(s).`
              : `OpenAPI error response schemas explicitly model ${dbErrorSchemaFindings.length} database-internal error field(s) (${schemaRefs.slice(0, 3).join(', ')}).`,
        evidence: {
          response_disclosures: dbImplMatches.slice(0, 8),
          error_schema_properties: dbErrorSchemaFindings.slice(0, 10),
        },
        evidence_references: [
          ...dbImplMatches.slice(0, 5).map((m) => `${m.url} (${m.source})`),
          ...schemaRefs.slice(0, 5),
        ],
        redacted_evidence_excerpt: excerptParts.join(' | ').slice(0, 180),
        limitations: SQLI_STATIC_LIMITATION,
        business_impact:
          'Exposing exact database engines, ORM frameworks, or SQL driver exceptions enables dialect-specific SQL injection targeting and internal schema discovery.',
        remediation:
          'Strip database headers, ORM exception classes, and SQL error fields from API responses; log full diagnostics strictly server-side behind correlation IDs.',
        references: ['https://owasp.org/www-project-proactive-controls/v3/en/c10-errors-exceptions'],
        cvss_score: dbImplMatches.length > 0 ? 5.3 : 3.7,
        cwe_ids: ['CWE-209', 'CWE-200'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
    }

    // SQLI-005: Missing input validation evidence / blocked external refs / rejected untrusted spec
    if (specValidationErrors.length > 0 || specMissingAllValidation || blockedRefs.size > 0) {
      const reasons: string[] = [];
      for (const e of specValidationErrors.slice(0, 4)) {
        reasons.push(`${e.code}: ${e.message}`);
      }
      if (blockedRefs.size > 0) {
        reasons.push(`Blocked ${blockedRefs.size} non-local $ref pointer(s) for SSRF/file-access safety.`);
      }
      if (specMissingAllValidation) {
        reasons.push('All parsed API specification parameters lacked schema validation constraints.');
      }
      findings.push({
        id: 'SQLI-005',
        title: 'Incomplete or Missing Input Validation Evidence in API Specification',
        category: 'SQL Injection',
        severity: 'Low',
        status: 'Potential Risk',
        confidence: specValidationErrors.length > 0 ? 'High' : 'Low',
        affected_url: specValidationErrors[0]?.url || primaryUrl,
        result_status: 'warning',
        summary: `Input validation evidence could not be fully verified from the supplied API specification: ${reasons.join(' ')}`,
        evidence: {
          validation_errors: specValidationErrors.slice(0, 5),
          blocked_external_refs: Array.from(blockedRefs).slice(0, 10),
          missing_all_parameter_validation: specMissingAllValidation,
        },
        evidence_references: [
          ...specValidationErrors.slice(0, 4).map((e) => `${e.url} (${e.code})`),
          ...Array.from(blockedRefs).slice(0, 4).map((r) => `blocked_$ref:${r.slice(0, 60)}`),
        ],
        redacted_evidence_excerpt: redactSecretsInString(reasons.join(' | ')).slice(0, 180),
        limitations:
          'Oversized, malformed, prototype-polluted, or externally referenced specifications are rejected safely without fetching external URLs or executing untrusted YAML tags.',
        business_impact:
          'Incomplete or unvalidated API contracts hinder defensive input-validation auditing and may hide unconstrained SQL-facing parameters.',
        remediation:
          'Provide a valid, self-contained OpenAPI 3.x / Swagger 2.0 specification (<= 512 KB, local #/ $refs only) with explicit parameter schemas and validation bounds.',
        references: ['https://swagger.io/specification/'],
        cvss_score: 2.6,
        cwe_ids: ['CWE-20'],
      });
    }

    // SQLI-006: Honest insufficient_evidence when no SQLi-relevant evidence was available
    const hasRelevantEvidence =
      sqlErrorMatches.length > 0 ||
      dbImplMatches.length > 0 ||
      dbErrorSchemaFindings.length > 0 ||
      totalRiskyParams > 0 ||
      unconstrainedParams.length > 0 ||
      specValidationErrors.length > 0 ||
      specMissingAllValidation ||
      validSpecsAnalyzed > 0;

    if (!hasRelevantEvidence) {
      findings.push({
        id: 'SQLI-006',
        title: 'Insufficient Evidence for SQL Injection Posture Verification',
        category: 'SQL Injection',
        severity: 'Informational',
        status: 'Informational Observation',
        confidence: 'Low',
        affected_url: primaryUrl,
        result_status: 'insufficient_evidence',
        summary:
          'No OpenAPI/Swagger specification, database-facing query/filter/sort parameters, or SQL error disclosures were present in the collected passive snapshot. Absence of database errors does not prove parameterized queries are used.',
        evidence: {
          responses_inspected: allResponses.length,
          specs_analyzed: validSpecsAnalyzed,
          sql_error_signatures_detected: 0,
          active_sql_payloads_sent: 0,
        },
        evidence_references: [primaryUrl, 'sqli.evidence.absent'],
        redacted_evidence_excerpt: `Inspected ${allResponses.length} passive response(s); 0 API specs and 0 SQL-facing parameters observed.`,
        limitations:
          'Attach an OpenAPI/Swagger specification in the Workbench Offline Evidence panel or inspect authorized API endpoints with query/filter parameters. SoVaEye never sends active SQL injection or timing payloads.',
        business_impact:
          'No vulnerability confirmed; backend SQL query construction and parameterization remain unverified without specification or authorized backend evidence.',
        remediation:
          'Supply the service OpenAPI/Swagger specification for static parameter posture review and verify prepared statements/ORM parameterization in backend source code.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
        ],
        cvss_score: 0.0,
      });
    }

    return {
      findings,
      discoveredEndpoints,
      metadata: {
        responses_inspected: allResponses.length,
        specs_analyzed: validSpecsAnalyzed,
        total_spec_operations: totalSpecOperations,
        total_spec_parameters: totalSpecParameters,
        sql_error_matches: sqlErrorMatches.length,
        db_impl_disclosures: dbImplMatches.length,
        active_sql_payloads_sent: 0,
      },
    };
  },
};
