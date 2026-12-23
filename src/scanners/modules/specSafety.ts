import * as yaml from 'js-yaml';

export const MAX_SPEC_INPUT_BYTES = 512 * 1024; // 512 KB hard ceiling for untrusted specs/schemas
export const MAX_NESTING_DEPTH = 32;
export const MAX_OBJECT_NODES = 15_000;
export const MAX_COLLECTION_ITEMS = 1_000;
export const MAX_YAML_ALIASES = 50;

export const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export type SpecValidationErrorCode =
  | 'INPUT_TOO_LARGE'
  | 'PARSE_ERROR'
  | 'PROTOTYPE_POLLUTION_REJECTED'
  | 'NESTING_DEPTH_EXCEEDED'
  | 'COMPLEXITY_LIMIT_EXCEEDED'
  | 'UNSUPPORTED_YAML_CONSTRUCT'
  | 'INVALID_STRUCTURE';

export class SpecValidationError extends Error {
  readonly code: SpecValidationErrorCode;

  constructor(code: SpecValidationErrorCode, message: string) {
    super(message);
    this.name = 'SpecValidationError';
    this.code = code;
  }
}

const SECRET_TEXT_PATTERNS: ReadonlyArray<{ regex: RegExp; replacement: string }> = [
  {
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]{0,16000}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/gi,
    replacement: '[REDACTED_PRIVATE_KEY]',
  },
  {
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/gi,
    replacement: '[REDACTED_PRIVATE_KEY_HEADER]',
  },
  {
    regex: /\b(Bearer)\s+[A-Za-z0-9\-._~+/]+=*/gi,
    replacement: '$1 [REDACTED_TOKEN]',
  },
  {
    regex: /(["']?\bAuthorization["']?\s*[:=]\s*["']?\s*Splunk\s+)([^\s,;'"`<>}\]]+)/gi,
    replacement: '$1[REDACTED_SPLUNK_HEC_TOKEN]',
  },
  {
    regex: /(<sessionKey>\s*)([^<\s]+)(\s*<\/sessionKey>)/gi,
    replacement: '$1[REDACTED_SPLUNK_SESSION_KEY]$3',
  },
  {
    regex: /\b(Basic)\s+[A-Za-z0-9+/=]{8,}/gi,
    replacement: '$1 [REDACTED_CREDENTIALS]',
  },
  {
    regex: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED_JWT]',
  },
  {
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED_AWS_KEY]',
  },
  {
    regex: /\b(?:gh[pousr]_[A-Za-z0-9_]{20,80}|github_pat_[A-Za-z0-9_]{20,90})\b/g,
    replacement: '[REDACTED_GITHUB_TOKEN]',
  },
  {
    regex: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,64}\b/g,
    replacement: '[REDACTED_STRIPE_KEY]',
  },
  {
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,96}\b/g,
    replacement: '[REDACTED_API_KEY]',
  },
  {
    regex: /\bxox[baprs]-[0-9]{8,16}-[0-9A-Za-z-]{10,48}\b/g,
    replacement: '[REDACTED_SLACK_TOKEN]',
  },
  {
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replacement: '[REDACTED_GCP_KEY]',
  },
  {
    regex: /\b((?:https?|wss?|postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/)[^:\s/@'"]{1,40}:[^@\s/'"]{3,80}@/gi,
    replacement: '$1[REDACTED_CREDENTIALS]@',
  },
  {
    regex: /([?&](?:token|jwt|auth|auth_token|access_token|refresh_token|id_token|api_key|apikey|client_secret|secret|password|passwd|session|session_id|key)=)([^&\s#]+)/gi,
    replacement: '$1[REDACTED]',
  },
];

const INLINE_SECRET_ASSIGNMENT_REGEX =
  /(\b(?:password|passwd|pwd|api[_-]?key|apikey|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|secret[_-]?key)\b["']?\s*[:=]\s*["']?)([^"'\s,;}{)\]]{6,120})/gi;

const BENIGN_SCHEMA_VALUE_WORDS = new Set([
  'string',
  'number',
  'boolean',
  'object',
  'array',
  'integer',
  'undefined',
  'required',
  'optional',
  'password',
  'header',
  'cookie',
  'oauth2',
  'apikey',
  'bearer',
  'secret',
  'missing',
  'present',
  'enabled',
  'disabled',
  'unknown',
  'redacted',
]);

const DIRECT_SENSITIVE_OBJECT_KEYS = new Set([
  'password',
  'passwd',
  'pwd',
  'api_key',
  'apikey',
  'api_token',
  'apitoken',
  'client_secret',
  'private_key',
  'privatekey',
  'access_token',
  'refresh_token',
  'auth_token',
  'secret_key',
  'session_key',
  'sessionkey',
  'splunk_session_key',
  'splunk_es_token',
  'es_api_token',
  'authorization',
]);

export const PLACEHOLDER_SECRET_REGEX =
  /^(?:your[_-]|my[_-]|example|sample|test[_-]|dummy|fake|placeholder|changeme|replace[_-]?me|xxxx+|0000+|12345|abcdef|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\})/i;

export function redactSecretsInString(raw: string): string {
  let out = String(raw ?? '');
  for (const rule of SECRET_TEXT_PATTERNS) {
    out = out.replace(rule.regex, rule.replacement);
  }
  out = out.replace(
    INLINE_SECRET_ASSIGNMENT_REGEX,
    (fullMatch, prefix: string, value: string) => {
      const trimmed = value.trim();
      if (
        trimmed.startsWith('[REDACTED') ||
        BENIGN_SCHEMA_VALUE_WORDS.has(trimmed.toLowerCase()) ||
        PLACEHOLDER_SECRET_REGEX.test(trimmed)
      ) {
        return fullMatch;
      }
      return `${prefix}[REDACTED]`;
    }
  );
  return out;
}

export function redactUrlSecrets(rawUrl: string): string {
  const clean = String(rawUrl ?? '').trim();
  if (!clean) return clean;
  // Preserve annotated reference strings such as "https://example.test/ [header:csp]"
  if (/\s/.test(clean)) {
    return redactSecretsInString(clean);
  }
  try {
    const parsed = new URL(clean);
    if (parsed.username || parsed.password) {
      parsed.username = 'REDACTED';
      parsed.password = 'REDACTED';
    }
    const sensitiveParams = new Set([
      'token',
      'jwt',
      'auth',
      'auth_token',
      'access_token',
      'refresh_token',
      'id_token',
      'api_key',
      'apikey',
      'client_secret',
      'secret',
      'password',
      'passwd',
      'session',
      'session_id',
      'key',
    ]);
    for (const [k] of Array.from(parsed.searchParams.entries())) {
      if (sensitiveParams.has(k.toLowerCase())) {
        parsed.searchParams.set(k, '[REDACTED]');
      }
    }
    return redactSecretsInString(parsed.toString());
  } catch {
    return redactSecretsInString(clean);
  }
}

export function redactSecretsDeep<T>(value: T, maxDepth = 16): T {
  const seen = new WeakSet<object>();

  const walk = (node: unknown, depth: number, parentKey?: string): unknown => {
    if (node === null || node === undefined) return node;
    if (typeof node === 'string') {
      if (
        parentKey &&
        DIRECT_SENSITIVE_OBJECT_KEYS.has(parentKey.toLowerCase()) &&
        node.trim().length >= 6 &&
        !node.trim().startsWith('[REDACTED') &&
        !BENIGN_SCHEMA_VALUE_WORDS.has(node.trim().toLowerCase()) &&
        !PLACEHOLDER_SECRET_REGEX.test(node.trim())
      ) {
        return '[REDACTED]';
      }
      return /^(?:https?|wss?):\/\//i.test(node.trim())
        ? redactUrlSecrets(node)
        : redactSecretsInString(node);
    }
    if (typeof node !== 'object') return node;
    if (depth >= maxDepth) return '[TRUNCATED]';
    if (seen.has(node as object)) return '[CIRCULAR]';
    seen.add(node as object);

    if (Array.isArray(node)) {
      return node.map((item) => walk(item, depth + 1));
    }

    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) continue;
      out[key] = walk(val, depth + 1, key);
    }
    return out;
  };

  return walk(value, 0) as T;
}

export function redactSecretPreview(raw: string): string {
  const clean = String(raw ?? '').trim();
  if (!clean) return '[REDACTED]';
  if (/^-----BEGIN\s+[A-Z0-9 ]+PRIVATE KEY-----/i.test(clean)) {
    return '[REDACTED_PRIVATE_KEY]';
  }
  const prefix = clean.length > 10 ? clean.slice(0, 4) : '';
  return `${prefix}[REDACTED:${clean.length}chars]`;
}

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export interface SanitizeLimits {
  readonly maxDepth?: number;
  readonly maxNodes?: number;
  readonly maxCollectionItems?: number;
}

/**
 * Recursively clones untrusted parsed JSON/YAML data into clean prototype-safe objects
 * while rejecting `__proto__`, `constructor`, and `prototype` keys and bounding depth/size.
 */
export function sanitizeUntrustedObject(
  input: unknown,
  limits: SanitizeLimits = {}
): unknown {
  const maxDepth = limits.maxDepth ?? MAX_NESTING_DEPTH;
  const maxNodes = limits.maxNodes ?? MAX_OBJECT_NODES;
  const maxItems = limits.maxCollectionItems ?? MAX_COLLECTION_ITEMS;

  let visitedNodes = 0;

  const walk = (node: unknown, depth: number): unknown => {
    if (depth > maxDepth) {
      throw new SpecValidationError(
        'NESTING_DEPTH_EXCEEDED',
        `Input exceeds maximum safe nesting depth of ${maxDepth}.`
      );
    }

    if (node === null || node === undefined) return node;
    const t = typeof node;
    if (t === 'string' || t === 'number' || t === 'boolean') {
      return node;
    }

    visitedNodes += 1;
    if (visitedNodes > maxNodes) {
      throw new SpecValidationError(
        'COMPLEXITY_LIMIT_EXCEEDED',
        `Input exceeds maximum safe structural node limit (${maxNodes}).`
      );
    }

    if (Array.isArray(node)) {
      if (node.length > maxItems) {
        throw new SpecValidationError(
          'COMPLEXITY_LIMIT_EXCEEDED',
          `Input array exceeds maximum safe collection size (${maxItems}).`
        );
      }
      return node.map((item) => walk(item, depth + 1));
    }

    if (t === 'object') {
      const source = node as Record<string, unknown>;
      const ownKeys = Object.getOwnPropertyNames(source);
      if (ownKeys.length > maxItems) {
        throw new SpecValidationError(
          'COMPLEXITY_LIMIT_EXCEEDED',
          `Input object exceeds maximum safe property count (${maxItems}).`
        );
      }
      const clean: Record<string, unknown> = Object.create(null);
      for (const key of ownKeys) {
        if (FORBIDDEN_PROTO_KEYS.has(key)) {
          throw new SpecValidationError(
            'PROTOTYPE_POLLUTION_REJECTED',
            `Forbidden object key '${key}' rejected for prototype-pollution safety.`
          );
        }
        clean[key] = walk(source[key], depth + 1);
      }
      return clean;
    }

    // Disallow functions, symbols, bigints from untrusted input
    throw new SpecValidationError(
      'UNSUPPORTED_YAML_CONSTRUCT',
      `Unsupported value type '${t}' in untrusted specification input.`
    );
  };

  return walk(input, 0);
}

/**
 * Checks raw JSON/YAML text for explicit forbidden prototype keys before parsing
 * so JSON.parse's own `__proto__` handling cannot silently hide a pollution attempt.
 */
function hasRawProtoKeyAttempt(rawText: string): boolean {
  return /["']__proto__["']\s*:|^\s*__proto__\s*:/m.test(rawText);
}

/**
 * Checks raw YAML for dangerous custom tags (`!!js/...`, `!<tag:...>`) or excessive/chained
 * YAML anchor/alias expansion ("billion laughs" mitigation) before invoking js-yaml.
 */
function validateRawYamlSafety(rawText: string): void {
  if (/!!(?:js\/|python\/|ruby\/|perl\/|javax\.|java\.)/i.test(rawText) || /!<[^>]+>/.test(rawText)) {
    throw new SpecValidationError(
      'UNSUPPORTED_YAML_CONSTRUCT',
      'Custom executable or non-standard YAML tags (e.g. !!js/*) are prohibited.'
    );
  }
  const aliasMatches = rawText.match(/(?:^|[\s,\[{:]-?\s*)\*[A-Za-z0-9_-]+/gm);
  if (aliasMatches && aliasMatches.length > MAX_YAML_ALIASES) {
    throw new SpecValidationError(
      'COMPLEXITY_LIMIT_EXCEEDED',
      `YAML input exceeds maximum safe alias reference count (${MAX_YAML_ALIASES}).`
    );
  }

  // Detect nested/chained anchor-to-alias expansion (YAML billion-laughs bomb mitigation)
  // even when total alias count is below MAX_YAML_ALIASES (e.g., 9 levels x 4 aliases = 36).
  const definedAnchors = new Set<string>();
  const activeAnchorStack: Array<{ name: string; indent: number }> = [];
  const lines = rawText.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = rawLine.length - rawLine.trimStart().length;

    while (activeAnchorStack.length > 0 && indent <= activeAnchorStack[activeAnchorStack.length - 1].indent) {
      activeAnchorStack.pop();
    }

    const lineAnchors: string[] = [];
    const anchorRegex = /(?:^|[\s:\[{,])&([A-Za-z0-9_-]+)/g;
    let anchorMatch: RegExpExecArray | null;
    while ((anchorMatch = anchorRegex.exec(rawLine)) !== null) {
      lineAnchors.push(anchorMatch[1]);
      definedAnchors.add(anchorMatch[1]);
    }

    const lineAliases: string[] = [];
    const aliasRegex = /(?:^|[\s:\[{,-])\*([A-Za-z0-9_-]+)/g;
    let aliasMatch: RegExpExecArray | null;
    while ((aliasMatch = aliasRegex.exec(rawLine)) !== null) {
      lineAliases.push(aliasMatch[1]);
    }

    if (definedAnchors.size > 24) {
      throw new SpecValidationError(
        'COMPLEXITY_LIMIT_EXCEEDED',
        'YAML input exceeds maximum safe anchor definition count (24).'
      );
    }

    if (lineAliases.length > 0 && (lineAnchors.length > 0 || activeAnchorStack.length > 0)) {
      throw new SpecValidationError(
        'COMPLEXITY_LIMIT_EXCEEDED',
        'Nested or chained YAML anchor/alias expansion is prohibited to prevent exponential expansion.'
      );
    }

    for (const anchorName of lineAnchors) {
      activeAnchorStack.push({ name: anchorName, indent });
    }
  }
}

export interface ParsedSpecResult {
  readonly document: Record<string, unknown>;
  readonly detectedFormat: 'json' | 'yaml' | 'object';
  readonly byteLength: number;
}

/**
 * Safely parses untrusted OpenAPI/Swagger or GraphQL introspection input (JSON, YAML, or object)
 * with strict size limits, JSON_SCHEMA-only YAML parsing, and prototype-pollution rejection.
 */
export function parseUntrustedStructuredSpec(
  rawInput: string | Record<string, unknown>,
  options: { maxBytes?: number; allowYaml?: boolean } = {}
): ParsedSpecResult {
  const maxBytes = options.maxBytes ?? MAX_SPEC_INPUT_BYTES;
  const allowYaml = options.allowYaml !== false;

  if (typeof rawInput === 'string') {
    const byteLength = Buffer.byteLength(rawInput, 'utf8');
    if (byteLength === 0 || !rawInput.trim()) {
      throw new SpecValidationError('INVALID_STRUCTURE', 'Specification input is empty.');
    }
    if (byteLength > maxBytes) {
      throw new SpecValidationError(
        'INPUT_TOO_LARGE',
        `Specification input (${byteLength} bytes) exceeds maximum allowed size (${maxBytes} bytes).`
      );
    }
    if (hasRawProtoKeyAttempt(rawInput)) {
      throw new SpecValidationError(
        'PROTOTYPE_POLLUTION_REJECTED',
        "Forbidden key '__proto__' rejected in specification input."
      );
    }

    const trimmed = rawInput.trim();
    const looksLikeJson = trimmed.startsWith('{') || trimmed.startsWith('[');

    let parsed: unknown;
    let detectedFormat: 'json' | 'yaml' = 'json';

    if (looksLikeJson) {
      try {
        parsed = JSON.parse(trimmed);
        detectedFormat = 'json';
      } catch (err) {
        if (!allowYaml) {
          throw new SpecValidationError(
            'PARSE_ERROR',
            `Malformed JSON input: ${err instanceof Error ? err.message.slice(0, 120) : 'parse failed'}`
          );
        }
        // Fall through to safe YAML only if JSON failed and YAML is allowed
        validateRawYamlSafety(trimmed);
        try {
          parsed = yaml.load(trimmed, { schema: yaml.JSON_SCHEMA });
          detectedFormat = 'yaml';
        } catch (yamlErr) {
          throw new SpecValidationError(
            'PARSE_ERROR',
            `Malformed JSON/YAML specification: ${yamlErr instanceof Error ? yamlErr.message.slice(0, 120) : 'parse failed'}`
          );
        }
      }
    } else {
      if (!allowYaml) {
        throw new SpecValidationError(
          'PARSE_ERROR',
          'Expected a JSON object but received non-JSON content.'
        );
      }
      validateRawYamlSafety(trimmed);
      try {
        parsed = yaml.load(trimmed, { schema: yaml.JSON_SCHEMA });
        detectedFormat = 'yaml';
      } catch (yamlErr) {
        throw new SpecValidationError(
          'PARSE_ERROR',
          `Malformed YAML specification: ${yamlErr instanceof Error ? yamlErr.message.slice(0, 120) : 'parse failed'}`
        );
      }
    }

    const sanitized = sanitizeUntrustedObject(parsed);
    if (!isPlainRecord(sanitized)) {
      throw new SpecValidationError(
        'INVALID_STRUCTURE',
        'Parsed specification root must be a key-value object.'
      );
    }
    return { document: sanitized, detectedFormat, byteLength };
  }

  if (isPlainRecord(rawInput)) {
    let serializedSize = 0;
    try {
      serializedSize = Buffer.byteLength(JSON.stringify(rawInput), 'utf8');
    } catch {
      throw new SpecValidationError('INVALID_STRUCTURE', 'Specification object is not serializable.');
    }
    if (serializedSize > maxBytes) {
      throw new SpecValidationError(
        'INPUT_TOO_LARGE',
        `Specification object (${serializedSize} bytes) exceeds maximum allowed size (${maxBytes} bytes).`
      );
    }
    const sanitized = sanitizeUntrustedObject(rawInput);
    if (!isPlainRecord(sanitized)) {
      throw new SpecValidationError('INVALID_STRUCTURE', 'Specification root must be an object.');
    }
    return { document: sanitized, detectedFormat: 'object', byteLength: serializedSize };
  }

  throw new SpecValidationError(
    'INVALID_STRUCTURE',
    'Specification input must be a JSON/YAML string or plain object.'
  );
}

/**
 * Enforces strictly local JSON pointer `$ref` values (`#/...`) to prevent SSRF,
 * external schema downloads, and arbitrary local file access.
 */
export function validateLocalRefOnly(refValue: string): { safe: boolean; reason?: string } {
  const clean = String(refValue ?? '').trim();
  if (!clean) {
    return { safe: false, reason: 'Empty $ref value.' };
  }
  if (/^(?:https?|ftp|file|data|gopher|dict):/i.test(clean) || clean.startsWith('//')) {
    return {
      safe: false,
      reason: 'External URI $ref is blocked to prevent SSRF and remote schema fetching.',
    };
  }
  if (!clean.startsWith('#/')) {
    return {
      safe: false,
      reason: 'Non-local or relative file $ref is blocked to prevent arbitrary file resolution.',
    };
  }
  const segments = clean
    .slice(2)
    .split('/')
    .map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));
  if (segments.some((seg) => FORBIDDEN_PROTO_KEYS.has(seg) || seg === '..')) {
    return {
      safe: false,
      reason: 'Prohibited path segment inside local $ref pointer.',
    };
  }
  return { safe: true };
}

/**
 * Safely resolves a local `#/...` JSON pointer inside an already-sanitized document
 * with cycle protection and bounded indirection depth.
 */
export function resolveLocalJsonPointer(
  root: Record<string, unknown>,
  refValue: string,
  maxHops = 8
): Record<string, unknown> | null {
  let currentRef = refValue;
  const seen = new Set<string>();

  for (let hop = 0; hop < maxHops; hop++) {
    const check = validateLocalRefOnly(currentRef);
    if (!check.safe) return null;
    if (seen.has(currentRef)) return null;
    seen.add(currentRef);

    const segments = currentRef
      .slice(2)
      .split('/')
      .map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));

    let cursor: unknown = root;
    for (const seg of segments) {
      if (!isPlainRecord(cursor)) return null;
      if (FORBIDDEN_PROTO_KEYS.has(seg)) return null;
      if (!Object.prototype.hasOwnProperty.call(cursor, seg)) return null;
      cursor = cursor[seg];
    }

    if (!isPlainRecord(cursor)) return null;
    if (typeof cursor.$ref === 'string') {
      currentRef = cursor.$ref;
      continue;
    }
    return cursor;
  }

  return null;
}

/**
 * Inspects a string for high-confidence hardcoded secret patterns (excluding placeholders).
 * Returns redacted summary matches without ever returning raw credential text.
 */
export function findRedactedSecretsInText(
  text: string,
  maxMatches = 8
): Array<{ type: string; redacted: string }> {
  const rules: ReadonlyArray<{ type: string; regex: RegExp }> = [
    { type: 'PEM Private Key', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
    { type: 'AWS Access Key ID', regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g },
    { type: 'GitHub Token', regex: /\b(gh[pousr]_[A-Za-z0-9_]{20,80}|github_pat_[A-Za-z0-9_]{20,90})\b/g },
    { type: 'Stripe Secret Key', regex: /\b([sr]k_live_[A-Za-z0-9]{16,64})\b/g },
    { type: 'Slack Token', regex: /\b(xox[baprs]-[0-9]{8,16}-[0-9A-Za-z-]{10,48})\b/g },
    { type: 'Google Cloud API Key', regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g },
    {
      type: 'Database URI Credentials',
      regex: /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/@'"]{1,40}:[^@\s/'"]{3,80}@[^\s'"<>]{3,120})/gi,
    },
    {
      type: 'Hardcoded Bearer Token',
      regex: /\bBearer\s+([A-Za-z0-9\-._~+/]{20,256}=*)/gi,
    },
  ];

  const results: Array<{ type: string; redacted: string }> = [];
  const seen = new Set<string>();
  const bounded = String(text ?? '').slice(0, MAX_SPEC_INPUT_BYTES);

  for (const rule of rules) {
    rule.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.regex.exec(bounded)) !== null) {
      const candidate = match[1] || match[0];
      if (rule.type !== 'PEM Private Key' && PLACEHOLDER_SECRET_REGEX.test(candidate)) {
        continue;
      }
      const redacted =
        rule.type === 'Database URI Credentials'
          ? redactSecretsInString(candidate).slice(0, 120)
          : redactSecretPreview(candidate);
      const dedupeKey = `${rule.type}:${redacted}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      results.push({ type: rule.type, redacted });
      if (results.length >= maxMatches) return results;
    }
  }
  return results;
}
