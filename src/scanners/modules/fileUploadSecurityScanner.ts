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
const MAX_RECOMMENDED_UPLOAD_BYTES = 100 * 1024 * 1024; // 100 MB ceiling before warning

const FILEUP_STATIC_LIMITATION =
  'Evaluated strictly via passive/static analysis of OpenAPI/Swagger specifications, observed HTML/HTTP responses, and optional supplied static source/configuration evidence. Zero files, executables, web shells, or polyglots were uploaded, and no live path-traversal or unauthorized file-retrieval requests were sent. Documented MIME types, extensions, or metadata cannot prove server-side magic-byte inspection or runtime malware-scanning effectiveness.';

const DANGEROUS_MIME_TYPES = new Set([
  'text/html',
  'application/xhtml+xml',
  'image/svg+xml',
  'application/javascript',
  'text/javascript',
  'application/ecmascript',
  'application/x-php',
  'text/x-php',
  'application/x-httpd-php',
  'application/x-sh',
  'application/x-shellscript',
  'application/x-bash',
  'application/x-msdownload',
  'application/x-executable',
  'application/x-dosexec',
  'application/java-archive',
  'application/x-jsp',
  'application/x-aspx',
  'text/xml',
  'application/xml',
]);

const DANGEROUS_EXTENSIONS = new Set([
  '.php',
  '.phtml',
  '.phar',
  '.jsp',
  '.jspx',
  '.asp',
  '.aspx',
  '.ashx',
  '.exe',
  '.dll',
  '.msi',
  '.bat',
  '.cmd',
  '.ps1',
  '.sh',
  '.bash',
  '.zsh',
  '.py',
  '.rb',
  '.pl',
  '.cgi',
  '.svg',
  '.html',
  '.htm',
  '.xhtml',
  '.js',
  '.mjs',
  '.jar',
  '.war',
  '.htaccess',
]);

const FILENAME_PARAM_REGEX =
  /^(?:file_?name|filename|original_?name|upload_?name|file_?path|filepath|dest(?:ination)?|target_?path|storage_?key|object_?key|key|path|folder|dir(?:ectory)?|sub_?path)$/i;

const UPLOAD_PATH_REGEX =
  /(?:^|\/)(?:uploads?|files?|attachments?|media|avatars?|documents?|imports?|assets?|images?|blobs?|storage)(?:\/|$)/i;

const PUBLIC_RETRIEVAL_PATH_REGEX =
  /(?:^|\/)(?:uploads?|files?|attachments?|media|avatars?|documents?|public-?uploads?|user-?content)(?:\/\{[^}]+\}|\/.+)?$/i;

const UPLOAD_SIZE_DESC_REGEX =
  /\b(?:max(?:imum)?\s*(?:file\s*|upload\s*|payload\s*)?size|up\s+to|limit(?:ed)?\s+to|<=?)\s*[:=]?\s*(\d+(?:\.\d+)?)\s*(b|bytes|kb|kib|mb|mib|gb|gib)\b/i;

const MALWARE_SCAN_DESC_REGEX =
  /\b(?:malware\s*scan(?:ning|ned)?|antivirus|anti-virus|clamav|virus\s*scan|quarantine|av\s*scan|content\s*disarm|cdr|threat\s*scan)\b/i;

const CONTENT_CONSISTENCY_DESC_REGEX =
  /\b(?:magic\s*bytes?|file\s*signature|content[- ]?type\s*consistency|file[- ]?format\s*(?:verification|validation|inspection)|sniff(?:ed)?\s*header|mime\s*sniffing\s*verification|fileTypeFromBuffer|python-magic|libmagic|apache\s*tika)\b/i;

const SAFE_STORAGE_DESC_REGEX =
  /\b(?:private\s+(?:bucket|storage|s3|gcs|blob)|isolated\s+(?:domain|origin|storage)|non-executable|content-disposition:\s*attachment|signed\s+url|pre-?signed\s+url|uuid\s+filename|randomized\s+filename)\b/i;

const PUBLIC_STORAGE_DESC_REGEX =
  /\b(?:public-?read|publicly\s+(?:accessible|served|readable)|served\s+directly\s+from\s+(?:webroot|public|static)|direct\s+public\s+url|world[- ]?readable|executes?\s+uploaded|server-side\s+execution)\b/i;

interface UploadEndpointRecord {
  operation: string;
  path: string;
  method: string;
  mediaTypes: string[];
  declaredMimes: string[];
  declaredExtensions: string[];
  dangerousTypes: string[];
  hasWildcardType: boolean;
  hasMimeRestriction: boolean;
  maxSizeBytes: number | null;
  hasSizeConstraint: boolean;
  authRequired: boolean;
  authExplicitlyDisabled: boolean;
  unconstrainedFilenameParams: string[];
  hasMalwareScanIndicator: boolean;
  hasContentConsistencyIndicator: boolean;
  hasPublicStorageIndicator: boolean;
  hasSafeStorageIndicator: boolean;
}

interface HtmlUploadFormIssue {
  url: string;
  action: string;
  method: string;
  accept: string | null;
  missingAccept: boolean;
  wildcardAccept: boolean;
  dangerousAcceptTypes: string[];
  insecureHttpAction: boolean;
  missingCsrfIndicator: boolean;
}

interface RetrievalExposureRecord {
  location: string;
  reason: string;
  excerpt: string;
}

interface SourceUploadFinding {
  kind: 'permissive_type' | 'missing_size' | 'unsafe_filename' | 'public_storage' | 'missing_av_consistency';
  sourceLabel: string;
  detail: string;
  excerpt: string;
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

function parseHumanSizeToBytes(value: number, unit: string): number {
  const u = unit.toLowerCase();
  if (u === 'gb' || u === 'gib') return Math.round(value * 1024 * 1024 * 1024);
  if (u === 'mb' || u === 'mib') return Math.round(value * 1024 * 1024);
  if (u === 'kb' || u === 'kib') return Math.round(value * 1024);
  return Math.round(value);
}

function parseSizeValue(raw: unknown): number | null {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    return Math.round(raw);
  }
  if (typeof raw === 'string') {
    const m = /^(\d+(?:\.\d+)?)\s*(b|bytes|kb|kib|mb|mib|gb|gib)?$/i.exec(raw.trim());
    if (m) {
      return parseHumanSizeToBytes(Number(m[1]), m[2] || 'b');
    }
  }
  return null;
}

function classifyDeclaredMimeOrExt(
  tokens: readonly string[]
): { mimes: string[]; extensions: string[]; dangerous: string[]; hasWildcard: boolean } {
  const mimes: string[] = [];
  const extensions: string[] = [];
  const dangerous = new Set<string>();
  let hasWildcard = false;

  for (const rawToken of tokens) {
    const token = rawToken.trim().toLowerCase();
    if (!token) continue;
    if (token === '*/*' || token === '*' || token === 'application/*' || token === 'text/*') {
      hasWildcard = true;
      mimes.push(token);
      continue;
    }
    if (token.startsWith('.')) {
      extensions.push(token);
      if (DANGEROUS_EXTENSIONS.has(token)) dangerous.add(token);
      continue;
    }
    if (token.includes('/')) {
      const baseMime = token.split(';')[0].trim();
      mimes.push(baseMime);
      if (baseMime === '*/*' || baseMime.endsWith('/*')) {
        if (baseMime === '*/*' || baseMime === 'application/*' || baseMime === 'text/*') {
          hasWildcard = true;
        }
      }
      if (DANGEROUS_MIME_TYPES.has(baseMime)) {
        dangerous.add(baseMime);
      }
      continue;
    }
    // Bare extension like "php", "svg", "exe", "pdf"
    const asExt = `.${token.replace(/^\.+/, '')}`;
    extensions.push(asExt);
    if (DANGEROUS_EXTENSIONS.has(asExt)) dangerous.add(asExt);
  }

  return {
    mimes: Array.from(new Set(mimes)),
    extensions: Array.from(new Set(extensions)),
    dangerous: Array.from(dangerous),
    hasWildcard,
  };
}

function hasStrictFilenameConstraint(schema: Record<string, unknown> | null): boolean {
  if (!schema) return false;
  if (Array.isArray(schema.enum) && schema.enum.length > 0) return true;
  if (typeof schema.format === 'string' && /^(?:uuid|guid|ulid)$/i.test(schema.format.trim())) {
    return true;
  }
  if (typeof schema.pattern === 'string') {
    const p = schema.pattern.trim();
    // Anchored pattern that does not allow slashes or dot-dot traversal
    if (p.startsWith('^') && p.endsWith('$') && !/\.\*|\.\+|[\\/]/.test(p)) {
      return true;
    }
  }
  return false;
}

function stripCodeComments(code: string): string {
  return code
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/(^|[^:\\])\/\/[^\r\n]*/g, '$1 ')
    .replace(/^\s*#[^\r\n]*/gm, ' ');
}

function extractSafeExcerpt(text: string, index: number, matchLen: number): string {
  const start = Math.max(0, index - 40);
  const end = Math.min(text.length, index + matchLen + 80);
  const raw = text.slice(start, end).replace(/\s+/g, ' ').trim();
  return redactSecretsInString(raw).slice(0, 180);
}

function parseHtmlUploadForms(
  html: string,
  pageUrl: string
): HtmlUploadFormIssue[] {
  const issues: HtmlUploadFormIssue[] = [];
  const formRegex = /<form\b([^>]*)>([\s\S]{0,16000}?)<\/form>/gi;
  let match: RegExpExecArray | null;

  while ((match = formRegex.exec(html)) !== null) {
    const attrs = match[1] || '';
    const inner = match[2] || '';
    const isMultipart = /enctype\s*=\s*['"]?multipart\/form-data['"]?/i.test(attrs);
    const fileInputMatches = Array.from(
      inner.matchAll(/<input\b[^>]*type\s*=\s*['"]?file['"]?[^>]*>/gi)
    );
    if (!isMultipart && fileInputMatches.length === 0) continue;

    const actionMatch = /\baction\s*=\s*['"]([^'"]*)['"]/i.exec(attrs);
    const methodMatch = /\bmethod\s*=\s*['"]?([a-z]+)['"]?/i.exec(attrs);
    const rawAction = actionMatch ? actionMatch[1].trim() : pageUrl;
    let resolvedAction = pageUrl;
    try {
      resolvedAction = new URL(rawAction || pageUrl, pageUrl).toString();
    } catch {
      resolvedAction = pageUrl;
    }
    const method = (methodMatch ? methodMatch[1] : 'POST').toUpperCase();

    const acceptTokens: string[] = [];
    let anyMissingAccept = fileInputMatches.length === 0;
    for (const inputTag of fileInputMatches) {
      const acceptAttr = /\baccept\s*=\s*['"]([^'"]*)['"]/i.exec(inputTag[0]);
      if (!acceptAttr || !acceptAttr[1].trim()) {
        anyMissingAccept = true;
      } else {
        for (const t of acceptAttr[1].split(',')) {
          if (t.trim()) acceptTokens.push(t.trim());
        }
      }
    }

    const classified = classifyDeclaredMimeOrExt(acceptTokens);
    const hasCsrfIndicator =
      /\bname\s*=\s*['"][^'"]*(?:csrf|xsrf|_token|authenticity_token|__requestverificationtoken)[^'"]*['"]/i.test(
        inner
      );
    const insecureHttpAction = resolvedAction.toLowerCase().startsWith('http://');

    issues.push({
      url: redactUrlSecrets(pageUrl),
      action: redactUrlSecrets(resolvedAction),
      method,
      accept: acceptTokens.length > 0 ? acceptTokens.join(', ') : null,
      missingAccept: anyMissingAccept,
      wildcardAccept: classified.hasWildcard,
      dangerousAcceptTypes: classified.dangerous,
      insecureHttpAction,
      missingCsrfIndicator: method === 'POST' && !hasCsrfIndicator,
    });
    if (issues.length >= 10) break;
  }

  return issues;
}

function inspectOpenApiUploads(
  doc: Record<string, unknown>,
  blockedRefs: Set<string>
): {
  uploadEndpoints: UploadEndpointRecord[];
  retrievalExposures: RetrievalExposureRecord[];
  operationsCount: number;
} {
  const uploadEndpoints: UploadEndpointRecord[] = [];
  const retrievalExposures: RetrievalExposureRecord[] = [];
  let operationsCount = 0;

  const rootHasSecurity =
    Array.isArray(doc.security) &&
    doc.security.some((item) => isPlainRecord(item) && Object.keys(item).length > 0);
  const rootConsumes = Array.isArray(doc.consumes)
    ? doc.consumes.map((c) => String(c).toLowerCase())
    : [];

  const pathsObj = isPlainRecord(doc.paths) ? doc.paths : {};
  for (const [pathKey, rawPathItem] of Object.entries(pathsObj)) {
    if (!isPlainRecord(rawPathItem)) continue;
    const pathParams = Array.isArray(rawPathItem.parameters) ? rawPathItem.parameters : [];

    for (const method of HTTP_METHODS) {
      const rawOp = rawPathItem[method];
      if (!isPlainRecord(rawOp)) continue;
      operationsCount += 1;
      const opLabel = `${method.toUpperCase()} ${pathKey}`;
      const opSummary = typeof rawOp.summary === 'string' ? rawOp.summary : '';
      const opDesc = typeof rawOp.description === 'string' ? rawOp.description : '';
      const combinedOpText = `${opSummary} ${opDesc}`;

      // Check GET retrieval endpoints for uploaded/user files with public/inline exposure
      if (method === 'get' && PUBLIC_RETRIEVAL_PATH_REGEX.test(pathKey)) {
        const opSec = rawOp.security;
        const explicitUnauth = Array.isArray(opSec) && opSec.length === 0;
        const noAuth = opSec === undefined ? !rootHasSecurity : explicitUnauth;

        let hasSafeDisposition = false;
        let hasNosniff = false;
        let servesInlineHtmlOrSvg = false;
        if (isPlainRecord(rawOp.responses)) {
          for (const [code, rawResp] of Object.entries(rawOp.responses)) {
            if (!code.startsWith('2')) continue;
            const resp = resolveSchema(doc, rawResp, blockedRefs);
            if (!resp) continue;
            if (isPlainRecord(resp.headers)) {
              const hdrKeys = Object.keys(resp.headers).map((k) => k.toLowerCase());
              if (hdrKeys.includes('content-disposition')) hasSafeDisposition = true;
              if (hdrKeys.includes('x-content-type-options')) hasNosniff = true;
            }
            if (isPlainRecord(resp.content)) {
              for (const mt of Object.keys(resp.content)) {
                const lowerMt = mt.toLowerCase();
                if (
                  lowerMt.includes('text/html') ||
                  lowerMt.includes('image/svg+xml') ||
                  lowerMt.includes('*/*')
                ) {
                  servesInlineHtmlOrSvg = true;
                }
              }
            }
          }
        }

        if (
          (noAuth && !SAFE_STORAGE_DESC_REGEX.test(combinedOpText)) ||
          servesInlineHtmlOrSvg ||
          PUBLIC_STORAGE_DESC_REGEX.test(combinedOpText)
        ) {
          const reasons: string[] = [];
          if (noAuth) reasons.push('unauthenticated public download');
          if (!hasSafeDisposition) reasons.push('no Content-Disposition header modeled');
          if (!hasNosniff) reasons.push('no X-Content-Type-Options header modeled');
          if (servesInlineHtmlOrSvg) reasons.push('serves active/HTML/SVG/wildcard content');
          retrievalExposures.push({
            location: opLabel,
            reason: `Uploaded-file retrieval endpoint exhibits storage/retrieval exposure (${reasons.join(', ')}).`,
            excerpt: redactSecretsInString(`${opLabel}: ${reasons.join('; ')}`).slice(0, 180),
          });
        }
        continue;
      }

      // Detect upload operations (OpenAPI 3.x requestBody OR Swagger 2.0 consumes/formData type:file)
      const mediaTypes: string[] = [];
      const rawMimeTokens: string[] = [];
      const binarySchemas: Record<string, unknown>[] = [];
      const filenameParams: Array<{ name: string; schema: Record<string, unknown> | null }> = [];
      let hasFileSchema = false;

      const reqBody = resolveSchema(doc, rawOp.requestBody, blockedRefs);
      if (reqBody && isPlainRecord(reqBody.content)) {
        for (const [mt, mediaVal] of Object.entries(reqBody.content)) {
          const lowerMt = mt.toLowerCase();
          if (!isPlainRecord(mediaVal)) continue;
          const schema = resolveSchema(doc, mediaVal.schema, blockedRefs);

          const isUploadMt =
            lowerMt.includes('multipart/form-data') ||
            lowerMt.includes('application/octet-stream') ||
            lowerMt === '*/*' ||
            (UPLOAD_PATH_REGEX.test(pathKey) &&
              schema !== null &&
              (schema.format === 'binary' || schema.format === 'byte'));

          if (isUploadMt) {
            mediaTypes.push(lowerMt);
            hasFileSchema = true;
          }

          // Inspect encoding.<prop>.contentType for allowed MIME types
          if (isPlainRecord(mediaVal.encoding)) {
            for (const encVal of Object.values(mediaVal.encoding)) {
              if (isPlainRecord(encVal) && typeof encVal.contentType === 'string') {
                for (const part of encVal.contentType.split(',')) {
                  if (part.trim()) rawMimeTokens.push(part.trim());
                }
              }
            }
          }

          if (schema) {
            if (schema.format === 'binary' || schema.format === 'byte') {
              hasFileSchema = true;
              binarySchemas.push(schema);
            }
            if (isPlainRecord(schema.properties)) {
              for (const [propName, rawProp] of Object.entries(schema.properties)) {
                const propSchema = resolveSchema(doc, rawProp, blockedRefs);
                if (!propSchema) continue;
                const fmt =
                  typeof propSchema.format === 'string' ? propSchema.format.toLowerCase() : '';
                const itemsSchema = resolveSchema(doc, propSchema.items, blockedRefs);
                const itemsFmt =
                  itemsSchema && typeof itemsSchema.format === 'string'
                    ? itemsSchema.format.toLowerCase()
                    : '';
                if (fmt === 'binary' || fmt === 'byte' || itemsFmt === 'binary' || itemsFmt === 'byte') {
                  hasFileSchema = true;
                  binarySchemas.push(propSchema);
                  if (itemsSchema) binarySchemas.push(itemsSchema);
                }
                if (typeof propSchema.contentMediaType === 'string') {
                  rawMimeTokens.push(propSchema.contentMediaType);
                }
                if (FILENAME_PARAM_REGEX.test(propName)) {
                  filenameParams.push({ name: propName, schema: propSchema });
                }
              }
            }
          }
        }
      }

      // Swagger 2.0 consumes & parameters
      const opConsumes = Array.isArray(rawOp.consumes)
        ? rawOp.consumes.map((c) => String(c).toLowerCase())
        : rootConsumes;
      const mergedParams = [
        ...pathParams,
        ...(Array.isArray(rawOp.parameters) ? rawOp.parameters : []),
      ];

      for (const rawParam of mergedParams) {
        const param = resolveSchema(doc, rawParam, blockedRefs);
        if (!param) continue;
        const pName = typeof param.name === 'string' ? param.name.trim() : '';
        const pType = typeof param.type === 'string' ? param.type.toLowerCase() : '';
        const pIn = typeof param.in === 'string' ? param.in.toLowerCase() : '';
        if (pType === 'file') {
          hasFileSchema = true;
          if (!mediaTypes.includes('multipart/form-data')) {
            mediaTypes.push('multipart/form-data');
          }
          binarySchemas.push(param);
        }
        if (pName && FILENAME_PARAM_REGEX.test(pName) && pIn !== 'body') {
          const pSchema =
            resolveSchema(doc, param.schema, blockedRefs) ??
            (typeof param.type === 'string' ? param : null);
          filenameParams.push({ name: pName, schema: pSchema });
        }
      }

      if (
        !hasFileSchema &&
        opConsumes.some((c) => c.includes('multipart/form-data')) &&
        (method === 'post' || method === 'put' || method === 'patch')
      ) {
        hasFileSchema = true;
        mediaTypes.push('multipart/form-data');
      }

      if (!hasFileSchema) continue;

      // Collect vendor extensions (x-allowed-mime-types, x-allowed-extensions, x-max-file-size, x-malware-scan)
      const extSources: Record<string, unknown>[] = [rawOp, ...binarySchemas];
      let maxSizeBytes: number | null = null;
      let hasMalwareScan = MALWARE_SCAN_DESC_REGEX.test(combinedOpText);
      let hasContentConsistency = CONTENT_CONSISTENCY_DESC_REGEX.test(combinedOpText);
      let hasPublicStorage = PUBLIC_STORAGE_DESC_REGEX.test(combinedOpText);
      let hasSafeStorage = SAFE_STORAGE_DESC_REGEX.test(combinedOpText);

      for (const src of extSources) {
        const allowedMimeExt =
          src['x-allowed-mime-types'] ??
          src['x-accepted-mime-types'] ??
          src['x-allowed-content-types'];
        if (Array.isArray(allowedMimeExt)) {
          for (const item of allowedMimeExt) rawMimeTokens.push(String(item));
        } else if (typeof allowedMimeExt === 'string') {
          for (const part of allowedMimeExt.split(',')) rawMimeTokens.push(part);
        }

        const allowedExt = src['x-allowed-extensions'] ?? src['x-accepted-extensions'];
        if (Array.isArray(allowedExt)) {
          for (const item of allowedExt) rawMimeTokens.push(String(item));
        } else if (typeof allowedExt === 'string') {
          for (const part of allowedExt.split(',')) rawMimeTokens.push(part);
        }

        const sizeCandidate =
          src['x-max-file-size'] ??
          src['x-max-upload-size'] ??
          src['x-max-size'] ??
          src.maxLength;
        const parsedSz = parseSizeValue(sizeCandidate);
        if (parsedSz !== null) {
          maxSizeBytes = maxSizeBytes === null ? parsedSz : Math.min(maxSizeBytes, parsedSz);
        }

        const avVal = src['x-malware-scan'] ?? src['x-antivirus'] ?? src['x-quarantine'];
        if (avVal === true || (typeof avVal === 'string' && avVal.trim().length > 0 && avVal.toLowerCase() !== 'false' && avVal.toLowerCase() !== 'none')) {
          hasMalwareScan = true;
        }
        const consistencyVal =
          src['x-content-inspection'] ??
          src['x-magic-bytes-validation'] ??
          src['x-content-type-verification'];
        if (consistencyVal === true || (typeof consistencyVal === 'string' && consistencyVal.toLowerCase() !== 'false')) {
          hasContentConsistency = true;
        }
        const storageVal = src['x-storage-visibility'] ?? src['x-storage-acl'];
        if (typeof storageVal === 'string') {
          if (/public/i.test(storageVal)) hasPublicStorage = true;
          if (/private|isolated/i.test(storageVal)) hasSafeStorage = true;
        }
        if (typeof src.description === 'string') {
          const d = src.description;
          if (MALWARE_SCAN_DESC_REGEX.test(d)) hasMalwareScan = true;
          if (CONTENT_CONSISTENCY_DESC_REGEX.test(d)) hasContentConsistency = true;
          if (PUBLIC_STORAGE_DESC_REGEX.test(d)) hasPublicStorage = true;
          if (SAFE_STORAGE_DESC_REGEX.test(d)) hasSafeStorage = true;
          const szDesc = UPLOAD_SIZE_DESC_REGEX.exec(d);
          if (szDesc) {
            const bytes = parseHumanSizeToBytes(Number(szDesc[1]), szDesc[2]);
            maxSizeBytes = maxSizeBytes === null ? bytes : Math.min(maxSizeBytes, bytes);
          }
        }
      }

      if (maxSizeBytes === null) {
        const descSize = UPLOAD_SIZE_DESC_REGEX.exec(combinedOpText);
        if (descSize) {
          maxSizeBytes = parseHumanSizeToBytes(Number(descSize[1]), descSize[2]);
        }
      }

      const classified = classifyDeclaredMimeOrExt(rawMimeTokens);
      const hasOctetStreamOnly =
        mediaTypes.includes('application/octet-stream') &&
        classified.mimes.length === 0 &&
        classified.extensions.length === 0;
      const hasMimeRestriction =
        (classified.mimes.length > 0 || classified.extensions.length > 0) &&
        !classified.hasWildcard &&
        !hasOctetStreamOnly;

      // Auth evaluation
      const opSecurity = rawOp.security;
      const authExplicitlyDisabled = Array.isArray(opSecurity) && opSecurity.length === 0;
      const opHasAuth =
        Array.isArray(opSecurity) &&
        opSecurity.some((item) => isPlainRecord(item) && Object.keys(item).length > 0);
      const authRequired = opSecurity !== undefined ? opHasAuth : rootHasSecurity;

      const unconstrainedFilenameParams = filenameParams
        .filter((fp) => !hasStrictFilenameConstraint(fp.schema))
        .map((fp) => fp.name);

      uploadEndpoints.push({
        operation: opLabel,
        path: pathKey,
        method: method.toUpperCase(),
        mediaTypes: Array.from(new Set(mediaTypes)),
        declaredMimes: classified.mimes,
        declaredExtensions: classified.extensions,
        dangerousTypes: classified.dangerous,
        hasWildcardType: classified.hasWildcard || mediaTypes.includes('*/*'),
        hasMimeRestriction,
        maxSizeBytes,
        hasSizeConstraint: maxSizeBytes !== null,
        authRequired,
        authExplicitlyDisabled,
        unconstrainedFilenameParams,
        hasMalwareScanIndicator: hasMalwareScan,
        hasContentConsistencyIndicator: hasContentConsistency,
        hasPublicStorageIndicator: hasPublicStorage,
        hasSafeStorageIndicator: hasSafeStorage,
      });
    }
  }

  return { uploadEndpoints, retrievalExposures, operationsCount };
}

function inspectSourceUploadConfig(
  rawSource: string,
  sourceLabel: string
): { hasUploadCode: boolean; findings: SourceUploadFinding[] } {
  const cleaned = stripCodeComments(rawSource);
  const findings: SourceUploadFinding[] = [];

  const uploadContextRegex =
    /\b(?:multer|formidable|busboy|express-fileupload|multipart\/form-data|req\.file|req\.files|upload\.single|upload\.array|upload\.fields|MultipartFile|IFormFile|FileStorage|UploadFile|client_max_body_size|MAX_CONTENT_LENGTH)\b/i;
  if (!uploadContextRegex.test(cleaned)) {
    return { hasUploadCode: false, findings };
  }

  // 1. Permissive or dangerous MIME/extension acceptance
  const dangerousSourceType =
    /['"](?:text\/html|image\/svg\+xml|application\/x-php|application\/javascript|application\/x-sh|\*\/\*|\.php|\.jsp|\.exe|\.sh|\.svg|\.html)['"]/i.exec(
      cleaned
    );
  if (dangerousSourceType) {
    findings.push({
      kind: 'permissive_type',
      sourceLabel,
      detail: `Upload handler configuration references permissive or executable MIME/extension (${dangerousSourceType[0]}).`,
      excerpt: extractSafeExcerpt(cleaned, dangerousSourceType.index, dangerousSourceType[0].length),
    });
  } else if (
    /\bmulter\s*\(\s*\{?/.test(cleaned) &&
    !/\bfileFilter\b/i.test(cleaned)
  ) {
    const m = /\bmulter\s*\(/.exec(cleaned)!;
    findings.push({
      kind: 'permissive_type',
      sourceLabel,
      detail: 'Multer upload middleware configured without a fileFilter MIME/extension allowlist.',
      excerpt: extractSafeExcerpt(cleaned, m.index, m[0].length),
    });
  }

  // 2. Missing or excessive upload size limits
  const hasSizeLimit =
    /\b(?:fileSize|maxFileSize|max_file_size|MAX_CONTENT_LENGTH|client_max_body_size|maxBodyLength)\s*[:=]/i.test(
      cleaned
    );
  if (!hasSizeLimit) {
    const m = uploadContextRegex.exec(cleaned)!;
    findings.push({
      kind: 'missing_size',
      sourceLabel,
      detail: 'Upload middleware/handler lacks an explicit maximum file size constraint (e.g., limits.fileSize).',
      excerpt: extractSafeExcerpt(cleaned, m.index, m[0].length),
    });
  }

  // 3. Unsafe original filename / path joining
  const unsafeFilename =
    /\b(?:path\.(?:join|resolve)|fs\.writeFile(?:Sync)?|createWriteStream)\s*\([^)\r\n]{0,160}\b(?:originalname|originalFilename|file\.name|filename)\b/i.exec(
      cleaned
    );
  if (unsafeFilename && !/\bpath\.basename\s*\(|\buuid|\brandomUUID\b/i.test(cleaned)) {
    findings.push({
      kind: 'unsafe_filename',
      sourceLabel,
      detail: 'Client-supplied original filename used in filesystem path construction without path.basename() or randomized UUID renaming.',
      excerpt: extractSafeExcerpt(cleaned, unsafeFilename.index, unsafeFilename[0].length),
    });
  }

  // 4. Public / webroot storage exposure
  const publicStorage =
    /(?:\bacl\s*:\s*['"]public-read['"]|\bpublic\s*:\s*true\b|\bdest\s*:\s*['"](?:\.\/)?(?:public|static|www|webroot)\/uploads?['"]|\bexpress\.static\s*\([^)]*uploads?)/i.exec(
      cleaned
    );
  if (publicStorage) {
    findings.push({
      kind: 'public_storage',
      sourceLabel,
      detail: 'Uploaded files are configured for public-read ACL or served directly from webroot/static directory.',
      excerpt: extractSafeExcerpt(cleaned, publicStorage.index, publicStorage[0].length),
    });
  }

  // 5. Missing malware scan / magic-byte content consistency validation
  const hasAvOrMagic =
    MALWARE_SCAN_DESC_REGEX.test(cleaned) || CONTENT_CONSISTENCY_DESC_REGEX.test(cleaned);
  if (!hasAvOrMagic) {
    const m = uploadContextRegex.exec(cleaned)!;
    findings.push({
      kind: 'missing_av_consistency',
      sourceLabel,
      detail: 'No magic-byte file-format verification or malware scanning/quarantine hook observed in supplied upload handler source.',
      excerpt: extractSafeExcerpt(cleaned, m.index, m[0].length),
    });
  }

  return { hasUploadCode: true, findings };
}

export const fileUploadSecurityScanner: ScannerPlugin = {
  id: 'file_upload_security',
  name: 'File Upload Security',
  category: 'File Upload Security',
  version: '1.0.0',
  description:
    'Passively audits OpenAPI/Swagger specifications, HTML multipart forms, observed file-retrieval headers, and optional upload handler source/configuration for permissive MIME/extension policies, missing size limits, filename/path validation gaps, storage exposure, unauthenticated upload endpoints, and malware/magic-byte verification posture. Zero files are ever uploaded.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  completeness: 'verified',
  configurationSchema: {
    inspectOpenApiSpecs: {
      type: 'boolean',
      label: 'Analyze OpenAPI/Swagger Upload Endpoints',
      description:
        'Inspect attached or discovered OpenAPI/Swagger specs for multipart/form-data and binary upload endpoints, MIME/size/filename constraints, auth, and storage exposure.',
      default: true,
    },
    inspectHtmlForms: {
      type: 'boolean',
      label: 'Inspect Observed HTML File Upload Forms',
      description:
        'Audit observed HTML <input type="file"> and multipart/form-data forms for accept attribute restrictions, HTTPS transport, and CSRF token indicators.',
      default: true,
    },
    inspectSourceEvidence: {
      type: 'boolean',
      label: 'Inspect Supplied Upload Handler Source/Config',
      description:
        'Inspect explicitly supplied static source evidence for upload middleware limits, MIME filters, safe filename handling, storage ACLs, and magic-byte/malware scanning.',
      default: true,
    },
    maxSpecBytes: {
      type: 'number',
      label: 'Max Specification / Source Input Size (Bytes)',
      description: 'Maximum untrusted specification or source payload size accepted for bounded static analysis.',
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
    const inspectHtmlForms = settings.inspectHtmlForms !== false;
    const inspectSourceEvidence = settings.inspectSourceEvidence !== false;
    const maxSpecBytes =
      typeof settings.maxSpecBytes === 'number' && Number.isFinite(settings.maxSpecBytes)
        ? Math.max(4096, Math.min(MAX_SPEC_INPUT_BYTES, Math.floor(settings.maxSpecBytes)))
        : MAX_SPEC_INPUT_BYTES;

    const findings: ScannerFindingDraft[] = [];
    const discoveredEndpoints: DiscoveredEndpoint[] = [];
    const primaryUrl = redactUrlSecrets(context.target.url);

    // Aggregate read-only HTTP responses
    const allResponses: ValidatedHttpResponse[] = [];
    const seenKeys = new Set<string>();
    const addResponse = (resp?: ValidatedHttpResponse | null) => {
      if (!resp) return;
      const key = `${resp.url}#${resp.statusCode}#${(resp.body || '').length}`;
      if (seenKeys.has(key)) return;
      seenKeys.add(key);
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

    // 1. Inspect Observed HTML Upload Forms & File-Retrieval Responses
    const htmlUploadForms: HtmlUploadFormIssue[] = [];
    const retrievalExposures: RetrievalExposureRecord[] = [];

    for (const resp of allResponses) {
      if (context.signal.aborted) break;
      const body = (resp.body || '').slice(0, MAX_RESPONSE_INSPECT_CHARS);
      const safeUrl = redactUrlSecrets(resp.url || context.target.url);
      const ct = (resp.contentType || '').toLowerCase();

      if (inspectHtmlForms && (ct.includes('html') || /<form\b/i.test(body))) {
        htmlUploadForms.push(...parseHtmlUploadForms(body, resp.url || context.target.url));
      }

      // Check observed file-retrieval responses on /uploads, /files, /attachments paths
      try {
        const parsedUrl = new URL(resp.url || context.target.url);
        if (PUBLIC_RETRIEVAL_PATH_REGEX.test(parsedUrl.pathname) && resp.statusCode === 200) {
          const headers = resp.headers || {};
          const disp = (headers['content-disposition'] || '').toLowerCase();
          const nosniff = (headers['x-content-type-options'] || '').toLowerCase();
          const isActiveCt =
            ct.includes('text/html') || ct.includes('image/svg+xml') || ct.includes('javascript');
          if (isActiveCt || (!disp.includes('attachment') && nosniff !== 'nosniff')) {
            const reasons: string[] = [];
            if (isActiveCt) reasons.push(`served with executable/active Content-Type '${ct}'`);
            if (!disp.includes('attachment')) reasons.push('missing Content-Disposition: attachment');
            if (nosniff !== 'nosniff') reasons.push('missing X-Content-Type-Options: nosniff');
            retrievalExposures.push({
              location: safeUrl,
              reason: `Observed upload-storage retrieval response ${reasons.join(', ')}.`,
              excerpt: redactSecretsInString(`${safeUrl}: ${reasons.join('; ')}`).slice(0, 180),
            });
          }
        }
      } catch {
        // Ignore invalid URL
      }
    }

    // Also include crawl form snapshots when present
    if (inspectHtmlForms && context.crawl?.forms) {
      for (const form of context.crawl.forms) {
        if (!form.hasFileUpload) continue;
        const alreadyParsed = htmlUploadForms.some(
          (f) => f.url === redactUrlSecrets(form.pageUrl) && f.action === redactUrlSecrets(form.action)
        );
        if (alreadyParsed) continue;
        htmlUploadForms.push({
          url: redactUrlSecrets(form.pageUrl),
          action: redactUrlSecrets(form.action),
          method: (form.method || 'POST').toUpperCase(),
          accept: null,
          missingAccept: true,
          wildcardAccept: false,
          dangerousAcceptTypes: [],
          insecureHttpAction: form.action.toLowerCase().startsWith('http://'),
          missingCsrfIndicator: form.method.toUpperCase() === 'POST' && !form.hasCsrfIndicator,
        });
      }
    }

    // 2. Inspect OpenAPI / Swagger Specifications
    const specCandidates: Array<{ url: string; raw: string | Record<string, unknown> }> = [];
    if (inspectOpenApiSpecs) {
      if (context.apiSpecification) {
        const raw = context.apiSpecification.rawContent ?? context.apiSpecification.parsedDocument;
        if (raw !== undefined) {
          specCandidates.push({
            url: redactUrlSecrets(context.apiSpecification.url || context.target.url),
            raw,
          });
        }
      }
      if (context.apiDiscovery?.discoveredSpecs) {
        for (const disc of context.apiDiscovery.discoveredSpecs) {
          specCandidates.push({ url: redactUrlSecrets(disc.url), raw: disc.body });
        }
      }
    }

    let validSpecsAnalyzed = 0;
    const uploadEndpoints: UploadEndpointRecord[] = [];
    const specValidationErrors: Array<{ url: string; code: string; message: string }> = [];
    const blockedRefs = new Set<string>();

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

        const { uploadEndpoints: foundUploads, retrievalExposures: foundRetrievals } =
          inspectOpenApiUploads(parsed.document, blockedRefs);
        uploadEndpoints.push(...foundUploads);
        retrievalExposures.push(...foundRetrievals);

        for (const ep of foundUploads.slice(0, 15)) {
          try {
            const epUrl = new URL(
              ep.path.replace(/\{[^}]+\}/g, 'sample'),
              context.target.url
            ).toString();
            discoveredEndpoints.push({ url: epUrl, method: ep.method, source: 'script' });
          } catch {
            // Ignore invalid template
          }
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
            message: 'Unable to safely parse API specification for file upload security analysis.',
          });
        }
      }
    }

    // 3. Inspect Supplied Static Source / Config Evidence
    let sourceHasUploadCode = false;
    const sourceFindings: SourceUploadFinding[] = [];
    if (inspectSourceEvidence && context.clientSourceEvidence) {
      const rawContent = String(context.clientSourceEvidence.content ?? '');
      if (rawContent.trim().length > 0) {
        const bounded = rawContent.slice(0, maxSpecBytes);
        const label = context.clientSourceEvidence.filename
          ? `source:${context.clientSourceEvidence.filename.replace(/[^A-Za-z0-9._/-]/g, '').slice(0, 80)}`
          : `source:${context.clientSourceEvidence.source || 'uploaded'}`;
        const srcRes = inspectSourceUploadConfig(bounded, label);
        sourceHasUploadCode = srcRes.hasUploadCode;
        sourceFindings.push(...srcRes.findings);
      }
    }

    // 4. Emit Stable Findings (FILEUP-001..FILEUP-008, each literal appearing EXACTLY ONCE)

    // FILEUP-001: Overly permissive, missing, or dangerous accepted MIME type / extension constraints
    const permissiveSpecOps = uploadEndpoints.filter(
      (ep) => ep.dangerousTypes.length > 0 || ep.hasWildcardType || !ep.hasMimeRestriction
    );
    const permissiveForms = htmlUploadForms.filter(
      (f) => f.missingAccept || f.wildcardAccept || f.dangerousAcceptTypes.length > 0
    );
    const permissiveSource = sourceFindings.filter((f) => f.kind === 'permissive_type');

    if (
      permissiveSpecOps.length > 0 ||
      permissiveForms.length > 0 ||
      permissiveSource.length > 0
    ) {
      const dangerousTypesFound = Array.from(
        new Set([
          ...permissiveSpecOps.flatMap((ep) => ep.dangerousTypes),
          ...permissiveForms.flatMap((f) => f.dangerousAcceptTypes),
        ])
      );
      const hasDangerous =
        dangerousTypesFound.length > 0 ||
        permissiveSource.some((s) => /executable|php|svg|html|javascript/i.test(s.detail));
      const refs = [
        ...permissiveSpecOps.slice(0, 6).map((ep) => `${ep.operation} [${ep.mediaTypes.join(', ')}]`),
        ...permissiveForms.slice(0, 4).map((f) => `HTML form ${f.action} (accept=${f.accept ?? 'missing'})`),
        ...permissiveSource.slice(0, 4).map((s) => `${s.sourceLabel}`),
      ];
      findings.push({
        id: 'FILEUP-001',
        title: hasDangerous
          ? 'File Upload Configuration Permits Dangerous or Executable File Types'
          : 'Missing or Overly Permissive Accepted MIME Type & Extension Constraints',
        category: 'File Upload Security',
        severity: hasDangerous ? 'High' : 'Medium',
        status: 'Potential Risk',
        confidence: hasDangerous ? 'High' : 'Medium',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: hasDangerous
          ? `Detected file upload definitions accepting active or executable MIME types/extensions (${dangerousTypesFound.join(', ') || 'executable pattern in config'}), elevating stored XSS and server-side execution exposure.`
          : `Identified ${permissiveSpecOps.length + permissiveForms.length + permissiveSource.length} file upload endpoint(s), form(s), or handler config(s) without an explicit non-wildcard MIME type and extension allowlist.`,
        evidence: {
          dangerous_types_detected: dangerousTypesFound,
          openapi_endpoints: permissiveSpecOps.slice(0, 10).map((ep) => ({
            operation: ep.operation,
            media_types: ep.mediaTypes,
            declared_mimes: ep.declaredMimes,
            declared_extensions: ep.declaredExtensions,
            has_wildcard: ep.hasWildcardType,
            dangerous_types: ep.dangerousTypes,
          })),
          html_forms: permissiveForms.slice(0, 6),
          source_findings: permissiveSource.slice(0, 6),
        },
        evidence_references: refs.slice(0, 8),
        redacted_evidence_excerpt: refs.slice(0, 4).join('; ').slice(0, 180),
        limitations: FILEUP_STATIC_LIMITATION,
        business_impact:
          'Permitting unrestricted or executable/active uploads (HTML, SVG, scripts, server-side code) can lead to stored XSS, web-shell deployment, or downstream parser compromise.',
        remediation:
          'Enforce a strict server-side allowlist of required extensions and MIME types (excluding HTML/SVG/scripts/executables), validate file magic bytes against declared Content-Type, and mirror constraints in OpenAPI schemas and HTML accept attributes.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/434.html',
        ],
        cvss_score: hasDangerous ? 7.6 : 5.3,
        cwe_ids: ['CWE-434'],
        owasp_categories: ['A04:2021-Insecure Design', 'A05:2021-Security Misconfiguration'],
      });
    }

    // FILEUP-002: Missing or excessive maximum upload size constraint
    const missingOrExcessiveSizeOps = uploadEndpoints.filter(
      (ep) => !ep.hasSizeConstraint || (ep.maxSizeBytes !== null && ep.maxSizeBytes > MAX_RECOMMENDED_UPLOAD_BYTES)
    );
    const missingSizeSource = sourceFindings.filter((f) => f.kind === 'missing_size');

    if (missingOrExcessiveSizeOps.length > 0 || missingSizeSource.length > 0) {
      const refs = [
        ...missingOrExcessiveSizeOps
          .slice(0, 6)
          .map(
            (ep) =>
              `${ep.operation} (maxSize=${ep.maxSizeBytes !== null ? `${ep.maxSizeBytes}B` : 'unspecified'})`
          ),
        ...missingSizeSource.slice(0, 4).map((s) => `${s.sourceLabel} (no fileSize limit)`),
      ];
      findings.push({
        id: 'FILEUP-002',
        title: 'Missing or Excessive Maximum File Upload Size Constraint',
        category: 'File Upload Security',
        severity: 'Medium',
        status: 'Potential Risk',
        confidence: 'Medium',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Identified ${missingOrExcessiveSizeOps.length + missingSizeSource.length} file upload endpoint(s) or handler config(s) with no documented maximum upload size limit or an excessive limit (> 100 MB).`,
        evidence: {
          openapi_endpoints: missingOrExcessiveSizeOps.slice(0, 10).map((ep) => ({
            operation: ep.operation,
            max_size_bytes: ep.maxSizeBytes,
          })),
          source_findings: missingSizeSource.slice(0, 6),
        },
        evidence_references: refs.slice(0, 8),
        redacted_evidence_excerpt: refs.slice(0, 4).join('; ').slice(0, 180),
        limitations: FILEUP_STATIC_LIMITATION,
        business_impact:
          'Unbounded upload sizes enable disk, memory, and bandwidth exhaustion denial-of-service attacks against API servers and storage backends.',
        remediation:
          'Configure strict per-file and per-request upload size limits at both reverse-proxy/gateway and application middleware layers (e.g., 5–25 MB per file) and document them explicitly in OpenAPI contracts.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/400.html',
        ],
        cvss_score: 5.3,
        cwe_ids: ['CWE-400', 'CWE-770'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
    }

    // FILEUP-003: Missing filename/path validation or unsafe original-filename handling
    const badFilenameSpecOps = uploadEndpoints.filter(
      (ep) => ep.unconstrainedFilenameParams.length > 0
    );
    const unsafeFilenameSource = sourceFindings.filter((f) => f.kind === 'unsafe_filename');

    if (badFilenameSpecOps.length > 0 || unsafeFilenameSource.length > 0) {
      const refs = [
        ...badFilenameSpecOps
          .slice(0, 6)
          .map((ep) => `${ep.operation} [params: ${ep.unconstrainedFilenameParams.join(', ')}]`),
        ...unsafeFilenameSource.slice(0, 4).map((s) => `${s.sourceLabel} -> unsafe originalname`),
      ];
      findings.push({
        id: 'FILEUP-003',
        title: 'Missing Filename / Path Validation or Unsafe Original-Filename Handling Indicator',
        category: 'File Upload Security',
        severity: unsafeFilenameSource.length > 0 ? 'High' : 'Medium',
        status: 'Potential Risk',
        confidence: 'Medium',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Identified unconstrained upload filename/path parameter(s) or direct original-filename filesystem handling (${refs.slice(0, 3).join('; ')}), creating path-traversal and file-overwrite risk if not sanitized server-side.`,
        evidence: {
          openapi_unconstrained_filename_params: badFilenameSpecOps.slice(0, 10).map((ep) => ({
            operation: ep.operation,
            parameters: ep.unconstrainedFilenameParams,
          })),
          source_findings: unsafeFilenameSource.slice(0, 6),
        },
        evidence_references: refs.slice(0, 8),
        redacted_evidence_excerpt:
          unsafeFilenameSource[0]?.excerpt || refs.slice(0, 4).join('; ').slice(0, 180),
        limitations: FILEUP_STATIC_LIMITATION,
        business_impact:
          'Trusting client-supplied filenames or destination paths without sanitization and UUID renaming can permit directory traversal (`../`), file overwrites, or extension confusion.',
        remediation:
          'Generate randomized server-side storage keys (e.g., UUIDv4), store display filenames strictly as database metadata, strip directory separators (`path.basename`), and enforce strict anchored regex patterns on any accepted filename field.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/22.html',
        ],
        cvss_score: unsafeFilenameSource.length > 0 ? 7.2 : 5.4,
        cwe_ids: ['CWE-22', 'CWE-73'],
        owasp_categories: ['A01:2021-Broken Access Control'],
      });
    }

    // FILEUP-004: Public upload storage, direct retrieval, or executable content serving exposure
    const publicStorageSpecOps = uploadEndpoints.filter((ep) => ep.hasPublicStorageIndicator);
    const publicStorageSource = sourceFindings.filter((f) => f.kind === 'public_storage');

    if (
      publicStorageSpecOps.length > 0 ||
      retrievalExposures.length > 0 ||
      publicStorageSource.length > 0
    ) {
      const refs = [
        ...publicStorageSpecOps.slice(0, 4).map((ep) => `${ep.operation} (public/executable storage)`),
        ...retrievalExposures.slice(0, 6).map((r) => r.location),
        ...publicStorageSource.slice(0, 4).map((s) => `${s.sourceLabel} (public/webroot storage)`),
      ];
      const primaryExcerpt =
        publicStorageSource[0]?.excerpt ||
        retrievalExposures[0]?.excerpt ||
        refs.slice(0, 3).join('; ').slice(0, 180);
      findings.push({
        id: 'FILEUP-004',
        title: 'Public Upload Storage, Direct Retrieval, or Active Content Serving Exposure',
        category: 'File Upload Security',
        severity: publicStorageSource.length > 0 || publicStorageSpecOps.length > 0 ? 'High' : 'Medium',
        status: 'Potential Risk',
        confidence: 'Medium',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Detected ${publicStorageSpecOps.length + retrievalExposures.length + publicStorageSource.length} indicator(s) of public upload storage, webroot serving, or unhardened direct file retrieval without isolation headers.`,
        evidence: {
          openapi_public_storage_ops: publicStorageSpecOps.slice(0, 8).map((ep) => ep.operation),
          retrieval_exposures: retrievalExposures.slice(0, 8),
          source_findings: publicStorageSource.slice(0, 6),
        },
        evidence_references: refs.slice(0, 8),
        redacted_evidence_excerpt: primaryExcerpt,
        limitations: FILEUP_STATIC_LIMITATION,
        business_impact:
          'Storing uploaded files in public buckets or serving them directly from the application webroot without Content-Disposition: attachment and nosniff exposes users to stored XSS, unauthorized data access, and server-side script execution.',
        remediation:
          'Store uploads in private, non-executable object storage outside the webroot, serve downloads from an isolated sandbox domain via short-lived signed URLs, and always send `Content-Disposition: attachment` with `X-Content-Type-Options: nosniff`.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/552.html',
        ],
        cvss_score: publicStorageSource.length > 0 || publicStorageSpecOps.length > 0 ? 7.1 : 5.5,
        cwe_ids: ['CWE-434', 'CWE-552'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
      });
    }

    // FILEUP-005: Missing authentication/authorization, plaintext upload transport, or missing CSRF on upload
    const unauthUploadOps = uploadEndpoints.filter((ep) => !ep.authRequired);
    const insecureUploadForms = htmlUploadForms.filter(
      (f) => f.insecureHttpAction || f.missingCsrfIndicator
    );

    if (unauthUploadOps.length > 0 || insecureUploadForms.length > 0) {
      const refs = [
        ...unauthUploadOps
          .slice(0, 6)
          .map(
            (ep) =>
              `${ep.operation} (${ep.authExplicitlyDisabled ? 'security: []' : 'no security scheme'})`
          ),
        ...insecureUploadForms
          .slice(0, 4)
          .map(
            (f) =>
              `HTML form ${f.action} (${[
                f.insecureHttpAction ? 'HTTP action' : null,
                f.missingCsrfIndicator ? 'missing CSRF indicator' : null,
              ]
                .filter(Boolean)
                .join(', ')})`
          ),
      ];
      findings.push({
        id: 'FILEUP-005',
        title:
          unauthUploadOps.length > 0
            ? 'File Upload Endpoint Missing Authentication or Authorization Requirement'
            : 'HTML File Upload Form Missing HTTPS Transport or CSRF Protection Indicator',
        category: 'File Upload Security',
        severity: unauthUploadOps.length > 0 ? 'High' : 'Medium',
        status: 'Potential Risk',
        confidence: unauthUploadOps.length > 0 ? 'High' : 'Medium',
        affected_url: primaryUrl,
        result_status: unauthUploadOps.length > 0 ? 'fail' : 'warning',
        summary:
          unauthUploadOps.length > 0
            ? `Identified ${unauthUploadOps.length} OpenAPI file upload operation(s) without an enforced authentication/authorization security requirement (${unauthUploadOps
                .slice(0, 3)
                .map((ep) => ep.operation)
                .join(', ')}).`
            : `Identified ${insecureUploadForms.length} HTML multipart file upload form(s) submitting over plaintext HTTP or lacking an anti-CSRF token field indicator.`,
        evidence: {
          unauthenticated_upload_operations: unauthUploadOps.slice(0, 10).map((ep) => ({
            operation: ep.operation,
            auth_explicitly_disabled: ep.authExplicitlyDisabled,
          })),
          insecure_html_forms: insecureUploadForms.slice(0, 6),
        },
        evidence_references: refs.slice(0, 8),
        redacted_evidence_excerpt: refs.slice(0, 4).join('; ').slice(0, 180),
        limitations: FILEUP_STATIC_LIMITATION,
        business_impact:
          'Unauthenticated or CSRF-vulnerable upload endpoints allow anonymous actors to exhaust storage quotas, stage malicious content, or overwrite sensitive resources.',
        remediation:
          'Require strong authentication and fine-grained authorization checks on all file upload operations, enforce HTTPS-only upload submission, and include server-validated anti-CSRF tokens for browser-based multipart forms.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/306.html',
        ],
        cvss_score: unauthUploadOps.length > 0 ? 7.5 : 5.4,
        cwe_ids: ['CWE-306', 'CWE-862'],
        owasp_categories: ['A01:2021-Broken Access Control'],
      });
    }

    // FILEUP-006: Missing malware scanning, quarantine, or content-type vs file-format consistency metadata
    const missingAvOrConsistencyOps = uploadEndpoints.filter(
      (ep) => !ep.hasMalwareScanIndicator || !ep.hasContentConsistencyIndicator
    );
    const missingAvSource = sourceFindings.filter((f) => f.kind === 'missing_av_consistency');

    if (missingAvOrConsistencyOps.length > 0 || missingAvSource.length > 0) {
      const refs = [
        ...missingAvOrConsistencyOps.slice(0, 6).map((ep) => {
          const gaps: string[] = [];
          if (!ep.hasMalwareScanIndicator) gaps.push('no malware-scan/quarantine metadata');
          if (!ep.hasContentConsistencyIndicator) gaps.push('no magic-byte consistency indicator');
          return `${ep.operation} (${gaps.join(', ')})`;
        }),
        ...missingAvSource.slice(0, 4).map((s) => `${s.sourceLabel} (no AV/magic-byte hook)`),
      ];
      findings.push({
        id: 'FILEUP-006',
        title: 'Missing Malware Scanning, Quarantine, or Content-Type vs File-Format Consistency Indicator',
        category: 'File Upload Security',
        severity: 'Low',
        status: 'Potential Risk',
        confidence: 'Low',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Observed ${missingAvOrConsistencyOps.length + missingAvSource.length} file upload endpoint(s) or handler config(s) lacking documented malware scanning/quarantine workflow or magic-byte content-type consistency verification.`,
        evidence: {
          openapi_endpoints: missingAvOrConsistencyOps.slice(0, 10).map((ep) => ({
            operation: ep.operation,
            has_malware_scan_indicator: ep.hasMalwareScanIndicator,
            has_content_consistency_indicator: ep.hasContentConsistencyIndicator,
          })),
          source_findings: missingAvSource.slice(0, 6),
        },
        evidence_references: refs.slice(0, 8),
        redacted_evidence_excerpt: refs.slice(0, 4).join('; ').slice(0, 180),
        limitations:
          'Static configuration and OpenAPI metadata cannot prove runtime malware scanning effectiveness or whether upstream reverse proxies/object-storage pipelines perform asynchronous AV inspection.',
        business_impact:
          'Relying solely on client-declared MIME types without magic-byte verification and asynchronous malware scanning allows spoofed or infected files to enter enterprise storage.',
        remediation:
          'Verify uploaded file headers/magic bytes against declared MIME types (e.g., file-type/libmagic), stage uploads in a quarantined bucket, and scan asynchronously with an updated antivirus/CDR engine before releasing files.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
        ],
        cvss_score: 3.7,
        cwe_ids: ['CWE-434'],
        owasp_categories: ['A04:2021-Insecure Design'],
      });
    }

    // FILEUP-007: Malformed/oversized/unsafe upload specification or blocked external $ref
    if (specValidationErrors.length > 0 || blockedRefs.size > 0) {
      const reasons: string[] = [];
      for (const e of specValidationErrors.slice(0, 4)) {
        reasons.push(`${e.code}: ${e.message}`);
      }
      if (blockedRefs.size > 0) {
        reasons.push(
          `Blocked ${blockedRefs.size} non-local $ref pointer(s) for SSRF/file-access safety.`
        );
      }
      findings.push({
        id: 'FILEUP-007',
        title: 'Incomplete File Upload Security Evidence Due to Invalid API Specification',
        category: 'File Upload Security',
        severity: 'Low',
        status: 'Potential Risk',
        confidence: 'High',
        affected_url: specValidationErrors[0]?.url || primaryUrl,
        result_status: 'warning',
        summary: `API specification evidence could not be fully parsed for file upload security analysis: ${reasons.join(' ')}`,
        evidence: {
          validation_errors: specValidationErrors.slice(0, 5),
          blocked_external_refs: Array.from(blockedRefs).slice(0, 10),
        },
        evidence_references: [
          ...specValidationErrors.slice(0, 4).map((e) => `${e.url} (${e.code})`),
          ...Array.from(blockedRefs).slice(0, 4).map((r) => `blocked_$ref:${r.slice(0, 60)}`),
        ],
        redacted_evidence_excerpt: redactSecretsInString(reasons.join(' | ')).slice(0, 180),
        limitations:
          'Untrusted specifications exceeding size/depth limits, containing prototype-pollution keys, or referencing external URIs are rejected safely without outbound requests.',
        business_impact:
          'Unparseable API contracts prevent passive auditing of upload endpoints, MIME restrictions, and size bounds.',
        remediation:
          'Provide a valid, self-contained OpenAPI 3.x / Swagger 2.0 specification (<= 512 KB, local #/ $refs only) describing upload operations and file constraints.',
        references: ['https://swagger.io/specification/'],
        cvss_score: 2.6,
        cwe_ids: ['CWE-20'],
      });
    }

    // FILEUP-008: Honest insufficient_evidence when NO upload endpoints, HTML upload forms, retrieval endpoints, or upload source exist
    const hasUploadEvidence =
      uploadEndpoints.length > 0 ||
      htmlUploadForms.length > 0 ||
      retrievalExposures.length > 0 ||
      sourceHasUploadCode ||
      specValidationErrors.length > 0 ||
      blockedRefs.size > 0;

    if (!hasUploadEvidence) {
      findings.push({
        id: 'FILEUP-008',
        title: 'Insufficient Evidence for File Upload Security Verification',
        category: 'File Upload Security',
        severity: 'Informational',
        status: 'Informational Observation',
        confidence: 'Low',
        affected_url: primaryUrl,
        result_status: 'insufficient_evidence',
        summary:
          'No multipart/form-data or binary file upload endpoints, HTML <input type="file"> forms, or upload middleware configurations were observed in the collected passive evidence. Absence of observed upload forms does not prove upload controls are hardened.',
        evidence: {
          responses_inspected: allResponses.length,
          specs_analyzed: validSpecsAnalyzed,
          upload_endpoints_found: 0,
          html_upload_forms_found: 0,
          active_files_uploaded: 0,
        },
        evidence_references: [primaryUrl, 'fileup.evidence.absent'],
        redacted_evidence_excerpt: `Inspected ${allResponses.length} passive response(s) and ${validSpecsAnalyzed} OpenAPI spec(s); 0 file upload endpoints or forms observed.`,
        limitations:
          'Attach an OpenAPI/Swagger specification with multipart/binary upload operations or upload middleware source/configuration in the Workbench Offline Evidence panel. SoVaEye never uploads test files or web shells.',
        business_impact:
          'No vulnerability confirmed; file upload validation, storage isolation, and malware scanning posture remain unverified without upload contract or configuration evidence.',
        remediation:
          'Document upload operations in OpenAPI with explicit MIME allowlists, size limits, auth schemes, and storage/quarantine policies for passive verification.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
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
        upload_endpoints_found: uploadEndpoints.length,
        html_upload_forms_found: htmlUploadForms.length,
        retrieval_exposures_found: retrievalExposures.length,
        source_upload_code_inspected: sourceHasUploadCode,
        active_files_uploaded: 0,
      },
    };
  },
};
