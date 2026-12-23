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

const CMDI_STATIC_LIMITATION =
  'Evaluated strictly via passive/static analysis of provided or discovered OpenAPI/Swagger specifications, authorized HTTP response metadata, and optional static source evidence. Zero operating-system commands, shell metacharacters, time delays, or out-of-band callbacks were sent. A parameter named "command", an API specification, or an error string alone does not prove shell invocation or command injection exploitability.';

// High-confidence OS shell / command execution error & diagnostic output signatures
const COMMAND_ERROR_SIGNATURES: ReadonlyArray<{
  platform: string;
  label: string;
  regex: RegExp;
}> = [
  {
    platform: 'POSIX Shell (sh/bash/zsh/dash)',
    label: 'POSIX shell command execution error',
    regex: /(?:\/bin\/(?:ba|da|z|k|a)?sh|(?:^|[\s"'])(?:ba|da|z)?sh):\s*(?:line\s+\d+:\s*|\d+:\s*)?[^:\r\n]{1,64}:\s*(?:command not found|not found|syntax error near unexpected token|permission denied)/i,
  },
  {
    platform: 'Windows CMD',
    label: 'Windows command interpreter error',
    regex: /'[^'\r\n]{1,64}'\s+is not recognized as an internal or external command(?:,\s*operable program or batch file)?/i,
  },
  {
    platform: 'Windows PowerShell',
    label: 'PowerShell cmdlet execution error',
    regex: /The term\s+'[^'\r\n]{1,64}'\s+is not recognized as the name of a cmdlet,\s*function,\s*script file/i,
  },
  {
    platform: 'Python subprocess',
    label: 'Python subprocess CalledProcessError diagnostic',
    regex: /\bsubprocess\.CalledProcessError:\s*Command\s+['"\[][^\]\r\n]{1,120}/i,
  },
  {
    platform: 'Node.js child_process',
    label: 'Node.js child_process Command failed diagnostic',
    regex: /\bCommand failed:\s*(?:\/bin\/(?:ba|z)?sh|sh\s+-c|cmd(?:\.exe)?\s+\/c|powershell|python|curl|ping|traceroute|ffmpeg|convert|tar|git)\b/i,
  },
  {
    platform: 'Go os/exec',
    label: 'Go os/exec binary lookup or exit error',
    regex: /\bexec:\s*["'][^"'\r\n]{1,64}["']:\s*executable file not found in \$PATH/i,
  },
  {
    platform: 'Java ProcessBuilder / Runtime.exec',
    label: 'Java process execution IOException',
    regex: /\bjava\.io\.IOException:\s*Cannot run program\s+"[^"\r\n]{1,64}"/i,
  },
  {
    platform: 'OS Command Diagnostic Output',
    label: 'Raw OS identity / shell stderr diagnostic output',
    regex: /\buid=\d+\([a-z0-9_.-]{1,32}\)\s+gid=\d+\([a-z0-9_.-]{1,32}\)/i,
  },
];

// Benign documentation / tutorial context heuristic to suppress false positives on HTTP 200 docs
const DOC_EXAMPLE_CONTEXT_REGEX =
  /\b(?:example\s+error|for\s+example|documentation|troubleshooting\s+guide|sample\s+output|error\s+reference|tutorial|faq|how\s+to\s+fix|common\s+errors)\b/i;

// Benign non-OS uses of the word "command" (CQRS, voice/UI commands, explicit negation)
const BENIGN_COMMAND_DESCRIPTION_REGEX =
  /\b(?:does\s+not\s+execute|never\s+(?:executes?|invokes?|spawns?)\s+(?:a\s+)?(?:shell|os\s+command)|no\s+shell\s+execution|cqrs\s+command|command\s+pattern|voice\s+command|keyboard\s+command|command\s+palette|undo\s+command|command\s+bus)\b/i;

// Direct shell / OS command parameter names
const DIRECT_COMMAND_PARAM_REGEX =
  /^(?:cmd|command|commands|shell|shell_?cmd|shell_?command|os_?cmd|os_?command|exec|exec_?cmd|execute|run_?cmd|system_?cmd|cli_?cmd|cli_?args|cmd_?args|args|argv|shell_?args|flags|switches|bash|powershell|script_?cmd)$/i;

// System-utility argument parameter names (only flagged when on a utility-like endpoint or description)
const UTILITY_ARG_PARAM_REGEX =
  /^(?:host|hostname|target_?host|ip|ip_?addr|ip_?address|domain|target|address|options|params|extra_?args|binary|tool|utility|executable|program|input_?file|output_?file|source_?path|dest_?path|branch|repo_?url|git_?ref)$/i;

// Endpoint paths commonly backed by OS / CLI utilities
const SYSTEM_UTILITY_PATH_REGEX =
  /(?:^|\/)(?:exec|execute|run|shell|cmd|command|cli|terminal|console|system|diagnostics?|ping|traceroute|tracert|nslookup|dig|whois|netstat|dns-?lookup|convert|transcode|ffmpeg|imagemagick|pdf-?render|wkhtmltopdf|archive|compress|tar|zip|unzip|backup|restore|ssh|git|nmap|curl|openssl)(?:\/|$)/i;

// OpenAPI operation/schema description indicators of shell, process execution, or CLI invocation
const SHELL_INTERFACE_DESC_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'Documented OS/shell command execution interface',
    regex: /\b(?:executes?\s+(?:a\s+|an\s+|arbitrary\s+)?(?:shell|os|system|cli|bash|powershell)\s+command|runs?\s+(?:a\s+|an\s+)?(?:shell|os|system|cli)\s+command|invokes?\s+(?:the\s+)?(?:system\s+)?shell|passed\s+(?:directly\s+)?to\s+(?:sh|bash|cmd\.exe|powershell|the\s+shell))\b/i,
  },
  {
    label: 'Documented subprocess or process execution wrapper',
    regex: /\b(?:spawns?\s+(?:a\s+|an\s+)?(?:child\s+)?(?:process|subprocess)|executes?\s+(?:an?\s+)?(?:external|os|local)\s+(?:binary|process|program|script)|shell_exec|child_process|subprocess)\b/i,
  },
  {
    label: 'Documented system CLI utility wrapper',
    regex: /\b(?:wraps?|invokes?|executes?|runs?|calls?)\s+(?:the\s+)?(?:system\s+|cli\s+)?(?:ping|traceroute|nslookup|dig|whois|ffmpeg|imagemagick|convert|wkhtmltopdf|pdftotext|gs|ghostscript|tar|zip|unzip|curl|openssl|git|ssh|rsync)\b/i,
  },
];

// Static source-code patterns for potentially dangerous shell/process execution sinks
const SOURCE_PROCESS_SINK_RULES: ReadonlyArray<{
  language: string;
  label: string;
  regex: RegExp;
  alwaysShell: boolean;
}> = [
  {
    language: 'JavaScript / TypeScript (Node.js)',
    label: 'child_process.exec / execSync shell invocation',
    regex: /\b(?:child_process\s*\.\s*)?exec(?:Sync)?\s*\(\s*([^)\r\n]{1,220})\)/g,
    alwaysShell: true,
  },
  {
    language: 'JavaScript / TypeScript (Node.js)',
    label: 'child_process.spawn / execFile with shell: true',
    regex: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]{1,240}shell\s*:\s*true[^)]*\)/g,
    alwaysShell: true,
  },
  {
    language: 'Python',
    label: 'Python os.system / os.popen shell execution',
    regex: /\bos\.(?:system|popen)\s*\(\s*([^)\r\n]{1,220})\)/g,
    alwaysShell: true,
  },
  {
    language: 'Python',
    label: 'Python subprocess invocation with shell=True',
    regex: /\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]{1,260}\bshell\s*=\s*True[^)]*\)/g,
    alwaysShell: true,
  },
  {
    language: 'PHP',
    label: 'PHP shell execution function (shell_exec/system/passthru/proc_open/popen)',
    regex: /\b(?:shell_exec|passthru|proc_open|popen|system)\s*\(\s*([^)\r\n]{1,220})\)/g,
    alwaysShell: true,
  },
  {
    language: 'Java',
    label: 'Java Runtime.exec / ProcessBuilder shell invocation',
    regex: /\bRuntime\.getRuntime\(\)\.exec\s*\(\s*([^)\r\n]{1,220})\)/g,
    alwaysShell: true,
  },
  {
    language: 'Go',
    label: 'Go os/exec invoking shell interpreter',
    regex: /\bexec\.Command(?:Context)?\s*\([^)]{0,120}["'](?:\/bin\/)?(?:sh|bash|cmd|cmd\.exe|powershell)["'][^)]{0,160}\)/g,
    alwaysShell: true,
  },
];

const UNTRUSTED_SERVER_INPUT_REGEX =
  /\b(?:req\.(?:query|body|params|headers)|request\.(?:args|form|json|values|GET|POST)|\$_(?:GET|POST|REQUEST)|ctx\.(?:query|params|request)|input|userInput|payload|command|host|target|filename)\b/;

interface SpecParamEntry {
  operation: string;
  path: string;
  method: string;
  name: string;
  location: 'query' | 'path' | 'header' | 'body';
  schema: Record<string, unknown> | null;
  description: string;
  operationSummary: string;
  operationDescription: string;
}

interface ShellInterfaceMatch {
  operation: string;
  label: string;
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

function isShellSafeRegexPattern(pattern: string): boolean {
  const trimmed = pattern.trim();
  if (!trimmed || !trimmed.startsWith('^') || !trimmed.endsWith('$')) return false;
  const interior = trimmed.slice(1, -1);
  if (!interior) return false;
  // Reject wildcard dot-star/dot-plus or shell metacharacters in the pattern interior
  if (/\.\*|\.\+/.test(interior)) return false;
  if (/[;|&`$<>]/.test(interior)) return false;
  return true;
}

function hasStrongCommandConstraint(schema: Record<string, unknown> | null): boolean {
  if (!schema) return false;
  if (Array.isArray(schema.enum) && schema.enum.length > 0) return true;
  if (
    typeof schema.const === 'string' ||
    typeof schema.const === 'number' ||
    typeof schema.const === 'boolean'
  ) {
    return true;
  }
  const type = typeof schema.type === 'string' ? schema.type.toLowerCase() : '';
  if (type === 'integer' || type === 'number' || type === 'boolean') return true;
  if (typeof schema.pattern === 'string' && isShellSafeRegexPattern(schema.pattern)) {
    return true;
  }
  if (
    typeof schema.format === 'string' &&
    /^(?:uuid|guid|int32|int64|ipv4|ipv6|date|date-time|ulid)$/i.test(schema.format.trim())
  ) {
    return true;
  }
  return false;
}

function isDocumentationExampleExcerpt(
  body: string,
  matchIndex: number,
  statusCode: number
): boolean {
  if (statusCode >= 500) return false;
  const windowStart = Math.max(0, matchIndex - 240);
  const windowEnd = Math.min(body.length, matchIndex + 240);
  const surrounding = body.slice(windowStart, windowEnd);
  if (DOC_EXAMPLE_CONTEXT_REGEX.test(surrounding)) {
    return true;
  }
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

function stripCodeComments(code: string): string {
  return code
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/(^|[^:\\])\/\/[^\r\n]*/g, '$1 ')
    .replace(/^\s*#[^\r\n]*/gm, ' ');
}

function hasDynamicExpression(argSnippet: string): boolean {
  const trimmed = argSnippet.trim();
  if (!trimmed) return false;
  // Pure single/double quoted string literal with no concatenation or interpolation
  if (/^['"][^'"\\${}%+]*['"]$/.test(trimmed)) return false;
  // Dynamic indicators: template interpolation, +, f-string, .format, %, variables, identifiers
  if (/\$\{|`[^`]*\$\{|\+|\.format\s*\(|f["']|%s|\$[A-Za-z_]/.test(trimmed)) {
    return true;
  }
  // Identifier / property access (not a bare string literal)
  if (!/^['"]/.test(trimmed)) return true;
  return false;
}

function extractBodyProperties(
  doc: Record<string, unknown>,
  schema: Record<string, unknown> | null,
  operation: string,
  path: string,
  method: string,
  operationSummary: string,
  operationDescription: string,
  out: SpecParamEntry[],
  blockedRefs: Set<string>,
  depth = 0
): void {
  if (!schema || depth > 3) return;
  if (isPlainRecord(schema.properties)) {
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
        operationSummary,
        operationDescription,
      });
      if (resolvedProp && isPlainRecord(resolvedProp.properties)) {
        extractBodyProperties(
          doc,
          resolvedProp,
          operation,
          path,
          method,
          operationSummary,
          operationDescription,
          out,
          blockedRefs,
          depth + 1
        );
      }
    }
  }
}

function collectSpecCommandMetadata(
  doc: Record<string, unknown>,
  blockedRefs: Set<string>
): {
  parameters: SpecParamEntry[];
  shellInterfaces: ShellInterfaceMatch[];
  operationsCount: number;
} {
  const parameters: SpecParamEntry[] = [];
  const shellInterfaces: ShellInterfaceMatch[] = [];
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
      const opSummary = typeof rawOp.summary === 'string' ? rawOp.summary : '';
      const opDesc = typeof rawOp.description === 'string' ? rawOp.description : '';
      const combinedOpText = `${opSummary} ${opDesc}`.trim();

      // Inspect operation metadata for shell / process / CLI utility descriptions
      if (combinedOpText && !BENIGN_COMMAND_DESCRIPTION_REGEX.test(combinedOpText)) {
        for (const pat of SHELL_INTERFACE_DESC_PATTERNS) {
          const m = pat.regex.exec(combinedOpText);
          if (m) {
            shellInterfaces.push({
              operation: opLabel,
              label: pat.label,
              excerpt: extractSafeExcerpt(combinedOpText, m.index, m[0].length),
            });
            break;
          }
        }
      }

      const opParams = Array.isArray(rawOp.parameters) ? rawOp.parameters : [];
      const mergedParams = [...pathLevelParams, ...opParams];
      const seen = new Set<string>();

      for (const rawParam of mergedParams) {
        const resolvedParam = resolveSchema(doc, rawParam, blockedRefs);
        if (!resolvedParam) continue;
        const name = typeof resolvedParam.name === 'string' ? resolvedParam.name.trim() : '';
        const rawIn = typeof resolvedParam.in === 'string' ? resolvedParam.in.toLowerCase() : '';
        if (!name) continue;

        if (rawIn === 'query' || rawIn === 'path' || rawIn === 'header') {
          const dedupeKey = `${rawIn}:${name}`;
          if (seen.has(dedupeKey)) continue;
          seen.add(dedupeKey);
          const schemaObj =
            resolveSchema(doc, resolvedParam.schema, blockedRefs) ??
            (typeof resolvedParam.type === 'string' ? resolvedParam : null);
          parameters.push({
            operation: opLabel,
            path: pathKey,
            method: method.toUpperCase(),
            name,
            location: rawIn,
            schema: schemaObj,
            description:
              typeof resolvedParam.description === 'string' ? resolvedParam.description : '',
            operationSummary: opSummary,
            operationDescription: opDesc,
          });
        } else if (rawIn === 'body') {
          const bodySchema = resolveSchema(doc, resolvedParam.schema, blockedRefs);
          extractBodyProperties(
            doc,
            bodySchema,
            opLabel,
            pathKey,
            method.toUpperCase(),
            opSummary,
            opDesc,
            parameters,
            blockedRefs
          );
        }
      }

      const reqBody = resolveSchema(doc, rawOp.requestBody, blockedRefs);
      if (reqBody && isPlainRecord(reqBody.content)) {
        for (const mediaVal of Object.values(reqBody.content)) {
          if (!isPlainRecord(mediaVal)) continue;
          const bodySchema = resolveSchema(doc, mediaVal.schema, blockedRefs);
          extractBodyProperties(
            doc,
            bodySchema,
            opLabel,
            pathKey,
            method.toUpperCase(),
            opSummary,
            opDesc,
            parameters,
            blockedRefs
          );
        }
      }
    }
  }

  return { parameters, shellInterfaces, operationsCount };
}

export const commandInjectionPostureScanner: ScannerPlugin = {
  id: 'command_injection_posture',
  name: 'Command Injection Posture',
  category: 'Command Injection',
  version: '1.0.0',
  description:
    'Passively analyzes OpenAPI/Swagger specifications, authorized HTTP responses, and optional static source evidence for OS command/shell parameter exposure, documented system-utility interfaces, shell error disclosures, and unsafe process-execution sinks. Zero OS commands or shell payloads are ever sent.',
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
        'Inspect attached or discovered OpenAPI/Swagger specs for OS command parameters, system-utility endpoints, and missing allowlist constraints.',
      default: true,
    },
    inspectResponseErrors: {
      type: 'boolean',
      label: 'Inspect Responses for Shell/Command Error Disclosures',
      description:
        'Detect POSIX shell, Windows CMD/PowerShell, subprocess, and child_process error disclosures in observed HTTP responses.',
      default: true,
    },
    inspectSourceEvidence: {
      type: 'boolean',
      label: 'Inspect Supplied Static Source for Process Sinks',
      description:
        'Analyze explicitly supplied static source evidence for dangerous shell-invoking process execution APIs (exec, os.system, shell=True, shell_exec).',
      default: true,
    },
    maxSpecBytes: {
      type: 'number',
      label: 'Max Specification / Source Input Size (Bytes)',
      description: 'Maximum untrusted specification or source payload size accepted for bounded analysis.',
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
    const inspectSourceEvidence = settings.inspectSourceEvidence !== false;
    const maxSpecBytes =
      typeof settings.maxSpecBytes === 'number' && Number.isFinite(settings.maxSpecBytes)
        ? Math.max(4096, Math.min(MAX_SPEC_INPUT_BYTES, Math.floor(settings.maxSpecBytes)))
        : MAX_SPEC_INPUT_BYTES;

    const findings: ScannerFindingDraft[] = [];
    const discoveredEndpoints: DiscoveredEndpoint[] = [];
    const primaryUrl = redactUrlSecrets(context.target.url);

    // Aggregate all available read-only HTTP responses
    const allResponses: ValidatedHttpResponse[] = [];
    const seenRespKeys = new Set<string>();
    const addResponse = (resp?: ValidatedHttpResponse | null) => {
      if (!resp) return;
      const key = `${resp.url}#${resp.statusCode}#${(resp.body || '').length}`;
      if (seenRespKeys.has(key)) return;
      seenRespKeys.add(key);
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

    // 1. Inspect Observed HTTP Responses for Command Execution Errors & Risky URL Params
    const commandErrorMatches: Array<{
      url: string;
      statusCode: number;
      platform: string;
      label: string;
      excerpt: string;
    }> = [];
    const observedCommandUrlParams: Array<{
      url: string;
      parameter: string;
      classification: 'direct_command' | 'utility_argument';
    }> = [];

    for (const resp of allResponses) {
      if (context.signal.aborted) break;
      const safeUrl = redactUrlSecrets(resp.url || context.target.url);
      const body = (resp.body || '').slice(0, MAX_RESPONSE_INSPECT_CHARS);

      try {
        const parsed = new URL(resp.url || context.target.url);
        const isUtilityPath = SYSTEM_UTILITY_PATH_REGEX.test(parsed.pathname);
        for (const [paramName] of Array.from(parsed.searchParams.entries())) {
          if (DIRECT_COMMAND_PARAM_REGEX.test(paramName)) {
            observedCommandUrlParams.push({
              url: safeUrl,
              parameter: paramName,
              classification: 'direct_command',
            });
          } else if (isUtilityPath && UTILITY_ARG_PARAM_REGEX.test(paramName)) {
            observedCommandUrlParams.push({
              url: safeUrl,
              parameter: paramName,
              classification: 'utility_argument',
            });
          }
        }
      } catch {
        // Ignore unparseable URL
      }

      if (!inspectResponseErrors) continue;

      for (const sig of COMMAND_ERROR_SIGNATURES) {
        const match = sig.regex.exec(body);
        if (!match) continue;
        if (isDocumentationExampleExcerpt(body, match.index, resp.statusCode)) {
          continue;
        }
        commandErrorMatches.push({
          url: safeUrl,
          statusCode: resp.statusCode,
          platform: sig.platform,
          label: sig.label,
          excerpt: extractSafeExcerpt(body, match.index, match[0].length),
        });
        break;
      }
    }

    // 2. Parse & Analyze OpenAPI/Swagger Specifications
    const specCandidates: Array<{
      sourceLabel: string;
      url: string;
      raw: string | Record<string, unknown>;
    }> = [];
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
    let constrainedCommandParamsCount = 0;
    const specValidationErrors: Array<{ url: string; code: string; message: string }> = [];
    const blockedRefs = new Set<string>();
    const riskyCommandParams: Array<{
      operation: string;
      location: string;
      name: string;
      classification: 'direct_command' | 'utility_argument';
      reason: string;
    }> = [];
    const shellInterfaces: ShellInterfaceMatch[] = [];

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

        const { parameters, shellInterfaces: opShells, operationsCount } =
          collectSpecCommandMetadata(parsed.document, blockedRefs);
        totalSpecOperations += operationsCount;
        shellInterfaces.push(...opShells);

        // Register command/utility paths discovered in spec (bounded)
        if (isPlainRecord(parsed.document.paths)) {
          for (const pathKey of Object.keys(parsed.document.paths).slice(0, 25)) {
            if (SYSTEM_UTILITY_PATH_REGEX.test(pathKey)) {
              try {
                const epUrl = new URL(
                  pathKey.replace(/\{[^}]+\}/g, 'sample'),
                  context.target.url
                ).toString();
                discoveredEndpoints.push({ url: epUrl, source: 'script' });
              } catch {
                // Ignore invalid path template
              }
            }
          }
        }

        for (const param of parameters) {
          const combinedContext = `${param.description} ${param.operationSummary} ${param.operationDescription}`;
          if (BENIGN_COMMAND_DESCRIPTION_REGEX.test(combinedContext)) {
            continue;
          }

          const isDirectName = DIRECT_COMMAND_PARAM_REGEX.test(param.name);
          const isUtilityPath = SYSTEM_UTILITY_PATH_REGEX.test(param.path);
          const isUtilityParam = UTILITY_ARG_PARAM_REGEX.test(param.name);
          const descIndicatesShellArg =
            /\b(?:shell\s+command|os\s+command|command\s+line\s+(?:arg|argument|flag|option)|passed\s+to\s+(?:shell|bash|sh|cmd|subprocess|exec|ping|ffmpeg|convert|tar|git))\b/i.test(
              param.description
            );

          if (!isDirectName && !descIndicatesShellArg && !(isUtilityPath && isUtilityParam)) {
            continue;
          }

          if (hasStrongCommandConstraint(param.schema)) {
            constrainedCommandParamsCount += 1;
            continue;
          }

          const classification: 'direct_command' | 'utility_argument' =
            isDirectName || descIndicatesShellArg ? 'direct_command' : 'utility_argument';

          riskyCommandParams.push({
            operation: param.operation,
            location: param.location,
            name: param.name,
            classification,
            reason:
              classification === 'direct_command'
                ? 'Command/shell parameter lacks a strict enum allowlist or shell-safe anchored regex constraint.'
                : 'System-utility endpoint parameter lacks strict format (ipv4/ipv6/uuid), enum, or shell-safe anchored regex validation.',
          });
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
            message:
              'Unable to safely parse API specification for command injection posture analysis.',
          });
        }
      }
    }

    // 3. Static Source Evidence Analysis (if explicitly supplied)
    const sourceSinks: Array<{
      language: string;
      label: string;
      sourceLabel: string;
      dynamicInput: boolean;
      untrustedSourceCorrelated: boolean;
      excerpt: string;
    }> = [];
    let sourceEvidenceInspected = false;

    if (inspectSourceEvidence && context.clientSourceEvidence) {
      const rawContent = String(context.clientSourceEvidence.content ?? '');
      if (rawContent.trim().length > 0) {
        sourceEvidenceInspected = true;
        const bounded = rawContent.slice(0, maxSpecBytes);
        const cleaned = stripCodeComments(bounded);
        const label = context.clientSourceEvidence.filename
          ? `source:${context.clientSourceEvidence.filename.replace(/[^A-Za-z0-9._/-]/g, '').slice(0, 80)}`
          : `source:${context.clientSourceEvidence.source || 'uploaded'}`;
        const untrustedPresent = UNTRUSTED_SERVER_INPUT_REGEX.test(cleaned);

        for (const rule of SOURCE_PROCESS_SINK_RULES) {
          rule.regex.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = rule.regex.exec(cleaned)) !== null) {
            const argPart = m[1] ?? m[0];
            const isDynamic = m[1] !== undefined ? hasDynamicExpression(argPart) : true;
            // Skip strictly hardcoded constant-only single-argument calls (e.g. os.system("clear"))
            if (m[1] !== undefined && !isDynamic) {
              continue;
            }
            sourceSinks.push({
              language: rule.language,
              label: rule.label,
              sourceLabel: label,
              dynamicInput: isDynamic,
              untrustedSourceCorrelated: untrustedPresent,
              excerpt: extractSafeExcerpt(cleaned, m.index, m[0].length),
            });
            if (sourceSinks.length >= 12) break;
          }
          if (sourceSinks.length >= 12) break;
        }
      }
    }

    // 4. Emit Stable Findings (CMDI-001..CMDI-006, each literal appearing EXACTLY ONCE)

    // CMDI-001: Shell / OS command execution error or diagnostic output disclosure
    if (commandErrorMatches.length > 0) {
      const platforms = Array.from(new Set(commandErrorMatches.map((m) => m.platform)));
      const primary = commandErrorMatches[0];
      findings.push({
        id: 'CMDI-001',
        title: 'OS Shell or Command Execution Error / Diagnostic Disclosed in HTTP Response',
        category: 'Command Injection',
        severity: 'High',
        status: 'Potential Risk',
        confidence: primary.statusCode >= 500 ? 'High' : 'Medium',
        affected_url: primary.url,
        result_status: 'fail',
        summary: `Observed ${commandErrorMatches.length} shell or process-execution diagnostic signature(s) (${platforms.join(', ')}) in collected HTTP response(s), indicating backend command execution error propagation.`,
        evidence: {
          detected_platforms: platforms,
          matches: commandErrorMatches.slice(0, 6),
          active_command_payloads_sent: 0,
        },
        evidence_references: Array.from(
          new Set(commandErrorMatches.map((m) => `${m.url} [${m.platform}]`))
        ).slice(0, 8),
        redacted_evidence_excerpt: `${primary.platform} (${primary.label}): ${primary.excerpt}`,
        limitations: CMDI_STATIC_LIMITATION,
        business_impact:
          'Exposing raw shell or subprocess diagnostics reveals server OS details and binary invocation paths and may indicate unsafe command construction.',
        remediation:
          'Replace shell execution with native language libraries wherever possible, suppress raw stderr/stdout diagnostics in HTTP responses, and pass fixed argument arrays without invoking a shell interpreter.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/78.html',
        ],
        cvss_score: 7.5,
        cwe_ids: ['CWE-78', 'CWE-209'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // CMDI-002: Unconstrained OS command or system-utility API/URL parameters
    const totalRiskyParams = riskyCommandParams.length + observedCommandUrlParams.length;
    if (totalRiskyParams > 0) {
      const hasDirect =
        riskyCommandParams.some((p) => p.classification === 'direct_command') ||
        observedCommandUrlParams.some((p) => p.classification === 'direct_command');
      const refs = [
        ...riskyCommandParams.slice(0, 8).map((p) => `${p.operation} [${p.location}:${p.name}]`),
        ...observedCommandUrlParams
          .slice(0, 6)
          .map((p) => `URL query '${p.parameter}' (${p.url})`),
      ];
      findings.push({
        id: 'CMDI-002',
        title: hasDirect
          ? 'Unconstrained Potential OS Command or Shell Parameter Design'
          : 'Unconstrained System-Utility Endpoint Parameter Without Strict Validation',
        category: 'Command Injection',
        severity: hasDirect ? 'High' : 'Medium',
        status: 'Potential Risk',
        confidence: 'Medium',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Identified ${totalRiskyParams} command-related or system-utility parameter(s) lacking strict enum allowlists or shell-safe anchored constraints (${refs.slice(0, 4).join(', ')}).`,
        evidence: {
          has_direct_command_parameters: hasDirect,
          spec_parameters: riskyCommandParams.slice(0, 15),
          observed_url_parameters: observedCommandUrlParams.slice(0, 10),
        },
        evidence_references: refs.slice(0, 8),
        redacted_evidence_excerpt: refs.slice(0, 4).join('; ').slice(0, 180),
        limitations: CMDI_STATIC_LIMITATION,
        business_impact:
          'If unconstrained command, argument, or host parameters are interpolated into an OS shell or CLI invocation, attackers could inject shell metacharacters to execute arbitrary commands.',
        remediation:
          'Avoid accepting raw command strings; map actions to strict server-side enum allowlists, enforce anchored character-set validation (e.g. ^[a-zA-Z0-9._-]+$ or strict IPv4/UUID format), and invoke binaries with argument arrays (`shell: false`).',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/78.html',
        ],
        cvss_score: hasDirect ? 7.0 : 5.3,
        cwe_ids: ['CWE-78', 'CWE-20'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // CMDI-003: Documented shell, process execution, or system-utility API interface
    if (shellInterfaces.length > 0) {
      const primary = shellInterfaces[0];
      const refs = shellInterfaces.slice(0, 8).map((s) => `${s.operation} [${s.label}]`);
      findings.push({
        id: 'CMDI-003',
        title: 'Documented Shell, Process Execution, or System Utility Interface in API Metadata',
        category: 'Command Injection',
        severity: 'Medium',
        status: 'Potential Risk',
        confidence: 'Medium',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `API specification metadata documents ${shellInterfaces.length} operation(s) referencing shell invocation, subprocess spawning, or external CLI utility execution (${shellInterfaces
          .slice(0, 3)
          .map((s) => s.operation)
          .join(', ')}).`,
        evidence: {
          interface_count: shellInterfaces.length,
          interfaces: shellInterfaces.slice(0, 10),
        },
        evidence_references: refs,
        redacted_evidence_excerpt: `${primary.operation}: ${primary.excerpt}`,
        limitations: CMDI_STATIC_LIMITATION,
        business_impact:
          'Endpoints wrapping external OS binaries or shells carry elevated command injection and argument-injection exposure if inputs are not strictly allowlisted and separated from shell parsing.',
        remediation:
          'Replace external CLI wrappers with native in-process libraries where feasible; when unavoidable, pass fixed binary paths and argument arrays with shell parsing disabled (`shell: false`), use `--` option terminators, and enforce strict allowlists.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html',
        ],
        cvss_score: 5.4,
        cwe_ids: ['CWE-78', 'CWE-88'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // CMDI-004: Potentially dangerous shell/process execution sink in supplied static source
    if (sourceSinks.length > 0) {
      const primary = sourceSinks[0];
      const correlated = sourceSinks.some((s) => s.untrustedSourceCorrelated);
      const uniqueLabels = Array.from(new Set(sourceSinks.map((s) => s.label)));
      findings.push({
        id: 'CMDI-004',
        title: correlated
          ? 'Shell / Process Execution Sink Correlated with Request Input in Supplied Source'
          : 'Potentially Dangerous Shell / Process Execution Pattern in Supplied Source',
        category: 'Command Injection',
        severity: correlated ? 'High' : 'Medium',
        status: 'Potential Risk',
        confidence: correlated ? 'Medium' : 'Low',
        affected_url: primaryUrl,
        result_status: 'warning',
        summary: `Detected ${sourceSinks.length} shell-invoking process execution pattern(s) (${uniqueLabels.slice(0, 3).join(', ')}) in supplied static source evidence.${
          correlated ? ' Request/untrusted input references were also observed in the same source.' : ''
        }`,
        evidence: {
          sink_count: sourceSinks.length,
          sinks: sourceSinks.slice(0, 10),
          untrusted_input_correlated: correlated,
        },
        evidence_references: Array.from(
          new Set(sourceSinks.map((s) => `${s.sourceLabel} -> ${s.label}`))
        ).slice(0, 8),
        redacted_evidence_excerpt: `${primary.label} (${primary.sourceLabel}): ${primary.excerpt}`,
        limitations:
          'Static source pattern matching cannot verify full interprocedural taint flow or upstream sanitization. Confirm whether untrusted data reaches these process execution calls.',
        business_impact:
          'Invoking shell-backed APIs (`exec`, `os.system`, `subprocess(..., shell=True)`, `shell_exec`) with unvalidated user data leads directly to OS Command Injection.',
        remediation:
          'Migrate to non-shell argument-array APIs (`execFile`/`spawn` with `shell: false`, `subprocess.run([...], shell=False)`), validate every argument against a strict allowlist, and apply least-privilege process sandboxing.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html',
          'https://cwe.mitre.org/data/definitions/78.html',
        ],
        cvss_score: correlated ? 7.3 : 5.6,
        cwe_ids: ['CWE-78'],
        owasp_categories: ['A03:2021-Injection'],
      });
    }

    // CMDI-005: Malformed/oversized/unsafe specification or blocked external $ref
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
        id: 'CMDI-005',
        title: 'Incomplete Command Injection Posture Evidence Due to Invalid API Specification',
        category: 'Command Injection',
        severity: 'Low',
        status: 'Potential Risk',
        confidence: 'High',
        affected_url: specValidationErrors[0]?.url || primaryUrl,
        result_status: 'warning',
        summary: `API specification evidence could not be fully inspected for command injection posture: ${reasons.join(' ')}`,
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
          'Unparseable or incomplete API contracts prevent passive auditing of command-facing parameters and validation constraints.',
        remediation:
          'Provide a valid, self-contained OpenAPI 3.x / Swagger 2.0 specification (<= 512 KB, local #/ $refs only) with explicit parameter validation schemas.',
        references: ['https://swagger.io/specification/'],
        cvss_score: 2.6,
        cwe_ids: ['CWE-20'],
      });
    }

    // CMDI-006: Honest insufficient_evidence when no command-relevant spec, source, or error evidence exists
    const hasRelevantEvidence =
      commandErrorMatches.length > 0 ||
      totalRiskyParams > 0 ||
      shellInterfaces.length > 0 ||
      sourceSinks.length > 0 ||
      specValidationErrors.length > 0 ||
      blockedRefs.size > 0 ||
      constrainedCommandParamsCount > 0;

    if (!hasRelevantEvidence) {
      findings.push({
        id: 'CMDI-006',
        title: 'Insufficient Evidence for Command Injection Posture Verification',
        category: 'Command Injection',
        severity: 'Informational',
        status: 'Informational Observation',
        confidence: 'Low',
        affected_url: primaryUrl,
        result_status: 'insufficient_evidence',
        summary:
          'No shell/command error disclosures, command-related API parameters, system-utility operation metadata, or process-execution source evidence were observed. Absence of command errors does not prove backend code avoids unsafe shell execution.',
        evidence: {
          responses_inspected: allResponses.length,
          specs_analyzed: validSpecsAnalyzed,
          source_evidence_inspected: sourceEvidenceInspected,
          active_command_payloads_sent: 0,
        },
        evidence_references: [primaryUrl, 'cmdi.evidence.absent'],
        redacted_evidence_excerpt: `Inspected ${allResponses.length} passive response(s), ${validSpecsAnalyzed} OpenAPI spec(s), and ${sourceEvidenceInspected ? 1 : 0} source artifact(s); no command execution indicators observed.`,
        limitations:
          'Attach an OpenAPI/Swagger specification or server-side source/configuration excerpt in the Workbench Offline Evidence panel for passive command-posture review. SoVaEye never sends shell metacharacters or OS command payloads.',
        business_impact:
          'No vulnerability confirmed; server-side process execution posture remains unverified without API contract or backend source evidence.',
        remediation:
          'Provide OpenAPI specifications and backend command-wrapper source excerpts for static posture review, and verify non-shell argument-array APIs are used across services.',
        references: [
          'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html',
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
        command_error_matches: commandErrorMatches.length,
        risky_command_parameters: totalRiskyParams,
        constrained_command_parameters: constrainedCommandParamsCount,
        shell_interfaces_documented: shellInterfaces.length,
        source_process_sinks: sourceSinks.length,
        active_command_payloads_sent: 0,
      },
    };
  },
};
