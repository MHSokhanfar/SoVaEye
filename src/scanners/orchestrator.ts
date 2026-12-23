import type { ValidatedTargetResolution } from '../network/safeHttpClient.ts';
import type { ScanReport, ScheduledAuthorizationRecord } from '../types/sovaeye.ts';
import { validateScheduledAuthorization } from './authorization.ts';
import {
  deduplicateAndSortFindings,
  normalizeFinding,
  summarizeSeverityCounts,
} from './normalizer.ts';
import {
  InvalidModuleSettingsError,
  ScannerRegistry,
  ScannerRegistryError,
} from './registry.ts';
import { redactSecretsInString, redactUrlSecrets } from './modules/specSafety.ts';
import type {
  ApiDiscoverySnapshot,
  ApiSpecEvidenceInput,
  AssessmentProfile,
  AuthorizedTargetContext,
  ClientSourceEvidenceInput,
  DiscoveredEndpoint,
  DnsSecuritySnapshot,
  GraphqlDiscoverySnapshot,
  GraphqlEvidenceInput,
  GraphqlGatewayConfigEvidence,
  HttpMethodsSnapshot,
  NormalizedAssessmentFinding,
  ResolvedModuleSelection,
  ScannerExecutionContext,
  ScannerExecutionOutcome,
  ScannerLogger,
  SecurityTxtSnapshot,
  TlsCertificateSnapshot,
  ValidatedHttpResponse,
  XssCanarySnapshot,
} from './types.ts';

export const SANDBOX_TARGET_URL = 'https://sandbox.sovaeye.local';

export class AssessmentRequestError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = 'AssessmentRequestError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface AssessmentRequestInput {
  targetUrl?: unknown;
  profile?: unknown;
  authorizationConfirmed?: unknown;
  scheduledRun?: unknown;
  authorizationRecord?: unknown;
  disabledPlugins?: unknown;
  enabledPlugins?: unknown;
  moduleSettings?: unknown;
  apiSpecification?: unknown;
  graphqlEvidence?: unknown;
  clientSourceEvidence?: unknown;
}

export interface PreparedAssessmentPlan {
  readonly targetUrl: string;
  readonly isSandbox: boolean;
  readonly profile: AssessmentProfile;
  readonly authorizationConfirmed: true;
  readonly scheduledRun: boolean;
  readonly authorizationRecord: ScheduledAuthorizationRecord | null;
  readonly selection: ResolvedModuleSelection;
  readonly validatedModuleSettings: Readonly<Record<string, Record<string, unknown>>>;
  readonly apiSpecification: ApiSpecEvidenceInput | null;
  readonly graphqlEvidence: GraphqlEvidenceInput | null;
  readonly clientSourceEvidence: ClientSourceEvidenceInput | null;
}

export interface TargetSafetyValidator {
  (rawUrl: string): Promise<URL | ValidatedTargetResolution>;
}

export interface ValidatedHttpFetcher {
  (target: AuthorizedTargetContext, signal: AbortSignal): Promise<ValidatedHttpResponse>;
}

export interface SecurityTxtFetcher {
  (target: AuthorizedTargetContext, signal: AbortSignal): Promise<SecurityTxtSnapshot>;
}

export interface HttpMethodsFetcher {
  (target: AuthorizedTargetContext, signal: AbortSignal): Promise<HttpMethodsSnapshot>;
}

export interface TlsCertificateInspector {
  (target: AuthorizedTargetContext, signal: AbortSignal): Promise<TlsCertificateSnapshot>;
}

export interface DnsRecordsInspector {
  (
    target: AuthorizedTargetContext,
    dkimSelectors: readonly string[],
    signal: AbortSignal
  ): Promise<DnsSecuritySnapshot>;
}

export interface ApiDiscoveryFetcher {
  (target: AuthorizedTargetContext, signal: AbortSignal): Promise<ApiDiscoverySnapshot>;
}

export interface GraphqlDiscoveryFetcher {
  (target: AuthorizedTargetContext, signal: AbortSignal): Promise<GraphqlDiscoverySnapshot>;
}

export interface XssCanaryFetcher {
  (
    target: AuthorizedTargetContext,
    primaryResponse: ValidatedHttpResponse,
    signal: AbortSignal
  ): Promise<XssCanarySnapshot>;
}

export interface RunRegistryAssessmentOptions {
  registry: ScannerRegistry;
  plan: PreparedAssessmentPlan;
  validatePublicTarget: TargetSafetyValidator;
  fetchValidatedResponse: ValidatedHttpFetcher;
  fetchSecurityTxt?: SecurityTxtFetcher;
  fetchHttpMethods?: HttpMethodsFetcher;
  inspectTlsCertificate?: TlsCertificateInspector;
  inspectDnsRecords?: DnsRecordsInspector;
  fetchApiDiscovery?: ApiDiscoveryFetcher;
  fetchGraphqlDiscovery?: GraphqlDiscoveryFetcher;
  fetchXssCanary?: XssCanaryFetcher;
  signal?: AbortSignal;
  log?: ScannerLogger;
}

function isSandboxUrl(rawUrl: string): boolean {
  return rawUrl === SANDBOX_TARGET_URL || rawUrl === `${SANDBOX_TARGET_URL}/`;
}

/**
 * Local in-process sandbox HTTP response fixture executed through the exact
 * same ScannerRegistry pipeline as public targets (zero outbound network I/O).
 */
export function buildSandboxHttpResponse(): ValidatedHttpResponse {
  return {
    url: SANDBOX_TARGET_URL,
    statusCode: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      server: 'Nginx/1.25',
      'x-powered-by': 'SoVaEye-Sandbox/1.0',
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
      'set-cookie': 'session_id=sandbox-demo-token; Path=/',
      allow: 'GET, HEAD, OPTIONS, POST',
    },
    setCookieHeaders: ['session_id=sandbox-demo-token; Path=/'],
    body: `<!doctype html>
<html lang="en">
  <head><title>SoVaEye Local Sandbox Target</title></head>
  <body>
    <main>
      <h1>SoVaEye Local Defensive Sandbox</h1>
      <a href="/login">Login</a>
      <a href="/api/v1/status">API Status</a>
      <a href="/api/v1/preview?url=https://example.org/banner.png">Preview Asset</a>
      <a href="/docs?file=guide.pdf">Documentation</a>
      <form method="POST" action="/login">
        <input type="text" name="username" />
        <input type="password" name="password" />
      </form>
      <script>
        window.__APP__ = { framework: "React", api: "/api/v1/profile", graphql: "/graphql" };
        const liveSocket = new WebSocket("ws://sandbox.sovaeye.local/live");
      </script>
    </main>
  </body>
</html>`,
    contentType: 'text/html; charset=utf-8',
    fetchedAt: new Date().toISOString(),
  };
}

export function buildSandboxSecurityTxtSnapshot(): SecurityTxtSnapshot {
  const url = `${SANDBOX_TARGET_URL}/.well-known/security.txt`;
  return {
    checkedUrls: [url],
    present: true,
    url,
    statusCode: 200,
    contentType: 'text/plain; charset=utf-8',
    body: `Contact: mailto:security@sandbox.sovaeye.local\nPreferred-Languages: en\n`,
    fetchedAt: new Date().toISOString(),
  };
}

export function buildSandboxHttpMethodsSnapshot(): HttpMethodsSnapshot {
  return {
    url: SANDBOX_TARGET_URL,
    optionsStatusCode: 200,
    allowHeader: 'GET, HEAD, OPTIONS, POST',
    accessControlAllowMethods: 'GET, POST, OPTIONS',
    fetchedAt: new Date().toISOString(),
  };
}

/**
 * Steps 1-4 of the authoritative assessment pipeline:
 * 1. Validate request payload
 * 2. Resolve registered enabled scanners and reject empty selection
 * 3. Validate explicit authorization (manual checkbox OR explicit ScheduledAuthorizationRecord)
 * 4. Validate per-module settings against registry configurationSchema BEFORE safety/network I/O
 */
export function prepareAssessmentPlan(
  registry: ScannerRegistry,
  input: AssessmentRequestInput
): PreparedAssessmentPlan {
  if (!input || typeof input !== 'object') {
    throw new AssessmentRequestError(400, 'INVALID_REQUEST', 'Assessment request body is required.');
  }

  const scheduledRun = input.scheduledRun === true;

  if (!scheduledRun && input.authorizationConfirmed !== true) {
    throw new AssessmentRequestError(
      403,
      'AUTHORIZATION_REQUIRED',
      'Explicit target authorization confirmation is required before running any assessment.'
    );
  }

  const cleanUrl = String(input.targetUrl ?? '').trim();
  if (!cleanUrl) {
    throw new AssessmentRequestError(400, 'TARGET_URL_REQUIRED', 'Target URL is required.');
  }

  const rawProfile =
    input.profile === undefined ? 'passive' : String(input.profile).trim().toLowerCase();
  if (rawProfile !== 'passive' && rawProfile !== 'standard') {
    throw new AssessmentRequestError(
      400,
      'INVALID_PROFILE',
      `Unsupported assessment profile '${rawProfile}'. Expected 'passive' or 'standard'.`
    );
  }
  const profile: AssessmentProfile = rawProfile;

  const disabledModuleIds = Array.isArray(input.disabledPlugins)
    ? input.disabledPlugins.map((x) => String(x)).filter(Boolean)
    : [];
  const enabledModuleIds = Array.isArray(input.enabledPlugins)
    ? input.enabledPlugins.map((x) => String(x)).filter(Boolean)
    : undefined;

  let selection: ResolvedModuleSelection;
  try {
    selection = registry.resolveEnabledModules({
      profile,
      disabledModuleIds,
      enabledModuleIds,
      requireAtLeastOne: true,
    });
  } catch (err) {
    if (err instanceof ScannerRegistryError) {
      throw new AssessmentRequestError(400, err.code, err.message);
    }
    throw err;
  }

  // Enforce explicit authorization record for scheduled runs (never allow silent boolean substitution)
  let validatedAuthRecord: ScheduledAuthorizationRecord | null = null;
  if (scheduledRun) {
    const authCheck = validateScheduledAuthorization(input.authorizationRecord, {
      targetUrl: cleanUrl,
      profile,
      requestedModuleIds: selection.executableModules.map((m) => m.id),
    });
    if (!authCheck.valid) {
      throw new AssessmentRequestError(
        403,
        authCheck.code || 'SCHEDULED_AUTHORIZATION_REQUIRED',
        authCheck.errors.join(' ')
      );
    }
    validatedAuthRecord = input.authorizationRecord as ScheduledAuthorizationRecord;
  }

  const validatedModuleSettings: Record<string, Record<string, unknown>> = {};
  const rawSettingsMap =
    input.moduleSettings &&
    typeof input.moduleSettings === 'object' &&
    !Array.isArray(input.moduleSettings)
      ? (input.moduleSettings as Record<string, unknown>)
      : {};

  for (const scanner of selection.executableModules) {
    const provided = Object.prototype.hasOwnProperty.call(rawSettingsMap, scanner.id)
      ? rawSettingsMap[scanner.id]
      : undefined;
    const validation = registry.validateModuleSettings(scanner.id, provided);
    if (!validation.valid) {
      throw new InvalidModuleSettingsError(scanner.id, validation.errors, validation.fieldErrors);
    }
    validatedModuleSettings[scanner.id] = validation.normalized;
  }

  const normalizeApiSpecInput = (raw: unknown): ApiSpecEvidenceInput | null => {
    if (raw === undefined || raw === null) return null;
    if (typeof raw === 'string') {
      const trimmed = raw.trim();
      return trimmed ? { source: 'uploaded', rawContent: trimmed } : null;
    }
    if (typeof raw === 'object' && !Array.isArray(raw)) {
      const obj = raw as Record<string, unknown>;
      // Structured ApiSpecEvidenceInput wrapper
      if (
        typeof obj.rawContent === 'string' ||
        (obj.parsedDocument && typeof obj.parsedDocument === 'object' && !Array.isArray(obj.parsedDocument))
      ) {
        const src =
          obj.source === 'discovered' || obj.source === 'inline' ? obj.source : 'uploaded';
        return {
          source: src,
          url: typeof obj.url === 'string' ? obj.url.trim() || undefined : undefined,
          format: obj.format === 'json' || obj.format === 'yaml' ? obj.format : undefined,
          rawContent: typeof obj.rawContent === 'string' ? obj.rawContent : undefined,
          parsedDocument:
            obj.parsedDocument && typeof obj.parsedDocument === 'object' && !Array.isArray(obj.parsedDocument)
              ? (obj.parsedDocument as Record<string, unknown>)
              : undefined,
        };
      }
      // Raw OpenAPI/Swagger JSON object supplied directly
      if (Object.keys(obj).length > 0) {
        return {
          source: 'uploaded',
          parsedDocument: obj,
        };
      }
    }
    return null;
  };

  const normalizeGraphqlInput = (raw: unknown): GraphqlEvidenceInput | null => {
    if (raw === undefined || raw === null) return null;
    if (typeof raw === 'string') {
      const trimmed = raw.trim();
      if (!trimmed) return null;
      return trimmed.startsWith('{')
        ? { source: 'uploaded', introspectionJson: trimmed }
        : { source: 'uploaded', schemaSdl: trimmed };
    }
    if (typeof raw === 'object' && !Array.isArray(raw)) {
      const obj = raw as Record<string, unknown>;
      const rawSdl =
        typeof obj.schemaSdl === 'string' && obj.schemaSdl.trim()
          ? obj.schemaSdl
          : typeof obj.sdl === 'string' && obj.sdl.trim()
            ? obj.sdl
            : undefined;
      const introspectionJson =
        typeof obj.introspectionJson === 'string' && obj.introspectionJson.trim()
          ? obj.introspectionJson
          : obj.introspectionJson &&
              typeof obj.introspectionJson === 'object' &&
              !Array.isArray(obj.introspectionJson)
            ? (obj.introspectionJson as Record<string, unknown>)
            : undefined;
      const sampleQueries = Array.isArray(obj.sampleQueries)
        ? obj.sampleQueries
            .filter((q): q is string => typeof q === 'string' && q.trim().length > 0)
            .slice(0, 20)
        : undefined;
      let gatewayConfig: GraphqlGatewayConfigEvidence | undefined;
      if (obj.gatewayConfig && typeof obj.gatewayConfig === 'object' && !Array.isArray(obj.gatewayConfig)) {
        const g = obj.gatewayConfig as Record<string, unknown>;
        const readNumOrNull = (v: unknown): number | null | undefined =>
          v === null ? null : typeof v === 'number' && Number.isFinite(v) ? v : undefined;
        const readBoolOrNull = (v: unknown): boolean | null | undefined =>
          v === null ? null : typeof v === 'boolean' ? v : undefined;
        gatewayConfig = {
          maxDepth: readNumOrNull(g.maxDepth !== undefined ? g.maxDepth : g.maxQueryDepth),
          maxComplexity: readNumOrNull(
            g.maxComplexity !== undefined ? g.maxComplexity : g.maxQueryComplexity
          ),
          introspectionEnabled: readBoolOrNull(g.introspectionEnabled),
          batchingEnabled: readBoolOrNull(g.batchingEnabled),
          rateLimitConfigured: readBoolOrNull(
            g.rateLimitConfigured !== undefined ? g.rateLimitConfigured : g.rateLimitEnabled
          ),
          persistedQueriesOnly: readBoolOrNull(g.persistedQueriesOnly),
        };
      }
      const endpointUrl =
        typeof obj.endpointUrl === 'string' && obj.endpointUrl.trim()
          ? obj.endpointUrl.trim()
          : undefined;
      if (rawSdl || introspectionJson || (sampleQueries && sampleQueries.length > 0) || gatewayConfig) {
        const src =
          obj.source === 'discovered' || obj.source === 'inline' ? obj.source : 'uploaded';
        return {
          source: src,
          endpointUrl,
          schemaSdl: rawSdl,
          introspectionJson,
          sampleQueries,
          gatewayConfig,
        };
      }
    }
    return null;
  };

  const normalizeClientSourceInput = (raw: unknown): ClientSourceEvidenceInput | null => {
    if (raw === undefined || raw === null) return null;
    if (typeof raw === 'string') {
      const trimmed = raw.trim();
      return trimmed ? { source: 'uploaded', content: trimmed } : null;
    }
    if (typeof raw === 'object' && !Array.isArray(raw)) {
      const obj = raw as Record<string, unknown>;
      const content = typeof obj.content === 'string' ? obj.content : '';
      const storedContentSamples = Array.isArray(obj.storedContentSamples)
        ? obj.storedContentSamples
            .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
            .slice(0, 20)
            .map((s) => s.slice(0, 16_384))
        : undefined;
      if (content.trim().length > 0 || (storedContentSamples && storedContentSamples.length > 0)) {
        const src =
          obj.source === 'inline' || obj.source === 'observed' ? obj.source : 'uploaded';
        const filename =
          typeof obj.filename === 'string' && obj.filename.trim()
            ? obj.filename.trim().slice(0, 160)
            : undefined;
        return {
          source: src,
          filename,
          content,
          storedContentSamples,
        };
      }
    }
    return null;
  };

  return {
    targetUrl: cleanUrl,
    isSandbox: isSandboxUrl(cleanUrl),
    profile,
    authorizationConfirmed: true,
    scheduledRun,
    authorizationRecord: validatedAuthRecord,
    selection,
    validatedModuleSettings,
    apiSpecification: normalizeApiSpecInput(input.apiSpecification),
    graphqlEvidence: normalizeGraphqlInput(input.graphqlEvidence),
    clientSourceEvidence: normalizeClientSourceInput(input.clientSourceEvidence),
  };
}

function detectPassiveTechnologies(response: ValidatedHttpResponse): string[] {
  const technologies: string[] = [];
  const headersObj = response.headers;
  const text = response.body;
  if (headersObj['server']) technologies.push(`Server: ${headersObj['server']}`);
  if (headersObj['x-powered-by']) technologies.push(`Powered-By: ${headersObj['x-powered-by']}`);
  if (headersObj['cf-ray']) technologies.push('Cloudflare');
  if (/react/i.test(text)) technologies.push('React');
  if (/next\/static/i.test(text)) technologies.push('Next.js');
  if (/graphql/i.test(text)) technologies.push('GraphQL');
  return technologies;
}

/**
 * Steps 5-8 of the authoritative assessment pipeline:
 * 5. Validate target safety
 * 6. Collect validated read-only snapshots centrally for enabled scanners
 * 7. Execute ONLY selected registered scanners via ScannerRegistry
 * 8. Normalize, deduplicate, and return structured ScanReport
 */
export async function executeAssessmentPlan(
  options: RunRegistryAssessmentOptions
): Promise<ScanReport> {
  const { registry, plan, validatePublicTarget, fetchValidatedResponse } = options;
  const controller = new AbortController();
  const externalSignal = options.signal;
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  const rawLog: ScannerLogger = options.log ?? (() => undefined);
  const log: ScannerLogger = (level, stage, message) => {
    rawLog(level, stage, redactSecretsInString(message));
  };
  const started = new Date();
  const t0 = Date.now();
  let requestsSent = 0;

  try {
    if (plan.scheduledRun && plan.authorizationRecord) {
      log(
        'info',
        'AUTH',
        `Verified explicit scheduled authorization record (${plan.authorizationRecord.id}) by ${plan.authorizationRecord.authorizingUser} for ${plan.authorizationRecord.organizationOrProject} (expires ${plan.authorizationRecord.expiresAt}).`
      );
    } else {
      log(
        'info',
        'AUTH',
        `Explicit authorization confirmed for target ${redactUrlSecrets(plan.targetUrl)} (profile: ${plan.profile}, read-only default).`
      );
    }

    const activeIds = plan.selection.executableModules.map((m) => m.id);
    const activeIdSet = new Set(activeIds);
    log(
      'info',
      'PLUGINS',
      `Resolved ${activeIds.length} executable native scanner(s): [${activeIds.join(', ')}]${
        plan.selection.disabledIds.length > 0
          ? `; excluded ${plan.selection.disabledIds.length} disabled`
          : ''
      }; ${plan.selection.unavailableIds.length} module(s) remain planned (not yet implemented).`
    );

    let parsedUrl: URL;
    let pinnedResolution: ValidatedTargetResolution | undefined;
    if (plan.isSandbox) {
      parsedUrl = new URL(SANDBOX_TARGET_URL);
      log(
        'info',
        'SCOPE',
        'Using local in-process sandbox target [sandbox.sovaeye.local]; no external network traffic permitted.'
      );
    } else {
      log(
        'info',
        'SCOPE',
        `Validating target URL syntax, A/AAAA DNS records, IP safety policy, and IP pinning for ${redactUrlSecrets(plan.targetUrl)}...`
      );
      const validated = await validatePublicTarget(plan.targetUrl);
      if (validated instanceof URL) {
        parsedUrl = validated;
      } else {
        parsedUrl = validated.url;
        pinnedResolution = validated;
      }
      log(
        'success',
        'SCOPE',
        `Scope and DNS/IP safety policy verified for public hostname ${
          pinnedResolution ? pinnedResolution.originalHostname : parsedUrl.hostname
        }${pinnedResolution ? ' (IP-pinned outbound transport active)' : ''}.`
      );
    }

    if (controller.signal.aborted) {
      throw new AssessmentRequestError(499, 'ASSESSMENT_ABORTED', 'Assessment was cancelled.');
    }

    const normalizedHostname = pinnedResolution
      ? pinnedResolution.originalHostname
      : parsedUrl.hostname.toLowerCase();

    const authorizedTarget: AuthorizedTargetContext = {
      url: parsedUrl.toString(),
      parsedUrl,
      hostname: normalizedHostname,
      protocol: parsedUrl.protocol === 'https:' ? 'https:' : 'http:',
      allowedDomains: [normalizedHostname],
      authorizationConfirmed: true,
      isSandbox: plan.isSandbox,
      pinnedResolution,
    };

    let primaryResponse: ValidatedHttpResponse;
    let securityTxtSnapshot: SecurityTxtSnapshot | null = null;
    let httpMethodsSnapshot: HttpMethodsSnapshot | null = null;
    let tlsCertSnapshot: TlsCertificateSnapshot | null = null;
    let dnsSnapshot: DnsSecuritySnapshot | null = null;
    let apiDiscoverySnapshot: ApiDiscoverySnapshot | null = null;
    let graphqlDiscoverySnapshot: GraphqlDiscoverySnapshot | null = null;
    let xssCanarySnapshot: XssCanarySnapshot | null = null;

    if (plan.isSandbox) {
      primaryResponse = buildSandboxHttpResponse();
      if (activeIdSet.has('security_txt_policy')) {
        securityTxtSnapshot = buildSandboxSecurityTxtSnapshot();
      }
      if (activeIdSet.has('http_methods_security')) {
        httpMethodsSnapshot = buildSandboxHttpMethodsSnapshot();
      }
      if (activeIdSet.has('tls_certificate_security')) {
        tlsCertSnapshot = {
          available: false,
          unavailableReason:
            'Local in-process sandbox target does not perform a live TLS handshake; certificate validation skipped without fabricating results.',
          hostname: authorizedTarget.hostname,
          protocol: null,
          authorized: false,
          inspectedAt: new Date().toISOString(),
        };
      }
      if (activeIdSet.has('dns_security_posture')) {
        dnsSnapshot = {
          available: false,
          unavailableReason:
            'Local in-process sandbox target does not perform external DNS resolution; DNS security records were not fabricated.',
          domain: authorizedTarget.hostname,
          txtRecords: [],
          dmarcRecords: [],
          dkimRecords: {},
          inspectedAt: new Date().toISOString(),
        };
      }
      log(
        'info',
        'RECON',
        `Loaded local in-process sandbox HTTP ${primaryResponse.statusCode} snapshot for live scanner execution.`
      );
    } else {
      log(
        'info',
        'RECON',
        `Sending bounded single-origin passive HTTP GET request to ${redactUrlSecrets(authorizedTarget.url)}...`
      );
      primaryResponse = await fetchValidatedResponse(authorizedTarget, controller.signal);
      requestsSent += 1;
      log(
        'info',
        'RECON',
        `Received HTTP ${primaryResponse.statusCode} response from ${authorizedTarget.hostname}.`
      );

      // Collect additional read-only validated snapshots strictly for enabled modules
      if (!controller.signal.aborted && activeIdSet.has('security_txt_policy') && options.fetchSecurityTxt) {
        try {
          securityTxtSnapshot = await options.fetchSecurityTxt(authorizedTarget, controller.signal);
          requestsSent += securityTxtSnapshot.checkedUrls.length;
        } catch {
          securityTxtSnapshot = null;
        }
      }

      if (!controller.signal.aborted && activeIdSet.has('http_methods_security') && options.fetchHttpMethods) {
        try {
          httpMethodsSnapshot = await options.fetchHttpMethods(authorizedTarget, controller.signal);
          requestsSent += 1;
        } catch {
          httpMethodsSnapshot = null;
        }
      }

      if (
        !controller.signal.aborted &&
        activeIdSet.has('tls_certificate_security') &&
        authorizedTarget.protocol === 'https:' &&
        options.inspectTlsCertificate
      ) {
        try {
          tlsCertSnapshot = await options.inspectTlsCertificate(authorizedTarget, controller.signal);
        } catch {
          tlsCertSnapshot = {
            available: false,
            unavailableReason: 'TLS certificate snapshot collection failed on the remote peer.',
            hostname: authorizedTarget.hostname,
            protocol: null,
            authorized: false,
            inspectedAt: new Date().toISOString(),
          };
        }
      }

      if (!controller.signal.aborted && activeIdSet.has('dns_security_posture') && options.inspectDnsRecords) {
        const dnsSettings = plan.validatedModuleSettings['dns_security_posture'] || {};
        const selectors = Array.isArray(dnsSettings.dkimSelectors)
          ? dnsSettings.dkimSelectors.map((s) => String(s))
          : [];
        try {
          dnsSnapshot = await options.inspectDnsRecords(
            authorizedTarget,
            selectors,
            controller.signal
          );
        } catch {
          dnsSnapshot = {
            available: false,
            unavailableReason: 'DNS snapshot collection failed or timed out.',
            domain: authorizedTarget.hostname,
            txtRecords: [],
            dmarcRecords: [],
            dkimRecords: {},
            inspectedAt: new Date().toISOString(),
          };
        }
      }

      // Bounded read-only OpenAPI/Swagger discovery strictly under 'standard' profile when opted in
      if (
        !controller.signal.aborted &&
        plan.profile === 'standard' &&
        activeIdSet.has('api_security') &&
        plan.validatedModuleSettings['api_security']?.enableBoundedSpecDiscovery === true &&
        options.fetchApiDiscovery
      ) {
        try {
          apiDiscoverySnapshot = await options.fetchApiDiscovery(authorizedTarget, controller.signal);
          requestsSent += apiDiscoverySnapshot.checkedUrls.length;
        } catch {
          apiDiscoverySnapshot = null;
        }
      }

      // Bounded read-only GraphQL endpoint discovery strictly under 'standard' profile when opted in
      if (
        !controller.signal.aborted &&
        plan.profile === 'standard' &&
        activeIdSet.has('graphql_security') &&
        plan.validatedModuleSettings['graphql_security']?.enableBoundedEndpointDiscovery === true &&
        options.fetchGraphqlDiscovery
      ) {
        try {
          graphqlDiscoverySnapshot = await options.fetchGraphqlDiscovery(
            authorizedTarget,
            controller.signal
          );
          requestsSent += graphqlDiscoverySnapshot.checkedUrls.length;
        } catch {
          graphqlDiscoverySnapshot = null;
        }
      }

      // Bounded read-only inert alphanumeric reflection probe strictly under 'standard' profile when opted in
      if (
        !controller.signal.aborted &&
        plan.profile === 'standard' &&
        !plan.isSandbox &&
        activeIdSet.has('xss_posture') &&
        plan.validatedModuleSettings['xss_posture']?.enableInertCanaryProbe === true &&
        options.fetchXssCanary
      ) {
        try {
          xssCanarySnapshot = await options.fetchXssCanary(
            authorizedTarget,
            primaryResponse,
            controller.signal
          );
          requestsSent += xssCanarySnapshot.probes.length;
        } catch {
          xssCanarySnapshot = null;
        }
      }
    }

    const discoveredEndpoints: DiscoveredEndpoint[] = [
      { url: redactUrlSecrets(primaryResponse.url), method: 'GET', source: 'target' },
    ];
    const normalizedFindings: NormalizedAssessmentFinding[] = [];
    const executedScannerIds: string[] = [];
    const failedScanners: Array<{ id: string; error: string }> = [];
    const insufficientEvidenceScannerIds: string[] = [];
    const scannerOutcomes: Record<string, ScannerExecutionOutcome> = {};

    for (const id of plan.selection.disabledIds) {
      scannerOutcomes[id] = 'disabled_by_operator';
    }
    for (const id of plan.selection.skippedForProfileIds) {
      scannerOutcomes[id] = 'disabled_by_profile';
    }
    for (const id of plan.selection.unavailableIds) {
      scannerOutcomes[id] = 'planned';
    }

    for (const scanner of plan.selection.executableModules) {
      if (controller.signal.aborted) {
        log('warn', 'SCAN', `Assessment aborted before running scanner '${scanner.id}'.`);
        break;
      }

      const context: ScannerExecutionContext = {
        target: authorizedTarget,
        primaryResponse,
        responses: [primaryResponse],
        redirectResponses: primaryResponse.redirectResponses ?? [],
        discoveredEndpoints: [...discoveredEndpoints],
        crawl: null,
        securityTxt: securityTxtSnapshot,
        httpMethods: httpMethodsSnapshot,
        tlsCertificate: tlsCertSnapshot,
        dnsSnapshot,
        apiSpecification: plan.apiSpecification,
        apiDiscovery: apiDiscoverySnapshot,
        graphqlEvidence: plan.graphqlEvidence,
        graphqlDiscovery: graphqlDiscoverySnapshot,
        clientSourceEvidence: plan.clientSourceEvidence,
        xssCanarySnapshot,
        activeScannerIds: [...activeIds],
        config: {
          profile: plan.profile,
          passiveMode: true,
          readOnly: true,
          safeTestMode: true,
          maxDepth: 1,
          maxRequests: 5,
          requestTimeoutMs: 9000,
          moduleSettings: plan.validatedModuleSettings[scanner.id] ?? {},
        },
        signal: controller.signal,
        log,
      };

      const detectedAt = new Date().toISOString();
      try {
        const result = await scanner.execute(context);
        executedScannerIds.push(scanner.id);

        const moduleFindings = (result.findings || []).map((draft) =>
          normalizeFinding(draft, scanner, detectedAt)
        );
        normalizedFindings.push(...moduleFindings);

        const hasOnlyInsufficientEvidence =
          moduleFindings.length > 0 &&
          moduleFindings.every(
            (f) =>
              f.result_status === 'insufficient_evidence' ||
              f.id.endsWith('-INSUFFICIENT') ||
              f.id === 'SECTXT-000'
          );

        if (hasOnlyInsufficientEvidence) {
          insufficientEvidenceScannerIds.push(scanner.id);
          scannerOutcomes[scanner.id] = 'insufficient_evidence';
        } else if (scanner.completeness === 'incomplete') {
          scannerOutcomes[scanner.id] = 'executed_incomplete';
        } else {
          scannerOutcomes[scanner.id] = 'executed';
        }

        if (Array.isArray(result.discoveredEndpoints)) {
          for (const ep of result.discoveredEndpoints) {
            if (ep?.url && !discoveredEndpoints.some((existing) => existing.url === ep.url)) {
              discoveredEndpoints.push(ep);
            }
          }
        }

        log(
          'info',
          'SCAN',
          `Executed native scanner '${scanner.id}' v${scanner.version} — ${moduleFindings.length} finding(s).`
        );
      } catch (err: unknown) {
        if (controller.signal.aborted) {
          log('warn', 'SCAN', `Assessment aborted during scanner '${scanner.id}'.`);
          break;
        }
        const rawMessage = err instanceof Error ? err.message : String(err || 'Scanner error');
        const safeMessage =
          redactSecretsInString(rawMessage.split('\n')[0].trim()).slice(0, 200) ||
          'Scanner execution failed.';
        failedScanners.push({ id: scanner.id, error: safeMessage });
        scannerOutcomes[scanner.id] = 'failed';
        log('error', 'SCAN', `Scanner '${scanner.id}' failed safely: ${safeMessage}`);
      }
    }

    // Defense-in-depth: suppress fallback HDR-009 if cors_security already emitted CORS-001 for the same URL,
    // and suppress fallback XSS-005 if security_headers already emitted CSP findings for the same URL
    const cors001Urls = new Set(
      normalizedFindings
        .filter((f) => f.id === 'CORS-001' && f.scanner_name === 'cors_security')
        .map((f) => f.affected_url)
    );
    const securityHeadersCspUrls = new Set(
      normalizedFindings
        .filter(
          (f) =>
            f.scanner_name === 'security_headers' &&
            (f.id === 'HDR-001' || f.id === 'HDR-002' || f.id === 'HDR-012' || f.id === 'HDR-013')
        )
        .map((f) => f.affected_url)
    );
    const dedupedScopeFindings = normalizedFindings.filter(
      (f) =>
        !(f.id === 'HDR-009' && f.scanner_name === 'security_headers' && cors001Urls.has(f.affected_url)) &&
        !(f.id === 'XSS-005' && f.scanner_name === 'xss_posture' && securityHeadersCspUrls.has(f.affected_url))
    );

    const finalFindings = deduplicateAndSortFindings(dedupedScopeFindings);
    const severityCounts = summarizeSeverityCounts(finalFindings);
    const technologies = detectPassiveTechnologies(primaryResponse);
    const completed = new Date();
    const durationSec = Number(((Date.now() - t0) / 1000).toFixed(2));
    const endpointUrls = Array.from(
      new Set(discoveredEndpoints.map((e) => redactUrlSecrets(e.url)))
    );

    const totalImplemented = registry.listModules().filter((m) => m.executable).length;

    log(
      'success',
      'REPORT',
      `Assessment complete in ${durationSec}s via ${executedScannerIds.length} native scanner(s)${
        failedScanners.length > 0 ? ` (${failedScanners.length} failed)` : ''
      }: ${finalFindings.length} finding(s) (Critical ${severityCounts.Critical}, High ${severityCounts.High}, Medium ${severityCounts.Medium}, Low ${severityCounts.Low}, Info ${severityCounts.Informational}).`
    );

    const targetLabel = plan.isSandbox ? SANDBOX_TARGET_URL : redactUrlSecrets(authorizedTarget.url);

    const reconDns: Record<string, string[]> = plan.isSandbox
      ? { A: ['203.0.113.10 (RFC 5737 Local Sandbox)'] }
      : {};
    if (dnsSnapshot?.available) {
      if (dnsSnapshot.txtRecords.length > 0) reconDns.TXT = [...dnsSnapshot.txtRecords];
      if (dnsSnapshot.dmarcRecords.length > 0) reconDns.DMARC = [...dnsSnapshot.dmarcRecords];
      if (dnsSnapshot.caaRecords && dnsSnapshot.caaRecords.length > 0) {
        reconDns.CAA = [...dnsSnapshot.caaRecords];
      }
    }

    return {
      project: { name: 'SoVaEye', version: '1.0.0' },
      executive_summary: `Authorized defensive assessment of ${targetLabel} completed in ${durationSec}s using ${executedScannerIds.length} executable native TypeScript scanner(s) (${failedScanners.length} failed, ${plan.selection.disabledIds.length} disabled, ${plan.selection.unavailableIds.length} planned/not yet implemented) and recorded ${finalFindings.length} observation(s): ${severityCounts.Critical} Critical, ${severityCounts.High} High, ${severityCounts.Medium} Medium, ${severityCounts.Low} Low, and ${severityCounts.Informational} Informational.`,
      assessment_scope: {
        target_url: targetLabel,
        allowed_domains: [...authorizedTarget.allowedDomains],
        passive_mode: true,
        scan_profile: plan.profile,
      },
      scan_configuration: {
        profile: plan.profile,
        passive_mode: true,
        read_only: true,
        safe_test_mode: true,
        max_depth: 1,
        max_requests: 5,
        request_timeout: 9,
        follow_external_redirects: false,
        plugins_enabled: true,
        disabled_plugins: [...plan.selection.disabledIds],
        scheduled_run: plan.scheduledRun,
        authorization_record_id: plan.authorizationRecord?.id ?? null,
      },
      methodology: [
        plan.scheduledRun
          ? 'Explicit scheduled authorization record verification (target scope, organization/project, profile, expiration, authorizing user, and permitted modules).'
          : 'Explicit target authorization verification and pre-execution scanner registry resolution.',
        plan.isSandbox
          ? 'In-process local sandbox HTTP snapshot evaluated directly by registered native TypeScript scanners without outbound traffic.'
          : 'Central A/AAAA DNS validation and IP-pinned outbound transport with per-hop redirect validation, bounded single-origin read-only HTTP, pinned TLS, and non-enumerating DNS snapshots.',
        `Native TypeScript ScannerRegistry execution across enabled implemented modules [${executedScannerIds.join(', ')}].`,
        'Deterministic finding normalization, SHA-256 fingerprinting, deduplication, and evidence-grounded severity classification.',
      ],
      discovered_technologies: technologies,
      discovered_endpoints: endpointUrls,
      recon: {
        target_url: targetLabel,
        hostname: authorizedTarget.hostname,
        scheme: authorizedTarget.protocol.replace(':', ''),
        http_status: primaryResponse.statusCode,
        server_header: primaryResponse.headers['server'] || null,
        technologies,
        tls_info: tlsCertSnapshot?.available
          ? {
              enabled: true,
              protocol: tlsCertSnapshot.protocol,
              authorized: tlsCertSnapshot.authorized,
              valid_to: tlsCertSnapshot.validTo || null,
            }
          : { enabled: authorizedTarget.protocol === 'https:' },
        dns_records: reconDns,
        robots_txt: { present: false, disallow: [], sitemaps: [] },
        security_txt: {
          present: Boolean(securityTxtSnapshot?.present),
          url: securityTxtSnapshot?.url ?? null,
          fields: {},
        },
      },
      findings: finalFindings,
      scan_statistics: {
        started_at: started.toISOString(),
        completed_at: completed.toISOString(),
        duration_seconds: durationSec,
        requests_sent: requestsSent,
        pages_crawled: 1,
        endpoints_discovered: endpointUrls.length,
        scanners_executed: executedScannerIds,
        scanners_skipped: [...plan.selection.disabledIds, ...plan.selection.skippedForProfileIds],
        scanners_unavailable: [...plan.selection.unavailableIds],
        scanners_failed: failedScanners,
        scanners_insufficient_evidence: insufficientEvidenceScannerIds,
        scanners_disabled: [...plan.selection.disabledIds],
        scanners_profile_skipped: [...plan.selection.skippedForProfileIds],
        scanner_outcomes: scannerOutcomes,
        severity_counts: severityCounts,
        ai_provider_used: null,
        ai_tokens_used: 0,
      },
      assessment_limitations: [
        `Native TypeScript registry executed ${executedScannerIds.length} enabled scanner(s) out of ${totalImplemented} implemented executable modules (${failedScanners.length} failed, ${insufficientEvidenceScannerIds.length} insufficient evidence).`,
        `The remaining ${plan.selection.unavailableIds.length} module(s) (${plan.selection.unavailableIds.join(', ') || 'none'}) are registered as planned metadata only and did not execute.`,
        'SoVaEye never executes destructive tests, exploitation payloads, credential guessing, or unauthorized scope expansion.',
      ],
    };
  } finally {
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}
