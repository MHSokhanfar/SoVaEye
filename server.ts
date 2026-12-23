import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import dns from 'dns/promises';
import net from 'net';
import { fileURLToPath } from 'url';
import JSZip from 'jszip';
import PDFDocument from 'pdfkit';
import { createServer as createViteServer } from 'vite';
import {
  SafeNetworkError,
  inspectPinnedTlsCertificate,
  resolveAndValidateTarget,
  safeHttpRequest,
  stripIpBracketsAndZone,
  type ValidatedTargetResolution,
} from './src/network/safeHttpClient.ts';
import {
  AssessmentRequestError,
  InvalidModuleSettingsError,
  defaultScannerRegistry,
  executeAssessmentPlan,
  prepareAssessmentPlan,
  type ApiDiscoverySnapshot,
  type AuthorizedTargetContext,
  type DnsSecuritySnapshot,
  type GraphqlDiscoverySnapshot,
  type HttpMethodsSnapshot,
  type SecurityTxtSnapshot,
  type TlsCertificateSnapshot,
  type ValidatedHttpResponse,
  type XssCanarySnapshot,
} from './src/scanners/index.ts';
import {
  SpecValidationError,
  parseUntrustedStructuredSpec,
  redactSecretsInString,
} from './src/scanners/modules/specSafety.ts';
import {
  SUPPORTED_REPORT_EXPORT_FORMATS,
  buildFindingsCsvReport,
  buildMarkdownExecutiveReport,
  buildSarif210Report,
  renderReportHtml,
  sanitizeReportForExport,
} from './src/scanners/reportExport.ts';
import {
  ConnectionProfileError,
  CredentialManagerError,
  defaultAssessmentModuleRegistry,
  defaultInfrastructureRegistry,
  AD_BUNDLE_SCHEMA_ID,
  CLOUD_M365_BUNDLE_SCHEMA_ID,
  IDP_BUNDLE_SCHEMA_ID,
  KUBERNETES_BUNDLE_SCHEMA_ID,
  LEGACY_STORAGE_CONTRACT_SCHEMA_IDS,
  NETWORK_BUNDLE_SCHEMA_ID,
  STORAGE_BACKUP_BUNDLE_SCHEMA_ID,
  VMWARE_BUNDLE_SCHEMA_ID,
  summarizeAdOfflineBundleValidation,
  summarizeCloudM365OfflineBundleValidation,
  summarizeIdpOfflineBundleValidation,
  summarizeKubernetesOfflineBundleValidation,
  summarizeLinuxOfflineBundleValidation,
  summarizeNetworkOfflineBundleValidation,
  summarizeStorageBackupOfflineBundleValidation,
  summarizeVmwareOfflineBundleValidation,
  summarizeWindowsOfflineBundleValidation,
  WINDOWS_BUNDLE_SCHEMA_ID,
  ALLOWED_READONLY_OPERATIONS,
  SimulationError,
  SIMULATION_EVIDENCE_ORIGIN,
  SIMULATION_WARNING_BANNER,
  type AdapterImplementationStatus,
  type AssessmentExecutionMethod,
  type AssessmentModuleStatus,
  type AssessmentPlatformDomain,
  type InfrastructureConnectionProfile,
  type InfrastructureOperation,
  type PlatformFamilyId,
} from './src/infrastructure/index.ts';
import {
  AssessmentLifecycleError,
  BackupOperationError,
  FindingTriageValidationError,
  OperationalAlertError,
  applyBackupRetentionPolicy,
  applySecurityResponseHeaders,
  buildPilotReadinessSnapshot,
  createDatabaseBackup,
  createGlobalErrorHandler,
  createInstallationAdminRouter,
  createOperationalRuntime,
  createPerformanceAdminRouter,
  createReliabilityAdminRouter,
  createSelfHealthRouter,
  deleteDatabaseBackup,
  exportSanitizedConfiguration,
  formatPrometheusMetrics,
  getBackupRetentionPolicy,
  getBackupStorageSummary,
  listDatabaseBackups,
  resolveBackupPath,
  resolveSafeSourcePath,
  updateBackupRetentionPolicy,
  verifyDatabaseBackup,
} from './src/ops/index.ts';
import { buildInfrastructureAssessmentCompletedData } from './src/ops/eventProducerHelpers.ts';
import {
  AI_PROVIDER_DEFINITIONS,
  AiRuntimeError,
  ProviderValidationError,
  SecretVaultError,
  executeAiProviderJsonCompletion,
  resolveAiRuntimeExecutionTarget,
} from './src/ai/index.ts';
import {
  DELIVERY_LIFECYCLE_STATUSES,
  DeliveryError,
  type DeliveryLifecycleStatus,
} from './src/integrations/delivery/index.ts';
import {
  SOVAEYE_SLACK_EVENT_CATALOG,
  SlackIntegrationError,
} from './src/integrations/slack/index.ts';
import {
  createSplunkAdminRouter,
  createSplunkEsAdminRouter,
} from './src/integrations/splunk/index.ts';
import {
  clearSessionCookie,
  createAuthRouter,
  createIamAdminRouter,
  createRbacGuards,
  extractRequestMeta,
  parseTrustProxySetting,
  resolveRequestActor,
  type IamAugmentedRequest,
  type PermissionKey,
} from './src/iam/index.ts';
import { createComplianceRouter } from './src/compliance/index.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SOVAEYE_ROOT = path.resolve(__dirname, 'SoVaEye');

const runtime = createOperationalRuntime(process.env);
const {
  iamService,
  operatorAuth,
  credentialManager,
  connectionProfiles,
  adapterManager,
  assessmentModuleRunner,
  assessmentManager,
  simulationManager,
  aiProviders,
  deliveryEngine,
  slackIntegrations,
  splunkIntegrations,
  splunkEsIntegrations,
  auditLog,
  complianceService,
  riskAcceptanceService,
  driftService,
  complianceScheduler,
  remediationService,
  findingsTriageService,
} = runtime;
const rbacGuards = createRbacGuards(iamService, auditLog);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', parseTrustProxySetting(process.env));
app.use(express.json({ limit: '2mb' }));
app.use(runtime.performanceCollector.createRequestTimingMiddleware());

// Stage 7I + Stage 9K: Correlation ID, hardened HTTP security headers (CSP/HSTS/CORP), and shutdown gate
app.use((req, res, next) => {
  const rawCorrelation = req.headers['x-correlation-id'];
  const correlationId =
    typeof rawCorrelation === 'string' && /^[A-Za-z0-9._-]{4,64}$/.test(rawCorrelation.trim())
      ? rawCorrelation.trim()
      : crypto.randomUUID();
  res.locals.correlationId = correlationId;
  (req as IamAugmentedRequest).correlationId = correlationId;
  res.setHeader('X-Correlation-Id', correlationId);
  applySecurityResponseHeaders(req, res, {
    isProduction: runtime.config.isProduction,
    env: process.env,
  });
  if (
    runtime.isShuttingDown() &&
    req.path !== '/api/health' &&
    req.path !== '/api/ready'
  ) {
    res.status(503).json({
      error: 'Server is shutting down and not accepting new requests.',
      code: 'SERVER_SHUTTING_DOWN',
    });
    return;
  }
  if (
    runtime.backupRestoreCoordinator.isRestoreInProgress() &&
    req.path.startsWith('/api/') &&
    req.path !== '/api/health' &&
    req.path !== '/api/ready' &&
    req.path !== '/api/ops/backups/restore-history'
  ) {
    res.status(503).json({
      error: 'Database restore is currently in progress. API traffic is temporarily frozen until recovery verification completes.',
      code: 'RESTORE_IN_PROGRESS',
    });
    return;
  }
  next();
});

// Stage 8P — Enterprise IAM, First-Run Super Admin Bootstrap & RBAC APIs
app.use('/api/auth', createAuthRouter({ iamService, guards: rbacGuards }));
app.use('/api/iam', createIamAdminRouter({ iamService, guards: rbacGuards }));
// Stage 9G — Enterprise Installation, Configuration & Deployment Management APIs
app.use(
  '/api/admin/installation',
  createInstallationAdminRouter({
    installationConfig: runtime.installationConfig,
    guards: rbacGuards,
  })
);
// Stage 9H — Enterprise Reliability, Resilience & Fault-Tolerance Engineering APIs
app.use(
  '/api/admin/reliability',
  createReliabilityAdminRouter({
    reliabilityService: runtime.reliabilityService,
    guards: rbacGuards,
  })
);
// Stage 9I — Enterprise Performance, Capacity & Scalability Engineering APIs
app.use(
  '/api/admin/performance',
  createPerformanceAdminRouter({
    performanceService: runtime.performanceService,
    guards: rbacGuards,
  })
);
// Stage 9J + Stage 9K — Enterprise Self-Health Check, Diagnostics, Remediation & Security Posture APIs
app.use(
  '/api/admin/health',
  createSelfHealthRouter({
    selfHealthService: runtime.selfHealthService,
    securityPostureService: runtime.securityPostureService,
    guards: {
      requirePermission: rbacGuards.requirePermission,
      requireAnyPermission: rbacGuards.requireAnyPermission,
      getActorId: (req) => {
        const actor = (req as IamAugmentedRequest).iamActor;
        return actor?.username || actor?.userId || 'admin';
      },
      getCorrelationId: (req) =>
        (req as IamAugmentedRequest).correlationId || crypto.randomUUID(),
    },
  })
);

function authorizePermission(
  permission: PermissionKey,
  req: express.Request,
  res: express.Response
): { operatorId: string } | null {
  let allowed = false;
  rbacGuards.requirePermission(permission)(req, res, () => {
    allowed = true;
  });
  if (!allowed) return null;
  const actor = (req as IamAugmentedRequest).iamActor;
  return actor ? { operatorId: actor.username } : null;
}

function authorizeAnyPermission(
  permissions: readonly PermissionKey[],
  req: express.Request,
  res: express.Response
): { operatorId: string } | null {
  let allowed = false;
  rbacGuards.requireAnyPermission(permissions)(req, res, () => {
    allowed = true;
  });
  if (!allowed) return null;
  const actor = (req as IamAugmentedRequest).iamActor;
  return actor ? { operatorId: actor.username } : null;
}

function csvEscapeSafeCell(value: unknown): string {
  const raw = value === null || value === undefined ? '' : String(value);
  const formulaUnsafe = /^[\s]*[=+\-@\t\r]/.test(raw);
  const neutralized = formulaUnsafe ? `'${raw}` : raw;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

function getCorrelationId(res: express.Response): string {
  return String(res.locals.correlationId || crypto.randomUUID());
}

function getClientKey(req: express.Request): string {
  return String(req.ip || req.socket?.remoteAddress || 'unknown').slice(0, 120);
}

async function assertSafePublicUrl(rawUrl: string): Promise<ValidatedTargetResolution> {
  return resolveAndValidateTarget(rawUrl);
}

function sanitizeAssessmentError(err: unknown): {
  statusCode: number;
  code: string;
  message: string;
  existingAssessmentId?: string;
} {
  if (err instanceof AssessmentLifecycleError) {
    return {
      statusCode: err.statusCode,
      code: err.code,
      message: redactSecretsInString(err.message),
      ...(err.existingAssessmentId ? { existingAssessmentId: err.existingAssessmentId } : {}),
    };
  }
  if (err instanceof SafeNetworkError) {
    return {
      statusCode: err.statusCode,
      code: err.code,
      message: redactSecretsInString(err.publicMessage),
    };
  }
  if (err instanceof AssessmentRequestError) {
    return {
      statusCode: err.statusCode,
      code: err.code,
      message: redactSecretsInString(err.message),
    };
  }
  return {
    statusCode: 502,
    code: 'ASSESSMENT_FAILED',
    message: 'Unable to complete assessment for the specified target.',
  };
}

async function fetchValidatedPublicResponse(
  target: AuthorizedTargetContext,
  externalSignal: AbortSignal
): Promise<ValidatedHttpResponse> {
  const resp = await safeHttpRequest(target.url, {
    method: 'GET',
    headers: {
      Accept: 'text/html,application/json;q=0.9,*/*;q=0.8',
    },
    timeoutMs: 9000,
    maxResponseBytes: 200_000,
    truncateOnLimit: true,
    followRedirects: true,
    maxRedirects: 5,
    allowProtocolDowngrade: false,
    allowedDomains: target.allowedDomains,
    prevalidatedResolution: target.pinnedResolution,
    signal: externalSignal,
  });

  return {
    url: resp.url,
    statusCode: resp.statusCode,
    headers: resp.headers,
    headerValues: resp.headerValues,
    setCookieHeaders: resp.setCookieHeaders,
    body: resp.body,
    contentType: resp.contentType,
    fetchedAt: resp.fetchedAt,
    redirectResponses: resp.redirectResponses,
  };
}

async function fetchValidatedSecurityTxt(
  target: AuthorizedTargetContext,
  externalSignal: AbortSignal
): Promise<SecurityTxtSnapshot> {
  const candidates = [
    `${target.parsedUrl.origin}/.well-known/security.txt`,
    `${target.parsedUrl.origin}/security.txt`,
  ];
  const checkedUrls: string[] = [];
  let lastStatus: number | null = null;

  for (const url of candidates) {
    if (externalSignal.aborted) break;
    checkedUrls.push(url);
    try {
      const resp = await safeHttpRequest(url, {
        method: 'GET',
        headers: {
          Accept: 'text/plain,*/*;q=0.5',
        },
        timeoutMs: 5000,
        maxResponseBytes: 32_768,
        truncateOnLimit: true,
        followRedirects: true,
        maxRedirects: 5,
        allowProtocolDowngrade: false,
        allowedDomains: target.allowedDomains,
        prevalidatedResolution: target.pinnedResolution,
        signal: externalSignal,
      });
      lastStatus = resp.statusCode;
      if (resp.statusCode >= 200 && resp.statusCode < 300) {
        return {
          checkedUrls,
          present: true,
          url: resp.url,
          statusCode: resp.statusCode,
          contentType: resp.contentType,
          body: resp.body,
          fetchedAt: resp.fetchedAt,
        };
      }
    } catch {
      // Try next standard location within authorized origin
    }
  }

  return {
    checkedUrls,
    present: false,
    url: null,
    statusCode: lastStatus,
    body: '',
    fetchedAt: new Date().toISOString(),
  };
}

async function fetchValidatedHttpMethods(
  target: AuthorizedTargetContext,
  externalSignal: AbortSignal
): Promise<HttpMethodsSnapshot> {
  // Read-only OPTIONS request strictly pinned to the validated destination IP
  const resp = await safeHttpRequest(target.url, {
    method: 'OPTIONS',
    timeoutMs: 5000,
    maxResponseBytes: 16_384,
    truncateOnLimit: true,
    followRedirects: false,
    allowedDomains: target.allowedDomains,
    prevalidatedResolution: target.pinnedResolution,
    signal: externalSignal,
  });

  return {
    url: resp.url,
    optionsStatusCode: resp.statusCode,
    allowHeader: resp.headers['allow'] || null,
    accessControlAllowMethods: resp.headers['access-control-allow-methods'] || null,
    publicHeader: resp.headers['public'] || null,
    observedHeaders: resp.headers,
    fetchedAt: resp.fetchedAt,
  };
}

async function fetchValidatedApiDiscovery(
  target: AuthorizedTargetContext,
  externalSignal: AbortSignal
): Promise<ApiDiscoverySnapshot> {
  // Strictly bounded (max 3 read-only GETs), same-origin, IP-pinned via safeHttpRequest
  const candidates = [
    `${target.parsedUrl.origin}/openapi.json`,
    `${target.parsedUrl.origin}/swagger.json`,
    `${target.parsedUrl.origin}/v3/api-docs`,
  ];
  const checkedUrls: string[] = [];
  const discoveredSpecs: Array<ApiDiscoverySnapshot['discoveredSpecs'][number]> = [];
  const discoveredDocsUrls: string[] = [];
  const observedApiResponses: ValidatedHttpResponse[] = [];

  for (const url of candidates) {
    if (externalSignal.aborted) break;
    checkedUrls.push(url);
    try {
      const resp = await safeHttpRequest(url, {
        method: 'GET',
        headers: { Accept: 'application/json, application/yaml, text/yaml;q=0.8, */*;q=0.2' },
        timeoutMs: 4000,
        maxResponseBytes: 200_000,
        truncateOnLimit: true,
        followRedirects: true,
        maxRedirects: 3,
        allowProtocolDowngrade: false,
        allowedDomains: target.allowedDomains,
        prevalidatedResolution: target.pinnedResolution,
        signal: externalSignal,
      });
      if (resp.statusCode >= 200 && resp.statusCode < 300) {
        const trimmed = (resp.body || '').trim();
        const isSpec =
          (trimmed.startsWith('{') && /"(?:openapi|swagger)"\s*:/i.test(trimmed.slice(0, 600))) ||
          /^(?:openapi|swagger)\s*:\s*['"]?[23]\./m.test(trimmed.slice(0, 600));
        if (isSpec) {
          discoveredSpecs.push({
            url: resp.url,
            statusCode: resp.statusCode,
            contentType: resp.contentType,
            body: resp.body,
            headers: resp.headers,
          });
        } else if (/swagger-ui|redoc|rapidoc/i.test(trimmed)) {
          discoveredDocsUrls.push(resp.url);
        } else if ((resp.contentType || '').toLowerCase().includes('json')) {
          observedApiResponses.push({
            url: resp.url,
            statusCode: resp.statusCode,
            headers: resp.headers,
            headerValues: resp.headerValues,
            setCookieHeaders: resp.setCookieHeaders,
            body: resp.body,
            contentType: resp.contentType,
            fetchedAt: resp.fetchedAt,
          });
        }
      }
    } catch {
      // Non-fatal bounded discovery probe
    }
  }

  return {
    checkedUrls,
    discoveredSpecs,
    discoveredDocsUrls,
    observedApiResponses,
    fetchedAt: new Date().toISOString(),
  };
}

async function fetchValidatedGraphqlDiscovery(
  target: AuthorizedTargetContext,
  externalSignal: AbortSignal
): Promise<GraphqlDiscoverySnapshot> {
  // Strictly bounded (max 2 read-only requests: OPTIONS + GET {__typename}), IP-pinned, zero mutations, zero expensive introspection queries
  const endpointUrl = `${target.parsedUrl.origin}/graphql`;
  const checkedUrls: string[] = [];
  const detectedEndpoints: string[] = [];
  const observedResponses: ValidatedHttpResponse[] = [];

  if (!externalSignal.aborted) {
    checkedUrls.push(endpointUrl);
    try {
      const optResp = await safeHttpRequest(endpointUrl, {
        method: 'OPTIONS',
        timeoutMs: 4000,
        maxResponseBytes: 16_384,
        truncateOnLimit: true,
        followRedirects: false,
        allowedDomains: target.allowedDomains,
        prevalidatedResolution: target.pinnedResolution,
        signal: externalSignal,
      });
      if (optResp.statusCode < 404) {
        detectedEndpoints.push(optResp.url);
      }
    } catch {
      // Non-fatal
    }
  }

  if (!externalSignal.aborted) {
    const getUrl = `${endpointUrl}?query=%7B__typename%7D`;
    checkedUrls.push(getUrl);
    try {
      const getResp = await safeHttpRequest(getUrl, {
        method: 'GET',
        headers: { Accept: 'application/json, text/html;q=0.5' },
        timeoutMs: 4000,
        maxResponseBytes: 100_000,
        truncateOnLimit: true,
        followRedirects: false,
        allowedDomains: target.allowedDomains,
        prevalidatedResolution: target.pinnedResolution,
        signal: externalSignal,
      });
      if (getResp.statusCode < 404 && !detectedEndpoints.includes(endpointUrl)) {
        detectedEndpoints.push(endpointUrl);
      }
      observedResponses.push({
        url: getResp.url,
        statusCode: getResp.statusCode,
        headers: getResp.headers,
        headerValues: getResp.headerValues,
        setCookieHeaders: getResp.setCookieHeaders,
        body: getResp.body,
        contentType: getResp.contentType,
        fetchedAt: getResp.fetchedAt,
      });
    } catch {
      // Non-fatal
    }
  }

  return {
    checkedUrls,
    detectedEndpoints,
    observedResponses,
    introspectionProbeAttempted: false,
    introspectionEnabled: null,
    introspectionData: null,
    fetchedAt: new Date().toISOString(),
  };
}

const SENSITIVE_CANARY_PARAM_RE =
  /(?:token|auth|session|sid|csrf|xsrf|nonce|password|passwd|pwd|secret|key|jwt|sig|signature|code|state|email|phone)/i;

async function fetchValidatedXssCanary(
  target: AuthorizedTargetContext,
  primaryResponse: ValidatedHttpResponse,
  externalSignal: AbortSignal
): Promise<XssCanarySnapshot> {
  // Strictly bounded (max 3 read-only GETs), same-origin, IP-pinned via safeHttpRequest,
  // using an inert lowercase alphanumeric marker matching /^[a-z0-9]{12,24}$/ (zero HTML/JS/metacharacters).
  const marker = `sovaeyexss${crypto.randomBytes(5).toString('hex')}`;
  const candidates: Array<{ url: URL; paramName: string }> = [];
  const seenKeys = new Set<string>();

  const pushCandidate = (candidateUrl: URL, paramName: string) => {
    if (candidates.length >= 3) return;
    if (candidateUrl.origin !== target.parsedUrl.origin) return;
    if (!paramName || !/^[a-zA-Z0-9_.-]{1,40}$/.test(paramName)) return;
    if (SENSITIVE_CANARY_PARAM_RE.test(paramName)) return;
    const dedupeKey = `${candidateUrl.pathname}?${paramName.toLowerCase()}`;
    if (seenKeys.has(dedupeKey)) return;
    seenKeys.add(dedupeKey);
    const probeUrl = new URL(candidateUrl.toString());
    probeUrl.searchParams.set(paramName, marker);
    candidates.push({ url: probeUrl, paramName });
  };

  for (const [paramName] of target.parsedUrl.searchParams.entries()) {
    pushCandidate(target.parsedUrl, paramName);
  }

  const hrefRe = /<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']/gi;
  let hrefMatch: RegExpExecArray | null;
  while (candidates.length < 3 && (hrefMatch = hrefRe.exec(primaryResponse.body || '')) !== null) {
    const rawHref = hrefMatch[1].trim();
    if (!rawHref.includes('?') || /^(?:javascript|mailto|tel|data):/i.test(rawHref)) continue;
    try {
      const resolved = new URL(rawHref, target.parsedUrl.origin);
      if (resolved.origin !== target.parsedUrl.origin) continue;
      for (const [paramName] of resolved.searchParams.entries()) {
        pushCandidate(resolved, paramName);
      }
    } catch {
      // Ignore malformed relative href
    }
  }

  if (candidates.length === 0) {
    return {
      probed: false,
      probes: [],
      skippedReason: 'No existing non-sensitive same-origin GET query parameters were observed to probe.',
      fetchedAt: new Date().toISOString(),
    };
  }

  const probes: Array<XssCanarySnapshot['probes'][number]> = [];
  for (const candidate of candidates) {
    if (externalSignal.aborted) break;
    try {
      const resp = await safeHttpRequest(candidate.url.toString(), {
        method: 'GET',
        headers: { Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5' },
        timeoutMs: 4000,
        maxResponseBytes: 150_000,
        truncateOnLimit: true,
        followRedirects: false,
        allowProtocolDowngrade: false,
        allowedDomains: target.allowedDomains,
        prevalidatedResolution: target.pinnedResolution,
        signal: externalSignal,
      });
      const body = resp.body || '';
      probes.push({
        url: resp.url,
        parameterName: candidate.paramName,
        marker,
        statusCode: resp.statusCode,
        contentType: resp.contentType,
        reflected: body.includes(marker),
        responseBody: body,
        headers: resp.headers,
      });
    } catch {
      // Non-fatal bounded read-only canary probe
    }
  }

  return {
    probed: probes.length > 0,
    probes,
    skippedReason: probes.length === 0 ? 'Bounded inert canary probes did not complete.' : undefined,
    fetchedAt: new Date().toISOString(),
  };
}

async function inspectValidatedTlsCertificate(
  target: AuthorizedTargetContext,
  externalSignal: AbortSignal
): Promise<TlsCertificateSnapshot> {
  return inspectPinnedTlsCertificate(target.url, {
    timeoutMs: 4000,
    signal: externalSignal,
    prevalidatedResolution: target.pinnedResolution,
  });
}

async function withDnsTimeout<T>(promise: Promise<T>, timeoutMs = 4000): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error('DNS query timeout')), timeoutMs);
  });
  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function inspectValidatedDnsRecords(
  target: AuthorizedTargetContext,
  dkimSelectors: readonly string[],
  externalSignal: AbortSignal
): Promise<DnsSecuritySnapshot> {
  const inspectedAt = new Date().toISOString();
  const domain = stripIpBracketsAndZone(target.hostname).replace(/\.+$/, '');
  if (!domain || net.isIP(domain) || externalSignal.aborted) {
    return {
      available: false,
      unavailableReason: net.isIP(domain)
        ? 'Target is an IP address rather than a DNS domain; SPF/DMARC/DKIM checks do not apply.'
        : 'DNS snapshot aborted.',
      domain,
      txtRecords: [],
      dmarcRecords: [],
      dkimRecords: {},
      inspectedAt,
    };
  }

  const safeResolveTxt = async (host: string): Promise<string[]> => {
    if (externalSignal.aborted) return [];
    try {
      const rows = await withDnsTimeout(dns.resolveTxt(host), 4000);
      return rows.map((chunks) => chunks.join(''));
    } catch {
      return [];
    }
  };

  const txtRecords = await safeResolveTxt(domain);
  const dmarcRecords = await safeResolveTxt(`_dmarc.${domain}`);

  const resolveCaaBounded = async (
    targetDomain: string
  ): Promise<{
    records: string[];
    status: 'ok' | 'empty' | 'error' | 'timeout' | 'not_checked';
    error: string | null;
  }> => {
    if (externalSignal.aborted) {
      return { records: [], status: 'not_checked', error: 'DNS lookup aborted' };
    }
    try {
      const caa = await withDnsTimeout(dns.resolveCaa(targetDomain), 4000);
      const formatted = caa.map((entry) =>
        `${entry.critical ?? 0} ${entry.issue || entry.issuewild || entry.iodef || ''}`.trim()
      );
      return {
        records: formatted,
        status: formatted.length > 0 ? 'ok' : 'empty',
        error: null,
      };
    } catch (err: any) {
      const code = String(err?.code || '').toUpperCase();
      if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'NODATA' || code === 'NXDOMAIN') {
        return { records: [], status: 'empty', error: null };
      }
      const isTimeout =
        /timeout/i.test(String(err?.message || '')) || code === 'ETIMEOUT';
      return {
        records: [],
        status: isTimeout ? 'timeout' : 'error',
        error: isTimeout ? 'CAA query timed out' : code ? `DNS CAA lookup error (${code})` : 'DNS CAA lookup error',
      };
    }
  };

  const caaResult = await resolveCaaBounded(domain);
  const labels = domain.split('.').filter(Boolean);
  let parentDomain: string | null = null;
  let parentCaaRecords: string[] = [];
  let parentCaaStatus: 'ok' | 'empty' | 'error' | 'timeout' | 'not_checked' = 'not_checked';

  // Bounded 1-hop apex/parent domain CAA check when assessing a subdomain with no direct CAA record
  if (caaResult.status === 'empty' && labels.length >= 3 && !externalSignal.aborted) {
    parentDomain = labels.slice(1).join('.');
    const parentResult = await resolveCaaBounded(parentDomain);
    parentCaaRecords = parentResult.records;
    parentCaaStatus = parentResult.status;
  }

  // Strictly query ONLY explicitly configured known DKIM selectors (never enumerate)
  const dkimRecords: Record<string, string[]> = {};
  for (const rawSel of dkimSelectors.slice(0, 5)) {
    const sel = rawSel.trim();
    if (!/^[a-zA-Z0-9._-]{1,63}$/.test(sel)) continue;
    if (externalSignal.aborted) break;
    dkimRecords[sel] = await safeResolveTxt(`${sel}._domainkey.${domain}`);
  }

  return {
    available: true,
    domain,
    txtRecords,
    dmarcRecords,
    dkimRecords,
    caaRecords: caaResult.records,
    caaStatus: caaResult.status,
    caaError: caaResult.error,
    parentDomain,
    parentCaaRecords,
    parentCaaStatus,
    inspectedAt,
  };
}

function listPythonFiles(dir: string, root: string): Array<{ path: string; size: number; group: string }> {
  const results: Array<{ path: string; size: number; group: string }> = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    if (entry.name === '__pycache__' || entry.name === '.pytest_cache' || entry.name === '.venv') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listPythonFiles(full, root));
    } else if (entry.isFile() && entry.name !== '.gitkeep') {
      const rel = path.relative(root, full).split(path.sep).join('/');
      const group = rel.includes('/') ? rel.split('/')[0] : 'root';
      results.push({ path: rel, size: fs.statSync(full).size, group });
    }
  }
  return results.sort((a, b) => a.path.localeCompare(b.path));
}

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    state: 'healthy',
    app: 'SoVaEye',
    version: '1.0.1',
    uptimeSeconds: Math.floor((Date.now() - runtime.startedAtMs) / 1000),
  });
});

app.get('/api/ready', (_req, res) => {
  const readiness = runtime.getReadiness();
  const state = readiness.ready
    ? 'healthy'
    : runtime.backupRestoreCoordinator.isRestoreInProgress()
      ? 'degraded'
      : 'unhealthy';
  res.status(readiness.ready ? 200 : 503).json({
    ready: readiness.ready,
    state,
    app: 'SoVaEye',
    version: '1.0.1',
    checks: readiness.checks,
  });
});

app.get('/api/ops/diagnostics', (req, res) => {
  const operator = authorizePermission('system.operations.view', req, res);
  if (!operator) return;
  res.json(runtime.getDiagnostics());
});

// ============================================================================
// Stage 9C — Unified Operational Health, Bounded Metrics & Alerting APIs
// ============================================================================

app.get('/api/ops/health/summary', (req, res) => {
  const operator = authorizePermission('system.operations.view', req, res);
  if (!operator) return;
  res.json(runtime.getUnifiedHealth());
});

app.get('/api/ops/metrics', (req, res) => {
  const operator = authorizePermission('system.operations.view', req, res);
  if (!operator) return;
  const format =
    typeof req.query.format === 'string' ? req.query.format.trim().toLowerCase() : 'json';
  const metrics = runtime.getOperationalMetrics(false);
  if (format === 'prometheus') {
    const health = runtime.getUnifiedHealth();
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(formatPrometheusMetrics(health, metrics));
    return;
  }
  res.json(metrics);
});

app.get('/api/ops/alerts', (req, res) => {
  const operator = authorizePermission('system.operations.view', req, res);
  if (!operator) return;
  const rawLimit = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 50;
  const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(200, rawLimit) : 50;
  res.json(runtime.operationalAlerting.getOverview(limit));
});

app.get('/api/ops/alerts/config', (req, res) => {
  const operator = authorizePermission('system.operations.view', req, res);
  if (!operator) return;
  res.json({
    config: runtime.operationalAlerting.getConfig(),
    deliveryAllowedHosts: runtime.deliveryEngine.getSanitizedConfig().allowedHosts,
  });
});

app.put('/api/ops/alerts/config', (req, res) => {
  const operator = authorizePermission('system.operations.manage', req, res);
  if (!operator) return;
  try {
    const updated = runtime.operationalAlerting.updateConfig(
      req.body ?? {},
      operator.operatorId,
      getCorrelationId(res)
    );
    res.json({
      config: updated,
      deliveryAllowedHosts: runtime.deliveryEngine.getSanitizedConfig().allowedHosts,
    });
  } catch (err) {
    if (err instanceof OperationalAlertError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Unable to update alert configuration.',
      code: 'INVALID_ALERT_CONFIG',
    });
  }
});

app.post('/api/ops/alerts/evaluate', (req, res) => {
  const operator = authorizePermission('system.operations.manage', req, res);
  if (!operator) return;
  const result = runtime.evaluateOperationalAlerts({
    actorId: operator.operatorId,
    correlationId: getCorrelationId(res),
    recordMetricsPoint: true,
  });
  res.json({
    evaluation: result,
    overview: runtime.operationalAlerting.getOverview(50),
  });
});

app.post('/api/ops/alerts/:alertId/acknowledge', (req, res) => {
  const operator = authorizePermission('system.operations.manage', req, res);
  if (!operator) return;
  const alertId = String(req.params.alertId ?? '').trim();
  if (!alertId || alertId.length > 96) {
    res.status(400).json({ error: 'Invalid alertId parameter.', code: 'INVALID_ALERT_ID' });
    return;
  }
  try {
    const alert = runtime.operationalAlerting.acknowledgeAlert(
      alertId,
      operator.operatorId,
      getCorrelationId(res)
    );
    res.json({ alert });
  } catch (err) {
    if (err instanceof OperationalAlertError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Unable to acknowledge alert.',
      code: 'ALERT_ACKNOWLEDGE_FAILED',
    });
  }
});

app.get('/api/audit-events/integrity', (req, res) => {
  const operator = authorizePermission('audit.verify', req, res);
  if (!operator) return;
  const result = auditLog.verifyIntegrity();
  try {
    auditLog.recordCritical({
      actorId: operator.operatorId,
      action: 'audit.integrity_verified',
      operationCategory: 'audit_governance',
      targetResource: 'audit_events:hash_chain',
      targetType: 'audit_chain',
      targetId: String(result.lastSequence ?? 0),
      outcome: result.valid ? 'success' : 'failure',
      authorizationDecision: 'allowed',
      sourceComponent: 'sovaeye:audit_integrity',
      correlationId: getCorrelationId(res),
      metadata: {
        valid: result.valid,
        totalRecords: result.totalRecords,
        verifiedRecords: result.verifiedRecords,
        criticalAnomalyCount: result.criticalAnomalyCount,
        warningCount: result.warningCount,
      },
    });
  } catch {
    // Even if verification recording fails, return the integrity diagnosis transparently
  }
  res.json({ integrity: result });
});

app.get('/api/audit-events', (req, res) => {
  const operator = authorizePermission('audit.view', req, res);
  if (!operator) return;
  const action =
    typeof req.query.action === 'string' && req.query.action.trim()
      ? req.query.action.trim()
      : undefined;
  const actionPrefix =
    typeof req.query.actionPrefix === 'string' && req.query.actionPrefix.trim()
      ? req.query.actionPrefix.trim()
      : undefined;
  const operationCategory =
    typeof req.query.operationCategory === 'string' &&
    [
      'iam',
      'rbac',
      'compliance',
      'compliance_governance',
      'compliance_scheduling',
      'remediation',
      'risk_acceptance',
      'governance_risk_acceptance',
      'audit',
      'audit_governance',
      'backup',
      'assessment',
      'simulation',
      'integration',
      'ai_provider',
      'system',
      'general',
    ].includes(req.query.operationCategory)
      ? (req.query.operationCategory as NonNullable<Parameters<typeof auditLog.list>[0]>['operationCategory'])
      : undefined;
  const actorId =
    typeof req.query.actorId === 'string' && req.query.actorId.trim()
      ? req.query.actorId.trim()
      : undefined;
  const targetResource =
    typeof req.query.targetResource === 'string' && req.query.targetResource.trim()
      ? req.query.targetResource.trim()
      : undefined;
  const fromUtc =
    typeof req.query.fromUtc === 'string' && req.query.fromUtc.trim()
      ? req.query.fromUtc.trim()
      : undefined;
  const toUtc =
    typeof req.query.toUtc === 'string' && req.query.toUtc.trim()
      ? req.query.toUtc.trim()
      : undefined;
  const outcome =
    typeof req.query.outcome === 'string' &&
    ['success', 'failure', 'denied', 'cancelled', 'timed_out'].includes(req.query.outcome)
      ? (req.query.outcome as 'success' | 'failure' | 'denied' | 'cancelled' | 'timed_out')
      : undefined;
  const correlationId =
    typeof req.query.correlationId === 'string' && req.query.correlationId.trim()
      ? req.query.correlationId.trim()
      : undefined;
  const limit = req.query.limit ? Number(req.query.limit) : 100;
  const offset = req.query.offset ? Number(req.query.offset) : 0;
  const events = auditLog.list({
    action,
    actionPrefix,
    operationCategory,
    actorId,
    targetResource,
    fromUtc,
    toUtc,
    outcome,
    correlationId,
    limit,
    offset,
  });
  res.json({
    count: events.length,
    summary: auditLog.getSummary(),
    events,
  });
});

app.get('/api/audit-events/export', (req, res) => {
  const operator = authorizePermission('audit.export', req, res);
  if (!operator) return;
  const format =
    typeof req.query.format === 'string' && req.query.format.trim().toLowerCase() === 'csv'
      ? 'csv'
      : 'json';
  const action =
    typeof req.query.action === 'string' && req.query.action.trim()
      ? req.query.action.trim()
      : undefined;
  const actionPrefix =
    typeof req.query.actionPrefix === 'string' && req.query.actionPrefix.trim()
      ? req.query.actionPrefix.trim()
      : undefined;
  const actorId =
    typeof req.query.actorId === 'string' && req.query.actorId.trim()
      ? req.query.actorId.trim()
      : undefined;
  const outcome =
    typeof req.query.outcome === 'string' &&
    ['success', 'failure', 'denied', 'cancelled', 'timed_out'].includes(req.query.outcome)
      ? (req.query.outcome as 'success' | 'failure' | 'denied' | 'cancelled' | 'timed_out')
      : undefined;
  const limit = Math.min(Math.max(Number(req.query.limit ?? 500) || 500, 1), 2000);
  const events = auditLog.list({
    action,
    actionPrefix,
    actorId,
    outcome,
    limit,
    offset: 0,
  });

  auditLog.recordCritical({
    actorId: operator.operatorId,
    action: 'audit.exported',
    operationCategory: 'audit_governance',
    targetResource: `audit_events:${format}`,
    targetType: 'audit_export',
    targetId: format,
    outcome: 'success',
    authorizationDecision: 'allowed',
    sourceComponent: 'sovaeye:audit_export',
    correlationId: getCorrelationId(res),
    metadata: { format, exportedCount: events.length },
  });

  if (format === 'csv') {
    const header = [
      'sequence_number',
      'event_id',
      'timestamp_utc',
      'actor_id',
      'action',
      'operation_category',
      'target_resource',
      'outcome',
      'authorization_decision',
      'correlation_id',
      'prev_hash',
      'record_hash',
      'metadata_json',
    ].join(',');
    const lines = events.map((ev) =>
      [
        csvEscapeSafeCell(ev.sequenceNumber),
        csvEscapeSafeCell(ev.eventId),
        csvEscapeSafeCell(ev.timestampUtc),
        csvEscapeSafeCell(ev.actorId),
        csvEscapeSafeCell(ev.action),
        csvEscapeSafeCell(ev.operationCategory),
        csvEscapeSafeCell(ev.targetResource),
        csvEscapeSafeCell(ev.outcome),
        csvEscapeSafeCell(ev.authorizationDecision),
        csvEscapeSafeCell(ev.correlationId),
        csvEscapeSafeCell(ev.prevHash),
        csvEscapeSafeCell(ev.recordHash),
        csvEscapeSafeCell(JSON.stringify(ev.metadata ?? {})),
      ].join(',')
    );
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_audit_events.csv"');
    res.send([header, ...lines].join('\n'));
    return;
  }

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_audit_events.json"');
  res.send(
    JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        exportedBy: operator.operatorId,
        count: events.length,
        events,
      },
      null,
      2
    )
  );
});

// Stage 9D + 9E: Enterprise Compliance, Continuous Scheduling, Drift & Remediation Governance API
app.use(
  '/api/compliance',
  createComplianceRouter({
    iamService,
    auditLog,
    complianceService,
    riskAcceptanceService,
    driftService,
    complianceScheduler,
    remediationService,
  })
);

app.post('/api/ops/backup', async (req, res) => {
  const operator = authorizePermission('backups.create', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const label =
    typeof req.body?.label === 'string' && req.body.label.trim()
      ? req.body.label.trim()
      : 'operator';
  const backupStartMs = Date.now();
  try {
    const { manifest } = await createDatabaseBackup(
      runtime.db,
      runtime.config.backupDir,
      label,
      { vault: runtime.secretVault }
    );
    runtime.performanceCollector.recordWorkloadExecution(
      'backup',
      Date.now() - backupStartMs,
      'success'
    );
    auditLog.record({
      actorId: operator.operatorId,
      action: 'ops.backup_created',
      targetResource: `backup:${manifest.backupId}`,
      outcome: 'success',
      correlationId,
      metadata: {
        fileName: manifest.fileName,
        formatVersion: manifest.formatVersion,
        appVersion: manifest.appVersion,
        schemaVersion: manifest.schemaVersion,
        sizeBytes: manifest.sizeBytes,
        sha256: manifest.sha256,
        requiresSecretVaultKey: Boolean(
          manifest.encryptionSummary?.requiresSecretVaultKey
        ),
        encryptedRecords:
          manifest.encryptionSummary?.encryptedRecordCounts.totalEncryptedRecords ?? 0,
      },
    });
    res.status(201).json({ manifest });
  } catch (err) {
    const errorCode =
      err instanceof BackupOperationError ? err.code : 'BACKUP_FAILED';
    const statusCode =
      err instanceof BackupOperationError ? err.statusCode : 500;
    auditLog.record({
      actorId: operator.operatorId,
      action: 'ops.backup_created',
      targetResource: 'backup:database',
      outcome: 'failure',
      correlationId,
      metadata: {
        errorCode,
        error: err instanceof Error ? err.message : 'Backup failed',
      },
    });
    res.status(statusCode).json({
      error:
        err instanceof BackupOperationError
          ? err.message
          : 'Unable to create verified database backup.',
      code: errorCode,
    });
  }
});

app.get('/api/ops/backups', (req, res) => {
  const operator = authorizePermission('backups.view', req, res);
  if (!operator) return;
  const activeRestoreFileName =
    runtime.backupRestoreCoordinator.getActiveRestoreFileName();
  const backups = listDatabaseBackups(runtime.config.backupDir, {
    activeRestoreFileName,
    includePartial: true,
  });
  const summary = getBackupStorageSummary(runtime.config.backupDir, {
    activeRestoreFileName,
  });
  const retentionPolicy = getBackupRetentionPolicy(runtime.db);
  const vaultStatus = runtime.secretVault.getStatus();
  res.json({
    count: backups.length,
    backupDirConfigured: Boolean(runtime.config.backupDir),
    backups,
    summary,
    retentionPolicy,
    secretVaultStatus: {
      configured: vaultStatus.configured,
      valid: vaultStatus.valid,
      keyFingerprint: vaultStatus.keyFingerprint,
      previousKeyConfigured: vaultStatus.previousKeyConfigured,
      algorithm: vaultStatus.algorithm,
      externalKmsIntegrated: vaultStatus.externalKmsIntegrated,
      configurationError: vaultStatus.configurationError,
    },
  });
});

app.get('/api/ops/backups/retention', (req, res) => {
  const operator = authorizePermission('backups.view', req, res);
  if (!operator) return;
  const policy = getBackupRetentionPolicy(runtime.db);
  res.json({ policy });
});

app.put('/api/ops/backups/retention', (req, res) => {
  const operator = authorizePermission('backups.create', req, res);
  if (!operator) return;
  const opsOperator = authorizePermission('system.operations.manage', req, res);
  if (!opsOperator) return;
  const correlationId = getCorrelationId(res);
  try {
    const updated = updateBackupRetentionPolicy(
      runtime.db,
      {
        enabled: req.body?.enabled,
        maxBackupCount: req.body?.maxBackupCount,
        maxBackupAgeDays: req.body?.maxBackupAgeDays,
        maxTotalBytes: req.body?.maxTotalBytes,
      },
      operator.operatorId
    );
    auditLog.record({
      actorId: operator.operatorId,
      action: 'ops.backup_retention_updated',
      targetResource: 'backup:retention_policy',
      outcome: 'success',
      correlationId,
      metadata: {
        enabled: updated.enabled,
        maxBackupCount: updated.maxBackupCount,
        maxBackupAgeDays: updated.maxBackupAgeDays,
        maxTotalBytes: updated.maxTotalBytes,
      },
    });
    res.json({ policy: updated });
  } catch (err) {
    const statusCode =
      err instanceof BackupOperationError ? err.statusCode : 400;
    const code =
      err instanceof BackupOperationError ? err.code : 'INVALID_RETENTION_POLICY';
    res.status(statusCode).json({
      error: err instanceof Error ? err.message : 'Invalid retention policy.',
      code,
    });
  }
});

app.post('/api/ops/backups/retention/apply', (req, res) => {
  const dryRun = Boolean(req.body?.dryRun);
  const operator = dryRun
    ? authorizePermission('backups.view', req, res)
    : authorizePermission('backups.restore', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const activeRestoreFileName =
      runtime.backupRestoreCoordinator.getActiveRestoreFileName();
    const policy = getBackupRetentionPolicy(runtime.db);
    const backups = listDatabaseBackups(runtime.config.backupDir, {
      activeRestoreFileName,
      includePartial: true,
    });
    const evaluation = applyBackupRetentionPolicy({
      backupDir: runtime.config.backupDir,
      backups,
      policy,
      resolveConfined: resolveBackupPath,
      activeRestoreFileName,
      dryRun,
    });
    auditLog.record({
      actorId: operator.operatorId,
      action: dryRun ? 'ops.backup_retention_previewed' : 'ops.backup_retention_applied',
      targetResource: 'backup:retention_policy',
      outcome: 'success',
      correlationId,
      metadata: {
        dryRun,
        deletedCount: evaluation.deletedFiles.length,
        deletedFiles: evaluation.deletedFiles,
        retainedCount: evaluation.retainedCount,
        freedBytes: evaluation.freedBytes,
        protectedBackupIds: evaluation.protectedBackupIds,
      },
    });
    res.json({ evaluation });
  } catch (err) {
    const statusCode =
      err instanceof BackupOperationError ? err.statusCode : 500;
    const code =
      err instanceof BackupOperationError ? err.code : 'RETENTION_APPLY_FAILED';
    res.status(statusCode).json({
      error: err instanceof Error ? err.message : 'Failed to apply retention policy.',
      code,
    });
  }
});

app.get('/api/ops/backups/restore-history', (req, res) => {
  const operator = authorizePermission('backups.view', req, res);
  if (!operator) return;
  const rawLimit = Number(req.query.limit ?? 50);
  const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(200, Math.floor(rawLimit))) : 50;
  const history = runtime.backupRestoreCoordinator.getRestoreHistory(limit);
  res.json({
    count: history.length,
    restoreInProgress: runtime.backupRestoreCoordinator.isRestoreInProgress(),
    activeRestoreFileName: runtime.backupRestoreCoordinator.getActiveRestoreFileName(),
    history,
  });
});

// ============================================================================
// Stage 9B — Automated Backup Scheduling & Off-Site Disaster Recovery APIs
// ============================================================================

app.get('/api/ops/backups/schedule', (req, res) => {
  const operator = authorizePermission('backups.view', req, res);
  if (!operator) return;
  const rawLimit = Number(req.query.limit ?? 25);
  const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(200, Math.floor(rawLimit))) : 25;
  res.json({
    status: runtime.backupScheduler.getStatus(),
    history: runtime.backupScheduler.getHistory(limit),
  });
});

app.put('/api/ops/backups/schedule', (req, res) => {
  const operator = authorizePermission('backups.create', req, res);
  if (!operator) return;
  const opsOperator = authorizePermission('system.operations.manage', req, res);
  if (!opsOperator) return;
  const correlationId = getCorrelationId(res);
  try {
    const config = runtime.backupScheduler.updateConfig(
      {
        enabled: req.body?.enabled,
        frequency: req.body?.frequency,
        dayOfWeek: req.body?.dayOfWeek,
        hour: req.body?.hour,
        minute: req.body?.minute,
        timezone: req.body?.timezone,
        enforceLocalRetention: req.body?.enforceLocalRetention,
        replicateToRemote: req.body?.replicateToRemote,
        enforceRemoteRetention: req.body?.enforceRemoteRetention,
        missedRunPolicy: req.body?.missedRunPolicy,
        executionTimeoutMs: req.body?.executionTimeoutMs,
      },
      operator.operatorId,
      correlationId
    );
    res.json({
      config,
      status: runtime.backupScheduler.getStatus(),
    });
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 400).json({
      error: err instanceof Error ? err.message : 'Invalid backup schedule configuration.',
      code: err instanceof BackupOperationError ? err.code : 'INVALID_SCHEDULE_CONFIG',
    });
  }
});

app.post('/api/ops/backups/schedule/run-now', async (req, res) => {
  const operator = authorizePermission('backups.create', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const label =
    typeof req.body?.label === 'string' && req.body.label.trim()
      ? req.body.label.trim()
      : undefined;
  try {
    const run = await runtime.backupScheduler.executeScheduledRun({
      trigger: 'manual_run_now',
      actorId: operator.operatorId,
      correlationId,
      label,
    });
    const statusCode =
      run.status === 'succeeded'
        ? 201
        : run.status === 'skipped_locked' || run.status === 'skipped_restore_in_progress'
          ? 409
          : 502;
    res.status(statusCode).json({
      run,
      status: runtime.backupScheduler.getStatus(),
    });
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 500).json({
      error: err instanceof Error ? err.message : 'Scheduled backup run failed.',
      code: err instanceof BackupOperationError ? err.code : 'SCHEDULED_BACKUP_FAILED',
    });
  }
});

app.get('/api/ops/backups/remote/config', (req, res) => {
  const operator = authorizePermission('backups.view', req, res);
  if (!operator) return;
  res.json({
    remoteStatus: runtime.backupReplicationManager.getSanitizedRemoteStatus(),
    replicationInProgress: runtime.backupReplicationManager.isReplicationInProgress(),
    activeReplicationBackupId:
      runtime.backupReplicationManager.getActiveReplicationBackupId(),
  });
});

app.put('/api/ops/backups/remote/config', (req, res) => {
  const operator = authorizePermission('backups.create', req, res);
  if (!operator) return;
  const opsOperator = authorizePermission('system.operations.manage', req, res);
  if (!opsOperator) return;
  try {
    const remoteStatus = runtime.backupReplicationManager.updateRemoteStorageConfig(
      {
        enabled: req.body?.enabled,
        endpointUrl: req.body?.endpointUrl,
        region: req.body?.region,
        bucket: req.body?.bucket,
        prefix: req.body?.prefix,
        forcePathStyle: req.body?.forcePathStyle,
        allowPrivateNetwork: req.body?.allowPrivateNetwork,
        allowedInternalHosts: req.body?.allowedInternalHosts,
        allowedPrivateIpv4Cidrs: req.body?.allowedPrivateIpv4Cidrs,
        connectTimeoutMs: req.body?.connectTimeoutMs,
        requestTimeoutMs: req.body?.requestTimeoutMs,
        maxTransferBytes: req.body?.maxTransferBytes,
        maxRetryAttempts: req.body?.maxRetryAttempts,
        accessKeyId: req.body?.accessKeyId,
        secretAccessKey: req.body?.secretAccessKey,
        sessionToken: req.body?.sessionToken,
        clearStoredCredentials: req.body?.clearStoredCredentials,
      },
      operator.operatorId
    );
    res.json({ remoteStatus });
  } catch (err) {
    if (err instanceof SecretVaultError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    res.status(err instanceof BackupOperationError ? err.statusCode : 400).json({
      error: err instanceof Error ? err.message : 'Invalid remote backup storage configuration.',
      code: err instanceof BackupOperationError ? err.code : 'REMOTE_CONFIG_INVALID',
    });
  }
});

app.post('/api/ops/backups/remote/test', async (req, res) => {
  const operator = authorizePermission('backups.create', req, res);
  if (!operator) return;
  const opsOperator = authorizePermission('system.operations.manage', req, res);
  if (!opsOperator) return;
  const correlationId = getCorrelationId(res);
  try {
    const capabilities =
      await runtime.backupReplicationManager.testConnectionAndCapabilities(
        operator.operatorId,
        correlationId
      );
    res.json({
      capabilities,
      remoteStatus: runtime.backupReplicationManager.getSanitizedRemoteStatus(),
    });
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 502).json({
      error: err instanceof Error ? err.message : 'Remote storage connectivity test failed.',
      code: err instanceof BackupOperationError ? err.code : 'REMOTE_TEST_FAILED',
    });
  }
});

app.get('/api/ops/backups/remote/inventory', async (req, res) => {
  const operator = authorizePermission('backups.view', req, res);
  if (!operator) return;
  const remoteStatus = runtime.backupReplicationManager.getSanitizedRemoteStatus();
  if (!remoteStatus.configured) {
    res.json({
      configured: false,
      remoteStatus,
      count: 0,
      backups: [],
      error: remoteStatus.configurationError,
    });
    return;
  }
  try {
    const backups = await runtime.backupReplicationManager.listRemoteBackups();
    res.json({
      configured: true,
      remoteStatus,
      count: backups.length,
      backups,
    });
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 502).json({
      error: err instanceof Error ? err.message : 'Failed to list remote backup inventory.',
      code: err instanceof BackupOperationError ? err.code : 'REMOTE_LIST_FAILED',
      remoteStatus,
    });
  }
});

app.get('/api/ops/backups/remote/history', (req, res) => {
  const operator = authorizePermission('backups.view', req, res);
  if (!operator) return;
  const rawLimit = Number(req.query.limit ?? 50);
  const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(200, Math.floor(rawLimit))) : 50;
  const history = runtime.backupReplicationManager.getReplicationHistory(limit);
  res.json({
    count: history.length,
    replicationInProgress: runtime.backupReplicationManager.isReplicationInProgress(),
    activeReplicationBackupId:
      runtime.backupReplicationManager.getActiveReplicationBackupId(),
    recoveredInterruptedOnBoot:
      runtime.backupReplicationManager.recoveredInterruptedReplicationsOnBoot,
    history,
  });
});

app.get('/api/ops/backups/remote/retention', (req, res) => {
  const operator = authorizePermission('backups.view', req, res);
  if (!operator) return;
  res.json({
    policy: runtime.backupReplicationManager.getRemoteRetentionPolicy(),
  });
});

app.put('/api/ops/backups/remote/retention', (req, res) => {
  const operator = authorizePermission('backups.create', req, res);
  if (!operator) return;
  const opsOperator = authorizePermission('system.operations.manage', req, res);
  if (!opsOperator) return;
  try {
    const policy = runtime.backupReplicationManager.updateRemoteRetentionPolicy(
      {
        enabled: req.body?.enabled,
        maxBackupCount: req.body?.maxBackupCount,
        maxBackupAgeDays: req.body?.maxBackupAgeDays,
        maxTotalBytes: req.body?.maxTotalBytes,
      },
      operator.operatorId
    );
    res.json({ policy });
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 400).json({
      error: err instanceof Error ? err.message : 'Invalid remote retention policy.',
      code: err instanceof BackupOperationError ? err.code : 'REMOTE_CONFIG_INVALID',
    });
  }
});

app.post('/api/ops/backups/remote/retention/apply', async (req, res) => {
  const dryRun = Boolean(req.body?.dryRun);
  const operator = dryRun
    ? authorizePermission('backups.view', req, res)
    : authorizePermission('backups.restore', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const evaluation = await runtime.backupReplicationManager.evaluateRemoteRetention({
      dryRun,
      actorId: operator.operatorId,
      correlationId,
    });
    res.json({ evaluation });
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 502).json({
      error: err instanceof Error ? err.message : 'Remote retention evaluation failed.',
      code: err instanceof BackupOperationError ? err.code : 'REMOTE_RETENTION_FAILED',
    });
  }
});

app.post('/api/ops/backups/remote/:backupId/verify', async (req, res) => {
  const operator = authorizeAnyPermission(['backups.view', 'backups.restore'], req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const fileName =
    typeof req.body?.fileName === 'string' && req.body.fileName.trim()
      ? req.body.fileName.trim()
      : undefined;
  try {
    const verification = await runtime.backupReplicationManager.verifyRemoteBackup({
      backupId: req.params.backupId,
      fileName,
      verifyContentDownload: true,
      actorId: operator.operatorId,
      correlationId,
    });
    res.json({ verification });
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 502).json({
      error: err instanceof Error ? err.message : 'Remote backup integrity verification failed.',
      code: err instanceof BackupOperationError ? err.code : 'REMOTE_VERIFICATION_FAILED',
    });
  }
});

app.post('/api/ops/backups/remote/:backupId/preflight', async (req, res) => {
  const operator = authorizePermission('backups.restore', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const fileName =
    typeof req.body?.fileName === 'string' && req.body.fileName.trim()
      ? req.body.fileName.trim()
      : undefined;
  try {
    const preflight = await runtime.backupReplicationManager.preflightRemoteRestore({
      backupId: req.params.backupId,
      fileName,
      actorId: operator.operatorId,
      correlationId,
    });
    res.json({ preflight });
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 502).json({
      error: err instanceof Error ? err.message : 'Remote restore preflight failed.',
      code: err instanceof BackupOperationError ? err.code : 'REMOTE_PREFLIGHT_FAILED',
    });
  }
});

app.post('/api/ops/backups/remote/:backupId/restore', async (req, res) => {
  const operator = authorizePermission('backups.restore', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const confirmPhrase =
    typeof req.body?.confirmPhrase === 'string' ? req.body.confirmPhrase.trim() : '';
  const fileName =
    typeof req.body?.fileName === 'string' && req.body.fileName.trim()
      ? req.body.fileName.trim()
      : undefined;
  try {
    const result = await runtime.backupReplicationManager.executeRemoteRestore({
      backupId: req.params.backupId,
      fileName,
      confirmPhrase,
      actorId: operator.operatorId,
      correlationId,
    });
    res.json(result);
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 400).json({
      error:
        err instanceof Error
          ? err.message
          : 'Remote backup restore failed and was safely rolled back.',
      code: err instanceof BackupOperationError ? err.code : 'REMOTE_RESTORE_FAILED',
    });
  }
});

app.post('/api/ops/backups/:fileName/replicate', async (req, res) => {
  const operator = authorizePermission('backups.create', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const existingReplicationId =
    typeof req.body?.replicationId === 'string' && req.body.replicationId.trim()
      ? req.body.replicationId.trim()
      : undefined;
  try {
    const replication = await runtime.backupReplicationManager.replicateLocalBackup({
      fileName: req.params.fileName,
      actorId: operator.operatorId,
      correlationId,
      existingReplicationId,
    });
    res.status(201).json({ replication });
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 502).json({
      error: err instanceof Error ? err.message : 'Off-site backup replication failed.',
      code: err instanceof BackupOperationError ? err.code : 'REMOTE_REPLICATION_FAILED',
    });
  }
});

app.post('/api/ops/backups/:fileName/verify', (req, res) => {
  const operator = authorizeAnyPermission(['backups.view', 'backups.restore'], req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const backupPath = resolveBackupPath(runtime.config.backupDir, req.params.fileName);
    const list = listDatabaseBackups(runtime.config.backupDir, {
      activeRestoreFileName: runtime.backupRestoreCoordinator.getActiveRestoreFileName(),
      includePartial: true,
    });
    const matched = list.find((b) => b.fileName === req.params.fileName);
    const result = verifyDatabaseBackup(backupPath, matched?.sha256 ?? undefined, {
      vault: runtime.secretVault,
      manifest: matched?.manifest ?? null,
    });
    auditLog.record({
      actorId: operator.operatorId,
      action: 'ops.backup_verified',
      targetResource: `backup:${req.params.fileName}`,
      outcome: result.valid ? 'success' : 'failure',
      correlationId,
      metadata: {
        valid: result.valid,
        formatVersion: result.formatVersion,
        schemaVersion: result.schemaVersion,
        sha256: result.sha256,
        secretVaultCompatible: result.secretVaultCompatibility?.compatible ?? null,
        errorCode: result.errorCode,
        error: result.error,
      },
    });
    res.json({ fileName: req.params.fileName, verification: result });
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 400).json({
      error: err instanceof Error ? err.message : 'Invalid backup file name.',
      code: err instanceof BackupOperationError ? err.code : 'INVALID_BACKUP_NAME',
    });
  }
});

app.post('/api/ops/backups/:fileName/preflight', (req, res) => {
  const operator = authorizePermission('backups.restore', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const preflight = runtime.backupRestoreCoordinator.preflight(req.params.fileName);
  auditLog.record({
    actorId: operator.operatorId,
    action: 'ops.backup_restore_preflight',
    targetResource: `backup:${req.params.fileName}`,
    outcome: preflight.ready ? 'success' : 'failure',
    correlationId,
    metadata: {
      ready: preflight.ready,
      schemaVersion: preflight.schemaVersion,
      formatVersion: preflight.formatVersion,
      secretVaultCompatible: preflight.secretVaultCompatibility?.compatible ?? null,
      blockersCount: preflight.blockers.length,
    },
  });
  res.json({ preflight });
});

app.get('/api/ops/backups/:fileName/download', (req, res) => {
  const operator = authorizePermission('backups.restore', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const backupPath = resolveBackupPath(runtime.config.backupDir, req.params.fileName);
    if (!fs.existsSync(backupPath)) {
      res.status(404).json({
        error: 'Backup file does not exist.',
        code: 'BACKUP_NOT_FOUND',
      });
      return;
    }
    const stat = fs.statSync(backupPath);
    const list = listDatabaseBackups(runtime.config.backupDir, {
      activeRestoreFileName: runtime.backupRestoreCoordinator.getActiveRestoreFileName(),
      includePartial: true,
    });
    const matched = list.find((b) => b.fileName === req.params.fileName);
    const safeDownloadName = path.basename(backupPath).replace(/[^a-zA-Z0-9._-]/g, '_');

    auditLog.record({
      actorId: operator.operatorId,
      action: 'ops.backup_downloaded',
      targetResource: `backup:${req.params.fileName}`,
      outcome: 'success',
      correlationId,
      metadata: {
        fileName: safeDownloadName,
        sizeBytes: stat.size,
        sha256: matched?.sha256 ?? null,
      },
    });

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${safeDownloadName}"`
    );
    res.setHeader('Content-Length', String(stat.size));
    if (matched?.sha256) {
      res.setHeader('X-Backup-SHA256', matched.sha256);
    }
    const stream = fs.createReadStream(backupPath);
    stream.on('error', () => {
      if (!res.headersSent) {
        res.status(500).json({
          error: 'Failed to stream backup artifact.',
          code: 'BACKUP_DOWNLOAD_FAILED',
        });
      } else {
        res.end();
      }
    });
    stream.pipe(res);
  } catch (err) {
    res.status(err instanceof BackupOperationError ? err.statusCode : 400).json({
      error: err instanceof Error ? err.message : 'Invalid backup file name.',
      code: err instanceof BackupOperationError ? err.code : 'INVALID_BACKUP_NAME',
    });
  }
});

app.delete('/api/ops/backups/:fileName', (req, res) => {
  const operator = authorizePermission('backups.restore', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const deleted = deleteDatabaseBackup({
      backupDir: runtime.config.backupDir,
      fileName: req.params.fileName,
      activeRestoreFileName:
        runtime.backupRestoreCoordinator.getActiveRestoreFileName(),
      allowDeleteLatestKnownGood: false,
    });
    auditLog.record({
      actorId: operator.operatorId,
      action: 'ops.backup_deleted',
      targetResource: `backup:${req.params.fileName}`,
      outcome: 'success',
      correlationId,
      metadata: {
        fileName: deleted.fileName,
        freedBytes: deleted.freedBytes,
        deletedManifest: deleted.deletedManifest,
      },
    });
    res.json(deleted);
  } catch (err) {
    const statusCode =
      err instanceof BackupOperationError ? err.statusCode : 400;
    const code =
      err instanceof BackupOperationError ? err.code : 'BACKUP_DELETE_FAILED';
    auditLog.record({
      actorId: operator.operatorId,
      action: 'ops.backup_deleted',
      targetResource: `backup:${req.params.fileName}`,
      outcome: 'failure',
      correlationId,
      metadata: {
        errorCode: code,
        error: err instanceof Error ? err.message : 'Delete failed',
      },
    });
    res.status(statusCode).json({
      error: err instanceof Error ? err.message : 'Unable to delete backup.',
      code,
    });
  }
});

app.post('/api/ops/backups/:fileName/restore', async (req, res) => {
  const operator = authorizePermission('backups.restore', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const confirmPhrase =
    typeof req.body?.confirmPhrase === 'string' ? req.body.confirmPhrase.trim() : '';

  try {
    const result = await runtime.backupRestoreCoordinator.executeRestore({
      fileName: req.params.fileName,
      confirmPhrase,
      actorId: operator.operatorId,
      correlationId,
    });
    res.json(result);
  } catch (err) {
    const statusCode =
      err instanceof BackupOperationError ? err.statusCode : 400;
    const code =
      err instanceof BackupOperationError ? err.code : 'BACKUP_RESTORE_FAILED';
    res.status(statusCode).json({
      error:
        err instanceof Error
          ? err.message
          : 'Backup restore failed and was rolled back.',
      code,
    });
  }
});

app.get('/api/ops/config-export', (req, res) => {
  const operator = authorizePermission('settings.view', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const exported = exportSanitizedConfiguration(runtime.db);
  auditLog.record({
    actorId: operator.operatorId,
    action: 'ops.config_exported',
    targetResource: 'config:sanitized_export',
    outcome: 'success',
    correlationId,
    metadata: {
      profilesCount: exported.connectionProfiles.length,
      credentialReferencesCount: exported.credentialReferences.length,
      aiProvidersCount: exported.aiProviders.length,
    },
  });
  res.json(exported);
});

// ============================================================================
// Stage 8N.1 — AI Provider Management API (RBAC-Protected, AES-256-GCM)
// ============================================================================

function handleProviderRouteError(res: express.Response, err: unknown): void {
  if (err instanceof SecretVaultError) {
    res.status(err.statusCode).json({ error: err.message, code: err.code });
    return;
  }
  if (err instanceof ProviderValidationError) {
    res.status(err.statusCode).json({ error: err.message, code: err.code });
    return;
  }
  res.status(500).json({
    error: 'Unexpected server error while processing AI provider request.',
    code: 'AI_PROVIDER_INTERNAL_ERROR',
  });
}

app.get('/api/ai-providers/catalog', (req, res) => {
  const operator = authorizePermission('ai_providers.view', req, res);
  if (!operator) return;
  res.json({
    catalog: AI_PROVIDER_DEFINITIONS,
    vault: aiProviders.getVaultStatus(),
  });
});

app.get('/api/ai-providers/diagnostics', (req, res) => {
  const operator = authorizePermission('ai_providers.view', req, res);
  if (!operator) return;
  res.json(aiProviders.getDiagnostics());
});

app.get('/api/ai-providers', (req, res) => {
  const operator = authorizePermission('ai_providers.view', req, res);
  if (!operator) return;
  const diagnostics = aiProviders.getDiagnostics();
  res.json({
    providers: aiProviders.listProviders(),
    summary: diagnostics.summary,
    vault: diagnostics.vault,
    diagnostics,
    catalog: AI_PROVIDER_DEFINITIONS,
  });
});

app.get('/api/ai-providers/:id', (req, res) => {
  const operator = authorizePermission('ai_providers.view', req, res);
  if (!operator) return;
  const provider = aiProviders.getProvider(req.params.id);
  if (!provider) {
    res.status(404).json({ error: 'AI provider not found.', code: 'PROVIDER_NOT_FOUND' });
    return;
  }
  res.json({ provider });
});

app.post('/api/ai-providers', (req, res) => {
  const operator = authorizePermission('ai_providers.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      res.status(400).json({ error: 'Request body must be a JSON object.', code: 'INVALID_BODY' });
      return;
    }
    const provider = aiProviders.createProvider(req.body, operator.operatorId, correlationId);
    res.status(201).json({ provider });
  } catch (err) {
    handleProviderRouteError(res, err);
  }
});

app.put('/api/ai-providers/:id', (req, res) => {
  const operator = authorizePermission('ai_providers.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      res.status(400).json({ error: 'Request body must be a JSON object.', code: 'INVALID_BODY' });
      return;
    }
    const provider = aiProviders.updateProvider(
      req.params.id,
      req.body,
      operator.operatorId,
      correlationId
    );
    res.json({ provider });
  } catch (err) {
    handleProviderRouteError(res, err);
  }
});

app.delete('/api/ai-providers/:id', (req, res) => {
  const operator = authorizePermission('ai_providers.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    aiProviders.deleteProvider(req.params.id, operator.operatorId, correlationId);
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    handleProviderRouteError(res, err);
  }
});

app.post('/api/ai-providers/:id/enabled', (req, res) => {
  const operator = authorizePermission('ai_providers.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    if (typeof req.body?.enabled !== 'boolean') {
      res.status(400).json({ error: 'Boolean "enabled" field is required.', code: 'INVALID_BODY' });
      return;
    }
    const provider = aiProviders.setEnabled(
      req.params.id,
      req.body.enabled,
      operator.operatorId,
      correlationId
    );
    res.json({ provider });
  } catch (err) {
    handleProviderRouteError(res, err);
  }
});

app.post('/api/ai-providers/:id/default', (req, res) => {
  const operator = authorizePermission('ai_providers.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const provider = aiProviders.setDefaultProvider(
      req.params.id,
      operator.operatorId,
      correlationId
    );
    res.json({ provider });
  } catch (err) {
    handleProviderRouteError(res, err);
  }
});

app.post('/api/ai-providers/:id/test', async (req, res) => {
  const operator = authorizePermission('ai_providers.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const outcome = await aiProviders.testConnection(
      req.params.id,
      operator.operatorId,
      correlationId
    );
    res.json(outcome);
  } catch (err) {
    handleProviderRouteError(res, err);
  }
});

app.post('/api/ai-providers/:id/refresh-models', async (req, res) => {
  const operator = authorizePermission('ai_providers.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const outcome = await aiProviders.testConnection(
      req.params.id,
      operator.operatorId,
      correlationId
    );
    res.json({
      provider: outcome.provider,
      models: outcome.result.discoveredModels,
      result: outcome.result,
    });
  } catch (err) {
    handleProviderRouteError(res, err);
  }
});

app.post('/api/ai-providers/test-draft', async (req, res) => {
  const operator = authorizePermission('ai_providers.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      res.status(400).json({ error: 'Request body must be a JSON object.', code: 'INVALID_BODY' });
      return;
    }
    const result = await aiProviders.testUnsavedConfiguration(
      req.body,
      operator.operatorId,
      correlationId
    );
    res.json({ result });
  } catch (err) {
    handleProviderRouteError(res, err);
  }
});

app.post('/api/ai-providers/rotate-keys', (req, res) => {
  const operator = authorizePermission('ai_providers.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const result = aiProviders.rotateEncryptedSecrets(
      operator.operatorId,
      correlationId
    );
    res.json(result);
  } catch (err) {
    handleProviderRouteError(res, err);
  }
});

// ============================================================================
// Stage 8N.1 — Enterprise Administration Control Plane APIs
// ============================================================================

app.get('/api/admin/sessions', (req, res) => {
  const operator = authorizePermission('users.sessions.manage', req, res);
  if (!operator) return;
  const actor = (req as IamAugmentedRequest).iamActor!;
  const includeRevoked = req.query.includeRevoked === 'true';
  res.json({
    currentOperatorId: operator.operatorId,
    diagnostics: iamService.getAuthDiagnostics(),
    sessions: iamService.listSessions(actor, { includeRevoked }),
  });
});

app.delete('/api/admin/sessions/:sessionId', (req, res) => {
  const operator = authorizePermission('users.sessions.manage', req, res);
  if (!operator) return;
  const actor = (req as IamAugmentedRequest).iamActor!;
  try {
    const sessionId = String(req.params.sessionId);
    iamService.revokeSession(actor, sessionId, { correlationId: getCorrelationId(res) });
    res.json({ revoked: true, revokedCurrent: sessionId === actor.sessionId });
  } catch (err: any) {
    res.status(err?.statusCode || 404).json({
      error: err?.message || 'Active session not found.',
      code: err?.code || 'SESSION_NOT_FOUND',
    });
  }
});

app.post('/api/admin/sessions/revoke-others', (req, res) => {
  const operator = authorizePermission('users.sessions.manage', req, res);
  if (!operator) return;
  const actor = (req as IamAugmentedRequest).iamActor!;
  const revokedCount = iamService.revokeAllUserSessions(
    actor,
    actor.userId,
    { correlationId: getCorrelationId(res) },
    true
  );
  res.json({ revokedCount });
});

const DEFAULT_EDITABLE_PLATFORM_CONFIG = {
  organizationDisplayName: 'SoVaEye Pilot Deployment',
  defaultAssessmentProfile: 'passive' as 'passive' | 'standard',
  defaultReportFormat: 'html' as 'html' | 'pdf' | 'json',
  simulationBannerEnforcement: true,
};

function readEditablePlatformConfig() {
  const stored = runtime.db.getSetting<Partial<typeof DEFAULT_EDITABLE_PLATFORM_CONFIG>>(
    'platform_config_v1'
  );
  return {
    organizationDisplayName:
      typeof stored?.organizationDisplayName === 'string' && stored.organizationDisplayName.trim()
        ? stored.organizationDisplayName.trim()
        : DEFAULT_EDITABLE_PLATFORM_CONFIG.organizationDisplayName,
    defaultAssessmentProfile:
      stored?.defaultAssessmentProfile === 'standard' ? 'standard' : 'passive',
    defaultReportFormat:
      stored?.defaultReportFormat === 'pdf' || stored?.defaultReportFormat === 'json'
        ? stored.defaultReportFormat
        : 'html',
    simulationBannerEnforcement: true,
  };
}

app.get('/api/admin/platform-config', (req, res) => {
  const operator = authorizePermission('settings.view', req, res);
  if (!operator) return;
  const editable = readEditablePlatformConfig();
  const vault = aiProviders.getVaultStatus();
  const providerSummary = aiProviders.getSummary();
  const iamDiag = iamService.getAuthDiagnostics();

  res.json({
    classification: 'Pilot-Ready',
    editable: {
      organizationDisplayName: editable.organizationDisplayName,
      defaultAssessmentProfile: editable.defaultAssessmentProfile,
      defaultReportFormat: editable.defaultReportFormat,
    },
    environmentManaged: {
      nodeEnv: runtime.config.nodeEnv,
      port: runtime.config.port,
      maxConcurrentAssessments: runtime.config.maxConcurrentAssessments,
      assessmentTimeoutMs: runtime.config.assessmentTimeoutMs,
      retentionDays: runtime.config.retentionDays,
      requireAuthForAllApis: true,
      enableSourceBrowser: runtime.config.enableSourceBrowser,
      operatorPasscodeConfigured: runtime.config.operatorPasscodeConfigured,
      providerSecretKeyConfigured: vault.configured,
      providerSecretKeyValid: vault.valid,
      ollamaLanEnabled: (process.env.SOVAEYE_ALLOW_LAN_OLLAMA ?? '').trim().toLowerCase() === 'true',
      extraAllowedAiHostsCount: (process.env.SOVAEYE_ALLOWED_AI_PROVIDER_HOSTS ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean).length,
      deliveryWorkerEnabled: deliveryEngine.config.workerEnabled,
      deliveryWorkerConcurrency: deliveryEngine.config.workerConcurrency,
      deliveryAllowedHostsCount: deliveryEngine.config.allowedHosts.length,
      deliveryMaxAttempts: deliveryEngine.config.maxAttempts,
      deliveryRequestTimeoutMs: deliveryEngine.config.requestTimeoutMs,
      deliveryRetentionDays: deliveryEngine.config.retentionDays,
      sessionTtlMinutes: iamDiag.sessionTtlMinutes,
    },
    readOnlySystem: {
      storageEngine: runtime.db.isMemory ? 'SQLite (:memory:)' : 'SQLite WAL (Single-Node)',
      schemaVersion: runtime.db.getSchemaVersion(),
      simulationConcurrencyLimit: simulationManager.getMaxConcurrent(),
      simulationBannerEnforced: true,
      webApiScanners: '19/19 implemented_and_verified',
      enterpriseModules: '60/60 implemented across 8 domains',
      baseInfrastructureAdapters: '11/11 implemented (Real vendor verified: 0/11)',
      secretEncryptionAlgorithm: 'AES-256-GCM (Master key external to SQLite)',
      identityAndRbac: `Enterprise IAM & RBAC active (${iamDiag.totalUsers} users, ${iamDiag.totalRoles} roles, ${iamDiag.totalPermissions} permissions, scrypt-v1)`,
      webhookDeliveryEngine: 'Generic HTTPS Webhook, Slack Incoming Webhooks & Splunk HEC (with CIM 5.x mapping profiles) implemented',
      configuredAiProvidersCount: providerSummary.total,
      defaultAiProvider: providerSummary.defaultProviderName,
    },
    plannedOrUnsupported: [
      {
        id: 'external_kms',
        name: 'External KMS / HSM Vault (AWS KMS, Azure Key Vault, HashiCorp Vault)',
        status: 'planned',
        note: 'Not implemented in Pilot-Ready build. Encryption master key is loaded via server environment variable.',
      },
      {
        id: 'enterprise_sso_mfa',
        name: 'Enterprise SSO (SAML / OIDC), LDAP/AD Auth, SCIM & Multi-Factor Authentication (MFA)',
        status: 'planned',
        note: 'Stage 8P provides local multi-user IAM, RBAC, and HttpOnly session authentication. External IdP federation, SCIM, and MFA are not implemented.',
      },
      {
        id: 'sentinel_adapter',
        name: 'Microsoft Sentinel Native Adapter',
        status: 'planned',
        note: 'Slack Incoming Webhooks and Splunk HEC (with CIM 5.x mapping profiles) are implemented; Microsoft Sentinel adapter is planned.',
      },
      {
        id: 'ha_clustering',
        name: 'Multi-Node High-Availability Database Clustering & Multi-Tenancy',
        status: 'unsupported',
        note: 'Single-node embedded SQLite WAL persistence only.',
      },
    ],
  });
});

app.get('/api/admin/pilot-readiness', (req, res) => {
  const operator = authorizeAnyPermission(
    ['system.operations.view', 'health.view', 'settings.view'],
    req,
    res
  );
  if (!operator) return;
  res.setHeader('Cache-Control', 'no-store');
  res.json(buildPilotReadinessSnapshot(runtime));
});

app.patch('/api/admin/platform-config', (req, res) => {
  const operator = authorizePermission('settings.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
    res.status(400).json({ error: 'Request body must be a JSON object.', code: 'INVALID_BODY' });
    return;
  }

  const allowedKeys = new Set([
    'organizationDisplayName',
    'defaultAssessmentProfile',
    'defaultReportFormat',
  ]);
  for (const key of Object.keys(req.body)) {
    if (!allowedKeys.has(key)) {
      res.status(400).json({
        error: `Setting '${key}' is not editable via GUI (environment-managed, read-only, or unsupported).`,
        code: 'SETTING_NOT_EDITABLE',
      });
      return;
    }
  }

  const current = readEditablePlatformConfig();
  const next = { ...current };

  if (req.body.organizationDisplayName !== undefined) {
    const cleanName = String(req.body.organizationDisplayName ?? '').trim();
    if (cleanName.length < 2 || cleanName.length > 80) {
      res.status(400).json({
        error: 'Organization display name must be between 2 and 80 characters.',
        code: 'INVALID_ORGANIZATION_NAME',
      });
      return;
    }
    next.organizationDisplayName = cleanName;
  }

  if (req.body.defaultAssessmentProfile !== undefined) {
    if (!['passive', 'standard'].includes(req.body.defaultAssessmentProfile)) {
      res.status(400).json({
        error: 'defaultAssessmentProfile must be "passive" or "standard".',
        code: 'INVALID_ASSESSMENT_PROFILE',
      });
      return;
    }
    next.defaultAssessmentProfile = req.body.defaultAssessmentProfile;
  }

  if (req.body.defaultReportFormat !== undefined) {
    if (!['html', 'pdf', 'json'].includes(req.body.defaultReportFormat)) {
      res.status(400).json({
        error: 'defaultReportFormat must be "html", "pdf", or "json".',
        code: 'INVALID_REPORT_FORMAT',
      });
      return;
    }
    next.defaultReportFormat = req.body.defaultReportFormat;
  }

  runtime.db.setSetting('platform_config_v1', next, operator.operatorId);
  auditLog.record({
    actorId: operator.operatorId,
    action: 'admin.platform_config_updated',
    targetResource: 'config:platform_config_v1',
    outcome: 'success',
    correlationId,
    metadata: {
      organizationDisplayName: next.organizationDisplayName,
      defaultAssessmentProfile: next.defaultAssessmentProfile,
      defaultReportFormat: next.defaultReportFormat,
    },
  });

  res.json({ editable: next });
});

app.get('/api/admin/integrations', (req, res) => {
  const operator = authorizePermission('integrations.view', req, res);
  if (!operator) return;
  const providers = aiProviders.listProviders();

  const providerEntries = providers.map((p) => {
    let status:
      | 'connected'
      | 'connection_failed'
      | 'configured'
      | 'implemented_not_configured'
      | 'planned'
      | 'unsupported';
    if (p.healthStatus === 'test_successful') {
      status = 'connected';
    } else if (p.healthStatus === 'untested') {
      status = 'configured';
    } else {
      status = 'connection_failed';
    }
    return {
      id: p.id,
      name: p.name,
      category: 'AI Provider',
      type: p.providerType,
      status,
      detail: `${p.model} · ${p.baseUrl}${p.isDefault ? ' · Default' : ''}${p.enabled ? '' : ' · Disabled'}`,
      lastCheckedAt: p.lastTestedAt,
      errorMessage: p.lastErrorMessage,
    };
  });

  const aiDiagnostics = aiProviders.getDiagnostics();
  const splunkEsList = splunkEsIntegrations.listIntegrations();
  const splunkEsEnabled = splunkEsList.filter((i) => i.enabled).length;
  const splunkEsConnected = splunkEsList.filter(
    (i) => i.enabled && i.connectionStatus === 'connected'
  ).length;
  const splunkEsFailed = splunkEsList.filter(
    (i) =>
      i.enabled &&
      i.connectionStatus !== 'untested' &&
      i.connectionStatus !== 'connected'
  ).length;
  const splunkEsStatus:
    | 'connected'
    | 'connection_failed'
    | 'configured'
    | 'implemented_not_configured' =
    splunkEsList.length === 0
      ? 'implemented_not_configured'
      : splunkEsConnected > 0 && splunkEsFailed === 0
        ? 'connected'
        : splunkEsFailed > 0
          ? 'connection_failed'
          : 'configured';

  const platformEntries = [
    {
      id: 'python_cli_package',
      name: 'SoVaEye Python CLI Distribution (sovaeye_cli)',
      category: 'CLI Tooling',
      type: 'local_distribution',
      status: 'connected' as const,
      detail: 'Standalone downloadable Python CLI package with read-only scanners and YAML config export.',
      lastCheckedAt: null,
      errorMessage: null,
    },
    {
      id: 'ai_runtime_summarization',
      name: 'Server-Side AI Report Summarization Runtime (POST /api/ai/analyze)',
      category: 'AI Runtime',
      type: aiDiagnostics.runtime.providerType ?? 'server_runtime',
      status: aiDiagnostics.runtime.ready
        ? aiDiagnostics.runtime.healthStatus === 'test_successful'
          ? ('connected' as const)
          : ('configured' as const)
        : aiDiagnostics.runtime.reasonCode === 'DEFAULT_PROVIDER_UNHEALTHY'
          ? ('connection_failed' as const)
          : ('implemented_not_configured' as const),
      detail: aiDiagnostics.runtime.reason,
      lastCheckedAt:
        providers.find((p) => p.id === aiDiagnostics.runtime.providerId)?.lastTestedAt ?? null,
      errorMessage:
        aiDiagnostics.runtime.ready ? null : aiDiagnostics.runtime.reason,
    },
    {
      id: 'offline_enterprise_collectors',
      name: 'Read-Only Offline Enterprise Collectors (8 Infrastructure Domains)',
      category: 'Enterprise Collectors',
      type: 'offline_bundle',
      status: 'connected' as const,
      detail: '60/60 Enterprise Assessment Modules backed by sanitized read-only offline evidence collectors.',
      lastCheckedAt: null,
      errorMessage: null,
    },
    {
      id: 'generic_https_webhook_engine',
      name: 'Generic HTTPS Webhook Delivery Engine (Stage 8O-A)',
      category: 'Outbound Event Delivery',
      type: 'generic_https_webhook',
      status:
        deliveryEngine.config.allowedHosts.length > 0
          ? ('configured' as const)
          : ('implemented_not_configured' as const),
      detail:
        deliveryEngine.config.allowedHosts.length > 0
          ? `Persistent SQLite queue active (${deliveryEngine.config.allowedHosts.length} allowlisted host rule${deliveryEngine.config.allowedHosts.length === 1 ? '' : 's'}, worker ${deliveryEngine.getHealth().workerRunning ? 'running' : 'stopped'}).`
          : 'Implemented persistent HTTPS delivery engine; set SOVAEYE_DELIVERY_ALLOWED_HOSTS in server environment to authorize destinations (fail-closed).',
      lastCheckedAt: deliveryEngine.getHealth().lastPollAt,
      errorMessage: null,
    },
    {
      id: 'enterprise_slack_integration',
      name: 'Enterprise Slack Integration (Incoming Webhooks — Stage 8O-B)',
      category: 'Alerting & ChatOps',
      type: 'slack_incoming_webhook',
      status: slackIntegrations.getAdminStatusSummary().status,
      detail: (() => {
        const s = slackIntegrations.getAdminStatusSummary();
        if (s.total === 0) {
          return 'Implemented over Stage 8O-A DeliveryEngine with AES-256-GCM SecretVault; no Slack webhook integrations configured yet.';
        }
        return `${s.total} configured (${s.enabled} enabled, ${s.verified} test-verified, ${s.failed} failed). Encrypted via AES-256-GCM SecretVault.`;
      })(),
      lastCheckedAt:
        slackIntegrations.listIntegrations()[0]?.lastTestedAt ?? null,
      errorMessage:
        slackIntegrations.listIntegrations().find((i) => i.enabled && i.lastTestError)
          ?.lastTestError ?? null,
    },
    {
      id: 'enterprise_splunk_hec_integration',
      name: 'Splunk Enterprise — HTTP Event Collector & CIM 5.x (Independent HEC Boundary)',
      category: 'SIEM Event Ingestion (HEC)',
      type: 'splunk_hec',
      status: splunkIntegrations.getAdminStatusSummary().status,
      detail: (() => {
        const s = splunkIntegrations.getAdminStatusSummary();
        if (s.total === 0) {
          return 'Encrypted AES-256-GCM HEC token vault, operational fan-out, and per-integration CIM 5.x mapping ready (separate from Splunk ES REST); no HEC endpoints configured yet.';
        }
        return `${s.total} HEC endpoint${s.total === 1 ? '' : 's'} configured (${s.enabled} enabled, ${s.verified} test-verified, ${s.failed} failed). Independent from Splunk ES REST.`;
      })(),
      lastCheckedAt:
        splunkIntegrations.listIntegrations()[0]?.lastTestedAt ?? null,
      errorMessage:
        splunkIntegrations.listIntegrations().find((i) => i.enabled && i.lastTestError)
          ?.lastTestError ?? null,
    },
    {
      id: 'enterprise_splunk_es_rest_integration',
      name: 'Splunk Enterprise Security — REST API (ES 7.x / 8.x, On-Prem & Cloud)',
      category: 'SIEM & SOAR (Splunk ES REST)',
      type: 'splunk_es_rest',
      status: splunkEsStatus,
      detail:
        splunkEsList.length === 0
          ? 'Independent Splunk ES REST boundary (/api/integrations/splunk-es) with separate AES-256-GCM credentials, capability detection, notable/finding retrieval, and controlled triage (Stages E3-B/C/D2/D3); no ES instances configured yet.'
          : `${splunkEsList.length} ES instance${splunkEsList.length === 1 ? '' : 's'} configured (${splunkEsEnabled} enabled, ${splunkEsConnected} connected, ${splunkEsFailed} failed). Separate credential & security boundary from Splunk HEC.`,
      lastCheckedAt: splunkEsList[0]?.lastConnectionTestAt ?? null,
      errorMessage:
        splunkEsList.find((i) => i.enabled && i.lastErrorMessage)?.lastErrorMessage ?? null,
    },
    {
      id: 'siem_webhook_push',
      name: 'Microsoft Sentinel Adapter',
      category: 'Alerting & SIEM',
      type: 'webhook_push',
      status: 'planned' as const,
      detail: 'Planned for a future stage on top of the Generic HTTPS Webhook Delivery Engine.',
      lastCheckedAt: null,
      errorMessage: null,
    },
    {
      id: 'enterprise_sso_idp',
      name: 'Enterprise SSO / OIDC / SAML Identity Provider',
      category: 'Identity & Access',
      type: 'sso',
      status: 'planned' as const,
      detail: 'Planned for post-pilot production deployment. Single-operator scrypt auth active.',
      lastCheckedAt: null,
      errorMessage: null,
    },
    {
      id: 'external_kms_vault',
      name: 'External KMS / HSM Secret Vault (AWS KMS, Azure Key Vault, HashiCorp Vault)',
      category: 'Secret Management',
      type: 'kms',
      status: 'unsupported' as const,
      detail: 'Not implemented. AI provider secrets use server-side AES-256-GCM with an environment master key.',
      lastCheckedAt: null,
      errorMessage: null,
    },
  ];

  res.json({
    integrations: [...providerEntries, ...platformEntries],
    summary: {
      configuredAiProviders: providers.length,
      connectedAiProviders: providers.filter((p) => p.healthStatus === 'test_successful').length,
      failedAiProviders: providers.filter(
        (p) => p.healthStatus !== 'test_successful' && p.healthStatus !== 'untested'
      ).length,
    },
  });
});

// ============================================================================
// Stage 8O-A — Enterprise Webhook Delivery Engine APIs (Operator-Authenticated)
// ============================================================================

function handleDeliveryRouteError(res: express.Response, err: unknown): void {
  if (err instanceof DeliveryError) {
    res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
      ...(err.failureCategory ? { failureCategory: err.failureCategory } : {}),
    });
    return;
  }
  res.status(500).json({
    error: 'Internal webhook delivery engine error.',
    code: 'DELIVERY_INTERNAL_ERROR',
  });
}

app.get('/api/integrations/deliveries', (req, res) => {
  const operator = authorizePermission('deliveries.view', req, res);
  if (!operator) return;
  try {
    const rawStatus =
      typeof req.query.status === 'string' ? req.query.status.trim() : '';
    let status: DeliveryLifecycleStatus | undefined;
    if (rawStatus) {
      if (!(DELIVERY_LIFECYCLE_STATUSES as readonly string[]).includes(rawStatus)) {
        res.status(400).json({
          error: `Invalid delivery status filter "${rawStatus}".`,
          code: 'DELIVERY_INVALID_FILTER',
        });
        return;
      }
      status = rawStatus as DeliveryLifecycleStatus;
    }

    const providerType =
      typeof req.query.providerType === 'string' && req.query.providerType.trim()
        ? req.query.providerType.trim().slice(0, 64)
        : undefined;
    const eventType =
      typeof req.query.eventType === 'string' && req.query.eventType.trim()
        ? req.query.eventType.trim().slice(0, 128)
        : undefined;
    const limit =
      req.query.limit !== undefined ? Number(req.query.limit) : 25;
    const offset =
      req.query.offset !== undefined ? Number(req.query.offset) : 0;

    if (!Number.isFinite(limit) || limit < 1 || limit > 100) {
      res.status(400).json({
        error: 'limit must be a number between 1 and 100.',
        code: 'DELIVERY_INVALID_PAGINATION',
      });
      return;
    }
    if (!Number.isFinite(offset) || offset < 0) {
      res.status(400).json({
        error: 'offset must be a non-negative number.',
        code: 'DELIVERY_INVALID_PAGINATION',
      });
      return;
    }

    const page = deliveryEngine.listDeliveries({
      status,
      providerType,
      eventType,
      limit: Math.floor(limit),
      offset: Math.floor(offset),
    });
    res.json(page);
  } catch (err) {
    handleDeliveryRouteError(res, err);
  }
});

app.get('/api/integrations/deliveries/:id', (req, res) => {
  const operator = authorizePermission('deliveries.view', req, res);
  if (!operator) return;
  try {
    const id = String(req.params.id || '').trim();
    if (!id || id.length > 128) {
      res.status(400).json({
        error: 'Invalid delivery identifier.',
        code: 'DELIVERY_INVALID_ID',
      });
      return;
    }
    const detail = deliveryEngine.getDeliveryDetail(id);
    if (!detail) {
      res.status(404).json({
        error: `Delivery "${id}" not found.`,
        code: 'DELIVERY_NOT_FOUND',
      });
      return;
    }
    res.json({ delivery: detail });
  } catch (err) {
    handleDeliveryRouteError(res, err);
  }
});

app.post('/api/integrations/deliveries', (req, res) => {
  const operator = authorizePermission('webhooks.manage', req, res);
  if (!operator) return;
  try {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      res.status(400).json({
        error: 'Request body must be a JSON object.',
        code: 'DELIVERY_INVALID_BODY',
      });
      return;
    }
    const result = deliveryEngine.enqueue(req.body, operator.operatorId);
    res.status(result.deduplicated ? 200 : 201).json(result);
  } catch (err) {
    handleDeliveryRouteError(res, err);
  }
});

app.post('/api/integrations/deliveries/:id/retry', (req, res) => {
  const operator = authorizePermission('deliveries.retry', req, res);
  if (!operator) return;
  try {
    const id = String(req.params.id || '').trim();
    const delivery = deliveryEngine.manualRetry(id, operator.operatorId);
    res.json({ delivery });
  } catch (err) {
    handleDeliveryRouteError(res, err);
  }
});

app.post('/api/integrations/deliveries/:id/cancel', (req, res) => {
  const operator = authorizePermission('deliveries.cancel', req, res);
  if (!operator) return;
  try {
    const id = String(req.params.id || '').trim();
    const reason =
      req.body &&
      typeof req.body === 'object' &&
      typeof req.body.reason === 'string' &&
      req.body.reason.trim()
        ? req.body.reason.trim().slice(0, 240)
        : 'Cancelled by operator via API.';
    const delivery = deliveryEngine.cancelDelivery(
      id,
      operator.operatorId,
      reason
    );
    res.json({ delivery });
  } catch (err) {
    handleDeliveryRouteError(res, err);
  }
});

app.get('/api/integrations/delivery-stats', (req, res) => {
  const operator = authorizePermission('deliveries.view', req, res);
  if (!operator) return;
  try {
    res.json({ stats: deliveryEngine.getStats() });
  } catch (err) {
    handleDeliveryRouteError(res, err);
  }
});

app.get('/api/integrations/delivery-health', (req, res) => {
  const operator = authorizePermission('deliveries.view', req, res);
  if (!operator) return;
  try {
    res.json({
      health: deliveryEngine.getHealth(),
      config: deliveryEngine.getSanitizedConfig(),
    });
  } catch (err) {
    handleDeliveryRouteError(res, err);
  }
});

// ============================================================================
// Stage 8O-B — Enterprise Slack Integration APIs (Operator-Authenticated)
// Uses Slack Incoming Webhooks only over Stage 8O-A DeliveryEngine & SecretVault
// ============================================================================

function handleSlackRouteError(res: express.Response, err: unknown): void {
  if (err instanceof SlackIntegrationError) {
    res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
    });
    return;
  }
  if (err instanceof SecretVaultError) {
    res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
    });
    return;
  }
  if (err instanceof DeliveryError) {
    res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
      ...(err.failureCategory ? { failureCategory: err.failureCategory } : {}),
    });
    return;
  }
  res.status(500).json({
    error: 'Internal Slack integration error.',
    code: 'SLACK_INTERNAL_ERROR',
  });
}

app.get('/api/integrations/slack', (req, res) => {
  const operator = authorizePermission('integrations.view', req, res);
  if (!operator) return;
  try {
    res.json(slackIntegrations.getOverview());
  } catch (err) {
    handleSlackRouteError(res, err);
  }
});

app.get('/api/integrations/slack/events', (req, res) => {
  const operator = authorizePermission('integrations.view', req, res);
  if (!operator) return;
  res.json({ events: SOVAEYE_SLACK_EVENT_CATALOG });
});

app.get('/api/integrations/slack/deliveries', (req, res) => {
  const operator = authorizePermission('deliveries.view', req, res);
  if (!operator) return;
  try {
    const rawStatus =
      typeof req.query.status === 'string' ? req.query.status.trim() : '';
    let status: DeliveryLifecycleStatus | undefined;
    if (rawStatus) {
      if (!(DELIVERY_LIFECYCLE_STATUSES as readonly string[]).includes(rawStatus)) {
        res.status(400).json({
          error: `Invalid delivery status filter "${rawStatus}".`,
          code: 'DELIVERY_INVALID_FILTER',
        });
        return;
      }
      status = rawStatus as DeliveryLifecycleStatus;
    }

    const integrationId =
      typeof req.query.integrationId === 'string' && req.query.integrationId.trim()
        ? req.query.integrationId.trim().slice(0, 64)
        : undefined;
    const eventType =
      typeof req.query.eventType === 'string' && req.query.eventType.trim()
        ? req.query.eventType.trim().slice(0, 128)
        : undefined;
    const limit =
      req.query.limit !== undefined ? Number(req.query.limit) : 25;
    const offset =
      req.query.offset !== undefined ? Number(req.query.offset) : 0;

    if (!Number.isFinite(limit) || limit < 1 || limit > 100) {
      res.status(400).json({
        error: 'limit must be a number between 1 and 100.',
        code: 'DELIVERY_INVALID_PAGINATION',
      });
      return;
    }
    if (!Number.isFinite(offset) || offset < 0) {
      res.status(400).json({
        error: 'offset must be a non-negative number.',
        code: 'DELIVERY_INVALID_PAGINATION',
      });
      return;
    }

    const page = slackIntegrations.listDeliveries({
      integrationId,
      status,
      eventType,
      limit: Math.floor(limit),
      offset: Math.floor(offset),
    });
    res.json(page);
  } catch (err) {
    handleSlackRouteError(res, err);
  }
});

app.post('/api/integrations/slack', (req, res) => {
  const operator = authorizePermission('slack.manage', req, res);
  if (!operator) return;
  try {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      res.status(400).json({
        error: 'Request body must be a JSON object.',
        code: 'SLACK_INVALID_BODY',
      });
      return;
    }
    const integration = slackIntegrations.createIntegration(
      req.body,
      operator.operatorId
    );
    res.status(201).json({ integration });
  } catch (err) {
    handleSlackRouteError(res, err);
  }
});

app.get('/api/integrations/slack/:id', (req, res) => {
  const operator = authorizePermission('integrations.view', req, res);
  if (!operator) return;
  try {
    const id = String(req.params.id || '').trim();
    const integration = slackIntegrations.getIntegration(id);
    res.json({ integration });
  } catch (err) {
    handleSlackRouteError(res, err);
  }
});

app.put('/api/integrations/slack/:id', (req, res) => {
  const operator = authorizePermission('slack.manage', req, res);
  if (!operator) return;
  try {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      res.status(400).json({
        error: 'Request body must be a JSON object.',
        code: 'SLACK_INVALID_BODY',
      });
      return;
    }
    const id = String(req.params.id || '').trim();
    const integration = slackIntegrations.updateIntegration(
      id,
      req.body,
      operator.operatorId
    );
    res.json({ integration });
  } catch (err) {
    handleSlackRouteError(res, err);
  }
});

app.patch('/api/integrations/slack/:id/enabled', (req, res) => {
  const operator = authorizePermission('slack.manage', req, res);
  if (!operator) return;
  try {
    if (
      !req.body ||
      typeof req.body !== 'object' ||
      typeof req.body.enabled !== 'boolean'
    ) {
      res.status(400).json({
        error: 'Request body must include boolean "enabled".',
        code: 'SLACK_INVALID_BODY',
      });
      return;
    }
    const id = String(req.params.id || '').trim();
    const integration = slackIntegrations.setEnabled(
      id,
      req.body.enabled,
      operator.operatorId
    );
    res.json({ integration });
  } catch (err) {
    handleSlackRouteError(res, err);
  }
});

app.put('/api/integrations/slack/:id/subscriptions', (req, res) => {
  const operator = authorizePermission('slack.manage', req, res);
  if (!operator) return;
  try {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      res.status(400).json({
        error: 'Request body must be a JSON object.',
        code: 'SLACK_INVALID_BODY',
      });
      return;
    }
    const id = String(req.params.id || '').trim();
    const integration = slackIntegrations.updateSubscriptions(
      id,
      req.body.subscriptions,
      req.body.minSeverity,
      operator.operatorId
    );
    res.json({ integration });
  } catch (err) {
    handleSlackRouteError(res, err);
  }
});

app.delete('/api/integrations/slack/:id', (req, res) => {
  const operator = authorizePermission('slack.manage', req, res);
  if (!operator) return;
  try {
    const id = String(req.params.id || '').trim();
    const integration = slackIntegrations.deleteIntegration(
      id,
      operator.operatorId
    );
    res.json({ deleted: true, integration });
  } catch (err) {
    handleSlackRouteError(res, err);
  }
});

app.post('/api/integrations/slack/:id/test', async (req, res) => {
  const operator = authorizePermission('integrations.test', req, res);
  if (!operator) return;
  try {
    const id = String(req.params.id || '').trim();
    const testResult = await slackIntegrations.testConnection(
      id,
      operator.operatorId
    );
    const integration = slackIntegrations.getIntegration(id);
    res.json({ testResult, integration });
  } catch (err) {
    handleSlackRouteError(res, err);
  }
});

// ============================================================================
// Stage 8O-C Phase D — Splunk HEC Integration Management APIs (RBAC-Protected)
// ============================================================================

app.use(
  '/api/integrations/splunk',
  createSplunkAdminRouter({
    splunkIntegrations,
    requireOperator: (req, res) => authorizePermission('splunk.manage', req, res),
    authorizePermission,
  })
);

// ============================================================================
// Stage E3-C — Splunk Enterprise Security Connectivity & Capability APIs (RBAC)
// ============================================================================

app.use(
  '/api/integrations/splunk-es',
  createSplunkEsAdminRouter({
    splunkEsIntegrations,
    guards: rbacGuards,
  })
);

app.get('/api/assessments', (req, res) => {
  const operator = authorizePermission('assessments.view', req, res);
  if (!operator) return;
  const status =
    typeof req.query.status === 'string' &&
    ['queued', 'running', 'completed', 'failed', 'cancelled', 'timed_out'].includes(
      req.query.status
    )
      ? (req.query.status as
          | 'queued'
          | 'running'
          | 'completed'
          | 'failed'
          | 'cancelled'
          | 'timed_out')
      : undefined;
  const limit = req.query.limit ? Number(req.query.limit) : 50;
  const offset = req.query.offset ? Number(req.query.offset) : 0;
  const assessments = assessmentManager.listAssessments({ status, limit, offset });
  res.json({
    count: assessments.length,
    activeCount: assessmentManager.getActiveCount(),
    maxConcurrent: assessmentManager.getMaxConcurrent(),
    assessments,
  });
});

app.get('/api/assessments/:id', (req, res) => {
  const operator = authorizePermission('assessments.view', req, res);
  if (!operator) return;
  const detail = assessmentManager.getAssessment(String(req.params.id || ''));
  if (!detail) {
    res.status(404).json({ error: 'Assessment not found.', code: 'ASSESSMENT_NOT_FOUND' });
    return;
  }
  res.json({ assessment: detail });
});

app.post('/api/assessments/:id/cancel', (req, res) => {
  const operator = authorizePermission('assessments.cancel', req, res);
  if (!operator) return;
  const id = String(req.params.id || '');
  const result = assessmentManager.cancel(id, operator.operatorId, getCorrelationId(res));
  if (result.status === 'not_found') {
    res.status(404).json({ error: 'Assessment not found.', code: 'ASSESSMENT_NOT_FOUND' });
    return;
  }
  res.status(result.cancelled ? 200 : 409).json({
    assessmentId: id,
    ...result,
  });
});

app.delete('/api/assessments/:id', (req, res) => {
  const operator = authorizePermission('assessments.delete', req, res);
  if (!operator) return;
  const id = String(req.params.id || '');
  const result = assessmentManager.deleteAssessment(
    id,
    operator.operatorId,
    getCorrelationId(res)
  );
  if (result.reason === 'running') {
    res.status(409).json({
      error: 'Cannot delete a queued or running assessment. Cancel it first.',
      code: 'ASSESSMENT_ACTIVE',
    });
    return;
  }
  if (!result.deleted) {
    res.status(404).json({ error: 'Assessment not found.', code: 'ASSESSMENT_NOT_FOUND' });
    return;
  }
  res.json({ deleted: true, id });
});

app.get('/api/plugins', (req, res) => {
  const operator = authorizePermission('modules.view', req, res);
  if (!operator) return;
  const plugins = defaultScannerRegistry.listPluginApiDescriptors();
  const executableCount = plugins.filter((p) => p.executable).length;
  const implementedCount = plugins.filter((p) => p.implementationStatus === 'implemented').length;
  const verifiedCount = plugins.filter(
    (p) => p.executable && p.completeness !== 'incomplete'
  ).length;
  const incompleteCount = plugins.filter(
    (p) => p.executable && p.completeness === 'incomplete'
  ).length;
  const plannedCount = plugins.filter((p) => p.implementationStatus === 'planned').length;
  const unavailableCount = plugins.filter((p) => p.implementationStatus === 'unavailable').length;
  res.json({
    count: plugins.length,
    executableCount,
    implementedCount,
    verifiedCount,
    incompleteCount,
    plannedCount,
    unavailableCount,
    plugins,
  });
});

app.post('/api/plugins/validate-settings', (req, res) => {
  const operator = authorizeAnyPermission(['modules.manage', 'assessments.create'], req, res);
  if (!operator) return;
  const { moduleId, settings } = req.body || {};
  const id = String(moduleId ?? '').trim();
  if (!id) {
    res.status(400).json({
      valid: false,
      errors: ['moduleId is required.'],
      fieldErrors: {},
      normalized: {},
    });
    return;
  }
  const result = defaultScannerRegistry.validateModuleSettings(id, settings);
  res.status(result.valid ? 200 : 400).json(result);
});

app.post('/api/assess', async (req, res) => {
  const actor = authorizePermission('assessments.execute', req, res);
  if (!actor) return;

  let plan;
  try {
    plan = prepareAssessmentPlan(defaultScannerRegistry, req.body || {});
  } catch (err: any) {
    if (err instanceof AssessmentRequestError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    if (err instanceof InvalidModuleSettingsError) {
      res.status(400).json({
        error: err.message,
        code: err.code,
        moduleId: err.moduleId,
        details: err.details,
        fieldErrors: err.fieldErrors,
      });
      return;
    }
    res.status(400).json({ error: err?.message || 'Invalid assessment request.' });
    return;
  }

  const controller = new AbortController();
  res.on('close', () => {
    if (!res.writableEnded) controller.abort();
  });

  const idempotencyKey =
    (typeof req.headers['idempotency-key'] === 'string' ? req.headers['idempotency-key'] : null) ??
    (typeof req.body?.idempotencyKey === 'string' ? req.body.idempotencyKey : null);

  try {
    const execution = await assessmentManager.execute({
      targetUrl: plan.targetUrl,
      profile: plan.profile,
      actorId: actor.operatorId,
      correlationId: getCorrelationId(res),
      idempotencyKey,
      externalSignal: controller.signal,
      runner: async ({ signal }) => {
        const report = await executeAssessmentPlan({
          registry: defaultScannerRegistry,
          plan,
          validatePublicTarget: assertSafePublicUrl,
          fetchValidatedResponse: fetchValidatedPublicResponse,
          fetchSecurityTxt: fetchValidatedSecurityTxt,
          fetchHttpMethods: fetchValidatedHttpMethods,
          inspectTlsCertificate: inspectValidatedTlsCertificate,
          inspectDnsRecords: inspectValidatedDnsRecords,
          fetchApiDiscovery: fetchValidatedApiDiscovery,
          fetchGraphqlDiscovery: fetchValidatedGraphqlDiscovery,
          fetchXssCanary: fetchValidatedXssCanary,
          signal,
        });
        return report as unknown as Record<string, unknown>;
      },
    });
    res.setHeader('X-Assessment-Id', execution.assessmentId);
    if (execution.replayedFromIdempotencyKey) {
      res.setHeader('X-Idempotent-Replay', 'true');
    }
    res.json(execution.report);
  } catch (err: unknown) {
    const safeErr = sanitizeAssessmentError(err);
    res.status(safeErr.statusCode).json({
      error: safeErr.message,
      code: safeErr.code,
      ...(safeErr.existingAssessmentId
        ? { existingAssessmentId: safeErr.existingAssessmentId }
        : {}),
    });
  }
});

app.post('/api/assess/stream', async (req, res) => {
  const actor = authorizePermission('assessments.execute', req, res);
  if (!actor) return;

  // Steps 1-4 run BEFORE opening SSE stream or touching any target network
  let plan;
  try {
    plan = prepareAssessmentPlan(defaultScannerRegistry, req.body || {});
  } catch (err: any) {
    if (err instanceof AssessmentRequestError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    if (err instanceof InvalidModuleSettingsError) {
      res.status(400).json({
        error: err.message,
        code: err.code,
        moduleId: err.moduleId,
        details: err.details,
        fieldErrors: err.fieldErrors,
      });
      return;
    }
    res.status(400).json({ error: err?.message || 'Invalid assessment request.' });
    return;
  }

  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  let seq = 0;
  const sendEvent = (event: string, payload: unknown) => {
    if (res.writableEnded) return;
    res.write(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
  };

  const emitLog = (
    level: 'info' | 'success' | 'warn' | 'error',
    stage: string,
    message: string
  ) => {
    seq += 1;
    sendEvent('log', {
      id: `log-${Date.now()}-${seq}`,
      timestamp: new Date().toISOString(),
      level,
      stage,
      message,
    });
  };

  const controller = new AbortController();
  res.on('close', () => {
    if (!res.writableEnded) controller.abort();
  });

  const idempotencyKey =
    (typeof req.headers['idempotency-key'] === 'string' ? req.headers['idempotency-key'] : null) ??
    (typeof req.body?.idempotencyKey === 'string' ? req.body.idempotencyKey : null);

  try {
    const execution = await assessmentManager.execute({
      targetUrl: plan.targetUrl,
      profile: plan.profile,
      actorId: actor.operatorId,
      correlationId: getCorrelationId(res),
      idempotencyKey,
      externalSignal: controller.signal,
      runner: async ({ signal }) => {
        const report = await executeAssessmentPlan({
          registry: defaultScannerRegistry,
          plan,
          validatePublicTarget: assertSafePublicUrl,
          fetchValidatedResponse: fetchValidatedPublicResponse,
          fetchSecurityTxt: fetchValidatedSecurityTxt,
          fetchHttpMethods: fetchValidatedHttpMethods,
          inspectTlsCertificate: inspectValidatedTlsCertificate,
          inspectDnsRecords: inspectValidatedDnsRecords,
          fetchApiDiscovery: fetchValidatedApiDiscovery,
          fetchGraphqlDiscovery: fetchValidatedGraphqlDiscovery,
          fetchXssCanary: fetchValidatedXssCanary,
          signal,
          log: emitLog,
        });
        return report as unknown as Record<string, unknown>;
      },
    });
    sendEvent('complete', execution.report);
    res.end();
  } catch (err: unknown) {
    const safeErr = sanitizeAssessmentError(err);
    emitLog('error', 'ERROR', safeErr.message);
    sendEvent('error', { error: safeErr.message, code: safeErr.code });
    res.end();
  }
});

app.post('/api/ai/analyze', async (req, res) => {
  const actor = authorizePermission('findings.update', req, res);
  if (!actor) return;
  const correlationId = getCorrelationId(res);
  try {
    const { report, providerId } = req.body || {};
    if (!report || !Array.isArray(report.findings)) {
      res.status(400).json({ error: 'A valid scan report with findings is required.' });
      return;
    }

    const requestedProviderId =
      typeof providerId === 'string' && providerId.trim() ? providerId.trim() : null;

    const target = resolveAiRuntimeExecutionTarget(
      aiProviders,
      process.env,
      requestedProviderId
    );

    const compactFindings = report.findings.slice(0, 12).map((f: any) => ({
      id: f.id,
      title: f.title,
      category: f.category,
      severity: f.severity,
      status: f.status,
      confidence: f.confidence,
      evidence: f.evidence,
    }));

    const promptText = `You are a defensive application security architect reviewing authorized passive scan evidence for ${String(report.assessment_scope?.target_url || 'target')}.
Never invent findings beyond the evidence provided. Return a concise JSON object with keys:
- "executive_summary": 3-4 factual sentences summarizing risk posture and remediation order.
- "priority_actions": array of 3-5 concrete defensive engineering action strings.
Evidence JSON:
${JSON.stringify({ severity_counts: report.scan_statistics?.severity_counts, findings: compactFindings })}`;

    const completion = await executeAiProviderJsonCompletion<{
      executive_summary?: unknown;
      priority_actions?: unknown;
    }>(
      target,
      {
        systemPrompt:
          'You are a defensive application security architect. Never invent findings beyond the provided evidence. Always return strictly valid JSON.',
        userPrompt: promptText,
      },
      { env: process.env }
    );

    auditLog.record({
      actorId: actor.operatorId,
      action: 'ai_provider.runtime_analyze',
      targetResource: target.providerId
        ? `ai_provider:${target.providerId}`
        : 'ai_provider:legacy_env_gemini',
      outcome: 'success',
      correlationId,
      metadata: {
        providerId: target.providerId,
        providerType: target.providerType,
        model: target.model,
        source: target.source,
        latencyMs: completion.latencyMs,
      },
    });

    res.json({
      provider: completion.provider,
      providerId: completion.providerId,
      providerName: completion.providerName,
      model: completion.model,
      source: completion.source,
      latencyMs: completion.latencyMs,
      executive_summary: String(completion.parsed.executive_summary || '').slice(0, 1400),
      priority_actions: Array.isArray(completion.parsed.priority_actions)
        ? completion.parsed.priority_actions
            .slice(0, 6)
            .map((s: unknown) => String(s).slice(0, 320))
        : [],
    });
  } catch (err: unknown) {
    if (err instanceof AiRuntimeError) {
      res.status(err.statusCode).json({
        error: err.message,
        code: err.code,
      });
      return;
    }
    if (err instanceof SecretVaultError || err instanceof ProviderValidationError) {
      res.status(err.statusCode).json({
        error: err.message,
        code: err.code,
      });
      return;
    }
    const rawMsg = err instanceof Error ? err.message : 'AI analysis failed to complete.';
    res.status(502).json({
      error: redactSecretsInString(rawMsg).slice(0, 240),
      code: 'AI_ANALYSIS_FAILED',
    });
  }
});

function writeReportPdf(safeReport: any, res: express.Response, filename = 'sovaeye_report.pdf'): void {
  const isSimulated =
    safeReport?.evidence_origin === SIMULATION_EVIDENCE_ORIGIN ||
    Boolean(safeReport?.simulation_warning) ||
    Boolean(safeReport?.simulation_metadata);
  const simulationWarning =
    typeof safeReport?.simulation_warning === 'string' && safeReport.simulation_warning.trim()
      ? safeReport.simulation_warning.trim()
      : SIMULATION_WARNING_BANNER;
  const simMeta = safeReport?.simulation_metadata || null;

  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  const doc = new PDFDocument({ margin: 48, size: 'LETTER' });
  doc.pipe(res);

  if (isSimulated) {
    doc
      .fontSize(11)
      .font('Helvetica-Bold')
      .fillColor('#b45309')
      .text(simulationWarning);
    doc
      .fontSize(9)
      .font('Helvetica')
      .fillColor('#92400e')
      .text(
        `Evidence Origin: simulation${
          simMeta
            ? `  |  Environment: ${simMeta.environment_id ?? simMeta.environmentId}  |  Scenario: ${simMeta.scenario_id ?? simMeta.scenarioId}  |  Seed: ${simMeta.seed}  |  Real Vendor Verified: 0/11`
            : '  |  Real Vendor Verified: 0/11'
        }`
      );
    doc.moveDown(0.6);
  }

  doc
    .fillColor('#0f172a')
    .fontSize(18)
    .font('Helvetica-Bold')
    .text(
      isSimulated
        ? 'SoVaEye — Simulated Security Assessment Report'
        : 'SoVaEye — Authorized Security Assessment Report'
    );
  doc.moveDown(0.4);
  doc
    .fontSize(10)
    .font('Helvetica')
    .fillColor('#475569')
    .text(
      `Target: ${safeReport.assessment_scope?.target_url || 'N/A'}  |  Profile: ${safeReport.assessment_scope?.scan_profile || 'passive'}  |  Generated: ${new Date().toISOString()}${isSimulated ? '  |  Origin: simulation' : ''}`
    );
  doc.moveDown(1);

  doc.fillColor('#0f172a').fontSize(13).font('Helvetica-Bold').text('1. Executive Summary');
  doc.moveDown(0.3);
  if (isSimulated) {
    doc.fontSize(9.5).font('Helvetica-Bold').fillColor('#b45309').text(simulationWarning);
    doc.moveDown(0.2);
  }
  doc.fillColor('#0f172a').fontSize(10).font('Helvetica').text(String(safeReport.executive_summary || ''));
  doc.moveDown(0.8);

  const sev = safeReport.scan_statistics?.severity_counts || {};
  const stats = safeReport.scan_statistics || {};
  doc.fontSize(11).font('Helvetica-Bold').text(
    `Severity Totals — Critical: ${sev.Critical ?? 0} | High: ${sev.High ?? 0} | Medium: ${sev.Medium ?? 0} | Low: ${sev.Low ?? 0} | Informational: ${sev.Informational ?? 0}`
  );
  const executedCount = Array.isArray(stats.scanners_executed) ? stats.scanners_executed.length : 0;
  const insufficientCount = Array.isArray(stats.scanners_insufficient_evidence)
    ? stats.scanners_insufficient_evidence.length
    : 0;
  const failedCount = Array.isArray(stats.scanners_failed) ? stats.scanners_failed.length : 0;
  const skippedCount = Array.isArray(stats.scanners_skipped) ? stats.scanners_skipped.length : 0;
  doc
    .fontSize(9.5)
    .font('Helvetica')
    .fillColor('#334155')
    .text(
      `Scanner Execution — Executed: ${executedCount} | Insufficient Evidence: ${insufficientCount} | Failed: ${failedCount} | Skipped: ${skippedCount}`
    );
  doc.moveDown(0.8);

  doc.fillColor('#0f172a').fontSize(13).font('Helvetica-Bold').text('2. Security Findings');
  doc.moveDown(0.3);
  if (isSimulated) {
    doc
      .fontSize(9.5)
      .font('Helvetica-Bold')
      .fillColor('#b45309')
      .text(`${simulationWarning} (evidence_origin: simulation)`);
    doc.moveDown(0.3);
  } else {
    doc.moveDown(0.1);
  }
  const findings = Array.isArray(safeReport.findings) ? safeReport.findings : [];
  for (const f of findings) {
    const originTag = f.evidence_origin || (isSimulated ? SIMULATION_EVIDENCE_ORIGIN : null);
    doc
      .fontSize(10.5)
      .font('Helvetica-Bold')
      .fillColor('#0f172a')
      .text(
        `[${f.severity}] ${f.id} — ${f.title} (${f.status}, State: ${f.result_status || 'N/A'}, Confidence: ${f.confidence}${originTag ? `, Origin: ${originTag}` : ''})`
      );
    doc
      .fontSize(9.5)
      .font('Helvetica')
      .fillColor('#334155')
      .text(`Endpoint: ${f.affected_url}  |  Category: ${f.category}  |  CVSS: ${f.cvss_score ?? 'N/A'}`);
    doc.text(`Summary: ${f.summary}`);
    doc.text(`Remediation: ${f.remediation}`);
    if (Array.isArray(f.evidence_references) && f.evidence_references.length > 0) {
      doc.text(`Evidence References: ${f.evidence_references.join(', ')}`);
    }
    if (typeof f.redacted_evidence_excerpt === 'string' && f.redacted_evidence_excerpt.trim()) {
      doc.text(`Redacted Excerpt: ${f.redacted_evidence_excerpt}`);
    }
    if (typeof f.limitations === 'string' && f.limitations.trim()) {
      doc.text(`Scope / Limitations: ${f.limitations}`);
    }
    doc.moveDown(0.5);
  }

  doc.moveDown(0.5);
  doc.fontSize(13).font('Helvetica-Bold').fillColor('#0f172a').text('3. Assessment Limitations');
  doc.moveDown(0.3);
  for (const lim of safeReport.assessment_limitations || []) {
    doc.fontSize(9.5).font('Helvetica').text(`• ${lim}`);
  }
  doc.end();
}

app.post('/api/reports/export', (req, res) => {
  const actor = authorizePermission('reports.export', req, res);
  if (!actor) return;
  try {
    const { report, format } = req.body || {};
    if (!report) {
      res.status(400).json({ error: 'Report payload is required.' });
      return;
    }
    const safeReport = sanitizeReportForExport(report);
    const fmt = String(format || 'json').toLowerCase();
    if (!SUPPORTED_REPORT_EXPORT_FORMATS.includes(fmt as (typeof SUPPORTED_REPORT_EXPORT_FORMATS)[number])) {
      res.status(400).json({
        error: `Unsupported format '${fmt}'. Supported formats: ${SUPPORTED_REPORT_EXPORT_FORMATS.join(', ')}.`,
      });
      return;
    }

    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    auditLog.record({
      actorId: actor.operatorId,
      action: 'report.exported',
      targetResource: String(safeReport?.assessment_scope?.target_url || 'report:web_api'),
      outcome: 'success',
      correlationId: getCorrelationId(res),
      metadata: {
        format: fmt,
        findingsCount: Array.isArray(safeReport?.findings) ? safeReport.findings.length : 0,
        evidenceOrigin: safeReport?.evidence_origin ?? 'live_target',
      },
    });

    if (fmt === 'json') {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_report.json"');
      res.send(JSON.stringify(safeReport, null, 2));
      return;
    }
    if (fmt === 'html') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_report.html"');
      res.send(renderReportHtml(safeReport));
      return;
    }
    if (fmt === 'sarif') {
      res.setHeader('Content-Type', 'application/sarif+json; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_report.sarif.json"');
      res.send(JSON.stringify(buildSarif210Report(safeReport, { version: '1.0.1' }), null, 2));
      return;
    }
    if (fmt === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_findings.csv"');
      res.send(buildFindingsCsvReport(safeReport));
      return;
    }
    if (fmt === 'md') {
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_report.md"');
      res.send(buildMarkdownExecutiveReport(safeReport));
      return;
    }
    writeReportPdf(safeReport, res, 'sovaeye_report.pdf');
  } catch (err: any) {
    res.status(500).json({
      error: redactSecretsInString(String(err?.message || 'Report export failed.')).slice(0, 240),
    });
  }
});

// Stage 10E: Persistent Findings Triage & Remediation Status API + Standards-Based Findings Export
app.get('/api/findings/triage', (req, res) => {
  const actor = authorizePermission('findings.view', req, res);
  if (!actor) return;
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  try {
    const statusParam =
      typeof req.query.status === 'string' && req.query.status.trim()
        ? (req.query.status.trim() as any)
        : undefined;
    const limitParam = req.query.limit ? Number(req.query.limit) : undefined;
    const items = findingsTriageService.listTriageStates({
      status: statusParam,
      limit: limitParam,
    });
    res.json({ count: items.length, items });
  } catch (err: any) {
    if (err instanceof FindingTriageValidationError) {
      res.status(400).json({ error: err.message, code: err.code });
      return;
    }
    res.status(500).json({ error: 'Unable to load finding triage records.' });
  }
});

app.put('/api/findings/triage', (req, res) => {
  const actor = authorizePermission('findings.update', req, res);
  if (!actor) return;
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  try {
    const body = req.body || {};
    const record = findingsTriageService.upsertTriageState(
      {
        findingKey: String(body.findingKey ?? ''),
        findingId: String(body.findingId ?? ''),
        targetUrl: typeof body.targetUrl === 'string' ? body.targetUrl : '',
        triageStatus: body.triageStatus,
        assignee: typeof body.assignee === 'string' ? body.assignee : '',
        notes: typeof body.notes === 'string' ? body.notes : '',
      },
      actor.operatorId,
      getCorrelationId(res)
    );
    res.json({ record });
  } catch (err: any) {
    if (err instanceof FindingTriageValidationError) {
      res.status(400).json({ error: err.message, code: err.code });
      return;
    }
    res.status(500).json({ error: 'Unable to persist finding triage state.' });
  }
});

app.post('/api/findings/export', (req, res) => {
  const actor = authorizePermission('findings.export', req, res);
  if (!actor) return;
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  try {
    const { findings, format, targetUrl, evidenceOrigin } = req.body || {};
    if (!Array.isArray(findings)) {
      res.status(400).json({ error: 'findings array is required.' });
      return;
    }
    const fmt = String(format || 'sarif').toLowerCase();
    if (!['sarif', 'csv', 'json', 'md'].includes(fmt)) {
      res.status(400).json({ error: `Unsupported findings export format '${fmt}'. Use sarif, csv, json, or md.` });
      return;
    }
    const hasSimulated = findings.some((f: any) => f?.evidence_origin === 'simulation') || evidenceOrigin === 'simulation';
    const syntheticReport = sanitizeReportForExport({
      project: { name: 'SoVaEye', version: '1.0.1' },
      assessment_scope: {
        target_url: String(targetUrl || 'consolidated-findings'),
        scan_profile: 'consolidated',
      },
      evidence_origin: hasSimulated ? 'simulation' : String(evidenceOrigin || 'live_target'),
      ...(hasSimulated
        ? { simulation_warning: 'SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE' }
        : {}),
      executive_summary: `Exported ${findings.length} consolidated security finding(s) from SoVaEye Findings Management.`,
      scan_statistics: {
        completed_at: new Date().toISOString(),
        severity_counts: {
          Critical: findings.filter((f: any) => f?.severity === 'Critical').length,
          High: findings.filter((f: any) => f?.severity === 'High').length,
          Medium: findings.filter((f: any) => f?.severity === 'Medium').length,
          Low: findings.filter((f: any) => f?.severity === 'Low').length,
          Informational: findings.filter((f: any) => f?.severity === 'Informational').length,
        },
      },
      findings,
      assessment_limitations: [],
    });

    auditLog.record({
      actorId: actor.operatorId,
      action: 'findings.exported',
      operationCategory: 'assessment',
      targetResource: String(targetUrl || 'findings:consolidated'),
      outcome: 'success',
      correlationId: getCorrelationId(res),
      metadata: {
        format: fmt,
        findingsCount: findings.length,
        evidenceOrigin: syntheticReport.evidence_origin,
      },
    });

    if (fmt === 'sarif') {
      res.setHeader('Content-Type', 'application/sarif+json; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_findings.sarif.json"');
      res.send(JSON.stringify(buildSarif210Report(syntheticReport, { version: '1.0.1' }), null, 2));
      return;
    }
    if (fmt === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_findings.csv"');
      res.send(buildFindingsCsvReport(syntheticReport));
      return;
    }
    if (fmt === 'md') {
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_findings.md"');
      res.send(buildMarkdownExecutiveReport(syntheticReport));
      return;
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="sovaeye_findings.json"');
    res.send(JSON.stringify(syntheticReport, null, 2));
  } catch (err: any) {
    res.status(500).json({
      error: redactSecretsInString(String(err?.message || 'Findings export failed.')).slice(0, 240),
    });
  }
});

app.post('/api/config/validate', (req, res) => {
  const actor = authorizeAnyPermission(['settings.view', 'assessments.create', 'modules.view'], req, res);
  if (!actor) return;
  try {
    const { yamlText } = req.body || {};
    const { document: parsed } = parseUntrustedStructuredSpec(String(yamlText || ''), {
      maxBytes: 128 * 1024,
      allowYaml: true,
    }) as { document: Record<string, any> };
    const errors: string[] = [];
    const warnings: string[] = [];

    const baseUrl = String(parsed?.target?.base_url || '').trim();
    if (!baseUrl) {
      errors.push('target.base_url is required.');
    } else {
      try {
        const u = new URL(baseUrl);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') {
          errors.push('target.base_url must use http or https.');
        }
      } catch {
        errors.push('target.base_url is not a valid URL.');
      }
    }

    if (!parsed?.target?.authorization_confirmed) {
      warnings.push('target.authorization_confirmed is false — CLI will require explicit confirmation before scanning.');
    }

    const profile = String(parsed?.scan?.profile || 'passive');
    if (!['passive', 'standard'].includes(profile)) {
      errors.push(`scan.profile must be 'passive' or 'standard', got '${profile}'.`);
    }

    const provider = String(parsed?.ai?.provider || 'ollama');
    if (!['openai', 'anthropic', 'xai', 'gemini', 'ollama', 'none'].includes(provider)) {
      errors.push(`ai.provider '${provider}' is not supported.`);
    }

    const formats = Array.isArray(parsed?.reports?.formats) ? parsed.reports.formats : [];
    for (const f of formats) {
      if (!SUPPORTED_REPORT_EXPORT_FORMATS.includes(String(f).toLowerCase() as any)) {
        errors.push(`Unsupported report format '${f}'.`);
      }
    }

    if (parsed?.schedule && typeof parsed.schedule === 'object') {
      const unit = String(parsed.schedule.interval_unit || 'hours').toLowerCase();
      const val = Number(parsed.schedule.interval_value ?? 24);
      if (!['minutes', 'hours', 'days', 'weekly'].includes(unit)) {
        errors.push(`schedule.interval_unit '${unit}' must be minutes, hours, days, or weekly.`);
      }
      if (!Number.isFinite(val) || val < 1 || val > 365) {
        errors.push('schedule.interval_value must be a number between 1 and 365.');
      }
      if (parsed.schedule.enabled && !parsed?.target?.authorization_confirmed) {
        warnings.push('schedule.enabled is true while target.authorization_confirmed is false.');
      }
    }

    res.json({ valid: errors.length === 0, errors, warnings });
  } catch (err: any) {
    const message =
      err instanceof SpecValidationError
        ? err.message
        : redactSecretsInString(String(err?.message || 'Invalid YAML syntax.')).slice(0, 200);
    res.status(400).json({
      valid: false,
      errors: [message],
      warnings: [],
    });
  }
});

function requireSourceBrowserAccess(
  req: express.Request,
  res: express.Response
): boolean {
  if (!runtime.config.enableSourceBrowser) {
    auditLog.record({
      actorId: 'anonymous',
      action: 'source.access_denied',
      targetResource: req.path,
      outcome: 'denied',
      correlationId: getCorrelationId(res),
      metadata: { reason: 'source_browser_disabled' },
    });
    res.status(403).json({
      error: 'Source browser endpoints are disabled in this deployment mode.',
      code: 'SOURCE_BROWSER_DISABLED',
    });
    return false;
  }
  return Boolean(authorizePermission('system.operations.manage', req, res));
}

app.get('/api/source/tree', (req, res) => {
  if (!requireSourceBrowserAccess(req, res)) return;
  const files = listPythonFiles(SOVAEYE_ROOT, SOVAEYE_ROOT);
  res.json({ root: 'SoVaEye', count: files.length, files });
});

app.get('/api/source/file', (req, res) => {
  if (!requireSourceBrowserAccess(req, res)) return;
  const rel = String(req.query.path || '');
  const safePath = resolveSafeSourcePath(SOVAEYE_ROOT, rel);
  if (!safePath.ok || !safePath.resolvedPath) {
    res.status(safePath.statusCode ?? 400).json({
      error: safePath.error ?? 'Invalid source file path.',
      code: safePath.code ?? 'SOURCE_PATH_INVALID',
    });
    return;
  }
  try {
    const content = fs.readFileSync(safePath.resolvedPath, 'utf-8');
    res.json({ path: rel, content });
  } catch {
    res.status(500).json({
      error: 'Unable to read requested source file.',
      code: 'SOURCE_READ_ERROR',
    });
  }
});

app.get('/api/source/download', async (req, res) => {
  if (!requireSourceBrowserAccess(req, res)) return;
  try {
    const zip = new JSZip();
    const files = listPythonFiles(SOVAEYE_ROOT, SOVAEYE_ROOT);
    for (const f of files) {
      const safePath = resolveSafeSourcePath(SOVAEYE_ROOT, f.path);
      if (safePath.ok && safePath.resolvedPath) {
        zip.file(`SoVaEye/${f.path}`, fs.readFileSync(safePath.resolvedPath));
      }
    }
    const buffer = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="SoVaEye-python-v1.0.0.zip"');
    res.send(buffer);
  } catch {
    res.status(500).json({
      error: 'Failed to package Python repository.',
      code: 'SOURCE_ARCHIVE_ERROR',
    });
  }
});

// ---------------------------------------------------------------------------
// Stage 8A + Stage 8P: RBAC-Protected Unified Infrastructure APIs
// ---------------------------------------------------------------------------

app.get('/api/infrastructure/platforms', (req, res) => {
  const operator = authorizePermission('infrastructure.view', req, res);
  if (!operator) return;
  const platforms = defaultInfrastructureRegistry.listPlatforms();
  res.json({
    count: platforms.length,
    platforms,
  });
});

function enrichAdapterVerificationStatus(
  adapter: ReturnType<typeof defaultInfrastructureRegistry.listAdapters>[number]
) {
  if (!adapter.verificationStatus) return adapter;
  let latestValidationAt: string | null =
    adapter.verificationStatus.lastSuccessfulValidationAt ?? null;
  for (const profile of connectionProfiles.list()) {
    if (
      profile.adapterId === adapter.id &&
      profile.status === 'verified' &&
      typeof profile.lastValidatedAt === 'string' &&
      profile.lastValidatedAt.trim()
    ) {
      if (!latestValidationAt || profile.lastValidatedAt > latestValidationAt) {
        latestValidationAt = profile.lastValidatedAt;
      }
    }
  }
  return {
    ...adapter,
    verificationStatus: {
      ...adapter.verificationStatus,
      lastSuccessfulValidationAt: latestValidationAt,
    },
  };
}

app.get('/api/infrastructure/adapters', (req, res) => {
  const operator = authorizePermission('infrastructure.view', req, res);
  if (!operator) return;
  const platformFamily = req.query.platformFamily
    ? (String(req.query.platformFamily).trim() as PlatformFamilyId)
    : undefined;
  const status = req.query.status
    ? (String(req.query.status).trim() as AdapterImplementationStatus)
    : undefined;
  const adapters = defaultInfrastructureRegistry
    .listAdapters({
      ...(platformFamily ? { platformFamily } : {}),
      ...(status ? { status } : {}),
    })
    .map(enrichAdapterVerificationStatus);
  const implementedCount = adapters.filter((a) => a.executable).length;
  const incompleteCount = adapters.filter(
    (a) => a.implementationStatus === 'unavailable' && a.executable
  ).length;
  const plannedCount = adapters.filter((a) => a.implementationStatus === 'planned').length;
  const unavailableCount = adapters.filter((a) => a.implementationStatus === 'unavailable').length;

  const verificationSummary = {
    unitTested: adapters.filter((a) => a.verificationStatus?.unitTested).length,
    mockIntegrationTested: adapters.filter((a) => a.verificationStatus?.mockIntegrationTested).length,
    loopbackIntegrationTested: adapters.filter(
      (a) => a.verificationStatus?.loopbackIntegrationTested
    ).length,
    stagingVerified: adapters.filter((a) => a.verificationStatus?.stagingVerified).length,
    realVendorIntegrationTested: adapters.filter(
      (a) => a.verificationStatus?.realVendorIntegrationTested
    ).length,
    notExternallyVerified: adapters.filter(
      (a) => !a.verificationStatus?.realVendorIntegrationTested
    ).length,
  };

  res.json({
    count: adapters.length,
    implementedCount,
    plannedCount,
    unavailableCount,
    implementationSummary: {
      total: adapters.length,
      implemented: implementedCount,
      incomplete: incompleteCount,
      planned: plannedCount,
      unavailable: unavailableCount,
    },
    verificationSummary,
    adapters,
  });
});

app.get('/api/infrastructure/adapters/:id', (req, res) => {
  const operator = authorizePermission('infrastructure.view', req, res);
  if (!operator) return;
  const id = String(req.params.id ?? '').trim();
  const adapter = defaultInfrastructureRegistry.getMetadata(id);
  if (!adapter) {
    res.status(404).json({
      error: `Infrastructure adapter '${id}' not found.`,
      code: 'ADAPTER_NOT_FOUND',
    });
    return;
  }
  res.json({ adapter: enrichAdapterVerificationStatus(adapter) });
});

app.get('/api/infrastructure/modules', (req, res) => {
  const operator = authorizePermission('infrastructure.view', req, res);
  if (!operator) return;
  const domain = req.query.domain
    ? (String(req.query.domain).trim() as AssessmentPlatformDomain)
    : undefined;
  const platformFamily = req.query.platformFamily
    ? (String(req.query.platformFamily).trim() as PlatformFamilyId)
    : undefined;
  const status = req.query.status
    ? (String(req.query.status).trim() as AssessmentModuleStatus)
    : undefined;
  const executionMethod = req.query.executionMethod
    ? (String(req.query.executionMethod).trim() as AssessmentExecutionMethod)
    : undefined;
  const query = req.query.q ? String(req.query.q).trim() : undefined;

  const metrics = defaultAssessmentModuleRegistry.getMetrics();
  const domains = defaultAssessmentModuleRegistry.listDomains();
  const modules = defaultAssessmentModuleRegistry.listModules({
    ...(domain ? { domain } : {}),
    ...(platformFamily ? { platformFamily } : {}),
    ...(status ? { status } : {}),
    ...(executionMethod ? { executionMethod } : {}),
    ...(query ? { query } : {}),
  });

  res.json({
    catalogVersion: metrics.catalogVersion,
    metrics,
    domains,
    count: modules.length,
    modules,
  });
});

app.get('/api/infrastructure/modules/:id', (req, res) => {
  const operator = authorizePermission('infrastructure.view', req, res);
  if (!operator) return;
  const id = String(req.params.id || '').trim();
  const descriptor = defaultAssessmentModuleRegistry.getDescriptor(id);
  if (!descriptor) {
    res.status(404).json({
      error: `Assessment module '${id}' was not found in the catalog.`,
      code: 'UNKNOWN_ASSESSMENT_MODULE',
    });
    return;
  }

  const executable = Boolean(defaultAssessmentModuleRegistry.getExecutable(id));
  const metrics = defaultAssessmentModuleRegistry.getMetrics();

  res.json({
    catalogVersion: metrics.catalogVersion,
    module: descriptor,
    executionEligibility: {
      eligible: executable,
      reason: executable
        ? 'Module is implemented and eligible for authorized read-only execution.'
        : descriptor.unavailableReason ||
          `Module '${descriptor.id}' has status '${descriptor.implementationStatus}' and cannot execute yet.`,
    },
  });
});

const OFFLINE_ASSET_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$/;

app.post('/api/infrastructure/modules/validate-offline-bundle', (req, res) => {
  if (!authorizePermission('infrastructure.execute', req, res)) return;
  const { offlineSnapshot, platformFamily } = req.body || {};
  const requestedPlatform =
    typeof platformFamily === 'string' ? platformFamily.trim().toLowerCase() : '';

  let targetValidator:
    | 'linux'
    | 'windows'
    | 'ad'
    | 'idp'
    | 'vmware'
    | 'network'
    | 'kubernetes'
    | 'cloud'
    | 'storage' =
    requestedPlatform === 'windows'
      ? 'windows'
      : requestedPlatform === 'vmware' || requestedPlatform === 'vmware_virtualization'
        ? 'vmware'
        : requestedPlatform === 'network_devices' ||
            requestedPlatform === 'network_firewall' ||
            requestedPlatform === 'network'
          ? 'network'
          : requestedPlatform === 'containers_orchestration' ||
              requestedPlatform === 'containers_kubernetes' ||
              requestedPlatform === 'kubernetes' ||
              requestedPlatform === 'k8s'
            ? 'kubernetes'
            : requestedPlatform === 'cloud_platforms' ||
                requestedPlatform === 'cloud_m365' ||
                requestedPlatform === 'cloud' ||
                requestedPlatform === 'm365'
              ? 'cloud'
              : requestedPlatform === 'storage_backup' || requestedPlatform === 'storage'
                ? 'storage'
                : requestedPlatform === 'idp'
                  ? 'idp'
                  : requestedPlatform === 'identity_infrastructure' ||
                      requestedPlatform === 'ad_identity' ||
                      requestedPlatform === 'ad'
                    ? 'ad'
                    : 'linux';

  if (offlineSnapshot && typeof offlineSnapshot.rawContent === 'string') {
    if (offlineSnapshot.rawContent.length <= 600 * 1024) {
      try {
        const preview = JSON.parse(offlineSnapshot.rawContent) as Record<string, unknown>;
        if (preview && typeof preview === 'object') {
          if (!requestedPlatform) {
            if (preview.schemaId === WINDOWS_BUNDLE_SCHEMA_ID) {
              targetValidator = 'windows';
            } else if (preview.schemaId === AD_BUNDLE_SCHEMA_ID) {
              targetValidator = 'ad';
            } else if (preview.schemaId === IDP_BUNDLE_SCHEMA_ID) {
              targetValidator = 'idp';
            } else if (preview.schemaId === VMWARE_BUNDLE_SCHEMA_ID) {
              targetValidator = 'vmware';
            } else if (preview.schemaId === NETWORK_BUNDLE_SCHEMA_ID) {
              targetValidator = 'network';
            } else if (preview.schemaId === KUBERNETES_BUNDLE_SCHEMA_ID) {
              targetValidator = 'kubernetes';
            } else if (preview.schemaId === CLOUD_M365_BUNDLE_SCHEMA_ID) {
              targetValidator = 'cloud';
            } else if (
              preview.schemaId === STORAGE_BACKUP_BUNDLE_SCHEMA_ID ||
              (typeof preview.schemaId === 'string' &&
                LEGACY_STORAGE_CONTRACT_SCHEMA_IDS.has(preview.schemaId))
            ) {
              targetValidator = 'storage';
            }
          } else if (
            (requestedPlatform === 'identity_infrastructure' ||
              requestedPlatform === 'ad_identity') &&
            preview.schemaId === IDP_BUNDLE_SCHEMA_ID
          ) {
            targetValidator = 'idp';
          }
        }
      } catch {
        // Malformed JSON falls through to standard validator error reporting
      }
    }
  }

  const summary =
    targetValidator === 'storage'
      ? summarizeStorageBackupOfflineBundleValidation(offlineSnapshot)
      : targetValidator === 'cloud'
        ? summarizeCloudM365OfflineBundleValidation(offlineSnapshot)
        : targetValidator === 'kubernetes'
          ? summarizeKubernetesOfflineBundleValidation(offlineSnapshot)
          : targetValidator === 'network'
            ? summarizeNetworkOfflineBundleValidation(offlineSnapshot)
            : targetValidator === 'vmware'
              ? summarizeVmwareOfflineBundleValidation(offlineSnapshot)
              : targetValidator === 'idp'
                ? summarizeIdpOfflineBundleValidation(offlineSnapshot)
                : targetValidator === 'ad'
                  ? summarizeAdOfflineBundleValidation(offlineSnapshot)
                  : targetValidator === 'windows'
                    ? summarizeWindowsOfflineBundleValidation(offlineSnapshot)
                    : summarizeLinuxOfflineBundleValidation(offlineSnapshot);
  res.status(summary.valid ? 200 : 400).json(summary);
});

app.post('/api/infrastructure/modules/:id/execute', async (req, res) => {
  const operator = authorizePermission('infrastructure.execute', req, res);
  if (!operator) return;
  const moduleId = String(req.params.id || '').trim();
  const descriptor = defaultAssessmentModuleRegistry.getDescriptor(moduleId);
  if (!descriptor) {
    res.status(404).json({
      error: `Assessment module '${moduleId}' was not found in the catalog.`,
      code: 'UNKNOWN_ASSESSMENT_MODULE',
    });
    return;
  }

  const {
    profileId,
    offlineTarget,
    authorization,
    executionMethod,
    moduleSettings,
    offlineSnapshot,
  } = req.body || {};

  const method = String(executionMethod || 'remote').trim() as AssessmentExecutionMethod;
  if (method !== 'remote' && method !== 'agent' && method !== 'offline') {
    res.status(400).json({
      error: "executionMethod must be one of 'remote', 'offline', or 'agent'.",
      code: 'INVALID_EXECUTION_METHOD',
    });
    return;
  }

  let profile: InfrastructureConnectionProfile | undefined = profileId
    ? connectionProfiles.get(String(profileId))
    : undefined;

  if (!profile && method === 'offline' && offlineTarget && typeof offlineTarget === 'object') {
    const rawHost = String((offlineTarget as Record<string, unknown>).targetHost ?? '').trim();
    const rawName = String((offlineTarget as Record<string, unknown>).displayName ?? rawHost).trim();
    if (!OFFLINE_ASSET_ID_PATTERN.test(rawHost)) {
      res.status(400).json({
        error:
          'offlineTarget.targetHost must be a valid asset identifier (alphanumeric, dots, hyphens, underscores, 2-128 chars).',
        code: 'INVALID_OFFLINE_TARGET',
      });
      return;
    }
    const now = new Date().toISOString();
    profile = {
      id: `offline_${rawHost.toLowerCase().replace(/[^a-z0-9_-]/g, '_')}`,
      displayName: rawName.slice(0, 128) || rawHost,
      platformFamily: descriptor.platformFamily,
      adapterId: 'offline_evidence_bundle',
      targetHost: rawHost,
      connectionMethod: 'offline_snapshot',
      credentialRefId: null,
      tlsSettings: {
        verifyCertificates: true,
        allowSelfSigned: false,
      },
      connectionTimeoutMs: 10000,
      allowedOperations: ['validate_connection', 'ingest_offline_snapshot', 'collect_readonly_config'],
      authorizationScope:
        typeof authorization?.targetScope === 'string' && authorization.targetScope.trim()
          ? authorization.targetScope.trim()
          : rawHost,
      status: 'unverified',
      createdAt: now,
      updatedAt: now,
    };
  }

  if (!profile) {
    if (!defaultAssessmentModuleRegistry.getExecutable(moduleId)) {
      res.status(501).json({
        moduleId,
        executionMethod: method,
        status: 'not_implemented',
        code: 'MODULE_NOT_IMPLEMENTED',
        error: `Assessment module '${moduleId}' is currently planned and not executable.`,
        limitations: [...descriptor.knownLimitations],
      });
      return;
    }
    const methodSpec = descriptor.executionMethods.find((m) => m.method === method);
    if (!methodSpec || methodSpec.status !== 'supported') {
      const supportedList = descriptor.executionMethods
        .filter((m) => m.status === 'supported')
        .map((m) => m.method);
      res.status(501).json({
        moduleId,
        executionMethod: method,
        status: 'not_implemented',
        code:
          methodSpec?.status === 'planned'
            ? 'EXECUTION_METHOD_NOT_IMPLEMENTED'
            : 'UNSUPPORTED_EXECUTION_METHOD',
        error:
          methodSpec?.notes ||
          `Assessment module '${moduleId}' does not support executionMethod '${method}'. Supported methods: ${supportedList.join(', ') || 'none'}.`,
        limitations: [...descriptor.knownLimitations],
      });
      return;
    }
    res.status(404).json({
      error: 'Connection profile not found (or provide offlineTarget for offline bundle execution).',
      code: 'PROFILE_NOT_FOUND',
    });
    return;
  }

  const controller = new AbortController();
  res.on('close', () => {
    if (!res.writableEnded) controller.abort();
  });

  try {
    const result = await assessmentModuleRunner.execute({
      moduleId,
      profile,
      authorization,
      executionMethod: method,
      moduleSettings:
        moduleSettings && typeof moduleSettings === 'object' ? moduleSettings : undefined,
      offlineSnapshot,
      signal: controller.signal,
    });
    auditLog.record({
      actorId: operator.operatorId,
      action: 'infrastructure_module.executed',
      targetResource: `module:${moduleId}`,
      outcome: result.status === 'completed' ? 'success' : 'failure',
      correlationId: getCorrelationId(res),
      metadata: {
        executionMethod: method,
        profileId: profile.id,
        status: result.status,
        code: result.code,
        findingsCount: result.findings.length,
      },
    });

    const FATAL_OFFLINE_BUNDLE_ERROR_CODES = new Set([
      'CROSS_PLATFORM_BUNDLE_REJECTED',
      'INVALID_NETWORK_BUNDLE_SCHEMA',
      'INVALID_NETWORK_BUNDLE_STRUCTURE',
      'UNSUPPORTED_NETWORK_BUNDLE_FORMAT',
      'DEVICE_SCOPE_MISMATCH',
      'INVALID_KUBERNETES_BUNDLE_SCHEMA',
      'INVALID_KUBERNETES_BUNDLE_STRUCTURE',
      'UNSUPPORTED_KUBERNETES_BUNDLE_FORMAT',
      'CLUSTER_SCOPE_MISMATCH',
      'INVALID_STORAGE_BUNDLE_SCHEMA',
      'INVALID_STORAGE_BUNDLE_STRUCTURE',
      'UNSUPPORTED_STORAGE_BUNDLE_FORMAT',
      'STORAGE_SCOPE_MISMATCH',
      'PAYLOAD_TOO_LARGE',
      'SNAPSHOT_TOO_LARGE',
      'OFFLINE_SNAPSHOT_TOO_LARGE',
      'MALFORMED_JSON',
      'MALFORMED_JSON_SNAPSHOT',
      'INVALID_JSON',
      'INVALID_OFFLINE_SNAPSHOT',
      'MISSING_OFFLINE_BUNDLE',
    ]);
    const hasFatalBundleRejection =
      result.evidence.length === 0 &&
      result.collectionErrors.some(
        (err) => !err.recoverable && FATAL_OFFLINE_BUNDLE_ERROR_CODES.has(err.code)
      );

    const httpStatus =
      result.status === 'not_implemented' || result.code === 'UNSUPPORTED_EXECUTION_METHOD'
        ? 501
        : result.code.startsWith('AUTHORIZATION') || result.code === 'READ_ONLY_VIOLATION'
          ? 403
          : result.status === 'failed' || hasFatalBundleRejection
            ? 400
            : 200;

    res.status(httpStatus).json(result);
  } catch {
    res.status(502).json({
      moduleId,
      assetId: `asset_${profile.id}`,
      executionMethod: method,
      status: 'failed',
      code: 'MODULE_EXECUTION_INTERNAL_ERROR',
      message: 'Assessment module execution failed due to an unexpected internal error.',
      lifecycleTrace: [],
      evidence: [],
      missingRequiredEvidenceIds: [],
      findings: [],
      soVaEyeFindings: [],
      collectionErrors: [
        {
          code: 'MODULE_EXECUTION_INTERNAL_ERROR',
          stage: 'result_assembly',
          message: 'Assessment module execution failed due to an unexpected internal error.',
          recoverable: false,
          timestamp: new Date().toISOString(),
        },
      ],
      limitations: [...descriptor.knownLimitations],
      startedAt: new Date().toISOString(),
      completedAt: new Date().toISOString(),
    });
  }
});

app.get('/api/infrastructure/auth/status', (req, res) => {
  const actor = resolveRequestActor(req, iamService);
  const bootstrap = iamService.getBootstrapStatus();
  res.json({
    mode: 'enterprise_iam_rbac',
    configured: bootstrap.bootstrapped,
    requiresClaim: false,
    requiresBootstrap: bootstrap.requiresBootstrap,
    authenticated: Boolean(actor),
    operatorId: actor?.username ?? null,
    user: actor,
  });
});

app.post('/api/infrastructure/auth/claim', (_req, res) => {
  res.status(410).json({
    error:
      'Legacy single-operator authentication has been retired by Stage 8P Enterprise IAM. Use POST /api/auth/bootstrap for first-run Super Admin setup.',
    code: 'LEGACY_AUTH_DISABLED',
  });
});

app.post('/api/infrastructure/auth/login', (_req, res) => {
  res.status(410).json({
    error:
      'Legacy single-operator authentication has been retired by Stage 8P Enterprise IAM. Use POST /api/auth/login.',
    code: 'LEGACY_AUTH_DISABLED',
  });
});

app.post(
  '/api/infrastructure/auth/logout',
  rbacGuards.requireAuth({ allowMustChangePassword: true }),
  (req, res) => {
    const actor = (req as IamAugmentedRequest).iamActor!;
    iamService.logout(actor, {
      ...extractRequestMeta(req, process.env),
      correlationId: getCorrelationId(res),
    });
    clearSessionCookie(req, res, process.env);
    res.json({ ok: true, revoked: true });
  }
);

app.get('/api/infrastructure/credentials', (req, res) => {
  if (!authorizePermission('infrastructure.view', req, res)) return;
  const credentials = credentialManager.listReferences();
  res.json({
    count: credentials.length,
    storageLimitation:
      'Ephemeral in-memory credentials are cleared on server restart and never persisted to disk or browser storage. Environment-backed credential metadata references persist in SQLite while secret values remain strictly in server process.env.',
    credentials,
  });
});

app.post('/api/infrastructure/credentials', (req, res) => {
  const operator = authorizePermission('infrastructure.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const created = credentialManager.createReference(req.body || {});
    auditLog.record({
      actorId: operator.operatorId,
      action: 'credential.created',
      targetResource: `credential:${created.id}`,
      outcome: 'success',
      correlationId,
      metadata: {
        category: created.category,
        storageBackend: created.storageBackend,
        allowedPlatforms: created.allowedPlatforms,
      },
    });
    res.status(201).json({ credential: created });
  } catch (err) {
    if (err instanceof CredentialManagerError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    res.status(400).json({
      error: 'Unable to register credential reference.',
      code: 'CREDENTIAL_CREATE_FAILED',
    });
  }
});

app.post('/api/infrastructure/credentials/:id/rotate', (req, res) => {
  const operator = authorizePermission('infrastructure.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const updated = credentialManager.rotateSecret(
      String(req.params.id || ''),
      String(req.body?.secretValue ?? '')
    );
    auditLog.record({
      actorId: operator.operatorId,
      action: 'credential.rotated',
      targetResource: `credential:${updated.id}`,
      outcome: 'success',
      correlationId,
      metadata: { storageBackend: updated.storageBackend },
    });
    res.json({ credential: updated });
  } catch (err) {
    if (err instanceof CredentialManagerError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    res.status(400).json({
      error: 'Unable to rotate credential reference.',
      code: 'CREDENTIAL_ROTATE_FAILED',
    });
  }
});

app.delete('/api/infrastructure/credentials/:id', (req, res) => {
  const operator = authorizePermission('infrastructure.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const id = String(req.params.id || '');
  const inUse = connectionProfiles
    .list()
    .some((profile) => profile.credentialRefId === id);
  if (inUse) {
    res.status(409).json({
      error:
        'Credential reference is currently attached to one or more connection profiles. Detach or delete those profiles first.',
      code: 'CREDENTIAL_IN_USE',
    });
    return;
  }
  const deleted = credentialManager.deleteReference(id);
  if (!deleted) {
    res.status(404).json({ error: 'Credential reference not found.', code: 'CREDENTIAL_NOT_FOUND' });
    return;
  }
  auditLog.record({
    actorId: operator.operatorId,
    action: 'credential.deleted',
    targetResource: `credential:${id}`,
    outcome: 'success',
    correlationId,
  });
  res.json({ deleted: true, id });
});

app.get('/api/infrastructure/profiles', (req, res) => {
  if (!authorizePermission('infrastructure.view', req, res)) return;
  const profiles = connectionProfiles.list();
  res.json({
    count: profiles.length,
    profiles,
  });
});

app.post('/api/infrastructure/profiles', (req, res) => {
  const operator = authorizePermission('infrastructure.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const profile = connectionProfiles.create(req.body || {});
    auditLog.record({
      actorId: operator.operatorId,
      action: 'profile.created',
      targetResource: `profile:${profile.id}`,
      outcome: 'success',
      correlationId,
      metadata: {
        platformFamily: profile.platformFamily,
        adapterId: profile.adapterId,
        targetHost: profile.targetHost,
      },
    });
    res.status(201).json({ profile });
  } catch (err) {
    if (err instanceof ConnectionProfileError) {
      res.status(err.statusCode).json({
        error: err.message,
        code: err.code,
        fieldErrors: err.fieldErrors,
      });
      return;
    }
    res.status(400).json({
      error: 'Unable to create connection profile.',
      code: 'PROFILE_CREATE_FAILED',
    });
  }
});

app.put('/api/infrastructure/profiles/:id', (req, res) => {
  const operator = authorizePermission('infrastructure.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  try {
    const profile = connectionProfiles.update(
      String(req.params.id || ''),
      req.body || {}
    );
    auditLog.record({
      actorId: operator.operatorId,
      action: 'profile.updated',
      targetResource: `profile:${profile.id}`,
      outcome: 'success',
      correlationId,
      metadata: {
        platformFamily: profile.platformFamily,
        adapterId: profile.adapterId,
      },
    });
    res.json({ profile });
  } catch (err) {
    if (err instanceof ConnectionProfileError) {
      res.status(err.statusCode).json({
        error: err.message,
        code: err.code,
        fieldErrors: err.fieldErrors,
      });
      return;
    }
    res.status(400).json({
      error: 'Unable to update connection profile.',
      code: 'PROFILE_UPDATE_FAILED',
    });
  }
});

app.delete('/api/infrastructure/profiles/:id', (req, res) => {
  const operator = authorizePermission('infrastructure.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const id = String(req.params.id || '');
  const deleted = connectionProfiles.delete(id);
  if (!deleted) {
    res.status(404).json({ error: 'Connection profile not found.', code: 'PROFILE_NOT_FOUND' });
    return;
  }
  auditLog.record({
    actorId: operator.operatorId,
    action: 'profile.deleted',
    targetResource: `profile:${id}`,
    outcome: 'success',
    correlationId,
  });
  res.json({ deleted: true, id });
});

app.post('/api/infrastructure/connections/validate', async (req, res) => {
  const operator = authorizePermission('infrastructure.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const { profileId, authorization, offlineSnapshot } = req.body || {};
  const profile = connectionProfiles.get(String(profileId ?? ''));
  if (!profile) {
    res.status(404).json({
      error: 'Connection profile not found.',
      code: 'PROFILE_NOT_FOUND',
    });
    return;
  }

  const controller = new AbortController();
  res.on('close', () => {
    if (!res.writableEnded) controller.abort();
  });

  try {
    const result = await adapterManager.validateConnection({
      profile,
      authorization,
      offlineSnapshot,
      signal: controller.signal,
    });

    auditLog.record({
      actorId: operator.operatorId,
      action: 'connection.validated',
      targetResource: `profile:${profile.id}`,
      outcome: result.overallStatus === 'passed' ? 'success' : 'failure',
      correlationId,
      metadata: {
        adapterId: profile.adapterId,
        overallStatus: result.overallStatus,
        code: result.code,
      },
    });

    const httpStatus =
      result.overallStatus === 'passed'
        ? 200
        : result.overallStatus === 'not_implemented'
          ? 501
          : result.code.startsWith('AUTHORIZATION') || result.code === 'READ_ONLY_VIOLATION'
            ? 403
            : 200;

    res.status(httpStatus).json(result);
  } catch {
    res.status(502).json({
      success: false,
      overallStatus: 'failed',
      executionStatus: 'connection_failed',
      failedStage: 'reachability',
      code: 'VALIDATION_INTERNAL_ERROR',
      message: 'Connection validation failed due to an unexpected transport error.',
      latencyMs: null,
      platformIdentity: null,
      stages: [],
      timestamp: new Date().toISOString(),
      profileId: profile.id,
      adapterId: profile.adapterId,
    });
  }
});

const activeAdapterCollections = new Map<
  string,
  { controller: AbortController; profileId: string; adapterId: string; startedAt: string }
>();

app.post('/api/infrastructure/connections/collect', async (req, res) => {
  const operator = authorizePermission('infrastructure.execute', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const { profileId, authorization, operation, offlineSnapshot } = req.body || {};
  const profile = connectionProfiles.get(String(profileId ?? ''));
  if (!profile) {
    res.status(404).json({
      error: 'Connection profile not found.',
      code: 'PROFILE_NOT_FOUND',
    });
    return;
  }

  const defaultOp: InfrastructureOperation =
    profile.connectionMethod === 'offline_snapshot'
      ? 'ingest_offline_snapshot'
      : profile.allowedOperations.includes('collect_readonly_config')
        ? 'collect_readonly_config'
        : 'collect_readonly_metadata';
  const requestedOp = typeof operation === 'string' && operation.trim() ? operation.trim() : defaultOp;

  if (!ALLOWED_READONLY_OPERATIONS.has(requestedOp as InfrastructureOperation)) {
    auditLog.record({
      actorId: operator.operatorId,
      action: 'connection.collection_denied',
      targetResource: `profile:${profile.id}`,
      outcome: 'denied',
      correlationId,
      metadata: {
        adapterId: profile.adapterId,
        requestedOperation: requestedOp,
        reason: 'READ_ONLY_VIOLATION',
      },
    });
    res.status(403).json({
      error: `Operation '${requestedOp}' is not a permitted read-only infrastructure operation.`,
      code: 'READ_ONLY_VIOLATION',
    });
    return;
  }

  const runId = `col_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
  const controller = new AbortController();
  const startedAt = new Date().toISOString();
  activeAdapterCollections.set(runId, {
    controller,
    profileId: profile.id,
    adapterId: profile.adapterId,
    startedAt,
  });

  res.on('close', () => {
    if (!res.writableEnded) controller.abort();
  });

  try {
    const result = await adapterManager.executeReadOnlyCollection({
      profile,
      authorization,
      operation: requestedOp as InfrastructureOperation,
      offlineSnapshot,
      signal: controller.signal,
    });

    auditLog.record({
      actorId: operator.operatorId,
      action: 'connection.collected',
      targetResource: `profile:${profile.id}`,
      outcome:
        result.status === 'completed'
          ? 'success'
          : controller.signal.aborted
            ? 'cancelled'
            : 'failure',
      correlationId,
      metadata: {
        runId,
        adapterId: profile.adapterId,
        operation: requestedOp,
        status: result.status,
        executionStatus: result.executionStatus ?? null,
        evidenceCount: result.evidence.length,
        findingCount: result.findings.length,
        errorCode: result.errorCode ?? null,
      },
    });

    if (result.status === 'completed') {
      try {
        const infraSevCounts: Record<string, number> = {
          critical: 0,
          high: 0,
          medium: 0,
          low: 0,
          info: 0,
        };
        for (const f of result.findings) {
          const s = String((f as { severity?: string }).severity ?? 'info').toLowerCase();
          infraSevCounts[s] = (infraSevCounts[s] ?? 0) + 1;
        }
        const highestInfraSev =
          infraSevCounts.critical > 0
            ? 'critical'
            : infraSevCounts.high > 0
              ? 'high'
              : infraSevCounts.medium > 0
                ? 'medium'
                : infraSevCounts.low > 0
                  ? 'low'
                  : 'info';

        runtime.dispatchOperationalEvent({
          eventType: 'infrastructure.assessment_completed',
          eventId: `${runId}:completed`,
          severity: highestInfraSev,
          actorId: operator.operatorId,
          metadata: {
            correlationId,
            source: 'InfrastructureAdapterManager',
          },
          data: buildInfrastructureAssessmentCompletedData({
            runId,
            profile,
            result,
            operation: requestedOp,
            severityCounts: infraSevCounts,
          }),
        });
      } catch {
        // Notification dispatch must never disrupt infrastructure collection responses
      }
    }

    const httpStatus =
      result.status === 'not_implemented'
        ? 501
        : result.errorCode?.startsWith('AUTHORIZATION') ||
            result.errorCode === 'READ_ONLY_VIOLATION'
          ? 403
          : 200;

    res.status(httpStatus).json({ runId, ...result });
  } catch {
    res.status(502).json({
      runId,
      adapterId: profile.adapterId,
      assetId: `asset_${profile.id}`,
      status: 'failed',
      executionStatus: 'connection_failed',
      evidence: [],
      findings: [],
      soVaEyeFindings: [],
      startedAt,
      completedAt: new Date().toISOString(),
      errorCode: 'COLLECTION_INTERNAL_ERROR',
      errorMessage: 'Read-only evidence collection failed due to an unexpected transport error.',
    });
  } finally {
    activeAdapterCollections.delete(runId);
  }
});

app.post('/api/infrastructure/connections/collect/:runId/cancel', (req, res) => {
  const operator = authorizePermission('infrastructure.execute', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const runId = String(req.params.runId ?? '').trim();
  const active = activeAdapterCollections.get(runId);
  if (!active) {
    res.status(404).json({
      error: `Active collection run '${runId}' not found.`,
      code: 'COLLECTION_RUN_NOT_FOUND',
    });
    return;
  }
  active.controller.abort();
  activeAdapterCollections.delete(runId);
  auditLog.record({
    actorId: operator.operatorId,
    action: 'connection.collection_cancelled',
    targetResource: `profile:${active.profileId}`,
    outcome: 'cancelled',
    correlationId,
    metadata: {
      runId,
      adapterId: active.adapterId,
    },
  });
  res.json({ cancelled: true, runId });
});

// =============================================================================
// Stage 8M: Offline Enterprise Simulation & Evidence Validation Endpoints
// Strictly authenticated via Stage 8P RBAC; strictly offline;
// never updates real vendor verification status (remains 0/11).
// =============================================================================

app.get('/api/simulation/environments', (req, res) => {
  const operator = authorizePermission('simulation.view', req, res);
  if (!operator) return;
  const environments = simulationManager.listEnvironments();
  res.json({
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    warningBanner: SIMULATION_WARNING_BANNER,
    realVendorVerified: '0/11',
    count: environments.length,
    environments,
  });
});

app.get('/api/simulation/environments/:id', (req, res) => {
  const operator = authorizePermission('simulation.view', req, res);
  if (!operator) return;
  const id = String(req.params.id ?? '').trim();
  const environment = simulationManager.getEnvironment(id);
  if (!environment) {
    res.status(404).json({
      error: `Simulation environment '${id}' not found.`,
      code: 'SIMULATION_ENVIRONMENT_NOT_FOUND',
    });
    return;
  }
  res.json({
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    warningBanner: SIMULATION_WARNING_BANNER,
    realVendorVerified: '0/11',
    environment,
  });
});

app.get('/api/simulation/scenarios', (req, res) => {
  const operator = authorizePermission('simulation.view', req, res);
  if (!operator) return;
  const scenarios = simulationManager.listScenarios();
  res.json({
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    warningBanner: SIMULATION_WARNING_BANNER,
    count: scenarios.length,
    scenarios,
  });
});

app.get('/api/simulation/scenarios/:id', (req, res) => {
  const operator = authorizePermission('simulation.view', req, res);
  if (!operator) return;
  const id = String(req.params.id ?? '').trim();
  const scenario = simulationManager.getScenario(id);
  if (!scenario) {
    res.status(404).json({
      error: `Simulation scenario '${id}' not found.`,
      code: 'SIMULATION_SCENARIO_NOT_FOUND',
    });
    return;
  }
  res.json({
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    warningBanner: SIMULATION_WARNING_BANNER,
    scenario,
  });
});

app.post('/api/simulation/runs', async (req, res) => {
  const operator = authorizePermission('simulation.execute', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const environmentId = typeof body.environmentId === 'string' ? body.environmentId.trim() : '';
  if (!environmentId) {
    res.status(400).json({
      error: 'environmentId is required.',
      code: 'INVALID_SIMULATION_REQUEST',
    });
    return;
  }
  const scenarioId =
    typeof body.scenarioId === 'string' && body.scenarioId.trim()
      ? body.scenarioId.trim()
      : 'baseline_assessment';
  const rawSeed = body.seed;
  let seed: number | undefined;
  if (rawSeed !== undefined && rawSeed !== null && rawSeed !== '') {
    const parsedSeed = Number(rawSeed);
    if (!Number.isFinite(parsedSeed)) {
      res.status(400).json({
        error: 'seed must be a finite integer when provided.',
        code: 'INVALID_SIMULATION_SEED',
      });
      return;
    }
    seed = Math.trunc(parsedSeed);
  }
  const targetIds = Array.isArray(body.targetIds)
    ? body.targetIds.filter((item: unknown): item is string => typeof item === 'string' && item.trim().length > 0)
    : undefined;
  const rawIdempotencyKey =
    typeof req.headers['idempotency-key'] === 'string'
      ? req.headers['idempotency-key'].trim()
      : typeof body.idempotencyKey === 'string'
        ? body.idempotencyKey.trim()
        : null;

  const controller = new AbortController();
  res.on('close', () => {
    if (!res.writableEnded) controller.abort();
  });

  try {
    const { run, replayed } = await simulationManager.executeSimulation({
      environmentId,
      scenarioId,
      seed,
      targetIds,
      actorId: operator.operatorId,
      correlationId,
      idempotencyKey: rawIdempotencyKey,
      externalSignal: controller.signal,
    });
    res.status(replayed ? 200 : 201).json({
      evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
      warningBanner: SIMULATION_WARNING_BANNER,
      realVendorVerified: '0/11',
      replayed,
      run,
    });
  } catch (err: unknown) {
    if (err instanceof SimulationError) {
      res.status(err.statusCode).json({
        error: err.message,
        code: err.code,
      });
      return;
    }
    res.status(500).json({
      error: redactSecretsInString(String((err as Error)?.message || 'Simulation execution failed.')).slice(0, 240),
      code: 'SIMULATION_EXECUTION_ERROR',
    });
  }
});

app.get('/api/simulation/runs', (req, res) => {
  const operator = authorizePermission('simulation.view', req, res);
  if (!operator) return;
  const rawLimit = Number(req.query.limit ?? 25);
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 100) : 25;
  const runs = simulationManager.listRuns(limit);
  res.json({
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    warningBanner: SIMULATION_WARNING_BANNER,
    realVendorVerified: '0/11',
    activeCount: simulationManager.getActiveCount(),
    maxConcurrent: simulationManager.getMaxConcurrent(),
    runs,
  });
});

app.get('/api/simulation/runs/:runId', (req, res) => {
  const operator = authorizePermission('simulation.view', req, res);
  if (!operator) return;
  const runId = String(req.params.runId ?? '').trim();
  const run = simulationManager.getRun(runId);
  if (!run) {
    res.status(404).json({
      error: `Simulation run '${runId}' not found.`,
      code: 'SIMULATION_RUN_NOT_FOUND',
    });
    return;
  }
  res.json({
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    warningBanner: SIMULATION_WARNING_BANNER,
    realVendorVerified: '0/11',
    run,
  });
});

app.get('/api/simulation/runs/:runId/evidence', (req, res) => {
  const operator = authorizePermission('simulation.view', req, res);
  if (!operator) return;
  const runId = String(req.params.runId ?? '').trim();
  const run = simulationManager.getRun(runId);
  if (!run) {
    res.status(404).json({
      error: `Simulation run '${runId}' not found.`,
      code: 'SIMULATION_RUN_NOT_FOUND',
    });
    return;
  }
  res.json({
    runId: run.runId,
    environmentId: run.environmentId,
    scenarioId: run.scenarioId,
    seed: run.seed,
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    warningBanner: SIMULATION_WARNING_BANNER,
    realVendorVerified: '0/11',
    evidenceIntegrity: run.evidenceIntegrity,
    evidenceCount: run.evidence.length,
    evidence: run.evidence,
  });
});

app.post('/api/simulation/runs/:runId/cancel', (req, res) => {
  const operator = authorizePermission('simulation.execute', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const runId = String(req.params.runId ?? '').trim();
  const cancelRes = simulationManager.cancelRun(runId, operator.operatorId, correlationId);
  if (!cancelRes.cancelled) {
    res.status(cancelRes.status === 'not_found' ? 404 : 409).json({
      error:
        cancelRes.status === 'not_found'
          ? `Simulation run '${runId}' not found.`
          : `Simulation run '${runId}' is already '${cancelRes.status}'.`,
      code:
        cancelRes.status === 'not_found'
          ? 'SIMULATION_RUN_NOT_FOUND'
          : 'SIMULATION_RUN_NOT_ACTIVE',
    });
    return;
  }
  res.json({ cancelled: true, status: cancelRes.status, runId });
});

app.get('/api/simulation/runs/:runId/report', (req, res) => {
  const operator = authorizePermission('simulation.view', req, res);
  if (!operator) return;
  const runId = String(req.params.runId ?? '').trim();
  const run = simulationManager.getRun(runId);
  if (!run) {
    res.status(404).json({
      error: `Simulation run '${runId}' not found.`,
      code: 'SIMULATION_RUN_NOT_FOUND',
    });
    return;
  }
  if (!run.report) {
    res.status(409).json({
      error: `Simulation run '${runId}' does not have a generated report.`,
      code: 'SIMULATION_REPORT_UNAVAILABLE',
    });
    return;
  }
  res.json({
    runId: run.runId,
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    warningBanner: SIMULATION_WARNING_BANNER,
    realVendorVerified: '0/11',
    report: sanitizeReportForExport(run.report),
  });
});

app.post('/api/simulation/runs/:runId/export', (req, res) => {
  const operator = authorizePermission('reports.export', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const runId = String(req.params.runId ?? '').trim();
  const run = simulationManager.getRun(runId);
  if (!run) {
    res.status(404).json({
      error: `Simulation run '${runId}' not found.`,
      code: 'SIMULATION_RUN_NOT_FOUND',
    });
    return;
  }
  if (!run.report) {
    res.status(409).json({
      error: `Simulation run '${runId}' does not have an exportable report.`,
      code: 'SIMULATION_REPORT_UNAVAILABLE',
    });
    return;
  }
  try {
    const fmt = String(req.body?.format || 'json').toLowerCase();
    const safeReport = sanitizeReportForExport(run.report);
    const safeRunId = run.runId.replace(/[^A-Za-z0-9_-]/g, '');

    if (!SUPPORTED_REPORT_EXPORT_FORMATS.includes(fmt as (typeof SUPPORTED_REPORT_EXPORT_FORMATS)[number])) {
      res.status(400).json({ error: `Unsupported export format '${fmt}'.` });
      return;
    }

    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    auditLog.record({
      actorId: operator.operatorId,
      action: 'simulation.report_exported',
      targetResource: `simulation:${run.runId}`,
      outcome: 'success',
      correlationId,
      metadata: {
        format: fmt,
        environmentId: run.environmentId,
        scenarioId: run.scenarioId,
        evidenceOrigin: SIMULATION_EVIDENCE_ORIGIN,
        findingsCount: run.soVaEyeFindings.length,
      },
    });

    if (fmt === 'json') {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="sovaeye_simulation_${safeRunId}.json"`
      );
      res.send(
        JSON.stringify(
          {
            evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
            warningBanner: SIMULATION_WARNING_BANNER,
            realVendorVerified: '0/11',
            runId: run.runId,
            environmentId: run.environmentId,
            scenarioId: run.scenarioId,
            seed: run.seed,
            evidenceIntegrity: run.evidenceIntegrity,
            report: safeReport,
          },
          null,
          2
        )
      );
      return;
    }

    if (fmt === 'html') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="sovaeye_simulation_${safeRunId}.html"`
      );
      res.send(renderReportHtml(safeReport));
      return;
    }

    if (fmt === 'sarif') {
      res.setHeader('Content-Type', 'application/sarif+json; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="sovaeye_simulation_${safeRunId}.sarif.json"`
      );
      res.send(JSON.stringify(buildSarif210Report(safeReport, { version: '1.0.1' }), null, 2));
      return;
    }

    if (fmt === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="sovaeye_simulation_${safeRunId}.csv"`
      );
      res.send(buildFindingsCsvReport(safeReport));
      return;
    }

    if (fmt === 'md') {
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="sovaeye_simulation_${safeRunId}.md"`
      );
      res.send(buildMarkdownExecutiveReport(safeReport));
      return;
    }

    writeReportPdf(safeReport, res, `sovaeye_simulation_${safeRunId}.pdf`);
  } catch (err: any) {
    res.status(500).json({
      error: redactSecretsInString(String(err?.message || 'Simulation report export failed.')).slice(0, 240),
    });
  }
});

app.post('/api/simulation/reset', (req, res) => {
  const operator = authorizePermission('simulation.manage', req, res);
  if (!operator) return;
  const correlationId = getCorrelationId(res);
  const result = simulationManager.resetSimulationState(operator.operatorId, correlationId);
  res.json({
    reset: true,
    ...result,
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    warningBanner: SIMULATION_WARNING_BANNER,
    realVendorVerified: '0/11',
  });
});

async function startServer() {
  const PORT = runtime.config.port;
  let viteServer: Awaited<ReturnType<typeof createViteServer>> | null = null;

  // Stage 9K (SEC-002): Catch all /api/* errors before Vite/static middlewares can render HTML stack traces
  app.use('/api', createGlobalErrorHandler());

  if (!runtime.config.isProduction) {
    viteServer = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(viteServer.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Stage 9K (SEC-002): Final sanitized global error handler
  app.use(createGlobalErrorHandler());

  const httpServer = app.listen(PORT, '0.0.0.0', () => {
    console.log(
      `SoVaEye Workbench server running on http://0.0.0.0:${PORT} (env=${runtime.config.nodeEnv}, schema=v${runtime.db.getSchemaVersion()})`
    );
  });

  let shutdownStarted = false;
  const handleShutdownSignal = (signal: string) => {
    if (shutdownStarted) return;
    shutdownStarted = true;
    console.log(`Received ${signal}; initiating graceful shutdown...`);

    const forceExitTimer = setTimeout(() => {
      console.error('Graceful shutdown timed out; forcing exit.');
      process.exit(1);
    }, 10_000);
    forceExitTimer.unref?.();

    httpServer.closeIdleConnections?.();
    httpServer.close(async () => {
      try {
        if (viteServer) {
          await viteServer.close().catch(() => undefined);
        }
        await runtime.shutdown(signal);
      } finally {
        clearTimeout(forceExitTimer);
        process.exit(0);
      }
    });
  };

  process.on('SIGTERM', () => handleShutdownSignal('SIGTERM'));
  process.on('SIGINT', () => handleShutdownSignal('SIGINT'));
}

startServer();
