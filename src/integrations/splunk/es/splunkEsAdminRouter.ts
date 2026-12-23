import express from 'express';
import { SecretVaultError } from '../../../ai/secretVault.ts';
import type { IamAugmentedRequest, RbacGuards } from '../../../iam/rbacMiddleware.ts';
import { scrubSplunkSecrets } from '../splunkSecurity.ts';
import { SplunkIntegrationError } from '../types.ts';
import type { SplunkEsIntegrationService } from './splunkEsIntegrationService.ts';
import { createSplunkEsInvestigationMutationRouter } from './splunkEsInvestigationMutationRouter.ts';
import { createSplunkEsMutationRouter } from './splunkEsMutationRouter.ts';
import { createSplunkEsOperationalRouter } from './splunkEsOperationalRouter.ts';
import { SplunkEsError } from './types.ts';

export interface CreateSplunkEsAdminRouterOptions {
  readonly splunkEsIntegrations: SplunkEsIntegrationService;
  readonly guards: RbacGuards;
  /**
   * Deferred Stage E3-D5C investigation write route flag.
   * Defaults to `false` (disabled in production pending live ES 8.x tenant validation).
   */
  readonly enableDeferredInvestigationWriteRoutes?: boolean;
}

/**
 * Keys that are strictly server-managed or prohibited from client request payloads.
 */
const FORBIDDEN_ES_CLIENT_KEYS = [
  'destinationScope',
  'destination_scope',
  'allowedHosts',
  'allowedPublicHosts',
  'allowedInternalHosts',
  'allowedPrivateIpv4Cidrs',
  'allowedPorts',
  'privateNetworkPolicy',
  'networkPolicy',
  'caCertPath',
  'ca_cert_path',
  'caPath',
  'caBundle',
  'caCertificate',
  'tlsCaTrust',
  'tlsOptions',
  'rejectUnauthorized',
  'username',
  'password',
  'sessionKey',
  'session_key',
] as const;

const ALLOWED_CREATE_KEYS = new Set([
  'name',
  'description',
  'enabled',
  'deploymentType',
  'configuredVersionFamily',
  'endpointUrl',
  'authenticationType',
  'credentialToken',
  'customCaEnabled',
]);

const ALLOWED_UPDATE_KEYS = new Set([
  'name',
  'description',
  'enabled',
  'deploymentType',
  'configuredVersionFamily',
  'endpointUrl',
  'authenticationType',
  'credentialToken',
  'customCaEnabled',
]);

const ALLOWED_ROTATE_KEYS = new Set(['credentialToken', 'authenticationType']);

function findForbiddenClientKey(body: Record<string, unknown>): string | null {
  for (const key of FORBIDDEN_ES_CLIENT_KEYS) {
    if (
      Object.prototype.hasOwnProperty.call(body, key) &&
      body[key] !== undefined
    ) {
      return key;
    }
  }
  return null;
}

function findUnexpectedKey(
  body: Record<string, unknown>,
  allowedKeys: ReadonlySet<string>
): string | null {
  for (const key of Object.keys(body)) {
    if (!allowedKeys.has(key)) {
      return key;
    }
  }
  return null;
}

function extractActorUsername(req: express.Request): string | null {
  const actor = (req as IamAugmentedRequest).iamActor;
  return actor?.username ?? null;
}

function extractSafeCorrelationId(
  req: express.Request,
  res: express.Response
): string | null {
  const fromLocals =
    typeof res.locals?.correlationId === 'string'
      ? res.locals.correlationId.trim()
      : '';
  if (fromLocals) return fromLocals.slice(0, 128);
  const headerVal = req.headers['x-correlation-id'];
  const raw = Array.isArray(headerVal) ? headerVal[0] : headerVal;
  if (typeof raw === 'string' && raw.trim()) {
    return raw
      .trim()
      .replace(/[^\w.:-]/g, '_')
      .slice(0, 128);
  }
  return null;
}

function handleSplunkEsRouteError(res: express.Response, err: unknown): void {
  if (err instanceof SecretVaultError) {
    res.status(err.statusCode).json({
      error: scrubSplunkSecrets(err.message),
      code: err.code,
    });
    return;
  }
  if (err instanceof SplunkEsError) {
    if (err.retryAfterSeconds) {
      res.setHeader('Retry-After', String(err.retryAfterSeconds));
    }
    res.status(err.statusCode).json({
      error: scrubSplunkSecrets(err.message),
      code: err.code,
      ...(err.retryAfterSeconds
        ? { retryAfterSeconds: err.retryAfterSeconds }
        : {}),
    });
    return;
  }
  if (err instanceof SplunkIntegrationError) {
    res.status(err.statusCode).json({
      error: scrubSplunkSecrets(err.message),
      code: err.code,
    });
    return;
  }
  res.status(500).json({
    error: 'Internal Splunk ES integration error.',
    code: 'SPLUNK_ES_INTERNAL_ERROR',
  });
}

function validateJsonBody(
  req: express.Request,
  res: express.Response,
  allowedKeys: ReadonlySet<string>
): Record<string, unknown> | null {
  if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
    res.status(400).json({
      error: 'Request body must be a JSON object.',
      code: 'SPLUNK_ES_INVALID_BODY',
    });
    return null;
  }
  const body = req.body as Record<string, unknown>;
  const forbidden = findForbiddenClientKey(body);
  if (forbidden) {
    res.status(400).json({
      error: `Field "${forbidden}" is server-managed or prohibited and cannot be supplied by clients.`,
      code: 'SPLUNK_ES_FORBIDDEN_FIELD',
    });
    return null;
  }
  const unexpected = findUnexpectedKey(body, allowedKeys);
  if (unexpected) {
    res.status(400).json({
      error: `Unexpected request field "${unexpected}" is not allowed by the Splunk ES schema.`,
      code: 'SPLUNK_ES_UNKNOWN_FIELD',
    });
    return null;
  }
  return body;
}

/**
 * Stage E3-C Authenticated & RBAC-Protected Express Router for Splunk ES Integrations.
 *
 * Security & RBAC invariants:
 * - Uses Stage 8P `RbacGuards` exclusively (`splunk_es.view` for read, `splunk_es.manage` for write/test).
 * - Fails closed (401 unauthenticated, 403 missing permission).
 * - Never grants access via `splunk.manage` (HEC) or reserved operational ES permissions
 *   (`splunk_es.notables.*`, `splunk_es.rba.manage`, `splunk_es.correlation_searches.*`).
 * - Strictly validates schemas and rejects client attempts to supply CA paths, TLS options,
 *   network allowlists, or username/password credentials.
 * - Never returns plaintext credentials or encrypted ciphertext/IV/authTag.
 */
export function createSplunkEsAdminRouter(
  options: CreateSplunkEsAdminRouterOptions
): express.Router {
  const router = express.Router();
  const { splunkEsIntegrations, guards } = options;

  const requireView = guards.requirePermission('splunk_es.view');
  const requireManage = guards.requirePermission('splunk_es.manage');

  router.get('/', requireView, (_req, res) => {
    try {
      res.json(splunkEsIntegrations.getOverview());
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  router.post('/', requireManage, (req, res) => {
    try {
      const body = validateJsonBody(req, res, ALLOWED_CREATE_KEYS);
      if (!body) return;

      const integration = splunkEsIntegrations.createIntegration(
        body as unknown as Parameters<
          SplunkEsIntegrationService['createIntegration']
        >[0],
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.status(201).json({ integration });
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  router.get('/:id', requireView, (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const integration = splunkEsIntegrations.getIntegration(id);
      res.json({ integration });
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  router.get('/:id/capabilities', requireView, (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const report = splunkEsIntegrations.getCapabilityReport(id);
      res.json({ capabilitiesReport: report });
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  router.put('/:id', requireManage, (req, res) => {
    try {
      const body = validateJsonBody(req, res, ALLOWED_UPDATE_KEYS);
      if (!body) return;

      const id = String(req.params.id || '').trim();
      const integration = splunkEsIntegrations.updateIntegration(
        id,
        body as unknown as Parameters<
          SplunkEsIntegrationService['updateIntegration']
        >[1],
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json({ integration });
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  router.post('/:id/rotate-credential', requireManage, (req, res) => {
    try {
      const body = validateJsonBody(req, res, ALLOWED_ROTATE_KEYS);
      if (!body) return;

      const id = String(req.params.id || '').trim();
      const integration = splunkEsIntegrations.rotateCredential(
        id,
        body as unknown as Parameters<
          SplunkEsIntegrationService['rotateCredential']
        >[1],
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json({ rotated: true, integration });
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  router.post('/:id/enable', requireManage, (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const integration = splunkEsIntegrations.setEnabled(
        id,
        true,
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json({ integration });
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  router.post('/:id/disable', requireManage, (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const integration = splunkEsIntegrations.setEnabled(
        id,
        false,
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json({ integration });
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  router.patch('/:id/enabled', requireManage, (req, res) => {
    try {
      if (
        !req.body ||
        typeof req.body !== 'object' ||
        Array.isArray(req.body) ||
        typeof (req.body as Record<string, unknown>).enabled !== 'boolean'
      ) {
        res.status(400).json({
          error: 'Request body must be a JSON object with boolean "enabled".',
          code: 'SPLUNK_ES_INVALID_BODY',
        });
        return;
      }
      const id = String(req.params.id || '').trim();
      const integration = splunkEsIntegrations.setEnabled(
        id,
        Boolean((req.body as Record<string, unknown>).enabled),
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json({ integration });
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  router.post('/:id/test', requireManage, async (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const testResult = await splunkEsIntegrations.testConnection(
        id,
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      const integration = splunkEsIntegrations.getIntegration(id);
      res.json({ testResult, integration });
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  router.delete('/:id', requireManage, (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const integration = splunkEsIntegrations.deleteIntegration(
        id,
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json({ deleted: true, integration });
    } catch (err) {
      handleSplunkEsRouteError(res, err);
    }
  });

  // Stage E3-D2 — Read-Only Notable, Review Status, Finding & Investigation Retrieval
  // Mounted exclusively under `splunk_es.notables.view` RBAC enforcement.
  router.use(
    '/',
    createSplunkEsOperationalRouter({ splunkEsIntegrations, guards })
  );

  // Stage E3-D3 — Controlled Single Notable & Mission Control Finding Triage Mutations
  // Mounted under `splunk_es.notables.manage` (writes) and `splunk_es.notables.view|manage` (ledger reads).
  router.use(
    '/',
    createSplunkEsMutationRouter({ splunkEsIntegrations, guards })
  );

  // Stage E3-D5C — Controlled ES 8.x Investigation Triage Mutations & Per-Investigation Ledger
  // Write/reconcile POST routes remain DEFERRED and UNMOUNTED by default until live ES 8.x tenant validation.
  router.use(
    '/',
    createSplunkEsInvestigationMutationRouter({
      splunkEsIntegrations,
      guards,
      enableDeferredInvestigationWriteRoutes:
        options.enableDeferredInvestigationWriteRoutes === true,
    })
  );

  return router;
}
