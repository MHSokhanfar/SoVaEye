import express from 'express';
import { SecretVaultError } from '../../ai/secretVault.ts';
import {
  DELIVERY_LIFECYCLE_STATUSES,
  DeliveryError,
  type DeliveryLifecycleStatus,
} from '../delivery/types.ts';
import type { SplunkIntegrationService } from './splunkIntegrationService.ts';
import { scrubSplunkSecrets } from './splunkSecurity.ts';
import { SplunkIntegrationError } from './types.ts';

import type { PermissionKey } from '../../iam/types.ts';

export type SplunkAdminAuthGuard = (
  req: express.Request,
  res: express.Response
) => { operatorId: string } | null;

export type SplunkPermissionGuard = (
  permission: PermissionKey,
  req: express.Request,
  res: express.Response
) => { operatorId: string } | null;

export interface CreateSplunkAdminRouterOptions {
  readonly splunkIntegrations: SplunkIntegrationService;
  readonly requireOperator: SplunkAdminAuthGuard;
  readonly authorizePermission?: SplunkPermissionGuard;
}

const FORBIDDEN_CLIENT_POLICY_KEYS = [
  'destinationScope',
  'destination_scope',
  'allowedHosts',
  'allowedPublicHosts',
  'allowedInternalHosts',
  'allowedPrivateIpv4Cidrs',
  'privateNetworkPolicy',
  'networkPolicy',
] as const;

function hasForbiddenClientPolicyOverride(
  body: Record<string, unknown>
): string | null {
  for (const key of FORBIDDEN_CLIENT_POLICY_KEYS) {
    if (Object.prototype.hasOwnProperty.call(body, key) && body[key] !== undefined) {
      return key;
    }
  }
  return null;
}

function extractSafeCorrelationId(
  req: express.Request,
  res: express.Response
): string | null {
  const fromLocals =
    typeof res.locals?.correlationId === 'string'
      ? res.locals.correlationId.trim()
      : '';
  if (fromLocals) {
    return fromLocals.slice(0, 128);
  }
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

function handleSplunkRouteError(res: express.Response, err: unknown): void {
  if (err instanceof SecretVaultError) {
    res.status(err.statusCode).json({
      error: scrubSplunkSecrets(err.message),
      code: err.code,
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
  if (err instanceof DeliveryError) {
    res.status(err.statusCode).json({
      error: scrubSplunkSecrets(err.message),
      code: err.code,
      ...(err.failureCategory ? { failureCategory: err.failureCategory } : {}),
    });
    return;
  }
  res.status(500).json({
    error: 'Internal Splunk integration error.',
    code: 'SPLUNK_INTERNAL_ERROR',
  });
}

function parseOptionalIsoDateParam(
  rawValue: unknown,
  paramName: string
): string | undefined {
  if (rawValue === undefined || rawValue === null) return undefined;
  if (typeof rawValue !== 'string') {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_FILTER',
      400,
      `Query parameter "${paramName}" must be a valid ISO-8601 UTC timestamp.`
    );
  }
  const trimmed = rawValue.trim();
  if (!trimmed) return undefined;
  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_FILTER',
      400,
      `Query parameter "${paramName}" is not a valid ISO-8601 timestamp.`
    );
  }
  return new Date(parsedMs).toISOString();
}

/**
 * Operator-authenticated Express router for Stage 8O-C Phase D Splunk HEC Integration Management.
 *
 * Security controls:
 * - Every route requires a verified operator Bearer token (`requireOperator`, HTTP 401 otherwise).
 * - Never returns plaintext HEC tokens or AES-256-GCM ciphertext/IV/authTag fields.
 * - Rejects client attempts to override server-side network allowlists or destination scope.
 * - Enforces JSON object request bodies on create/update/toggle endpoints.
 * - Sanitizes all errors through `scrubSplunkSecrets` so credentials can never leak into HTTP errors.
 */
export function createSplunkAdminRouter(
  options: CreateSplunkAdminRouterOptions
): express.Router {
  const router = express.Router();
  const { splunkIntegrations, requireOperator, authorizePermission } = options;
  const authorize = (
    permission: PermissionKey,
    req: express.Request,
    res: express.Response
  ) =>
    authorizePermission
      ? authorizePermission(permission, req, res)
      : requireOperator(req, res);

  router.get('/', (req, res) => {
    const operator = authorize('integrations.view', req, res);
    if (!operator) return;
    try {
      res.json(splunkIntegrations.getOverview());
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.post('/', (req, res) => {
    const operator = authorize('splunk.manage', req, res);
    if (!operator) return;
    try {
      if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        res.status(400).json({
          error: 'Request body must be a JSON object.',
          code: 'SPLUNK_INVALID_BODY',
        });
        return;
      }
      const forbiddenKey = hasForbiddenClientPolicyOverride(
        req.body as Record<string, unknown>
      );
      if (forbiddenKey) {
        res.status(400).json({
          error: `Field "${forbiddenKey}" is server-managed and cannot be supplied by clients.`,
          code: 'SPLUNK_SERVER_POLICY_ONLY',
        });
        return;
      }
      const integration = splunkIntegrations.createIntegration(
        req.body,
        operator.operatorId,
        extractSafeCorrelationId(req, res)
      );
      res.status(201).json({ integration });
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.get('/:id', (req, res) => {
    const operator = authorize('integrations.view', req, res);
    if (!operator) return;
    try {
      const id = String(req.params.id || '').trim();
      const integration = splunkIntegrations.getIntegration(id);
      res.json({ integration });
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.put('/:id', (req, res) => {
    const operator = authorize('splunk.manage', req, res);
    if (!operator) return;
    try {
      if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        res.status(400).json({
          error: 'Request body must be a JSON object.',
          code: 'SPLUNK_INVALID_BODY',
        });
        return;
      }
      const forbiddenKey = hasForbiddenClientPolicyOverride(
        req.body as Record<string, unknown>
      );
      if (forbiddenKey) {
        res.status(400).json({
          error: `Field "${forbiddenKey}" is server-managed and cannot be supplied by clients.`,
          code: 'SPLUNK_SERVER_POLICY_ONLY',
        });
        return;
      }
      const id = String(req.params.id || '').trim();
      const integration = splunkIntegrations.updateIntegration(
        id,
        req.body,
        operator.operatorId,
        extractSafeCorrelationId(req, res)
      );
      res.json({ integration });
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.put('/:id/cim-profile', (req, res) => {
    const operator = authorize('splunk.cim_profile.manage', req, res);
    if (!operator) return;
    try {
      if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        res.status(400).json({
          error: 'Request body must be a JSON object with a "profile" field.',
          code: 'SPLUNK_INVALID_BODY',
        });
        return;
      }
      const bodyRecord = req.body as Record<string, unknown>;
      const forbiddenKey = hasForbiddenClientPolicyOverride(bodyRecord);
      if (forbiddenKey) {
        res.status(400).json({
          error: `Field "${forbiddenKey}" is server-managed and cannot be supplied by clients.`,
          code: 'SPLUNK_SERVER_POLICY_ONLY',
        });
        return;
      }
      const id = String(req.params.id || '').trim();
      const result = splunkIntegrations.updateCimMappingProfile(
        id,
        bodyRecord.profile,
        operator.operatorId,
        extractSafeCorrelationId(req, res)
      );
      res.json({
        success: true,
        integrationId: result.integrationId,
        profile: result.profile,
        previousProfile: result.previousProfile,
        changed: result.changed,
        updatedAt: result.updatedAt,
        integration: result.integration,
      });
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.post('/:id/enable', (req, res) => {
    const operator = authorize('splunk.manage', req, res);
    if (!operator) return;
    try {
      const id = String(req.params.id || '').trim();
      const integration = splunkIntegrations.setEnabled(
        id,
        true,
        operator.operatorId
      );
      res.json({ integration });
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.post('/:id/disable', (req, res) => {
    const operator = authorize('splunk.manage', req, res);
    if (!operator) return;
    try {
      const id = String(req.params.id || '').trim();
      const integration = splunkIntegrations.setEnabled(
        id,
        false,
        operator.operatorId
      );
      res.json({ integration });
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.patch('/:id/enabled', (req, res) => {
    const operator = authorize('splunk.manage', req, res);
    if (!operator) return;
    try {
      if (
        !req.body ||
        typeof req.body !== 'object' ||
        typeof req.body.enabled !== 'boolean'
      ) {
        res.status(400).json({
          error: 'Request body must include boolean "enabled".',
          code: 'SPLUNK_INVALID_BODY',
        });
        return;
      }
      const id = String(req.params.id || '').trim();
      const integration = splunkIntegrations.setEnabled(
        id,
        req.body.enabled,
        operator.operatorId
      );
      res.json({ integration });
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.put('/:id/subscriptions', (req, res) => {
    const operator = authorize('splunk.manage', req, res);
    if (!operator) return;
    try {
      if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        res.status(400).json({
          error: 'Request body must be a JSON object.',
          code: 'SPLUNK_INVALID_BODY',
        });
        return;
      }
      const forbiddenKey = hasForbiddenClientPolicyOverride(
        req.body as Record<string, unknown>
      );
      if (forbiddenKey) {
        res.status(400).json({
          error: `Field "${forbiddenKey}" is server-managed and cannot be supplied by clients.`,
          code: 'SPLUNK_SERVER_POLICY_ONLY',
        });
        return;
      }
      const id = String(req.params.id || '').trim();
      const integration = splunkIntegrations.updateSubscriptions(
        id,
        req.body.subscriptions,
        req.body.minSeverity,
        operator.operatorId
      );
      res.json({ integration });
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.delete('/:id', (req, res) => {
    const operator = authorize('splunk.manage', req, res);
    if (!operator) return;
    try {
      const id = String(req.params.id || '').trim();
      const integration = splunkIntegrations.deleteIntegration(
        id,
        operator.operatorId
      );
      res.json({ deleted: true, integration });
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.post('/:id/test', async (req, res) => {
    const operator = authorize('integrations.test', req, res);
    if (!operator) return;
    try {
      const id = String(req.params.id || '').trim();
      const testResult = await splunkIntegrations.testConnection(
        id,
        operator.operatorId
      );
      const integration = splunkIntegrations.getIntegration(id);
      res.json({ testResult, integration });
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  router.get('/:id/deliveries', (req, res) => {
    const operator = authorize('deliveries.view', req, res);
    if (!operator) return;
    try {
      const id = String(req.params.id || '').trim();
      const rawStatus =
        typeof req.query.status === 'string' ? req.query.status.trim() : '';
      let status: DeliveryLifecycleStatus | undefined;
      if (rawStatus) {
        if (
          !(DELIVERY_LIFECYCLE_STATUSES as readonly string[]).includes(rawStatus)
        ) {
          res.status(400).json({
            error: `Invalid delivery status filter "${rawStatus}".`,
            code: 'DELIVERY_INVALID_FILTER',
          });
          return;
        }
        status = rawStatus as DeliveryLifecycleStatus;
      }

      const createdAfter = parseOptionalIsoDateParam(req.query.from, 'from');
      const createdBefore = parseOptionalIsoDateParam(req.query.to, 'to');
      if (createdAfter && createdBefore && createdAfter > createdBefore) {
        res.status(400).json({
          error: 'Query parameter "from" must be earlier than or equal to "to".',
          code: 'DELIVERY_INVALID_FILTER',
        });
        return;
      }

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

      const page = splunkIntegrations.listDeliveriesForIntegration(id, {
        status,
        createdAfter,
        createdBefore,
        limit: Math.floor(limit),
        offset: Math.floor(offset),
      });
      res.json(page);
    } catch (err) {
      handleSplunkRouteError(res, err);
    }
  });

  return router;
}
