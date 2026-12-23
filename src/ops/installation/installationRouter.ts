import express from 'express';
import crypto from 'node:crypto';
import type { IamAugmentedRequest, PermissionKey, RbacGuards } from '../../iam/index';
import {
  InstallationOperationError,
  type InstallationConfigService,
} from './installationService';
import type { IntegrationTypeId } from './types';

const ALLOWED_INTEGRATION_TYPES = new Set<IntegrationTypeId>([
  'ai_providers',
  'slack_webhooks',
  'webhook_delivery',
  'splunk_hec',
  'splunk_es_rest',
  's3_backup_storage',
]);

const PER_INTEGRATION_PERMISSIONS: Record<IntegrationTypeId, readonly PermissionKey[]> = {
  ai_providers: ['ai_providers.manage'],
  slack_webhooks: ['slack.manage', 'integrations.test'],
  webhook_delivery: ['integrations.test', 'deliveries.retry', 'system.operations.manage'],
  splunk_hec: ['splunk.manage', 'integrations.test'],
  splunk_es_rest: ['splunk_es.manage'],
  s3_backup_storage: ['backups.restore', 'system.operations.manage'],
};

export interface InstallationAdminRouterDeps {
  readonly installationConfig: InstallationConfigService;
  readonly guards: RbacGuards;
}

/**
 * Authenticated, RBAC-protected Stage 9G Installation, Configuration & Deployment APIs.
 *
 * Security invariants:
 * - Every route requires an authenticated IAM session and enforces explicit RBAC permissions.
 * - Every response sets `Cache-Control: no-store`.
 * - No route allows arbitrary editing of server environment variables or exposes secret values.
 * - Live integration connectivity checks enforce the exact per-integration management permission.
 */
export function createInstallationAdminRouter(
  deps: InstallationAdminRouterDeps
): express.Router {
  const router = express.Router();

  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // 1. GET /api/admin/installation/status
  router.get(
    '/status',
    deps.guards.requireAnyPermission(['settings.view', 'system.operations.view']),
    (_req, res) => {
      const status = deps.installationConfig.getInstallationStatus();
      res.json(status);
    }
  );

  // 2. GET /api/admin/installation/validation
  router.get(
    '/validation',
    deps.guards.requireAnyPermission(['settings.view', 'system.operations.view']),
    (_req, res) => {
      const validation = deps.installationConfig.getConfigurationValidation();
      res.json(validation);
    }
  );

  // 3. GET /api/admin/installation/readiness
  router.get(
    '/readiness',
    deps.guards.requireAnyPermission(['settings.view', 'system.operations.view']),
    (_req, res) => {
      const readiness = deps.installationConfig.assessReadiness();
      res.json(readiness);
    }
  );

  // 4. POST /api/admin/installation/validate (safe local validation only; zero external network calls)
  router.post(
    '/validate',
    deps.guards.requireAnyPermission(['settings.manage', 'system.operations.manage']),
    (req, res) => {
      const actor = (req as IamAugmentedRequest).iamActor;
      const actorId = actor?.username ?? 'unknown';
      const correlationId =
        String(res.locals.correlationId || (req as IamAugmentedRequest).correlationId || crypto.randomUUID());

      const result = deps.installationConfig.runLocalValidation(actorId, correlationId);
      res.json(result);
    }
  );

  // 5. POST /api/admin/installation/integrations/test (explicit authorized live connectivity test)
  router.post(
    '/integrations/test',
    deps.guards.requireAuth(),
    async (req, res) => {
      const body =
        req.body && typeof req.body === 'object' && !Array.isArray(req.body)
          ? (req.body as Record<string, unknown>)
          : {};
      const rawType = typeof body.integrationType === 'string' ? body.integrationType.trim() : '';
      if (!ALLOWED_INTEGRATION_TYPES.has(rawType as IntegrationTypeId)) {
        res.status(400).json({
          error:
            'Invalid integrationType. Expected one of: ai_providers, slack_webhooks, webhook_delivery, splunk_hec, splunk_es_rest, s3_backup_storage.',
          code: 'INVALID_INTEGRATION_TYPE',
        });
        return;
      }

      const integrationType = rawType as IntegrationTypeId;
      const requiredPermissions = PER_INTEGRATION_PERMISSIONS[integrationType];

      // Enforce per-integration management permission with audited RBAC denial on mismatch
      let permitted = false;
      deps.guards.requireAnyPermission(requiredPermissions)(req, res, () => {
        permitted = true;
      });
      if (!permitted) return;

      const rawTargetId = typeof body.targetId === 'string' ? body.targetId.trim() : '';
      if (rawTargetId.length > 128) {
        res.status(400).json({
          error: 'Invalid targetId length.',
          code: 'INVALID_TARGET_ID',
        });
        return;
      }

      const actor = (req as IamAugmentedRequest).iamActor;
      const actorId = actor?.username ?? 'unknown';
      const correlationId =
        String(res.locals.correlationId || (req as IamAugmentedRequest).correlationId || crypto.randomUUID());

      try {
        const result = await deps.installationConfig.runIntegrationConnectivityCheck(
          {
            integrationType,
            targetId: rawTargetId || undefined,
          },
          actorId,
          correlationId
        );
        res.json(result);
      } catch (err) {
        if (err instanceof InstallationOperationError) {
          res.status(err.statusCode).json({
            error: err.message,
            code: err.code,
          });
          return;
        }
        res.status(500).json({
          error: 'Unable to execute integration connectivity check.',
          code: 'INTEGRATION_TEST_ERROR',
        });
      }
    }
  );

  return router;
}
