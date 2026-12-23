/**
 * Stage 9H — Enterprise Reliability & Resilience Admin API Router.
 *
 * Mounted at `/api/admin/reliability`.
 * Security invariants:
 * - Fail-closed authentication + granular RBAC on every route.
 * - `Cache-Control: no-store` on all responses.
 * - Zero destructive or fault-injection endpoints exposed in production.
 * - Exposes only safe, audited operational recovery actions:
 *   1. `POST /reconcile` (safe local orphan & stale-lease reconciliation; never auto-retries uncertain external writes)
 *   2. `POST /circuit-breakers/:integrationKey/reset` (operator reset to closed; triggers zero network calls)
 */

import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import type { PermissionKey } from '../../iam/index';
import type { ReliabilityService } from './reliabilityService';
import { VALID_ISOLATED_INTEGRATION_KEYS } from './circuitBreaker';
import type { IsolatedIntegrationKey } from './types';

export interface ReliabilityRouterGuards {
  readonly requireAnyPermission: (
    permissions: readonly PermissionKey[]
  ) => (req: Request, res: Response, next: NextFunction) => void;
  readonly requirePermission: (
    permission: PermissionKey
  ) => (req: Request, res: Response, next: NextFunction) => void;
}

export interface ReliabilityAdminRouterDeps {
  readonly reliabilityService: ReliabilityService;
  readonly guards: ReliabilityRouterGuards;
}

function getActorId(req: Request): string {
  const rec = req as unknown as {
    iamActor?: { username?: string; userId?: string };
    operatorId?: string;
  };
  return rec.iamActor?.username || rec.iamActor?.userId || rec.operatorId || 'admin';
}

function getCorrelationId(req: Request): string {
  const header = req.headers['x-correlation-id'];
  if (typeof header === 'string' && header.trim()) {
    return header.trim().slice(0, 64);
  }
  const rec = req as unknown as { correlationId?: string };
  return rec.correlationId || `rel_${Date.now()}`;
}

export function createReliabilityAdminRouter(
  deps: ReliabilityAdminRouterDeps
): express.Router {
  const router = express.Router();

  // Strictly prevent browser or proxy caching of operational reliability telemetry
  router.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // 1. Unified Reliability & Resilience Overview
  router.get(
    '/overview',
    deps.guards.requireAnyPermission(['system.operations.view', 'settings.view']),
    (_req: Request, res: Response) => {
      try {
        const overview = deps.reliabilityService.getOverview();
        res.status(200).json(overview);
      } catch (err) {
        res.status(500).json({
          error: 'Failed to assemble reliability overview.',
          details: err instanceof Error ? err.message.slice(0, 160) : 'Unexpected error',
        });
      }
    }
  );

  // 2. Background Worker Heartbeat & Queue Health
  router.get(
    '/workers',
    deps.guards.requireAnyPermission(['system.operations.view', 'settings.view']),
    (_req: Request, res: Response) => {
      try {
        const workers = deps.reliabilityService.getWorkerStatuses();
        res.status(200).json({
          evaluatedAt: new Date().toISOString(),
          workers,
        });
      } catch (err) {
        res.status(500).json({
          error: 'Failed to inspect background worker health.',
          details: err instanceof Error ? err.message.slice(0, 160) : 'Unexpected error',
        });
      }
    }
  );

  // 3. Read-Only 9-Workflow Data Consistency Inspection
  router.get(
    '/reconciliation',
    deps.guards.requireAnyPermission(['system.operations.view', 'settings.view']),
    (_req: Request, res: Response) => {
      try {
        const report = deps.reliabilityService.inspectConsistency();
        res.status(200).json(report);
      } catch (err) {
        res.status(500).json({
          error: 'Failed to inspect workflow consistency.',
          details: err instanceof Error ? err.message.slice(0, 160) : 'Unexpected error',
        });
      }
    }
  );

  // 4. Safe Operator Reconciliation (bounded local recovery only; zero automatic external write retries)
  router.post(
    '/reconcile',
    deps.guards.requirePermission('system.operations.manage'),
    (req: Request, res: Response) => {
      try {
        const report = deps.reliabilityService.runSafeReconciliation({
          actorId: getActorId(req),
          correlationId: getCorrelationId(req),
        });
        res.status(200).json(report);
      } catch (err) {
        res.status(500).json({
          error: 'Safe recovery reconciliation failed.',
          details: err instanceof Error ? err.message.slice(0, 160) : 'Unexpected error',
        });
      }
    }
  );

  // 5. Explicit Operator Circuit Breaker Reset (no outbound calls triggered)
  router.post(
    '/circuit-breakers/:integrationKey/reset',
    deps.guards.requirePermission('system.operations.manage'),
    (req: Request, res: Response) => {
      const key = String(req.params.integrationKey ?? '').trim() as IsolatedIntegrationKey;
      if (!VALID_ISOLATED_INTEGRATION_KEYS.has(key)) {
        res.status(400).json({
          error: 'Unknown integration circuit breaker key.',
          allowedKeys: Array.from(VALID_ISOLATED_INTEGRATION_KEYS),
        });
        return;
      }

      try {
        const snapshot = deps.reliabilityService.resetCircuitBreaker({
          integrationKey: key,
          actorId: getActorId(req),
          correlationId: getCorrelationId(req),
        });
        res.status(200).json({
          reset: true,
          circuitBreaker: snapshot,
        });
      } catch (err) {
        res.status(500).json({
          error: 'Failed to reset integration circuit breaker.',
          details: err instanceof Error ? err.message.slice(0, 160) : 'Unexpected error',
        });
      }
    }
  );

  return router;
}
