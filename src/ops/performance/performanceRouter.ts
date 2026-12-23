/**
 * Stage 9I — Enterprise Performance & Capacity Admin API Router.
 *
 * Mounted at `/api/admin/performance`.
 * Security invariants:
 * - Fail-closed authentication + granular RBAC (`system.operations.view` or `settings.view`).
 * - `Cache-Control: no-store` on all responses.
 * - Zero load-generation, stress-test, or destructive endpoints exposed in production.
 */

import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import type { PermissionKey } from '../../iam/index';
import type { PerformanceService } from './performanceService';

export interface PerformanceRouterGuards {
  readonly requireAnyPermission: (
    permissions: readonly PermissionKey[]
  ) => (req: Request, res: Response, next: NextFunction) => void;
}

export interface PerformanceAdminRouterDeps {
  readonly performanceService: PerformanceService;
  readonly guards: PerformanceRouterGuards;
}

export function createPerformanceAdminRouter(
  deps: PerformanceAdminRouterDeps
): express.Router {
  const router = express.Router();

  router.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // 1. Unified Performance & Capacity Overview
  router.get(
    '/overview',
    deps.guards.requireAnyPermission(['system.operations.view', 'settings.view']),
    (_req: Request, res: Response) => {
      try {
        const overview = deps.performanceService.getOverview();
        res.status(200).json(overview);
      } catch (err) {
        res.status(500).json({
          error: 'Failed to assemble performance overview.',
          details: err instanceof Error ? err.message.slice(0, 160) : 'Unexpected error',
        });
      }
    }
  );

  // 2. Normalized API Endpoint Latency & Error Breakdown
  router.get(
    '/endpoints',
    deps.guards.requireAnyPermission(['system.operations.view', 'settings.view']),
    (_req: Request, res: Response) => {
      try {
        const overview = deps.performanceService.getOverview();
        res.status(200).json({
          evaluatedAt: overview.evaluatedAt,
          api: overview.api,
        });
      } catch (err) {
        res.status(500).json({
          error: 'Failed to inspect API endpoint latency telemetry.',
          details: err instanceof Error ? err.message.slice(0, 160) : 'Unexpected error',
        });
      }
    }
  );

  // 3. Background Worker Throughput & Queue Depth
  router.get(
    '/workers',
    deps.guards.requireAnyPermission(['system.operations.view', 'settings.view']),
    (_req: Request, res: Response) => {
      try {
        const overview = deps.performanceService.getOverview();
        res.status(200).json({
          evaluatedAt: overview.evaluatedAt,
          workers: overview.workers,
          workloads: overview.workloads,
        });
      } catch (err) {
        res.status(500).json({
          error: 'Failed to inspect worker performance telemetry.',
          details: err instanceof Error ? err.message.slice(0, 160) : 'Unexpected error',
        });
      }
    }
  );

  // 4. Capacity Warnings & Resource Headroom Summary
  router.get(
    '/capacity',
    deps.guards.requireAnyPermission(['system.operations.view', 'settings.view']),
    (_req: Request, res: Response) => {
      try {
        const overview = deps.performanceService.getOverview();
        res.status(200).json({
          evaluatedAt: overview.evaluatedAt,
          overallStatus: overview.overallStatus,
          classification: overview.classification,
          runtimeProfile: overview.runtimeProfile,
          hardware: overview.hardware,
          eventLoop: overview.eventLoop,
          cpuMemory: overview.cpuMemory,
          database: overview.database,
          capacityWarnings: overview.capacityWarnings,
        });
      } catch (err) {
        res.status(500).json({
          error: 'Failed to evaluate capacity posture.',
          details: err instanceof Error ? err.message.slice(0, 160) : 'Unexpected error',
        });
      }
    }
  );

  return router;
}
