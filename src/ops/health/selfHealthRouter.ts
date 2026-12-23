/**
 * Stage 9J — Authenticated, RBAC-Protected Self-Health Check, Diagnostics &
 * Guided Remediation Express Router (/api/admin/health).
 *
 * Security invariants:
 * - Every route requires authenticated enterprise IAM session + granular Stage 9J permission.
 * - Every response carries `Cache-Control: no-store`.
 * - Bounded pagination (limit 1..100, offset >= 0) and strict category/enum validation.
 * - Zero unauthenticated endpoints, zero arbitrary command execution, zero stress-test routes.
 */

import { Router, type Request, type RequestHandler, type Response } from 'express';
import type { PermissionKey } from '../../iam/types';
import {
  ALL_HEALTH_CHECK_CATEGORIES,
  type DiagnosticFindingStatus,
  type DiagnosticSeverity,
  type HealthCheckCategory,
  type HealthRunStatus,
  type HealthRunTriggerType,
  type SelfHealthState,
} from './types';
import { HealthCheckConflictError, SelfHealthService } from './selfHealthService';
import type { SecurityPostureService } from '../security/securityPostureService';

export interface SelfHealthRouterGuards {
  readonly requirePermission: (permission: PermissionKey) => RequestHandler;
  readonly requireAnyPermission: (permissions: readonly PermissionKey[]) => RequestHandler;
  readonly getActorId: (req: Request) => string;
  readonly getCorrelationId: (req: Request) => string;
}

const CATEGORY_SET = new Set<string>(ALL_HEALTH_CHECK_CATEGORIES);
const SEVERITY_SET = new Set<string>(['Critical', 'High', 'Medium', 'Low']);
const FINDING_STATUS_SET = new Set<string>(['open', 'recovered', 'remediated', 'all']);
const RUN_STATUS_SET = new Set<string>(['running', 'completed', 'failed', 'cancelled']);
const TRIGGER_SET = new Set<string>(['manual', 'scheduled', 'category']);
const HEALTH_STATE_SET = new Set<string>([
  'healthy',
  'degraded',
  'unhealthy',
  'unknown',
  'disabled',
  'not_applicable',
  'timed_out',
]);

function parseBoundedInt(raw: unknown, fallback: number, min: number, max: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function parseCategories(raw: unknown): HealthCheckCategory[] | null {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) return null;
  const out: HealthCheckCategory[] = [];
  for (const item of raw) {
    if (typeof item !== 'string' || !CATEGORY_SET.has(item)) return null;
    if (!out.includes(item as HealthCheckCategory)) {
      out.push(item as HealthCheckCategory);
    }
  }
  return out;
}

export function createSelfHealthRouter(deps: {
  readonly selfHealthService: SelfHealthService;
  readonly securityPostureService?: SecurityPostureService;
  readonly guards: SelfHealthRouterGuards;
}): Router {
  const router = Router();
  const { selfHealthService, securityPostureService, guards } = deps;

  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // GET /api/admin/health/overview
  router.get(
    '/overview',
    guards.requirePermission('health.view'),
    (_req: Request, res: Response) => {
      try {
        const overview = selfHealthService.getOverview();
        res.json({ ok: true, overview });
      } catch (err) {
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Failed to build self-health overview.',
        });
      }
    }
  );

  // GET /api/admin/health/checks
  router.get(
    '/checks',
    guards.requirePermission('health.view'),
    (req: Request, res: Response) => {
      const catParam = typeof req.query.category === 'string' ? req.query.category : undefined;
      if (catParam && !CATEGORY_SET.has(catParam)) {
        res.status(400).json({ error: `Invalid health check category "${catParam}".` });
        return;
      }
      const checks = selfHealthService.listRegisteredChecks(
        catParam ? [catParam as HealthCheckCategory] : undefined
      );
      res.json({ ok: true, total: checks.length, checks });
    }
  );

  // GET /api/admin/health/runs/active
  router.get(
    '/runs/active',
    guards.requirePermission('health.view'),
    (_req: Request, res: Response) => {
      res.json({ ok: true, activeRun: selfHealthService.getActiveRunStatus() });
    }
  );

  // GET /api/admin/health/runs/compare?baseRunId=...&targetRunId=...
  router.get(
    '/runs/compare',
    guards.requirePermission('health.history.view'),
    (req: Request, res: Response) => {
      const baseRunId = typeof req.query.baseRunId === 'string' ? req.query.baseRunId.trim() : '';
      const targetRunId =
        typeof req.query.targetRunId === 'string' ? req.query.targetRunId.trim() : '';
      if (!baseRunId || !targetRunId) {
        res.status(400).json({
          error: 'Both baseRunId and targetRunId query parameters are required.',
        });
        return;
      }
      const comparison = selfHealthService.compareRuns(baseRunId, targetRunId);
      if (!comparison) {
        res.status(404).json({ error: 'One or both specified health-check runs were not found.' });
        return;
      }
      res.json({ ok: true, comparison });
    }
  );

  // GET /api/admin/health/runs (bounded pagination & filtering)
  router.get(
    '/runs',
    guards.requirePermission('health.history.view'),
    (req: Request, res: Response) => {
      const limit = parseBoundedInt(req.query.limit, 20, 1, 100);
      const offset = parseBoundedInt(req.query.offset, 0, 0, 10_000);
      const triggerType =
        typeof req.query.triggerType === 'string' && TRIGGER_SET.has(req.query.triggerType)
          ? (req.query.triggerType as HealthRunTriggerType)
          : undefined;
      const status =
        typeof req.query.status === 'string' && RUN_STATUS_SET.has(req.query.status)
          ? (req.query.status as HealthRunStatus)
          : undefined;
      const overallState =
        typeof req.query.overallState === 'string' && HEALTH_STATE_SET.has(req.query.overallState)
          ? (req.query.overallState as SelfHealthState)
          : undefined;

      const result = selfHealthService.repository.listRuns({
        triggerType,
        status,
        overallState,
        limit,
        offset,
      });
      res.json({
        ok: true,
        total: result.total,
        limit,
        offset,
        runs: result.items,
      });
    }
  );

  // GET /api/admin/health/runs/:runId
  router.get(
    '/runs/:runId',
    guards.requirePermission('health.history.view'),
    (req: Request, res: Response) => {
      const runId = String(req.params.runId ?? '').trim();
      const run = selfHealthService.repository.getRunById(runId);
      if (!run) {
        res.status(404).json({ error: `Health check run "${runId}" not found.` });
        return;
      }
      res.json({ ok: true, run });
    }
  );

  // POST /api/admin/health/runs — Trigger on-demand full or category health check
  router.post(
    '/runs',
    guards.requirePermission('health.run'),
    async (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const categories = parseCategories(body.categories);
      if (categories === null) {
        res.status(400).json({
          error: `Invalid categories array. Allowed categories: ${ALL_HEALTH_CHECK_CATEGORIES.join(', ')}`,
        });
        return;
      }
      const triggerType: HealthRunTriggerType = categories.length > 0 ? 'category' : 'manual';

      try {
        const run = await selfHealthService.executeHealthCheckRun({
          triggerType,
          triggeredBy: guards.getActorId(req),
          categories: categories.length > 0 ? categories : undefined,
          correlationId: guards.getCorrelationId(req),
        });
        res.status(201).json({ ok: true, run });
      } catch (err) {
        if (err instanceof HealthCheckConflictError) {
          res.status(409).json({
            error: err.message,
            code: err.code,
            activeRunId: err.activeRunId,
          });
          return;
        }
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Health check run failed.',
        });
      }
    }
  );

  // GET /api/admin/health/diagnostics — Filterable evidence-based diagnostic findings
  router.get(
    '/diagnostics',
    guards.requirePermission('health.diagnostics.view'),
    (req: Request, res: Response) => {
      const limit = parseBoundedInt(req.query.limit, 50, 1, 100);
      const offset = parseBoundedInt(req.query.offset, 0, 0, 10_000);
      const status =
        typeof req.query.status === 'string' && FINDING_STATUS_SET.has(req.query.status)
          ? (req.query.status as DiagnosticFindingStatus | 'all')
          : 'all';
      const severity =
        typeof req.query.severity === 'string' && SEVERITY_SET.has(req.query.severity)
          ? (req.query.severity as DiagnosticSeverity)
          : undefined;
      const category =
        typeof req.query.category === 'string' && CATEGORY_SET.has(req.query.category)
          ? (req.query.category as HealthCheckCategory)
          : undefined;
      const component =
        typeof req.query.component === 'string' && req.query.component.trim()
          ? req.query.component.trim()
          : undefined;
      const checkId =
        typeof req.query.checkId === 'string' && req.query.checkId.trim()
          ? req.query.checkId.trim()
          : undefined;
      const q = typeof req.query.q === 'string' ? req.query.q : undefined;

      const findings = selfHealthService.repository.listFindings({
        status,
        severity,
        category,
        component,
        checkId,
        q,
        limit,
        offset,
      });

      const latestRun = selfHealthService.repository.getLatestCompletedRun();
      res.json({
        ok: true,
        total: findings.total,
        limit,
        offset,
        findings: findings.items,
        latestCheckResults: latestRun?.results ?? [],
        latestRunId: latestRun?.id ?? null,
      });
    }
  );

  // GET /api/admin/health/schedule
  router.get(
    '/schedule',
    guards.requirePermission('health.view'),
    (_req: Request, res: Response) => {
      res.json({ ok: true, schedule: selfHealthService.getScheduleAndConfig() });
    }
  );

  // PUT /api/admin/health/schedule
  router.put(
    '/schedule',
    guards.requirePermission('health.schedules.manage'),
    (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const categories =
        body.categories !== undefined ? parseCategories(body.categories) : undefined;
      if (categories === null) {
        res.status(400).json({ error: 'Invalid categories array.' });
        return;
      }
      const intervalMinutes =
        body.intervalMinutes !== undefined ? Number(body.intervalMinutes) : undefined;
      if (
        intervalMinutes !== undefined &&
        (!Number.isFinite(intervalMinutes) || intervalMinutes < 5 || intervalMinutes > 1440)
      ) {
        res.status(400).json({
          error: 'intervalMinutes must be a number between 5 and 1440.',
        });
        return;
      }

      const schedule = selfHealthService.updateSchedule({
        scheduleEnabled:
          typeof body.scheduleEnabled === 'boolean' ? body.scheduleEnabled : undefined,
        intervalMinutes,
        categories,
        actorId: guards.getActorId(req),
        correlationId: guards.getCorrelationId(req),
      });
      res.json({ ok: true, schedule });
    }
  );

  // GET /api/admin/health/config
  router.get(
    '/config',
    guards.requirePermission('health.view'),
    (_req: Request, res: Response) => {
      res.json({ ok: true, config: selfHealthService.getScheduleAndConfig() });
    }
  );

  // PUT /api/admin/health/config
  router.put(
    '/config',
    guards.requirePermission('health.config.manage'),
    (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const defaultTimeoutMs =
        body.defaultTimeoutMs !== undefined ? Number(body.defaultTimeoutMs) : undefined;
      if (
        defaultTimeoutMs !== undefined &&
        (!Number.isFinite(defaultTimeoutMs) || defaultTimeoutMs < 500 || defaultTimeoutMs > 30_000)
      ) {
        res.status(400).json({
          error: 'defaultTimeoutMs must be between 500 and 30000.',
        });
        return;
      }
      const maxConcurrency =
        body.maxConcurrency !== undefined ? Number(body.maxConcurrency) : undefined;
      if (
        maxConcurrency !== undefined &&
        (!Number.isFinite(maxConcurrency) || maxConcurrency < 1 || maxConcurrency > 8)
      ) {
        res.status(400).json({
          error: 'maxConcurrency must be between 1 and 8.',
        });
        return;
      }
      const thresholds =
        body.thresholds && typeof body.thresholds === 'object' && !Array.isArray(body.thresholds)
          ? (body.thresholds as Record<string, number>)
          : undefined;

      const config = selfHealthService.updateConfig({
        defaultTimeoutMs,
        maxConcurrency,
        thresholds,
        actorId: guards.getActorId(req),
        correlationId: guards.getCorrelationId(req),
      });
      res.json({ ok: true, config });
    }
  );

  // GET /api/admin/health/remediation
  router.get(
    '/remediation',
    guards.requireAnyPermission(['health.diagnostics.view', 'health.view']),
    (_req: Request, res: Response) => {
      const catalog = selfHealthService.listRemediationCatalog();
      res.json({ ok: true, ...catalog });
    }
  );

  // POST /api/admin/health/remediation/execute
  router.post(
    '/remediation/execute',
    guards.requirePermission('health.remediation.execute'),
    async (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const actionId = typeof body.actionId === 'string' ? body.actionId.trim() : '';
      if (!actionId) {
        res.status(400).json({ error: 'actionId is required.' });
        return;
      }
      const approved = body.approved === true;
      const approvalNote = typeof body.approvalNote === 'string' ? body.approvalNote : '';
      const findingId = typeof body.findingId === 'string' ? body.findingId.trim() : null;
      const params =
        body.params && typeof body.params === 'object' && !Array.isArray(body.params)
          ? (body.params as Record<string, unknown>)
          : undefined;

      const execution = await selfHealthService.executeApprovedRemediation({
        actionId,
        findingId,
        approved,
        approvalNote,
        actorId: guards.getActorId(req),
        correlationId: guards.getCorrelationId(req),
        params,
      });

      const statusCode = execution.status === 'rejected' ? 400 : 200;
      res.status(statusCode).json({
        ok: execution.status === 'succeeded',
        execution,
      });
    }
  );

  // POST /api/admin/health/remediation/:executionId/verify
  router.post(
    '/remediation/:executionId/verify',
    guards.requireAnyPermission(['health.remediation.execute', 'health.run']),
    async (req: Request, res: Response) => {
      const executionId = String(req.params.executionId ?? '').trim();
      const updated = await selfHealthService.reverifyRemediationExecution({
        executionId,
        actorId: guards.getActorId(req),
        correlationId: guards.getCorrelationId(req),
      });
      if (!updated) {
        res.status(404).json({ error: `Remediation execution "${executionId}" not found.` });
        return;
      }
      res.json({ ok: true, execution: updated });
    }
  );

  // GET /api/admin/health/security-posture — Stage 9K Security Audit & Hardening Posture Summary
  router.get(
    '/security-posture',
    guards.requireAnyPermission(['health.view', 'audit.view', 'system.operations.view']),
    (_req: Request, res: Response) => {
      if (!securityPostureService) {
        res.status(503).json({
          error: 'Security posture service is not initialized.',
          code: 'SECURITY_POSTURE_UNAVAILABLE',
        });
        return;
      }
      try {
        const posture = securityPostureService.getPostureSnapshot();
        res.json({ ok: true, posture });
      } catch {
        res.status(500).json({
          error: 'Failed to assemble security posture summary.',
          code: 'SECURITY_POSTURE_ERROR',
        });
      }
    }
  );

  return router;
}
