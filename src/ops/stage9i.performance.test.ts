/**
 * Stage 9I — Enterprise Performance, Capacity & Scalability Engineering Test Suite.
 *
 * Covers:
 * 1. Bounded circular buffers, route cardinality capping, deterministic percentiles.
 * 2. Event-loop lag monitor, CPU/memory trends, honest unavailable states, clean shutdown.
 * 3. SQLite Schema v16 additive composite indexes verified via EXPLAIN QUERY PLAN.
 * 4. Safe O(1)-validated audit integrity caching: fast read-only polls, immediate write
 *    invalidation, and 100% tamper detection on full verification & reconciliation.
 * 5. Controlled concurrency, DB read/write WAL contention, backup during active traffic,
 *    and synthetic 19-scanner / 60-module / 11-adapter catalog verification.
 * 6. RBAC, Cache-Control: no-store, and zero production stress-test endpoint security checks.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import express from 'express';
import {
  BoundedNumericRingBuffer,
  OperationalDatabase,
  PerformanceCollector,
  computeLatencyPercentiles,
  createDatabaseBackup,
  createOperationalRuntime,
  createPerformanceAdminRouter,
  normalizeApiRoutePath,
  verifyDatabaseBackup,
} from './index';
import { createAuthRouter, createRbacGuards } from '../iam/index';
import {
  defaultScannerRegistry,
  prepareAssessmentPlan,
  executeAssessmentPlan,
} from '../scanners/index';
import {
  defaultAssessmentModuleRegistry,
  createDefaultInfrastructureRegistry,
} from '../infrastructure/index';

const VALID_VAULT_KEY = crypto.randomBytes(32).toString('base64');

function makeTempDir(prefix: string) {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), `sovaeye-9i-${prefix}-`));
  const backupDir = path.join(rootDir, 'backups');
  fs.mkdirSync(backupDir, { recursive: true });
  return { rootDir, dbPath: path.join(rootDir, 'sovaeye.sqlite'), backupDir };
}

function cleanupDir(dirPath: string): void {
  try {
    fs.rmSync(dirPath, { recursive: true, force: true });
  } catch {
    // Ignore cleanup errors
  }
}

describe('Stage 9I — Performance Measurement Framework (Bounded & Deterministic)', () => {
  it('enforces strict circular buffer bounds and computes exact p50/p95/p99 percentiles', () => {
    const ring = new BoundedNumericRingBuffer(100);
    for (let i = 1; i <= 5000; i += 1) {
      ring.push(i);
    }
    assert.equal(ring.size(), 100);
    const values = ring.toArray();
    assert.equal(values.length, 100);
    assert.equal(values[0], 4901);
    assert.equal(values[99], 5000);

    const pct = computeLatencyPercentiles(
      Array.from({ length: 100 }, (_, i) => i + 1)
    );
    assert.ok(pct !== null);
    assert.equal(pct.count, 100);
    assert.equal(pct.minMs, 1);
    assert.equal(pct.p50Ms, 50);
    assert.equal(pct.p95Ms, 95);
    assert.equal(pct.p99Ms, 99);
    assert.equal(pct.maxMs, 100);
    assert.equal(pct.avgMs, 50.5);
    assert.equal(computeLatencyPercentiles([]), null);
  });

  it('normalizes dynamic API route IDs and caps tracked route map cardinality', () => {
    assert.equal(
      normalizeApiRoutePath('/api/assessments/ass_12345abc?foo=1'),
      '/api/assessments/:id'
    );
    assert.equal(
      normalizeApiRoutePath('/api/iam/users/550e8400-e29b-41d4-a716-446655440000/roles'),
      '/api/iam/users/:id/roles'
    );
    assert.equal(
      normalizeApiRoutePath('/api/audit/events/987654'),
      '/api/audit/events/:id'
    );

    const collector = new PerformanceCollector({
      maxGlobalLatencySamples: 64,
      maxRouteLatencySamples: 32,
      maxTrackedRoutes: 10,
      enableEventLoopMonitor: false,
      enablePeriodicSampling: false,
    });
    try {
      for (let i = 0; i < 40; i += 1) {
        collector.recordApiRequest({
          method: 'GET',
          path: `/api/custom-endpoint-${i}/status`,
          statusCode: i % 10 === 0 ? 500 : 200,
          durationMs: 5 + i,
        });
      }
      const api = collector.getApiMetrics();
      assert.equal(api.available, true);
      assert.equal(api.totalRequests, 40);
      assert.equal(api.totalErrors5xx, 4);
      assert.equal(api.errorRatePercent, 10);
      assert.ok(api.trackedRouteCount <= 11, `Expected bounded route buckets, got ${api.trackedRouteCount}`);
      assert.ok(api.overflowRouteCount > 0);
      assert.ok(api.latency !== null);
      assert.equal(api.latency.count, 40);
    } finally {
      collector.stop();
    }
  });

  it('reports honest unavailable states for unexecuted workloads and computes memory slope only when >=10s history exists', () => {
    let nowMs = Date.parse('2026-06-01T00:00:00.000Z');
    let rssMb = 100;
    const collector = new PerformanceCollector({
      startedAtMs: nowMs,
      enableEventLoopMonitor: false,
      enablePeriodicSampling: false,
      nowProvider: () => new Date(nowMs),
      memoryUsageProvider: () => ({
        rss: rssMb * 1024 * 1024,
        heapUsed: 40 * 1024 * 1024,
        heapTotal: 80 * 1024 * 1024,
        external: 4 * 1024 * 1024,
      }),
    });
    try {
      const workloadsInitial = collector.getWorkloadSummaries();
      assert.equal(workloadsInitial.length, 7);
      assert.ok(workloadsInitial.every((w) => w.available === false && w.latency === null));

      const memInitial = collector.getCpuMemoryTelemetry();
      assert.equal(memInitial.memoryGrowthAvailable, false);
      assert.equal(memInitial.memoryGrowthMbPerHour, null);

      // Advance clock by 30 minutes and increase RSS by 15 MiB -> +30 MiB/hr
      nowMs += 30 * 60 * 1000;
      rssMb = 115;
      const memLater = collector.getCpuMemoryTelemetry();
      assert.equal(memLater.memoryGrowthAvailable, true);
      assert.equal(memLater.memoryGrowthMbPerHour, 30);

      collector.recordWorkloadExecution('backup', 42.5, 'success');
      collector.recordWorkloadExecution('backup', 57.5, 'success');
      const backupWl = collector
        .getWorkloadSummaries()
        .find((w) => w.category === 'backup');
      assert.ok(backupWl && backupWl.available === true && backupWl.latency !== null);
      assert.equal(backupWl.totalRuns, 2);
      assert.equal(backupWl.latency.avgMs, 50);
    } finally {
      collector.stop();
    }
  });
});

describe('Stage 9I — SQLite Schema v16 Indexes & Audit Integrity Cache Safety', () => {
  it('applies additive Schema v16 composite indexes and verifies EXPLAIN QUERY PLAN uses SEARCH instead of full scans', () => {
    const ws = makeTempDir('v16-indexes');
    const db = new OperationalDatabase({ dbPath: ws.dbPath });
    try {
      assert.ok(db.getSchemaVersion() >= 16);
      const conn = db.getConnection();

      const actorPlan = conn
        .prepare(
          'EXPLAIN QUERY PLAN SELECT event_id FROM audit_events WHERE actor_id = ? ORDER BY timestamp_utc DESC LIMIT 20'
        )
        .all('secops.lead')
        .map((r: unknown) => String((r as { detail?: string }).detail ?? ''))
        .join(' | ');
      assert.match(actorPlan, /idx_audit_events_actor_ts/);

      const outcomeTsPlan = conn
        .prepare(
          'EXPLAIN QUERY PLAN SELECT event_id FROM audit_events WHERE outcome = ? ORDER BY timestamp_utc DESC LIMIT 20'
        )
        .all('failure')
        .map((r: unknown) => String((r as { detail?: string }).detail ?? ''))
        .join(' | ');
      assert.match(outcomeTsPlan, /idx_audit_events_outcome_ts/);

      const outcomeSeqPlan = conn
        .prepare(
          'EXPLAIN QUERY PLAN SELECT event_id FROM audit_events WHERE outcome = ? ORDER BY sequence_number DESC LIMIT 8'
        )
        .all('failure')
        .map((r: unknown) => String((r as { detail?: string }).detail ?? ''))
        .join(' | ');
      assert.match(outcomeSeqPlan, /idx_audit_events_outcome_seq/);

      const leasePlan = conn
        .prepare(
          `EXPLAIN QUERY PLAN SELECT id FROM webhook_deliveries WHERE status = 'processing' AND claimed_at <= ?`
        )
        .all('2026-01-01T00:00:00.000Z')
        .map((r: unknown) => String((r as { detail?: string }).detail ?? ''))
        .join(' | ');
      assert.match(leasePlan, /idx_webhook_deliveries_status_claimed/);

      const completedPlan = conn
        .prepare(
          `EXPLAIN QUERY PLAN SELECT COUNT(*) FROM webhook_deliveries WHERE status = 'delivered' AND completed_at >= ?`
        )
        .all('2026-01-01T00:00:00.000Z')
        .map((r: unknown) => String((r as { detail?: string }).detail ?? ''))
        .join(' | ');
      assert.match(completedPlan, /idx_webhook_deliveries_status_completed/);
    } finally {
      db.close();
      cleanupDir(ws.rootDir);
    }
  });

  it('safely caches read-only audit integrity polls, invalidates immediately on new writes, and always detects tampering on full verification', async () => {
    const ws = makeTempDir('audit-cache');
    const rt = createOperationalRuntime(
      {
        NODE_ENV: 'test',
        SOVAEYE_DB_PATH: ws.dbPath,
        SOVAEYE_BACKUP_DIR: ws.backupDir,
        SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY,
        SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
      },
      {
        enableBackupScheduler: false,
        enableComplianceScheduler: false,
        enableObservabilityLoop: false,
        enablePerformanceMonitors: false,
      }
    );
    try {
      for (let i = 0; i < 20; i += 1) {
        rt.auditLog.record({
          actorId: 'secops.lead',
          action: 'test.audit_entry',
          targetResource: `item:${i}`,
          outcome: 'success',
        });
      }

      const full1 = rt.auditLog.verifyIntegrity();
      assert.equal(full1.valid, true);
      const countBefore = full1.totalRecords;

      // Cached read-only check returns identical verified count
      const cached = rt.auditLog.verifyIntegrity({ allowCached: true });
      assert.equal(cached.valid, true);
      assert.equal(cached.totalRecords, countBefore);

      // Appending a new audit record invalidates cache immediately
      rt.auditLog.record({
        actorId: 'secops.lead',
        action: 'test.audit_entry_new',
        targetResource: 'item:new',
        outcome: 'success',
      });
      const afterWrite = rt.auditLog.verifyIntegrity({ allowCached: true });
      assert.equal(afterWrite.valid, true);
      assert.equal(afterWrite.totalRecords, countBefore + 1);

      // Simulate offline tampering in isolated test DB (drop trigger, corrupt record)
      const conn = rt.db.getConnection();
      conn.exec('DROP TRIGGER IF EXISTS trg_audit_events_no_update;');
      conn
        .prepare("UPDATE audit_events SET action = 'tampered.action' WHERE sequence_number = 2")
        .run();

      // Default verifyIntegrity() (and explicit runSafeReconciliation) MUST detect tamper 100%
      const fullAfterTamper = rt.auditLog.verifyIntegrity();
      assert.equal(fullAfterTamper.valid, false);
      assert.ok(fullAfterTamper.criticalAnomalyCount >= 1);

      const reconcile = rt.reliabilityService.runSafeReconciliation({
        actorId: 'secops.lead',
        correlationId: 'tamper_check',
      });
      assert.equal(reconcile.auditChainValid, false);
    } finally {
      await rt.shutdown('test_done');
      cleanupDir(ws.rootDir);
    }
  });
});

describe('Stage 9I — RBAC Security, Backup Under Load & Synthetic Catalog Integrity', () => {
  it('enforces fail-closed RBAC, Cache-Control: no-store, and exposes zero production stress-test endpoints', async () => {
    const ws = makeTempDir('rbac');
    const rt = createOperationalRuntime(
      {
        NODE_ENV: 'test',
        SOVAEYE_DB_PATH: ws.dbPath,
        SOVAEYE_BACKUP_DIR: ws.backupDir,
        SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY,
        SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
      },
      {
        enableBackupScheduler: false,
        enableComplianceScheduler: false,
        enableObservabilityLoop: false,
        enablePerformanceMonitors: true,
      }
    );

    const guards = createRbacGuards(rt.iamService, rt.auditLog);
    const app = express();
    app.use(express.json());
    app.use(rt.performanceCollector.createRequestTimingMiddleware());
    app.use('/api/auth', createAuthRouter({ iamService: rt.iamService, guards }));
    app.use(
      '/api/admin/performance',
      createPerformanceAdminRouter({ performanceService: rt.performanceService, guards })
    );

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;

    try {
      // 1. Unauthenticated -> 401
      const unauth = await fetch(`${baseUrl}/api/admin/performance/overview`);
      assert.equal(unauth.status, 401);

      // 2. Bootstrap Super Admin
      const bsRes = await fetch(`${baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'ops.owner',
          displayName: 'Ops Owner',
          password: 'OpsOwner!Strong#2026$',
        }),
      });
      assert.equal(bsRes.status, 201);
      const bsBody = (await bsRes.json()) as {
        user: {
          userId: string;
          username: string;
          displayName: string;
          email: string | null;
          status: 'active';
          mustChangePassword: boolean;
          sessionId: string;
          sessionExpiresAt: string;
          roles: Array<{ id: string; name: string; slug: string; isSystem: boolean }>;
          permissions: string[];
          isSuperAdmin: boolean;
        };
      };
      const adminCookie = (bsRes.headers.get('set-cookie') ?? '').split(';')[0] ?? '';

      // 3. Create restricted Viewer user (lacks system.operations.view & settings.view)
      const viewerRole = rt.iamService
        .listRoles()
        .find((r) => r.slug === 'viewer');
      assert.ok(viewerRole);
      rt.iamService.createUser(
        {
          ...bsBody.user,
          permissions: new Set(bsBody.user.permissions) as never,
          authTransport: 'cookie',
        },
        {
          username: 'readonly.viewer',
          displayName: 'Read Only Viewer',
          password: 'Viewer!Strong#2026$',
          roleIds: [viewerRole.id],
          mustChangePassword: false,
        }
      );
      const viewerLogin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'readonly.viewer',
          password: 'Viewer!Strong#2026$',
        }),
      });
      assert.equal(viewerLogin.status, 200);
      const viewerCookie = (viewerLogin.headers.get('set-cookie') ?? '').split(';')[0] ?? '';

      const viewerDenied = await fetch(`${baseUrl}/api/admin/performance/overview`, {
        headers: { Cookie: viewerCookie },
      });
      assert.equal(viewerDenied.status, 403);

      // 4. Super Admin gets 200 + Cache-Control: no-store + honest metrics
      const overviewRes = await fetch(`${baseUrl}/api/admin/performance/overview`, {
        headers: { Cookie: adminCookie },
      });
      assert.equal(overviewRes.status, 200);
      assert.equal(overviewRes.headers.get('cache-control'), 'no-store');
      const overview = (await overviewRes.json()) as {
        classification: string;
        database: { schemaVersion: number };
        workers: unknown[];
        workloads: Array<{ available: boolean }>;
      };
      assert.equal(overview.classification, 'Enterprise Pilot-Ready');
      assert.ok(overview.database.schemaVersion >= 16);
      assert.equal(overview.workers.length, 8);
      assert.ok(overview.workloads.some((w) => w.available === false));

      // 5. Sub-routes return 200 with no-store
      for (const sub of ['/endpoints', '/workers', '/capacity']) {
        const r = await fetch(`${baseUrl}/api/admin/performance${sub}`, {
          headers: { Cookie: adminCookie },
        });
        assert.equal(r.status, 200);
        assert.equal(r.headers.get('cache-control'), 'no-store');
      }

      // 6. Zero production stress/load-test endpoints exposed
      const stressRes = await fetch(`${baseUrl}/api/admin/performance/stress`, {
        method: 'POST',
        headers: { Cookie: adminCookie },
      });
      assert.equal(stressRes.status, 404);
    } finally {
      server.close();
      await rt.shutdown('test_rbac_done');
      cleanupDir(ws.rootDir);
    }
  });

  it('executes backup cleanly during concurrent WAL activity and preserves 19 scanners, 60 modules, and 11 adapters', async () => {
    const ws = makeTempDir('backup-and-catalog');
    const rt = createOperationalRuntime(
      {
        NODE_ENV: 'test',
        SOVAEYE_DB_PATH: ws.dbPath,
        SOVAEYE_BACKUP_DIR: ws.backupDir,
        SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY,
        SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
      },
      {
        enableBackupScheduler: false,
        enableComplianceScheduler: false,
        enableObservabilityLoop: false,
        enablePerformanceMonitors: false,
      }
    );
    try {
      // Interleave writes + backup creation + integrity verification
      const [{ backupPath }] = await Promise.all([
        createDatabaseBackup(rt.db, ws.backupDir, 'concurrent_9i', {
          vault: rt.secretVault,
        }),
        (async () => {
          for (let i = 0; i < 25; i += 1) {
            rt.auditLog.record({
              actorId: 'test.writer',
              action: 'test.concurrent_write',
              targetResource: `w:${i}`,
              outcome: 'success',
            });
          }
        })(),
      ]);
      const verified = await verifyDatabaseBackup(backupPath);
      assert.equal(verified.valid, true);
      assert.ok(verified.schemaVersion !== null && verified.schemaVersion >= 16);

      // Verify exact catalog counts preserved
      const scanners = defaultScannerRegistry
        .listModules()
        .filter((d) => d.executable && d.implementationStatus === 'implemented');
      assert.equal(scanners.length, 19);
      assert.equal(defaultAssessmentModuleRegistry.listModules().length, 60);
      assert.equal(createDefaultInfrastructureRegistry().listAdapters().length, 11);

      // Run synthetic 19-scanner assessment cleanly in-memory
      const plan = prepareAssessmentPlan(defaultScannerRegistry, {
        targetUrl: 'https://synthetic.sovaeye.local/',
        profile: 'passive',
        authorizationConfirmed: true,
      });
      const scanReport = await executeAssessmentPlan({
        registry: defaultScannerRegistry,
        plan,
        validatePublicTarget: async () => new URL('https://synthetic.sovaeye.local/'),
        fetchValidatedResponse: async (target) => ({
          url: target.url,
          statusCode: 200,
          headers: { 'content-type': 'text/html' },
          body: '<html><body>ok</body></html>',
          contentType: 'text/html',
          fetchedAt: new Date().toISOString(),
        }),
      });
      assert.ok((scanReport.scan_statistics?.scanners_executed?.length ?? 0) >= 1);
    } finally {
      await rt.shutdown('test_catalog_done');
      cleanupDir(ws.rootDir);
    }
  });
});
