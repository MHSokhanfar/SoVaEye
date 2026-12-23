/**
 * Stage 9I — Repeatable Performance, Load, Stress & Capacity Benchmark Runner.
 *
 * SAFETY INVARIANTS:
 * - Standalone CLI script ONLY (never exposed via HTTP in production).
 * - Uses isolated temporary SQLite databases & backup directories (cleaned up on exit).
 * - Uses synthetic local in-process/loopback targets ONLY (zero external systems, zero real vendors).
 * - Bounded concurrency, request counts, and durations so host/container stability is guaranteed.
 *
 * Usage:
 *   npx --yes tsx scripts/run-stage9i-benchmarks.ts
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import express from 'express';
import {
  OperationalDatabase,
  createOperationalRuntime,
  createDatabaseBackup,
  verifyDatabaseBackup,
  createPerformanceAdminRouter,
  createReliabilityAdminRouter,
  computeLatencyPercentiles,
  type LatencyPercentiles,
} from '../src/ops/index';
import { createAuthRouter, createRbacGuards } from '../src/iam/index';
import {
  defaultScannerRegistry,
  prepareAssessmentPlan,
  executeAssessmentPlan,
} from '../src/scanners/index';
import { renderReportHtml } from '../src/scanners/reportExport';
import {
  defaultAssessmentModuleRegistry,
  createDefaultInfrastructureRegistry,
} from '../src/infrastructure/index';

const VALID_VAULT_KEY = crypto.randomBytes(32).toString('base64');

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function makeTempWorkspace(prefix: string): {
  rootDir: string;
  dbPath: string;
  backupDir: string;
} {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), `sovaeye-stage9i-${prefix}-`));
  const backupDir = path.join(rootDir, 'backups');
  fs.mkdirSync(backupDir, { recursive: true });
  return {
    rootDir,
    dbPath: path.join(rootDir, 'sovaeye.sqlite'),
    backupDir,
  };
}

function cleanupDir(dirPath: string): void {
  try {
    fs.rmSync(dirPath, { recursive: true, force: true });
  } catch {
    // Best-effort cleanup
  }
}

async function runConcurrent<T>(
  total: number,
  concurrency: number,
  worker: (index: number) => Promise<T>
): Promise<T[]> {
  const results = new Array<T>(total);
  let nextIdx = 0;
  const runWorker = async () => {
    while (true) {
      const idx = nextIdx;
      nextIdx += 1;
      if (idx >= total) break;
      results[idx] = await worker(idx);
    }
  };
  const workers = Array.from({ length: Math.min(concurrency, total) }, () => runWorker());
  await Promise.all(workers);
  return results;
}

interface HttpBenchResult {
  readonly totalRequests: number;
  readonly succeeded: number;
  readonly status4xx: number;
  readonly status5xx: number;
  readonly networkErrors: number;
  readonly durationMs: number;
  readonly rps: number;
  readonly latency: LatencyPercentiles | null;
}

async function benchmarkHttp(
  url: string,
  options: {
    readonly total: number;
    readonly concurrency: number;
    readonly headers?: Record<string, string>;
  }
): Promise<HttpBenchResult> {
  const start = performance.now();
  const latencies: number[] = [];
  let succeeded = 0;
  let status4xx = 0;
  let status5xx = 0;
  let networkErrors = 0;

  await runConcurrent(options.total, options.concurrency, async () => {
    const t0 = performance.now();
    try {
      const res = await fetch(url, { headers: options.headers });
      await res.text();
      latencies.push(performance.now() - t0);
      if (res.status >= 200 && res.status < 400) succeeded += 1;
      else if (res.status >= 400 && res.status < 500) status4xx += 1;
      else status5xx += 1;
    } catch {
      networkErrors += 1;
    }
  });

  const durationMs = round2(performance.now() - start);
  return {
    totalRequests: options.total,
    succeeded,
    status4xx,
    status5xx,
    networkErrors,
    durationMs,
    rps: round2((options.total / Math.max(1, durationMs)) * 1000),
    latency: computeLatencyPercentiles(latencies),
  };
}

async function runAllBenchmarks() {
  const report: Record<string, unknown> = {
    generatedAt: new Date().toISOString(),
    environment: {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      cpuCount: os.cpus().length,
      totalMemoryMb: Math.round(os.totalmem() / (1024 * 1024)),
      freeMemoryMb: Math.round(os.freemem() / (1024 * 1024)),
      storageType: 'Local POSIX filesystem (SQLite WAL)',
    },
  };

  // =========================================================================
  // 1. SQLite Schema v16 Query Plan & Latency (2,000 audit + 1,500 deliveries)
  // =========================================================================
  {
    const ws = makeTempWorkspace('sqlite');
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
      const db = rt.db;
      const conn = db.getConnection();
      const seedStart = performance.now();
      for (let i = 0; i < 2000; i += 1) {
        rt.auditLog.record({
          actorId: i % 10 === 0 ? 'secops.lead' : `analyst_${i % 20}`,
          action: i % 5 === 0 ? 'iam.login_succeeded' : 'assessment.completed',
          targetResource: `assessment:ass_${i}`,
          outcome: i % 17 === 0 ? 'failure' : 'success',
          correlationId: `corr_${i}`,
        });
      }
      const auditSeedMs = round2(performance.now() - seedStart);

      const nowIso = new Date().toISOString();
      const insertDlv = conn.prepare(`
        INSERT INTO webhook_deliveries (
          id, provider_type, destination_url, destination_host, destination_ref,
          event_id, event_type, severity, schema_version, payload_json,
          payload_sha256, payload_bytes, status, attempt_count, max_attempts,
          created_at, updated_at, next_retry_at, claimed_at, completed_at
        ) VALUES (?, 'generic_webhook', 'https://example.invalid/hook', 'example.invalid', 'bench',
          ?, 'assessment.completed', 'medium', '1.0', '{}',
          'abc', 2, ?, 1, 5, ?, ?, ?, ?, ?)
      `);
      db.runInTransaction(() => {
        for (let i = 0; i < 1500; i += 1) {
          const st =
            i % 10 === 0
              ? 'dead_letter'
              : i % 15 === 0
                ? 'processing'
                : i % 4 === 0
                  ? 'queued'
                  : 'delivered';
          insertDlv.run(
            `dlv_bench_${i}`,
            `evt_${i}`,
            st,
            nowIso,
            nowIso,
            st === 'queued' ? nowIso : null,
            st === 'processing' ? '2025-01-01T00:00:00.000Z' : null,
            st === 'delivered' ? nowIso : null
          );
        }
      });

      const queries: Array<[string, string, unknown[]]> = [
        [
          'audit_by_actor_ts',
          'SELECT event_id, action, outcome FROM audit_events WHERE actor_id = ? ORDER BY timestamp_utc DESC LIMIT 50',
          ['secops.lead'],
        ],
        [
          'audit_by_outcome_ts',
          'SELECT event_id, action FROM audit_events WHERE outcome = ? ORDER BY timestamp_utc DESC LIMIT 50',
          ['failure'],
        ],
        [
          'audit_by_outcome_seq',
          'SELECT event_id, action FROM audit_events WHERE outcome = ? ORDER BY sequence_number DESC LIMIT 8',
          ['failure'],
        ],
        [
          'dlv_stale_processing_lease',
          `SELECT id FROM webhook_deliveries WHERE status = 'processing' AND (claimed_at IS NULL OR claimed_at <= ?)`,
          [nowIso],
        ],
        [
          'dlv_delivered_last24h',
          `SELECT COUNT(*) AS cnt FROM webhook_deliveries WHERE status = 'delivered' AND completed_at >= ?`,
          ['2020-01-01T00:00:00.000Z'],
        ],
        [
          'dlv_status_count',
          'SELECT status, COUNT(*) AS cnt FROM webhook_deliveries GROUP BY status',
          [],
        ],
      ];

      const queryResults: Record<string, unknown> = {};
      for (const [name, sql, args] of queries) {
        const plan = conn
          .prepare(`EXPLAIN QUERY PLAN ${sql}`)
          .all(...(args as string[]))
          .map((r: unknown) => (r as { detail?: string }).detail ?? '');
        const stmt = conn.prepare(sql);
        const times: number[] = [];
        for (let r = 0; r < 50; r += 1) {
          const t0 = performance.now();
          stmt.all(...(args as string[]));
          times.push(performance.now() - t0);
        }
        queryResults[name] = {
          plan,
          latency: computeLatencyPercentiles(times),
        };
      }

      // Cold vs warm ReliabilityService.getOverview() & AuditLog.verifyIntegrity()
      const verifyFullTimes: number[] = [];
      for (let i = 0; i < 5; i += 1) {
        const t0 = performance.now();
        rt.auditLog.verifyIntegrity();
        verifyFullTimes.push(performance.now() - t0);
      }

      const verifyCachedTimes: number[] = [];
      for (let i = 0; i < 20; i += 1) {
        const t0 = performance.now();
        rt.auditLog.verifyIntegrity({ allowCached: true });
        verifyCachedTimes.push(performance.now() - t0);
      }

      const relOverviewColdStart = performance.now();
      rt.reliabilityService.getOverview();
      const relOverviewColdMs = round2(performance.now() - relOverviewColdStart);

      const relOverviewWarmTimes: number[] = [];
      for (let i = 0; i < 20; i += 1) {
        const t0 = performance.now();
        rt.reliabilityService.getOverview();
        relOverviewWarmTimes.push(performance.now() - t0);
      }

      const healthTimes: number[] = [];
      for (let i = 0; i < 20; i += 1) {
        const t0 = performance.now();
        rt.getUnifiedHealth();
        healthTimes.push(performance.now() - t0);
      }

      report.sqliteAndServiceOptimization = {
        schemaVersion: db.getSchemaVersion(),
        auditSeed2000Ms: auditSeedMs,
        auditWritesPerSec: round2((2000 / auditSeedMs) * 1000),
        queries: queryResults,
        auditVerifyFullScanMs: computeLatencyPercentiles(verifyFullTimes),
        auditVerifyO1CachedMs: computeLatencyPercentiles(verifyCachedTimes),
        reliabilityOverviewColdMs: relOverviewColdMs,
        reliabilityOverviewWarmMs: computeLatencyPercentiles(relOverviewWarmTimes),
        unifiedHealthMs: computeLatencyPercentiles(healthTimes),
      };
    } finally {
      await rt.shutdown('bench_sqlite_done');
      cleanupDir(ws.rootDir);
    }
  }

  // =========================================================================
  // 2. Full HTTP Express + Load / Stress Scenarios (Scenarios 1-12)
  // =========================================================================
  {
    const ws = makeTempWorkspace('http-load');
    const rt = createOperationalRuntime(
      {
        NODE_ENV: 'test',
        SOVAEYE_DB_PATH: ws.dbPath,
        SOVAEYE_BACKUP_DIR: ws.backupDir,
        SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY,
        SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
        SOVAEYE_MAX_CONCURRENT_ASSESSMENTS: '2',
      },
      {
        enableBackupScheduler: false,
        enableComplianceScheduler: false,
        enableObservabilityLoop: false,
        enablePerformanceMonitors: true,
      }
    );

    const rbacGuards = createRbacGuards(rt.iamService, rt.auditLog);
    const app = express();
    app.use(express.json({ limit: '2mb' }));
    app.use(rt.performanceCollector.createRequestTimingMiddleware());

    app.get('/api/health', (_req, res) => {
      res.json({ status: 'ok', uptimeSeconds: Math.floor((Date.now() - rt.startedAtMs) / 1000) });
    });
    app.get('/api/ready', (_req, res) => {
      const r = rt.getReadiness();
      res.status(r.ready ? 200 : 503).json(r);
    });
    app.get(
      '/api/ops/health/summary',
      rbacGuards.requireAnyPermission(['system.operations.view', 'settings.view']),
      (_req, res) => {
        res.json(rt.getUnifiedHealth());
      }
    );
    app.get(
      '/api/audit/events',
      rbacGuards.requirePermission('audit.view'),
      (_req, res) => {
        res.json({ events: rt.auditLog.list({ limit: 50 }) });
      }
    );
    app.use('/api/auth', createAuthRouter({ iamService: rt.iamService, guards: rbacGuards }));
    app.use(
      '/api/admin/reliability',
      createReliabilityAdminRouter({ reliabilityService: rt.reliabilityService, guards: rbacGuards })
    );
    app.use(
      '/api/admin/performance',
      createPerformanceAdminRouter({ performanceService: rt.performanceService, guards: rbacGuards })
    );

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      // Bootstrap test Super Admin & acquire bearer token
      const bsRes = await fetch(`${baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'bench.admin',
          displayName: 'Bench Admin',
          password: 'Bench!SuperAdmin#2026$',
        }),
      });
      const bsBody = (await bsRes.json()) as { token?: string };
      const setCookie = bsRes.headers.get('set-cookie') ?? '';
      const cookieHeader = setCookie.split(';')[0] ?? '';
      const authHeaders: Record<string, string> = bsBody.token
        ? { Authorization: `Bearer ${bsBody.token}` }
        : { Cookie: cookieHeader };

      // Seed 250 audit events so audit/reliability endpoints reflect realistic state
      for (let i = 0; i < 250; i += 1) {
        rt.auditLog.record({
          actorId: 'bench.admin',
          action: 'bench.seed_event',
          targetResource: `resource:${i}`,
          outcome: i % 10 === 0 ? 'failure' : 'success',
        });
      }

      const memBefore = process.memoryUsage();

      // Scenario 1: Baseline single-user endpoints
      const scenario1 = {
        health: await benchmarkHttp(`${baseUrl}/api/health`, { total: 30, concurrency: 1 }),
        ready: await benchmarkHttp(`${baseUrl}/api/ready`, { total: 30, concurrency: 1 }),
        unifiedHealth: await benchmarkHttp(`${baseUrl}/api/ops/health/summary`, {
          total: 20,
          concurrency: 1,
          headers: authHeaders,
        }),
        reliabilityOverview: await benchmarkHttp(`${baseUrl}/api/admin/reliability/overview`, {
          total: 20,
          concurrency: 1,
          headers: authHeaders,
        }),
        performanceOverview: await benchmarkHttp(`${baseUrl}/api/admin/performance/overview`, {
          total: 20,
          concurrency: 1,
          headers: authHeaders,
        }),
        auditEvents: await benchmarkHttp(`${baseUrl}/api/audit/events`, {
          total: 20,
          concurrency: 1,
          headers: authHeaders,
        }),
      };

      // Scenario 2: Gradual ramp-up (2 -> 5 -> 10 -> 20 concurrent clients)
      const scenario2 = {
        c2: await benchmarkHttp(`${baseUrl}/api/admin/performance/overview`, {
          total: 40,
          concurrency: 2,
          headers: authHeaders,
        }),
        c5: await benchmarkHttp(`${baseUrl}/api/admin/performance/overview`, {
          total: 60,
          concurrency: 5,
          headers: authHeaders,
        }),
        c10: await benchmarkHttp(`${baseUrl}/api/admin/performance/overview`, {
          total: 80,
          concurrency: 10,
          headers: authHeaders,
        }),
        c20: await benchmarkHttp(`${baseUrl}/api/admin/performance/overview`, {
          total: 100,
          concurrency: 20,
          headers: authHeaders,
        }),
      };

      // Scenario 3: Sustained moderate mixed load (200 reqs @ c=10)
      const endpoints = [
        '/api/health',
        '/api/ready',
        '/api/ops/health/summary',
        '/api/admin/reliability/overview',
        '/api/admin/performance/overview',
        '/api/audit/events',
      ];
      const s3Latencies: number[] = [];
      let s3Ok = 0;
      let s3Err = 0;
      const s3Start = performance.now();
      await runConcurrent(200, 10, async (idx) => {
        const ep = endpoints[idx % endpoints.length];
        const t0 = performance.now();
        const r = await fetch(`${baseUrl}${ep}`, { headers: authHeaders });
        await r.text();
        s3Latencies.push(performance.now() - t0);
        if (r.ok) s3Ok += 1;
        else s3Err += 1;
      });
      const s3Dur = round2(performance.now() - s3Start);
      const scenario3 = {
        totalRequests: 200,
        concurrency: 10,
        succeeded: s3Ok,
        failed: s3Err,
        durationMs: s3Dur,
        rps: round2((200 / Math.max(1, s3Dur)) * 1000),
        latency: computeLatencyPercentiles(s3Latencies),
      };

      // Scenario 4: Bounded burst (60 simultaneous requests)
      const scenario4 = await benchmarkHttp(`${baseUrl}/api/ops/health/summary`, {
        total: 60,
        concurrency: 60,
        headers: authHeaders,
      });

      // Scenario 5: Concurrent admin dashboard polling (12 clients x 3 endpoints)
      const s5Start = performance.now();
      const s5Lat: number[] = [];
      await runConcurrent(36, 12, async (idx) => {
        const ep =
          idx % 3 === 0
            ? '/api/ops/health/summary'
            : idx % 3 === 1
              ? '/api/admin/reliability/overview'
              : '/api/admin/performance/overview';
        const t0 = performance.now();
        const r = await fetch(`${baseUrl}${ep}`, { headers: authHeaders });
        await r.text();
        s5Lat.push(performance.now() - t0);
      });
      const scenario5 = {
        clients: 12,
        totalRequests: 36,
        durationMs: round2(performance.now() - s5Start),
        latency: computeLatencyPercentiles(s5Lat),
      };

      // Scenario 6: Concurrent assessment concurrency limit enforcement (maxConcurrent = 2)
      let releaseSlots!: () => void;
      const slotGate = new Promise<void>((r) => {
        releaseSlots = r;
      });
      const p1 = rt.assessmentManager.execute({
        targetUrl: 'https://sandbox.sovaeye.local/a1',
        profile: 'passive',
        actorId: 'bench.admin',
        correlationId: 's6_1',
        runner: async () => {
          await slotGate;
          return { risk_score: 10, findings: [] };
        },
      });
      const p2 = rt.assessmentManager.execute({
        targetUrl: 'https://sandbox.sovaeye.local/a2',
        profile: 'passive',
        actorId: 'bench.admin',
        correlationId: 's6_2',
        runner: async () => {
          await slotGate;
          return { risk_score: 12, findings: [] };
        },
      });
      await new Promise((r) => setTimeout(r, 15));
      let rejectedOverLimit = false;
      let rejectedStatusCode = 0;
      try {
        await rt.assessmentManager.execute({
          targetUrl: 'https://sandbox.sovaeye.local/a3',
          profile: 'passive',
          actorId: 'bench.admin',
          correlationId: 's6_3',
          runner: async () => ({ risk_score: 0, findings: [] }),
        });
      } catch (err) {
        rejectedOverLimit = true;
        rejectedStatusCode =
          typeof err === 'object' && err !== null && 'statusCode' in err
            ? Number((err as { statusCode?: number }).statusCode ?? 0)
            : 0;
      }
      releaseSlots();
      await Promise.all([p1, p2]);
      const scenario6 = {
        maxConcurrent: rt.assessmentManager.getMaxConcurrent(),
        acceptedWithinLimit: 2,
        rejectedOverLimitGracefully: rejectedOverLimit,
        rejectedStatusCode,
        activeAfterCompletion: rt.assessmentManager.getActiveCount(),
      };

      // Scenario 7: Webhook queue growth & throughput (enqueue 100 synthetic deliveries + inspect queue & DB writes)
      const s7Start = performance.now();
      const conn = rt.db.getConnection();
      const nowIso = new Date().toISOString();
      const insDlv = conn.prepare(`
        INSERT INTO webhook_deliveries (
          id, provider_type, destination_url, destination_host, destination_ref,
          event_id, event_type, severity, schema_version, payload_json,
          payload_sha256, payload_bytes, status, attempt_count, max_attempts,
          created_at, updated_at, next_retry_at
        ) VALUES (?, 'generic_webhook', 'https://sink.local/hook', 'sink.local', 'bench-sink',
          ?, 'finding.detected', 'high', '1.0', '{"bench":true}',
          'deadbeef', 14, 'queued', 0, 5, ?, ?, ?)
      `);
      rt.db.runInTransaction(() => {
        for (let i = 0; i < 100; i += 1) {
          insDlv.run(`dlv_s7_${i}`, `evt_s7_${i}`, nowIso, nowIso, nowIso);
        }
      });
      const s7EnqueueMs = round2(performance.now() - s7Start);
      const perfDuringQueue = rt.performanceService.getOverview();
      const queueWarningTriggered = perfDuringQueue.capacityWarnings.some(
        (w) => w.id === 'webhook_queue_warn' || w.id === 'webhook_queue_critical'
      );
      // Mark queued items delivered to simulate clean worker drain
      const s7DrainStart = performance.now();
      rt.db.runInTransaction(() => {
        conn
          .prepare(
            `UPDATE webhook_deliveries SET status = 'delivered', completed_at = ?, updated_at = ? WHERE id LIKE 'dlv_s7_%'`
          )
          .run(nowIso, nowIso);
      });
      const s7DrainMs = round2(performance.now() - s7DrainStart);
      const scenario7 = {
        enqueuedCount: 100,
        enqueueDurationMs: s7EnqueueMs,
        enqueueRatePerSec: round2((100 / Math.max(1, s7EnqueueMs)) * 1000),
        backpressureWarningTriggeredAt100: queueWarningTriggered,
        batchDrainUpdateMs: s7DrainMs,
      };

      // Scenario 8: Database read/write contention under WAL mode
      const s8Start = performance.now();
      const s8WriteLat: number[] = [];
      let s8WriteErrors = 0;
      const [readBench] = await Promise.all([
        benchmarkHttp(`${baseUrl}/api/audit/events`, {
          total: 50,
          concurrency: 8,
          headers: authHeaders,
        }),
        (async () => {
          for (let i = 0; i < 100; i += 1) {
            const t0 = performance.now();
            try {
              rt.auditLog.record({
                actorId: 'bench.writer',
                action: 'bench.contention_write',
                targetResource: `contention:${i}`,
                outcome: 'success',
              });
            } catch {
              s8WriteErrors += 1;
            }
            s8WriteLat.push(performance.now() - t0);
            if (i % 10 === 0) {
              await new Promise((r) => setImmediate(r));
            }
          }
        })(),
      ]);
      const dbStatsAfterContention = rt.db.getReliabilityMonitor().getCounters();
      const scenario8 = {
        concurrentWrites: 100,
        writeErrors: s8WriteErrors,
        writeLatency: computeLatencyPercentiles(s8WriteLat),
        concurrentReads: readBench,
        busyEventsCount: dbStatsAfterContention.busyEventsCount,
        busyRetriesExhausted: dbStatsAfterContention.busyRetriesExhausted,
        totalDurationMs: round2(performance.now() - s8Start),
      };

      // Scenario 9: Backup creation & verification during normal API activity
      const s9Start = performance.now();
      let backupDurMs = 0;
      let verifyDurMs = 0;
      let backupValid = false;
      let backupSizeBytes = 0;
      const [s9ApiTraffic] = await Promise.all([
        benchmarkHttp(`${baseUrl}/api/ops/health/summary`, {
          total: 30,
          concurrency: 4,
          headers: authHeaders,
        }),
        (async () => {
          const b0 = performance.now();
          const { manifest, backupPath } = await createDatabaseBackup(
            rt.db,
            ws.backupDir,
            'bench_under_load',
            { vault: rt.secretVault }
          );
          backupDurMs = round2(performance.now() - b0);
          backupSizeBytes = manifest.sizeBytes;
          rt.performanceCollector.recordWorkloadExecution('backup', backupDurMs, 'success');

          const v0 = performance.now();
          const ver = await verifyDatabaseBackup(backupPath);
          verifyDurMs = round2(performance.now() - v0);
          backupValid = ver.valid;
        })(),
      ]);
      const scenario9 = {
        backupDurationMs: backupDurMs,
        verifyDurationMs: verifyDurMs,
        backupValid,
        backupSizeBytes,
        concurrentApiDuringBackup: s9ApiTraffic,
        totalScenarioMs: round2(performance.now() - s9Start),
      };

      // Scenario 10: Memory & CPU pressure observation + Event-Loop lag
      await new Promise((r) => setTimeout(r, 60)); // allow event-loop histogram ticks
      const memPeak = process.memoryUsage();
      const perfSnapshot = rt.performanceService.getOverview();
      const scenario10 = {
        rssBeforeMb: round2(memBefore.rss / (1024 * 1024)),
        rssAfterLoadMb: round2(memPeak.rss / (1024 * 1024)),
        rssDeltaMb: round2((memPeak.rss - memBefore.rss) / (1024 * 1024)),
        heapUsedAfterLoadMb: round2(memPeak.heapUsed / (1024 * 1024)),
        eventLoop: perfSnapshot.eventLoop,
        workersCount: perfSnapshot.workers.length,
      };

      // Scenario 11: Graceful degradation under artificial overload (circuit breaker open + concurrency cap)
      for (let i = 0; i < 5; i += 1) {
        rt.circuitBreakers.recordFailure('slack_webhooks', {
          category: 'server_error_5xx',
          httpStatus: 503,
          errorMessage: 'Simulated overload 503',
        });
      }
      const cbSnap = rt.circuitBreakers.getSnapshot('slack_webhooks');
      const scenario11 = {
        circuitBreakerState: cbSnap.state,
        degradedWithoutCrash: cbSnap.state === 'open',
        coreApiStillHealthy: (await fetch(`${baseUrl}/api/health`)).status === 200,
      };
      rt.circuitBreakers.reset('slack_webhooks');

      // Scenario 12: Recovery after load reduction
      const scenario12 = await benchmarkHttp(`${baseUrl}/api/admin/performance/overview`, {
        total: 20,
        concurrency: 1,
        headers: authHeaders,
      });

      report.loadScenarios = {
        scenario1_baseline: scenario1,
        scenario2_rampUp: scenario2,
        scenario3_sustainedModerate: scenario3,
        scenario4_boundedBurst: scenario4,
        scenario5_concurrentDashboard: scenario5,
        scenario6_concurrentAssessments: scenario6,
        scenario7_webhookQueueGrowth: scenario7,
        scenario8_dbReadWriteContention: scenario8,
        scenario9_backupDuringActivity: scenario9,
        scenario10_memoryCpuEventLoop: scenario10,
        scenario11_gracefulDegradation: scenario11,
        scenario12_postLoadRecovery: scenario12,
      };
      report.managedWorkers = perfSnapshot.workers;
    } finally {
      server.close();
      await rt.shutdown('bench_http_done');
      cleanupDir(ws.rootDir);
    }
  }

  // =========================================================================
  // 3. All 19 Web & API Scanners + 60 Enterprise Modules + 11 Adapters (Synthetic)
  // =========================================================================
  {
    const allPlugins = defaultScannerRegistry.listModules();
    const implementedScanners = allPlugins.filter(
      (p) => p.executable && p.implementationStatus === 'implemented'
    );

    const syntheticHtml = `<!doctype html><html><head><title>Synthetic Target</title></head><body><h1>Synthetic App</h1><form action="/upload" method="post" enctype="multipart/form-data"><input type="file" name="doc"></form><script>const api="/api/v1/users";</script></body></html>`;
    const syntheticResponse = {
      url: 'https://synthetic.sovaeye.local/',
      statusCode: 200,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'server': 'synthetic-bench/1.0',
        'set-cookie': 'session=abc123; Path=/',
      },
      setCookieHeaders: ['session=abc123; Path=/'],
      body: syntheticHtml,
      contentType: 'text/html; charset=utf-8',
      fetchedAt: new Date().toISOString(),
    };

    const plan = prepareAssessmentPlan(defaultScannerRegistry, {
      targetUrl: 'https://synthetic.sovaeye.local/',
      profile: 'standard',
      authorizationConfirmed: true,
    });

    const memBeforeScanners = process.memoryUsage().rss;
    const scanStart = performance.now();
    const scanReport = await executeAssessmentPlan({
      registry: defaultScannerRegistry,
      plan,
      validatePublicTarget: async () => new URL('https://synthetic.sovaeye.local/'),
      fetchValidatedResponse: async (target) => ({
        ...syntheticResponse,
        url: target.url,
      }),
    });
    const scanDurationMs = round2(performance.now() - scanStart);
    const memAfterScanners = process.memoryUsage().rss;

    const htmlExportStart = performance.now();
    const htmlOutput = renderReportHtml(scanReport);
    const htmlExportMs = round2(performance.now() - htmlExportStart);

    // Cancellation safety check
    const abortCtrl = new AbortController();
    abortCtrl.abort();
    let cancelHandledCleanly = false;
    try {
      await executeAssessmentPlan({
        registry: defaultScannerRegistry,
        plan,
        signal: abortCtrl.signal,
        validatePublicTarget: async () => new URL('https://synthetic.sovaeye.local/'),
        fetchValidatedResponse: async (target) => ({
          ...syntheticResponse,
          url: target.url,
        }),
      });
    } catch {
      cancelHandledCleanly = true;
    }

    // 60 Enterprise Assessment Modules & 11 Infrastructure Adapters catalog verification
    const enterpriseModules = defaultAssessmentModuleRegistry.listModules();
    const infraRegistry = createDefaultInfrastructureRegistry();
    const adapters = infraRegistry.listAdapters();

    report.scannersAndCatalog = {
      implementedWebApiScannersCount: implementedScanners.length,
      executedModulesCount: scanReport.scan_statistics?.scanners_executed?.length ?? 0,
      syntheticFullScanDurationMs: scanDurationMs,
      findingsProduced: scanReport.findings.length,
      htmlReportExportMs: htmlExportMs,
      htmlReportSizeBytes: Buffer.byteLength(htmlOutput, 'utf8'),
      rssDeltaMb: round2((memAfterScanners - memBeforeScanners) / (1024 * 1024)),
      cancellationHandledCleanly: cancelHandledCleanly,
      enterpriseAssessmentModulesCount: enterpriseModules.length,
      infrastructureAdaptersCount: adapters.length,
      realExternalVendorVerifiedCount: 0,
    };
  }

  console.log(JSON.stringify(report, null, 2));
}

runAllBenchmarks().catch((err) => {
  console.error('Stage 9I benchmark runner failed:', err);
  process.exit(1);
});
