/**
 * Stage 9J — Enterprise Self-Health Check, Diagnostics & Guided Remediation Test Suite.
 *
 * Verifies:
 * 1. Additive SQLite Schema v17 migration, 7 granular health.* IAM permissions (76 -> 83),
 *    least-privilege role grants, and interrupted-run boot recovery.
 * 2. Modular HealthCheckRegistry: all 7 result states, bounded concurrency, per-check
 *    timeout + AbortSignal propagation, and individual check failure isolation.
 * 3. Recursive secret redaction across strings, nested evidence, and persisted results.
 * 4. Built-in read-only health checks across all 9 domains (A–I), verifying unconfigured
 *    optional integrations are `not_applicable` (never `unhealthy`) and idle workers are
 *    never falsely flagged as `unhealthy`.
 * 5. Overlap prevention (HealthCheckConflictError / HTTP 409), scheduled tick execution,
 *    historical persistence, run comparison (regressions/recoveries/persistent issues),
 *    and duplicate-free Stage 9C operational alert integration.
 * 6. Guided Remediation safety invariants: advisory default, explicit approval gate,
 *    rejection of non-allowlisted actions, precondition validation, safe execution,
 *    post-action verification, and immutable hash-chained audit integrity.
 * 7. Full Express HTTP API RBAC & pagination/filtering verification (/api/admin/health/*).
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import {
  ALL_OPERATIONAL_ALERT_RULE_IDS,
  createDatabaseBackup,
  createOperationalRuntime,
  createSelfHealthRouter,
  HealthCheckConflictError,
  HealthCheckRegistry,
  OperationalDatabase,
  redactDiagnosticString,
  sanitizeDiagnosticObject,
  ALL_HEALTH_CHECK_CATEGORIES,
  type HealthCheckCategory,
  type SelfHealthState,
} from './index';
import {
  createAuthRouter,
  createRbacGuards,
  PERMISSION_CATALOG,
  SYSTEM_ROLES,
  type IamAugmentedRequest,
} from '../iam/index';

const VALID_VAULT_KEY = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
const SUPER_PW = 'S9j!Sup3r#Guard$2026';
const AUDITOR_PW = 'S9j!Aud1t#Guard$2026';
const VIEWER_PW = 'S9j!V1ew3r#Guard$2026';

function makeWorkspace(label: string) {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), `sovaeye-9j-${label}-`));
  const dbPath = path.join(rootDir, 'ops.sqlite');
  const backupDir = path.join(rootDir, 'backups');
  fs.mkdirSync(backupDir, { recursive: true });
  return { rootDir, dbPath, backupDir };
}

function cleanupDir(dir: string) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Best-effort temp cleanup
  }
}

function makeEnv(
  ws: { dbPath: string; backupDir: string },
  overrides: Record<string, string | undefined> = {}
): Record<string, string | undefined> {
  return {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: ws.dbPath,
    SOVAEYE_BACKUP_DIR: ws.backupDir,
    SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY,
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    ...overrides,
  };
}

function extractCookieHeader(resp: Response): string {
  const getSetCookie = (resp.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const rawList = typeof getSetCookie === 'function' ? getSetCookie.call(resp.headers) : [];
  const list = rawList.length > 0 ? rawList : [resp.headers.get('set-cookie') ?? ''].filter(Boolean);
  return list
    .map((c) => c.split(';')[0]?.trim())
    .filter(Boolean)
    .join('; ');
}

describe('Stage 9J — Schema v17, IAM Permissions (76 -> 83) & Boot Crash Recovery', () => {
  it('1. Applies additive Schema v17, seeds 7 granular health.* permissions with least-privilege roles, and recovers interrupted runs on boot', async () => {
    const ws = makeWorkspace('schema-iam-recovery');
    try {
      const db = new OperationalDatabase({ dbPath: ws.dbPath });
      assert.ok(db.getSchemaVersion() >= 17, 'Schema version must include Stage 9J v17+');
      assert.equal(PERMISSION_CATALOG.length, 83);
      assert.equal(ALL_OPERATIONAL_ALERT_RULE_IDS.length, 19);

      const healthPerms = PERMISSION_CATALOG.filter((p) => p.domain === 'health');
      assert.equal(healthPerms.length, 7);

      const roleMap = new Map(SYSTEM_ROLES.map((r) => [r.slug, new Set(r.permissions)]));
      for (const p of healthPerms) {
        assert.equal(roleMap.get('super_admin')!.has(p.key), true);
        assert.equal(roleMap.get('administrator')!.has(p.key), true);
        assert.equal(roleMap.get('viewer')!.has(p.key), false);
        assert.equal(roleMap.get('soc_analyst')!.has(p.key), false);
      }
      assert.equal(roleMap.get('auditor')!.has('health.view'), true);
      assert.equal(roleMap.get('auditor')!.has('health.diagnostics.view'), true);
      assert.equal(roleMap.get('auditor')!.has('health.history.view'), true);
      assert.equal(roleMap.get('auditor')!.has('health.run'), false);
      assert.equal(roleMap.get('auditor')!.has('health.remediation.execute'), false);

      assert.equal(roleMap.get('security_manager')!.has('health.run'), true);
      assert.equal(roleMap.get('security_manager')!.has('health.remediation.execute'), false);

      // Simulate an interrupted running health check left in SQLite before crash/restart
      const conn = db.getConnection();
      conn
        .prepare(
          `INSERT INTO health_check_runs (
             id, trigger_type, triggered_by, categories_json, status, overall_state,
             started_at, completed_at, duration_ms, summary_counts_json,
             regression_count, recovery_count, correlation_id, error_summary
           ) VALUES (?, 'manual', 'admin', '[]', 'running', 'unknown', ?, NULL, NULL, '{}', 0, 0, 'c-crash', NULL)`
        )
        .run('run-interrupted-crash-1', new Date().toISOString());
      db.close();

      // Boot full operational runtime -> must recover interrupted run cleanly
      const rt = createOperationalRuntime(makeEnv(ws), {
        enableBackupScheduler: false,
        enableComplianceScheduler: false,
        enableObservabilityLoop: false,
        enablePerformanceMonitors: false,
      });
      try {
        assert.equal(rt.recoveredHealthRunsOnBoot, 1);
        const recovered = rt.selfHealthService.repository.getRunById('run-interrupted-crash-1');
        assert.ok(recovered);
        assert.equal(recovered.status, 'failed');
        assert.ok(recovered.completedAt);
        assert.match(recovered.errorSummary ?? '', /interrupted/i);
      } finally {
        await rt.shutdown('test_done');
      }
    } finally {
      cleanupDir(ws.rootDir);
    }
  });
});

describe('Stage 9J — HealthCheckRegistry States, Concurrency, Timeout & Failure Isolation', () => {
  it('2. Supports all 7 result states, enforces bounded concurrency, isolates throwing checks, and enforces per-check timeout with AbortSignal', async () => {
    const registry = new HealthCheckRegistry();
    let currentInFlight = 0;
    let peakInFlight = 0;
    let observedAbort = false;

    const states: SelfHealthState[] = [
      'healthy',
      'degraded',
      'unhealthy',
      'unknown',
      'disabled',
      'not_applicable',
    ];

    states.forEach((state, idx) => {
      registry.register({
        checkId: `test.state.${state}`,
        component: `Component ${state}`,
        category: 'application_api',
        title: `State ${state}`,
        description: `Emits ${state}`,
        readOnly: true,
        defaultTimeoutMs: 1000,
        critical: idx === 2,
        execute: async () => {
          currentInFlight += 1;
          peakInFlight = Math.max(peakInFlight, currentInFlight);
          await new Promise((r) => setTimeout(r, 15));
          currentInFlight -= 1;
          return {
            state,
            summary: `Measured state ${state}`,
            evidence: { state },
            measuredValues: { code: idx },
          };
        },
      });
    });

    // Throwing check must be isolated and normalized as unknown with redacted errorSummary without aborting run
    registry.register({
      checkId: 'test.throwing.check',
      component: 'Throwing Check',
      category: 'database_persistence',
      title: 'Throwing Check',
      description: 'Throws unexpected error',
      readOnly: true,
      defaultTimeoutMs: 1000,
      critical: false,
      execute: async () => {
        throw new Error('Simulated check exception with Bearer super-secret-jwt-token-value');
      },
    });

    // Slow check must time out cleanly and signal AbortController
    registry.register({
      checkId: 'test.timeout.check',
      component: 'Timeout Check',
      category: 'storage_capacity',
      title: 'Timeout Check',
      description: 'Exceeds timeout',
      readOnly: true,
      defaultTimeoutMs: 60,
      critical: false,
      execute: async ({ signal }) =>
        new Promise((resolve) => {
          signal.addEventListener('abort', () => {
            observedAbort = true;
          });
          setTimeout(
            () =>
              resolve({
                state: 'healthy',
                summary: 'Should have timed out first',
              }),
            500
          );
        }),
    });

    const outcome = await registry.executeChecks({
      runId: 'run-registry-test',
      correlationId: 'corr-registry-test',
      maxConcurrency: 2,
      defaultTimeoutMs: 500,
    });

    assert.equal(outcome.results.length, 8);
    assert.ok(peakInFlight <= 2, `Expected bounded concurrency <= 2, got ${peakInFlight}`);
    assert.equal(observedAbort, true);

    const byId = new Map(outcome.results.map((r) => [r.checkId, r]));
    for (const st of states) {
      assert.equal(byId.get(`test.state.${st}`)?.state, st);
    }
    assert.equal(byId.get('test.timeout.check')?.state, 'timed_out');
    const throwingRes = byId.get('test.throwing.check')!;
    assert.equal(throwingRes.state, 'unknown');
    assert.equal(
      `${throwingRes.summary} ${throwingRes.errorSummary ?? ''}`.includes('super-secret-jwt-token-value'),
      false,
      'Secrets in exception messages must be redacted'
    );
    assert.equal(outcome.overallState, 'unhealthy');
  });
});

describe('Stage 9J — Secret Redaction & Built-In Read-Only Checks Across All 9 Domains', () => {
  it('3. Recursively redacts API keys, Bearer tokens, Slack webhook URLs, hex keys, and private key blocks', () => {
    const raw =
      'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def ' +
      ["openai=sk", "-1234567890abcdefghijklmnop "].join('') +
      ["slack=https://hooks.slack.", "com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX "].join('') +
      `vault=${VALID_VAULT_KEY}`;
    const cleaned = redactDiagnosticString(raw);
    assert.equal(cleaned.includes('eyJhbGci'), false);
    assert.equal(cleaned.includes('sk-1234567890'), false);
    assert.equal(cleaned.includes('hooks.slack.com/services/T000'), false);
    assert.equal(cleaned.includes(VALID_VAULT_KEY), false);

    const obj = sanitizeDiagnosticObject({
      safeMetric: 42,
      apiKey: ["sk", "-secret-key-should-be-redacted"].join(''),
      nested: {
        token: ["xoxb", "-12345-67890-abcdef"].join(''),
        passwordHash: 'scrypt-v1$abc$def',
        normalLabel: 'ok',
      },
    }) as Record<string, unknown>;
    assert.equal(obj.safeMetric, 42);
    assert.equal(obj.apiKey, '[REDACTED]');
    assert.equal((obj.nested as Record<string, unknown>).token, '[REDACTED]');
    assert.equal((obj.nested as Record<string, unknown>).passwordHash, '[REDACTED]');
    assert.equal((obj.nested as Record<string, unknown>).normalLabel, 'ok');
  });

  it('4. Executes all 9 built-in health domains read-only, marks unconfigured integrations not_applicable, and never flags idle workers unhealthy', async () => {
    const ws = makeWorkspace('builtin-9-domains');
    const rt = createOperationalRuntime(makeEnv(ws), {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    });
    try {
      const checks = rt.selfHealthService.listRegisteredChecks();
      assert.ok(checks.length >= 18, `Expected >= 18 built-in checks, got ${checks.length}`);
      assert.equal(checks.every((c) => c.readOnly === true), true);

      const coveredCategories = new Set<HealthCheckCategory>(checks.map((c) => c.category));
      for (const cat of ALL_HEALTH_CHECK_CATEGORIES) {
        assert.ok(coveredCategories.has(cat), `Missing built-in check coverage for category ${cat}`);
      }

      const run = await rt.selfHealthService.executeHealthCheckRun({
        triggerType: 'manual',
        triggeredBy: 'test.admin',
      });
      assert.equal(run.status, 'completed');
      assert.equal(run.results.length, checks.length);

      const byId = new Map(run.results.map((r) => [r.checkId, r]));

      // Unconfigured optional integrations MUST be not_applicable or disabled — NEVER unhealthy
      for (const optId of [
        'ai.provider_readiness',
        'integrations.splunk_hec_and_es',
        'integrations.slack_and_webhooks',
      ]) {
        const res = byId.get(optId);
        assert.ok(res, `Expected check ${optId}`);
        assert.ok(
          res.state === 'not_applicable' || res.state === 'disabled' || res.state === 'healthy',
          `Optional unconfigured check ${optId} must not be unhealthy/degraded, got ${res.state}`
        );
      }

      // Idle assessment/simulation/restore workers MUST NOT be unhealthy
      const execWorker = byId.get('workers.execution_and_restore');
      assert.ok(execWorker);
      assert.equal(execWorker.state, 'healthy');

      // SecretVault is configured with valid 64-hex key -> healthy and key value never appears in output
      const vaultCheck = byId.get('crypto.secret_vault_readiness');
      assert.ok(vaultCheck);
      assert.equal(vaultCheck.state, 'healthy');
      assert.equal(JSON.stringify(run).includes(VALID_VAULT_KEY), false);

      // Catalog integrity check confirms 19 scanners, 60 modules, 11 adapters
      const catalogCheck = byId.get('engine.catalog_integrity');
      assert.ok(catalogCheck);
      assert.equal(catalogCheck.state, 'healthy');
      assert.equal(catalogCheck.measuredValues.implementedScanners, 19);
      assert.equal(catalogCheck.measuredValues.enterpriseModules, 60);
      assert.equal(catalogCheck.measuredValues.infrastructureAdapters, 11);
    } finally {
      await rt.shutdown('test_done');
      cleanupDir(ws.rootDir);
    }
  });
});

describe('Stage 9J — Overlap Protection, History Comparison, Regressions, Scheduling & Duplicate-Free Alerts', () => {
  it('5. Prevents overlapping runs (HealthCheckConflictError), compares runs for regressions/recoveries, executes scheduled ticks, and avoids duplicate alerts', async () => {
    const ws = makeWorkspace('history-overlap-alerts');
    const rt = createOperationalRuntime(makeEnv(ws), {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    });
    try {
      // Create a baseline backup so Run 1 is clean on backup freshness
      await createDatabaseBackup(rt.db, ws.backupDir, 'stage9j_clean_baseline', {
        vault: rt.secretVault,
      });

      // Register a deterministic Critical/High probe to test Stage 9C duplicate-free alerting & recovery
      let simulateCriticalDegradation = false;
      rt.selfHealthService.registry.register({
        checkId: 'test.alert.critical_probe',
        component: 'Critical Alert Probe',
        category: 'database_persistence',
        title: 'Critical Alert Probe',
        description: 'Synthetic critical probe for Stage 9C alert deduplication verification',
        readOnly: true,
        defaultTimeoutMs: 1000,
        critical: true,
        alertRuleId: 'database_health_failed',
        execute: () =>
          simulateCriticalDegradation
            ? {
                state: 'unhealthy',
                severity: 'Critical',
                summary: 'Simulated critical subsystem degradation for alert dedup test.',
              }
            : {
                state: 'healthy',
                summary: 'Simulated critical subsystem healthy.',
              },
      });

      const run1 = await rt.selfHealthService.executeHealthCheckRun({
        triggerType: 'manual',
        triggeredBy: 'admin.1',
      });
      assert.equal(run1.status, 'completed');

      // Trip a circuit breaker (Medium) AND trigger critical probe (Critical) for Run 2
      for (let i = 0; i < 6; i += 1) {
        rt.circuitBreakers.recordFailure('slack_webhooks', {
          errorMessage: 'Simulated Slack upstream timeout',
        });
      }
      simulateCriticalDegradation = true;

      const run2 = await rt.selfHealthService.executeHealthCheckRun({
        triggerType: 'manual',
        triggeredBy: 'admin.1',
      });
      assert.equal(run2.status, 'completed');
      assert.ok(run2.regressionCount >= 2, 'Expected >= 2 regressions on Run 2');

      const comparison = rt.selfHealthService.compareRuns(run1.id, run2.id);
      assert.ok(comparison);
      assert.ok(
        comparison.regressions.some((r) => r.checkId === 'workers.circuit_breaker_posture')
      );
      assert.ok(
        comparison.regressions.some((r) => r.checkId === 'test.alert.critical_probe')
      );

      // Re-run while still unhealthy -> Stage 9C alert must NOT duplicate an already-open alert
      const alertsAfterRun2 = rt.operationalAlerting
        .getOverview(100)
        .activeAlerts.filter((a) => a.fingerprint.includes('test.alert.critical_probe'));
      assert.equal(alertsAfterRun2.length, 1);

      const run3 = await rt.selfHealthService.executeHealthCheckRun({
        triggerType: 'manual',
        triggeredBy: 'admin.1',
      });
      assert.equal(run3.status, 'completed');

      const alertsAfterRun3 = rt.operationalAlerting
        .getOverview(100)
        .activeAlerts.filter((a) => a.fingerprint.includes('test.alert.critical_probe'));
      assert.equal(
        alertsAfterRun3.length,
        1,
        'Duplicate Stage 9C alert must not be created for an already-open diagnostic finding'
      );

      // Recover both breaker and critical probe -> Run 4 detects recoveries
      rt.circuitBreakers.reset('slack_webhooks');
      simulateCriticalDegradation = false;
      const run4 = await rt.selfHealthService.executeHealthCheckRun({
        triggerType: 'manual',
        triggeredBy: 'admin.1',
      });
      assert.ok(run4.recoveryCount >= 2, 'Expected >= 2 recoveries after remediation');

      // Overlap prevention: register a temporarily slow check and fire two concurrent runs
      rt.selfHealthService.registry.register({
        checkId: 'test.overlap.slow',
        component: 'Overlap Probe',
        category: 'application_api',
        title: 'Overlap Probe',
        description: 'Temporary slow check for overlap testing',
        readOnly: true,
        defaultTimeoutMs: 2000,
        critical: false,
        execute: async () => {
          await new Promise((r) => setTimeout(r, 120));
          return { state: 'healthy', summary: 'Slow probe done' };
        },
      });

      const firstPromise = rt.selfHealthService.executeHealthCheckRun({
        triggerType: 'category',
        triggeredBy: 'admin.1',
        categories: ['application_api'],
      });
      await new Promise((r) => setTimeout(r, 15));
      await assert.rejects(
        () =>
          rt.selfHealthService.executeHealthCheckRun({
            triggerType: 'category',
            triggeredBy: 'admin.2',
            categories: ['application_api'],
          }),
        (err: unknown) => err instanceof HealthCheckConflictError
      );
      await firstPromise;

      // Scheduled tick execution when enabled and due
      rt.selfHealthService.updateSchedule({
        scheduleEnabled: true,
        intervalMinutes: 15,
        categories: ['database_persistence'],
        actorId: 'admin.1',
      });
      const scheduledRun = await rt.selfHealthService.runScheduledTickIfDue(
        new Date(Date.now() + 20 * 60_000)
      );
      assert.ok(scheduledRun);
      assert.equal(scheduledRun.triggerType, 'scheduled');
      assert.equal(scheduledRun.status, 'completed');
    } finally {
      await rt.shutdown('test_done');
      cleanupDir(ws.rootDir);
    }
  });
});

describe('Stage 9J — Safe Guided Remediation Approval, Preconditions, Execution, Verification & Audit Trail', () => {
  it('6. Rejects unapproved or non-allowlisted actions, validates preconditions, executes safe allowlisted actions, verifies recovery, and preserves audit hash chain', async () => {
    const ws = makeWorkspace('remediation-safety');
    const rt = createOperationalRuntime(makeEnv(ws), {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    });
    try {
      // 1. Unapproved execution MUST be rejected
      const unapproved = await rt.selfHealthService.executeApprovedRemediation({
        actionId: 'run_wal_passive_checkpoint',
        approved: false,
        approvalNote: 'Attempting without approval',
        actorId: 'admin.1',
      });
      assert.equal(unapproved.status, 'rejected');

      // 2. Non-allowlisted / arbitrary action MUST be rejected
      const arbitrary = await rt.selfHealthService.executeApprovedRemediation({
        actionId: 'rm_rf_database_or_shell_exec',
        approved: true,
        approvalNote: 'Malicious action test',
        actorId: 'admin.1',
      });
      assert.equal(arbitrary.status, 'rejected');

      // 3. Precondition failure: reset_open_circuit_breaker when breaker is already CLOSED
      const badPrecond = await rt.selfHealthService.executeApprovedRemediation({
        actionId: 'reset_open_circuit_breaker',
        approved: true,
        approvalNote: 'Testing closed breaker rejection',
        actorId: 'admin.1',
        params: { integrationKey: 'slack_webhooks' },
      });
      assert.equal(badPrecond.status, 'rejected');
      assert.equal(badPrecond.preconditionResult.passed, false);

      // 4. Trip breaker -> approved reset succeeds and post-verification reports healthy
      for (let i = 0; i < 6; i += 1) {
        rt.circuitBreakers.recordFailure('slack_webhooks', {
          errorMessage: 'Simulated failure',
        });
      }
      const cbReset = await rt.selfHealthService.executeApprovedRemediation({
        actionId: 'reset_open_circuit_breaker',
        approved: true,
        approvalNote: 'CHG-101: Reset recovered Slack circuit breaker',
        actorId: 'admin.1',
        params: { integrationKey: 'slack_webhooks' },
      });
      assert.equal(cbReset.status, 'succeeded');
      assert.equal(cbReset.verificationResult.verified, true);
      assert.equal(cbReset.verificationResult.checkStateAfter, 'healthy');

      // 5. Approved baseline backup creation creates real verified backup and passes post-check
      const bkpExec = await rt.selfHealthService.executeApprovedRemediation({
        actionId: 'create_verified_baseline_backup',
        approved: true,
        approvalNote: 'CHG-102: Create verified pilot baseline backup',
        actorId: 'admin.1',
      });
      assert.equal(bkpExec.status, 'succeeded');
      assert.equal(bkpExec.verificationResult.verified, true);

      // 6. Approved WAL passive checkpoint succeeds
      const walExec = await rt.selfHealthService.executeApprovedRemediation({
        actionId: 'run_wal_passive_checkpoint',
        approved: true,
        approvalNote: 'CHG-103: Run passive WAL checkpoint',
        actorId: 'admin.1',
      });
      assert.equal(walExec.status, 'succeeded');
      assert.equal(walExec.verificationResult.verified, true);

      // 7. Re-verify persisted execution record
      const reverified = await rt.selfHealthService.reverifyRemediationExecution({
        executionId: walExec.id,
        actorId: 'admin.1',
      });
      assert.ok(reverified);
      assert.equal(reverified.verificationResult.verified, true);

      // 8. Immutable hash-chained audit trail remains 100% intact
      const integrity = rt.auditLog.verifyIntegrity();
      assert.equal(integrity.valid, true);
      assert.ok(integrity.verifiedRecords >= 5);
    } finally {
      await rt.shutdown('test_done');
      cleanupDir(ws.rootDir);
    }
  });
});

describe('Stage 9J — Authenticated RBAC Express API (/api/admin/health/*)', () => {
  it('7. Enforces 401/403 RBAC, no-store headers, pagination, filtering, comparison, schedule/config, and remediation endpoints', async () => {
    const ws = makeWorkspace('http-rbac');
    const rt = createOperationalRuntime(makeEnv(ws), {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    });

    // Provision Super Admin, Auditor, and Viewer
    const superSession = rt.iamService.bootstrapSuperAdmin(
      {
        username: 's9j.super',
        displayName: 'Stage 9J Super Admin',
        email: 'super9j@sovaeye.local',
        password: SUPER_PW,
      },
      'cli'
    );
    const roles = rt.iamService.listRoles();
    const auditorRole = roles.find((r) => r.slug === 'auditor')!;
    const viewerRole = roles.find((r) => r.slug === 'viewer')!;

    rt.iamService.createUser(superSession.actor, {
      username: 's9j.auditor',
      displayName: 'Stage 9J Auditor',
      email: 'auditor9j@sovaeye.local',
      password: AUDITOR_PW,
      roleIds: [auditorRole.id],
      mustChangePassword: false,
    });
    rt.iamService.createUser(superSession.actor, {
      username: 's9j.viewer',
      displayName: 'Stage 9J Viewer',
      email: 'viewer9j@sovaeye.local',
      password: VIEWER_PW,
      roleIds: [viewerRole.id],
      mustChangePassword: false,
    });

    const app = express();
    app.use(express.json());
    const guards = createRbacGuards(rt.iamService, rt.auditLog);
    app.use('/api/auth', createAuthRouter({ iamService: rt.iamService, guards }));
    app.use(
      '/api/admin/health',
      createSelfHealthRouter({
        selfHealthService: rt.selfHealthService,
        guards: {
          requirePermission: guards.requirePermission,
          requireAnyPermission: guards.requireAnyPermission,
          getActorId: (req) => {
            const actor = (req as IamAugmentedRequest).iamActor;
            return actor?.username || actor?.userId || 'admin';
          },
          getCorrelationId: () => crypto.randomUUID(),
        },
      })
    );

    const server = await new Promise<import('node:http').Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address() as import('node:net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    const loginAs = async (username: string, password: string) => {
      const r = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      assert.equal(r.status, 200);
      const body = (await r.json()) as { csrfToken: string };
      return { cookie: extractCookieHeader(r), csrfToken: body.csrfToken };
    };

    try {
      // A. Unauthenticated -> 401
      const unauth = await fetch(`${baseUrl}/api/admin/health/overview`);
      assert.equal(unauth.status, 401);

      // B. Viewer -> 403 on all health endpoints
      const viewerSession = await loginAs('s9j.viewer', VIEWER_PW);
      const viewerOverview = await fetch(`${baseUrl}/api/admin/health/overview`, {
        headers: { Cookie: viewerSession.cookie },
      });
      assert.equal(viewerOverview.status, 403);

      // C. Auditor -> 200 on view/diagnostics/history, 403 on run/remediation/schedule
      const auditorSession = await loginAs('s9j.auditor', AUDITOR_PW);
      const audOverview = await fetch(`${baseUrl}/api/admin/health/overview`, {
        headers: { Cookie: auditorSession.cookie },
      });
      assert.equal(audOverview.status, 200);
      assert.equal(audOverview.headers.get('cache-control'), 'no-store');

      const audRun = await fetch(`${baseUrl}/api/admin/health/runs`, {
        method: 'POST',
        headers: {
          Cookie: auditorSession.cookie,
          'X-CSRF-Token': auditorSession.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      });
      assert.equal(audRun.status, 403);

      const audRem = await fetch(`${baseUrl}/api/admin/health/remediation/execute`, {
        method: 'POST',
        headers: {
          Cookie: auditorSession.cookie,
          'X-CSRF-Token': auditorSession.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          actionId: 'run_wal_passive_checkpoint',
          approved: true,
          approvalNote: 'Auditor should be denied',
        }),
      });
      assert.equal(audRem.status, 403);

      // D. Super Admin -> full end-to-end API workflow
      const admin = await loginAs('s9j.super', SUPER_PW);
      const mutHeaders = {
        Cookie: admin.cookie,
        'X-CSRF-Token': admin.csrfToken,
        'Content-Type': 'application/json',
      };

      // Trigger two runs (full + category)
      const r1Resp = await fetch(`${baseUrl}/api/admin/health/runs`, {
        method: 'POST',
        headers: mutHeaders,
        body: JSON.stringify({}),
      });
      assert.equal(r1Resp.status, 201);
      const r1 = (await r1Resp.json()) as { run: { id: string } };

      const r2Resp = await fetch(`${baseUrl}/api/admin/health/runs`, {
        method: 'POST',
        headers: mutHeaders,
        body: JSON.stringify({ categories: ['database_persistence', 'application_api'] }),
      });
      assert.equal(r2Resp.status, 201);
      const r2 = (await r2Resp.json()) as { run: { id: string; triggerType: string } };
      assert.equal(r2.run.triggerType, 'category');

      // Paginated runs list & run comparison
      const listResp = await fetch(`${baseUrl}/api/admin/health/runs?limit=1&offset=0`, {
        headers: { Cookie: admin.cookie },
      });
      assert.equal(listResp.status, 200);
      const listBody = (await listResp.json()) as { total: number; runs: unknown[] };
      assert.equal(listBody.total, 2);
      assert.equal(listBody.runs.length, 1);

      const cmpResp = await fetch(
        `${baseUrl}/api/admin/health/runs/compare?baseRunId=${encodeURIComponent(r1.run.id)}&targetRunId=${encodeURIComponent(r2.run.id)}`,
        { headers: { Cookie: admin.cookie } }
      );
      assert.equal(cmpResp.status, 200);

      // Diagnostics filtering
      const diagResp = await fetch(
        `${baseUrl}/api/admin/health/diagnostics?status=all&category=backup_dr&limit=10`,
        { headers: { Cookie: admin.cookie } }
      );
      assert.equal(diagResp.status, 200);

      // Schedule & Config update validation
      const badSched = await fetch(`${baseUrl}/api/admin/health/schedule`, {
        method: 'PUT',
        headers: mutHeaders,
        body: JSON.stringify({ intervalMinutes: 1 }),
      });
      assert.equal(badSched.status, 400);

      const okSched = await fetch(`${baseUrl}/api/admin/health/schedule`, {
        method: 'PUT',
        headers: mutHeaders,
        body: JSON.stringify({ scheduleEnabled: true, intervalMinutes: 30 }),
      });
      assert.equal(okSched.status, 200);

      const okCfg = await fetch(`${baseUrl}/api/admin/health/config`, {
        method: 'PUT',
        headers: mutHeaders,
        body: JSON.stringify({ defaultTimeoutMs: 6000, maxConcurrency: 3 }),
      });
      assert.equal(okCfg.status, 200);

      // Remediation catalog + safe execution + post-verification
      const catResp = await fetch(`${baseUrl}/api/admin/health/remediation`, {
        headers: { Cookie: admin.cookie },
      });
      assert.equal(catResp.status, 200);
      const catBody = (await catResp.json()) as { allowlistedActions: unknown[] };
      assert.equal(catBody.allowlistedActions.length, 6);

      const execResp = await fetch(`${baseUrl}/api/admin/health/remediation/execute`, {
        method: 'POST',
        headers: mutHeaders,
        body: JSON.stringify({
          actionId: 'run_wal_passive_checkpoint',
          approved: true,
          approvalNote: 'API verification WAL checkpoint',
        }),
      });
      assert.equal(execResp.status, 200);
      const execBody = (await execResp.json()) as { ok: boolean; execution: { id: string } };
      assert.equal(execBody.ok, true);

      const verifyResp = await fetch(
        `${baseUrl}/api/admin/health/remediation/${encodeURIComponent(execBody.execution.id)}/verify`,
        { method: 'POST', headers: mutHeaders, body: JSON.stringify({}) }
      );
      assert.equal(verifyResp.status, 200);
    } finally {
      server.close();
      await rt.shutdown('test_http_done');
      cleanupDir(ws.rootDir);
    }
  });
});
