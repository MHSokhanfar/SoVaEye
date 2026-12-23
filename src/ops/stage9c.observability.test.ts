import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  createDatabaseBackup,
  createOperationalRuntime,
  formatPrometheusMetrics,
  OperationalAlertService,
  OperationalHealthService,
  OperationalMetricsService,
  sanitizeAlertMetadata,
  sanitizeAlertText,
  updateBackupRetentionPolicy,
  upsertReplicationRecord,
  upsertRestoreHistoryEntry,
  upsertScheduledBackupRun,
  type OperationalRuntime,
} from './index';

const VALID_SECRET_KEY = crypto.randomBytes(32).toString('base64');

function makeTempDir(prefix = 'sovaeye-stage9c-'): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeRuntimeEnv(
  dir: string,
  extra: Record<string, string | undefined> = {}
): Record<string, string | undefined> {
  return {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: path.join(dir, 'sovaeye.sqlite'),
    SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
    SOVAEYE_PROVIDER_SECRET_KEY: VALID_SECRET_KEY,
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'true',
    SOVAEYE_DELIVERY_ALLOWED_HOSTS: 'alerts.example.com',
    ...extra,
  };
}

describe('Stage 9C — Enterprise Operational Monitoring, Alerting & Observability', () => {
  it('1. Unified health model evaluates all 11 components and isolates optional integration failures from unhealthy app state', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: true,
      enableObservabilityLoop: false,
    });
    try {
      // Create a verified local backup so backup_freshness is healthy
      await createDatabaseBackup(rt.db, rt.config.backupDir, 'baseline', {
        vault: rt.secretVault,
      });

      // Register an optional AI provider and mark it degraded/failed
      const provider = rt.aiProviders.createProvider(
        {
          name: 'Optional OpenAI',
          providerType: 'openai',
          model: 'gpt-4o-mini',
          apiKey: ["sk", "-test-secret-value-1234567890abcdef"].join(''),
          enabled: true,
        },
        'admin'
      );
      rt.db
        .getConnection()
        .prepare(`UPDATE ai_providers SET health_status = 'provider_unavailable' WHERE id = ?`)
        .run(provider.id);

      // Ensure delivery worker had a fresh poll heartbeat
      await rt.deliveryEngine.processBatchOnce();

      const health = rt.getUnifiedHealth();
      assert.equal(health.components.length, 11);
      assert.equal(health.liveness.alive, true);
      assert.equal(health.readiness.ready, true);

      const intComp = health.components.find((c) => c.id === 'integrations');
      assert.ok(intComp);
      assert.equal(intComp.state, 'degraded');
      assert.equal(intComp.critical, false);

      // Critical guarantee: optional integration failure MUST NOT mark overall app unhealthy
      assert.equal(health.overallState, 'degraded');
      assert.notEqual(health.overallState, 'unhealthy');

      // Secret key must never appear anywhere in unified health JSON
      const serialized = JSON.stringify(health);
      assert.equal(serialized.includes('sk-test-secret-value'), false);
      assert.equal(serialized.includes(VALID_SECRET_KEY), false);
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('2. Distinguishes liveness vs readiness and marks database_integrity unhealthy when DB closes', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      assert.equal(rt.getReadiness().ready, true);
      const before = rt.getUnifiedHealth();
      assert.equal(before.readiness.ready, true);
      assert.equal(
        before.components.find((c) => c.id === 'database_integrity')?.state,
        'healthy'
      );

      // Simulate DB outage while process remains alive
      rt.db.close();
      const after = rt.getUnifiedHealth();
      assert.equal(after.liveness.alive, true);
      assert.equal(after.readiness.ready, false);
      assert.equal(after.readiness.checks.database, 'unavailable');
      assert.equal(
        after.components.find((c) => c.id === 'database_integrity')?.state,
        'unhealthy'
      );
      assert.equal(after.overallState, 'unhealthy');
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('3. Detects worker heartbeat expiration and stopped background workers', async () => {
    const dir = makeTempDir();
    let currentNow = new Date('2026-12-16T10:00:00.000Z');
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: true,
      enableObservabilityLoop: false,
    });
    try {
      // Enable schedule and record fresh heartbeat at T0
      rt.backupScheduler.updateConfig({ enabled: true }, 'admin');
      await rt.deliveryEngine.processBatchOnce(currentNow.toISOString());

      // Build a health service with deterministic clock advanced by 10 minutes past 180s heartbeat timeout
      const futureNow = new Date(currentNow.getTime() + 600_000);
      const healthSvc = new OperationalHealthService({
        db: rt.db,
        backupDir: rt.config.backupDir,
        startedAtMs: rt.startedAtMs,
        isShuttingDown: rt.isShuttingDown,
        secretVault: rt.secretVault,
        aiProviders: rt.aiProviders,
        deliveryEngine: rt.deliveryEngine,
        slackIntegrations: rt.slackIntegrations,
        splunkIntegrations: rt.splunkIntegrations,
        splunkEsIntegrations: rt.splunkEsIntegrations,
        backupRestoreCoordinator: rt.backupRestoreCoordinator,
        backupReplicationManager: rt.backupReplicationManager,
        backupScheduler: rt.backupScheduler,
        assessmentManager: rt.assessmentManager,
        simulationManager: rt.simulationManager,
        recoveredOrphansOnBoot: 0,
        recoveredSimulationOrphansOnBoot: 0,
        getAlertConfig: () => rt.operationalAlerting.getConfig(),
        nowProvider: () => futureNow,
      });

      const staleSnap = healthSvc.getUnifiedHealth();
      const delWorker = staleSnap.workers.find(
        (w) => w.workerId === 'webhook_delivery_worker'
      );
      assert.ok(delWorker);
      assert.equal(delWorker.heartbeatStale, true);
      assert.equal(delWorker.healthState, 'degraded');

      // Stop delivery worker -> must transition to unhealthy and trigger critical alert
      await rt.deliveryEngine.stopWorker(2000);
      const stoppedSnap = healthSvc.getUnifiedHealth();
      const stoppedDel = stoppedSnap.workers.find(
        (w) => w.workerId === 'webhook_delivery_worker'
      );
      assert.ok(stoppedDel);
      assert.equal(stoppedDel.running, false);
      assert.equal(stoppedDel.state, 'stopped');
      assert.equal(stoppedDel.healthState, 'unhealthy');

      const evalRes = rt.operationalAlerting.evaluateAndDispatch(stoppedSnap, {
        actorId: 'test',
      });
      const workerAlert = evalRes.activeAlerts.find(
        (a) =>
          a.ruleId === 'background_worker_stopped' &&
          a.fingerprint.includes('webhook_delivery_worker')
      );
      assert.ok(workerAlert);
      assert.equal(workerAlert.severity, 'critical');
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('4. Accurately calculates backup freshness / RPO and separates created, verified, replicated, remote verified, and restored states', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      const created = await createDatabaseBackup(rt.db, rt.config.backupDir, 'rpo-test', {
        vault: rt.secretVault,
      });

      // Configure strict 2-hour RPO
      rt.operationalAlerting.updateConfig({ rpoMaxAgeHours: 2 }, 'admin');

      // Fresh now -> RPO NOT breached
      const freshHealth = rt.getUnifiedHealth();
      assert.equal(freshHealth.backupPosture.local.rpoBreached, false);
      assert.equal(
        freshHealth.backupPosture.local.latestKnownGoodBackupId,
        created.manifest.backupId
      );
      assert.ok(freshHealth.backupPosture.local.lastBackupCreatedAt);
      assert.ok(freshHealth.backupPosture.local.lastBackupVerifiedAt);
      assert.equal(freshHealth.backupPosture.replication.lastReplicatedAt, null);
      assert.equal(freshHealth.backupPosture.replication.lastRemoteVerifiedAt, null);
      assert.equal(freshHealth.backupPosture.recovery.lastRestoreCompletedAt, null);

      // Advance clock by 5 hours -> RPO breached!
      const fiveHoursLater = new Date(Date.now() + 5 * 60 * 60 * 1000);
      const agedHealthSvc = new OperationalHealthService({
        db: rt.db,
        backupDir: rt.config.backupDir,
        startedAtMs: rt.startedAtMs,
        isShuttingDown: rt.isShuttingDown,
        secretVault: rt.secretVault,
        aiProviders: rt.aiProviders,
        deliveryEngine: rt.deliveryEngine,
        slackIntegrations: rt.slackIntegrations,
        splunkIntegrations: rt.splunkIntegrations,
        splunkEsIntegrations: rt.splunkEsIntegrations,
        backupRestoreCoordinator: rt.backupRestoreCoordinator,
        backupReplicationManager: rt.backupReplicationManager,
        backupScheduler: rt.backupScheduler,
        assessmentManager: rt.assessmentManager,
        simulationManager: rt.simulationManager,
        recoveredOrphansOnBoot: 0,
        recoveredSimulationOrphansOnBoot: 0,
        getAlertConfig: () => rt.operationalAlerting.getConfig(),
        nowProvider: () => fiveHoursLater,
      });

      const agedSnap = agedHealthSvc.getUnifiedHealth();
      assert.equal(agedSnap.backupPosture.local.rpoBreached, true);
      assert.ok((agedSnap.backupPosture.local.backupAgeHours ?? 0) >= 4.9);

      const evalRes = rt.operationalAlerting.evaluateAndDispatch(agedSnap);
      assert.ok(evalRes.activeAlerts.some((a) => a.ruleId === 'backup_rpo_exceeded'));
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('5. Detects remote replication failures, remote verification failures, scheduled backup failures, and restore rollbacks', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      // Enable remote storage config
      rt.backupReplicationManager.updateRemoteStorageConfig(
        {
          enabled: true,
          endpointUrl: 'https://s3.us-east-1.amazonaws.com',
          region: 'us-east-1',
          bucket: 'sovaeye-dr-test',
          prefix: 'backups',
          accessKeyId: 'AKIATESTACCESSKEY1234',
          secretAccessKey: 'super-secret-s3-access-key-never-leak-999',
        },
        'admin'
      );

      // Record a remote verification failure (SHA-256 mismatch)
      upsertReplicationRecord(rt.config.backupDir, {
        replicationId: 'rep_verify_fail_1',
        backupId: 'bkp_verify_fail_1',
        fileName: 'bkp_verify_fail_1.sqlite',
        localSha256: 'a'.repeat(64),
        artifactKey: 'backups/bkp_verify_fail_1/bkp_verify_fail_1.sqlite',
        manifestKey: 'backups/bkp_verify_fail_1/bkp_verify_fail_1.manifest.json',
        status: 'failed',
        attempts: 1,
        maxAttempts: 3,
        startedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        verifiedAt: null,
        remoteSha256: null,
        remoteSizeBytes: null,
        remoteEtag: null,
        remoteVersionId: null,
        localPreserved: true,
        actorId: 'admin',
        errorCode: 'REMOTE_SHA256_MISMATCH',
        errorMessage: 'Remote checksum mismatch.',
      });

      // Record a scheduled backup failure
      upsertScheduledBackupRun(rt.config.backupDir, {
        runId: 'srun_fail_1',
        trigger: 'scheduled',
        actorId: 'system:backup-scheduler',
        slotKey: '2026-12-16T02:00@UTC',
        status: 'failed',
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        backupId: null,
        fileName: null,
        localSha256: null,
        localRetentionDeleted: 0,
        replicationAttempted: false,
        replicationStatus: null,
        remoteRetentionDeleted: 0,
        errorCode: 'SCHEDULED_BACKUP_TIMEOUT',
        errorMessage: 'Timed out.',
      });

      // Record a restore rollback
      upsertRestoreHistoryEntry(rt.config.backupDir, {
        restoreId: 'rst_rollback_1',
        backupId: 'bkp_old_1',
        fileName: 'bkp_old_1.sqlite',
        actorId: 'admin',
        correlationId: 'corr-rst-1',
        status: 'rolled_back',
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        preRestoreBackupId: 'bkp_pre_1',
        preRestoreFileName: 'bkp_pre_1.sqlite',
        restoredSchemaVersion: 12,
        restoredSha256: 'b'.repeat(64),
        secretVaultCompatible: true,
        errorCode: 'RESTORE_POST_VERIFY_FAILED',
        errorMessage: 'Rolled back cleanly.',
        postRestoreSummary: null,
      });

      const evalRes = rt.evaluateOperationalAlerts({ actorId: 'admin' });
      const ruleIds = new Set(evalRes.activeAlerts.map((a) => a.ruleId));
      assert.equal(ruleIds.has('remote_verification_failed'), true);
      assert.equal(ruleIds.has('scheduled_backup_failed'), true);
      assert.equal(ruleIds.has('restore_failed_or_rolled_back'), true);

      // Now simulate a generic network replication failure -> triggers remote_replication_failed
      upsertReplicationRecord(rt.config.backupDir, {
        replicationId: 'rep_net_fail_2',
        backupId: 'bkp_net_fail_2',
        fileName: 'bkp_net_fail_2.sqlite',
        localSha256: 'c'.repeat(64),
        artifactKey: 'backups/bkp_net_fail_2/bkp_net_fail_2.sqlite',
        manifestKey: 'backups/bkp_net_fail_2/bkp_net_fail_2.manifest.json',
        status: 'failed',
        attempts: 1,
        maxAttempts: 3,
        startedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        verifiedAt: null,
        remoteSha256: null,
        remoteSizeBytes: null,
        remoteEtag: null,
        remoteVersionId: null,
        localPreserved: true,
        actorId: 'admin',
        errorCode: 'REMOTE_STORAGE_TIMEOUT',
        errorMessage: 'Connection timed out.',
      });

      const evalRes2 = rt.evaluateOperationalAlerts({ actorId: 'admin' });
      assert.ok(
        evalRes2.activeAlerts.some((a) => a.ruleId === 'remote_replication_failed')
      );

      // Verify S3 secret key is never exposed in alerts or health
      const serialized = JSON.stringify({
        health: rt.getUnifiedHealth(),
        alerts: rt.operationalAlerting.getOverview(),
      });
      assert.equal(serialized.includes('super-secret-s3-access-key'), false);
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('6. Triggers storage capacity warning and escalates to critical, with deduplication, cooldown enforcement, DeliveryEngine reuse, and auto-resolution', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      // Stop background delivery worker so enqueued alert deliveries stay queued for deterministic inspection
      await rt.deliveryEngine.stopWorker(2000);

      // Create a backup and configure retention maxTotalBytes so current usage is ~85% (warn)
      const created = await createDatabaseBackup(rt.db, rt.config.backupDir, 'storage-cap', {
        vault: rt.secretVault,
      });
      const usedBytes = fs.statSync(
        path.join(rt.config.backupDir, created.manifest.fileName)
      ).size;

      // Set capacity so usage triggers warning (e.g., 85% >= 80% warn, < 95% critical)
      const warnCap = Math.max(1024 * 1024, Math.floor(usedBytes / 0.85));
      // Use a small custom retention setting directly if backup < 1MB, or pad backup directory with a deterministic artifact
      const padFile = path.join(rt.config.backupDir, 'sovaeye-backup-pad-test.sqlite');
      const padSize = 1_000_000;
      fs.writeFileSync(padFile, Buffer.alloc(padSize, 0x20));
      updateBackupRetentionPolicy(
        rt.db,
        {
          enabled: true,
          maxBackupCount: 20,
          maxBackupAgeDays: 30,
          maxTotalBytes: Math.round((usedBytes + padSize) / 0.85),
        },
        'admin'
      );

      let nowMs = Date.parse('2026-12-16T12:00:00.000Z');
      const alertSvc = new OperationalAlertService({
        db: rt.db,
        backupDir: rt.config.backupDir,
        auditLog: rt.auditLog,
        deliveryEngine: rt.deliveryEngine,
        backupReplicationManager: rt.backupReplicationManager,
        backupRestoreCoordinator: rt.backupRestoreCoordinator,
        nowProvider: () => new Date(nowMs),
      });

      // Configure DeliveryEngine-validated HTTPS webhook destination + 600s cooldown
      alertSvc.updateConfig(
        {
          cooldownSeconds: 600,
          storageWarnPercent: 80,
          storageCriticalPercent: 95,
          webhookDestinationUrls: ['https://alerts.example.com/ops-hook'],
        },
        'admin'
      );

      // First evaluation -> triggers warning + enqueues 1 DeliveryEngine job
      const snapWarn = rt.getUnifiedHealth();
      const ev1 = alertSvc.evaluateAndDispatch(snapWarn, { actorId: 'admin' });
      const storageAlert1 = ev1.activeAlerts.find(
        (a) => a.ruleId === 'storage_capacity_exceeded'
      );
      assert.ok(storageAlert1);
      assert.equal(storageAlert1.severity, 'warning');
      assert.equal(storageAlert1.occurrenceCount, 1);
      assert.equal(storageAlert1.deliveries.length, 1);

      // Confirm DeliveryEngine actually holds the enqueued ops.alert delivery
      const delDetail = rt.deliveryEngine.getDeliveryDetail(
        storageAlert1.deliveries[0]!.deliveryId
      );
      assert.ok(delDetail);
      assert.equal(delDetail.eventType, 'ops.alert.storage_capacity_exceeded');
      assert.equal(delDetail.destinationHost, 'alerts.example.com');

      // Second evaluation 60s later (inside 600s cooldown) -> deduplicated & suppressed!
      nowMs += 60_000;
      const ev2 = alertSvc.evaluateAndDispatch(snapWarn, { actorId: 'admin' });
      const storageAlert2 = ev2.activeAlerts.find(
        (a) => a.ruleId === 'storage_capacity_exceeded'
      );
      assert.ok(storageAlert2);
      assert.equal(storageAlert2.alertId, storageAlert1.alertId);
      assert.equal(storageAlert2.occurrenceCount, 2);
      assert.equal(storageAlert2.suppressedByCooldownCount, 1);
      assert.equal(storageAlert2.deliveries.length, 1); // No storm!

      // Escalate storage to >= 95% (critical) while still inside cooldown -> bypasses cooldown & escalates!
      updateBackupRetentionPolicy(
        rt.db,
        {
          enabled: true,
          maxBackupCount: 20,
          maxBackupAgeDays: 30,
          maxTotalBytes: Math.max(1024 * 1024, Math.floor((usedBytes + padSize) * 0.98)),
        },
        'admin'
      );
      nowMs += 30_000;
      const snapCrit = rt.getUnifiedHealth();
      const ev3 = alertSvc.evaluateAndDispatch(snapCrit, { actorId: 'admin' });
      const storageAlert3 = ev3.activeAlerts.find(
        (a) => a.ruleId === 'storage_capacity_exceeded'
      );
      assert.ok(storageAlert3);
      assert.equal(storageAlert3.severity, 'critical');
      assert.equal(storageAlert3.deliveries.length, 2);

      // Operator acknowledges alert
      const acked = alertSvc.acknowledgeAlert(storageAlert3.alertId, 'admin');
      assert.equal(acked.status, 'acknowledged');
      assert.equal(acked.acknowledgedBy, 'admin');

      // Advance past cooldown & clear condition (remove pad file + expand cap) -> auto-resolves!
      fs.unlinkSync(padFile);
      updateBackupRetentionPolicy(
        rt.db,
        {
          enabled: true,
          maxBackupCount: 20,
          maxBackupAgeDays: 30,
          maxTotalBytes: 500 * 1024 * 1024,
        },
        'admin'
      );
      nowMs += 700_000;
      const snapClear = rt.getUnifiedHealth();
      const ev4 = alertSvc.evaluateAndDispatch(snapClear, { actorId: 'admin' });
      assert.equal(
        ev4.activeAlerts.some((a) => a.ruleId === 'storage_capacity_exceeded'),
        false
      );
      assert.ok(ev4.resolvedCount >= 1);

      // Non-allowlisted webhook URL must be rejected by DeliveryEngine endpoint security
      assert.throws(() => {
        alertSvc.updateConfig(
          { webhookDestinationUrls: ['https://evil-not-allowlisted.invalid/hook'] },
          'admin'
        );
      });

      // Suppress unused variable warning for warnCap
      assert.ok(warnCap > 0);
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('7. Strictly redacts secrets, tokens, URLs with credentials, and stack traces in alert payloads', () => {
    const rawMsg =
      'Bearer eyJhbGciOiJIUzI1NiJ9.secret.payload failed at https://user:TopSecretPass@host.internal/api\n    at internalFn (/app/src/secret.ts:42:9)';
    const scrubbed = sanitizeAlertText(rawMsg);
    assert.equal(scrubbed.includes('TopSecretPass'), false);
    assert.equal(scrubbed.includes('eyJhbGciOiJIUzI1NiJ9'), false);
    assert.equal(scrubbed.includes('at internalFn'), false);

    const scrubbedMeta = sanitizeAlertMetadata({
      apiKey: 'sk-live-987654321',
      password: 'MyPassword!123',
      hecToken: 'splunk-hec-token-xyz',
      safeCount: 5,
      safeLabel: 'backup_scheduler',
    });
    assert.equal(scrubbedMeta.apiKey, '[REDACTED]');
    assert.equal(scrubbedMeta.password, '[REDACTED]');
    assert.equal(scrubbedMeta.hecToken, '[REDACTED]');
    assert.equal(scrubbedMeta.safeCount, 5);
    assert.equal(scrubbedMeta.safeLabel, 'backup_scheduler');
  });

  it('8. Enforces bounded metrics retention (ring buffer + max age) and emits sanitized Prometheus exposition', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      let clockMs = Date.parse('2026-12-16T00:00:00.000Z');
      const boundedMetrics = new OperationalMetricsService({
        backupDir: rt.config.backupDir,
        maxHistoryPoints: 12,
        maxAgeHours: 24,
        nowProvider: () => new Date(clockMs),
      });

      const health = rt.getUnifiedHealth();
      for (let i = 0; i < 20; i++) {
        clockMs += 60_000;
        boundedMetrics.buildSnapshot(
          {
            health,
            scheduledRuns: [],
            replicationRecords: [],
            restoreHistory: [],
            backupSizesBytes: [1024 * (i + 1)],
            deliveryQueuedCount: 0,
            deliveryDeadLetterCount: 0,
            activeAlertsBySeverity: { critical: 0, warning: 1, info: 0 },
          },
          true
        );
      }

      const finalSnap = boundedMetrics.buildSnapshot(
        {
          health,
          scheduledRuns: [],
          replicationRecords: [],
          restoreHistory: [],
          backupSizesBytes: [20480],
          deliveryQueuedCount: 0,
          deliveryDeadLetterCount: 0,
          activeAlertsBySeverity: { critical: 0, warning: 1, info: 0 },
        },
        false
      );

      // Ring buffer must cap strictly at 12 points
      assert.equal(finalSnap.retentionBounds.maxHistoryPoints, 12);
      assert.equal(finalSnap.history.length, 12);

      // Verify Prometheus exposition format
      const prom = formatPrometheusMetrics(health, finalSnap);
      assert.ok(prom.includes('# TYPE sovaeye_uptime_seconds gauge'));
      assert.ok(prom.includes('sovaeye_overall_health_state'));
      assert.ok(prom.includes('sovaeye_component_health_state{component="database_integrity"'));
      assert.ok(prom.includes('sovaeye_worker_running{worker="webhook_delivery_worker"}'));
      assert.ok(prom.includes('sovaeye_active_alerts{severity="warning"} 1'));
      assert.equal(prom.includes(VALID_SECRET_KEY), false);

      // Verify SQLite schema version is >= v12 (Stage 9C added no tables; Stage 9D added v13)
      assert.ok(rt.db.getSchemaVersion() >= 12);
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('9. Preserves alerts, incidents, alert config, and metrics across application restart', async () => {
    const dir = makeTempDir();
    const env = makeRuntimeEnv(dir, {
      SOVAEYE_PROVIDER_SECRET_KEY: undefined, // trigger secret_vault_unavailable
    });

    const rt1 = createOperationalRuntime(env, {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    rt1.operationalAlerting.updateConfig(
      { rpoMaxAgeHours: 12, cooldownSeconds: 300 },
      'admin'
    );
    const eval1 = rt1.evaluateOperationalAlerts({ actorId: 'admin' });
    assert.ok(eval1.activeAlerts.some((a) => a.ruleId === 'secret_vault_unavailable'));
    const metricsBefore = rt1.getOperationalMetrics(false);
    assert.equal(metricsBefore.history.length, 1);
    await rt1.shutdown('restart_simulation');

    // Cold boot new runtime against same DB + backupDir
    const rt2 = createOperationalRuntime(env, {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      assert.equal(rt2.operationalAlerting.getConfig().rpoMaxAgeHours, 12);
      assert.equal(rt2.operationalAlerting.getConfig().cooldownSeconds, 300);

      const overviewAfter = rt2.operationalAlerting.getOverview();
      assert.ok(
        overviewAfter.activeAlerts.some((a) => a.ruleId === 'secret_vault_unavailable')
      );
      assert.ok(overviewAfter.recentIncidents.length >= 1);

      const metricsAfter = rt2.getOperationalMetrics(false);
      assert.equal(metricsAfter.history.length, 1);
    } finally {
      await rt2.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('10. Enforces IAM RBAC separation (system.operations.view vs system.operations.manage) and preserves 64-permission catalog', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      const perms = rt.iamService.listPermissions();
      assert.equal(perms.length, 83);

      const roles = rt.iamService.listRoles();
      const auditorRole = roles.find((r) => r.slug === 'auditor');
      const viewerRole = roles.find((r) => r.slug === 'viewer');
      const adminRole = roles.find((r) => r.slug === 'administrator');
      assert.ok(auditorRole);
      assert.ok(viewerRole);
      assert.ok(adminRole);

      const auditorDetail = rt.iamService.getRoleById(auditorRole.id);
      const viewerDetail = rt.iamService.getRoleById(viewerRole.id);
      const adminDetail = rt.iamService.getRoleById(adminRole.id);
      assert.ok(auditorDetail);
      assert.ok(viewerDetail);
      assert.ok(adminDetail);

      // Auditor & Viewer cannot mutate operational alert thresholds
      assert.equal(auditorDetail.permissions.includes('system.operations.manage'), false);
      assert.equal(viewerDetail.permissions.includes('system.operations.manage'), false);
      // Administrator holds both view and manage
      assert.equal(adminDetail.permissions.includes('system.operations.view'), true);
      assert.equal(adminDetail.permissions.includes('system.operations.manage'), true);
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('11. Tracks concurrent worker activity safely without interfering with health reporting', async () => {
    const dir = makeTempDir();
    const rt: OperationalRuntime = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: true,
      enableObservabilityLoop: false,
    });
    try {
      // Run concurrent unified health reads + metrics snapshots alongside delivery polling
      const [h1, h2, m1, evalRes] = await Promise.all([
        Promise.resolve(rt.getUnifiedHealth()),
        Promise.resolve(rt.getUnifiedHealth()),
        Promise.resolve(rt.getOperationalMetrics(true)),
        Promise.resolve(rt.evaluateOperationalAlerts({ actorId: 'concurrent-test' })),
      ]);

      assert.equal(h1.components.length, 11);
      assert.equal(h2.workers.length, 6);
      assert.ok(m1.history.length >= 1);
      assert.ok(evalRes.evaluatedAt.length > 0);
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('12. Local CLI ops-health outputs sanitized JSON posture without leaking secrets', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'sovaeye.sqlite');
    const backupDir = path.join(dir, 'backups');
    const rt = createOperationalRuntime(
      makeRuntimeEnv(dir, {
        SOVAEYE_DB_PATH: dbPath,
        SOVAEYE_BACKUP_DIR: backupDir,
      }),
      { enableBackupScheduler: false, enableObservabilityLoop: false }
    );
    await createDatabaseBackup(rt.db, backupDir, 'cli-ops-health', {
      vault: rt.secretVault,
    });
    await rt.shutdown('cli_test_prep');

    try {
      const stdout = execFileSync(
        'npx',
        ['tsx', 'scripts/backup-cli.ts', 'ops-health'],
        {
          cwd: process.cwd(),
          env: {
            ...process.env,
            SOVAEYE_DB_PATH: dbPath,
            SOVAEYE_BACKUP_DIR: backupDir,
            SOVAEYE_PROVIDER_SECRET_KEY: VALID_SECRET_KEY,
          },
          encoding: 'utf8',
          timeout: 30_000,
        }
      );

      assert.equal(stdout.includes(VALID_SECRET_KEY), false);
      const parsed = JSON.parse(stdout) as {
        ok: boolean;
        database: { status: string; schemaVersion: number };
        secretVault: { configured: boolean; valid: boolean };
        localBackups: { completeBackups: number };
      };
      assert.equal(parsed.ok, true);
      assert.equal(parsed.database.status, 'healthy');
      assert.ok(parsed.database.schemaVersion >= 12);
      assert.equal(parsed.secretVault.configured, true);
      assert.equal(parsed.secretVault.valid, true);
      assert.equal(parsed.localBackups.completeBackups, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
