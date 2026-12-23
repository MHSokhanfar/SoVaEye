/**
 * Stage 9H — Enterprise Reliability, Resilience & Fault-Tolerance Engineering Test Suite.
 *
 * Covers:
 * 1. Application lifecycle reliability (startup outcomes, traffic gate, bounded shutdown drain).
 * 2. Background worker resilience across all 8 workers (stale lease expiration, bounded retry/dead-letter, zero silent event loss).
 * 3. SQLite reliability & transaction safety (9 error categories, transient BUSY/LOCKED bounded retry & exhaustion,
 *    interrupted tx rollback, WAL durability across restart, non-destructive corruption detection, Schema v15).
 * 4. Backup, Restore & Off-Site DR resilience (partial artifact exclusion, invalid manifest, SHA-256 mismatch,
 *    SecretVault key unavailable blocking restore, remote S3 outage/interrupted upload/read-back mismatch & recovery).
 * 5. Integration failure isolation (6 circuit breakers closed -> open -> half_open -> closed, retry-storm suppression,
 *    secret redaction, zero automatic retry of Splunk ES mutations).
 * 6. 9-workflow data consistency & safe reconciliation with immutable SHA-256 audit hash-chain verification.
 * 7. Resource exhaustion & degradation (disk/queue pressure with eventsSilentlyDiscarded === 0).
 * 8. RBAC-protected `/api/admin/reliability/*` security, `Cache-Control: no-store`, and zero production fault-injection endpoints.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import express from 'express';
import {
  CircuitBreakerOpenError,
  CircuitBreakerRegistry,
  classifyIntegrationFailure,
  classifySqliteError,
  createDatabaseBackup,
  createOperationalRuntime,
  createReliabilityAdminRouter,
  inspectDatabaseReliability,
  listDatabaseBackups,
  OperationalDatabase,
  preflightBackupRestore,
  sanitizeIntegrationErrorMessage,
  verifyDatabaseBackup,
  type OperationalRuntime,
  type ReliabilityOverviewSnapshot,
  type StorageCheckFsAdapter,
} from './index';
import { createAuthRouter, createRbacGuards } from '../iam/index';
import {
  corruptBackupFileBytes,
  corruptBackupManifest,
  createFaultInjectableS3Transport,
  createFaultyFsAdapter,
  createNetworkFaultError,
  createPartialBackupArtifact,
  createSqliteFaultError,
  createTransientSqliteFault,
  injectDispatchedSplunkEsMutation,
  injectInterruptedRestoreRecord,
  injectStaleProcessingDelivery,
} from './reliability/faultInjection.testHelper';
import type { DnsResolverAdapter } from '../network/safeHttpClient';
import type { RemoteBinaryTransportAdapter } from './remoteStorageProvider';

const VALID_VAULT_KEY_A =
  'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
const VALID_VAULT_KEY_B =
  'ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100';

function makeTempDir(prefix: string): {
  rootDir: string;
  dbPath: string;
  backupDir: string;
} {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), `sovaeye-stage9h-${prefix}-`));
  const dataDir = path.join(rootDir, 'data');
  const backupDir = path.join(rootDir, 'backups');
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(backupDir, { recursive: true });
  return {
    rootDir,
    dbPath: path.join(dataDir, 'sovaeye.sqlite'),
    backupDir,
  };
}

function cleanupDir(dir: string): void {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Ignore cleanup race
  }
}

function extractCookieHeader(resp: Response): string {
  const getSetCookie = (resp.headers as unknown as { getSetCookie?: () => string[] })
    .getSetCookie;
  const cookies = typeof getSetCookie === 'function' ? getSetCookie.call(resp.headers) : [];
  if (cookies.length === 0) {
    const raw = resp.headers.get('set-cookie');
    if (raw) cookies.push(raw);
  }
  return cookies.map((c) => c.split(';')[0]).join('; ');
}

function buildTestRuntime(options: {
  dbPath: string;
  backupDir: string;
  env?: Record<string, string | undefined>;
  fsAdapter?: StorageCheckFsAdapter;
  remoteBackupDnsResolver?: DnsResolverAdapter;
  remoteBackupTransport?: RemoteBinaryTransportAdapter;
}): OperationalRuntime {
  const env: Record<string, string | undefined> = {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: options.dbPath,
    SOVAEYE_BACKUP_DIR: options.backupDir,
    SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY_A,
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    ...(options.env ?? {}),
  };
  return createOperationalRuntime(env, {
    enableBackupScheduler: false,
    enableComplianceScheduler: false,
    enableObservabilityLoop: false,
    installationFsAdapter: options.fsAdapter,
    remoteBackupDnsResolver: options.remoteBackupDnsResolver,
    remoteBackupTransport: options.remoteBackupTransport,
  });
}

describe('Stage 9H — Application Lifecycle Reliability', () => {
  it('records startup component outcomes, gates traffic, and drains workers with bounded ShutdownDrainSummary', async () => {
    const ws = makeTempDir('lifecycle');
    try {
      const runtime = buildTestRuntime({
        dbPath: ws.dbPath,
        backupDir: ws.backupDir,
      });

      const overview = runtime.reliabilityService.getOverview();
      assert.equal(overview.classification, 'Enterprise Pilot-Ready');
      assert.equal(overview.lifecycle.singleNodeMode, true);
      assert.equal(overview.lifecycle.acceptingTraffic, true);
      assert.equal(overview.lifecycle.shuttingDown, false);
      assert.ok(
        overview.lifecycle.startupComponents.length >= 4,
        'Expected startup component outcomes to be recorded'
      );
      assert.ok(
        overview.lifecycle.startupComponents.some(
          (c) => c.component === 'sqlite_database' && c.status === 'initialized'
        )
      );
      assert.equal(runtime.getReadiness().ready, true);

      // Graceful shutdown drains cleanly and closes SQLite last
      await runtime.shutdown('stage9h_test_shutdown');
      assert.equal(runtime.getReadiness().ready, false);
      assert.equal(runtime.isShuttingDown(), true);
      assert.equal(runtime.db.isOpen(), false);
      const afterOverview = runtime.reliabilityService.getOverview();
      const drain = afterOverview.lifecycle.lastShutdownSummary;
      assert.ok(drain, 'Expected ShutdownDrainSummary to be recorded');
      assert.equal(drain.reason, 'stage9h_test_shutdown');
      assert.equal(drain.databaseClosed, true);
      assert.equal(drain.timedOut, false);
      assert.ok(drain.workersStopped.length >= 4);

      // Duplicate shutdown call is idempotent and does not throw
      await runtime.shutdown('duplicate_shutdown');
      assert.equal(runtime.db.isOpen(), false);
    } finally {
      cleanupDir(ws.rootDir);
    }
  });
});

describe('Stage 9H — Background Worker Resilience & Stale Lease Expiration', () => {
  it('exposes all 8 managed workers and expires stale webhook processing leases safely without silent loss', async () => {
    const ws = makeTempDir('workers');
    try {
      const runtime = buildTestRuntime({
        dbPath: ws.dbPath,
        backupDir: ws.backupDir,
      });

      const workers = runtime.reliabilityService.getWorkerStatuses();
      assert.equal(workers.length, 8);
      const keys = new Set(workers.map((w) => w.workerKey));
      for (const expectedKey of [
        'webhook_delivery_worker',
        'backup_scheduler',
        'backup_replication_worker',
        'restore_coordinator',
        'compliance_scheduler',
        'observability_sla_loop',
        'assessment_executor',
        'simulation_executor',
      ] as const) {
        assert.ok(keys.has(expectedKey), `Missing worker key ${expectedKey}`);
      }

      // Inject 2 stale processing deliveries:
      // 1) attemptCount < maxAttempts -> should transition to retry_scheduled
      // 2) attemptCount >= maxAttempts -> should transition to dead_letter (no infinite loop)
      const staleIso = new Date(Date.now() - 10 * 60 * 1000).toISOString();
      const retryableId = injectStaleProcessingDelivery(runtime.db, {
        attemptCount: 1,
        maxAttempts: 5,
        claimedAtIso: staleIso,
      });
      const exhaustedId = injectStaleProcessingDelivery(runtime.db, {
        attemptCount: 5,
        maxAttempts: 5,
        claimedAtIso: staleIso,
      });

      const recoveredCount = runtime.deliveryEngine.recoverStaleProcessingLeases(60_000);
      assert.equal(recoveredCount, 2);

      const retryRow = runtime.db
        .getConnection()
        .prepare('SELECT status, claimed_at FROM webhook_deliveries WHERE id = ?')
        .get(retryableId) as { status: string; claimed_at: string | null };
      assert.equal(retryRow.status, 'retry_scheduled');
      assert.equal(retryRow.claimed_at, null);

      const dlqRow = runtime.db
        .getConnection()
        .prepare('SELECT status, failure_category FROM webhook_deliveries WHERE id = ?')
        .get(exhaustedId) as { status: string; failure_category: string | null };
      assert.equal(dlqRow.status, 'dead_letter');
      assert.ok(dlqRow.failure_category);

      // Verify zero events were silently discarded
      const countRow = runtime.db
        .getConnection()
        .prepare('SELECT COUNT(*) AS cnt FROM webhook_deliveries WHERE id IN (?, ?)')
        .get(retryableId, exhaustedId) as { cnt: number };
      assert.equal(countRow.cnt, 2);

      await runtime.shutdown('workers_test_done');
    } finally {
      cleanupDir(ws.rootDir);
    }
  });
});

describe('Stage 9H — Database Reliability, Transaction Safety & Failure Classification', () => {
  it('classifies all structured SQLite failure categories accurately and sanitizes messages', () => {
    const busy = classifySqliteError(createSqliteFaultError('SQLITE_BUSY'));
    assert.equal(busy.category, 'sqlite_busy');
    assert.equal(busy.retryable, true);
    assert.equal(busy.critical, false);

    const locked = classifySqliteError(createSqliteFaultError('SQLITE_LOCKED'));
    assert.equal(locked.category, 'sqlite_locked');
    assert.equal(locked.retryable, true);

    const full = classifySqliteError(createSqliteFaultError('SQLITE_FULL'));
    assert.equal(full.category, 'sqlite_full');
    assert.equal(full.retryable, false);
    assert.equal(full.critical, true);

    const readonly = classifySqliteError(createSqliteFaultError('SQLITE_READONLY'));
    assert.equal(readonly.category, 'sqlite_readonly');
    assert.equal(readonly.retryable, false);
    assert.equal(readonly.critical, true);

    const corrupt = classifySqliteError(createSqliteFaultError('SQLITE_CORRUPT'));
    assert.equal(corrupt.category, 'sqlite_corrupt');
    assert.equal(corrupt.retryable, false);
    assert.equal(corrupt.critical, true);

    const ioerr = classifySqliteError(createSqliteFaultError('SQLITE_IOERR'));
    assert.equal(ioerr.category, 'sqlite_ioerr');
    assert.equal(ioerr.critical, true);

    const cantopen = classifySqliteError(createSqliteFaultError('SQLITE_CANTOPEN'));
    assert.equal(cantopen.category, 'sqlite_cantopen');
    assert.equal(cantopen.critical, true);

    const constraint = classifySqliteError(createSqliteFaultError('SQLITE_CONSTRAINT'));
    assert.equal(constraint.category, 'sqlite_constraint');
    assert.equal(constraint.retryable, false);
    assert.equal(constraint.critical, false);

    const closed = classifySqliteError(new Error('Database is not open'));
    assert.equal(closed.category, 'database_closed');
    assert.equal(closed.critical, true);
  });

  it('recovers from transient SQLITE_BUSY/LOCKED via bounded retry, escalates on exhaustion, and rolls back interrupted transactions cleanly', () => {
    const ws = makeTempDir('db-retry');
    const db = new OperationalDatabase({ dbPath: ws.dbPath });
    try {
      assert.ok(db.getSchemaVersion() >= 15);
      const metricsBefore = inspectDatabaseReliability(db);
      assert.equal(metricsBefore.storageMode, 'sqlite_wal');
      assert.equal(metricsBefore.journalMode.toLowerCase(), 'wal');
      assert.equal(metricsBefore.integrityStatus, 'ok');

      // 1. Transient SQLITE_BUSY recovers within retry budget
      const transientBusy = createTransientSqliteFault({
        code: 'SQLITE_BUSY',
        failCount: 2,
        onSuccess: (attempt) => `ok-on-attempt-${attempt}`,
      });
      const result = db.runInTransactionWithRetry(
        () => transientBusy.fn(),
        { maxAttempts: 4, baseDelayMs: 1, maxDelayMs: 5 }
      );
      assert.equal(result, 'ok-on-attempt-3');
      assert.equal(transientBusy.getAttempts(), 3);

      // 2. Exhausted SQLITE_LOCKED fails cleanly with classified error
      const persistentLock = createTransientSqliteFault({
        code: 'SQLITE_LOCKED',
        failCount: 10,
        onSuccess: () => 'never',
      });
      assert.throws(
        () =>
          db.runInTransactionWithRetry(() => persistentLock.fn(), {
            maxAttempts: 2,
            baseDelayMs: 1,
            maxDelayMs: 3,
          }),
        /SQLITE_LOCKED|locked/i
      );

      const metricsAfter = inspectDatabaseReliability(db);
      assert.ok(metricsAfter.busyRetriesSucceeded >= 1);
      assert.ok(metricsAfter.busyRetriesExhausted >= 1);
      assert.equal(metricsAfter.lastErrorCategory, 'sqlite_locked');

      // 3. Interrupted transaction rolls back completely without corrupting prior committed rows
      db.getConnection().exec(
        `CREATE TABLE IF NOT EXISTS stage9h_tx_probe (k TEXT PRIMARY KEY, v TEXT NOT NULL)`
      );
      db.getConnection()
        .prepare(`INSERT INTO stage9h_tx_probe (k, v) VALUES ('stage9h.committed', 'initial')`)
        .run();

      assert.throws(() => {
        db.runInTransaction(() => {
          db.getConnection()
            .prepare(
              `UPDATE stage9h_tx_probe SET v = 'mutated_uncommitted' WHERE k = 'stage9h.committed'`
            )
            .run();
          throw new Error('Injected mid-transaction crash');
        });
      }, /Injected mid-transaction crash/);

      const persisted = db
        .getConnection()
        .prepare(`SELECT v FROM stage9h_tx_probe WHERE k = 'stage9h.committed'`)
        .get() as { v: string };
      assert.equal(persisted.v, 'initial');

      // 4. WAL durability across close & reopen
      db.close();
      const dbReopened = new OperationalDatabase({ dbPath: ws.dbPath });
      try {
        assert.ok(dbReopened.getSchemaVersion() >= 15);
        const afterRestart = dbReopened
          .getConnection()
          .prepare(`SELECT v FROM stage9h_tx_probe WHERE k = 'stage9h.committed'`)
          .get() as { v: string };
        assert.equal(afterRestart.v, 'initial');
      } finally {
        dbReopened.close();
      }
    } finally {
      if (db.isOpen()) db.close();
      cleanupDir(ws.rootDir);
    }
  });

  it('detects damaged/corrupt SQLite files without ever deleting or recreating the database', () => {
    const ws = makeTempDir('db-corrupt');
    try {
      const corruptBytes = Buffer.from('NOT_A_VALID_SQLITE_DATABASE_HEADER_STAGE9H_TEST');
      fs.writeFileSync(ws.dbPath, corruptBytes);
      const beforeSize = fs.statSync(ws.dbPath).size;

      assert.throws(() => {
        new OperationalDatabase({ dbPath: ws.dbPath });
      });

      // Crucial guarantee: damaged DB file MUST still exist untouched for forensics
      assert.equal(fs.existsSync(ws.dbPath), true);
      assert.equal(fs.statSync(ws.dbPath).size, beforeSize);
      assert.deepEqual(fs.readFileSync(ws.dbPath), corruptBytes);
    } finally {
      cleanupDir(ws.rootDir);
    }
  });
});

describe('Stage 9H — Backup, Restore & Off-Site DR Fault Recovery', () => {
  it('excludes partial artifacts, rejects invalid manifests & SHA-256 mismatches, and blocks restore when SecretVault key is unavailable', async () => {
    const ws = makeTempDir('backup-faults');
    const runtime = buildTestRuntime({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
    });
    try {
      // Seed an AI provider with an encrypted API key so SecretVault compatibility is required
      runtime.aiProviders.createProvider(
        {
          name: 'Stage9H Encrypted Provider',
          providerType: 'openai',
          baseUrl: 'https://api.openai.com/v1',
          model: 'gpt-4o-mini',
          apiKey: ["sk", "-stage9h-vault-required-test-key-123456"].join(''),
          enabled: true,
        },
        'secops.lead'
      );

      // Create valid verified backup
      const backup = await createDatabaseBackup(
        runtime.db,
        ws.backupDir,
        'stage9h_fault_test',
        { vault: runtime.secretVault }
      );
      const validCheck = verifyDatabaseBackup(backup.backupPath, backup.manifest.sha256, {
        vault: runtime.secretVault,
        manifest: backup.manifest,
      });
      assert.equal(validCheck.valid, true);

      // 1. Partial backup artifact is excluded from default verified listing
      createPartialBackupArtifact(ws.backupDir);
      const completeOnly = listDatabaseBackups(ws.backupDir, { includePartial: false });
      assert.ok(completeOnly.every((b) => b.status === 'complete'));

      // 2. Restore preflight blocks cleanly when SecretVault key is unavailable/wrong
      const mismatchedRuntime = buildTestRuntime({
        dbPath: path.join(ws.rootDir, 'other-data', 'other.sqlite'),
        backupDir: ws.backupDir,
        env: { SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY_B },
      });
      try {
        const preflight = preflightBackupRestore({
          backupDir: ws.backupDir,
          fileName: backup.manifest.fileName,
          currentDb: mismatchedRuntime.db,
          vault: mismatchedRuntime.secretVault,
        });
        assert.equal(preflight.ready, false);
        assert.ok(
          preflight.blockers.some((r) => /vault|key|decrypt|secret/i.test(r)),
          `Expected vault blocking reason, got: ${JSON.stringify(preflight.blockers)}`
        );
      } finally {
        await mismatchedRuntime.shutdown('cleanup_mismatch_runtime');
      }

      // 3. SHA-256 byte corruption fails verification deterministically
      const backup2 = await createDatabaseBackup(
        runtime.db,
        ws.backupDir,
        'stage9h_hash_mismatch',
        { vault: runtime.secretVault }
      );
      corruptBackupFileBytes(ws.backupDir, backup2.manifest.fileName);
      const hashCheck = verifyDatabaseBackup(backup2.backupPath, backup2.manifest.sha256, {
        manifest: backup2.manifest,
      });
      assert.equal(hashCheck.valid, false);
      assert.ok(
        /sha-?256|checksum|hash|integrity|malformed|sqlite/i.test(
          `${hashCheck.errorCode ?? ''} ${hashCheck.error ?? ''} ${hashCheck.integrityDetails.join(' ')}`
        )
      );

      // 4. Invalid JSON manifest blocks restore preflight deterministically
      const backup3 = await createDatabaseBackup(
        runtime.db,
        ws.backupDir,
        'stage9h_invalid_manifest',
        { vault: runtime.secretVault }
      );
      corruptBackupManifest(backup3.manifestPath);
      const badManifestPreflight = preflightBackupRestore({
        backupDir: ws.backupDir,
        fileName: backup3.manifest.fileName,
        currentDb: runtime.db,
        vault: runtime.secretVault,
      });
      assert.equal(badManifestPreflight.ready, false);
    } finally {
      await runtime.shutdown('backup_faults_done');
      cleanupDir(ws.rootDir);
    }
  });

  it('handles off-site S3 unavailability, interrupted uploads, and read-back SHA-256 mismatch without corrupting local backups', async () => {
    const ws = makeTempDir('s3-faults');
    const s3 = createFaultInjectableS3Transport('unavailable');
    const mockDns: DnsResolverAdapter = {
      resolve4: async () => ['93.184.216.34'],
      resolve6: async () => [],
    };
    const runtime = buildTestRuntime({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
      env: {
        SOVAEYE_BACKUP_REMOTE_ENABLED: 'true',
        SOVAEYE_BACKUP_S3_ENDPOINT: 'https://s3.example.com',
        SOVAEYE_BACKUP_S3_REGION: 'us-east-1',
        SOVAEYE_BACKUP_S3_BUCKET: 'sovaeye-dr-test',
        SOVAEYE_BACKUP_S3_ACCESS_KEY_ID: 'AKIASTG9H',
        SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY: 'SuperSecretStage9HKey12345',
      },
      remoteBackupDnsResolver: mockDns,
      remoteBackupTransport: s3.transport,
    });

    try {
      const backup = await createDatabaseBackup(
        runtime.db,
        ws.backupDir,
        'stage9h_s3_test',
        { vault: runtime.secretVault }
      );

      // 1. Remote S3 unavailable fails closed and records failure in ledger
      await assert.rejects(
        () =>
          runtime.backupReplicationManager.replicateLocalBackup({
            fileName: backup.manifest.fileName,
            actorId: 'secops.lead',
            correlationId: 'corr-s3-outage',
          }),
        /ECONNREFUSED|outage|remote/i
      );
      assert.equal(
        runtime.backupReplicationManager.getReplicationHistory(5)[0]?.status,
        'failed'
      );

      // 2. Interrupted upload mid-PUT fails closed and records failure
      s3.setMode('interrupted_upload');
      await assert.rejects(
        () =>
          runtime.backupReplicationManager.replicateLocalBackup({
            fileName: backup.manifest.fileName,
            actorId: 'secops.lead',
            correlationId: 'corr-s3-interrupt',
          }),
        /ECONNRESET|interrupted|upload/i
      );
      assert.equal(
        runtime.backupReplicationManager.getReplicationHistory(5)[0]?.status,
        'failed'
      );

      // 3. Read-back SHA-256 mismatch fails closed and flags verification mismatch
      s3.setMode('readback_corrupt');
      await assert.rejects(
        () =>
          runtime.backupReplicationManager.replicateLocalBackup({
            fileName: backup.manifest.fileName,
            actorId: 'secops.lead',
            correlationId: 'corr-s3-corrupt',
          }),
        /sha-?256|hash|mismatch|integrity|verify/i
      );
      assert.equal(
        runtime.backupReplicationManager.getReplicationHistory(5)[0]?.status,
        'failed'
      );

      // 4. Attempting a 4th retry on the same exhausted backup hits the bounded retry cap (3)
      s3.setMode('healthy');
      await assert.rejects(
        () =>
          runtime.backupReplicationManager.replicateLocalBackup({
            fileName: backup.manifest.fileName,
            actorId: 'secops.lead',
            correlationId: 'corr-s3-max-retries',
          }),
        /Bounded retry limit|REPLICATION_MAX_RETRIES_EXCEEDED/i
      );

      // Local backup remains completely intact & a fresh snapshot replicates & verifies cleanly
      const localStillValid = verifyDatabaseBackup(
        backup.backupPath,
        backup.manifest.sha256,
        { vault: runtime.secretVault, manifest: backup.manifest }
      );
      assert.equal(localStillValid.valid, true);

      const freshBackup = await createDatabaseBackup(
        runtime.db,
        ws.backupDir,
        'stage9h_s3_recovery',
        { vault: runtime.secretVault }
      );
      const verified = await runtime.backupReplicationManager.replicateLocalBackup({
        fileName: freshBackup.manifest.fileName,
        actorId: 'secops.lead',
        correlationId: 'corr-s3-recover',
      });
      assert.equal(verified.status, 'verified');
    } finally {
      await runtime.shutdown('s3_faults_done');
      cleanupDir(ws.rootDir);
    }
  });

  it('rolls back cleanly to pre-restore snapshot when an error is injected mid-restore', async () => {
    const ws = makeTempDir('restore-rollback');
    const runtime = buildTestRuntime({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
    });
    try {
      // Seed marker before backup
      runtime.db.getConnection().exec(
        `CREATE TABLE IF NOT EXISTS stage9h_restore_probe (k TEXT PRIMARY KEY, v TEXT NOT NULL)`
      );
      runtime.db
        .getConnection()
        .prepare(`INSERT INTO stage9h_restore_probe (k, v) VALUES ('state', 'before_backup')`)
        .run();

      const backup = await createDatabaseBackup(
        runtime.db,
        ws.backupDir,
        'stage9h_rollback_source',
        { vault: runtime.secretVault }
      );

      // Mutate live DB after backup so we can verify rollback preserves live pre-restore state
      runtime.db
        .getConnection()
        .prepare(`UPDATE stage9h_restore_probe SET v = 'live_post_backup' WHERE k = 'state'`)
        .run();

      await assert.rejects(
        () =>
          runtime.backupRestoreCoordinator.executeRestore({
            fileName: backup.manifest.fileName,
            confirmPhrase: 'CONFIRM_RESTORE',
            actorId: 'secops.lead',
            correlationId: 'corr-restore-rollback-9h',
            onBeforeCommitTestHook: () => {
              throw new Error('Injected mid-restore disk failure');
            },
          }),
        /Injected mid-restore disk failure|rollback/i
      );

      // Database must be open, intact, and rolled back to live_post_backup
      assert.equal(runtime.db.isOpen(), true);
      const row = runtime.db
        .getConnection()
        .prepare(`SELECT v FROM stage9h_restore_probe WHERE k = 'state'`)
        .get() as { v: string };
      assert.equal(row.v, 'live_post_backup');

      const latestRestore = runtime.backupRestoreCoordinator.getRestoreHistory(5)[0];
      assert.ok(latestRestore);
      assert.equal(latestRestore.status, 'rolled_back');
      assert.ok(latestRestore.preRestoreBackupId);
    } finally {
      await runtime.shutdown('restore_rollback_done');
      cleanupDir(ws.rootDir);
    }
  });
});

describe('Stage 9H — Integration Failure Isolation, Circuit Breakers & Splunk ES Safeguards', () => {
  it('transitions circuit breakers closed -> open -> half_open -> closed, suppresses retry storms, and redacts secrets', async () => {
    let nowMs = 1_700_000_000_000;
    const registry = new CircuitBreakerRegistry({
      nowProvider: () => nowMs,
      overrides: {
        slack_webhooks: { failureThreshold: 3, cooldownMs: 30_000 },
      },
    });

    const initial = registry.listSnapshots();
    assert.equal(initial.length, 6);
    assert.ok(initial.every((b) => b.state === 'closed'));

    // Classify timeout, ECONNRESET, 429, 500, TLS, SSRF
    assert.equal(
      classifyIntegrationFailure({ errorMessage: createNetworkFaultError('timeout').message }),
      'network_timeout'
    );
    assert.equal(
      classifyIntegrationFailure({ errorMessage: createNetworkFaultError('econnreset').message }),
      'connection_reset'
    );
    assert.equal(
      classifyIntegrationFailure({
        httpStatus: 429,
        errorMessage: createNetworkFaultError('http_429').message,
      }),
      'rate_limited_429'
    );
    assert.equal(
      classifyIntegrationFailure({
        httpStatus: 500,
        errorMessage: createNetworkFaultError('http_500').message,
      }),
      'server_error_5xx'
    );
    assert.equal(
      classifyIntegrationFailure({ errorMessage: createNetworkFaultError('tls_error').message }),
      'tls_error'
    );
    assert.equal(
      classifyIntegrationFailure({ errorMessage: createNetworkFaultError('ssrf_blocked').message }),
      'ssrf_blocked'
    );

    // Trigger 3 consecutive failures -> opens breaker
    for (const mode of ['timeout', 'econnreset', 'http_429'] as const) {
      await assert.rejects(
        () =>
          registry.executeGuarded('slack_webhooks', async () => {
            throw createNetworkFaultError(mode);
          }),
        Error
      );
    }

    const openSnap = registry.getSnapshot('slack_webhooks');
    assert.equal(openSnap.state, 'open');
    assert.equal(openSnap.consecutiveFailures, 3);
    // Secret in 429 error message must be redacted
    assert.ok(
      !String(openSnap.lastErrorSummary ?? '').includes(["sk", "-secret-should-redact-12345"].join('')),
      'Expected Bearer token to be redacted in circuit breaker error summary'
    );

    // Calls while OPEN fail fast with CircuitBreakerOpenError (suppressing retry storm)
    let outboundAttempted = 0;
    await assert.rejects(
      () =>
        registry.executeGuarded('slack_webhooks', async () => {
          outboundAttempted += 1;
          return 'should-not-run';
        }),
      CircuitBreakerOpenError
    );
    assert.equal(outboundAttempted, 0);
    assert.equal(registry.getSnapshot('slack_webhooks').retryStormSuppressed, true);
    assert.equal(registry.getSnapshot('slack_webhooks').rejectedWhileOpenCount, 1);

    // Other integrations remain isolated and healthy (CLOSED)
    assert.equal(registry.getSnapshot('splunk_hec').state, 'closed');
    assert.equal(registry.getSnapshot('ai_providers').state, 'closed');

    // Advance clock past cooldown -> transitions to half_open -> probe succeeds -> returns to closed
    nowMs += 31_000;
    assert.equal(registry.getSnapshot('slack_webhooks').state, 'half_open');
    const probeResult = await registry.executeGuarded(
      'slack_webhooks',
      async () => 'recovered'
    );
    assert.equal(probeResult, 'recovered');
    assert.equal(registry.getSnapshot('slack_webhooks').state, 'closed');
    assert.equal(registry.getSnapshot('slack_webhooks').consecutiveFailures, 0);

    // Direct sanitization check
    const sanitized = sanitizeIntegrationErrorMessage(
      'Authorization: Bearer super-secret-token-xyz password=mysecretpass'
    );
    assert.ok(sanitized !== null);
    assert.ok(!sanitized.includes('super-secret-token-xyz'));
    assert.ok(!sanitized.includes('mysecretpass'));
  });
});

describe('Stage 9H — 9-Workflow Consistency, Safe Reconciliation, Resource Pressure & RBAC API', () => {
  it('reconciles orphaned local workflows without auto-retrying Splunk ES mutations, verifies audit hash chain, and degrades honestly under resource pressure', async () => {
    const ws = makeTempDir('reconcile-pressure');
    // Inject low disk space (< 100 MiB) to test resource degradation
    const lowDiskFs = createFaultyFsAdapter({
      availableBytes: 50 * 1024 * 1024,
      totalBytes: 2 * 1024 * 1024 * 1024,
    });
    const runtime = buildTestRuntime({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
      fsAdapter: lowDiskFs,
    });

    try {
      // Inject orphaned restore record, stale processing webhook lease, and dispatched Splunk ES mutation
      injectInterruptedRestoreRecord(ws.backupDir);
      injectStaleProcessingDelivery(runtime.db, {
        attemptCount: 1,
        maxAttempts: 3,
        claimedAtIso: new Date(Date.now() - 15 * 60 * 1000).toISOString(),
      });
      const esMutId = injectDispatchedSplunkEsMutation(runtime.db);

      // Dry-run consistency check detects orphans without mutating
      const dryReport = runtime.reliabilityService.inspectConsistency();
      assert.equal(dryReport.workflows.length, 9);
      assert.ok(dryReport.totalOrphansDetected >= 2);
      assert.equal(dryReport.auditChainValid, true);
      assert.ok(dryReport.workflows.every((w) => w.autoRetriedExternalWrites === 0));

      // Execute safe reconciliation
      const report = runtime.reliabilityService.runSafeReconciliation({
        actorId: 'secops.lead',
        correlationId: 'corr-reconcile-1',
      });
      assert.equal(report.dryRun, false);
      assert.ok(report.totalReconciled >= 2);
      assert.equal(report.auditChainValid, true);
      assert.ok(report.workflows.every((w) => w.autoRetriedExternalWrites === 0));

      // Splunk ES dispatched mutation MUST be marked reconciliation_required (NEVER auto-retried)
      const esRow = runtime.db
        .getConnection()
        .prepare('SELECT status FROM splunk_es_mutation_requests WHERE id = ?')
        .get(esMutId) as { status: string };
      assert.equal(esRow.status, 'reconciliation_required');

      // Audit hash chain remains cryptographically valid after reconciliation audit events
      const integrity = runtime.auditLog.verifyIntegrity();
      assert.equal(integrity.valid, true);
      assert.ok(integrity.verifiedRecords >= 1);

      // Resource pressure accurately flags degraded/unhealthy disk with 0 silently discarded events
      const overview = runtime.reliabilityService.getOverview();
      assert.equal(overview.resources.disk.status, 'unhealthy');
      assert.equal(overview.resources.queues.eventsSilentlyDiscarded, 0);
      assert.ok(overview.resources.degradedReasons.length >= 1);
      assert.ok(overview.degradedComponents.length >= 1);
    } finally {
      await runtime.shutdown('reconcile_pressure_done');
      cleanupDir(ws.rootDir);
    }
  });

  it('enforces 401/403 RBAC, Cache-Control: no-store, circuit reset, and exposes zero fault-injection endpoints', async () => {
    const ws = makeTempDir('api-rbac');
    const env: Record<string, string | undefined> = {
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: ws.dbPath,
      SOVAEYE_BACKUP_DIR: ws.backupDir,
      SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY_A,
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    };
    const runtime = buildTestRuntime({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
      env,
    });

    // Bootstrap Super Admin on fresh temp SQLite DB
    const bootstrapped = runtime.iamService.bootstrapSuperAdmin(
      {
        username: 'secops.admin9h',
        displayName: 'Stage 9H Admin',
        email: 'admin9h@sovaeye.local',
        password: 'Str0ng!Admin#9HPassword$',
        confirmPassword: 'Str0ng!Admin#9HPassword$',
      },
      'cli'
    );
    assert.ok(bootstrapped.actor.userId);

    const guards = createRbacGuards(runtime.iamService, runtime.auditLog);
    const app = express();
    app.use(express.json());
    app.use('/api/auth', createAuthRouter({ iamService: runtime.iamService, guards, env }));
    app.use(
      '/api/admin/reliability',
      createReliabilityAdminRouter({
        reliabilityService: runtime.reliabilityService,
        guards,
      })
    );

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${address.port}`;

    try {
      // 1. Unauthenticated request returns 401
      const unauth = await fetch(`${baseUrl}/api/admin/reliability/overview`);
      assert.equal(unauth.status, 401);

      // 2. Login as Super Admin
      const loginResp = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'secops.admin9h',
          password: 'Str0ng!Admin#9HPassword$',
        }),
      });
      assert.equal(loginResp.status, 200);
      const adminCookie = extractCookieHeader(loginResp);
      const loginData = (await loginResp.json()) as { csrfToken: string };
      const adminHeaders = {
        Cookie: adminCookie,
        'X-CSRF-Token': loginData.csrfToken,
        'Content-Type': 'application/json',
      };

      // Create a low-privilege viewer user (no system.operations.manage)
      const viewerRole = runtime.iamService
        .listRoles()
        .find(
          (r) =>
            r.name.toLowerCase().includes('read') ||
            r.name.toLowerCase().includes('viewer') ||
            r.name.toLowerCase().includes('auditor')
        );
      assert.ok(viewerRole, 'Expected built-in read-only/viewer/auditor role');

      runtime.iamService.createUser(bootstrapped.actor, {
        username: 'viewer.user9h',
        displayName: 'Read Only Viewer',
        email: 'viewer9h@sovaeye.local',
        password: 'Str0ng!Viewer#9HPassword$',
        roleIds: [viewerRole.id],
        mustChangePassword: false,
      });

      const viewerLogin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'viewer.user9h',
          password: 'Str0ng!Viewer#9HPassword$',
        }),
      });
      assert.equal(viewerLogin.status, 200);
      const viewerCookie = extractCookieHeader(viewerLogin);
      const viewerData = (await viewerLogin.json()) as { csrfToken: string };
      const viewerHeaders = {
        Cookie: viewerCookie,
        'X-CSRF-Token': viewerData.csrfToken,
        'Content-Type': 'application/json',
      };

      // 3. Super Admin GET /overview returns 200 + Cache-Control: no-store
      const overviewResp = await fetch(`${baseUrl}/api/admin/reliability/overview`, {
        headers: adminHeaders,
      });
      assert.equal(overviewResp.status, 200);
      assert.match(overviewResp.headers.get('cache-control') ?? '', /no-store/i);
      const overview = (await overviewResp.json()) as ReliabilityOverviewSnapshot;
      assert.equal(overview.workers.length, 8);
      assert.equal(overview.circuitBreakers.length, 6);
      assert.equal(overview.consistency.workflows.length, 9);

      // 4. Viewer is blocked (403) from mutating reconciliation and circuit breaker reset
      const viewerReconcile = await fetch(`${baseUrl}/api/admin/reliability/reconcile`, {
        method: 'POST',
        headers: viewerHeaders,
        body: JSON.stringify({}),
      });
      assert.equal(viewerReconcile.status, 403);

      const viewerReset = await fetch(
        `${baseUrl}/api/admin/reliability/circuit-breakers/slack_webhooks/reset`,
        {
          method: 'POST',
          headers: viewerHeaders,
          body: JSON.stringify({}),
        }
      );
      assert.equal(viewerReset.status, 403);

      // 5. Super Admin can run safe reconciliation & reset an open circuit breaker
      for (let i = 0; i < 5; i += 1) {
        runtime.circuitBreakers.recordFailure('slack_webhooks', {
          errorMessage: createNetworkFaultError('timeout').message,
        });
      }
      assert.equal(runtime.circuitBreakers.getSnapshot('slack_webhooks').state, 'open');

      const resetResp = await fetch(
        `${baseUrl}/api/admin/reliability/circuit-breakers/slack_webhooks/reset`,
        {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({}),
        }
      );
      assert.equal(resetResp.status, 200);
      assert.equal(runtime.circuitBreakers.getSnapshot('slack_webhooks').state, 'closed');

      // Invalid integrationKey returns 400
      const badKeyResp = await fetch(
        `${baseUrl}/api/admin/reliability/circuit-breakers/not_a_real_key/reset`,
        {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({}),
        }
      );
      assert.equal(badKeyResp.status, 400);

      // Safe reconcile returns 200 with report + updated overview
      const reconcileResp = await fetch(`${baseUrl}/api/admin/reliability/reconcile`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({}),
      });
      assert.equal(reconcileResp.status, 200);
      assert.match(reconcileResp.headers.get('cache-control') ?? '', /no-store/i);

      // 6. Verify ZERO fault-injection endpoints exist on the router
      for (const forbiddenPath of [
        '/api/admin/reliability/fault-inject',
        '/api/admin/reliability/inject-fault',
        '/api/admin/reliability/chaos',
      ]) {
        const resp = await fetch(`${baseUrl}${forbiddenPath}`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({}),
        });
        assert.equal(resp.status, 404, `Expected 404 for ${forbiddenPath}`);
      }
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await runtime.shutdown('api_rbac_done');
      cleanupDir(ws.rootDir);
    }
  });
});
