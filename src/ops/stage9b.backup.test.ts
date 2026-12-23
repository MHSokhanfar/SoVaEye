import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { after, describe, it } from 'node:test';
import express from 'express';
import {
  AuditLogService,
  BACKUP_REPLICATION_LEDGER_FILE,
  BACKUP_SCHEDULE_HISTORY_FILE,
  BackupOperationError,
  BackupReplicationManager,
  BackupRestoreCoordinator,
  BackupScheduler,
  computeLatestElapsedSlot,
  computeNextScheduledRun,
  createDatabaseBackup,
  createOperationalRuntime,
  isValidIanaTimezone,
  listDatabaseBackups,
  OperationalDatabase,
  redactRemoteStorageError,
  S3CompatibleBackupProvider,
  validateRemoteEndpointConfig,
  type RemoteBinaryHttpRequest,
  type RemoteBinaryHttpResponse,
  type RemoteBinaryTransportAdapter,
  type RemoteBackupStorageConfig,
  type RemoteCredentialsMaterial,
} from './index';
import { ProviderSecretVault } from '../ai/secretVault';
import { createAuthRouter, createRbacGuards, type PermissionKey } from '../iam/index';
import type { DnsResolverAdapter } from '../network/safeHttpClient';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'sovaeye-stage9b-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
  }
});

const KEY_HEX_A = crypto.createHash('sha256').update('stage9b-master-key-a').digest('hex');
const KEY_HEX_B = crypto.createHash('sha256').update('stage9b-master-key-b').digest('hex');
const STRONG_PW = 'SovaEye#Stage9B!2026Strong';
const MOCK_ACCESS_KEY = ["AK", "IAIOSFODNN7STAGE9B"].join('');
const MOCK_SECRET_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYSTAGE9BSECRET';
const MOCK_SESSION_TOKEN = 'IQoJb3JpZ2luX2VjEStage9BSessionTokenValue';

interface StoredMockObject {
  key: string;
  body: Buffer;
  contentType: string;
  etag: string;
  lastModified: string;
  versionId: string;
  metadata: Record<string, string>;
  objectLockMode?: string;
  objectLockRetainUntilDate?: string;
  objectLockLegalHoldStatus?: 'ON' | 'OFF';
}

interface MockS3Options {
  bucket: string;
  versioningStatus?: 'Enabled' | 'Suspended' | 'Disabled' | 'Unsupported';
  objectLockEnabled?: boolean | 'Unsupported';
  failNextPutCount?: number;
  failNextGetCount?: number;
  corruptDownloadKey?: string;
  simulateTlsFailure?: boolean;
  simulateRedirect?: boolean;
  failListObjects?: boolean;
}

class DeterministicMockS3Transport implements RemoteBinaryTransportAdapter {
  readonly objects = new Map<string, StoredMockObject>();
  readonly requestLog: Array<{ method: string; path: string; query: string }> = [];
  private options: MockS3Options;
  private versionCounter = 0;

  constructor(options: MockS3Options) {
    this.options = { ...options };
  }

  setOptions(patch: Partial<MockS3Options>): void {
    this.options = { ...this.options, ...patch };
  }

  private extractKey(url: URL): string {
    const rawPath = url.pathname.replace(/^\/+/, '');
    const bucketPrefix = `${this.options.bucket}/`;
    if (rawPath === this.options.bucket) return '';
    if (rawPath.startsWith(bucketPrefix)) {
      return decodeURIComponent(rawPath.slice(bucketPrefix.length));
    }
    return decodeURIComponent(rawPath);
  }

  async request(req: RemoteBinaryHttpRequest): Promise<RemoteBinaryHttpResponse> {
    this.requestLog.push({
      method: req.method,
      path: req.url.pathname,
      query: req.url.search,
    });

    if (this.options.simulateTlsFailure) {
      const tlsErr = Object.assign(
        new Error('unable to verify the first certificate'),
        { code: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }
      );
      throw tlsErr;
    }

    if (this.options.simulateRedirect) {
      return {
        statusCode: 302,
        headers: { location: 'https://evil-redirect.example.com/steal' },
        body: Buffer.alloc(0),
      };
    }

    // Verify SigV4 headers are attached
    assert.ok(
      typeof req.headers.authorization === 'string' &&
        req.headers.authorization.startsWith('AWS4-HMAC-SHA256 '),
      'Expected AWS SigV4 Authorization header'
    );

    const key = this.extractKey(req.url);
    const params = req.url.searchParams;

    // Bucket-level queries
    if (!key) {
      if (req.method === 'HEAD') {
        return { statusCode: 200, headers: {}, body: Buffer.alloc(0) };
      }
      if (req.method === 'GET' && params.has('versioning')) {
        if (this.options.versioningStatus === 'Unsupported') {
          return {
            statusCode: 501,
            headers: {},
            body: Buffer.from('<Error><Code>NotImplemented</Code></Error>'),
          };
        }
        const xml =
          this.options.versioningStatus === 'Enabled'
            ? '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>'
            : this.options.versioningStatus === 'Suspended'
              ? '<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>'
              : '<VersioningConfiguration/>';
        return {
          statusCode: 200,
          headers: { 'content-type': 'application/xml' },
          body: Buffer.from(xml),
        };
      }
      if (req.method === 'GET' && params.has('object-lock')) {
        if (this.options.objectLockEnabled === 'Unsupported') {
          return {
            statusCode: 501,
            headers: {},
            body: Buffer.from('<Error><Code>NotImplemented</Code></Error>'),
          };
        }
        if (this.options.objectLockEnabled === true) {
          return {
            statusCode: 200,
            headers: { 'content-type': 'application/xml' },
            body: Buffer.from(
              '<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>'
            ),
          };
        }
        return {
          statusCode: 404,
          headers: { 'content-type': 'application/xml' },
          body: Buffer.from(
            '<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>'
          ),
        };
      }
      if (req.method === 'GET' && params.get('list-type') === '2') {
        if (this.options.failListObjects) {
          return {
            statusCode: 503,
            headers: {},
            body: Buffer.from('<Error><Code>ServiceUnavailable</Code></Error>'),
          };
        }
        const prefix = params.get('prefix') ?? '';
        const matching = [...this.objects.values()]
          .filter((o) => o.key.startsWith(prefix))
          .sort((a, b) => a.key.localeCompare(b.key));
        const contentsXml = matching
          .map(
            (o) =>
              `<Contents><Key>${o.key}</Key><LastModified>${o.lastModified}</LastModified><ETag>${o.etag}</ETag><Size>${o.body.length}</Size></Contents>`
          )
          .join('');
        const xml = `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>${this.options.bucket}</Name><IsTruncated>false</IsTruncated>${contentsXml}</ListBucketResult>`;
        return {
          statusCode: 200,
          headers: { 'content-type': 'application/xml' },
          body: Buffer.from(xml),
        };
      }
    }

    // Object-level operations
    if (req.method === 'HEAD') {
      const obj = this.objects.get(key);
      if (!obj) {
        return { statusCode: 404, headers: {}, body: Buffer.alloc(0) };
      }
      const headers: Record<string, string> = {
        'content-length': String(obj.body.length),
        'content-type': obj.contentType,
        etag: obj.etag,
        'last-modified': obj.lastModified,
        'x-amz-version-id': obj.versionId,
      };
      for (const [mk, mv] of Object.entries(obj.metadata)) {
        headers[`x-amz-meta-${mk}`] = mv;
      }
      if (obj.objectLockMode) headers['x-amz-object-lock-mode'] = obj.objectLockMode;
      if (obj.objectLockRetainUntilDate) {
        headers['x-amz-object-lock-retain-until-date'] = obj.objectLockRetainUntilDate;
      }
      if (obj.objectLockLegalHoldStatus) {
        headers['x-amz-object-lock-legal-hold'] = obj.objectLockLegalHoldStatus;
      }
      return { statusCode: 200, headers, body: Buffer.alloc(0) };
    }

    if (req.method === 'PUT') {
      if ((this.options.failNextPutCount ?? 0) > 0) {
        this.options.failNextPutCount = (this.options.failNextPutCount ?? 1) - 1;
        throw new Error('ECONNRESET: simulated upload stream interruption');
      }
      if (req.headers['if-none-match'] === '*' && this.objects.has(key)) {
        return {
          statusCode: 412,
          headers: {},
          body: Buffer.from('<Error><Code>PreconditionFailed</Code></Error>'),
        };
      }
      const body = Buffer.from(req.body ?? Buffer.alloc(0));
      const etag = `"${crypto.createHash('md5').update(body).digest('hex')}"`;
      const metadata: Record<string, string> = {};
      for (const [hk, hv] of Object.entries(req.headers)) {
        if (hk.toLowerCase().startsWith('x-amz-meta-')) {
          metadata[hk.toLowerCase().slice('x-amz-meta-'.length)] = hv;
        }
      }
      this.versionCounter += 1;
      const versionId = `v${this.versionCounter}`;
      this.objects.set(key, {
        key,
        body,
        contentType: req.headers['content-type'] ?? 'application/octet-stream',
        etag,
        lastModified: new Date().toISOString(),
        versionId,
        metadata,
      });
      return {
        statusCode: 200,
        headers: { etag, 'x-amz-version-id': versionId },
        body: Buffer.alloc(0),
      };
    }

    if (req.method === 'GET') {
      if ((this.options.failNextGetCount ?? 0) > 0) {
        this.options.failNextGetCount = (this.options.failNextGetCount ?? 1) - 1;
        throw new Error('ECONNRESET: simulated download interruption');
      }
      const obj = this.objects.get(key);
      if (!obj) {
        return {
          statusCode: 404,
          headers: {},
          body: Buffer.from('<Error><Code>NoSuchKey</Code></Error>'),
        };
      }
      let body = Buffer.from(obj.body);
      if (this.options.corruptDownloadKey && key.includes(this.options.corruptDownloadKey)) {
        body = Buffer.from(obj.body);
        if (body.length > 8) {
          body[body.length - 1] = body[body.length - 1] ^ 0xff;
        }
      }
      const headers: Record<string, string> = {
        'content-length': String(body.length),
        'content-type': obj.contentType,
        etag: obj.etag,
        'last-modified': obj.lastModified,
        'x-amz-version-id': obj.versionId,
      };
      for (const [mk, mv] of Object.entries(obj.metadata)) {
        headers[`x-amz-meta-${mk}`] = mv;
      }
      if (obj.objectLockMode) headers['x-amz-object-lock-mode'] = obj.objectLockMode;
      if (obj.objectLockRetainUntilDate) {
        headers['x-amz-object-lock-retain-until-date'] = obj.objectLockRetainUntilDate;
      }
      if (obj.objectLockLegalHoldStatus) {
        headers['x-amz-object-lock-legal-hold'] = obj.objectLockLegalHoldStatus;
      }
      return { statusCode: 200, headers, body };
    }

    if (req.method === 'DELETE') {
      const obj = this.objects.get(key);
      if (!obj) {
        return { statusCode: 204, headers: {}, body: Buffer.alloc(0) };
      }
      if (
        obj.objectLockLegalHoldStatus === 'ON' ||
        (obj.objectLockRetainUntilDate &&
          new Date(obj.objectLockRetainUntilDate).getTime() > Date.now())
      ) {
        return {
          statusCode: 403,
          headers: {},
          body: Buffer.from('<Error><Code>AccessDenied</Code><Message>Object Lock protected</Message></Error>'),
        };
      }
      this.objects.delete(key);
      return {
        statusCode: 204,
        headers:
          this.options.versioningStatus === 'Enabled'
            ? { 'x-amz-delete-marker': 'true', 'x-amz-version-id': `dm-${Date.now()}` }
            : {},
        body: Buffer.alloc(0),
      };
    }

    return { statusCode: 405, headers: {}, body: Buffer.alloc(0) };
  }
}

const PUBLIC_DNS_RESOLVER: DnsResolverAdapter = {
  async resolve4(hostname: string) {
    if (hostname === '127.0.0.1' || hostname === 'localhost') {
      return ['127.0.0.1'];
    }
    if (hostname === '169.254.169.254' || hostname === 'metadata.internal') {
      return ['169.254.169.254'];
    }
    if (hostname === 'minio.internal.corp') {
      return ['10.20.30.40'];
    }
    return ['93.184.216.34'];
  },
  async resolve6() {
    return [];
  },
};

function createTestHarness(mockOpts?: Partial<MockS3Options>) {
  const root = makeTempDir();
  const dbPath = path.join(root, 'sovaeye.sqlite');
  const backupDir = path.join(root, 'backups');
  const bucket = mockOpts?.bucket ?? 'sovaeye-dr-test';
  const transport = new DeterministicMockS3Transport({
    bucket,
    versioningStatus: 'Enabled',
    objectLockEnabled: false,
    ...mockOpts,
  });

  const db = new OperationalDatabase({ dbPath });
  const auditLog = new AuditLogService(db);
  const vault = new ProviderSecretVault(() => ({
    SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
  }));

  const restoreCoordinator = new BackupRestoreCoordinator({
    db,
    backupDir,
    auditLog,
    vault,
  });

  const replicationManager = new BackupReplicationManager({
    db,
    backupDir,
    auditLog,
    vault,
    restoreCoordinator,
    envProvider: () => ({}),
    dnsResolver: PUBLIC_DNS_RESOLVER,
    transport,
  });

  const scheduler = new BackupScheduler({
    db,
    backupDir,
    auditLog,
    vault,
    restoreCoordinator,
    replicationManager,
  });

  return {
    root,
    dbPath,
    backupDir,
    bucket,
    transport,
    db,
    auditLog,
    vault,
    restoreCoordinator,
    replicationManager,
    scheduler,
  };
}

function configureMockRemote(
  mgr: BackupReplicationManager,
  bucket = 'sovaeye-dr-test'
) {
  return mgr.updateRemoteStorageConfig(
    {
      enabled: true,
      endpointUrl: 'https://s3.us-east-1.amazonaws.com',
      region: 'us-east-1',
      bucket,
      prefix: 'sovaeye-backups',
      forcePathStyle: true,
      maxRetryAttempts: 3,
      accessKeyId: MOCK_ACCESS_KEY,
      secretAccessKey: MOCK_SECRET_KEY,
      sessionToken: MOCK_SESSION_TOKEN,
    },
    'superadmin'
  );
}

describe('Stage 9B — Automated Backup Scheduling & Off-Site Disaster Recovery', () => {
  it('1. validates IANA timezones, computes deterministic daily/weekly next runs, prevents duplicate schedulers, and enforces single-flight locking', async () => {
    assert.equal(isValidIanaTimezone('UTC'), true);
    assert.equal(isValidIanaTimezone('America/Los_Angeles'), true);
    assert.equal(isValidIanaTimezone('Invalid/Not_A_Zone'), false);

    const h = createTestHarness();
    try {
      const cfg = h.scheduler.updateConfig(
        {
          enabled: true,
          frequency: 'weekly',
          dayOfWeek: 3, // Wednesday
          hour: 4,
          minute: 15,
          timezone: 'UTC',
        },
        'superadmin'
      );
      const nextIso = computeNextScheduledRun(cfg, new Date('2026-06-01T10:00:00.000Z'));
      assert.equal(nextIso, '2026-06-03T04:15:00.000Z');

      // Start scheduler #1 — acquires singleton lock
      h.scheduler.start();
      assert.equal(h.scheduler.getStatus().running, true);

      // Duplicate scheduler #2 targeting the exact same backupDir must be rejected
      const duplicateScheduler = new BackupScheduler({
        db: h.db,
        backupDir: h.backupDir,
        auditLog: h.auditLog,
        vault: h.vault,
        restoreCoordinator: h.restoreCoordinator,
        replicationManager: h.replicationManager,
      });
      assert.throws(
        () => duplicateScheduler.start(),
        (err: unknown) =>
          err instanceof BackupOperationError && err.code === 'SCHEDULER_DUPLICATE_INSTANCE'
      );

      // Single-flight overlap lock test: run two executions concurrently
      const [runA, runB] = await Promise.all([
        h.scheduler.executeScheduledRun({
          trigger: 'manual_run_now',
          actorId: 'superadmin',
        }),
        h.scheduler.executeScheduledRun({
          trigger: 'manual_run_now',
          actorId: 'superadmin',
        }),
      ]);
      const statuses = [runA.status, runB.status].sort();
      assert.deepEqual(statuses, ['skipped_locked', 'succeeded']);
    } finally {
      h.scheduler.stop();
      h.db.close();
    }
  });

  it('2. recovers interrupted runs on restart and executes missed-schedule recovery according to policy', async () => {
    const h = createTestHarness();
    try {
      // Configure daily schedule at a past time, then seed a crashed in_progress run before simulating restart
      const configTime = new Date('2026-06-09T12:00:00.000Z');
      const now = new Date('2026-06-10T08:00:00.000Z');
      const initialScheduler = new BackupScheduler({
        db: h.db,
        backupDir: h.backupDir,
        auditLog: h.auditLog,
        vault: h.vault,
        restoreCoordinator: h.restoreCoordinator,
        replicationManager: h.replicationManager,
        nowProvider: () => configTime,
      });
      const cfg = initialScheduler.updateConfig(
        {
          enabled: true,
          frequency: 'daily',
          hour: 2,
          minute: 0,
          timezone: 'UTC',
          missedRunPolicy: 'run_once_on_startup',
        },
        'superadmin'
      );
      const elapsedSlot = computeLatestElapsedSlot(cfg, now);
      assert.ok(elapsedSlot);
      assert.equal(elapsedSlot.slotKey, '2026-06-10T02:00@UTC');

      // Seed an interrupted in_progress run in durable schedule history right before restart
      fs.mkdirSync(h.backupDir, { recursive: true });
      const historyPath = path.join(h.backupDir, BACKUP_SCHEDULE_HISTORY_FILE);
      fs.writeFileSync(
        historyPath,
        JSON.stringify(
          [
            {
              runId: 'srun_crashed_01',
              trigger: 'scheduled',
              actorId: 'system:scheduler',
              slotKey: '2026-05-01T02:00@UTC',
              status: 'in_progress',
              startedAt: '2026-05-01T02:00:00.000Z',
              completedAt: null,
              backupId: null,
              fileName: null,
              localSha256: null,
              localRetentionDeleted: 0,
              replicationAttempted: false,
              replicationStatus: null,
              remoteRetentionDeleted: 0,
              errorCode: null,
              errorMessage: null,
            },
          ],
          null,
          2
        )
      );

      // Re-instantiate scheduler with deterministic clock strictly after the missed slot
      const restarted = new BackupScheduler({
        db: h.db,
        backupDir: h.backupDir,
        auditLog: h.auditLog,
        vault: h.vault,
        restoreCoordinator: h.restoreCoordinator,
        replicationManager: h.replicationManager,
        nowProvider: () => now,
      });

      const statusBeforeRecovery = restarted.getStatus();
      assert.equal(statusBeforeRecovery.recoveredInterruptedRunsOnBoot, 1);
      assert.equal(statusBeforeRecovery.missedSchedulePending, true);

      const histAfterBoot = restarted.getHistory(10);
      const recovered = histAfterBoot.find((r) => r.runId === 'srun_crashed_01');
      assert.equal(recovered?.status, 'interrupted');

      // Trigger missed-schedule recovery
      const catchUp = await restarted.evaluateTick(true);
      assert.ok(catchUp);
      assert.equal(catchUp.trigger, 'missed_recovery');
      assert.equal(catchUp.status, 'succeeded');
      assert.equal(catchUp.slotKey, elapsedSlot.slotKey);

      // Calling recovery a second time for the same slot is idempotent (no duplicate storm)
      const secondCatchUp = await restarted.evaluateTick(true);
      assert.equal(secondCatchUp, null);

      // With missedRunPolicy = 'skip', pending missed slot is false
      restarted.updateConfig({ missedRunPolicy: 'skip' }, 'superadmin');
      assert.equal(restarted.getStatus().missedSchedulePending, false);
    } finally {
      h.scheduler.stop();
      h.db.close();
    }
  });

  it('3. enforces mutual exclusion between scheduled backup/replication and restore', async () => {
    const h = createTestHarness();
    try {
      // Simulate active restore via custom restoreCoordinator subclass/override
      const fakeActiveRestoreCoord = {
        isRestoreInProgress: () => true,
        getActiveRestoreFileName: () => 'sovaeye-backup-active.sqlite',
      } as unknown as BackupRestoreCoordinator;

      const gatedScheduler = new BackupScheduler({
        db: h.db,
        backupDir: h.backupDir,
        auditLog: h.auditLog,
        vault: h.vault,
        restoreCoordinator: fakeActiveRestoreCoord,
        replicationManager: h.replicationManager,
      });

      const skipped = await gatedScheduler.executeScheduledRun({
        trigger: 'scheduled',
        actorId: 'system:scheduler',
      });
      assert.equal(skipped.status, 'skipped_restore_in_progress');
      assert.equal(skipped.errorCode, 'RESTORE_IN_PROGRESS');

      // Verify Stage 9A restore preflight blocks when scheduled backup/replication workload is active
      const created = await createDatabaseBackup(h.db, h.backupDir, 'excl-test', {
        vault: h.vault,
      });
      const busyCoord = new BackupRestoreCoordinator({
        db: h.db,
        backupDir: h.backupDir,
        auditLog: h.auditLog,
        vault: h.vault,
        getActiveWorkloadCount: () => 1,
      });
      const preflight = busyCoord.preflight(created.manifest.fileName);
      assert.equal(preflight.ready, false);
      assert.ok(
        preflight.checks.some(
          (c) => c.id === 'active_workloads' && c.status === 'fail'
        )
      );
    } finally {
      h.scheduler.stop();
      h.db.close();
    }
  });

  it('4. handles remote upload interruption safely while preserving local backup and bounding retries', async () => {
    const h = createTestHarness({ failNextPutCount: 1 });
    try {
      configureMockRemote(h.replicationManager);
      const local = await createDatabaseBackup(h.db, h.backupDir, 'upload-fail', {
        vault: h.vault,
      });

      await assert.rejects(
        () =>
          h.replicationManager.replicateLocalBackup({
            fileName: local.manifest.fileName,
            actorId: 'superadmin',
          }),
        (err: unknown) => err instanceof BackupOperationError
      );

      // Local backup MUST remain completely intact on disk
      const localFiles = listDatabaseBackups(h.backupDir);
      assert.equal(localFiles.length, 1);
      assert.equal(localFiles[0].fileName, local.manifest.fileName);

      // Ledger records failed attempt with attempts = 1
      const hist1 = h.replicationManager.getReplicationHistory(10);
      assert.equal(hist1.length, 1);
      assert.equal(hist1[0].status, 'failed');
      assert.equal(hist1[0].attempts, 1);
      assert.equal(hist1[0].localPreserved, true);

      // Retry succeeds cleanly on attempt 2
      const retried = await h.replicationManager.replicateLocalBackup({
        fileName: local.manifest.fileName,
        actorId: 'superadmin',
        existingReplicationId: hist1[0].replicationId,
      });
      assert.equal(retried.status, 'verified');
      assert.equal(retried.attempts, 2);
      assert.equal(retried.remoteSha256, local.manifest.sha256);

      // Verify bounded retries stop exceeding maxRetryAttempts (configure max = 1 and fail)
      h.replicationManager.updateRemoteStorageConfig({ maxRetryAttempts: 1 }, 'superadmin');
      h.transport.setOptions({ failNextPutCount: 2 });
      const local2 = await createDatabaseBackup(h.db, h.backupDir, 'bounded-retry', {
        vault: h.vault,
      });
      await assert.rejects(() =>
        h.replicationManager.replicateLocalBackup({
          fileName: local2.manifest.fileName,
          actorId: 'superadmin',
        })
      );
      const failedRec = h.replicationManager
        .getReplicationHistory(10)
        .find((r) => r.fileName === local2.manifest.fileName);
      assert.ok(failedRec);
      await assert.rejects(
        () =>
          h.replicationManager.replicateLocalBackup({
            fileName: local2.manifest.fileName,
            actorId: 'superadmin',
            existingReplicationId: failedRec.replicationId,
          }),
        (err: unknown) =>
          err instanceof BackupOperationError &&
          err.code === 'REPLICATION_MAX_RETRIES_EXCEEDED'
      );
    } finally {
      h.db.close();
    }
  });

  it('5 & 6. detects remote download interruption and SHA-256 integrity mismatch without ever marking unverified backup as verified', async () => {
    const h = createTestHarness();
    try {
      configureMockRemote(h.replicationManager);
      const local = await createDatabaseBackup(h.db, h.backupDir, 'integrity-check', {
        vault: h.vault,
      });

      const rep = await h.replicationManager.replicateLocalBackup({
        fileName: local.manifest.fileName,
        actorId: 'superadmin',
      });
      assert.equal(rep.status, 'verified');

      // 5. Remote download interruption during verify
      h.transport.setOptions({ failNextGetCount: 1 });
      const interruptedVerify = await h.replicationManager.verifyRemoteBackup({
        backupId: local.manifest.backupId,
        fileName: local.manifest.fileName,
        verifyContentDownload: true,
        actorId: 'superadmin',
      });
      assert.equal(interruptedVerify.valid, false);
      assert.ok(interruptedVerify.errorCode);

      // 6. Corrupt remote bytes -> SHA-256 mismatch rejected
      h.transport.setOptions({
        failNextGetCount: 0,
        corruptDownloadKey: local.manifest.fileName,
      });
      const corruptVerify = await h.replicationManager.verifyRemoteBackup({
        backupId: local.manifest.backupId,
        fileName: local.manifest.fileName,
        verifyContentDownload: true,
        actorId: 'superadmin',
      });
      assert.equal(corruptVerify.valid, false);
      assert.equal(corruptVerify.errorCode, 'REMOTE_SHA256_MISMATCH');
      assert.notEqual(corruptVerify.downloadedSha256, local.manifest.sha256);

      // Also verify that replication with corrupted read-back never marks ledger verified
      const local2 = await createDatabaseBackup(h.db, h.backupDir, 'corrupt-upload', {
        vault: h.vault,
      });
      h.transport.setOptions({ corruptDownloadKey: local2.manifest.fileName });
      await assert.rejects(
        () =>
          h.replicationManager.replicateLocalBackup({
            fileName: local2.manifest.fileName,
            actorId: 'superadmin',
          }),
        (err: unknown) =>
          err instanceof BackupOperationError && err.code === 'REMOTE_SHA256_MISMATCH'
      );
      const rec2 = h.replicationManager
        .getReplicationHistory(10)
        .find((r) => r.backupId === local2.manifest.backupId);
      assert.equal(rec2?.status, 'failed');
      assert.equal(rec2?.verifiedAt, null);
    } finally {
      h.db.close();
    }
  });

  it('7. redacts all S3 credentials, session tokens, and SigV4 headers across errors, status DTOs, and audit logs', async () => {
    const rawErr = `Upstream failed: Authorization: AWS4-HMAC-SHA256 Credential=${MOCK_ACCESS_KEY}/20260610/us-east-1/s3/aws4_request, Signature=deadbeef key=${MOCK_SECRET_KEY} token=${MOCK_SESSION_TOKEN}`;
    const redacted = redactRemoteStorageError(rawErr, {
      accessKeyId: MOCK_ACCESS_KEY,
      secretAccessKey: MOCK_SECRET_KEY,
      sessionToken: MOCK_SESSION_TOKEN,
    });
    assert.ok(!redacted.includes(MOCK_ACCESS_KEY));
    assert.ok(!redacted.includes(MOCK_SECRET_KEY));
    assert.ok(!redacted.includes(MOCK_SESSION_TOKEN));
    assert.ok(redacted.includes('[REDACTED'));

    const h = createTestHarness();
    try {
      const status = configureMockRemote(h.replicationManager);
      const serialized = JSON.stringify(status);
      assert.ok(!serialized.includes(MOCK_ACCESS_KEY));
      assert.ok(!serialized.includes(MOCK_SECRET_KEY));
      assert.ok(!serialized.includes(MOCK_SESSION_TOKEN));
      assert.equal(status.credentialsConfigured, true);
      assert.equal(status.credentialSource, 'secret_vault');
      assert.ok(status.accessKeyHint?.includes('••••'));

      // Verify audit logs never contain raw credentials
      const auditEvents = h.auditLog.list({ limit: 50 });
      const auditSerialized = JSON.stringify(auditEvents);
      assert.ok(!auditSerialized.includes(MOCK_SECRET_KEY));
      assert.ok(!auditSerialized.includes(MOCK_SESSION_TOKEN));
      assert.ok(!auditSerialized.includes(MOCK_ACCESS_KEY));
    } finally {
      h.db.close();
    }
  });

  it('8, 9 & 10. enforces HTTPS/TLS verification, rejects invalid endpoints/buckets, blocks SSRF targets, and blocks redirects', async () => {
    const h = createTestHarness();
    try {
      // 8a. Plaintext HTTP rejected
      assert.throws(
        () =>
          validateRemoteEndpointConfig({
            endpointUrl: 'http://s3.us-east-1.amazonaws.com',
            bucket: 'valid-bucket',
            prefix: 'backups',
            region: 'us-east-1',
          }),
        (err: unknown) =>
          err instanceof BackupOperationError && err.code === 'REMOTE_TLS_REQUIRED'
      );

      // 9. Invalid endpoint URL and invalid bucket / path traversal prefix rejected
      assert.throws(
        () =>
          validateRemoteEndpointConfig({
            endpointUrl: 'not-a-valid-url',
            bucket: 'valid-bucket',
            prefix: 'backups',
            region: 'us-east-1',
          }),
        (err: unknown) =>
          err instanceof BackupOperationError && err.code === 'REMOTE_ENDPOINT_INVALID'
      );
      assert.throws(
        () =>
          validateRemoteEndpointConfig({
            endpointUrl: 'https://s3.us-east-1.amazonaws.com',
            bucket: 'INVALID_BUCKET!',
            prefix: 'backups',
            region: 'us-east-1',
          }),
        (err: unknown) =>
          err instanceof BackupOperationError && err.code === 'REMOTE_CONFIG_INVALID'
      );
      assert.throws(
        () =>
          validateRemoteEndpointConfig({
            endpointUrl: 'https://s3.us-east-1.amazonaws.com',
            bucket: 'valid-bucket',
            prefix: '../escape',
            region: 'us-east-1',
          }),
        (err: unknown) =>
          err instanceof BackupOperationError && err.code === 'REMOTE_CONFIG_INVALID'
      );

      // 8b. TLS certificate verification failure surfaced as REMOTE_TLS_VERIFICATION_FAILED
      configureMockRemote(h.replicationManager);
      h.transport.setOptions({ simulateTlsFailure: true });
      const tlsCap = await h.replicationManager.testConnectionAndCapabilities('superadmin');
      assert.equal(tlsCap.reachable, false);
      assert.equal(tlsCap.tlsVerified, false);
      assert.equal(tlsCap.errorCode, 'REMOTE_TLS_VERIFICATION_FAILED');

      // 10a. Redirect blocked
      h.transport.setOptions({ simulateTlsFailure: false, simulateRedirect: true });
      const redirectCap = await h.replicationManager.testConnectionAndCapabilities('superadmin');
      assert.equal(redirectCap.reachable, false);
      assert.equal(redirectCap.errorCode, 'REMOTE_REDIRECT_BLOCKED');

      // 10b. SSRF blocked: loopback, cloud metadata 169.254.169.254, and private RFC1918 without opt-in
      h.transport.setOptions({ simulateRedirect: false });
      const creds: RemoteCredentialsMaterial = {
        accessKeyId: MOCK_ACCESS_KEY,
        secretAccessKey: MOCK_SECRET_KEY,
        source: 'environment_variable',
      };
      for (const blockedUrl of [
        'https://127.0.0.1:9000',
        'https://localhost:9000',
        'https://169.254.169.254',
        'https://minio.internal.corp:9000',
      ]) {
        const cfg: RemoteBackupStorageConfig = {
          enabled: true,
          providerType: 's3_compatible',
          endpointUrl: blockedUrl,
          region: 'us-east-1',
          bucket: 'sovaeye-dr-test',
          prefix: 'sovaeye-backups',
          forcePathStyle: true,
          allowPrivateNetwork: false,
          allowedInternalHosts: [],
          allowedPrivateIpv4Cidrs: [],
          connectTimeoutMs: 5000,
          requestTimeoutMs: 10000,
          maxTransferBytes: 50 * 1024 * 1024,
          maxRetryAttempts: 2,
          updatedAt: null,
          updatedBy: null,
        };
        const provider = new S3CompatibleBackupProvider({
          config: cfg,
          credentials: creds,
          dnsResolver: PUBLIC_DNS_RESOLVER,
          transport: h.transport,
        });
        await assert.rejects(
          () => provider.listObjects('sovaeye-backups/'),
          (err: unknown) =>
            err instanceof BackupOperationError && err.code === 'REMOTE_SSRF_BLOCKED',
          `Expected SSRF block for ${blockedUrl}`
        );
      }

      // 10c. Approved private endpoint succeeds when explicitly allowlisted
      const allowedPrivateCfg: RemoteBackupStorageConfig = {
        enabled: true,
        providerType: 's3_compatible',
        endpointUrl: 'https://minio.internal.corp:9000',
        region: 'us-east-1',
        bucket: 'sovaeye-dr-test',
        prefix: 'sovaeye-backups',
        forcePathStyle: true,
        allowPrivateNetwork: true,
        allowedInternalHosts: ['minio.internal.corp'],
        allowedPrivateIpv4Cidrs: ['10.20.30.40/32'],
        connectTimeoutMs: 5000,
        requestTimeoutMs: 10000,
        maxTransferBytes: 50 * 1024 * 1024,
        maxRetryAttempts: 2,
        updatedAt: null,
        updatedBy: null,
      };
      const privateProvider = new S3CompatibleBackupProvider({
        config: allowedPrivateCfg,
        credentials: creds,
        dnsResolver: PUBLIC_DNS_RESOLVER,
        transport: h.transport,
      });
      const privateCaps = await privateProvider.detectCapabilities();
      assert.equal(privateCaps.reachable, true);
      assert.equal(privateCaps.bucketAccessible, true);
    } finally {
      h.db.close();
    }
  });

  it('11. prevents duplicate object overwrites using HeadObject pre-check and If-None-Match', async () => {
    const h = createTestHarness();
    try {
      configureMockRemote(h.replicationManager);
      const local = await createDatabaseBackup(h.db, h.backupDir, 'no-overwrite', {
        vault: h.vault,
      });

      const first = await h.replicationManager.replicateLocalBackup({
        fileName: local.manifest.fileName,
        actorId: 'superadmin',
      });
      assert.equal(first.status, 'verified');

      // Direct provider upload to the same key with allowOverwrite: false must reject
      const provider = new S3CompatibleBackupProvider({
        config: {
          enabled: true,
          providerType: 's3_compatible',
          endpointUrl: 'https://s3.us-east-1.amazonaws.com',
          region: 'us-east-1',
          bucket: h.bucket,
          prefix: 'sovaeye-backups',
          forcePathStyle: true,
          allowPrivateNetwork: false,
          allowedInternalHosts: [],
          allowedPrivateIpv4Cidrs: [],
          connectTimeoutMs: 5000,
          requestTimeoutMs: 10000,
          maxTransferBytes: 50 * 1024 * 1024,
          maxRetryAttempts: 2,
          updatedAt: null,
          updatedBy: null,
        },
        credentials: {
          accessKeyId: MOCK_ACCESS_KEY,
          secretAccessKey: MOCK_SECRET_KEY,
          source: 'environment_variable',
        },
        dnsResolver: PUBLIC_DNS_RESOLVER,
        transport: h.transport,
      });

      await assert.rejects(
        () =>
          provider.uploadObject({
            key: first.artifactKey,
            body: Buffer.from('tampered-overwrite'),
            contentType: 'application/x-sqlite3',
            sha256: crypto.createHash('sha256').update('tampered-overwrite').digest('hex'),
            allowOverwrite: false,
          }),
        (err: unknown) =>
          err instanceof BackupOperationError && err.code === 'REMOTE_OBJECT_ALREADY_EXISTS'
      );
    } finally {
      h.db.close();
    }
  });

  it('12. enforces safe independent remote retention (protects latest good & Object Lock, reports unsupported capabilities honestly, fails safely on metadata error)', async () => {
    const h = createTestHarness({
      versioningStatus: 'Enabled',
      objectLockEnabled: true,
    });
    try {
      configureMockRemote(h.replicationManager);

      // Replicate 3 verified backups
      const b1 = await createDatabaseBackup(h.db, h.backupDir, 'ret-1', {
        vault: h.vault,
      });
      const r1 = await h.replicationManager.replicateLocalBackup({
        fileName: b1.manifest.fileName,
        actorId: 'superadmin',
      });
      // Lock b1 with Object Lock COMPLIANCE retain-until in future
      const obj1 = h.transport.objects.get(r1.artifactKey);
      assert.ok(obj1);
      obj1.objectLockMode = 'COMPLIANCE';
      obj1.objectLockRetainUntilDate = new Date(Date.now() + 86_400_000 * 30).toISOString();

      await new Promise((r) => setTimeout(r, 15));
      const b2 = await createDatabaseBackup(h.db, h.backupDir, 'ret-2', {
        vault: h.vault,
      });
      await h.replicationManager.replicateLocalBackup({
        fileName: b2.manifest.fileName,
        actorId: 'superadmin',
      });

      await new Promise((r) => setTimeout(r, 15));
      const b3 = await createDatabaseBackup(h.db, h.backupDir, 'ret-3', {
        vault: h.vault,
      });
      await h.replicationManager.replicateLocalBackup({
        fileName: b3.manifest.fileName,
        actorId: 'superadmin',
      });

      // Policy: keep max 1 backup -> b3 protected as latest verified, b1 skipped due to Object Lock, b2 deleted
      h.replicationManager.updateRemoteRetentionPolicy(
        {
          enabled: true,
          maxBackupCount: 1,
          maxBackupAgeDays: 90,
          maxTotalBytes: 1024 * 1024 * 1024,
        },
        'superadmin'
      );

      // Dry-run preview must not delete anything
      const preview = await h.replicationManager.evaluateRemoteRetention({
        dryRun: true,
        actorId: 'superadmin',
      });
      assert.equal(preview.dryRun, true);
      assert.equal(preview.deletedBackups.length, 1);
      assert.equal(preview.deletedBackups[0], b2.manifest.fileName);
      assert.equal(preview.lockedSkippedBackups.length, 1);
      assert.equal(preview.lockedSkippedBackups[0].backupId, b1.manifest.backupId);
      assert.ok(preview.protectedBackupIds.includes(b3.manifest.backupId));
      assert.ok(preview.versioningNotice.toLowerCase().includes('delete marker'));

      // Real apply removes only b2, retains b3 (latest) and b1 (Object Lock)
      const applied = await h.replicationManager.evaluateRemoteRetention({
        dryRun: false,
        actorId: 'superadmin',
      });
      assert.equal(applied.deletedBackups.length, 1);
      assert.equal(applied.deletedBackups[0], b2.manifest.fileName);
      assert.equal(applied.lockedSkippedBackups.length, 1);
      assert.equal(applied.retainedCount, 2);

      // Honest capability reporting when server returns 501 NotImplemented
      h.transport.setOptions({
        versioningStatus: 'Unsupported',
        objectLockEnabled: 'Unsupported',
      });
      const unsupCaps = await h.replicationManager.testConnectionAndCapabilities('superadmin');
      assert.equal(unsupCaps.versioningStatus, 'unsupported');
      assert.equal(unsupCaps.objectLockStatus, 'unsupported');
      assert.ok(unsupCaps.unsupportedNotes.length >= 2);

      // Fails safely if remote metadata/list unavailable
      h.transport.setOptions({ failListObjects: true });
      await assert.rejects(
        () =>
          h.replicationManager.evaluateRemoteRetention({
            dryRun: false,
            actorId: 'superadmin',
          }),
        (err: unknown) => err instanceof BackupOperationError
      );
    } finally {
      h.db.close();
    }
  });

  it('13. reconciles interrupted replications on restart and supports controlled retry without overwrite', async () => {
    const h = createTestHarness();
    try {
      configureMockRemote(h.replicationManager);
      const local = await createDatabaseBackup(h.db, h.backupDir, 'interrupted-repl', {
        vault: h.vault,
      });

      // Simulate crash mid-upload by writing an uploading ledger record
      const ledgerPath = path.join(h.backupDir, BACKUP_REPLICATION_LEDGER_FILE);
      fs.writeFileSync(
        ledgerPath,
        JSON.stringify(
          [
            {
              replicationId: 'repl_crash_01',
              backupId: local.manifest.backupId,
              fileName: local.manifest.fileName,
              localSha256: local.manifest.sha256,
              artifactKey: `sovaeye-backups/${local.manifest.backupId}/${local.manifest.fileName}`,
              manifestKey: `sovaeye-backups/${local.manifest.backupId}/${local.manifest.fileName}.manifest.json`,
              status: 'uploading',
              attempts: 1,
              maxAttempts: 3,
              startedAt: new Date().toISOString(),
              updatedAt: new Date().toISOString(),
              completedAt: null,
              verifiedAt: null,
              remoteSha256: null,
              remoteSizeBytes: null,
              remoteEtag: null,
              remoteVersionId: null,
              localPreserved: true,
              actorId: 'superadmin',
              errorCode: null,
              errorMessage: null,
            },
          ],
          null,
          2
        )
      );

      // Re-instantiate manager -> must reconcile uploading -> interrupted
      const restartedMgr = new BackupReplicationManager({
        db: h.db,
        backupDir: h.backupDir,
        auditLog: h.auditLog,
        vault: h.vault,
        restoreCoordinator: h.restoreCoordinator,
        envProvider: () => ({}),
        dnsResolver: PUBLIC_DNS_RESOLVER,
        transport: h.transport,
      });

      assert.equal(restartedMgr.recoveredInterruptedReplicationsOnBoot, 1);
      const rec = restartedMgr.getReplicationHistory(10)[0];
      assert.equal(rec.status, 'interrupted');

      // Controlled retry completes and verifies cleanly
      const completed = await restartedMgr.replicateLocalBackup({
        fileName: local.manifest.fileName,
        actorId: 'superadmin',
        existingReplicationId: rec.replicationId,
      });
      assert.equal(completed.status, 'verified');
      assert.equal(completed.attempts, 2);
      assert.equal(completed.remoteSha256, local.manifest.sha256);
    } finally {
      h.db.close();
    }
  });

  it('14. executes verified remote disaster recovery restore through Stage 9A coordinator with 0 external connections and cleans restricted staging', async () => {
    const h = createTestHarness();
    try {
      configureMockRemote(h.replicationManager);

      // Bootstrap IAM Super Admin so IAM consistency check passes
      const rt = createOperationalRuntime(
        {
          NODE_ENV: 'test',
          SOVAEYE_DB_PATH: h.dbPath,
          SOVAEYE_BACKUP_DIR: h.backupDir,
          SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
          SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
        },
        {
          enableBackupScheduler: false,
          remoteBackupDnsResolver: PUBLIC_DNS_RESOLVER,
          remoteBackupTransport: h.transport,
        }
      );
      try {
        rt.iamService.bootstrapSuperAdmin(
          {
            username: 'dradmin',
            displayName: 'DR Admin',
            password: STRONG_PW,
          },
          'cli'
        );
        rt.db.setSetting('organization_display_name', 'Before DR Snapshot');

        // Re-configure remote on rt
        configureMockRemote(rt.backupReplicationManager);

        // Create & replicate verified backup
        const snap = await createDatabaseBackup(rt.db, h.backupDir, 'dr-golden', {
          vault: rt.secretVault,
        });
        const rep = await rt.backupReplicationManager.replicateLocalBackup({
          fileName: snap.manifest.fileName,
          actorId: 'dradmin',
        });
        assert.equal(rep.status, 'verified');

        // Mutate live database AND remove local backup file to prove pure remote DR recovery!
        rt.db.setSetting('organization_display_name', 'Corrupted Post-Incident State');
        fs.unlinkSync(snap.backupPath);
        fs.unlinkSync(snap.manifestPath);
        assert.equal(listDatabaseBackups(h.backupDir).length, 0);

        // Preflight remote restore
        const preflight = await rt.backupReplicationManager.preflightRemoteRestore({
          backupId: snap.manifest.backupId,
          fileName: snap.manifest.fileName,
          actorId: 'dradmin',
        });
        assert.equal(preflight.ready, true);
        assert.equal(preflight.source, 'remote');
        assert.equal(preflight.downloadedSha256, snap.manifest.sha256);

        // Wrong confirmation phrase rejected
        await assert.rejects(
          () =>
            rt.backupReplicationManager.executeRemoteRestore({
              backupId: snap.manifest.backupId,
              fileName: snap.manifest.fileName,
              confirmPhrase: 'WRONG',
              actorId: 'dradmin',
            }),
          (err: unknown) =>
            err instanceof BackupOperationError &&
            err.code === 'RESTORE_CONFIRMATION_REQUIRED'
        );

        // Execute verified remote restore
        const restored = await rt.backupReplicationManager.executeRemoteRestore({
          backupId: snap.manifest.backupId,
          fileName: snap.manifest.fileName,
          confirmPhrase: 'CONFIRM_RESTORE',
          actorId: 'dradmin',
        });
        assert.equal(restored.restored, true);
        assert.equal(restored.source, 'remote');
        assert.equal(restored.postRestoreSummary.externalConnectionsInitiated, false);
        assert.ok(restored.preRestoreFileName);
        assert.equal(
          rt.db.getSetting('organization_display_name'),
          'Before DR Snapshot'
        );

        // Verify restricted staging directory has no leftover files
        const stagingDir = path.join(h.backupDir, '.remote-restore-staging');
        if (fs.existsSync(stagingDir)) {
          assert.equal(fs.readdirSync(stagingDir).length, 0);
        }

        // Verify SecretVault incompatibility blocks remote restore if master key is wrong
        const wrongKeyVault = new ProviderSecretVault(() => ({
          SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_B,
        }));
        const aiBlob = rt.secretVault.encryptSecret(
          ["sk", "-remote-secret-key-9999"].join(''),
          'sovaeye:ai_provider:v1:aip_dr_1:openai'
        );
        const now = new Date().toISOString();
        rt.db
          .getConnection()
          .prepare(
            `INSERT INTO ai_providers (
               id, name, provider_type, base_url, model, timeout_ms, max_output_tokens,
               enabled, is_default, api_key_ciphertext, api_key_iv, api_key_auth_tag,
               api_key_fingerprint, api_key_masked_hint, api_key_updated_at,
               health_status, created_at, updated_at
             ) VALUES ('aip_dr_1', 'DR OpenAI', 'openai', 'https://api.openai.com/v1', 'gpt-4o-mini',
                       30000, 2048, 1, 1, ?, ?, ?, ?, 'sk-••••9999', ?, 'healthy', ?, ?)`
          )
          .run(
            aiBlob.ciphertextHex,
            aiBlob.ivHex,
            aiBlob.authTagHex,
            aiBlob.keyFingerprint,
            now,
            now,
            now
          );
        const encSnap = await createDatabaseBackup(rt.db, h.backupDir, 'dr-encrypted', {
          vault: rt.secretVault,
        });
        await rt.backupReplicationManager.replicateLocalBackup({
          fileName: encSnap.manifest.fileName,
          actorId: 'dradmin',
        });

        const wrongKeyCoord = new BackupRestoreCoordinator({
          db: rt.db,
          backupDir: h.backupDir,
          auditLog: rt.auditLog,
          vault: wrongKeyVault,
        });
        const wrongKeyMgr = new BackupReplicationManager({
          db: rt.db,
          backupDir: h.backupDir,
          auditLog: rt.auditLog,
          vault: wrongKeyVault,
          restoreCoordinator: wrongKeyCoord,
          envProvider: () => ({
            SOVAEYE_BACKUP_S3_ENDPOINT: 'https://s3.us-east-1.amazonaws.com',
            SOVAEYE_BACKUP_S3_REGION: 'us-east-1',
            SOVAEYE_BACKUP_S3_BUCKET: h.bucket,
            SOVAEYE_BACKUP_S3_PREFIX: 'sovaeye-backups',
            SOVAEYE_BACKUP_S3_ACCESS_KEY_ID: MOCK_ACCESS_KEY,
            SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY: MOCK_SECRET_KEY,
          }),
          dnsResolver: PUBLIC_DNS_RESOLVER,
          transport: h.transport,
        });
        const blockedPreflight = await wrongKeyMgr.preflightRemoteRestore({
          backupId: encSnap.manifest.backupId,
          fileName: encSnap.manifest.fileName,
          actorId: 'dradmin',
        });
        assert.equal(blockedPreflight.ready, false);
        assert.ok(
          blockedPreflight.blockers.some((b) =>
            b.toLowerCase().includes('secretvault')
          )
        );
      } finally {
        rt.shutdown();
      }
    } finally {
      h.db.close();
    }
  });

  it('15. enforces RBAC least privilege across Stage 9B HTTP routes (non-Super Admin blocked on remote restore and destructive remote retention)', async () => {
    const root = makeTempDir();
    const transport = new DeterministicMockS3Transport({
      bucket: 'sovaeye-rbac-test',
      versioningStatus: 'Enabled',
    });
    const rt = createOperationalRuntime(
      {
        NODE_ENV: 'test',
        SOVAEYE_DB_PATH: path.join(root, 'rbac.sqlite'),
        SOVAEYE_BACKUP_DIR: path.join(root, 'backups'),
        SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
        SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
      },
      {
        enableBackupScheduler: false,
        remoteBackupDnsResolver: PUBLIC_DNS_RESOLVER,
        remoteBackupTransport: transport,
      }
    );

    const app = express();
    app.use(express.json());
    const guards = createRbacGuards(rt.iamService, rt.auditLog);
    app.use('/api/auth', createAuthRouter({ iamService: rt.iamService, guards }));

    const authz = (
      perm: PermissionKey,
      req: express.Request,
      res: express.Response
    ): boolean => {
      let ok = false;
      guards.requirePermission(perm)(req, res, () => {
        ok = true;
      });
      return ok;
    };

    app.get('/api/ops/backups/schedule', (req, res) => {
      if (!authz('backups.view', req, res)) return;
      res.json({ status: rt.backupScheduler.getStatus() });
    });
    app.put('/api/ops/backups/schedule', (req, res) => {
      if (!authz('backups.create', req, res)) return;
      if (!authz('system.operations.manage', req, res)) return;
      const cfg = rt.backupScheduler.updateConfig(req.body ?? {}, 'actor');
      res.json({ config: cfg });
    });
    app.post('/api/ops/backups/remote/retention/apply', async (req, res) => {
      const dryRun = Boolean(req.body?.dryRun);
      const ok = dryRun
        ? authz('backups.view', req, res)
        : authz('backups.restore', req, res);
      if (!ok) return;
      res.json({ ok: true, dryRun });
    });
    app.post('/api/ops/backups/remote/:backupId/restore', (req, res) => {
      if (!authz('backups.restore', req, res)) return;
      res.json({ ok: true });
    });

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const superUser = rt.iamService.bootstrapSuperAdmin(
        {
          username: 'super9b',
          displayName: 'Super 9B',
          password: STRONG_PW,
        },
        'cli'
      );
      const adminRole = rt.iamService
        .listRoles()
        .find((r) => r.slug === 'administrator');
      const auditorRole = rt.iamService
        .listRoles()
        .find((r) => r.slug === 'auditor');
      assert.ok(adminRole && auditorRole);

      rt.iamService.createUser(superUser.actor, {
        username: 'admin9b',
        displayName: 'Admin 9B',
        password: STRONG_PW,
        roleIds: [adminRole.id],
        mustChangePassword: false,
      });
      rt.iamService.createUser(superUser.actor, {
        username: 'auditor9b',
        displayName: 'Auditor 9B',
        password: STRONG_PW,
        roleIds: [auditorRole.id],
        mustChangePassword: false,
      });

      const superToken = rt.iamService.login({
        username: 'super9b',
        password: STRONG_PW,
      }).sessionToken;
      const adminToken = rt.iamService.login({
        username: 'admin9b',
        password: STRONG_PW,
      }).sessionToken;
      const auditorToken = rt.iamService.login({
        username: 'auditor9b',
        password: STRONG_PW,
      }).sessionToken;

      // Auditor can view schedule & dry-run preview, but gets 403 on schedule update & remote restore
      const audView = await fetch(`${base}/api/ops/backups/schedule`, {
        headers: { Authorization: `Bearer ${auditorToken}` },
      });
      assert.equal(audView.status, 200);

      const audUpdate = await fetch(`${base}/api/ops/backups/schedule`, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${auditorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ enabled: true }),
      });
      assert.equal(audUpdate.status, 403);

      // Administrator (non-Super Admin) can update schedule & preview remote retention,
      // but MUST receive 403 on destructive remote retention and remote restore
      const admUpdate = await fetch(`${base}/api/ops/backups/schedule`, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${adminToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ enabled: true, frequency: 'daily', hour: 3, minute: 0 }),
      });
      assert.equal(admUpdate.status, 200);

      const admDryRun = await fetch(`${base}/api/ops/backups/remote/retention/apply`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ dryRun: true }),
      });
      assert.equal(admDryRun.status, 200);

      const admDestructiveRet = await fetch(
        `${base}/api/ops/backups/remote/retention/apply`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${adminToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ dryRun: false }),
        }
      );
      assert.equal(admDestructiveRet.status, 403);

      const admRemoteRestore = await fetch(
        `${base}/api/ops/backups/remote/bkp_001/restore`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${adminToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirmPhrase: 'CONFIRM_RESTORE' }),
        }
      );
      assert.equal(admRemoteRestore.status, 403);

      // Super Admin allowed on destructive remote retention & remote restore
      const supRemoteRestore = await fetch(
        `${base}/api/ops/backups/remote/bkp_001/restore`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${superToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirmPhrase: 'CONFIRM_RESTORE' }),
        }
      );
      assert.equal(supRemoteRestore.status, 200);
    } finally {
      server.close();
      rt.shutdown();
    }
  });

  it('16. supports Stage 9B CLI commands (schedule-status, run-scheduled, replication-history) and rejects credentials passed via CLI flags', () => {
    const root = makeTempDir();
    const dbPath = path.join(root, 'cli.sqlite');
    const backupDir = path.join(root, 'backups');
    const env = {
      ...process.env,
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
    };

    // Seed DB first
    const initDb = new OperationalDatabase({ dbPath });
    initDb.close();

    // Reject credential passed on CLI command line
    assert.throws(() => {
      execFileSync(
        'npx',
        ['--yes', 'tsx', 'scripts/backup-cli.ts', 'schedule-status', '--secret-key', 'leak123'],
        { cwd: process.cwd(), env, encoding: 'utf8', stdio: 'pipe' }
      );
    });

    // schedule-status succeeds and returns structured JSON
    const statusOut = execFileSync(
      'npx',
      ['--yes', 'tsx', 'scripts/backup-cli.ts', 'schedule-status'],
      { cwd: process.cwd(), env, encoding: 'utf8', stdio: 'pipe' }
    );
    const statusJson = JSON.parse(statusOut);
    assert.equal(statusJson.ok, true);
    assert.equal(typeof statusJson.schedule.config.timezone, 'string');
    assert.equal(Array.isArray(statusJson.schedule.recentRuns), true);

    // run-scheduled creates verified snapshot
    const runOut = execFileSync(
      'npx',
      ['--yes', 'tsx', 'scripts/backup-cli.ts', 'run-scheduled', '--label', 'cli-sched'],
      { cwd: process.cwd(), env, encoding: 'utf8', stdio: 'pipe' }
    );
    const runJson = JSON.parse(runOut);
    assert.equal(runJson.ok, true);
    assert.equal(runJson.run.status, 'succeeded');
    assert.ok(String(runJson.run.fileName).includes('cli-sched'));

    // replication-history returns durable ledger array
    const histOut = execFileSync(
      'npx',
      ['--yes', 'tsx', 'scripts/backup-cli.ts', 'replication-history', '--limit', '10'],
      { cwd: process.cwd(), env, encoding: 'utf8', stdio: 'pipe' }
    );
    const histJson = JSON.parse(histOut);
    assert.equal(histJson.ok, true);
    assert.equal(Array.isArray(histJson.history), true);
  });
});
