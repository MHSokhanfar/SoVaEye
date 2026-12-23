import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  AssessmentLifecycleError,
  AssessmentLifecycleManager,
  AuditLogService,
  createDatabaseBackup,
  createOperationalRuntime,
  DatabaseCorruptionError,
  exportSanitizedConfiguration,
  OperationalDatabase,
  restoreDatabaseBackup,
  validateRuntimeConfig,
  verifyDatabaseBackup,
} from './index';
import {
  hashSessionToken,
  OperatorAuthService,
} from '../infrastructure/operatorAuth';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'sovaeye-7i-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // Best-effort temp cleanup
    }
  }
});

describe('Stage 7I — Operational Readiness, Security & Reliability Suite', () => {
  it('1. Application restart & persistence: auth hash, sessions, profiles, env creds, assessments, findings, settings & audit survive restart while ephemeral secrets do not', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'ops.sqlite');
    const envVarName = 'SOVAEYE_TEST_PERSIST_TOKEN_7I';
    process.env[envVarName] = 'env-secret-value-not-stored-in-sqlite';

    try {
      const rt1 = createOperationalRuntime({
        NODE_ENV: 'development',
        SOVAEYE_DB_PATH: dbPath,
        SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
      });

      const session = rt1.operatorAuth.claimInitialPasscode(
        'ops-admin@corp.local',
        'StrongPilotPass#2026'
      );
      assert.equal(rt1.operatorAuth.getStatus().mode, 'claimed_persistent');

      // Create 1 env-backed credential (persists metadata only) and 1 ephemeral credential (memory only)
      const envCred = rt1.credentialManager.createReference({
        label: 'Cloud API Env Token',
        category: 'api_token',
        storageBackend: 'environment_variable',
        envVarName,
        allowedPlatforms: ['cloud_platforms'],
      });
      const ephemCred = rt1.credentialManager.createReference({
        label: 'Ephemeral Scratch Token',
        category: 'api_token',
        storageBackend: 'ephemeral_memory',
        secretValue: 'ephemeral-only-never-on-disk-99999',
        allowedPlatforms: ['cloud_platforms'],
      });

      // Create persistent connection profile referencing envCred
      const profile = rt1.connectionProfiles.create({
        displayName: 'Pilot Cloud Read-Only',
        platformFamily: 'cloud_platforms',
        adapterId: 'https_rest_baseline',
        targetHost: 'api.pilot.example.com',
        basePath: '/api/v1/status',
        connectionMethod: 'https_rest',
        port: 443,
        credentialRefId: envCred.id,
        tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
        connectionTimeoutMs: 10000,
        allowedOperations: ['validate_connection', 'collect_readonly_metadata'],
        authorizationScope: 'api.pilot.example.com',
      });

      // Persist an assessment with findings
      const run = await rt1.assessmentManager.execute({
        targetUrl: 'https://pilot-app.example.com',
        profile: 'passive',
        actorId: 'ops-admin@corp.local',
        correlationId: 'corr-restart-1',
        runner: async () => ({
          assessment_scope: {
            target_url: 'https://pilot-app.example.com',
            scan_profile: 'passive',
          },
          scan_statistics: {
            scanners_executed: ['security_headers', 'tls_check'],
            scanners_failed: [],
          },
          findings: [
            {
              id: 'HDR-001',
              fingerprint: 'fp-hdr-001',
              scanner_name: 'security_headers',
              category: 'Security Headers',
              severity: 'Medium',
              status: 'confirmed',
              result_status: 'DETECTED',
              affected_url: 'https://pilot-app.example.com',
              title: 'Missing Content-Security-Policy header',
            },
          ],
        }),
      });

      rt1.db.setSetting('default_profile', 'passive', 'ops-admin@corp.local');

      // Ensure raw secret values and raw session tokens are NOT present in SQLite file bytes
      await rt1.shutdown('TEST_RESTART');
      const rawDbBytes = fs.readFileSync(dbPath).toString('latin1');
      assert.equal(rawDbBytes.includes('ephemeral-only-never-on-disk-99999'), false);
      assert.equal(rawDbBytes.includes('env-secret-value-not-stored-in-sqlite'), false);
      assert.equal(rawDbBytes.includes('StrongPilotPass#2026'), false);
      assert.equal(rawDbBytes.includes(session.token), false);

      // Reopen a completely fresh runtime instance on the same SQLite file
      const rt2 = createOperationalRuntime({
        NODE_ENV: 'development',
        SOVAEYE_DB_PATH: dbPath,
        SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
      });

      // Existing session token survives restart!
      const verified = rt2.operatorAuth.verifyBearerHeader(`Bearer ${session.token}`);
      assert.deepEqual(verified, { operatorId: 'ops-admin@corp.local' });

      // Claimed passcode survives restart for fresh login!
      const newLogin = rt2.operatorAuth.login(
        'ops-admin@corp.local',
        'StrongPilotPass#2026'
      );
      assert.ok(newLogin.token.length >= 32);

      // Connection profile & env credential metadata survive; ephemeral credential does NOT!
      assert.ok(rt2.connectionProfiles.get(profile.id));
      assert.ok(rt2.credentialManager.getReference(envCred.id));
      assert.equal(rt2.credentialManager.getReference(ephemCred.id), undefined);

      // Assessment, findings, settings & audit events survive restart
      const persisted = rt2.assessmentManager.getAssessment(run.assessmentId);
      assert.ok(persisted);
      assert.equal(persisted.status, 'completed');
      assert.equal(persisted.findingsCount, 1);
      assert.equal(rt2.db.getSetting('default_profile'), 'passive');
      assert.ok(rt2.auditLog.list().length >= 3);

      await rt2.shutdown('TEST_CLEANUP');
    } finally {
      delete process.env[envVarName];
    }
  });

  it('2. Session expiration & logout invalidation across restarts; raw token never stored in DB', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'sessions.sqlite');
    const db1 = new OperationalDatabase({ dbPath });

    const auth1 = new OperatorAuthService({ db: db1, sessionTtlMs: 40 });
    const shortSession = auth1.claimInitialPasscode('op@corp.local', 'ValidPass#1234');
    assert.ok(auth1.verifyBearerHeader(`Bearer ${shortSession.token}`));

    // Confirm SQLite stores SHA-256 hash, NOT raw token
    const row = db1
      .getConnection()
      .prepare('SELECT token_hash FROM operator_sessions LIMIT 1')
      .get() as { token_hash: string };
    assert.equal(row.token_hash, hashSessionToken(shortSession.token));
    assert.notEqual(row.token_hash, shortSession.token);

    // Wait for short TTL to expire
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(auth1.verifyBearerHeader(`Bearer ${shortSession.token}`), null);

    // Issue longer session, log out, then verify revoked across restart
    const authLong = new OperatorAuthService({ db: db1, sessionTtlMs: 60_000 });
    const longSession = authLong.login('op@corp.local', 'ValidPass#1234');
    assert.ok(authLong.verifyBearerHeader(`Bearer ${longSession.token}`));

    const logoutRes = authLong.logoutBearerHeader(`Bearer ${longSession.token}`);
    assert.equal(logoutRes.revoked, true);
    assert.equal(authLong.verifyBearerHeader(`Bearer ${longSession.token}`), null);
    db1.close();

    const db2 = new OperationalDatabase({ dbPath });
    const auth2 = new OperatorAuthService({ db: db2 });
    assert.equal(auth2.verifyBearerHeader(`Bearer ${longSession.token}`), null);
    db2.close();
  });

  it('3 & 4. Unauthorized tokens, auth bypass attempts, brute-force lockout (429), and append-only audit log', () => {
    const db = new OperationalDatabase({ dbPath: ':memory:' });
    const auth = new OperatorAuthService({
      db,
      maxFailedAttempts: 3,
      lockoutWindowMs: 60_000,
      lockoutDurationMs: 5_000,
    });

    auth.claimInitialPasscode('op@corp.local', 'CorrectPass#9999');

    // Forged / malformed / missing bearer headers rejected
    assert.equal(auth.verifyBearerHeader(undefined), null);
    assert.equal(auth.verifyBearerHeader('Basic dXNlcjpwYXNz'), null);
    assert.equal(auth.verifyBearerHeader('Bearer short'), null);
    assert.equal(
      auth.verifyBearerHeader(`Bearer ${'a'.repeat(43)}`),
      null
    );

    // Second claim attempt blocked with 409
    assert.throws(
      () => auth.claimInitialPasscode('attacker@evil.test', 'HijackPass#1234'),
      (err: any) => err?.statusCode === 409 && err?.code === 'PASSCODE_ALREADY_CLAIMED'
    );

    // 3 failed logins trigger 429 lockout for clientKey
    for (let i = 0; i < 3; i++) {
      assert.throws(
        () => auth.login('op@corp.local', 'WrongPass!000', '10.0.0.55'),
        (err: any) => err?.statusCode === 401
      );
    }
    assert.throws(
      () => auth.login('op@corp.local', 'CorrectPass#9999', '10.0.0.55'),
      (err: any) =>
        err?.statusCode === 429 &&
        err?.code === 'AUTH_RATE_LIMITED' &&
        err?.retryAfterSeconds >= 1
    );

    // Different client IP is not locked out
    const otherClient = auth.login('op@corp.local', 'CorrectPass#9999', '10.0.0.77');
    assert.ok(otherClient.token);

    // AuditLogService exposes no update/delete methods
    const audit = new AuditLogService(db);
    assert.equal('delete' in audit, false);
    assert.equal('update' in audit, false);
    assert.equal('clear' in audit, false);

    db.close();
  });

  it('5. Audit event creation & deep secret redaction', () => {
    const db = new OperationalDatabase({ dbPath: ':memory:' });
    const audit = new AuditLogService(db);

    const created = audit.record({
      actorId: 'sec-op@corp.local',
      action: 'credential.created',
      targetResource: ["https://user:SuperSecretPwd@api.example.com?token=ghp", "_1234567890abcdef1234567890abcdef1234"].join(''),
      outcome: 'success',
      correlationId: 'corr-redact-1',
      metadata: {
        password: 'plain-password-leak',
        apiKey: ["AI", "zaSyD123456789012345678901234567890123"].join(''),
        note: ["Authorization: Bearer eyJ", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123"].join(''),
        pem: ["-----BEGIN", " PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----"].join(''),
        safeField: 'allowed-value',
      },
    });

    assert.ok(created.eventId.startsWith('aud_'));
    const rows = audit.list({ correlationId: 'corr-redact-1' });
    assert.equal(rows.length, 1);
    const serialized = JSON.stringify(rows[0]);
    assert.equal(serialized.includes('SuperSecretPwd'), false);
    assert.equal(serialized.includes('plain-password-leak'), false);
    assert.equal(serialized.includes('AIzaSyD1234567890'), false);
    assert.equal(serialized.includes('eyJhbGciOiJIUzI1Ni'), false);
    assert.equal(serialized.includes('MIIEvAIBADANBgkqhkiG9w0'), false);
    assert.equal(rows[0].metadata.safeField, 'allowed-value');
    db.close();
  });

  it('6, 7 & 8. Concurrent assessment isolation, concurrency ceiling (429), duplicate rejection (409), idempotency replay & cancellation', async () => {
    const db = new OperationalDatabase({ dbPath: ':memory:' });
    const audit = new AuditLogService(db);
    const mgr = new AssessmentLifecycleManager({
      db,
      auditLog: audit,
      maxConcurrent: 2,
      assessmentTimeoutMs: 5000,
    });

    let releaseA!: () => void;
    let releaseB!: () => void;
    const waitA = new Promise<void>((r) => {
      releaseA = r;
    });
    const waitB = new Promise<void>((r) => {
      releaseB = r;
    });

    let idA = '';
    let idB = '';
    const runA = mgr.execute({
      targetUrl: 'https://target-a.example.com',
      profile: 'passive',
      actorId: 'op1',
      correlationId: 'corr-a',
      idempotencyKey: 'idem-key-a',
      runner: async ({ assessmentId }) => {
        idA = assessmentId;
        await waitA;
        return {
          target: 'target-a',
          findings: [{ id: 'F-A', fingerprint: 'fp-a', severity: 'Low', title: 'A finding' }],
        };
      },
    });

    const runB = mgr.execute({
      targetUrl: 'https://target-b.example.com',
      profile: 'passive',
      actorId: 'op1',
      correlationId: 'corr-b',
      runner: async ({ assessmentId, signal }) => {
        idB = assessmentId;
        await new Promise<void>((resolve, reject) => {
          signal.addEventListener('abort', () => reject(new Error('ABORTED')), { once: true });
          waitB.then(resolve);
        });
        return { target: 'target-b', findings: [] };
      },
    });

    // Give both async runners a tick to enter running state
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(mgr.getActiveCount(), 2);

    // Duplicate active target+profile -> 409
    await assert.rejects(
      () =>
        mgr.execute({
          targetUrl: 'https://target-a.example.com/',
          profile: 'passive',
          actorId: 'op1',
          correlationId: 'corr-dup',
          runner: async () => ({ findings: [] }),
        }),
      (err: unknown) =>
        err instanceof AssessmentLifecycleError &&
        err.statusCode === 409 &&
        err.code === 'DUPLICATE_ASSESSMENT_IN_PROGRESS'
    );

    // 3rd distinct target while maxConcurrent=2 -> 429
    await assert.rejects(
      () =>
        mgr.execute({
          targetUrl: 'https://target-c.example.com',
          profile: 'passive',
          actorId: 'op1',
          correlationId: 'corr-cap',
          runner: async () => ({ findings: [] }),
        }),
      (err: unknown) =>
        err instanceof AssessmentLifecycleError &&
        err.statusCode === 429 &&
        err.code === 'TOO_MANY_CONCURRENT_ASSESSMENTS'
    );

    // Cancel B while running -> transitions to 'cancelled'
    const cancelResult = mgr.cancel(idB, 'op1', 'corr-cancel-b');
    assert.equal(cancelResult.cancelled, true);
    await assert.rejects(
      () => runB,
      (err: unknown) =>
        err instanceof AssessmentLifecycleError && err.code === 'ASSESSMENT_CANCELLED'
    );
    assert.equal(mgr.getAssessment(idB)?.status, 'cancelled');

    // Complete A and verify isolation & idempotency replay
    releaseA();
    const resA = await runA;
    assert.equal(resA.status, 'completed');
    assert.equal(resA.replayedFromIdempotencyKey, false);
    assert.equal(resA.report.target, 'target-a');
    assert.equal(mgr.getActiveCount(), 0);

    // Re-submit with same completed idempotency key -> replays without executing runner
    let runnerCalled = false;
    const replayA = await mgr.execute({
      targetUrl: 'https://target-a.example.com',
      profile: 'passive',
      actorId: 'op1',
      correlationId: 'corr-replay',
      idempotencyKey: 'idem-key-a',
      runner: async () => {
        runnerCalled = true;
        return { findings: [] };
      },
    });
    assert.equal(runnerCalled, false);
    assert.equal(replayA.replayedFromIdempotencyKey, true);
    assert.equal(replayA.assessmentId, idA);

    releaseB();
    db.close();
  });

  it('9. Failed assessment cleanup, timeout enforcement, and orphaned-run recovery on restart', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'recovery.sqlite');
    const db1 = new OperationalDatabase({ dbPath });
    const audit1 = new AuditLogService(db1);
    const mgr1 = new AssessmentLifecycleManager({
      db: db1,
      auditLog: audit1,
      maxConcurrent: 1,
      assessmentTimeoutMs: 50,
    });

    // Runner throws -> slot cleaned up & row marked failed
    await assert.rejects(
      () =>
        mgr1.execute({
          targetUrl: 'https://fail.example.com',
          profile: 'passive',
          actorId: 'op',
          correlationId: 'corr-fail',
          runner: async () => {
            throw new Error('Upstream failure with Bearer secret_token_12345');
          },
        }),
      /Upstream failure/
    );
    assert.equal(mgr1.getActiveCount(), 0);
    const failedList = mgr1.listAssessments({ status: 'failed' });
    assert.equal(failedList.length, 1);
    assert.equal(failedList[0].errorMessage?.includes('secret_token_12345'), false);

    // Timeout enforcement -> row marked timed_out & slot released
    await assert.rejects(
      () =>
        mgr1.execute({
          targetUrl: 'https://slow.example.com',
          profile: 'passive',
          actorId: 'op',
          correlationId: 'corr-slow',
          runner: async ({ signal }) => {
            await new Promise<void>((_resolve, reject) => {
              signal.addEventListener('abort', () => reject(new Error('TIMED_OUT')), {
                once: true,
              });
            });
            return { findings: [] };
          },
        }),
      (err: unknown) =>
        err instanceof AssessmentLifecycleError &&
        err.statusCode === 504 &&
        err.code === 'ASSESSMENT_TIMEOUT'
    );
    assert.equal(mgr1.getActiveCount(), 0);
    assert.equal(mgr1.listAssessments({ status: 'timed_out' }).length, 1);

    // Simulate an abrupt crash leaving an orphaned 'running' row in SQLite
    db1
      .getConnection()
      .prepare(
        `INSERT INTO assessments (
           id, correlation_id, target_url, normalized_target_key, profile, status, created_at
         ) VALUES ('asmt_orphan_1', 'corr-orphan', 'https://orphan.example.com', 'https://orphan.example.com/', 'passive', 'running', ?)`
      )
      .run(new Date().toISOString());
    db1.close();

    // Boot fresh runtime -> automatically transitions orphan to failed (INTERRUPTED_BY_RESTART)
    const rt2 = createOperationalRuntime({
      NODE_ENV: 'development',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
    });
    assert.equal(rt2.recoveredOrphansOnBoot, 1);
    const recovered = rt2.assessmentManager.getAssessment('asmt_orphan_1');
    assert.equal(recovered?.status, 'failed');
    assert.equal(recovered?.errorCode, 'INTERRUPTED_BY_RESTART');
    await rt2.shutdown('TEST_END');
  });

  it('10. Database interruption, transaction rollback, and corruption detection', () => {
    const dir = makeTempDir();
    const corruptPath = path.join(dir, 'corrupt.sqlite');
    fs.writeFileSync(corruptPath, 'NOT A VALID SQLITE DATABASE FILE CORRUPT BYTES 0xDEAD');

    assert.throws(
      () => new OperationalDatabase({ dbPath: corruptPath }),
      (err: unknown) => err instanceof DatabaseCorruptionError
    );

    // Verify failed transaction rolls back cleanly leaving prior rows intact
    const txPath = path.join(dir, 'tx.sqlite');
    const db = new OperationalDatabase({ dbPath: txPath });
    db.setSetting('stable_key', 'original_value');
    assert.throws(() => {
      db.runInTransaction(() => {
        db.setSetting('stable_key', 'mutated_value');
        throw new Error('Simulated mid-transaction crash');
      });
    }, /Simulated mid-transaction crash/);
    assert.equal(db.getSetting('stable_key'), 'original_value');
    assert.equal(db.runIntegrityCheck().ok, true);
    db.close();
  });

  it('11. Backup creation, SHA-256 tamper detection, and full restore verification', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'live.sqlite');
    const backupDir = path.join(dir, 'backups');

    const rt1 = createOperationalRuntime({
      NODE_ENV: 'development',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
    });
    rt1.db.setSetting('pilot_label', 'before-backup', 'op@corp.local');
    const run = await rt1.assessmentManager.execute({
      targetUrl: 'https://backup-check.example.com',
      profile: 'passive',
      actorId: 'op@corp.local',
      correlationId: 'corr-bkp',
      runner: async () => ({
        findings: [{ id: 'BKP-1', fingerprint: 'fp-bkp-1', severity: 'High', title: 'Keep me' }],
      }),
    });

    const { backupPath, manifest } = await createDatabaseBackup(rt1.db, backupDir, 'stage7i');
    assert.equal(manifest.integrityCheck, 'ok');
    assert.ok(manifest.sha256.length === 64);
    assert.ok(manifest.excludedData.length >= 3);

    // Valid verification passes; wrong SHA fails
    assert.equal(verifyDatabaseBackup(backupPath, manifest.sha256).valid, true);
    assert.equal(verifyDatabaseBackup(backupPath, '0'.repeat(64)).valid, false);

    // Mutate live DB after backup (delete assessment and overwrite setting)
    rt1.db.setSetting('pilot_label', 'corrupted-post-backup', 'op@corp.local');
    rt1.assessmentManager.deleteAssessment(run.assessmentId, 'op@corp.local', 'corr-del');
    assert.equal(rt1.assessmentManager.getAssessment(run.assessmentId), null);

    // Close live DB, restore verified backup, reopen and verify original data returned!
    await rt1.shutdown('PRE_RESTORE');
    const restoreRes = restoreDatabaseBackup(backupPath, dbPath, manifest.sha256);
    assert.equal(restoreRes.restored, true);

    const rt2 = createOperationalRuntime({
      NODE_ENV: 'development',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
    });
    assert.equal(rt2.db.getSetting('pilot_label'), 'before-backup');
    const restoredAssessment = rt2.assessmentManager.getAssessment(run.assessmentId);
    assert.ok(restoredAssessment);
    assert.equal(restoredAssessment.findingsCount, 1);
    await rt2.shutdown('POST_RESTORE');
  });

  it('12. Startup configuration validation: fails fast on invalid production config, enforces defaults safely', () => {
    // Missing passcode in production -> invalid
    const missingPass = validateRuntimeConfig({ NODE_ENV: 'production' });
    assert.equal(missingPass.valid, false);
    assert.ok(missingPass.errors.some((e) => e.includes('SOVAEYE_OPERATOR_PASSCODE')));

    // Short passcode in production -> invalid
    const shortPass = validateRuntimeConfig({
      NODE_ENV: 'production',
      SOVAEYE_OPERATOR_PASSCODE: 'short123',
    });
    assert.equal(shortPass.valid, false);

    // :memory: DB in production -> invalid
    const memProd = validateRuntimeConfig({
      NODE_ENV: 'production',
      SOVAEYE_OPERATOR_PASSCODE: 'ValidProductionPasscode#2026',
      SOVAEYE_DB_PATH: ':memory:',
    });
    assert.equal(memProd.valid, false);

    // Invalid port & concurrency -> invalid
    const badNumbers = validateRuntimeConfig({
      NODE_ENV: 'development',
      PORT: '99999',
      SOVAEYE_MAX_CONCURRENT_ASSESSMENTS: '0',
      SOVAEYE_ASSESSMENT_TIMEOUT_MS: '100',
    });
    assert.equal(badNumbers.valid, false);
    assert.ok(badNumbers.errors.length >= 3);

    // Valid production config enables auth for all APIs and disables source browser by default
    const validProd = validateRuntimeConfig({
      NODE_ENV: 'production',
      PORT: '3000',
      SOVAEYE_OPERATOR_PASSCODE: 'StrongProductionPasscode!2026',
      SOVAEYE_DB_PATH: '/tmp/sovaeye-prod-test.sqlite',
    });
    assert.equal(validProd.valid, true);
    assert.equal(validProd.config?.requireAuthForAllApis, true);
    assert.equal(validProd.config?.enableSourceBrowser, false);
  });

  it('13 & 14. Graceful shutdown, readiness transitions, and secret/path-free diagnostics', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'shutdown.sqlite');
    const rt = createOperationalRuntime({
      NODE_ENV: 'development',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
    });

    assert.equal(rt.getReadiness().ready, true);
    const diag = rt.getDiagnostics();
    const diagText = JSON.stringify(diag);
    // Diagnostics must NEVER leak absolute OS filesystem paths
    assert.equal(diagText.includes(dir), false);
    assert.equal(diagText.includes(dbPath), false);

    // Start an in-flight assessment, trigger graceful shutdown, confirm cancellation + audit + DB close
    const inFlight = rt.assessmentManager.execute({
      targetUrl: 'https://inflight.example.com',
      profile: 'passive',
      actorId: 'op',
      correlationId: 'corr-inflight',
      runner: async ({ signal }) => {
        await new Promise<void>((_resolve, reject) => {
          signal.addEventListener('abort', () => reject(new Error('SHUTDOWN_ABORT')), {
            once: true,
          });
        });
        return { findings: [] };
      },
    });
    await new Promise((r) => setTimeout(r, 15));

    const shutdownResult = await rt.shutdown('SIGTERM');
    assert.equal(shutdownResult.cancelledAssessments, 1);
    assert.equal(rt.isShuttingDown(), true);
    assert.equal(rt.getReadiness().ready, false);
    assert.equal(rt.db.isOpen(), false);

    await assert.rejects(() => inFlight);

    // Reopen DB to verify server.shutdown audit event was persisted before close
    const checkDb = new OperationalDatabase({ dbPath });
    const audit = new AuditLogService(checkDb);
    const shutdownEvents = audit.list({ action: 'server.shutdown' });
    assert.equal(shutdownEvents.length, 1);
    assert.equal(shutdownEvents[0].metadata.cancelledAssessments, 1);
    checkDb.close();
  });

  it('15 & 16. Assessment retention/controlled delete (cascading findings, preserving audit) and sanitized config export', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'retention.sqlite');
    const envVarName = 'SOVAEYE_EXPORT_CHECK_TOKEN';
    process.env[envVarName] = 'super-sensitive-env-token-value-xyz';

    try {
      const rt = createOperationalRuntime({
        NODE_ENV: 'development',
        SOVAEYE_DB_PATH: dbPath,
        SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
      });

      const envCred = rt.credentialManager.createReference({
        label: 'Exportable Env Ref',
        category: 'api_token',
        storageBackend: 'environment_variable',
        envVarName,
        allowedPlatforms: ['cloud_platforms'],
      });
      rt.credentialManager.createReference({
        label: 'Ephemeral Secret Ref',
        category: 'api_token',
        storageBackend: 'ephemeral_memory',
        secretValue: 'must-never-appear-in-config-export-777',
        allowedPlatforms: ['cloud_platforms'],
      });
      rt.connectionProfiles.create({
        displayName: 'Sanitized Export Profile',
        platformFamily: 'cloud_platforms',
        adapterId: 'https_rest_baseline',
        targetHost: 'api.export.example.com',
        basePath: '/api/v1/status',
        connectionMethod: 'https_rest',
        port: 443,
        credentialRefId: envCred.id,
        tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
        connectionTimeoutMs: 10000,
        allowedOperations: ['validate_connection'],
        authorizationScope: 'api.export.example.com',
      });

      const exported = exportSanitizedConfiguration(rt.db);
      const exportStr = JSON.stringify(exported);
      assert.equal(exported.connectionProfiles.length, 1);
      assert.equal(exported.credentialReferences.length, 1);
      assert.equal(exportStr.includes('super-sensitive-env-token-value-xyz'), false);
      assert.equal(exportStr.includes('must-never-appear-in-config-export-777'), false);

      // Run assessment, verify findings persisted, then delete assessment -> findings cascade, audit stays
      const run = await rt.assessmentManager.execute({
        targetUrl: 'https://delete-me.example.com',
        profile: 'passive',
        actorId: 'op@corp.local',
        correlationId: 'corr-del-cascade',
        runner: async () => ({
          findings: [
            { id: 'DEL-1', fingerprint: 'fp-del-1', severity: 'Medium', title: 'Delete finding' },
          ],
        }),
      });

      assert.equal(rt.db.getTableCounts().assessment_findings, 1);
      const delRes = rt.assessmentManager.deleteAssessment(
        run.assessmentId,
        'op@corp.local',
        'corr-del-cascade'
      );
      assert.equal(delRes.deleted, true);
      assert.equal(rt.db.getTableCounts().assessment_findings, 0);
      assert.ok(rt.auditLog.list({ action: 'assessment.deleted' }).length === 1);

      // Retention purge deletes expired assessments cleanly
      rt.db
        .getConnection()
        .prepare(
          `INSERT INTO assessments (
             id, correlation_id, target_url, normalized_target_key, profile, status, created_at, expires_at
           ) VALUES ('asmt_expired_1', 'corr-exp', 'https://old.example.com', 'https://old.example.com/', 'passive', 'completed', '2020-01-01T00:00:00.000Z', '2020-02-01T00:00:00.000Z')`
        )
        .run();
      assert.equal(rt.db.purgeExpiredAssessments(), 1);
      assert.equal(rt.assessmentManager.getAssessment('asmt_expired_1'), null);

      await rt.shutdown('TEST_DONE');
    } finally {
      delete process.env[envVarName];
    }
  });
});
