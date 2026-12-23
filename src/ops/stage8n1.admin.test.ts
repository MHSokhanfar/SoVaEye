import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  OperationalDatabase,
  REQUIRED_TABLES,
  AuditLogService,
  createDatabaseBackup,
  listDatabaseBackups,
  resolveBackupPath,
  restoreDatabaseBackup,
  verifyDatabaseBackup,
} from './index';
import { OperatorAuthService } from '../infrastructure/operatorAuth';
import { redactSecretString } from '../infrastructure/credentialManager';

test('SQLite schema Migration v3 includes ai_providers table and row counts', () => {
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  try {
    assert.ok(db.getSchemaVersion() >= 3);
    assert.ok((REQUIRED_TABLES as readonly string[]).includes('ai_providers'));
    const counts = db.getTableCounts();
    assert.equal(counts.ai_providers, 0);
  } finally {
    db.close();
  }
});

test('OperatorAuthService session administration lists redacted IDs only, revokes targeted/other sessions, and reports lockout diagnostics', () => {
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const prevEnvPasscode = process.env.SOVAEYE_OPERATOR_PASSCODE;
  delete process.env.SOVAEYE_OPERATOR_PASSCODE;
  try {
    const auth = new OperatorAuthService({
      db,
      maxFailedAttempts: 3,
      lockoutDurationMs: 60_000,
    });

    const login1 = auth.claimInitialPasscode('lead-operator', 'Admin-Stage8N1-Pass-2026!', '10.0.0.1');
    const login2 = auth.login('lead-operator', 'Admin-Stage8N1-Pass-2026!', '10.0.0.2');
    const token1 = login1.token;
    const token2 = login2.token;

    const sessions = auth.listSessions(`Bearer ${token1}`);
    assert.equal(sessions.length, 2);
    // Raw bearer tokens must NEVER appear in listed session metadata
    const serialized = JSON.stringify(sessions);
    assert.ok(!serialized.includes(token1));
    assert.ok(!serialized.includes(token2));

    const current = sessions.find((s) => s.isCurrent)!;
    const other = sessions.find((s) => !s.isCurrent)!;
    assert.ok(current && other);
    assert.match(current.sessionId, /^[0-9a-f]{12}$/);

    // Revoke targeted other session
    const revOne = auth.revokeSessionById(other.sessionId, `Bearer ${token1}`);
    assert.equal(revOne.revoked, true);
    assert.equal(revOne.revokedCurrent, false);
    assert.equal(auth.verifyBearerHeader(`Bearer ${token2}`), null);
    assert.ok(auth.verifyBearerHeader(`Bearer ${token1}`));

    // Issue two more sessions and revoke others while keeping current alive
    const login3 = auth.login('lead-operator', 'Admin-Stage8N1-Pass-2026!', '10.0.0.3');
    const login4 = auth.login('lead-operator', 'Admin-Stage8N1-Pass-2026!', '10.0.0.4');
    assert.ok(login3.token && login4.token);
    const revokedCount = auth.revokeOtherSessions(`Bearer ${token1}`);
    assert.equal(revokedCount, 2);
    assert.ok(auth.verifyBearerHeader(`Bearer ${token1}`));
    assert.equal(auth.verifyBearerHeader(`Bearer ${login3.token}`), null);

    // Trigger lockout on a separate client key and verify diagnostics visibility
    for (let i = 0; i < 3; i++) {
      assert.throws(() => auth.login('lead-operator', 'WrongPasscode123!', '198.51.100.77'));
    }
    const diag = auth.getAuthDiagnostics();
    assert.equal(diag.activeLockoutCount, 1);
    const bucket = diag.recentFailureBuckets.find((b) => b.clientKey === '198.51.100.77');
    assert.ok(bucket && bucket.locked === true);
  } finally {
    if (prevEnvPasscode !== undefined) {
      process.env.SOVAEYE_OPERATOR_PASSCODE = prevEnvPasscode;
    }
    db.close();
  }
});

test('Backup history, integrity verification, tamper detection, path traversal blocking, and verified restore round-trip', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-stage8n1-bkp-'));
  const dbPath = path.join(tmpDir, 'sovaeye.sqlite');
  const backupDir = path.join(tmpDir, 'backups');

  const db = new OperationalDatabase({ dbPath });
  try {
    db.setSetting('platform_config_v1', { organizationDisplayName: 'Before Mutation Org' }, 'operator');

    const created = await createDatabaseBackup(db, backupDir, 'stage8n1');
    const listed = listDatabaseBackups(backupDir);
    assert.equal(listed.length, 1);
    assert.equal(listed[0].fileName, created.manifest.fileName);
    assert.equal(listed[0].sha256, created.manifest.sha256);

    // Path traversal rejection
    assert.throws(() => resolveBackupPath(backupDir, '../sovaeye.sqlite'));
    assert.throws(() => resolveBackupPath(backupDir, '/etc/passwd'));

    // Verify valid backup
    const validCheck = verifyDatabaseBackup(created.backupPath, created.manifest.sha256);
    assert.equal(validCheck.valid, true);
    assert.ok(validCheck.schemaVersion !== null && validCheck.schemaVersion >= 3);

    // Mutate live database, then restore from snapshot and reopen
    db.setSetting('platform_config_v1', { organizationDisplayName: 'After Mutation Org' }, 'operator');
    assert.equal(
      db.getSetting<{ organizationDisplayName: string }>('platform_config_v1')?.organizationDisplayName,
      'After Mutation Org'
    );

    db.close();
    const restored = restoreDatabaseBackup(created.backupPath, dbPath, created.manifest.sha256);
    assert.equal(restored.restored, true);
    db.reopen();
    assert.equal(
      db.getSetting<{ organizationDisplayName: string }>('platform_config_v1')?.organizationDisplayName,
      'Before Mutation Org'
    );

    // Tampered backup fails SHA-256 verification
    fs.appendFileSync(created.backupPath, Buffer.from('tamper-bytes'));
    const tamperCheck = verifyDatabaseBackup(created.backupPath, created.manifest.sha256);
    assert.equal(tamperCheck.valid, false);
  } finally {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AuditLogService supports parameterized actor, category prefix, resource, and UTC range filters plus AI key redaction', () => {
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  try {
    const audit = new AuditLogService(db);
    audit.record({
      actorId: 'operator-alpha',
      action: 'ai_provider.created',
      targetResource: 'ai_provider:aip_1',
      outcome: 'success',
      metadata: { note: ["key leak attempt sk", "-proj-SecretToken1234567890"].join('') },
    });
    audit.record({
      actorId: 'operator-beta',
      action: 'ops.backup_created',
      targetResource: 'backup:bkp_1',
      outcome: 'success',
      metadata: { note: 'clean' },
    });
    audit.record({
      actorId: 'operator-alpha',
      action: 'ai_provider.test_completed',
      targetResource: 'ai_provider:aip_1',
      outcome: 'failure',
      metadata: { note: ["anthropic sk", "-ant-SecretClaudeKey123456 xai-SecretGrokKey123456 AI", "zaSySecretGeminiKey1234567890"].join('') },
    });

    const aiEvents = audit.list({ actionPrefix: 'ai_provider.' });
    assert.equal(aiEvents.length, 2);

    const betaEvents = audit.list({ actorId: 'beta' });
    assert.equal(betaEvents.length, 1);
    assert.equal(betaEvents[0].action, 'ops.backup_created');

    const byResource = audit.list({ targetResource: 'aip_1', outcome: 'failure' });
    assert.equal(byResource.length, 1);

    // Verify zero raw AI API keys survived redaction in stored audit metadata
    const allJson = JSON.stringify(audit.list({ limit: 50 }));
    assert.ok(!allJson.includes(["sk", "-proj-SecretToken1234567890"].join('')));
    assert.ok(!allJson.includes(["sk", "-ant-SecretClaudeKey123456"].join('')));
    assert.ok(!allJson.includes('xai-SecretGrokKey123456'));
    assert.ok(!allJson.includes(["AI", "zaSySecretGeminiKey1234567890"].join('')));

    // Direct redactSecretString verification
    const scrubbed = redactSecretString(
      ["OpenAI sk", "-proj-AbCdEf1234567890 Anthropic sk", "-ant-XyZ123456789012 xAI xai-QwErTy1234567890 Gemini AI", "zaSy1234567890abcdefghij1234"].join('')
    );
    assert.ok(!scrubbed.includes('AbCdEf1234567890'));
    assert.ok(!scrubbed.includes('XyZ123456789012'));
    assert.ok(!scrubbed.includes('QwErTy1234567890'));
    assert.ok(!scrubbed.includes('AIzaSy1234567890'));
  } finally {
    db.close();
  }
});
