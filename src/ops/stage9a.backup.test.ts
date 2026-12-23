import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { after, describe, it } from 'node:test';
import express from 'express';
import { DatabaseSync } from 'node:sqlite';
import {
  applyBackupRetentionPolicy,
  AuditLogService,
  BACKUP_FORMAT_VERSION,
  BackupOperationError,
  BackupRestoreCoordinator,
  createDatabaseBackup,
  createOperationalRuntime,
  deleteDatabaseBackup,
  exportSanitizedConfiguration,
  getBackupRetentionPolicy,
  getBackupStorageSummary,
  LATEST_SUPPORTED_SCHEMA_VERSION,
  listDatabaseBackups,
  listRestoreHistory,
  OperationalDatabase,
  preflightBackupRestore,
  resolveBackupPath,
  restoreDatabaseBackup,
  updateBackupRetentionPolicy,
  upsertRestoreHistoryEntry,
  verifyDatabaseBackup,
} from './index';
import { ProviderSecretVault } from '../ai/secretVault';
import {
  createAuthRouter,
  createIamAdminRouter,
  createRbacGuards,
  IamError,
  type PermissionKey,
} from '../iam/index';
import { buildSlackSecretAad } from '../integrations/slack/slackSecurity';
import { buildSplunkSecretAad } from '../integrations/splunk/splunkSecurity';
import { buildSplunkEsSecretAad } from '../integrations/splunk/es/splunkEsCredentialResolver';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'sovaeye-stage9a-'): string {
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

const KEY_HEX_A = crypto.createHash('sha256').update('stage9a-master-key-a').digest('hex');
const KEY_HEX_B = crypto.createHash('sha256').update('stage9a-master-key-b').digest('hex');
const STRONG_PW = 'SovaEye#Stage9A!2026Strong';

function seedEncryptedIntegrations(db: OperationalDatabase, vault: ProviderSecretVault): void {
  const conn = db.getConnection();
  const now = new Date().toISOString();

  // 1. AI provider with AES-256-GCM key
  const aiId = 'aip_stage9a_001';
  const aiBlob = vault.encryptSecret(
    ["sk", "-proj-Stage9ASecretAiKey9876543210"].join(''),
    `sovaeye:ai_provider:v1:${aiId}:openai`
  );
  conn
    .prepare(
      `INSERT INTO ai_providers (
         id, name, provider_type, base_url, model, timeout_ms, max_output_tokens,
         enabled, is_default, api_key_ciphertext, api_key_iv, api_key_auth_tag,
         api_key_fingerprint, api_key_masked_hint, api_key_updated_at,
         health_status, created_at, updated_at
       ) VALUES (?, ?, 'openai', 'https://api.openai.com/v1', 'gpt-4o-mini', 30000, 2048,
                 1, 1, ?, ?, ?, ?, 'sk-proj-••••3210', ?, 'healthy', ?, ?)`
    )
    .run(
      aiId,
      'Stage9A OpenAI',
      aiBlob.ciphertextHex,
      aiBlob.ivHex,
      aiBlob.authTagHex,
      aiBlob.keyFingerprint,
      now,
      now,
      now
    );

  // 2. Slack integration with AES-256-GCM webhook URL
  const slackId = 'slk_stage9a001';
  const slackBlob = vault.encryptSecret(
    ["https://hooks.slack.", "com/services/T00000000/B00000000/Stage9ASecretSlackToken"].join(''),
    buildSlackSecretAad(slackId)
  );
  conn
    .prepare(
      `INSERT INTO slack_integrations (
         id, name, enabled, webhook_url_ciphertext, webhook_url_iv, webhook_url_auth_tag,
         webhook_url_key_fingerprint, webhook_url_masked_hint, webhook_url_updated_at,
         subscriptions_json, min_severity, created_at, updated_at
       ) VALUES (?, 'Stage9A Slack', 1, ?, ?, ?, ?, 'https://hooks.slack.com/••••oken', ?,
                 '["finding.created"]', 'high', ?, ?)`
    )
    .run(
      slackId,
      slackBlob.ciphertextHex,
      slackBlob.ivHex,
      slackBlob.authTagHex,
      slackBlob.keyFingerprint,
      now,
      now,
      now
    );

  // 3. Splunk HEC integration with AES-256-GCM token
  const splunkId = 'splk_stage9a001';
  const splunkBlob = vault.encryptSecret(
    '11111111-2222-4333-8444-Stage9AHecSecret',
    buildSplunkSecretAad(splunkId)
  );
  conn
    .prepare(
      `INSERT INTO splunk_integrations (
         id, name, enabled, hec_endpoint_url, hec_endpoint_host, destination_scope,
         hec_token_ciphertext, hec_token_iv, hec_token_auth_tag, hec_token_key_fingerprint,
         hec_token_masked_hint, hec_token_updated_at, subscriptions_json, min_severity,
         cim_mapping_profile, created_at, updated_at
       ) VALUES (?, 'Stage9A Splunk HEC', 1, 'https://hec.splunk.example.com:8088/services/collector/event',
                 'hec.splunk.example.com', 'public_https', ?, ?, ?, ?, '••••cret', ?,
                 '["finding.created"]', 'medium', 'canonical_only', ?, ?)`
    )
    .run(
      splunkId,
      splunkBlob.ciphertextHex,
      splunkBlob.ivHex,
      splunkBlob.authTagHex,
      splunkBlob.keyFingerprint,
      now,
      now,
      now
    );

  // 4. Splunk ES integration with AES-256-GCM credentials
  const esId = 'splkes_00112233445566778899aabbccddeeff';
  const esBlob = vault.encryptSecret(
    'eyJhbGciOiJIUzI1NiJ9.Stage9ASplunkEsSecretToken.signature',
    buildSplunkEsSecretAad(esId, 'bearer_token')
  );
  conn
    .prepare(
      `INSERT INTO splunk_es_integrations (
         id, name, enabled, endpoint_url, endpoint_host, endpoint_port, destination_scope,
         authentication_type, encrypted_credentials, credential_iv, credential_auth_tag,
         credential_key_version, credential_key_fingerprint, credential_masked_hint,
         credential_updated_at, created_at, updated_at
       ) VALUES (?, 'Stage9A Splunk ES', 1, 'https://es.splunk.internal:8089',
                 'es.splunk.internal', 8089, 'approved_internal_https', 'bearer_token',
                 ?, ?, ?, 1, ?, '••••ture', ?, ?, ?)`
    )
    .run(
      esId,
      esBlob.ciphertextHex,
      esBlob.ivHex,
      esBlob.authTagHex,
      esBlob.keyFingerprint,
      now,
      now,
      now
    );
}

describe('Stage 9A — Enterprise Backup, Restore, Retention & Disaster Recovery Suite', () => {
  it('1. WAL-safe atomic backup creates v2.0 manifest, leaves zero staging artifacts, and excludes all plaintext/master secrets', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'sovaeye.sqlite');
    const backupDir = path.join(dir, 'backups');
    const vault = new ProviderSecretVault(() => ({
      SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
    }));

    const rt = createOperationalRuntime({
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    });

    try {
      rt.iamService.bootstrapSuperAdmin(
        { username: 'owner9a', displayName: 'Owner 9A', password: STRONG_PW },
        'cli'
      );
      seedEncryptedIntegrations(rt.db, vault);
      rt.db.setSetting('stage9a_marker', 'wal-consistent-value', 'owner9a');

      const { backupPath, manifestPath, manifest } = await createDatabaseBackup(
        rt.db,
        backupDir,
        'wal-consistency',
        { vault }
      );

      assert.equal(manifest.formatVersion, BACKUP_FORMAT_VERSION);
      assert.equal(manifest.status, 'complete');
      assert.equal(manifest.schemaVersion, LATEST_SUPPORTED_SCHEMA_VERSION);
      assert.equal(manifest.sha256.length, 64);
      assert.equal(manifest.encryptionSummary?.masterKeyIncluded, false);
      assert.equal(manifest.encryptionSummary?.requiresSecretVaultKey, true);
      assert.equal(manifest.encryptionSummary?.encryptedRecordCounts.totalEncryptedRecords, 4);
      assert.equal(manifest.encryptionSummary?.encryptedRecordCounts.aiProvidersEncrypted, 1);
      assert.equal(manifest.encryptionSummary?.encryptedRecordCounts.slackIntegrationsEncrypted, 1);
      assert.equal(manifest.encryptionSummary?.encryptedRecordCounts.splunkHecIntegrationsEncrypted, 1);
      assert.equal(manifest.encryptionSummary?.encryptedRecordCounts.splunkEsIntegrationsEncrypted, 1);

      // Zero .tmp staging files left behind
      const filesInDir = fs.readdirSync(backupDir);
      assert.equal(filesInDir.some((f) => f.endsWith('.tmp')), false);
      assert.ok(fs.existsSync(backupPath));
      assert.ok(fs.existsSync(manifestPath));

      // Verify zero plaintext secrets or master keys appear in manifest or config export
      const manifestRaw = fs.readFileSync(manifestPath, 'utf8');
      const configExportRaw = JSON.stringify(exportSanitizedConfiguration(rt.db));
      const forbiddenSecrets = [
        KEY_HEX_A,
        STRONG_PW,
        ["sk", "-proj-Stage9ASecretAiKey9876543210"].join(''),
        'Stage9ASecretSlackToken',
        'Stage9AHecSecret',
        'Stage9ASplunkEsSecretToken',
      ];
      for (const secret of forbiddenSecrets) {
        assert.equal(manifestRaw.includes(secret), false, 'Manifest must never contain secret');
        assert.equal(configExportRaw.includes(secret), false, 'Config export must never contain secret');
      }
    } finally {
      await rt.shutdown('test');
    }
  });

  it('2. Detects corrupted archives, SHA-256 tampering, incompatible format versions, and incompatible future schema versions', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'sovaeye.sqlite');
    const backupDir = path.join(dir, 'backups');
    const rt = createOperationalRuntime({
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    });

    try {
      const { backupPath, manifestPath, manifest } = await createDatabaseBackup(
        rt.db,
        backupDir,
        'good'
      );

      // 2a. Corrupted non-SQLite file
      const corruptName = 'bkp-corrupt.sqlite';
      const corruptPath = path.join(backupDir, corruptName);
      fs.writeFileSync(corruptPath, 'CORRUPTED GARBAGE BYTES NOT SQLITE');
      const corruptVer = verifyDatabaseBackup(corruptPath);
      assert.equal(corruptVer.valid, false);
      assert.equal(corruptVer.errorCode, 'SQLITE_OPEN_OR_CORRUPT');

      // 2b. Bad SHA-256 hash
      const badHashVer = verifyDatabaseBackup(backupPath, 'f'.repeat(64));
      assert.equal(badHashVer.valid, false);
      assert.equal(badHashVer.errorCode, 'BACKUP_CHECKSUM_MISMATCH');

      // 2c. Unsupported formatVersion in manifest
      const badFmtManifest = { ...manifest, formatVersion: '99.0' };
      const badFmtVer = verifyDatabaseBackup(backupPath, manifest.sha256, {
        manifest: badFmtManifest,
      });
      assert.equal(badFmtVer.valid, false);
      assert.equal(badFmtVer.errorCode, 'UNSUPPORTED_BACKUP_FORMAT');

      // 2d. Future incompatible schemaVersion (> LATEST_SUPPORTED_SCHEMA_VERSION)
      const futureName = 'bkp-future-schema.sqlite';
      const futurePath = path.join(backupDir, futureName);
      fs.copyFileSync(backupPath, futurePath);
      const futureDb = new DatabaseSync(futurePath);
      futureDb
        .prepare(
          "INSERT INTO schema_migrations (version, name, applied_at) VALUES (999, 'future_v999', ?)"
        )
        .run(new Date().toISOString());
      futureDb.close();
      const futureVer = verifyDatabaseBackup(futurePath);
      assert.equal(futureVer.valid, false);
      assert.equal(futureVer.schemaCompatible, false);
      assert.equal(futureVer.errorCode, 'INCOMPATIBLE_SCHEMA_VERSION');

      // 2e. Preflight rejects tampered manifest formatVersion cleanly
      fs.writeFileSync(manifestPath, JSON.stringify(badFmtManifest, null, 2));
      const pf = preflightBackupRestore({
        backupDir,
        fileName: manifest.fileName,
        currentDb: rt.db,
      });
      assert.equal(pf.ready, false);
      assert.ok(pf.blockers.some((b) => b.includes('Unsupported backup format version')));
    } finally {
      await rt.shutdown('test');
    }
  });

  it('3. Enforces SecretVault encryption key compatibility (missing, invalid, wrong key blocked; rotation via _PREVIOUS succeeds)', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'vault.sqlite');
    const backupDir = path.join(dir, 'backups');
    const vaultA = new ProviderSecretVault(() => ({
      SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
    }));

    const rt = createOperationalRuntime({
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    });

    try {
      rt.iamService.bootstrapSuperAdmin(
        { username: 'vault.owner', displayName: 'Vault Owner', password: STRONG_PW },
        'cli'
      );
      seedEncryptedIntegrations(rt.db, vaultA);

      const { manifest } = await createDatabaseBackup(rt.db, backupDir, 'encrypted', {
        vault: vaultA,
      });

      // Missing key -> blocked
      const missingVault = new ProviderSecretVault(() => ({}));
      const pfMissing = preflightBackupRestore({
        backupDir,
        fileName: manifest.fileName,
        currentDb: rt.db,
        vault: missingVault,
      });
      assert.equal(pfMissing.ready, false);
      assert.equal(pfMissing.secretVaultCompatibility?.errorCode, 'SECRET_ENCRYPTION_KEY_MISSING');

      // Invalid malformed key -> blocked
      const invalidVault = new ProviderSecretVault(() => ({
        SOVAEYE_PROVIDER_SECRET_KEY: 'too-short-not-32-bytes',
      }));
      const pfInvalid = preflightBackupRestore({
        backupDir,
        fileName: manifest.fileName,
        currentDb: rt.db,
        vault: invalidVault,
      });
      assert.equal(pfInvalid.ready, false);
      assert.equal(pfInvalid.secretVaultCompatibility?.errorCode, 'SECRET_ENCRYPTION_KEY_INVALID');

      // Wrong key (KEY_HEX_B without _PREVIOUS) -> blocked
      const wrongVault = new ProviderSecretVault(() => ({
        SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_B,
      }));
      const pfWrong = preflightBackupRestore({
        backupDir,
        fileName: manifest.fileName,
        currentDb: rt.db,
        vault: wrongVault,
      });
      assert.equal(pfWrong.ready, false);
      assert.equal(pfWrong.secretVaultCompatibility?.errorCode, 'RESTORE_ENCRYPTION_KEY_MISMATCH');
      assert.equal(pfWrong.secretVaultCompatibility?.failedDecryptionCount, 4);

      // Rotated key (KEY_HEX_B primary + KEY_HEX_A previous) -> compatible with warning!
      const rotatedVault = new ProviderSecretVault(() => ({
        SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_B,
        SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS: KEY_HEX_A,
      }));
      const pfRotated = preflightBackupRestore({
        backupDir,
        fileName: manifest.fileName,
        currentDb: rt.db,
        vault: rotatedVault,
      });
      assert.equal(pfRotated.ready, true);
      assert.equal(pfRotated.secretVaultCompatibility?.compatible, true);
      assert.equal(pfRotated.secretVaultCompatibility?.decryptedVerifiedCount, 4);
      assert.equal(pfRotated.secretVaultCompatibility?.usedPreviousKeyCount, 4);
      assert.ok(pfRotated.warnings.length >= 1);
    } finally {
      await rt.shutdown('test');
    }
  });

  it('4. Handles interrupted backups (ENOSPC/EACCES), partial staging files, and WAL corruption recovery', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'disaster.sqlite');
    const backupDir = path.join(dir, 'backups');

    const rt = createOperationalRuntime({
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    });

    try {
      rt.iamService.bootstrapSuperAdmin(
        { username: 'dr.owner', displayName: 'DR Owner', password: STRONG_PW },
        'cli'
      );
      rt.db.setSetting('recovery_value', 'known-good-state', 'dr.owner');
      const good = await createDatabaseBackup(rt.db, backupDir, 'known-good');

      // Simulated ENOSPC disk full error -> returns 507 BACKUP_DISK_FULL, preserves existing backup
      const enospc = Object.assign(new Error('no space left on device'), { code: 'ENOSPC' });
      await assert.rejects(
        () => createDatabaseBackup(rt.db, backupDir, 'disk-full', { simulateWriteError: enospc }),
        (err: unknown) =>
          err instanceof BackupOperationError &&
          err.code === 'BACKUP_DISK_FULL' &&
          err.statusCode === 507
      );

      // Simulated EACCES permission error -> returns 500 BACKUP_PERMISSION_DENIED
      const eacces = Object.assign(new Error('permission denied'), { code: 'EACCES' });
      await assert.rejects(
        () => createDatabaseBackup(rt.db, backupDir, 'perm-err', { simulateWriteError: eacces }),
        (err: unknown) =>
          err instanceof BackupOperationError &&
          err.code === 'BACKUP_PERMISSION_DENIED' &&
          err.statusCode === 500
      );

      // Orphaned partial .sqlite.tmp file is surfaced as status='partial' and blocked from restore
      const orphanTmp = 'bkp-interrupted-crash.sqlite.tmp';
      fs.writeFileSync(path.join(backupDir, orphanTmp), 'partial-bytes');
      const listed = listDatabaseBackups(backupDir, { includePartial: true });
      const partialEntry = listed.find((b) => b.fileName === orphanTmp);
      assert.ok(partialEntry);
      assert.equal(partialEntry.status, 'partial');
      assert.equal(partialEntry.isLatestKnownGood, false);

      const pfPartial = preflightBackupRestore({
        backupDir,
        fileName: orphanTmp,
        currentDb: rt.db,
      });
      assert.equal(pfPartial.ready, false);
      assert.ok(pfPartial.checks.some((c) => c.code === 'BACKUP_INCOMPLETE_PARTIAL'));

      // SQLite corruption + stale garbage WAL/SHM sidecars -> verified restore recovers cleanly
      rt.db.close();
      fs.writeFileSync(dbPath, 'CORRUPTED_PRIMARY_DB_BYTES');
      fs.writeFileSync(`${dbPath}-wal`, 'STALE_GARBAGE_WAL_BYTES');
      fs.writeFileSync(`${dbPath}-shm`, 'STALE_GARBAGE_SHM_BYTES');

      const restored = restoreDatabaseBackup(
        good.backupPath,
        dbPath,
        good.manifest.sha256
      );
      assert.equal(restored.restored, true);
      rt.db.reopen();
      assert.equal(rt.db.getSetting('recovery_value'), 'known-good-state');
      assert.equal(rt.db.runIntegrityCheck().ok, true);
    } finally {
      await rt.shutdown('test');
    }
  });

  it('5. Interrupted restore rolls back atomically, records durable restore history, and survives application restart', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'rollback.sqlite');
    const backupDir = path.join(dir, 'backups');

    const rt1 = createOperationalRuntime({
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    });

    try {
      rt1.iamService.bootstrapSuperAdmin(
        { username: 'rb.owner', displayName: 'RB Owner', password: STRONG_PW },
        'cli'
      );
      seedEncryptedIntegrations(rt1.db, rt1.secretVault);
      rt1.db.setSetting('state_version', 'v1_before_change', 'rb.owner');

      const snap1 = await createDatabaseBackup(rt1.db, backupDir, 'v1', {
        vault: rt1.secretVault,
      });

      // Mutate live DB to v2
      rt1.db.setSetting('state_version', 'v2_current_live', 'rb.owner');

      // 5a. Simulate mid-restore interruption -> MUST roll back to v2_current_live cleanly!
      await assert.rejects(
        () =>
          rt1.backupRestoreCoordinator.executeRestore({
            fileName: snap1.manifest.fileName,
            confirmPhrase: 'CONFIRM_RESTORE',
            actorId: 'rb.owner',
            correlationId: 'corr-rollback-test',
            onBeforeCommitTestHook: () => {
              throw new Error('SIMULATED_MID_RESTORE_CRASH');
            },
          }),
        /SIMULATED_MID_RESTORE_CRASH/
      );

      assert.equal(rt1.db.isOpen(), true);
      assert.equal(rt1.db.getSetting('state_version'), 'v2_current_live');
      assert.equal(rt1.backupRestoreCoordinator.isRestoreInProgress(), false);

      const historyAfterRollback = listRestoreHistory(backupDir);
      assert.equal(historyAfterRollback[0]?.status, 'rolled_back');
      assert.ok(historyAfterRollback[0]?.preRestoreFileName);
      assert.ok(
        rt1.auditLog.list({ action: 'ops.backup_restore_rolled_back' }).length >= 1
      );

      // 5b. Execute real controlled restore -> succeeds, verifies post-restore state, zero external calls
      const okRestore = await rt1.backupRestoreCoordinator.executeRestore({
        fileName: snap1.manifest.fileName,
        confirmPhrase: 'CONFIRM_RESTORE',
        actorId: 'rb.owner',
        correlationId: 'corr-restore-ok',
      });
      assert.equal(okRestore.restored, true);
      assert.equal(okRestore.postRestoreSummary.integrityOk, true);
      assert.equal(okRestore.postRestoreSummary.externalConnectionsInitiated, false);
      assert.equal(okRestore.postRestoreSummary.integrationCounts.aiProviders, 1);
      assert.equal(okRestore.postRestoreSummary.integrationCounts.splunkEsIntegrations, 1);
      assert.equal(rt1.db.getSetting('state_version'), 'v1_before_change');
      assert.ok(rt1.auditLog.list({ action: 'ops.backup_restored' }).length >= 1);

      // 5c. Inject an interrupted in_progress ledger entry and simulate application restart
      upsertRestoreHistoryEntry(backupDir, {
        restoreId: 'rst_simulated_crash_boot',
        backupId: snap1.manifest.backupId,
        fileName: snap1.manifest.fileName,
        actorId: 'rb.owner',
        correlationId: 'corr-boot-recover',
        status: 'in_progress',
        startedAt: new Date().toISOString(),
        completedAt: null,
        preRestoreBackupId: null,
        preRestoreFileName: null,
        restoredSchemaVersion: null,
        restoredSha256: null,
        secretVaultCompatible: null,
        errorCode: null,
        errorMessage: null,
      });
      await rt1.shutdown('simulate-restart');

      const rt2 = createOperationalRuntime({
        NODE_ENV: 'test',
        SOVAEYE_DB_PATH: dbPath,
        SOVAEYE_BACKUP_DIR: backupDir,
        SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
        SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
      });
      try {
        assert.equal(rt2.backupRestoreCoordinator.recoveredInterruptedRestoresOnBoot, 1);
        const recovered = rt2.backupRestoreCoordinator
          .getRestoreHistory()
          .find((h) => h.restoreId === 'rst_simulated_crash_boot');
        assert.equal(recovered?.status, 'failed');
        assert.equal(recovered?.errorCode, 'RESTORE_INTERRUPTED_BY_RESTART');
        assert.equal(rt2.db.getSetting('state_version'), 'v1_before_change');
      } finally {
        await rt2.shutdown('test');
      }
    } finally {
      if (!rt1.isShuttingDown()) {
        await rt1.shutdown('cleanup');
      }
    }
  });

  it('6. Blocks restore when IAM snapshot has zero active Super Admins, when active jobs exist, or on duplicate concurrent restores', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'guards.sqlite');
    const backupDir = path.join(dir, 'backups');

    const rt = createOperationalRuntime({
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    });

    try {
      rt.iamService.bootstrapSuperAdmin(
        { username: 'guard.owner', displayName: 'Guard Owner', password: STRONG_PW },
        'cli'
      );
      const snap = await createDatabaseBackup(rt.db, backupDir, 'guard-base');

      // 6a. Snapshot marked bootstrapped with 0 active Super Admins -> blocked!
      const badIamName = 'bkp-bad-iam.sqlite';
      const badIamPath = path.join(backupDir, badIamName);
      fs.copyFileSync(snap.backupPath, badIamPath);
      const rawDb = new DatabaseSync(badIamPath);
      rawDb.prepare("UPDATE iam_users SET status = 'disabled'").run();
      rawDb.close();
      const badSha = crypto.createHash('sha256').update(fs.readFileSync(badIamPath)).digest('hex');
      fs.writeFileSync(
        path.join(backupDir, 'bkp-bad-iam.manifest.json'),
        JSON.stringify({ ...snap.manifest, backupId: 'bkp-bad-iam', fileName: badIamName, sha256: badSha })
      );

      const pfBadIam = preflightBackupRestore({
        backupDir,
        fileName: badIamName,
        currentDb: rt.db,
      });
      assert.equal(pfBadIam.ready, false);
      assert.equal(pfBadIam.iamConsistency?.valid, false);
      assert.ok(pfBadIam.checks.some((c) => c.code === 'IAM_INCONSISTENT_SNAPSHOT'));

      // 6b. Active workloads block restore (409 RESTORE_BLOCKED_ACTIVE_JOBS)
      const busyCoord = new BackupRestoreCoordinator({
        db: rt.db,
        backupDir,
        auditLog: rt.auditLog,
        getActiveWorkloadCount: () => 2,
      });
      await assert.rejects(
        () =>
          busyCoord.executeRestore({
            fileName: snap.manifest.fileName,
            confirmPhrase: 'CONFIRM_RESTORE',
            actorId: 'guard.owner',
            correlationId: 'corr-busy',
          }),
        (err: unknown) =>
          err instanceof BackupOperationError &&
          err.statusCode === 409 &&
          err.code === 'RESTORE_BLOCKED_ACTIVE_JOBS'
      );

      // 6c. Concurrent duplicate restore attempt blocked (409 RESTORE_ALREADY_IN_PROGRESS)
      let releasePause!: () => void;
      const pauseWait = new Promise<void>((r) => {
        releasePause = r;
      });
      const lockCoord = new BackupRestoreCoordinator({
        db: rt.db,
        backupDir,
        auditLog: rt.auditLog,
        pauseBackgroundWorkers: async () => {
          await pauseWait;
        },
      });

      const firstRestore = lockCoord.executeRestore({
        fileName: snap.manifest.fileName,
        confirmPhrase: 'CONFIRM_RESTORE',
        actorId: 'guard.owner',
        correlationId: 'corr-first',
      });

      await new Promise((r) => setTimeout(r, 15));
      assert.equal(lockCoord.isRestoreInProgress(), true);

      await assert.rejects(
        () =>
          lockCoord.executeRestore({
            fileName: snap.manifest.fileName,
            confirmPhrase: 'CONFIRM_RESTORE',
            actorId: 'guard.owner',
            correlationId: 'corr-duplicate',
          }),
        (err: unknown) =>
          err instanceof BackupOperationError &&
          err.statusCode === 409 &&
          err.code === 'RESTORE_ALREADY_IN_PROGRESS'
      );

      releasePause();
      const firstResult = await firstRestore;
      assert.equal(firstResult.restored, true);
      assert.equal(lockCoord.isRestoreInProgress(), false);
    } finally {
      await rt.shutdown('test');
    }
  });

  it('7. Retention & deletion preserve latest known-good backup, honor active-restore locks, and block path traversal & symlinks', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'retention.sqlite');
    const backupDir = path.join(dir, 'backups');
    const outsideFile = path.join(dir, 'outside-secret.txt');
    fs.writeFileSync(outsideFile, 'DO_NOT_READ_OR_DELETE');

    const rt = createOperationalRuntime({
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    });

    try {
      // Create 3 backups with staggered createdAt timestamps
      const b1 = await createDatabaseBackup(rt.db, backupDir, 'oldest');
      await new Promise((r) => setTimeout(r, 15));
      const b2 = await createDatabaseBackup(rt.db, backupDir, 'middle');
      await new Promise((r) => setTimeout(r, 15));
      const b3 = await createDatabaseBackup(rt.db, backupDir, 'newest');

      // Backdate all 3 manifests so even the newest exceeds maxBackupAgeDays=1
      const oldDate1 = new Date(Date.now() - 40 * 86400_000).toISOString();
      const oldDate2 = new Date(Date.now() - 20 * 86400_000).toISOString();
      const oldDate3 = new Date(Date.now() - 5 * 86400_000).toISOString();
      fs.writeFileSync(b1.manifestPath, JSON.stringify({ ...b1.manifest, createdAt: oldDate1 }));
      fs.writeFileSync(b2.manifestPath, JSON.stringify({ ...b2.manifest, createdAt: oldDate2 }));
      fs.writeFileSync(b3.manifestPath, JSON.stringify({ ...b3.manifest, createdAt: oldDate3 }));

      // Persist strict retention policy: maxCount=1, maxAgeDays=1, maxTotalBytes=1MiB
      const savedPolicy = updateBackupRetentionPolicy(
        rt.db,
        { enabled: true, maxBackupCount: 1, maxBackupAgeDays: 1, maxTotalBytes: 1024 * 1024 },
        'superadmin'
      );
      assert.equal(getBackupRetentionPolicy(rt.db).maxBackupCount, 1);

      // Run retention while b2 is locked by an active restore -> ONLY b1 deleted; b2 (locked) & b3 (latest good) preserved!
      const listedBefore = listDatabaseBackups(backupDir, {
        activeRestoreFileName: b2.manifest.fileName,
      });
      const evalRes = applyBackupRetentionPolicy({
        backupDir,
        backups: listedBefore,
        policy: savedPolicy,
        resolveConfined: resolveBackupPath,
        activeRestoreFileName: b2.manifest.fileName,
        dryRun: false,
      });
      assert.deepEqual(evalRes.deletedFiles, [b1.manifest.fileName]);
      assert.equal(fs.existsSync(b1.backupPath), false);
      assert.equal(fs.existsSync(b1.manifestPath), false);
      assert.equal(fs.existsSync(b2.backupPath), true);
      assert.equal(fs.existsSync(b3.backupPath), true);

      // Manual delete of latest known-good backup (b3) blocked with 409
      assert.throws(
        () => deleteDatabaseBackup({ backupDir, fileName: b3.manifest.fileName }),
        (err: unknown) =>
          err instanceof BackupOperationError &&
          err.statusCode === 409 &&
          err.code === 'BACKUP_PROTECTED_LATEST_GOOD'
      );

      // Manual delete of active-restore locked backup (b2) blocked with 409
      assert.throws(
        () =>
          deleteDatabaseBackup({
            backupDir,
            fileName: b2.manifest.fileName,
            activeRestoreFileName: b2.manifest.fileName,
          }),
        (err: unknown) =>
          err instanceof BackupOperationError &&
          err.statusCode === 409 &&
          err.code === 'BACKUP_LOCKED_BY_RESTORE'
      );

      // Manual delete of non-protected unlocked backup (b2) succeeds
      const delOk = deleteDatabaseBackup({ backupDir, fileName: b2.manifest.fileName });
      assert.equal(delOk.deleted, true);
      assert.equal(delOk.deletedManifest, true);

      // Path traversal & symlink escape defenses
      assert.throws(() => resolveBackupPath(backupDir, '../outside-secret.txt'));
      assert.throws(() => resolveBackupPath(backupDir, '/etc/passwd'));
      assert.throws(() => resolveBackupPath(backupDir, 'bad\0name.sqlite'));

      const symlinkPath = path.join(backupDir, 'evil-link.sqlite');
      fs.symlinkSync(outsideFile, symlinkPath);
      assert.throws(
        () => resolveBackupPath(backupDir, 'evil-link.sqlite'),
        (err: unknown) =>
          err instanceof BackupOperationError && err.code === 'BACKUP_SYMLINK_REJECTED'
      );
      // Outside file completely untouched
      assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'DO_NOT_READ_OR_DELETE');

      const storageSummary = getBackupStorageSummary(backupDir);
      assert.equal(storageSummary.completeBackups, 1);
      assert.equal(storageSummary.latestKnownGoodFileName, b3.manifest.fileName);
    } finally {
      await rt.shutdown('test');
    }
  });

  it('8. Enforces backend IAM/RBAC matrix for backup inventory, create, download, delete, retention, preflight, restore, and prevents self-granting backups.restore', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'rbac.sqlite');
    const backupDir = path.join(dir, 'backups');

    const rt = createOperationalRuntime({
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    });

    const guards = createRbacGuards(rt.iamService, rt.auditLog);
    const app = express();
    app.use(express.json());
    app.use('/api/auth', createAuthRouter({ iamService: rt.iamService, guards }));
    app.use('/api/iam', createIamAdminRouter({ iamService: rt.iamService, guards }));

    const authz = (perm: PermissionKey, req: express.Request, res: express.Response) => {
      let ok = false;
      guards.requirePermission(perm)(req, res, () => {
        ok = true;
      });
      if (!ok) return null;
      const actor = (req as { iamActor?: { username: string } }).iamActor;
      return { operatorId: actor?.username ?? 'unknown' };
    };

    app.get('/api/ops/backups', (req, res) => {
      if (!authz('backups.view', req, res)) return;
      res.json({ backups: listDatabaseBackups(backupDir) });
    });
    app.post('/api/ops/backup', async (req, res) => {
      if (!authz('backups.create', req, res)) return;
      const { manifest } = await createDatabaseBackup(rt.db, backupDir, 'rbac', {
        vault: rt.secretVault,
      });
      res.status(201).json({ manifest });
    });
    app.put('/api/ops/backups/retention', (req, res) => {
      const a = authz('backups.create', req, res);
      if (!a) return;
      if (!authz('system.operations.manage', req, res)) return;
      const policy = updateBackupRetentionPolicy(rt.db, req.body, a.operatorId);
      res.json({ policy });
    });
    app.get('/api/ops/backups/:fileName/download', (req, res) => {
      if (!authz('backups.restore', req, res)) return;
      const p = resolveBackupPath(backupDir, req.params.fileName);
      res.sendFile(p);
    });
    app.delete('/api/ops/backups/:fileName', (req, res) => {
      if (!authz('backups.restore', req, res)) return;
      try {
        res.json(deleteDatabaseBackup({ backupDir, fileName: req.params.fileName }));
      } catch (err) {
        res
          .status(err instanceof BackupOperationError ? err.statusCode : 400)
          .json({ error: (err as Error).message });
      }
    });
    app.post('/api/ops/backups/:fileName/preflight', (req, res) => {
      if (!authz('backups.restore', req, res)) return;
      res.json({ preflight: rt.backupRestoreCoordinator.preflight(req.params.fileName) });
    });
    app.post('/api/ops/backups/:fileName/restore', async (req, res) => {
      const op = authz('backups.restore', req, res);
      if (!op) return;
      try {
        const result = await rt.backupRestoreCoordinator.executeRestore({
          fileName: req.params.fileName,
          confirmPhrase: String(req.body?.confirmPhrase ?? ''),
          actorId: op.operatorId,
          correlationId: 'rbac-test',
        });
        res.json(result);
      } catch (err) {
        res
          .status(err instanceof BackupOperationError ? err.statusCode : 400)
          .json({ error: (err as Error).message, code: (err as BackupOperationError).code });
      }
    });

    const server = await new Promise<http.Server>((resolve) => {
      const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
    });
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const superBoot = rt.iamService.bootstrapSuperAdmin(
        { username: 'rbac.super', displayName: 'Super', password: STRONG_PW },
        'cli'
      );
      const roles = rt.iamService.listRoles();
      const roleBySlug = (slug: string) => roles.find((r) => r.slug === slug)!.id;

      const makeBearer = (username: string, slug: string) => {
        rt.iamService.createUser(superBoot.actor, {
          username,
          displayName: username,
          password: STRONG_PW,
          roleIds: [roleBySlug(slug)],
          mustChangePassword: false,
        });
        return rt.iamService.login({ username, password: STRONG_PW });
      };

      const adminSess = makeBearer('rbac.admin', 'administrator');
      const auditorSess = makeBearer('rbac.auditor', 'auditor');
      const viewerSess = makeBearer('rbac.viewer', 'viewer');

      // Unauthenticated -> 401
      assert.equal((await fetch(`${baseUrl}/api/ops/backups`)).status, 401);

      // Viewer -> 403 on view
      assert.equal(
        (await fetch(`${baseUrl}/api/ops/backups`, { headers: { Authorization: `Bearer ${viewerSess.sessionToken}` } })).status,
        403
      );

      // Auditor -> 200 on view, 403 on create & retention update
      assert.equal(
        (await fetch(`${baseUrl}/api/ops/backups`, { headers: { Authorization: `Bearer ${auditorSess.sessionToken}` } })).status,
        200
      );
      assert.equal(
        (
          await fetch(`${baseUrl}/api/ops/backup`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${auditorSess.sessionToken}`, 'Content-Type': 'application/json' },
            body: JSON.stringify({ label: 'denied' }),
          })
        ).status,
        403
      );

      // Administrator -> 201 on create, 200 on retention update, 403 on download/delete/preflight/restore
      const adminCreate = await fetch(`${baseUrl}/api/ops/backup`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ label: 'admin-ok' }),
      });
      assert.equal(adminCreate.status, 201);
      const createdFile = (await adminCreate.json()).manifest.fileName as string;

      assert.equal(
        (
          await fetch(`${baseUrl}/api/ops/backups/retention`, {
            method: 'PUT',
            headers: { Authorization: `Bearer ${adminSess.sessionToken}`, 'Content-Type': 'application/json' },
            body: JSON.stringify({ maxBackupCount: 15 }),
          })
        ).status,
        200
      );

      for (const reqCfg of [
        { url: `/api/ops/backups/${createdFile}/download`, method: 'GET' },
        { url: `/api/ops/backups/${createdFile}`, method: 'DELETE' },
        { url: `/api/ops/backups/${createdFile}/preflight`, method: 'POST' },
        { url: `/api/ops/backups/${createdFile}/restore`, method: 'POST' },
      ]) {
        const resp = await fetch(`${baseUrl}${reqCfg.url}`, {
          method: reqCfg.method,
          headers: { Authorization: `Bearer ${adminSess.sessionToken}`, 'Content-Type': 'application/json' },
          body: reqCfg.method === 'POST' ? JSON.stringify({ confirmPhrase: 'CONFIRM_RESTORE' }) : undefined,
        });
        assert.equal(resp.status, 403, `Administrator must be denied ${reqCfg.method} ${reqCfg.url}`);
      }

      // Privilege escalation prevention: Administrator cannot create a custom role granting backups.restore
      assert.throws(
        () =>
          rt.iamService.createRole(adminSess.actor, {
            name: 'Self Escalated Backup Restore',
            permissions: ['backups.view', 'backups.restore'],
          }),
        (err: unknown) => err instanceof IamError && err.statusCode === 403
      );

      // Super Admin -> download (200), preflight (200), restore without phrase (400), restore with phrase (200)
      const dlResp = await fetch(`${baseUrl}/api/ops/backups/${createdFile}/download`, {
        headers: { Authorization: `Bearer ${superBoot.sessionToken}` },
      });
      assert.equal(dlResp.status, 200);

      const pfResp = await fetch(`${baseUrl}/api/ops/backups/${createdFile}/preflight`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${superBoot.sessionToken}` },
      });
      assert.equal(pfResp.status, 200);
      assert.equal((await pfResp.json()).preflight.ready, true);

      const missingPhraseResp = await fetch(`${baseUrl}/api/ops/backups/${createdFile}/restore`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${superBoot.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmPhrase: 'WRONG_PHRASE' }),
      });
      assert.equal(missingPhraseResp.status, 400);
      assert.equal((await missingPhraseResp.json()).code, 'RESTORE_CONFIRMATION_REQUIRED');

      const restoreOkResp = await fetch(`${baseUrl}/api/ops/backups/${createdFile}/restore`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${superBoot.sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmPhrase: 'CONFIRM_RESTORE' }),
      });
      assert.equal(restoreOkResp.status, 200);
      assert.equal((await restoreOkResp.json()).restored, true);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await rt.shutdown('test');
    }
  });

  it('9. Local administrator CLI (scripts/backup-cli.ts) creates, lists, inspects, and verifies backups without leaking secrets', () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'cli.sqlite');
    const backupDir = path.join(dir, 'backups');

    const db = new OperationalDatabase({ dbPath });
    const vault = new ProviderSecretVault(() => ({
      SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
    }));
    seedEncryptedIntegrations(db, vault);
    db.close();

    const env = {
      ...process.env,
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_PROVIDER_SECRET_KEY: KEY_HEX_A,
    };

    const createOut = execFileSync(
      'npx',
      ['tsx', 'scripts/backup-cli.ts', 'create', '--label', 'cli-check'],
      { cwd: process.cwd(), env, encoding: 'utf8', timeout: 30000 }
    );
    const created = JSON.parse(createOut);
    assert.equal(created.ok, true);
    assert.equal(created.manifest.formatVersion, BACKUP_FORMAT_VERSION);
    assert.equal(createOut.includes(KEY_HEX_A), false);
    assert.equal(createOut.includes('Stage9ASecretAiKey'), false);

    const fileName = created.manifest.fileName as string;

    const listOut = execFileSync('npx', ['tsx', 'scripts/backup-cli.ts', 'list'], {
      cwd: process.cwd(),
      env,
      encoding: 'utf8',
      timeout: 30000,
    });
    const listed = JSON.parse(listOut);
    assert.equal(listed.ok, true);
    assert.equal(listed.backups.length, 1);
    assert.equal(listed.backups[0].isLatestKnownGood, true);

    const verifyOut = execFileSync(
      'npx',
      ['tsx', 'scripts/backup-cli.ts', 'verify', fileName],
      { cwd: process.cwd(), env, encoding: 'utf8', timeout: 30000 }
    );
    const verified = JSON.parse(verifyOut);
    assert.equal(verified.ok, true);
    assert.equal(verified.verification.valid, true);
    assert.equal(verified.verification.secretVaultCompatibility.compatible, true);
    assert.equal(verified.verification.secretVaultCompatibility.decryptedVerifiedCount, 4);
    assert.equal(verifyOut.includes(KEY_HEX_A), false);
    assert.equal(verifyOut.includes('Stage9ASplunkEsSecretToken'), false);
  });
});
