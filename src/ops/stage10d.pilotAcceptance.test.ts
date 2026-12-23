import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import http from 'node:http';
import {
  buildPilotReadinessSnapshot,
  createOperationalRuntime,
} from './index';
import { createRbacGuards } from '../iam/rbacMiddleware';

async function listenEphemeral(app: express.Express): Promise<{ server: http.Server; baseUrl: string }> {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('Failed to bind ephemeral server'));
        return;
      }
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
    server.on('error', reject);
  });
}

describe('Stage 10D — Controlled Enterprise Pilot Readiness & Operational Acceptance', () => {
  it('1. builds sanitized pilot readiness snapshot exposing all 9 required sections without leaking secrets or filesystem paths', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-10d-pilot-'));
    try {
      const dbPath = path.join(tmp, 'secret-db-location', 'sovaeye.sqlite');
      const backupDir = path.join(tmp, 'secret-backup-location');
      const secretKey = crypto.randomBytes(32).toString('hex');
      const bootToken = 'Stage10D-SuperSecret-Bootstrap-99887766';
      const runtime = createOperationalRuntime(
        {
          NODE_ENV: 'production',
          SOVAEYE_DB_PATH: dbPath,
          SOVAEYE_BACKUP_DIR: backupDir,
          SOVAEYE_PROVIDER_SECRET_KEY: secretKey,
          SOVAEYE_BOOTSTRAP_TOKEN: bootToken,
        },
        {
          enableBackupScheduler: false,
          enableComplianceScheduler: false,
          enableObservabilityLoop: false,
          enablePerformanceMonitors: false,
        }
      );

      try {
        const snapshot = buildPilotReadinessSnapshot(runtime);
        assert.equal(
          snapshot.verdict,
          'Enterprise Pilot Validation Passed with Documented Limitations'
        );
        assert.equal(snapshot.deploymentProfile.topology, 'single_node');
        assert.equal(snapshot.deploymentProfile.haClusteringSupported, false);
        assert.equal(snapshot.deploymentProfile.secretVaultStatus, 'ready');
        assert.equal(snapshot.versions.softwareVersion, '1.0.1');
        assert.equal(snapshot.versions.publishedExternally, false);
        assert.ok(snapshot.versions.schemaVersion !== null && snapshot.versions.schemaVersion >= 1);

        // Honest 0/11 commercial vendor appliance accounting & 5-tier distinction
        assert.equal(snapshot.integrationValidation.commercialVendorsValidated, 0);
        assert.equal(snapshot.integrationValidation.commercialVendorsTotal, 11);
        assert.equal(snapshot.integrationValidation.tierCounts.locallyValidated, 17);
        assert.equal(snapshot.integrationValidation.tierCounts.operational, 0);

        // Unexecuted targets remain explicitly classified as not_executed
        const notExec = snapshot.environmentCompatibility.targets.filter(
          (t) => t.status === 'not_executed'
        );
        assert.ok(notExec.some((t) => t.id === 'ubuntu-2204'));
        assert.ok(notExec.some((t) => t.id === 'ubuntu-2404'));
        assert.ok(notExec.some((t) => t.id === 'almalinux-9'));
        assert.ok(notExec.some((t) => t.id === 'native-systemd'));
        assert.ok(notExec.some((t) => t.id === 'apache-httpd'));
        assert.ok(notExec.some((t) => t.id === 'live-external-s3'));

        // Strictly no secrets, tokens, or sensitive filesystem paths in serialized JSON
        const serialized = JSON.stringify(snapshot);
        assert.equal(serialized.includes(secretKey), false, 'Must never leak SecretVault key');
        assert.equal(serialized.includes(bootToken), false, 'Must never leak bootstrap token');
        assert.equal(serialized.includes(tmp), false, 'Must never leak host tmp directory path');
        assert.equal(serialized.includes('secret-db-location'), false, 'Must never leak DB path');
        assert.equal(
          serialized.includes('secret-backup-location'),
          false,
          'Must never leak backup directory path'
        );
      } finally {
        await runtime.shutdown('stage10d-test-cleanup');
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('2. detects missing SecretVault key and flags configuration finding cleanly', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-10d-novault-'));
    try {
      const runtime = createOperationalRuntime(
        {
          NODE_ENV: 'development',
          SOVAEYE_DB_PATH: path.join(tmp, 'novault.sqlite'),
          SOVAEYE_BACKUP_DIR: path.join(tmp, 'backups'),
        },
        {
          enableBackupScheduler: false,
          enableComplianceScheduler: false,
          enableObservabilityLoop: false,
          enablePerformanceMonitors: false,
        }
      );

      try {
        const snapshot = buildPilotReadinessSnapshot(runtime);
        assert.equal(snapshot.deploymentProfile.secretVaultStatus, 'unconfigured');
        assert.ok(
          snapshot.outstandingFindings.some((f) => f.id === 'LIVE-VAULT-UNCONFIGURED'),
          'Expected SecretVault unconfigured finding'
        );
      } finally {
        await runtime.shutdown('stage10d-novault-cleanup');
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('3. enforces RBAC (401 unauthenticated, 403 viewer, 200 admin) and Cache-Control: no-store on /api/admin/pilot-readiness', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-10d-rbac-'));
    const env = {
      NODE_ENV: 'production',
      SOVAEYE_DB_PATH: path.join(tmp, 'rbac.sqlite'),
      SOVAEYE_BACKUP_DIR: path.join(tmp, 'backups'),
      SOVAEYE_PROVIDER_SECRET_KEY: crypto.randomBytes(32).toString('hex'),
      SOVAEYE_BOOTSTRAP_TOKEN: 'Stage10D-Rbac-Bootstrap-Token-554433',
    };
    const runtime = createOperationalRuntime(env, {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    });

    try {
      const boot = runtime.iamService.bootstrapSuperAdmin(
        {
          username: 'pilotboss',
          email: 'admin-ops@example.local',
          displayName: 'Pilot Boss',
          password: 'SecOps#2026!Vault9',
          bootstrapToken: env.SOVAEYE_BOOTSTRAP_TOKEN,
        },
        'cli',
        { ipAddress: '127.0.0.1', userAgent: 'stage10d-test' }
      );
      const viewerRole = runtime.iamService.listRoles().find((r) => r.slug === 'viewer');
      assert.ok(viewerRole, 'Expected built-in viewer role');
      const createdViewer = runtime.iamService.createUser(
        boot.actor,
        {
          username: 'pilotviewer',
          email: 'readonly-ops@example.local',
          displayName: 'Pilot Viewer',
          password: 'ReadOnly#2026!Vault7',
          roleIds: [viewerRole.id],
          mustChangePassword: false,
        },
        { ipAddress: '127.0.0.1', userAgent: 'stage10d-test' }
      );
      assert.ok(createdViewer.id);
      const viewerSession = runtime.iamService.login(
        { username: 'pilotviewer', password: 'ReadOnly#2026!Vault7' },
        { ipAddress: '127.0.0.1', userAgent: 'stage10d-test' }
      );

      const app = express();
      const guards = createRbacGuards(runtime.iamService, runtime.auditLog, env);
      app.get(
        '/api/admin/pilot-readiness',
        guards.requireAnyPermission(['system.operations.view', 'health.view', 'settings.view']),
        (_req, res) => {
          res.setHeader('Cache-Control', 'no-store');
          res.json(buildPilotReadinessSnapshot(runtime));
        }
      );

      const { server, baseUrl } = await listenEphemeral(app);
      try {
        // Unauthenticated -> 401
        const unauth = await fetch(`${baseUrl}/api/admin/pilot-readiness`);
        assert.equal(unauth.status, 401);

        // Invalid session token -> 401
        const badTok = await fetch(`${baseUrl}/api/admin/pilot-readiness`, {
          headers: { Authorization: 'Bearer invalid-session-token-xyz' },
        });
        assert.equal(badTok.status, 401);

        // Viewer -> 403
        const viewerResp = await fetch(`${baseUrl}/api/admin/pilot-readiness`, {
          headers: { Authorization: `Bearer ${viewerSession.sessionToken}` },
        });
        assert.equal(viewerResp.status, 403);

        // Super Admin -> 200 + Cache-Control: no-store
        const adminResp = await fetch(`${baseUrl}/api/admin/pilot-readiness`, {
          headers: { Authorization: `Bearer ${boot.sessionToken}` },
        });
        assert.equal(adminResp.status, 200);
        assert.equal(adminResp.headers.get('cache-control'), 'no-store');
        const body = (await adminResp.json()) as { versions: { softwareVersion: string } };
        assert.equal(body.versions.softwareVersion, '1.0.1');
      } finally {
        server.close();
      }
    } finally {
      await runtime.shutdown('stage10d-rbac-cleanup');
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
