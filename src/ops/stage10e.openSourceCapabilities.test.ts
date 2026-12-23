import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import {
  buildFindingsCsvReport,
  buildMarkdownExecutiveReport,
  buildSarif210Report,
  escapeCsvFormulaCell,
} from '../scanners/reportExport';
import {
  FindingTriageValidationError,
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

describe('Stage 10E — Open-Source Capabilities: SARIF 2.1.0, Safe CSV, Markdown & Persistent Findings Triage', () => {
  it('1. generates valid OASIS SARIF 2.1.0 with CWE tags, secret redaction, and simulation provenance', () => {
    const sampleReport = {
      project: { name: 'SoVaEye', version: '1.0.1' },
      assessment_scope: { target_url: 'https://lab.example.local', scan_profile: 'standard' },
      evidence_origin: 'simulation',
      simulation_warning: 'SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE',
      executive_summary: 'Simulated posture check.',
      scan_statistics: {
        completed_at: '2026-12-20T09:00:00.000Z',
        severity_counts: { Critical: 1, High: 0, Medium: 1, Low: 0, Informational: 0 },
      },
      findings: [
        {
          id: 'HDR-001',
          title: 'Missing Strict-Transport-Security Header',
          severity: 'Critical',
          status: 'Confirmed',
          result_status: 'fail',
          confidence: 'High',
          cvss_score: 9.1,
          category: 'Transport Security',
          scanner_name: 'security_headers',
          affected_url: 'https://lab.example.local/login',
          summary: 'HSTS header absent on TLS endpoint (CWE-319).',
          business_impact: 'Downgrade attacks possible.',
          remediation: 'Enable Strict-Transport-Security with max-age=31536000.',
          references: ['https://cwe.mitre.org/data/definitions/319.html'],
          evidence: { Authorization: 'Bearer super-secret-jwt-token-should-redact-1234567890' },
        },
        {
          id: 'CORS-002',
          title: 'Permissive CORS Origin Reflection',
          severity: 'Medium',
          status: 'Confirmed',
          result_status: 'warning',
          confidence: 'Medium',
          cvss_score: null,
          category: 'Access Control',
          scanner_name: 'cors_posture',
          affected_url: 'https://lab.example.local/api/v1',
          summary: 'Reflected arbitrary Origin header (CWE-942).',
          business_impact: 'Cross-origin data exposure.',
          remediation: 'Restrict Access-Control-Allow-Origin to explicit allowlist.',
          references: ['CWE-942'],
        },
      ],
    };

    const sarif = buildSarif210Report(sampleReport, { version: '1.0.1' }) as any;
    assert.equal(sarif.version, '2.1.0');
    assert.match(String(sarif.$schema), /sarif-schema-2\.1\.0\.json$/);
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].tool.driver.name, 'SoVaEye');
    assert.equal(sarif.runs[0].tool.driver.version, '1.0.1');
    assert.equal(sarif.runs[0].tool.driver.rules.length, 2);
    assert.equal(sarif.runs[0].results.length, 2);
    assert.equal(sarif.runs[0].results[0].level, 'error');
    assert.equal(sarif.runs[0].results[1].level, 'warning');
    assert.ok(sarif.runs[0].tool.driver.rules[0].properties.tags.includes('CWE-319'));
    assert.ok(sarif.runs[0].tool.driver.rules[0].properties.tags.includes('evidence-origin:simulation'));
    assert.equal(sarif.runs[0].invocations[0].properties.evidenceOrigin, 'simulation');
    assert.equal(sarif.runs[0].invocations[0].properties.realVendorVerified, '0/11');

    const serialized = JSON.stringify(sarif);
    assert.equal(
      serialized.includes('super-secret-jwt-token-should-redact-1234567890'),
      false,
      'SARIF export must redact embedded secrets'
    );
  });

  it('2. neutralizes OWASP CSV formula injection triggers and formats Markdown cleanly', () => {
    assert.equal(escapeCsvFormulaCell('=CMD|\' /C calc\'!A0'), `"'=CMD|' /C calc'!A0"`);
    assert.equal(escapeCsvFormulaCell('+1+1'), `"'` + `+1+1"`);
    assert.equal(escapeCsvFormulaCell('-2+3'), `"'-2+3"`);
    assert.equal(escapeCsvFormulaCell('@SUM(1+1)'), `"'@SUM(1+1)"`);
    assert.equal(escapeCsvFormulaCell('  =HYPERLINK("http://evil")'), `"'  =HYPERLINK(""http://evil"")"`);
    assert.equal(escapeCsvFormulaCell('Normal "quoted" text'), `"Normal ""quoted"" text"`);

    const report = {
      project: { version: '1.0.1' },
      assessment_scope: { target_url: 'https://app.example.local', scan_profile: 'passive' },
      evidence_origin: 'simulation',
      executive_summary: 'Summary line.',
      scan_statistics: { severity_counts: { Critical: 0, High: 1, Medium: 0, Low: 0, Informational: 0 } },
      findings: [
        {
          id: 'CSV-001',
          title: '=HYPERLINK("https://evil.example","Click")',
          severity: 'High',
          status: 'Confirmed',
          result_status: 'fail',
          confidence: 'High',
          cvss_score: 7.8,
          category: 'Injection',
          scanner_name: 'xss_posture',
          affected_url: 'https://app.example.local/search',
          summary: '+SUM(A1:A2)',
          business_impact: 'Spreadsheet formula execution.',
          remediation: 'Sanitize cells.',
        },
      ],
      assessment_limitations: ['Single-node passive verification only.'],
    };

    const csv = buildFindingsCsvReport(report);
    const lines = csv.split('\n');
    assert.equal(lines.length, 2);
    assert.ok(lines[1].includes(`"'=HYPERLINK(""https://evil.example"",""Click"")"`));
    assert.ok(lines[1].includes(`"'+SUM(A1:A2)"`));

    const md = buildMarkdownExecutiveReport(report);
    assert.ok(md.includes('# SoVaEye v1.0.1 — Simulated Security Assessment Report'));
    assert.ok(md.includes('SIMULATED ENVIRONMENT'));
    assert.ok(md.includes('CSV-001'));
    assert.ok(md.includes('Single-node passive verification only.'));
  });

  it('3. persists finding triage states in SQLite v18 with secret redaction, audit trail, and strict RBAC', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-10e-triage-'));
    const env = {
      NODE_ENV: 'production',
      SOVAEYE_DB_PATH: path.join(tmp, 'triage.sqlite'),
      SOVAEYE_BACKUP_DIR: path.join(tmp, 'backups'),
      SOVAEYE_PROVIDER_SECRET_KEY: crypto.randomBytes(32).toString('hex'),
      SOVAEYE_BOOTSTRAP_TOKEN: 'Stage10E-Triage-Bootstrap-Token-778899',
    };
    const runtime = createOperationalRuntime(env, {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    });

    try {
      assert.equal(runtime.db.getSchemaVersion(), 18, 'Expected SQLite schema v18');

      // Direct service validation + secret redaction + audit verification
      assert.throws(
        () =>
          runtime.findingsTriageService.upsertTriageState(
            {
              findingKey: 'HDR-001::https://app.local',
              findingId: 'HDR-001',
              triageStatus: 'invalid_state' as any,
            },
            'admin-1',
            'corr-1'
          ),
        FindingTriageValidationError
      );

      const saved = runtime.findingsTriageService.upsertTriageState(
        {
          findingKey: 'HDR-001::https://app.local',
          findingId: 'HDR-001',
          targetUrl: 'https://app.local',
          triageStatus: 'in_review',
          assignee: 'secops-lead',
          notes: ["Assigned ticket SEC-401; token=ghp", "_1234567890abcdefghijklmnopqrstuvwxyz1234 must be redacted."].join(''),
        },
        'admin-1',
        'corr-2'
      );
      assert.equal(saved.triageStatus, 'in_review');
      assert.equal(saved.assignee, 'secops-lead');
      assert.equal(saved.notes.includes(["ghp", "_1234567890abcdefghijklmnopqrstuvwxyz1234"].join('')), false);
      assert.equal(runtime.findingsTriageService.listTriageStates({ status: 'in_review' }).length, 1);

      const auditCheck = runtime.auditLog.verifyIntegrity();
      assert.equal(auditCheck.valid, true);

      // HTTP RBAC enforcement (401 unauth, 403 viewer on PUT, 200 admin on PUT + Cache-Control: no-store)
      const boot = runtime.iamService.bootstrapSuperAdmin(
        {
          username: 'triageadmin',
          email: 'triage-ops@example.local',
          displayName: 'Triage Admin',
          password: 'SecOps#2026!Vault9',
          bootstrapToken: env.SOVAEYE_BOOTSTRAP_TOKEN,
        },
        'cli',
        { ipAddress: '127.0.0.1', userAgent: 'stage10e-test' }
      );
      const viewerRole = runtime.iamService.listRoles().find((r) => r.slug === 'viewer');
      assert.ok(viewerRole);
      runtime.iamService.createUser(
        boot.actor,
        {
          username: 'triageviewer',
          email: 'triage-view@example.local',
          displayName: 'Triage Viewer',
          password: 'ReadOnly#2026!Vault7',
          roleIds: [viewerRole.id],
          mustChangePassword: false,
        },
        { ipAddress: '127.0.0.1', userAgent: 'stage10e-test' }
      );
      const viewerSession = runtime.iamService.login(
        { username: 'triageviewer', password: 'ReadOnly#2026!Vault7' },
        { ipAddress: '127.0.0.1', userAgent: 'stage10e-test' }
      );

      const app = express();
      app.use(express.json());
      const guards = createRbacGuards(runtime.iamService, runtime.auditLog, env);
      app.get('/api/findings/triage', guards.requirePermission('findings.view'), (_req, res) => {
        res.setHeader('Cache-Control', 'no-store');
        res.json({ items: runtime.findingsTriageService.listTriageStates() });
      });
      app.put('/api/findings/triage', guards.requirePermission('findings.update'), (req, res) => {
        res.setHeader('Cache-Control', 'no-store');
        const record = runtime.findingsTriageService.upsertTriageState(
          req.body,
          (req as any).iamActor.username,
          'corr-http'
        );
        res.json({ record });
      });

      const { server, baseUrl } = await listenEphemeral(app);
      try {
        const unauth = await fetch(`${baseUrl}/api/findings/triage`);
        assert.equal(unauth.status, 401);

        // Viewer can read (200) but cannot mutate (403)
        const viewerGet = await fetch(`${baseUrl}/api/findings/triage`, {
          headers: { Authorization: `Bearer ${viewerSession.sessionToken}` },
        });
        assert.equal(viewerGet.status, 200);
        assert.equal(viewerGet.headers.get('cache-control'), 'no-store');

        const viewerPut = await fetch(`${baseUrl}/api/findings/triage`, {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${viewerSession.sessionToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            findingKey: 'HDR-001::https://app.local',
            findingId: 'HDR-001',
            triageStatus: 'remediated',
          }),
        });
        assert.equal(viewerPut.status, 403);

        // Admin can mutate (200)
        const adminPut = await fetch(`${baseUrl}/api/findings/triage`, {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${boot.sessionToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            findingKey: 'HDR-001::https://app.local',
            findingId: 'HDR-001',
            triageStatus: 'remediated',
            assignee: 'platform-eng',
            notes: 'HSTS enabled in Nginx TLS config.',
          }),
        });
        assert.equal(adminPut.status, 200);
        assert.equal(adminPut.headers.get('cache-control'), 'no-store');
        const updated = (await adminPut.json()) as { record: { triageStatus: string } };
        assert.equal(updated.record.triageStatus, 'remediated');
      } finally {
        server.close();
      }
    } finally {
      await runtime.shutdown('stage10e-triage-cleanup');
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
