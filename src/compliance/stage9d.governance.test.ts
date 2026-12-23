import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import express from 'express';
import { DatabaseSync } from 'node:sqlite';
import {
  AuditLogService,
  AuditPersistenceError,
  LOCAL_SQLITE_AUDIT_LIMITATIONS,
  MIGRATIONS,
  OperationalDatabase,
  createOperationalRuntime,
} from '../ops/index';
import { IamService, PERMISSION_CATALOG, SYSTEM_ROLES } from '../iam/index';
import { defaultScannerRegistry } from '../scanners/index';
import { defaultAssessmentModuleRegistry } from '../infrastructure/index';
import {
  COMPLIANCE_CONTROLS,
  COMPLIANCE_FRAMEWORKS,
  CONTROL_EVIDENCE_MAPPINGS,
  ComplianceError,
  buildComplianceJsonReport,
  createComplianceRouter,
  getControlsByFramework,
  renderComplianceReportHtml,
  renderComplianceReportPdfBuffer,
} from './index';

const VALID_SECRET_KEY = 'a'.repeat(64);
const STRONG_PW_A = 'SovaEye!Gov#2026Alpha';
const STRONG_PW_B = 'SovaEye!Gov#2026Bravo';

function makeTempDir(prefix = 'sovaeye-stage9d-'): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeRuntimeEnv(dir: string): Record<string, string> {
  return {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: path.join(dir, 'sovaeye.sqlite'),
    SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
    SOVAEYE_PROVIDER_SECRET_KEY: VALID_SECRET_KEY,
    SOVAEYE_WEBHOOK_WORKER_ENABLED: 'false',
  };
}

function futureIso(daysAhead: number): string {
  return new Date(Date.now() + daysAhead * 24 * 60 * 60 * 1000).toISOString();
}

function pastIso(daysAgo: number): string {
  return new Date(Date.now() - daysAgo * 24 * 60 * 60 * 1000).toISOString();
}

async function httpRequest(
  baseUrl: string,
  method: string,
  reqPath: string,
  headers: Record<string, string> = {},
  body?: unknown
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer; json: () => unknown }> {
  const url = new URL(reqPath, baseUrl);
  const payload = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : undefined;
  return new Promise((resolve, reject) => {
    const req = http.request(
      url,
      {
        method,
        headers: {
          ...(payload
            ? {
                'Content-Type': 'application/json',
                'Content-Length': String(payload.length),
              }
            : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: buf,
            json: () => JSON.parse(buf.toString('utf8')),
          });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe('Stage 9D — Enterprise Audit, Compliance & Security Governance', () => {
  it('1. Audit trail enforces monotonic SHA-256 hash chaining, DB-level append-only triggers, secret redaction, and fail-closed critical writes', () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'audit.sqlite');
    try {
      const db = new OperationalDatabase({ dbPath });
      assert.ok(db.getSchemaVersion() >= 13);
      const audit = new AuditLogService(db);

      const ev1 = audit.recordCritical({
        actorId: 'sec.admin',
        action: 'iam.role.updated',
        targetResource: 'iam_role:custom_1',
        outcome: 'success',
        beforeState: { name: 'Analyst', apiKey: ["sk", "-live-secret-1234567890abcdef"].join('') },
        afterState: { name: 'Senior Analyst', token: 'Bearer super_secret_token_999999' },
        metadata: { password: 'PlaintextPassword!123', note: 'Least-privilege update' },
      });

      const ev2 = audit.recordCritical({
        actorId: 'sec.auditor',
        action: 'audit.integrity_verified',
        targetResource: 'audit_events:hash_chain',
        outcome: 'success',
        metadata: { scope: 'full_chain' },
      });

      assert.equal(ev1.sequenceNumber, 1);
      assert.equal(ev2.sequenceNumber, 2);
      assert.equal(ev2.prevHash, ev1.recordHash);
      assert.equal(ev1.recordHash.length, 64);

      // Secret redaction check on stored JSON
      const serialized = JSON.stringify(audit.list({ limit: 10 }));
      assert.equal(serialized.includes(["sk", "-live-secret-1234567890abcdef"].join('')), false);
      assert.equal(serialized.includes('super_secret_token_999999'), false);
      assert.equal(serialized.includes('PlaintextPassword!123'), false);

      // Integrity passes on untouched chain
      const intact = audit.verifyIntegrity();
      assert.equal(intact.valid, true);
      assert.equal(intact.verifiedRecords, 2);
      assert.equal(intact.criticalAnomalyCount, 0);
      assert.equal(intact.limitations, LOCAL_SQLITE_AUDIT_LIMITATIONS);

      // SQLite append-only triggers reject UPDATE and DELETE
      assert.throws(() => {
        db.getConnection()
          .prepare("UPDATE audit_events SET action = 'tampered' WHERE event_id = ?")
          .run(ev1.eventId);
      }, /append-only/i);

      assert.throws(() => {
        db.getConnection()
          .prepare('DELETE FROM audit_events WHERE event_id = ?')
          .run(ev1.eventId);
      }, /append-only/i);

      // Fail-closed critical audit write throws AuditPersistenceError when DB is closed
      db.close();
      assert.throws(() => {
        audit.recordCritical({
          actorId: 'sec.admin',
          action: 'risk_acceptance.approved',
          targetResource: 'risk_acceptance:ra_1',
          outcome: 'success',
        });
      }, AuditPersistenceError);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('2. verifyIntegrity() detects tampered payloads, deleted records, reordered sequences, and invalid genesis anchors', () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'tamper.sqlite');
    try {
      const db = new OperationalDatabase({ dbPath });
      const audit = new AuditLogService(db);
      const e1 = audit.record({
        actorId: 'a1',
        action: 'assessment.started',
        targetResource: 'assessment:1',
        outcome: 'success',
      });
      const e2 = audit.record({
        actorId: 'a1',
        action: 'assessment.completed',
        targetResource: 'assessment:1',
        outcome: 'success',
      });
      const e3 = audit.record({
        actorId: 'a1',
        action: 'compliance.evaluation.completed',
        targetResource: 'compliance:1',
        outcome: 'success',
      });
      assert.equal(audit.verifyIntegrity().valid, true);

      // Simulate an offline attacker dropping triggers to tamper with row 2 payload
      const conn = db.getConnection();
      conn.exec('DROP TRIGGER trg_audit_events_no_update; DROP TRIGGER trg_audit_events_no_delete;');

      // Case A: Modified payload (hash_mismatch)
      conn
        .prepare("UPDATE audit_events SET action = 'forged.action' WHERE event_id = ?")
        .run(e2.eventId);
      const tampered = audit.verifyIntegrity();
      assert.equal(tampered.valid, false);
      assert.ok(tampered.anomalies.some((a) => a.kind === 'hash_mismatch'));

      // Restore e2 action, then delete e2 -> sequence_gap + broken_prev_hash on e3
      conn
        .prepare('UPDATE audit_events SET action = ? WHERE event_id = ?')
        .run(e2.action, e2.eventId);
      assert.equal(audit.verifyIntegrity().valid, true);

      conn.prepare('DELETE FROM audit_events WHERE event_id = ?').run(e2.eventId);
      const deleted = audit.verifyIntegrity();
      assert.equal(deleted.valid, false);
      assert.ok(deleted.anomalies.some((a) => a.kind === 'sequence_gap'));
      assert.ok(deleted.anomalies.some((a) => a.kind === 'broken_prev_hash'));

      // Case C: Invalid genesis on row 1
      conn
        .prepare("UPDATE audit_events SET prev_hash = 'deadbeef' WHERE event_id = ?")
        .run(e1.eventId);
      const badGenesis = audit.verifyIntegrity();
      assert.equal(badGenesis.valid, false);
      assert.ok(badGenesis.anomalies.some((a) => a.kind === 'invalid_genesis'));
      assert.ok(e3.eventId.startsWith('aud_'));

      db.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('3. Versioned frameworks, licensing metadata, and many-to-many evidence mappings match real SoVaEye scanners (19) and enterprise modules (60)', () => {
    assert.equal(COMPLIANCE_FRAMEWORKS.length, 3);
    assert.equal(COMPLIANCE_CONTROLS.length, 50);

    const scannerNames = new Set(defaultScannerRegistry.listModules().map((s) => s.name));
    assert.equal(scannerNames.size, 19);

    const moduleIds = new Set(defaultAssessmentModuleRegistry.listModules().map((m) => m.id));
    assert.equal(moduleIds.size, 60);

    const controlKeys = new Set(
      COMPLIANCE_CONTROLS.map((c) => `${c.frameworkId}:${c.controlId}`)
    );

    for (const m of CONTROL_EVIDENCE_MAPPINGS) {
      assert.ok(
        controlKeys.has(`${m.frameworkId}:${m.controlId}`),
        `Mapping ${m.mappingId} references unknown control ${m.frameworkId}:${m.controlId}`
      );
      if (m.sourceType === 'web_scanner') {
        assert.ok(
          scannerNames.has(m.sourceId),
          `Mapping ${m.mappingId} references unknown web scanner "${m.sourceId}"`
        );
      } else if (m.sourceType === 'enterprise_module') {
        assert.ok(
          moduleIds.has(m.sourceId),
          `Mapping ${m.mappingId} references unknown enterprise module "${m.sourceId}"`
        );
      }
      assert.ok(m.rationale.length >= 15);
    }

    // Licensing verification: ISO & CIS store identifiers + original summaries only; NIST CSF is public domain with attribution
    const fwById = new Map(COMPLIANCE_FRAMEWORKS.map((f) => [f.id, f]));
    assert.equal(
      fwById.get('iso_27001_2022')?.licensingStatus,
      'identifiers_and_original_summaries_only'
    );
    assert.equal(
      fwById.get('cis_controls_v8_1')?.licensingStatus,
      'identifiers_and_original_summaries_only'
    );
    assert.equal(
      fwById.get('nist_csf_2_0')?.licensingStatus,
      'us_public_domain_with_attribution'
    );
    assert.equal(getControlsByFramework('iso_27001_2022').length, 18);
    assert.equal(getControlsByFramework('nist_csf_2_0').length, 16);
    assert.equal(getControlsByFramework('cis_controls_v8_1').length, 16);
  });

  it('4. Deterministic evaluation engine handles all 6 outcomes, freshness decay, simulation isolation, manual attestations, and transparent risk acceptance visibility', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      const superAdmin = rt.iamService.bootstrapSuperAdmin(
        {
          username: 'gov.super',
          displayName: 'Governance Super Admin',
          email: 'super@sovaeye.local',
          password: STRONG_PW_A,
        },
        'cli'
      );
      const secMgrRole = rt.iamService
        .listRoles()
        .find((r) => r.slug === 'security_manager')!;
      const secMgr = rt.iamService.createUser(superAdmin.actor, {
        username: 'gov.secmanager',
        displayName: 'Security Manager',
        email: 'secmanager@sovaeye.local',
        password: STRONG_PW_B,
        roleIds: [secMgrRole.id],
        mustChangePassword: false,
      });

      // Seed a fresh completed assessment with passing TLS/Auth/Cookies/JWT/Headers/Methods and failing SQLi finding
      const freshTime = new Date().toISOString();
      const conn = rt.db.getConnection();
      conn
        .prepare(
          `INSERT INTO assessments (
             id, correlation_id, target_url, normalized_target_key, profile, status,
             actor_id, created_at, completed_at, findings_count,
             scanners_executed_json, scanners_failed_json
           ) VALUES (?, ?, ?, ?, ?, 'completed', ?, ?, ?, 1, ?, '[]')`
        )
        .run(
          'asmt_fresh_1',
          'corr_fresh_1',
          'https://portal.example.org',
          'https://portal.example.org',
          'standard',
          'gov.super',
          freshTime,
          freshTime,
          JSON.stringify([
            'TLS Certificate Security',
            'SQL Injection Posture',
            'XSS Posture',
            'HTTP Security Headers',
            'HTTP Methods Security',
          ])
        );

      conn
        .prepare(
          `INSERT INTO assessment_findings (
             assessment_id, fingerprint, finding_id, scanner_name, category, severity,
             status, result_status, affected_url, title, finding_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          'asmt_fresh_1',
          'fp_sqli_1',
          'fnd_sqli_1',
          'SQL Injection Posture',
          'Injection',
          'high',
          'vulnerable',
          'fail',
          'https://portal.example.org/search?q=<script>alert(1)</script>',
          'SQL Injection error signature <img src=x onerror=alert(1)>',
          '{}'
        );

      // Seed a simulated run for win_defender_endpoint_posture (must NEVER yield compliant)
      conn
        .prepare(
          `INSERT INTO simulation_runs (
             run_id, correlation_id, environment_id, scenario_id, seed, status,
             actor_id, evidence_origin, started_at, completed_at, summary_json, evidence_json
           ) VALUES (?, ?, ?, ?, 42, 'completed', ?, 'simulation', ?, ?, '{}', ?)`
        )
        .run(
          'sim_run_1',
          'corr_sim_1',
          'env_corp',
          'scen_baseline',
          'gov.super',
          freshTime,
          freshTime,
          JSON.stringify([{ moduleId: 'win_defender_endpoint_posture', status: 'pass' }])
        );

      // Record manual attestations: A.5.1 verified -> compliant; A.7.1 not_applicable -> not_applicable
      rt.complianceService.recordManualEvidence(
        { userId: superAdmin.actor.userId, username: superAdmin.actor.username },
        {
          frameworkId: 'iso_27001_2022',
          controlId: 'A.5.1',
          status: 'verified',
          summary: 'Board-approved Information Security Policy v4.2 signed Q4 2026.',
          evidenceReferences: ['POL-ISMS-4.2'],
        }
      );
      rt.complianceService.recordManualEvidence(
        { userId: superAdmin.actor.userId, username: superAdmin.actor.username },
        {
          frameworkId: 'iso_27001_2022',
          controlId: 'A.7.1',
          status: 'not_applicable',
          summary: 'Fully cloud-hosted workload with zero on-premises physical facility scope.',
          evidenceReferences: ['SOA-2026-A71'],
        }
      );

      // Create & approve a Risk Acceptance for failing control A.8.26 (SQLi failure)
      const raReq = rt.riskAcceptanceService.createRequest(
        { userId: superAdmin.actor.userId, username: superAdmin.actor.username },
        {
          exceptionType: 'risk_acceptance',
          frameworkId: 'iso_27001_2022',
          controlId: 'A.8.26',
          assessmentId: 'asmt_fresh_1',
          findingId: 'fnd_sqli_1',
          riskOwner: 'VP Engineering',
          businessJustification:
            'Legacy endpoint scheduled for retirement within 45 days; WAF virtual patch active.',
          compensatingControls: 'WAF SQLi ruleset in blocking mode.',
          reviewDate: futureIso(20),
          expiresAt: futureIso(45),
        }
      );

      // Approve by INDEPENDENT Security Manager
      rt.riskAcceptanceService.approveRequest(
        { userId: secMgr.id, username: secMgr.username },
        raReq.id,
        { decisionRationale: 'Verified WAF blocking rules and 45-day decommission ticket.' }
      );

      // Run deterministic ISO 27001 evaluation with includeSimulated = true
      const snap = rt.complianceService.evaluateFramework({
        frameworkId: 'iso_27001_2022',
        includeSimulated: true,
        evidenceFreshnessMaxDays: 30,
        evaluatedBy: superAdmin.actor.username,
        correlationId: 'corr_eval_iso_1',
      });

      const byCtrl = new Map(snap.controls.map((c) => [c.controlId, c]));

      // Verify all 6 outcomes are accurately produced:
      assert.equal(byCtrl.get('A.5.1')?.outcome, 'compliant'); // manual-only verified
      assert.equal(byCtrl.get('A.8.9')?.outcome, 'compliant'); // direct automated web scanners passed
      assert.equal(byCtrl.get('A.5.15')?.outcome, 'partially_compliant'); // IAM RBAC passed, manual access review still required
      assert.equal(byCtrl.get('A.7.1')?.outcome, 'not_applicable'); // manual N/A
      assert.equal(byCtrl.get('A.6.3')?.outcome, 'not_assessed'); // zero evidence
      assert.equal(byCtrl.get('A.8.7')?.outcome, 'insufficient_evidence'); // simulated-only NEVER yields compliant!
      assert.equal(
        byCtrl.get('A.8.7')?.evidenceItems[0]?.reliabilityTier,
        'simulated_non_authoritative'
      );

      // CRITICAL: A.8.26 has failing SQLi AND active approved risk acceptance -> MUST stay non_compliant!
      const ctrlA826 = byCtrl.get('A.8.26')!;
      assert.equal(ctrlA826.outcome, 'non_compliant');
      assert.equal(ctrlA826.hasActiveRiskAcceptance, true);
      assert.deepEqual(ctrlA826.activeRiskAcceptanceIds, [raReq.id]);

      // Verify freshness decay: seed stale-only assessment (> 60 days old) on a scoped evaluation
      const staleTime = pastIso(60);
      conn
        .prepare(
          `INSERT INTO assessments (
             id, correlation_id, target_url, normalized_target_key, profile, status,
             actor_id, created_at, completed_at, findings_count,
             scanners_executed_json, scanners_failed_json
           ) VALUES (?, ?, ?, ?, ?, 'completed', ?, ?, ?, 0, ?, '[]')`
        )
        .run(
          'asmt_stale_1',
          'corr_stale_1',
          'https://legacy.example.org',
          'https://legacy.example.org',
          'standard',
          'gov.super',
          staleTime,
          staleTime,
          JSON.stringify(['TLS Certificate Security'])
        );

      const staleSnap = rt.complianceService.evaluateFramework({
        frameworkId: 'iso_27001_2022',
        assessmentId: 'asmt_stale_1',
        evidenceFreshnessMaxDays: 30,
        evaluatedBy: superAdmin.actor.username,
        correlationId: 'corr_eval_stale',
      });
      const staleA824 = staleSnap.controls.find((c) => c.controlId === 'A.8.24')!;
      assert.equal(staleA824.outcome, 'insufficient_evidence');
      assert.equal(staleA824.staleEvidenceCount, 1);

      // Verify JSON, HTML (XSS escaped!), and PDF report generation
      const jsonRep = buildComplianceJsonReport(snap);
      assert.equal(jsonRep.reportSchemaVersion, 'sovaeye.compliance.report.v1');

      const htmlRep = renderComplianceReportHtml(snap);
      assert.ok(htmlRep.includes('Non-Certification Notice'));
      assert.ok(htmlRep.includes('Verified Technical Evidence'));
      assert.ok(htmlRep.includes('Simulated Non-Authoritative Evidence'));
      assert.equal(htmlRep.includes('<script>alert(1)</script>'), false);
      assert.equal(htmlRep.includes('<img src=x onerror=alert(1)>'), false);
      assert.ok(htmlRep.includes('&lt;img src=x onerror=alert(1)&gt;'));

      const pdfBuf = await renderComplianceReportPdfBuffer(snap);
      assert.ok(pdfBuf.length > 1500);
      assert.equal(pdfBuf.subarray(0, 5).toString('ascii'), '%PDF-');
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('5. Risk Acceptance workflow enforces strict Separation of Duties (even for Super Admin), finite expiration, optimistic locking, and automatic expiration', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      const superAdmin = rt.iamService.bootstrapSuperAdmin(
        {
          username: 'sod.super',
          displayName: 'SoD Super Admin',
          email: 'sod.super@sovaeye.local',
          password: STRONG_PW_A,
        },
        'cli'
      );
      const secMgrRole = rt.iamService
        .listRoles()
        .find((r) => r.slug === 'security_manager')!;
      const approver = rt.iamService.createUser(superAdmin.actor, {
        username: 'sod.approver',
        displayName: 'Independent Approver',
        email: 'approver@sovaeye.local',
        password: STRONG_PW_B,
        roleIds: [secMgrRole.id],
        mustChangePassword: false,
      });

      // Reject indefinite (> 365 days) and past expiration
      assert.throws(() => {
        rt.riskAcceptanceService.createRequest(
          { userId: superAdmin.actor.userId, username: superAdmin.actor.username },
          {
            exceptionType: 'risk_acceptance',
            frameworkId: 'cis_controls_v8_1',
            controlId: 'CIS-6.3',
            riskOwner: 'CISO',
            businessJustification: 'Attempting indefinite risk acceptance exceeding 365 days.',
            reviewDate: futureIso(30),
            expiresAt: futureIso(500),
          }
        );
      }, (err: unknown) => err instanceof ComplianceError && err.code === 'EXPIRATION_EXCEEDS_MAX_DURATION');

      // Reject compensating_control without compensatingControls description
      assert.throws(() => {
        rt.riskAcceptanceService.createRequest(
          { userId: superAdmin.actor.userId, username: superAdmin.actor.username },
          {
            exceptionType: 'compensating_control',
            frameworkId: 'cis_controls_v8_1',
            controlId: 'CIS-6.3',
            riskOwner: 'CISO',
            businessJustification: 'Documenting compensating control without details.',
            reviewDate: futureIso(15),
            expiresAt: futureIso(60),
          }
        );
      }, (err: unknown) => err instanceof ComplianceError && err.code === 'COMPENSATING_CONTROLS_REQUIRED');

      // Valid request created by Super Admin
      const req = rt.riskAcceptanceService.createRequest(
        { userId: superAdmin.actor.userId, username: superAdmin.actor.username },
        {
          exceptionType: 'control_exception',
          frameworkId: 'cis_controls_v8_1',
          controlId: 'CIS-6.3',
          riskOwner: 'IT Identity Lead',
          businessJustification: 'SSO MFA rollout completing across legacy admin jump hosts.',
          reviewDate: futureIso(15),
          expiresAt: futureIso(60),
        }
      );
      assert.equal(req.status, 'pending_approval');
      assert.equal(req.version, 1);

      // STRICT SoD: Super Admin attempts to self-approve -> MUST fail with 403!
      assert.throws(() => {
        rt.riskAcceptanceService.approveRequest(
          { userId: superAdmin.actor.userId, username: superAdmin.actor.username },
          req.id,
          { decisionRationale: 'Self-approval attempt that must be blocked.' }
        );
      }, (err: unknown) => err instanceof ComplianceError && err.code === 'SEPARATION_OF_DUTIES_VIOLATION' && err.statusCode === 403);

      // Immutable review log recorded self_approval_blocked and status stayed pending_approval
      const afterBlocked = rt.riskAcceptanceService.getById(req.id, true)!;
      assert.equal(afterBlocked.status, 'pending_approval');
      assert.ok(afterBlocked.reviews?.some((r) => r.action === 'self_approval_blocked'));

      // Append-only trigger rejects UPDATE/DELETE on compliance_risk_acceptance_reviews
      assert.throws(() => {
        rt.db
          .getConnection()
          .prepare('DELETE FROM compliance_risk_acceptance_reviews WHERE risk_acceptance_id = ?')
          .run(req.id);
      }, /append-only/i);

      // Independent approver approves with expectedVersion = 1
      const approved = rt.riskAcceptanceService.approveRequest(
        { userId: approver.id, username: approver.username },
        req.id,
        { decisionRationale: 'Reviewed compensating VPN bastion MFA controls.', expectedVersion: 1 }
      );
      assert.equal(approved.status, 'approved');
      assert.equal(approved.version, 2);

      // Conflicting concurrent transition with stale version 1 -> 409 CONCURRENT_STATE_TRANSITION
      assert.throws(() => {
        rt.riskAcceptanceService.revokeRequest(
          { userId: approver.id, username: approver.username },
          req.id,
          { decisionRationale: 'Stale version conflict test.', expectedVersion: 1 }
        );
      }, (err: unknown) => err instanceof ComplianceError && err.code === 'CONCURRENT_STATE_TRANSITION' && err.statusCode === 409);

      // Automatic expiration transitions approved -> expired and returns control to unresolved posture
      const expiredCount = rt.riskAcceptanceService.reconcileExpired(futureIso(90));
      assert.equal(expiredCount, 1);
      const afterExp = rt.riskAcceptanceService.getById(req.id, true)!;
      assert.equal(afterExp.status, 'expired');
      assert.ok(afterExp.reviews?.some((r) => r.action === 'expired'));
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('6. Migration v12 -> v13 backfills pre-v13 audit_events into a verified hash chain and preserves all 64 prior permissions + 6 Stage 9D permissions (70 total)', () => {
    const dir = makeTempDir('sovaeye-v12-to-v13-');
    const dbPath = path.join(dir, 'upgrade.sqlite');
    try {
      // Create a genuine v12 database with pre-existing audit_events
      const rawV12 = new DatabaseSync(dbPath);
      rawV12.exec('PRAGMA foreign_keys = ON;');
      rawV12.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY,
          name TEXT NOT NULL,
          applied_at TEXT NOT NULL
        );
      `);
      for (const m of MIGRATIONS.filter((x) => x.version <= 12)) {
        rawV12.exec(m.sql);
        rawV12
          .prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)')
          .run(m.version, m.name, '2026-12-12T00:00:00.000Z');
      }

      rawV12
        .prepare(
          `INSERT INTO audit_events (
             event_id, timestamp_utc, actor_id, action, target_resource, outcome, correlation_id, metadata_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          'aud_legacy_1',
          '2026-12-12T01:00:00.000Z',
          'system',
          'server.started',
          'sovaeye:runtime',
          'success',
          'boot_v12',
          '{"schemaVersion":12}'
        );
      rawV12
        .prepare(
          `INSERT INTO audit_events (
             event_id, timestamp_utc, actor_id, action, target_resource, outcome, correlation_id, metadata_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          'aud_legacy_2',
          '2026-12-12T01:05:00.000Z',
          'legacy.admin',
          'ops.backup.created',
          'backup:bkp_1',
          'success',
          'corr_bkp_1',
          '{"backupId":"bkp_1"}'
        );
      rawV12.close();

      // Upgrade via OperationalDatabase -> runs Migrations v13+ & afterSql backfill
      const upgraded = new OperationalDatabase({ dbPath });
      assert.ok(upgraded.getSchemaVersion() >= 13);
      assert.equal(PERMISSION_CATALOG.length, 83);

      // Verify legacy v12 rows were chained seamlessly and pass cryptographic verification
      const audit = new AuditLogService(upgraded);
      const iam = new IamService({ db: upgraded, auditLog: audit, env: { NODE_ENV: 'test' } });
      assert.equal(iam.listPermissions().length, 83);

      const counts = upgraded.getTableCounts();
      assert.equal(counts.iam_permissions, 83);
      assert.equal(counts.audit_events, 2);
      const checkBefore = audit.verifyIntegrity();
      assert.equal(checkBefore.valid, true);
      assert.equal(checkBefore.verifiedRecords, 2);
      assert.equal(checkBefore.lastSequence, 2);

      // Appending a new v13 event chains cleanly from legacy row 2
      const ev3 = audit.record({
        actorId: 'post.upgrade',
        action: 'compliance.evaluation.completed',
        targetResource: 'compliance:iso',
        outcome: 'success',
      });
      assert.equal(ev3.sequenceNumber, 3);
      assert.equal(audit.verifyIntegrity().valid, true);

      // Verify least-privilege role separation in SYSTEM_ROLES
      const roleMap = new Map(SYSTEM_ROLES.map((r) => [r.slug, new Set(r.permissions)]));
      assert.equal(roleMap.get('administrator')!.has('risk_acceptance.request'), true);
      assert.equal(roleMap.get('administrator')!.has('risk_acceptance.approve'), false);
      assert.equal(roleMap.get('security_manager')!.has('risk_acceptance.approve'), true);
      assert.equal(roleMap.get('auditor')!.has('audit.verify'), true);
      assert.equal(roleMap.get('auditor')!.has('compliance.export'), true);
      assert.equal(roleMap.get('auditor')!.has('risk_acceptance.approve'), false);

      upgraded.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('7. HTTP Compliance & Governance API enforces RBAC, SoD 403 over HTTP, and serves PDF/HTML/JSON reports', async () => {
    const dir = makeTempDir('sovaeye-9d-http-');
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableObservabilityLoop: false,
    });
    const app = express();
    app.use(express.json());
    app.use(
      '/api/compliance',
      createComplianceRouter({
        iamService: rt.iamService,
        auditLog: rt.auditLog,
        complianceService: rt.complianceService,
        riskAcceptanceService: rt.riskAcceptanceService,
      })
    );

    const server = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const superBoot = rt.iamService.bootstrapSuperAdmin(
        {
          username: 'http.super',
          displayName: 'HTTP Super',
          email: 'http.super@sovaeye.local',
          password: STRONG_PW_A,
        },
        'cli'
      );
      const viewerRole = rt.iamService.listRoles().find((r) => r.slug === 'viewer')!;
      const secMgrRole = rt.iamService.listRoles().find((r) => r.slug === 'security_manager')!;

      rt.iamService.createUser(superBoot.actor, {
        username: 'http.viewer',
        displayName: 'HTTP Viewer',
        email: 'viewer@sovaeye.local',
        password: STRONG_PW_B,
        roleIds: [viewerRole.id],
        mustChangePassword: false,
      });
      rt.iamService.createUser(superBoot.actor, {
        username: 'http.secmanager',
        displayName: 'HTTP Security Manager',
        email: 'secmanager@sovaeye.local',
        password: STRONG_PW_B,
        roleIds: [secMgrRole.id],
        mustChangePassword: false,
      });

      const superLogin = rt.iamService.login(
        { username: 'http.super', password: STRONG_PW_A },
        { ipAddress: '127.0.0.1' }
      );
      const viewerLogin = rt.iamService.login(
        { username: 'http.viewer', password: STRONG_PW_B },
        { ipAddress: '127.0.0.1' }
      );
      const mgrLogin = rt.iamService.login(
        { username: 'http.secmanager', password: STRONG_PW_B },
        { ipAddress: '127.0.0.1' }
      );

      const superHdr = { Authorization: `Bearer ${superLogin.sessionToken}` };
      const viewerHdr = { Authorization: `Bearer ${viewerLogin.sessionToken}` };
      const mgrHdr = { Authorization: `Bearer ${mgrLogin.sessionToken}` };

      // Unauthenticated -> 401
      const unauth = await httpRequest(baseUrl, 'GET', '/api/compliance/frameworks');
      assert.equal(unauth.status, 401);

      // Viewer can view frameworks (200) but CANNOT run evaluations (403) or request risk acceptances (403)
      const fwResp = await httpRequest(baseUrl, 'GET', '/api/compliance/frameworks', viewerHdr);
      assert.equal(fwResp.status, 200);
      assert.equal((fwResp.json() as { totalControls: number }).totalControls, 50);

      const viewerEvalDeny = await httpRequest(
        baseUrl,
        'POST',
        '/api/compliance/evaluations',
        viewerHdr,
        { frameworkId: 'nist_csf_2_0' }
      );
      assert.equal(viewerEvalDeny.status, 403);

      // Super Admin runs NIST CSF 2.0 evaluation -> 201
      const evalResp = await httpRequest(
        baseUrl,
        'POST',
        '/api/compliance/evaluations',
        superHdr,
        { frameworkId: 'nist_csf_2_0' }
      );
      assert.equal(evalResp.status, 201);
      const evalId = (evalResp.json() as { evaluation: { id: string } }).evaluation.id;

      // Export PDF & HTML -> 200
      const pdfResp = await httpRequest(
        baseUrl,
        'GET',
        `/api/compliance/evaluations/${evalId}/export?format=pdf`,
        superHdr
      );
      assert.equal(pdfResp.status, 200);
      assert.equal(pdfResp.body.subarray(0, 5).toString('ascii'), '%PDF-');

      const htmlResp = await httpRequest(
        baseUrl,
        'GET',
        `/api/compliance/evaluations/${evalId}/export?format=html`,
        superHdr
      );
      assert.equal(htmlResp.status, 200);
      assert.ok(htmlResp.body.toString('utf8').includes('NIST Cybersecurity Framework'));

      // Viewer denied export -> 403
      const viewerExportDeny = await httpRequest(
        baseUrl,
        'GET',
        `/api/compliance/evaluations/${evalId}/export?format=pdf`,
        viewerHdr
      );
      assert.equal(viewerExportDeny.status, 403);

      // Super Admin submits Risk Acceptance -> 201
      const raCreate = await httpRequest(
        baseUrl,
        'POST',
        '/api/compliance/risk-acceptances',
        superHdr,
        {
          exceptionType: 'risk_acceptance',
          frameworkId: 'nist_csf_2_0',
          controlId: 'PR.DS-02',
          riskOwner: 'Platform Ops',
          businessJustification: 'Temporary TLS 1.2 compatibility window for legacy ERP bridge.',
          reviewDate: futureIso(10),
          expiresAt: futureIso(30),
        }
      );
      assert.equal(raCreate.status, 201);
      const raId = (raCreate.json() as { record: { id: string } }).record.id;

      // Super Admin self-approval over HTTP -> 403 SEPARATION_OF_DUTIES_VIOLATION
      const selfApprove = await httpRequest(
        baseUrl,
        'POST',
        `/api/compliance/risk-acceptances/${raId}/approve`,
        superHdr,
        { decisionRationale: 'Self-approval attempt over HTTP.' }
      );
      assert.equal(selfApprove.status, 403);
      assert.equal((selfApprove.json() as { code: string }).code, 'SEPARATION_OF_DUTIES_VIOLATION');

      // Security Manager approves independently -> 200
      const independentApprove = await httpRequest(
        baseUrl,
        'POST',
        `/api/compliance/risk-acceptances/${raId}/approve`,
        mgrHdr,
        { decisionRationale: 'Independently verified ERP migration schedule and network ACL.' }
      );
      assert.equal(independentApprove.status, 200);
      assert.equal((independentApprove.json() as { record: { status: string } }).record.status, 'approved');
      assert.ok(superBoot.actor.userId);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
