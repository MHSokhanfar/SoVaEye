import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import express from 'express';
import {
  ALL_OPERATIONAL_ALERT_RULE_IDS,
  OperationalDatabase,
  STAGE_9E_DOMAIN_ALERT_RULE_IDS,
  createDatabaseBackup,
  createOperationalRuntime,
} from '../ops/index';
import { PERMISSION_CATALOG, SYSTEM_ROLES } from '../iam/index';
import {
  ComplianceError,
  ComplianceScheduler,
  computeComplianceDrift,
  computeLatestElapsedComplianceSlot,
  computeNextComplianceRun,
  createComplianceRouter,
  formatComplianceSlotKey,
  type ComplianceEvaluationSnapshot,
  type ControlEvaluationResult,
  type EvaluatedEvidenceItem,
  type Stage9eAlertEmitInput,
} from './index';

const VALID_SECRET_KEY = 'b'.repeat(64);
const STRONG_PW_A = 'SovaEye!Stage9E#2026A';
const STRONG_PW_B = 'SovaEye!Stage9E#2026B';

function makeTempDir(prefix = 'sovaeye-stage9e-'): string {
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

function pastIso(hoursAgo: number): string {
  return new Date(Date.now() - hoursAgo * 60 * 60 * 1000).toISOString();
}

async function httpRequest(
  baseUrl: string,
  method: string,
  reqPath: string,
  headers: Record<string, string> = {},
  body?: unknown
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer; json: () => any }> {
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

function makeEvidenceItem(overrides: Partial<EvaluatedEvidenceItem> = {}): EvaluatedEvidenceItem {
  return {
    evidenceId: overrides.evidenceId ?? 'ev_auth_1',
    mappingId: overrides.mappingId ?? 'map_1',
    sourceType: overrides.sourceType ?? 'web_scanner',
    sourceId: overrides.sourceId ?? 'TLS Certificate Security',
    sourceLabel: overrides.sourceLabel ?? 'TLS Certificate Security',
    relationship: overrides.relationship ?? 'direct',
    evidenceKind: overrides.evidenceKind ?? 'automated',
    reliabilityTier: overrides.reliabilityTier ?? 'verified_technical',
    assessmentId: overrides.assessmentId ?? 'asmt_1',
    findingId: overrides.findingId ?? null,
    targetUrl: overrides.targetUrl ?? 'https://corp.internal',
    result: overrides.result ?? 'pass',
    severity: overrides.severity ?? null,
    collectedAt: overrides.collectedAt ?? new Date().toISOString(),
    freshness: overrides.freshness ?? 'fresh',
    ageDays: overrides.ageDays ?? 0,
    summary: overrides.summary ?? 'Authoritative scan passed.',
  };
}

function makeControlResult(
  controlId: string,
  overrides: Partial<ControlEvaluationResult> = {}
): ControlEvaluationResult {
  const evidenceItems = overrides.evidenceItems ?? [makeEvidenceItem()];
  return {
    frameworkId: overrides.frameworkId ?? 'iso_27001_2022',
    frameworkVersion: overrides.frameworkVersion ?? '2022',
    controlId,
    title: overrides.title ?? `Control ${controlId}`,
    category: overrides.category ?? 'Technological',
    outcome: overrides.outcome ?? 'compliant',
    automationSupport: overrides.automationSupport ?? 'full_automated',
    requiresManualReview: overrides.requiresManualReview ?? false,
    lastAssessedAt: overrides.lastAssessedAt ?? new Date().toISOString(),
    rationale: overrides.rationale ?? 'Deterministic control evaluation.',
    missingEvidence: overrides.missingEvidence ?? [],
    evidenceItems,
    failedEvidenceCount: overrides.failedEvidenceCount ?? 0,
    passedEvidenceCount: overrides.passedEvidenceCount ?? 1,
    staleEvidenceCount: overrides.staleEvidenceCount ?? 0,
    manualEvidenceCount: overrides.manualEvidenceCount ?? 0,
    hasActiveRiskAcceptance: overrides.hasActiveRiskAcceptance ?? false,
    hasExpiredRiskAcceptance: overrides.hasExpiredRiskAcceptance ?? false,
    activeRiskAcceptanceIds: overrides.activeRiskAcceptanceIds ?? [],
    expiredRiskAcceptanceIds: overrides.expiredRiskAcceptanceIds ?? [],
    authoritativeSource: 'deterministic_engine',
  };
}

function makeSnapshot(
  id: string,
  controls: ControlEvaluationResult[],
  overrides: Partial<ComplianceEvaluationSnapshot> = {}
): ComplianceEvaluationSnapshot {
  const frameworkId = overrides.frameworkId ?? 'iso_27001_2022';
  return {
    id,
    frameworkId,
    frameworkVersion: overrides.frameworkVersion ?? '2022',
    scopeLabel: overrides.scopeLabel ?? 'Enterprise Wide',
    scopeAssessmentId: overrides.scopeAssessmentId ?? null,
    scopeTargetUrl: overrides.scopeTargetUrl ?? null,
    evidenceFreshnessMaxDays: overrides.evidenceFreshnessMaxDays ?? 30,
    includeSimulated: false,
    evaluatedBy: overrides.evaluatedBy ?? 'tester',
    correlationId: overrides.correlationId ?? 'corr-1',
    evaluatedAt: overrides.evaluatedAt ?? new Date().toISOString(),
    summary: overrides.summary ?? {
      frameworkId,
      frameworkName: 'ISO/IEC 27001:2022',
      frameworkVersion: '2022',
      totalControls: controls.length,
      applicableControls: controls.length,
      assessedControls: controls.length,
      unassessedControls: 0,
      countsByOutcome: {
        compliant: controls.filter((c) => c.outcome === 'compliant').length,
        partially_compliant: controls.filter((c) => c.outcome === 'partially_compliant').length,
        non_compliant: controls.filter((c) => c.outcome === 'non_compliant').length,
        not_assessed: controls.filter((c) => c.outcome === 'not_assessed').length,
        not_applicable: controls.filter((c) => c.outcome === 'not_applicable').length,
        insufficient_evidence: controls.filter((c) => c.outcome === 'insufficient_evidence').length,
      },
      evidenceCoveragePercent: 100,
      evidenceCoverageFormula: 'assessed / applicable',
      strictCompliancePercent: 50,
      strictComplianceFormula: 'compliant / applicable',
      evidenceDistinction: {
        verifiedTechnicalItems: controls.length,
        manualAssessmentItems: 0,
        inferredPartialItems: 0,
        simulatedNonAuthoritativeItems: 0,
        controlsWithMissingEvidence: 0,
        unsupportedManualOnlyControls: 0,
        controlsWithActiveRiskAcceptance: 0,
        controlsWithExpiredRiskAcceptance: 0,
        controlsWithStaleEvidence: 0,
      },
      methodologyNote: 'Deterministic evaluation.',
      nonCertificationDisclaimer: 'Not a certification.',
    },
    controls,
    riskAcceptances: overrides.riskAcceptances ?? [],
  };
}

function insertPersistedAssessmentWithFinding(
  db: OperationalDatabase,
  opts: {
    assessmentId: string;
    targetUrl: string;
    scannerName: string;
    findingId?: string;
    status?: 'vulnerable' | 'safe' | 'potential';
    resultStatus?: 'fail' | 'pass';
    completedAt: string;
  }
): void {
  const conn = db.getConnection();
  const findingsCount = opts.findingId && (opts.resultStatus ?? 'fail') === 'fail' ? 1 : 0;
  conn
    .prepare(
      `INSERT INTO assessments (
         id, correlation_id, target_url, normalized_target_key, profile, status,
         actor_id, created_at, completed_at, findings_count,
         scanners_executed_json, scanners_failed_json
       ) VALUES (?, ?, ?, ?, 'standard', 'completed', 'tester', ?, ?, ?, ?, '[]')`
    )
    .run(
      opts.assessmentId,
      `corr_${opts.assessmentId}`,
      opts.targetUrl,
      opts.targetUrl,
      opts.completedAt,
      opts.completedAt,
      findingsCount,
      JSON.stringify([opts.scannerName])
    );

  if (opts.findingId) {
    conn
      .prepare(
        `INSERT INTO assessment_findings (
           assessment_id, fingerprint, finding_id, scanner_name, category, severity,
           status, result_status, affected_url, title, finding_json
         ) VALUES (?, ?, ?, ?, 'Cryptography', 'high', ?, ?, ?, ?, '{}')`
      )
      .run(
        opts.assessmentId,
        `fp_${opts.assessmentId}_${opts.findingId}`,
        opts.findingId,
        opts.scannerName,
        opts.status ?? 'vulnerable',
        opts.resultStatus ?? 'fail',
        opts.targetUrl,
        `Finding ${opts.findingId}`
      );
  }
}

describe('Stage 9E — Continuous Compliance Operations & Remediation Management', () => {
  it('1. Schema v14, IAM permission catalog (76 permissions), Administrator SoD boundary, and 19 Stage 9C alert rules', () => {
    const dir = makeTempDir();
    try {
      const db = new OperationalDatabase({ dbPath: path.join(dir, 'v14.sqlite') });
      assert.ok(db.getSchemaVersion() >= 14, `Expected schema version >= 14, got ${db.getSchemaVersion()}`);

      assert.equal(PERMISSION_CATALOG.length, 83);
      assert.equal(STAGE_9E_DOMAIN_ALERT_RULE_IDS.length, 8);
      assert.equal(ALL_OPERATIONAL_ALERT_RULE_IDS.length, 19);

      const roleMap = new Map(SYSTEM_ROLES.map((r) => [r.slug, new Set(r.permissions)]));
      const adminPerms = roleMap.get('administrator');
      const auditorPerms = roleMap.get('auditor');
      const secMgrPerms = roleMap.get('security_manager');

      assert.ok(adminPerms);
      assert.ok(auditorPerms);
      assert.ok(secMgrPerms);

      // Administrator intentionally lacks remediation.verify for SoD
      assert.equal(adminPerms.has('remediation.verify'), false);
      assert.equal(adminPerms.has('compliance.schedules.manage'), true);
      assert.equal(auditorPerms.has('remediation.verify'), true);
      assert.equal(auditorPerms.has('remediation.view'), true);
      assert.equal(secMgrPerms.has('remediation.verify'), true);

      // Verify seeded SLA policies exist for all 4 priorities
      const policyRows = db
        .getConnection()
        .prepare('SELECT priority, target_hours FROM remediation_sla_policies ORDER BY target_hours ASC')
        .all() as Array<{ priority: string; target_hours: number }>;
      assert.deepEqual(
        policyRows.map((r) => [r.priority, r.target_hours]),
        [
          ['critical', 24],
          ['high', 72],
          ['medium', 168],
          ['low', 336],
        ]
      );

      db.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('2. Pure schedule calculators support daily, weekly, monthly (Feb month-end clamping), and IANA timezones', () => {
    // Daily UTC
    const nextDaily = computeNextComplianceRun(
      {
        enabled: true,
        interval: 'daily',
        timezone: 'UTC',
        dayOfWeek: 1,
        dayOfMonth: 1,
        hour: 3,
        minute: 30,
      },
      new Date('2026-05-10T02:00:00.000Z')
    );
    assert.equal(nextDaily, '2026-05-10T03:30:00.000Z');

    // Weekly (Wednesday = 3)
    const nextWeekly = computeNextComplianceRun(
      {
        enabled: true,
        interval: 'weekly',
        timezone: 'UTC',
        dayOfWeek: 3,
        dayOfMonth: 1,
        hour: 6,
        minute: 0,
      },
      new Date('2026-05-10T10:00:00.000Z') // Sunday
    );
    assert.equal(nextWeekly, '2026-05-13T06:00:00.000Z');

    // Monthly dayOfMonth=31 clamps to Feb 28 in non-leap year 2026
    const nextFeb = computeNextComplianceRun(
      {
        enabled: true,
        interval: 'monthly',
        timezone: 'UTC',
        dayOfWeek: 1,
        dayOfMonth: 31,
        hour: 4,
        minute: 15,
      },
      new Date('2026-02-01T00:00:00.000Z')
    );
    assert.equal(nextFeb, '2026-02-28T04:15:00.000Z');

    // IANA timezone America/New_York (EDT = UTC-4 in July)
    const nextNy = computeNextComplianceRun(
      {
        enabled: true,
        interval: 'daily',
        timezone: 'America/New_York',
        dayOfWeek: 1,
        dayOfMonth: 1,
        hour: 9,
        minute: 0,
      },
      new Date('2026-07-01T10:00:00.000Z')
    );
    assert.equal(nextNy, '2026-07-01T13:00:00.000Z');

    const elapsed = computeLatestElapsedComplianceSlot(
      {
        enabled: true,
        interval: 'daily',
        timezone: 'UTC',
        dayOfWeek: 1,
        dayOfMonth: 1,
        hour: 3,
        minute: 30,
      },
      new Date('2026-05-10T04:00:00.000Z')
    );
    assert.ok(elapsed);
    assert.equal(elapsed.slotAtIso, '2026-05-10T03:30:00.000Z');
    assert.equal(elapsed.slotKey, '2026-05-10T03:30@UTC');
    assert.equal(
      formatComplianceSlotKey(
        { year: 2026, month: 5, day: 10, hour: 3, minute: 30, dayOfWeek: 0 },
        'UTC'
      ),
      '2026-05-10T03:30@UTC'
    );
  });

  it('3. ComplianceScheduler handles CRUD, optimistic locking, missed-schedule recovery, duplicate slot prevention, interrupted-run recovery, and graceful stop', async () => {
    const dir = makeTempDir();
    const alerts: Stage9eAlertEmitInput[] = [];
    let currentTime = new Date('2026-06-01T01:00:00.000Z');
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      const scheduler = new ComplianceScheduler({
        db: rt.db,
        auditLog: rt.auditLog,
        complianceService: rt.complianceService,
        driftService: rt.driftService,
        emitAlert: (a) => alerts.push(a),
        maxConcurrentEvaluations: 2,
        tickIntervalMs: 60_000,
        nowProvider: () => currentTime,
      });

      const sched = scheduler.createSchedule('sec.mgr', {
        name: 'Daily ISO 27001 Continuous Check',
        frameworkId: 'iso_27001_2022',
        interval: 'daily',
        timezone: 'UTC',
        hour: 2,
        minute: 0,
        evidenceFreshnessMaxDays: 30,
      });
      assert.equal(sched.version, 1);
      assert.equal(sched.nextRunAt, '2026-06-01T02:00:00.000Z');

      // Optimistic lock update works and rejects stale version
      const updated = scheduler.updateSchedule(sched.id, 'sec.mgr', {
        name: 'Daily ISO 27001 Check (Updated)',
        expectedVersion: 1,
      });
      assert.equal(updated.version, 2);

      assert.throws(
        () =>
          scheduler.updateSchedule(sched.id, 'sec.mgr', {
            name: 'Stale Write',
            expectedVersion: 1,
          }),
        (err: unknown) => err instanceof ComplianceError && err.code === 'VERSION_CONFLICT'
      );

      // Advance clock 30 minutes past slot -> triggers missed-schedule detection & catch-up run
      currentTime = new Date('2026-06-01T02:30:00.000Z');
      const tick1 = await scheduler.tick(currentTime);
      assert.equal(tick1.length, 1);
      assert.equal(tick1[0].run.triggerType, 'missed_recovery');
      assert.equal(tick1[0].run.status, 'completed');
      assert.ok(tick1[0].evaluation?.id);
      assert.equal(
        alerts.some((a) => a.ruleId === 'compliance_schedule_missed'),
        true
      );

      // Second tick in the same slot does NOT duplicate execution
      const tick2 = await scheduler.tick(new Date('2026-06-01T02:35:00.000Z'));
      assert.equal(tick2.length, 0);

      // Simulate an interrupted in-flight run before restart
      rt.db
        .getConnection()
        .prepare(
          `INSERT INTO compliance_schedule_runs (
             id, schedule_id, framework_id, slot_key, trigger_type, status,
             started_at, correlation_id, actor_id
           ) VALUES ('csrun_interrupted_1', ?, 'iso_27001_2022', '2026-05-31T02:00@UTC', 'scheduled', 'running', ?, 'boot-test', 'system')`
        )
        .run(sched.id, '2026-05-31T02:00:00.000Z');

      const recovered = scheduler.recoverInterruptedRuns();
      assert.equal(recovered, 1);
      const runRow = rt.db
        .getConnection()
        .prepare("SELECT status, completed_at FROM compliance_schedule_runs WHERE id = 'csrun_interrupted_1'")
        .get() as { status: string; completed_at: string | null };
      assert.equal(runRow.status, 'interrupted');
      assert.ok(runRow.completed_at);

      // Manual trigger works & stop drains cleanly
      const manual = await scheduler.triggerScheduleNow(sched.id, 'sec.mgr');
      assert.equal(manual.run.triggerType, 'manual');
      assert.equal(manual.run.status, 'completed');

      const stopRes = await scheduler.stop(1000);
      assert.equal(stopRes.drained, true);
      assert.equal(stopRes.remaining, 0);
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('4. Drift Detection Engine covers all 10 drift types, excludes simulated_non_authoritative evidence, includes score caveat, and enforces append-only DB trigger', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      const prev = makeSnapshot('eval_prev', [
        makeControlResult('C-CRIT', { outcome: 'compliant', evidenceItems: [makeEvidenceItem({ evidenceId: 'ev1' })] }),
        makeControlResult('C-PART', { outcome: 'compliant', evidenceItems: [makeEvidenceItem({ evidenceId: 'ev2' })] }),
        makeControlResult('C-INSUFF', { outcome: 'compliant', evidenceItems: [makeEvidenceItem({ evidenceId: 'ev3', freshness: 'fresh' })] }),
        makeControlResult('C-P2NC', { outcome: 'partially_compliant', evidenceItems: [makeEvidenceItem({ evidenceId: 'ev4' })] }),
        makeControlResult('C-RECOV', { outcome: 'non_compliant', failedEvidenceCount: 1, passedEvidenceCount: 0, evidenceItems: [makeEvidenceItem({ evidenceId: 'ev5', result: 'fail' })] }),
        makeControlResult('C-SIM-ONLY', { outcome: 'non_compliant', failedEvidenceCount: 1, passedEvidenceCount: 0, evidenceItems: [makeEvidenceItem({ evidenceId: 'ev6', result: 'fail' })] }),
        makeControlResult('C-UNSUP', { outcome: 'compliant', evidenceItems: [makeEvidenceItem({ evidenceId: 'ev7' })] }),
        makeControlResult('C-RA-EXP', { outcome: 'non_compliant', hasActiveRiskAcceptance: true, expiredRiskAcceptanceIds: [] }),
        makeControlResult('C-MAN-EXP', {
          outcome: 'compliant',
          requiresManualReview: true,
          evidenceItems: [makeEvidenceItem({ evidenceId: 'man1', evidenceKind: 'manual', reliabilityTier: 'manual_assessment', freshness: 'fresh', result: 'pass' })],
        }),
        makeControlResult('C-MISSING', {
          outcome: 'compliant',
          evidenceItems: [
            makeEvidenceItem({ evidenceId: 'keep1' }),
            makeEvidenceItem({ evidenceId: 'lost1' }),
          ],
        }),
      ]);

      const curr = makeSnapshot('eval_curr', [
        makeControlResult('C-CRIT', { outcome: 'non_compliant', failedEvidenceCount: 1, evidenceItems: [makeEvidenceItem({ evidenceId: 'ev1', result: 'fail' })] }),
        makeControlResult('C-PART', { outcome: 'partially_compliant', evidenceItems: [makeEvidenceItem({ evidenceId: 'ev2' })] }),
        makeControlResult('C-INSUFF', {
          outcome: 'insufficient_evidence',
          staleEvidenceCount: 1,
          evidenceItems: [makeEvidenceItem({ evidenceId: 'ev3', freshness: 'stale' })],
        }),
        makeControlResult('C-P2NC', { outcome: 'non_compliant', failedEvidenceCount: 1, evidenceItems: [makeEvidenceItem({ evidenceId: 'ev4', result: 'fail' })] }),
        makeControlResult('C-RECOV', {
          outcome: 'compliant',
          evidenceItems: [makeEvidenceItem({ evidenceId: 'ev5_new', result: 'pass', freshness: 'fresh', reliabilityTier: 'verified_technical' })],
        }),
        // Simulated-only evidence MUST NOT emit remediation_recovery
        makeControlResult('C-SIM-ONLY', {
          outcome: 'compliant',
          evidenceItems: [
            makeEvidenceItem({
              evidenceId: 'ev6_sim',
              result: 'pass',
              freshness: 'fresh',
              reliabilityTier: 'simulated_non_authoritative',
            }),
          ],
        }),
        makeControlResult('C-UNSUP', { outcome: 'not_assessed', evidenceItems: [] }),
        makeControlResult('C-RA-EXP', { outcome: 'non_compliant', hasExpiredRiskAcceptance: true, expiredRiskAcceptanceIds: ['ra_exp_1'] }),
        makeControlResult('C-MAN-EXP', {
          outcome: 'insufficient_evidence',
          requiresManualReview: true,
          evidenceItems: [makeEvidenceItem({ evidenceId: 'man1', evidenceKind: 'manual', reliabilityTier: 'manual_assessment', freshness: 'stale', result: 'pass' })],
        }),
        makeControlResult('C-MISSING', {
          outcome: 'compliant',
          evidenceItems: [makeEvidenceItem({ evidenceId: 'keep1' })],
        }),
      ]);

      const drift = computeComplianceDrift(prev, curr, new Date().toISOString(), 'corr-drift');
      const types = new Set(drift.map((d) => d.driftType));

      assert.equal(types.has('critical_control_regression'), true);
      assert.equal(types.has('regression_to_partial'), true);
      assert.equal(types.has('regression_to_insufficient'), true);
      assert.equal(types.has('partial_to_non_compliant'), true);
      assert.equal(types.has('remediation_recovery'), true);
      assert.equal(types.has('evidence_freshness_degradation'), true);
      assert.equal(types.has('newly_unsupported_control'), true);
      assert.equal(types.has('expired_risk_acceptance'), true);
      assert.equal(types.has('expired_manual_attestation'), true);
      assert.equal(types.has('missing_evidence_reference'), true);

      // Guardrail: C-SIM-ONLY must NOT get remediation_recovery
      assert.equal(
        drift.some((d) => d.controlId === 'C-SIM-ONLY' && d.driftType === 'remediation_recovery'),
        false
      );

      // Non-incident caveat present on regressions
      const critEv = drift.find((d) => d.controlId === 'C-CRIT');
      assert.ok(critEv);
      assert.match(critEv.reason, /does not establish a confirmed security incident/i);

      // Persist drift & check append-only DELETE trigger + acknowledgement
      const recorded = rt.driftService.detectAndRecordDrift(prev, curr, {
        actorId: 'sec.mgr',
        correlationId: 'corr-drift-persist',
      });
      assert.ok(recorded.length >= 10);

      assert.throws(() => {
        rt.db
          .getConnection()
          .prepare('DELETE FROM compliance_drift_events WHERE id = ?')
          .run(recorded[0].id);
      }, /append-only/i);

      const acked = rt.driftService.acknowledgeDrift(recorded[0].id, 'sec.mgr');
      assert.equal(acked.acknowledgedBy, 'sec.mgr');
      assert.ok(acked.acknowledgedAt);
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('5. Remediation Workflow enforces traceability, 8-state lifecycle, strict SoD (blocking owner & creator even as Super Admin), live control/finding verification, reopen history preservation, and DB immutability', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      const ownerActor = { userId: 'u_owner', username: 'remediation.owner' };
      const creatorSuperAdmin = { userId: 'u_super', username: 'super.creator' };
      const independentAuditor = { userId: 'u_auditor', username: 'indep.auditor' };

      // 1. Rejects untraceable / invalid source
      assert.throws(
        () =>
          rt.remediationService.createCase(creatorSuperAdmin, {
            sourceType: 'control',
            sourceId: 'x',
            title: 'Orphan case',
            description: 'Missing valid source identifiers',
            recommendedAction: 'Do something concrete here',
            businessImpact: 'High risk',
            priority: 'high',
          }),
        (err: unknown) => err instanceof ComplianceError && err.code === 'TRACEABLE_SOURCE_REQUIRED'
      );

      // Seed a failing finding linked to ISO 27001 A.8.24 (TLS Certificate Security)
      insertPersistedAssessmentWithFinding(rt.db, {
        assessmentId: 'assess_fail_1',
        targetUrl: 'https://corp.internal',
        scannerName: 'TLS Certificate Security',
        findingId: 'finding_tls_weak',
        status: 'vulnerable',
        resultStatus: 'fail',
        completedAt: pastIso(2),
      });

      // 2. Create traceable control remediation case
      const created = rt.remediationService.createCase(creatorSuperAdmin, {
        sourceType: 'control',
        sourceId: 'iso_27001_2022:A.8.24',
        frameworkId: 'iso_27001_2022',
        controlId: 'A.8.24',
        assessmentId: 'assess_fail_1',
        title: 'Remediate weak TLS cipher suites on corp.internal',
        description: 'TLS scanner identified weak cipher configuration violating ISO 27001 A.8.24.',
        recommendedAction: 'Disable TLS 1.0/1.1 and weak CBC ciphers on edge reverse proxy.',
        businessImpact: 'Potential interception of encrypted enterprise traffic.',
        priority: 'critical',
      });
      assert.equal(created.status, 'open');
      assert.equal(created.slaTargetHours, 24);
      assert.equal(created.history?.length, 1);

      // 3. Assign & Reassign owner (preserves history)
      const assigned1 = rt.remediationService.assignCase(creatorSuperAdmin, created.id, {
        ownerUserId: 'u_temp',
        ownerUsername: 'temp.engineer',
        expectedVersion: created.version,
      });
      assert.equal(assigned1.status, 'assigned');

      const reassigned = rt.remediationService.assignCase(creatorSuperAdmin, created.id, {
        ownerUserId: ownerActor.userId,
        ownerUsername: ownerActor.username,
        notes: 'Handing off to infrastructure owner',
        expectedVersion: assigned1.version,
      });
      assert.equal(reassigned.ownerUsername, ownerActor.username);
      assert.equal(
        reassigned.history?.some((h) => h.action === 'reassigned' && h.fromOwner === 'temp.engineer'),
        true
      );

      // 4. Rejects submitting to pending_review WITHOUT supporting evidence
      assert.throws(
        () =>
          rt.remediationService.updateProgress(ownerActor, created.id, {
            status: 'pending_review',
            expectedVersion: reassigned.version,
          }),
        (err: unknown) => err instanceof ComplianceError && err.code === 'SUPPORTING_EVIDENCE_REQUIRED'
      );

      // 5. Move to in_progress, attach evidence, and submit for independent review
      const inProg = rt.remediationService.updateProgress(ownerActor, created.id, {
        status: 'in_progress',
        notes: 'Updating reverse proxy TLS policy.',
        addEvidence: {
          summary: 'Updated nginx TLS 1.3 cipher policy and reloaded config.',
          referenceUri: 'change://CHG-2026-4412',
          evidenceType: 'configuration_proof',
        },
        expectedVersion: reassigned.version,
      });
      assert.equal(inProg.status, 'in_progress');
      assert.equal(inProg.supportingEvidence.length, 1);

      const pending = rt.remediationService.updateProgress(ownerActor, created.id, {
        status: 'pending_review',
        closureNotes: 'Ready for independent auditor verification.',
        expectedVersion: inProg.version,
      });
      assert.equal(pending.status, 'pending_review');

      // 6. STRICT SoD: Owner CANNOT self-verify
      assert.throws(
        () =>
          rt.remediationService.verifyCase(ownerActor, created.id, {
            decision: 'verified',
            rationale: 'Attempting self-verification as remediation owner.',
            expectedVersion: pending.version,
          }),
        (err: unknown) =>
          err instanceof ComplianceError &&
          err.code === 'SELF_VERIFICATION_PROHIBITED' &&
          err.statusCode === 403
      );

      // 7. STRICT SoD: Case creator (even Super Admin) CANNOT self-verify
      assert.throws(
        () =>
          rt.remediationService.verifyCase(creatorSuperAdmin, created.id, {
            decision: 'verified',
            rationale: 'Attempting self-verification as creator super admin.',
            expectedVersion: pending.version,
          }),
        (err: unknown) =>
          err instanceof ComplianceError &&
          err.code === 'SELF_VERIFICATION_PROHIBITED' &&
          err.statusCode === 403
      );

      // 8. Independent verifier approves BUT underlying control A.8.24 is STILL non_compliant
      // -> Live verification gate MUST FAIL and return case to in_progress!
      const failedLive = rt.remediationService.verifyCase(independentAuditor, created.id, {
        decision: 'verified',
        rationale: 'Reviewed change ticket; triggering live control verification.',
        expectedVersion: pending.version,
      });
      assert.equal(failedLive.passed, false);
      assert.equal(failedLive.verification.underlyingStatePassed, false);
      assert.equal(failedLive.verification.decision, 'failed');
      assert.equal(failedLive.remediationCase.status, 'in_progress');
      assert.match(failedLive.failureReason ?? '', /non_compliant/i);

      // 9. Persist a clean authoritative re-scan passing TLS Certificate Security -> finding verification passes!
      insertPersistedAssessmentWithFinding(rt.db, {
        assessmentId: 'assess_pass_2',
        targetUrl: 'https://corp.internal',
        scannerName: 'TLS Certificate Security',
        completedAt: new Date().toISOString(),
      });

      const findingCase = rt.remediationService.createCase(creatorSuperAdmin, {
        sourceType: 'finding',
        sourceId: 'finding_tls_weak',
        findingId: 'finding_tls_weak',
        assessmentId: 'assess_fail_1',
        title: 'Remediate TLS finding_tls_weak on corp.internal',
        description: 'Direct finding-linked remediation for weak TLS ciphers.',
        recommendedAction: 'Deploy TLS 1.3 strict profile and re-scan.',
        businessImpact: 'Encrypted transport confidentiality.',
        priority: 'high',
        ownerUserId: ownerActor.userId,
        ownerUsername: ownerActor.username,
      });

      const findingPending = rt.remediationService.updateProgress(ownerActor, findingCase.id, {
        status: 'pending_review',
        addEvidence: {
          summary: 'Clean re-scan completed in assess_pass_2 with zero TLS findings.',
          evidenceType: 'scan_retest',
        },
        expectedVersion: findingCase.version,
      });

      const verifiedFinding = rt.remediationService.verifyCase(independentAuditor, findingCase.id, {
        decision: 'verified',
        rationale: 'Verified clean re-scan in assess_pass_2 and reviewed proxy config proof.',
        expectedVersion: findingPending.version,
      });
      assert.equal(verifiedFinding.passed, true);
      assert.equal(verifiedFinding.verification.underlyingStatePassed, true);
      assert.equal(verifiedFinding.remediationCase.status, 'verified');
      assert.equal(verifiedFinding.remediationCase.verifiedByUsername, independentAuditor.username);

      // 10. Reopen verified case -> retains 100% of prior history & verifications
      const prevHistCount = verifiedFinding.remediationCase.history?.length ?? 0;
      const prevVerCount = verifiedFinding.remediationCase.verifications?.length ?? 0;
      const reopened = rt.remediationService.reopenCase(independentAuditor, findingCase.id, {
        reason: 'Follow-up scheduled check detected TLS config regression after load balancer update.',
        expectedVersion: verifiedFinding.remediationCase.version,
      });
      assert.equal(reopened.status, 'reopened');
      assert.equal(reopened.reopenCount, 1);
      assert.ok((reopened.history?.length ?? 0) > prevHistCount);
      assert.equal(reopened.verifications?.length, prevVerCount);

      // 11. Append-only immutability triggers on remediation_history & remediation_verifications
      assert.throws(() => {
        rt.db.getConnection().prepare('DELETE FROM remediation_history').run();
      }, /append-only/i);
      assert.throws(() => {
        rt.db.getConnection().prepare('DELETE FROM remediation_verifications').run();
      }, /append-only/i);

      // 12. Audit hash chain remains 100% intact across all remediation operations
      const integrity = rt.auditLog.verifyIntegrity();
      assert.equal(integrity.valid, true);
      assert.equal(integrity.criticalAnomalyCount, 0);
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('6. Configurable SLA Policies, Reminders, Breach/Escalation Detection, Expired Risk Acceptance Reconciliation, and Stage 9C Alert Persistence', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      const creator = { userId: 'u_mgr', username: 'sec.mgr' };

      // Update critical SLA policy with optimistic lock check
      const critPolicy = rt.remediationService.getSlaPolicy('critical');
      const updatedPolicy = rt.remediationService.updateSlaPolicy('critical', 'sec.mgr', {
        targetHours: 12,
        reminderBeforeHours: 4,
        escalationLevels: [
          { level: 1, afterOverdueHours: 0, targetRole: 'security_manager' },
          { level: 2, afterOverdueHours: 6, targetRole: 'super_admin' },
        ],
        autoEscalateOnBreach: true,
        expectedVersion: critPolicy.version,
      });
      assert.equal(updatedPolicy.targetHours, 12);
      assert.equal(updatedPolicy.version, critPolicy.version + 1);

      // Case 1: Approaching deadline (due in 2 hours -> within 4h reminder window)
      rt.remediationService.createCase(creator, {
        sourceType: 'control',
        sourceId: 'iso_27001_2022:A.8.20',
        frameworkId: 'iso_27001_2022',
        controlId: 'A.8.20',
        title: 'Approaching deadline case',
        description: 'Test pre-deadline SLA reminder generation.',
        recommendedAction: 'Complete remediation before deadline.',
        businessImpact: 'Operational SLA compliance.',
        priority: 'critical',
        dueAt: new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString(),
      });

      // Case 2: Already 10 hours overdue -> triggers sla_breached AND escalation L2!
      const overdueCase = rt.remediationService.createCase(creator, {
        sourceType: 'control',
        sourceId: 'nist_csf_2_0:PR.DS-02',
        frameworkId: 'nist_csf_2_0',
        controlId: 'PR.DS-02',
        title: 'Overdue critical data-in-transit remediation',
        description: 'Overdue beyond both SLA target and L2 escalation window.',
        recommendedAction: 'Enforce TLS 1.3 and revoke legacy ciphers immediately.',
        businessImpact: 'Transport data confidentiality risk.',
        priority: 'critical',
        dueAt: pastIso(10),
      });

      // Seed an approved risk acceptance that has ALREADY expired
      const reqActor = { userId: 'u_req', username: 'analyst.req' };
      const appActor = { userId: 'u_app', username: 'manager.app' };
      const ra = rt.riskAcceptanceService.createRequest(reqActor, {
        exceptionType: 'risk_acceptance',
        frameworkId: 'iso_27001_2022',
        controlId: 'A.8.24',
        riskOwner: 'infra.owner',
        businessJustification: 'Temporary exception during proxy migration window.',
        compensatingControls: 'Internal network segmentation and WAF monitoring.',
        reviewDate: futureIso(1),
        expiresAt: futureIso(2),
      });
      rt.riskAcceptanceService.approveRequest(appActor, ra.id, {
        decisionRationale: 'Approved temporarily for 24h migration window.',
        expectedVersion: ra.version,
      });
      // Backdate expires_at to simulate passage of time
      rt.db
        .getConnection()
        .prepare('UPDATE compliance_risk_acceptances SET expires_at = ? WHERE id = ?')
        .run(pastIso(2), ra.id);

      // Run SLA & risk-acceptance reconciliation sweep
      const summary = rt.remediationService.evaluateSlas({ actorId: 'system:test-sla' });
      assert.equal(summary.remindersIssuedCount, 1);
      assert.equal(summary.newlyOverdueCount, 1);
      assert.equal(summary.newlyEscalatedCount, 1);
      assert.equal(summary.expiredRiskAcceptancesCount, 1);

      const refreshedOverdue = rt.remediationService.getCaseById(overdueCase.id, true)!;
      assert.equal(refreshedOverdue.slaBreached, true);
      assert.equal(refreshedOverdue.escalationLevel, 2);

      // Verify Stage 9C OperationalAlertService recorded the domain alerts AND health probe does NOT auto-resolve them!
      const activeBeforeHealth = rt.operationalAlerting.getOverview(50).activeAlerts;
      const ruleIds = new Set(activeBeforeHealth.map((a) => a.ruleId));
      assert.equal(ruleIds.has('remediation_overdue'), true);
      assert.equal(ruleIds.has('remediation_sla_breached'), true);
      assert.equal(ruleIds.has('risk_acceptance_expired'), true);

      // Run a health-probe alert evaluation cycle and confirm Stage 9E domain alerts remain active
      const snapshot = rt.getUnifiedHealth();
      rt.operationalAlerting.evaluateAndDispatch(snapshot);
      const activeAfterHealth = rt.operationalAlerting.getOverview(50).activeAlerts;
      const ruleIdsAfter = new Set(activeAfterHealth.map((a) => a.ruleId));
      assert.equal(ruleIdsAfter.has('remediation_sla_breached'), true);
      assert.equal(ruleIdsAfter.has('risk_acceptance_expired'), true);

      // Risk acceptance expiration did NOT create or verify any remediation closure
      const expiredRa = rt.riskAcceptanceService.getById(ra.id, false)!;
      assert.equal(expiredRa.status, 'expired');
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('7. REST API RBAC & SoD enforcement across Viewer, Administrator, Auditor, and Security Manager plus Management Overview & Control History', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
    });
    const app = express();
    app.use(express.json());
    app.use(
      '/api/compliance',
      createComplianceRouter({
        iamService: rt.iamService,
        complianceService: rt.complianceService,
        riskAcceptanceService: rt.riskAcceptanceService,
        driftService: rt.driftService,
        complianceScheduler: rt.complianceScheduler,
        remediationService: rt.remediationService,
        auditLog: rt.auditLog,
      })
    );

    const server = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const boot = rt.iamService.bootstrapSuperAdmin(
        {
          username: 'superadmin',
          email: 'super@corp.test',
          displayName: 'Super Admin',
          password: STRONG_PW_A,
        },
        'cli'
      );
      const roles = rt.iamService.listRoles();
      const viewerRole = roles.find((r) => r.slug === 'viewer')!;
      const adminRole = roles.find((r) => r.slug === 'administrator')!;
      const auditorRole = roles.find((r) => r.slug === 'auditor')!;

      rt.iamService.createUser(boot.actor, {
        username: 'viewer1',
        email: 'viewer@corp.test',
        displayName: 'Viewer One',
        password: STRONG_PW_B,
        roleIds: [viewerRole.id],
        mustChangePassword: false,
      });
      rt.iamService.createUser(boot.actor, {
        username: 'admin1',
        email: 'admin@corp.test',
        displayName: 'Admin One',
        password: STRONG_PW_B,
        roleIds: [adminRole.id],
        mustChangePassword: false,
      });
      rt.iamService.createUser(boot.actor, {
        username: 'auditor1',
        email: 'auditor@corp.test',
        displayName: 'Auditor One',
        password: STRONG_PW_B,
        roleIds: [auditorRole.id],
        mustChangePassword: false,
      });

      const loginHeaders = (username: string, password: string) => {
        const res = rt.iamService.login({ username, password }, { ipAddress: '127.0.0.1' });
        return {
          Authorization: `Bearer ${res.sessionToken}`,
        };
      };

      const viewerH = loginHeaders('viewer1', STRONG_PW_B);
      const adminH = loginHeaders('admin1', STRONG_PW_B);
      const auditorH = loginHeaders('auditor1', STRONG_PW_B);

      // Viewer can view schedules & overview, but CANNOT create schedules or remediation cases
      const viewOverview = await httpRequest(baseUrl, 'GET', '/api/compliance/management-overview', viewerH);
      assert.equal(viewOverview.status, 200);
      assert.ok(viewOverview.json().nonCertificationDisclaimer);

      const viewerCreateSched = await httpRequest(baseUrl, 'POST', '/api/compliance/schedules', viewerH, {
        name: 'Forbidden Viewer Schedule',
        frameworkId: 'iso_27001_2022',
        interval: 'daily',
      });
      assert.equal(viewerCreateSched.status, 403);

      // Administrator CAN create & trigger schedules and create remediation cases
      const adminCreateSched = await httpRequest(baseUrl, 'POST', '/api/compliance/schedules', adminH, {
        name: 'Weekly NIST CSF Continuous Check',
        frameworkId: 'nist_csf_2_0',
        interval: 'weekly',
        dayOfWeek: 1,
        hour: 4,
        minute: 0,
      });
      assert.equal(adminCreateSched.status, 201);
      const schedId = adminCreateSched.json().schedule.id as string;

      const trig = await httpRequest(baseUrl, 'POST', `/api/compliance/schedules/${schedId}/trigger`, adminH);
      assert.equal(trig.status, 201);
      assert.equal(trig.json().run.status, 'completed');

      // Administrator creates a traceable remediation case
      const remRes = await httpRequest(baseUrl, 'POST', '/api/compliance/remediations', adminH, {
        sourceType: 'control',
        sourceId: 'nist_csf_2_0:PR.DS-02',
        frameworkId: 'nist_csf_2_0',
        controlId: 'PR.DS-02',
        title: 'API RBAC test remediation case',
        description: 'Testing RBAC and SoD boundaries over HTTP endpoints.',
        recommendedAction: 'Harden data-in-transit TLS controls and attach proof.',
        businessImpact: 'Protects transport security governance.',
        priority: 'high',
      });
      assert.equal(remRes.status, 201);
      const caseId = remRes.json().remediationCase.id as string;
      const caseVer = remRes.json().remediationCase.version as number;

      // Attach evidence & submit for review
      const subRes = await httpRequest(baseUrl, 'PATCH', `/api/compliance/remediations/${caseId}/progress`, adminH, {
        status: 'pending_review',
        addEvidence: {
          summary: 'Attached TLS configuration review proof artifact.',
          evidenceType: 'configuration_proof',
        },
        expectedVersion: caseVer,
      });
      assert.equal(subRes.status, 200);

      // Administrator MUST receive 403 on /verify (lacks remediation.verify permission!)
      const adminVerify = await httpRequest(baseUrl, 'POST', `/api/compliance/remediations/${caseId}/verify`, adminH, {
        decision: 'verified',
        rationale: 'Admin should not hold remediation.verify permission.',
      });
      assert.equal(adminVerify.status, 403);

      // Auditor HAS remediation.verify and CAN execute independent verification (live check fails since PR.DS-02 has no passing scan)
      const auditorVerify = await httpRequest(baseUrl, 'POST', `/api/compliance/remediations/${caseId}/verify`, auditorH, {
        decision: 'verified',
        rationale: 'Independent auditor review triggering live NIST CSF PR.DS-02 verification.',
      });
      assert.equal(auditorVerify.status, 200);
      assert.equal(auditorVerify.json().passed, false);
      assert.equal(auditorVerify.json().remediationCase.status, 'in_progress');

      // Unified Control History endpoint returns evaluations + remediation cases
      const ctrlHist = await httpRequest(baseUrl, 'GET', '/api/compliance/controls/nist_csf_2_0/PR.DS-02/history', viewerH);
      assert.equal(ctrlHist.status, 200);
      assert.ok(ctrlHist.json().evaluatedOutcomes.length >= 1);
      assert.equal(ctrlHist.json().remediationCases.length, 1);

      const trends = await httpRequest(baseUrl, 'GET', '/api/compliance/trends?frameworkId=nist_csf_2_0', viewerH);
      assert.equal(trends.status, 200);
      assert.ok(trends.json().count >= 1);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('8. Stage 9A Backup & Restore round-trip preserves Schema v14 Stage 9E schedules, remediations, history, and SLA policies', async () => {
    const dir = makeTempDir();
    const rt = createOperationalRuntime(makeRuntimeEnv(dir), {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
    });
    try {
      const sched = rt.complianceScheduler.createSchedule('backup.admin', {
        name: 'DR Round-Trip ISO Schedule',
        frameworkId: 'iso_27001_2022',
        interval: 'daily',
        timezone: 'UTC',
      });
      const rem = rt.remediationService.createCase(
        { userId: 'u_dr', username: 'backup.admin' },
        {
          sourceType: 'control',
          sourceId: 'iso_27001_2022:A.8.24',
          frameworkId: 'iso_27001_2022',
          controlId: 'A.8.24',
          title: 'DR round-trip remediation preservation check',
          description: 'Verifying Stage 9A backup/restore preserves all Stage 9E tables intact.',
          recommendedAction: 'Confirm restored DB retains exact remediation case and history.',
          businessImpact: 'Audit continuity across disaster recovery.',
          priority: 'medium',
        }
      );

      const backup = await createDatabaseBackup(
        rt.db,
        rt.config.backupDir,
        'stage9e_dr_test'
      );
      const backupFileName = path.basename(backup.backupPath);

      // Delete the schedule after backup so restore must bring it back
      rt.complianceScheduler.deleteSchedule(sched.id, 'backup.admin');
      assert.equal(rt.complianceScheduler.getScheduleById(sched.id), null);

      const restoreRes = await rt.backupRestoreCoordinator.executeRestore({
        fileName: backupFileName,
        confirmPhrase: 'CONFIRM_RESTORE',
        actorId: 'backup.admin',
        correlationId: 'corr-dr-9e',
      });
      assert.equal(restoreRes.restored, true);

      // Verify restored SQLite DB has Schema v14+ and preserves both schedule & remediation case
      assert.ok(rt.db.getSchemaVersion() >= 14, `Expected schema version >= 14, got ${rt.db.getSchemaVersion()}`);
      const restoredSched = rt.complianceScheduler.getScheduleById(sched.id);
      assert.ok(restoredSched);
      assert.equal(restoredSched.name, 'DR Round-Trip ISO Schedule');

      const restoredRem = rt.remediationService.getCaseById(rem.id, true);
      assert.ok(restoredRem);
      assert.equal(restoredRem.title, 'DR round-trip remediation preservation check');
      assert.ok((restoredRem.history?.length ?? 0) >= 1);
      assert.equal(rt.auditLog.verifyIntegrity().valid, true);
    } finally {
      await rt.shutdown('test_end');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
