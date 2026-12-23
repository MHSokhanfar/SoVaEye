import express from 'express';
import { randomUUID } from 'node:crypto';
import type { AuditLogService } from '../ops/auditLog';
import { AuditPersistenceError } from '../ops/auditLog';
import type { IamAugmentedRequest, IamService, PermissionKey } from '../iam/index';
import { createRbacGuards } from '../iam/index';
import {
  COMPLIANCE_FRAMEWORKS,
  getControlsByFramework,
  getFrameworkById,
} from './frameworkCatalog';
import {
  CONTROL_EVIDENCE_MAPPINGS,
  getMappingsForControl,
  getMappingsForFramework,
} from './controlMappings';
import type { ComplianceEvaluationService } from './evaluationEngine';
import type { GovernanceActor, RiskAcceptanceService } from './riskAcceptanceService';
import type { ComplianceDriftService } from './driftDetectionService';
import type { ComplianceScheduler } from './complianceScheduler';
import type { RemediationService } from './remediationService';
import {
  buildComplianceJsonReport,
  renderComplianceReportHtml,
  writeComplianceReportPdf,
} from './complianceReportExport';
import {
  ComplianceError,
  type ComplianceFrameworkId,
  type CreateManualEvidenceInput,
  type CreateRiskAcceptanceInput,
  type RiskAcceptanceStatus,
  type RiskExceptionType,
} from './types';
import type {
  ComplianceDriftSeverity,
  ComplianceDriftType,
  RemediationPriority,
  RemediationStatus,
} from './stage9eTypes';

function getCorrelationId(res: express.Response): string {
  return String(res.locals?.correlationId || randomUUID());
}

function extractActor(req: express.Request): GovernanceActor | null {
  const actor = (req as IamAugmentedRequest).iamActor;
  if (!actor) return null;
  return {
    userId: actor.userId,
    username: actor.username,
  };
}

function handleComplianceError(err: unknown, res: express.Response): void {
  if (err instanceof AuditPersistenceError) {
    res.status(500).json({
      error: err.message,
      code: err.code,
    });
    return;
  }
  if (err instanceof ComplianceError) {
    res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
      ...(err.details ? { details: err.details } : {}),
    });
    return;
  }
  res.status(500).json({
    error: err instanceof Error ? err.message : 'Unexpected compliance governance error.',
    code: 'COMPLIANCE_INTERNAL_ERROR',
  });
}

function parseFrameworkId(raw: unknown): ComplianceFrameworkId | null {
  const val = String(raw ?? '').trim();
  if (val === 'iso_27001_2022' || val === 'nist_csf_2_0' || val === 'cis_controls_v8_1') {
    return val;
  }
  return null;
}

export function createComplianceRouter(deps: {
  readonly iamService: IamService;
  readonly auditLog: AuditLogService;
  readonly complianceService: ComplianceEvaluationService;
  readonly riskAcceptanceService: RiskAcceptanceService;
  readonly driftService?: ComplianceDriftService;
  readonly complianceScheduler?: ComplianceScheduler;
  readonly remediationService?: RemediationService;
}): express.Router {
  const router = express.Router();
  const guards = createRbacGuards(deps.iamService, deps.auditLog);

  const requirePerm = (perm: PermissionKey) => guards.requirePermission(perm);

  const requireStage9e = (
    res: express.Response
  ): {
    driftService: ComplianceDriftService;
    complianceScheduler: ComplianceScheduler;
    remediationService: RemediationService;
  } | null => {
    if (!deps.driftService || !deps.complianceScheduler || !deps.remediationService) {
      res.status(503).json({
        error: 'Continuous compliance and remediation services are not initialized.',
        code: 'STAGE_9E_UNAVAILABLE',
      });
      return null;
    }
    return {
      driftService: deps.driftService,
      complianceScheduler: deps.complianceScheduler,
      remediationService: deps.remediationService,
    };
  };

  // 1. Frameworks catalog (versioned, licensing-safe)
  router.get('/frameworks', requirePerm('compliance.view'), (_req, res) => {
    const frameworks = COMPLIANCE_FRAMEWORKS.map((fw) => {
      const controls = getControlsByFramework(fw.id);
      const mappings = getMappingsForFramework(fw.id);
      return {
        ...fw,
        controlCount: controls.length,
        mappingCount: mappings.length,
        automationBreakdown: {
          fullAutomated: controls.filter((c) => c.automationSupport === 'full_automated').length,
          partialAutomatedManualRequired: controls.filter(
            (c) => c.automationSupport === 'partial_automated_manual_required'
          ).length,
          manualOnly: controls.filter((c) => c.automationSupport === 'manual_only').length,
        },
      };
    });

    res.json({
      count: frameworks.length,
      totalControls: frameworks.reduce((acc, f) => acc + f.controlCount, 0),
      totalMappings: CONTROL_EVIDENCE_MAPPINGS.length,
      frameworks,
    });
  });

  // 2. Controls + evidence mappings + latest evaluated posture for a framework
  router.get(
    '/frameworks/:frameworkId/controls',
    requirePerm('compliance.view'),
    (req, res) => {
      const fwId = parseFrameworkId(req.params.frameworkId);
      if (!fwId) {
        res.status(404).json({
          error: `Compliance framework "${String(req.params.frameworkId)}" not found.`,
          code: 'UNKNOWN_FRAMEWORK',
        });
        return;
      }
      const framework = getFrameworkById(fwId)!;
      const controls = getControlsByFramework(fwId);
      const latestEvalMeta = deps.complianceService.listEvaluations({
        frameworkId: fwId,
        limit: 1,
      })[0];
      const latestSnapshot = latestEvalMeta
        ? deps.complianceService.getEvaluationById(latestEvalMeta.id)
        : null;
      const latestByControl = new Map(
        (latestSnapshot?.controls ?? []).map((c) => [c.controlId, c])
      );

      res.json({
        framework,
        latestEvaluationId: latestSnapshot?.id ?? null,
        latestEvaluatedAt: latestSnapshot?.evaluatedAt ?? null,
        count: controls.length,
        controls: controls.map((c) => ({
          ...c,
          mappings: getMappingsForControl(fwId, c.controlId),
          latestEvaluation: latestByControl.get(c.controlId) ?? null,
        })),
      });
    }
  );

  // 3. Executive Overview Posture
  router.get('/overview', requirePerm('compliance.view'), (_req, res) => {
    try {
      res.json(deps.complianceService.getOverviewPosture());
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  // 4. Deterministic Compliance Evaluations
  router.post('/evaluations', requirePerm('compliance.assess'), (req, res) => {
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }

    const fwId = parseFrameworkId(req.body?.frameworkId);
    if (!fwId) {
      res.status(400).json({
        error: 'frameworkId must be one of iso_27001_2022, nist_csf_2_0, or cis_controls_v8_1.',
        code: 'UNKNOWN_FRAMEWORK',
      });
      return;
    }

    try {
      const correlationId = getCorrelationId(res);
      const prevMeta = deps.complianceService.listEvaluations({
        frameworkId: fwId,
        limit: 1,
      })[0];
      const prevSnapshot = prevMeta
        ? deps.complianceService.getEvaluationById(prevMeta.id)
        : null;

      const snapshot = deps.complianceService.evaluateFramework({
        frameworkId: fwId,
        scopeLabel: typeof req.body?.scopeLabel === 'string' ? req.body.scopeLabel : undefined,
        assessmentId:
          typeof req.body?.assessmentId === 'string' && req.body.assessmentId.trim()
            ? req.body.assessmentId.trim()
            : null,
        targetUrl:
          typeof req.body?.targetUrl === 'string' && req.body.targetUrl.trim()
            ? req.body.targetUrl.trim()
            : null,
        evidenceFreshnessMaxDays:
          req.body?.evidenceFreshnessMaxDays !== undefined
            ? Number(req.body.evidenceFreshnessMaxDays)
            : 30,
        includeSimulated: Boolean(req.body?.includeSimulated),
        evaluatedBy: actor.username,
        correlationId,
      });

      const driftEvents =
        deps.driftService && prevSnapshot
          ? deps.driftService.detectAndRecordDrift(prevSnapshot, snapshot, {
              actorId: actor.username,
              correlationId,
            })
          : [];

      res.status(201).json({ evaluation: snapshot, driftEvents });
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  router.get('/evaluations', requirePerm('compliance.view'), (req, res) => {
    const fwId = req.query.frameworkId ? parseFrameworkId(req.query.frameworkId) : undefined;
    if (req.query.frameworkId && !fwId) {
      res.status(400).json({ error: 'Invalid frameworkId filter.', code: 'UNKNOWN_FRAMEWORK' });
      return;
    }
    const limit = req.query.limit ? Number(req.query.limit) : 30;
    const offset = req.query.offset ? Number(req.query.offset) : 0;
    const evaluations = deps.complianceService.listEvaluations({
      frameworkId: fwId ?? undefined,
      limit,
      offset,
    });
    res.json({ count: evaluations.length, evaluations });
  });

  router.get('/evaluations/:evaluationId', requirePerm('compliance.view'), (req, res) => {
    const evaluationId = String(req.params.evaluationId ?? '').trim();
    if (!evaluationId || evaluationId.length > 96) {
      res.status(400).json({ error: 'Invalid evaluationId.', code: 'INVALID_ID' });
      return;
    }
    const evaluation = deps.complianceService.getEvaluationById(evaluationId);
    if (!evaluation) {
      res.status(404).json({ error: 'Compliance evaluation not found.', code: 'NOT_FOUND' });
      return;
    }
    res.json({ evaluation });
  });

  // 5. Compliance Report Exports (JSON, HTML, PDF)
  router.get(
    '/evaluations/:evaluationId/export',
    requirePerm('compliance.export'),
    async (req, res) => {
      const actor = extractActor(req);
      if (!actor) {
        res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
        return;
      }

      const evaluationId = String(req.params.evaluationId ?? '').trim();
      const snapshot = deps.complianceService.getEvaluationById(evaluationId);
      if (!snapshot) {
        res.status(404).json({ error: 'Compliance evaluation not found.', code: 'NOT_FOUND' });
        return;
      }

      const formatRaw = String(req.query.format ?? 'json').trim().toLowerCase();
      if (!['json', 'html', 'pdf'].includes(formatRaw)) {
        res.status(400).json({
          error: 'format must be one of json, html, or pdf.',
          code: 'INVALID_EXPORT_FORMAT',
        });
        return;
      }

      try {
        deps.auditLog.recordCritical({
          actorId: actor.username,
          action: 'compliance.report.exported',
          operationCategory: 'compliance_governance',
          targetResource: `compliance_evaluation:${snapshot.id}`,
          targetType: 'compliance_report',
          targetId: snapshot.id,
          outcome: 'success',
          authorizationDecision: 'allowed',
          sourceComponent: 'compliance:report_export',
          correlationId: getCorrelationId(res),
          metadata: {
            format: formatRaw,
            frameworkId: snapshot.frameworkId,
            frameworkVersion: snapshot.frameworkVersion,
          },
        });

        const safeFileBase = `sovaeye_compliance_${snapshot.frameworkId}_${snapshot.id.replace(/[^a-zA-Z0-9_-]/g, '')}`;
        if (formatRaw === 'pdf') {
          await writeComplianceReportPdf(snapshot, res, `${safeFileBase}.pdf`);
          return;
        }
        if (formatRaw === 'html') {
          const html = renderComplianceReportHtml(snapshot);
          res.setHeader('Content-Type', 'text/html; charset=utf-8');
          res.setHeader(
            'Content-Disposition',
            `attachment; filename="${safeFileBase}.html"`
          );
          res.send(html);
          return;
        }

        const report = buildComplianceJsonReport(snapshot);
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader(
          'Content-Disposition',
          `attachment; filename="${safeFileBase}.json"`
        );
        res.send(JSON.stringify(report, null, 2));
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  // 6. Manual Evidence Attestations
  router.get('/manual-evidence', requirePerm('compliance.view'), (req, res) => {
    const fwId = req.query.frameworkId ? parseFrameworkId(req.query.frameworkId) : undefined;
    if (req.query.frameworkId && !fwId) {
      res.status(400).json({ error: 'Invalid frameworkId filter.', code: 'UNKNOWN_FRAMEWORK' });
      return;
    }
    const controlId =
      typeof req.query.controlId === 'string' && req.query.controlId.trim()
        ? req.query.controlId.trim()
        : undefined;
    const records = deps.complianceService.listManualEvidence({
      frameworkId: fwId ?? undefined,
      controlId,
      limit: req.query.limit ? Number(req.query.limit) : 100,
      offset: req.query.offset ? Number(req.query.offset) : 0,
    });
    res.json({ count: records.length, records });
  });

  router.post('/manual-evidence', requirePerm('compliance.assess'), (req, res) => {
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }
    try {
      const input: CreateManualEvidenceInput = {
        frameworkId: req.body?.frameworkId,
        controlId: String(req.body?.controlId ?? '').trim(),
        status: req.body?.status,
        summary: String(req.body?.summary ?? ''),
        evidenceReferences: Array.isArray(req.body?.evidenceReferences)
          ? req.body.evidenceReferences.map((x: unknown) => String(x))
          : [],
        collectedAt:
          typeof req.body?.collectedAt === 'string' ? req.body.collectedAt : undefined,
        expiresAt:
          typeof req.body?.expiresAt === 'string' && req.body.expiresAt.trim()
            ? req.body.expiresAt.trim()
            : null,
      };
      const record = deps.complianceService.recordManualEvidence(
        actor,
        input,
        getCorrelationId(res)
      );
      res.status(201).json({ record });
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  // 7. Risk Acceptance, Control Exception & Compensating Control Workflow
  router.get('/risk-acceptances', requirePerm('compliance.view'), (req, res) => {
    const fwId = req.query.frameworkId ? parseFrameworkId(req.query.frameworkId) : undefined;
    if (req.query.frameworkId && !fwId) {
      res.status(400).json({ error: 'Invalid frameworkId filter.', code: 'UNKNOWN_FRAMEWORK' });
      return;
    }
    const status =
      typeof req.query.status === 'string' &&
      ['pending_approval', 'approved', 'rejected', 'expired', 'revoked', 'withdrawn'].includes(
        req.query.status
      )
        ? (req.query.status as RiskAcceptanceStatus)
        : undefined;
    const exceptionType =
      typeof req.query.exceptionType === 'string' &&
      ['risk_acceptance', 'control_exception', 'compensating_control'].includes(
        req.query.exceptionType
      )
        ? (req.query.exceptionType as RiskExceptionType)
        : undefined;
    const controlId =
      typeof req.query.controlId === 'string' && req.query.controlId.trim()
        ? req.query.controlId.trim()
        : undefined;

    const records = deps.riskAcceptanceService.listRequests({
      frameworkId: fwId ?? undefined,
      controlId,
      status,
      exceptionType,
      limit: req.query.limit ? Number(req.query.limit) : 100,
      offset: req.query.offset ? Number(req.query.offset) : 0,
      includeReviews: req.query.includeReviews === 'true',
    });

    res.json({
      count: records.length,
      summaryCounts: deps.riskAcceptanceService.getSummaryCounts(),
      records,
    });
  });

  router.get('/risk-acceptances/:id', requirePerm('compliance.view'), (req, res) => {
    const id = String(req.params.id ?? '').trim();
    const record = deps.riskAcceptanceService.getById(id, true);
    if (!record) {
      res.status(404).json({ error: 'Risk acceptance record not found.', code: 'NOT_FOUND' });
      return;
    }
    res.json({ record });
  });

  router.post(
    '/risk-acceptances',
    requirePerm('risk_acceptance.request'),
    (req, res) => {
      const actor = extractActor(req);
      if (!actor) {
        res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
        return;
      }
      try {
        const input: CreateRiskAcceptanceInput = {
          exceptionType: req.body?.exceptionType,
          frameworkId: req.body?.frameworkId,
          controlId: String(req.body?.controlId ?? '').trim(),
          assessmentId:
            typeof req.body?.assessmentId === 'string' ? req.body.assessmentId : null,
          findingId: typeof req.body?.findingId === 'string' ? req.body.findingId : null,
          targetScope: typeof req.body?.targetScope === 'string' ? req.body.targetScope : null,
          riskOwner: String(req.body?.riskOwner ?? ''),
          businessJustification: String(req.body?.businessJustification ?? ''),
          compensatingControls:
            typeof req.body?.compensatingControls === 'string'
              ? req.body.compensatingControls
              : null,
          expiresAt: String(req.body?.expiresAt ?? ''),
          reviewDate: String(req.body?.reviewDate ?? ''),
        };
        const record = deps.riskAcceptanceService.createRequest(
          actor,
          input,
          getCorrelationId(res)
        );
        res.status(201).json({ record });
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  router.post(
    '/risk-acceptances/:id/approve',
    requirePerm('risk_acceptance.approve'),
    (req, res) => {
      const actor = extractActor(req);
      if (!actor) {
        res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
        return;
      }
      try {
        const record = deps.riskAcceptanceService.approveRequest(
          actor,
          String(req.params.id ?? '').trim(),
          {
            decisionRationale: String(req.body?.decisionRationale ?? ''),
            expectedVersion:
              req.body?.expectedVersion !== undefined
                ? Number(req.body.expectedVersion)
                : undefined,
          },
          getCorrelationId(res)
        );
        res.json({ record });
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  router.post(
    '/risk-acceptances/:id/reject',
    requirePerm('risk_acceptance.approve'),
    (req, res) => {
      const actor = extractActor(req);
      if (!actor) {
        res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
        return;
      }
      try {
        const record = deps.riskAcceptanceService.rejectRequest(
          actor,
          String(req.params.id ?? '').trim(),
          {
            decisionRationale: String(req.body?.decisionRationale ?? ''),
            expectedVersion:
              req.body?.expectedVersion !== undefined
                ? Number(req.body.expectedVersion)
                : undefined,
          },
          getCorrelationId(res)
        );
        res.json({ record });
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  router.post(
    '/risk-acceptances/:id/revoke',
    requirePerm('risk_acceptance.approve'),
    (req, res) => {
      const actor = extractActor(req);
      if (!actor) {
        res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
        return;
      }
      try {
        const record = deps.riskAcceptanceService.revokeRequest(
          actor,
          String(req.params.id ?? '').trim(),
          {
            decisionRationale: String(req.body?.decisionRationale ?? ''),
            expectedVersion:
              req.body?.expectedVersion !== undefined
                ? Number(req.body.expectedVersion)
                : undefined,
          },
          getCorrelationId(res)
        );
        res.json({ record });
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  router.post(
    '/risk-acceptances/:id/withdraw',
    requirePerm('risk_acceptance.request'),
    (req, res) => {
      const actor = extractActor(req);
      if (!actor) {
        res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
        return;
      }
      try {
        const record = deps.riskAcceptanceService.withdrawRequest(
          actor,
          String(req.params.id ?? '').trim(),
          {
            reason: typeof req.body?.reason === 'string' ? req.body.reason : undefined,
            expectedVersion:
              req.body?.expectedVersion !== undefined
                ? Number(req.body.expectedVersion)
                : undefined,
          },
          getCorrelationId(res)
        );
        res.json({ record });
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  // ============================================================================
  // Stage 9E: Continuous Compliance Scheduling, Drift, Remediation & SLA APIs
  // ============================================================================

  // 8. Management Governance Overview & Trends
  router.get(
    '/management-overview',
    guards.requireAnyPermission(['compliance.view', 'remediation.view']),
    (_req, res) => {
      const s9e = requireStage9e(res);
      if (!s9e) return;
      try {
        const overview = s9e.remediationService.getManagementOverview(
          s9e.complianceScheduler.getStatus()
        );
        res.json(overview);
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  router.get('/trends', requirePerm('compliance.view'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const fwId = req.query.frameworkId ? parseFrameworkId(req.query.frameworkId) : undefined;
    if (req.query.frameworkId && !fwId) {
      res.status(400).json({ error: 'Invalid frameworkId filter.', code: 'UNKNOWN_FRAMEWORK' });
      return;
    }
    const limit = req.query.limit ? Number(req.query.limit) : 30;
    const trends = s9e.driftService.getComplianceTrends(fwId ?? undefined, limit);
    res.json({ count: trends.length, trends });
  });

  router.get(
    '/controls/:frameworkId/:controlId/history',
    requirePerm('compliance.view'),
    (req, res) => {
      const s9e = requireStage9e(res);
      if (!s9e) return;
      const fwId = parseFrameworkId(req.params.frameworkId);
      if (!fwId) {
        res.status(404).json({ error: 'Unknown framework.', code: 'UNKNOWN_FRAMEWORK' });
        return;
      }
      const controlId = String(req.params.controlId ?? '').trim();
      try {
        const history = s9e.remediationService.getControlHistory(fwId, controlId);
        res.json(history);
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  // 9. Continuous Compliance Schedules
  router.get('/schedules', requirePerm('compliance.view'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const fwId = req.query.frameworkId ? parseFrameworkId(req.query.frameworkId) : undefined;
    if (req.query.frameworkId && !fwId) {
      res.status(400).json({ error: 'Invalid frameworkId filter.', code: 'UNKNOWN_FRAMEWORK' });
      return;
    }
    const schedules = s9e.complianceScheduler.listSchedules(fwId ?? undefined);
    res.json({
      status: s9e.complianceScheduler.getStatus(),
      count: schedules.length,
      schedules,
    });
  });

  router.post('/schedules', requirePerm('compliance.schedules.manage'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }
    try {
      const schedule = s9e.complianceScheduler.createSchedule(
        actor.username,
        {
          name: String(req.body?.name ?? ''),
          frameworkId: req.body?.frameworkId,
          scopeLabel: typeof req.body?.scopeLabel === 'string' ? req.body.scopeLabel : undefined,
          scopeAssessmentId:
            typeof req.body?.scopeAssessmentId === 'string'
              ? req.body.scopeAssessmentId
              : null,
          scopeTargetUrl:
            typeof req.body?.scopeTargetUrl === 'string' ? req.body.scopeTargetUrl : null,
          interval: req.body?.interval,
          timezone: typeof req.body?.timezone === 'string' ? req.body.timezone : 'UTC',
          dayOfWeek:
            req.body?.dayOfWeek !== undefined ? Number(req.body.dayOfWeek) : undefined,
          dayOfMonth:
            req.body?.dayOfMonth !== undefined ? Number(req.body.dayOfMonth) : undefined,
          hour: req.body?.hour !== undefined ? Number(req.body.hour) : undefined,
          minute: req.body?.minute !== undefined ? Number(req.body.minute) : undefined,
          evidenceFreshnessMaxDays:
            req.body?.evidenceFreshnessMaxDays !== undefined
              ? Number(req.body.evidenceFreshnessMaxDays)
              : undefined,
          enabled: req.body?.enabled !== undefined ? Boolean(req.body.enabled) : true,
        },
        getCorrelationId(res)
      );
      res.status(201).json({ schedule });
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  router.patch('/schedules/:id', requirePerm('compliance.schedules.manage'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }
    try {
      const schedule = s9e.complianceScheduler.updateSchedule(
        String(req.params.id ?? '').trim(),
        actor.username,
        {
          name: typeof req.body?.name === 'string' ? req.body.name : undefined,
          scopeLabel: typeof req.body?.scopeLabel === 'string' ? req.body.scopeLabel : undefined,
          scopeAssessmentId:
            req.body?.scopeAssessmentId !== undefined ? req.body.scopeAssessmentId : undefined,
          scopeTargetUrl:
            req.body?.scopeTargetUrl !== undefined ? req.body.scopeTargetUrl : undefined,
          interval: req.body?.interval,
          timezone: typeof req.body?.timezone === 'string' ? req.body.timezone : undefined,
          dayOfWeek:
            req.body?.dayOfWeek !== undefined ? Number(req.body.dayOfWeek) : undefined,
          dayOfMonth:
            req.body?.dayOfMonth !== undefined ? Number(req.body.dayOfMonth) : undefined,
          hour: req.body?.hour !== undefined ? Number(req.body.hour) : undefined,
          minute: req.body?.minute !== undefined ? Number(req.body.minute) : undefined,
          evidenceFreshnessMaxDays:
            req.body?.evidenceFreshnessMaxDays !== undefined
              ? Number(req.body.evidenceFreshnessMaxDays)
              : undefined,
          enabled: req.body?.enabled !== undefined ? Boolean(req.body.enabled) : undefined,
          expectedVersion:
            req.body?.expectedVersion !== undefined
              ? Number(req.body.expectedVersion)
              : undefined,
        },
        getCorrelationId(res)
      );
      res.json({ schedule });
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  router.delete('/schedules/:id', requirePerm('compliance.schedules.manage'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }
    try {
      s9e.complianceScheduler.deleteSchedule(
        String(req.params.id ?? '').trim(),
        actor.username,
        getCorrelationId(res)
      );
      res.json({ deleted: true });
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  router.post(
    '/schedules/:id/trigger',
    requirePerm('compliance.schedules.manage'),
    async (req, res) => {
      const s9e = requireStage9e(res);
      if (!s9e) return;
      const actor = extractActor(req);
      if (!actor) {
        res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
        return;
      }
      try {
        const result = await s9e.complianceScheduler.triggerScheduleNow(
          String(req.params.id ?? '').trim(),
          actor.username,
          getCorrelationId(res)
        );
        res.status(201).json(result);
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  router.get('/schedules/:id/runs', requirePerm('compliance.view'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const limit = req.query.limit ? Number(req.query.limit) : 50;
    const runs = s9e.complianceScheduler.listRuns(
      String(req.params.id ?? '').trim(),
      limit
    );
    res.json({ count: runs.length, runs });
  });

  router.get('/schedule-runs', requirePerm('compliance.view'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const limit = req.query.limit ? Number(req.query.limit) : 50;
    const runs = s9e.complianceScheduler.listRuns(undefined, limit);
    res.json({ count: runs.length, runs });
  });

  // 10. Compliance Drift Detection
  router.get('/drift', requirePerm('compliance.view'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const fwId = req.query.frameworkId ? parseFrameworkId(req.query.frameworkId) : undefined;
    if (req.query.frameworkId && !fwId) {
      res.status(400).json({ error: 'Invalid frameworkId filter.', code: 'UNKNOWN_FRAMEWORK' });
      return;
    }
    const severity =
      typeof req.query.severity === 'string' &&
      ['critical', 'high', 'medium', 'low', 'info'].includes(req.query.severity)
        ? (req.query.severity as ComplianceDriftSeverity)
        : undefined;
    const driftType =
      typeof req.query.driftType === 'string' && req.query.driftType.trim()
        ? (req.query.driftType.trim() as ComplianceDriftType)
        : undefined;
    const controlId =
      typeof req.query.controlId === 'string' && req.query.controlId.trim()
        ? req.query.controlId.trim()
        : undefined;

    const events = s9e.driftService.listDriftEvents({
      frameworkId: fwId ?? undefined,
      controlId,
      severity,
      driftType,
      unacknowledgedOnly: req.query.unacknowledgedOnly === 'true',
      limit: req.query.limit ? Number(req.query.limit) : 60,
      offset: req.query.offset ? Number(req.query.offset) : 0,
    });
    res.json({ count: events.length, events });
  });

  router.post('/drift/:id/acknowledge', requirePerm('compliance.assess'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }
    try {
      const event = s9e.driftService.acknowledgeDrift(
        String(req.params.id ?? '').trim(),
        actor.username,
        getCorrelationId(res)
      );
      res.json({ event });
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  // 11. Enterprise Remediation Workflow & Independent Verification
  router.get('/remediations', requirePerm('remediation.view'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const fwId = req.query.frameworkId ? parseFrameworkId(req.query.frameworkId) : undefined;
    if (req.query.frameworkId && !fwId) {
      res.status(400).json({ error: 'Invalid frameworkId filter.', code: 'UNKNOWN_FRAMEWORK' });
      return;
    }
    const status =
      typeof req.query.status === 'string' &&
      [
        'open',
        'assigned',
        'in_progress',
        'pending_review',
        'verified',
        'rejected',
        'reopened',
        'cancelled',
      ].includes(req.query.status)
        ? (req.query.status as RemediationStatus)
        : undefined;
    const priority =
      typeof req.query.priority === 'string' &&
      ['critical', 'high', 'medium', 'low'].includes(req.query.priority)
        ? (req.query.priority as RemediationPriority)
        : undefined;
    const controlId =
      typeof req.query.controlId === 'string' && req.query.controlId.trim()
        ? req.query.controlId.trim()
        : undefined;

    const cases = s9e.remediationService.listCases({
      status,
      priority,
      frameworkId: fwId ?? undefined,
      controlId,
      overdueOnly: req.query.overdueOnly === 'true',
      limit: req.query.limit ? Number(req.query.limit) : 100,
      offset: req.query.offset ? Number(req.query.offset) : 0,
    });
    res.json({
      count: cases.length,
      metrics: s9e.remediationService.getMetrics(),
      cases,
    });
  });

  router.get('/remediations/:id', requirePerm('remediation.view'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const remediationCase = s9e.remediationService.getCaseById(
      String(req.params.id ?? '').trim(),
      true
    );
    if (!remediationCase) {
      res.status(404).json({ error: 'Remediation case not found.', code: 'REMEDIATION_NOT_FOUND' });
      return;
    }
    res.json({ remediationCase });
  });

  router.post('/remediations', requirePerm('remediation.create'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }
    try {
      const remediationCase = s9e.remediationService.createCase(
        actor,
        {
          sourceType: req.body?.sourceType,
          sourceId: String(req.body?.sourceId ?? ''),
          frameworkId: req.body?.frameworkId ?? null,
          controlId: typeof req.body?.controlId === 'string' ? req.body.controlId : null,
          findingId: typeof req.body?.findingId === 'string' ? req.body.findingId : null,
          assessmentId: typeof req.body?.assessmentId === 'string' ? req.body.assessmentId : null,
          driftEventId: typeof req.body?.driftEventId === 'string' ? req.body.driftEventId : null,
          riskAcceptanceId:
            typeof req.body?.riskAcceptanceId === 'string' ? req.body.riskAcceptanceId : null,
          title: String(req.body?.title ?? ''),
          description: String(req.body?.description ?? ''),
          recommendedAction: String(req.body?.recommendedAction ?? ''),
          businessImpact: String(req.body?.businessImpact ?? ''),
          priority: req.body?.priority,
          severity: req.body?.severity,
          ownerUserId: typeof req.body?.ownerUserId === 'string' ? req.body.ownerUserId : null,
          ownerUsername:
            typeof req.body?.ownerUsername === 'string' ? req.body.ownerUsername : null,
          dueAt: typeof req.body?.dueAt === 'string' ? req.body.dueAt : null,
          approvalRequired:
            req.body?.approvalRequired !== undefined
              ? Boolean(req.body.approvalRequired)
              : true,
        },
        getCorrelationId(res)
      );
      res.status(201).json({ remediationCase });
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  router.post('/remediations/:id/assign', requirePerm('remediation.create'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }
    try {
      const remediationCase = s9e.remediationService.assignCase(
        actor,
        String(req.params.id ?? '').trim(),
        {
          ownerUserId: String(req.body?.ownerUserId ?? ''),
          ownerUsername: String(req.body?.ownerUsername ?? ''),
          notes: typeof req.body?.notes === 'string' ? req.body.notes : undefined,
          expectedVersion:
            req.body?.expectedVersion !== undefined
              ? Number(req.body.expectedVersion)
              : undefined,
        },
        getCorrelationId(res)
      );
      res.json({ remediationCase });
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  router.patch('/remediations/:id/progress', requirePerm('remediation.update'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }
    try {
      const remediationCase = s9e.remediationService.updateProgress(
        actor,
        String(req.params.id ?? '').trim(),
        {
          status: req.body?.status,
          closureNotes:
            typeof req.body?.closureNotes === 'string' ? req.body.closureNotes : undefined,
          notes: typeof req.body?.notes === 'string' ? req.body.notes : undefined,
          addEvidence:
            req.body?.addEvidence && typeof req.body.addEvidence === 'object'
              ? {
                  summary: String(req.body.addEvidence.summary ?? ''),
                  referenceUri:
                    typeof req.body.addEvidence.referenceUri === 'string'
                      ? req.body.addEvidence.referenceUri
                      : null,
                  evidenceType: req.body.addEvidence.evidenceType,
                }
              : undefined,
          expectedVersion:
            req.body?.expectedVersion !== undefined
              ? Number(req.body.expectedVersion)
              : undefined,
        },
        getCorrelationId(res)
      );
      res.json({ remediationCase });
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  router.post('/remediations/:id/verify', requirePerm('remediation.verify'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }
    try {
      const result = s9e.remediationService.verifyCase(
        actor,
        String(req.params.id ?? '').trim(),
        {
          decision: req.body?.decision,
          rationale: String(req.body?.rationale ?? ''),
          evidenceFreshnessMaxDays:
            req.body?.evidenceFreshnessMaxDays !== undefined
              ? Number(req.body.evidenceFreshnessMaxDays)
              : undefined,
          expectedVersion:
            req.body?.expectedVersion !== undefined
              ? Number(req.body.expectedVersion)
              : undefined,
        },
        getCorrelationId(res)
      );
      res.json(result);
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  router.post('/remediations/:id/reopen', requirePerm('remediation.update'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const actor = extractActor(req);
    if (!actor) {
      res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      return;
    }
    try {
      const remediationCase = s9e.remediationService.reopenCase(
        actor,
        String(req.params.id ?? '').trim(),
        {
          reason: String(req.body?.reason ?? ''),
          expectedVersion:
            req.body?.expectedVersion !== undefined
              ? Number(req.body.expectedVersion)
              : undefined,
        },
        getCorrelationId(res)
      );
      res.json({ remediationCase });
    } catch (err) {
      handleComplianceError(err, res);
    }
  });

  // 12. Remediation SLA Policies & Breach Evaluation
  router.get('/remediation-sla-policies', requirePerm('remediation.view'), (_req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const policies = s9e.remediationService.listSlaPolicies();
    res.json({ count: policies.length, policies });
  });

  router.put(
    '/remediation-sla-policies/:priority',
    requirePerm('remediation.sla.manage'),
    (req, res) => {
      const s9e = requireStage9e(res);
      if (!s9e) return;
      const actor = extractActor(req);
      if (!actor) {
        res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
        return;
      }
      try {
        const policy = s9e.remediationService.updateSlaPolicy(
          String(req.params.priority ?? '').trim() as RemediationPriority,
          actor.username,
          {
            targetHours: Number(req.body?.targetHours),
            reminderBeforeHours: Number(req.body?.reminderBeforeHours),
            escalationLevels: Array.isArray(req.body?.escalationLevels)
              ? req.body.escalationLevels
              : undefined,
            autoEscalateOnBreach:
              req.body?.autoEscalateOnBreach !== undefined
                ? Boolean(req.body.autoEscalateOnBreach)
                : undefined,
            expectedVersion:
              req.body?.expectedVersion !== undefined
                ? Number(req.body.expectedVersion)
                : undefined,
          },
          getCorrelationId(res)
        );
        res.json({ policy });
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  router.get('/remediation-sla-breaches', requirePerm('remediation.view'), (req, res) => {
    const s9e = requireStage9e(res);
    if (!s9e) return;
    const remediationId =
      typeof req.query.remediationId === 'string' && req.query.remediationId.trim()
        ? req.query.remediationId.trim()
        : undefined;
    const limit = req.query.limit ? Number(req.query.limit) : 50;
    const breaches = s9e.remediationService.listSlaBreaches({ remediationId, limit });
    res.json({ count: breaches.length, breaches });
  });

  router.post(
    '/remediation-sla/evaluate',
    requirePerm('remediation.sla.manage'),
    (req, res) => {
      const s9e = requireStage9e(res);
      if (!s9e) return;
      const actor = extractActor(req);
      if (!actor) {
        res.status(401).json({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
        return;
      }
      try {
        const summary = s9e.remediationService.evaluateSlas({
          actorId: actor.username,
          correlationId: getCorrelationId(res),
        });
        res.json({ summary });
      } catch (err) {
        handleComplianceError(err, res);
      }
    }
  );

  return router;
}
