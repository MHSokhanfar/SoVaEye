import PDFDocument from 'pdfkit';
import type { Response } from 'express';
import { redactSecretsDeep } from '../scanners/modules/specSafety';
import { getFrameworkById } from './frameworkCatalog';
import type { ComplianceEvaluationSnapshot, ControlOutcome } from './types';

function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function outcomeLabel(outcome: ControlOutcome): string {
  switch (outcome) {
    case 'compliant':
      return 'Compliant';
    case 'partially_compliant':
      return 'Partially Compliant';
    case 'non_compliant':
      return 'Non-Compliant';
    case 'not_assessed':
      return 'Not Assessed';
    case 'not_applicable':
      return 'Not Applicable';
    case 'insufficient_evidence':
      return 'Insufficient Evidence';
  }
}

function outcomeBadgeClass(outcome: ControlOutcome): string {
  switch (outcome) {
    case 'compliant':
      return 'badge-pass';
    case 'partially_compliant':
      return 'badge-warn';
    case 'non_compliant':
      return 'badge-fail';
    case 'not_applicable':
      return 'badge-muted';
    default:
      return 'badge-neutral';
  }
}

function sanitizeSnapshot(snapshot: ComplianceEvaluationSnapshot): ComplianceEvaluationSnapshot {
  return redactSecretsDeep(snapshot) as ComplianceEvaluationSnapshot;
}

export function buildComplianceJsonReport(
  snapshot: ComplianceEvaluationSnapshot
): Record<string, unknown> {
  const safe = sanitizeSnapshot(snapshot);
  const framework = getFrameworkById(safe.frameworkId);
  return {
    reportSchemaVersion: 'sovaeye.compliance.report.v1',
    generatedAtUtc: new Date().toISOString(),
    nonCertificationDisclaimer: safe.summary.nonCertificationDisclaimer,
    methodology: {
      note: safe.summary.methodologyNote,
      strictComplianceFormula: safe.summary.strictComplianceFormula,
      evidenceCoverageFormula: safe.summary.evidenceCoverageFormula,
      evidenceFreshnessMaxDays: safe.evidenceFreshnessMaxDays,
      includeSimulated: safe.includeSimulated,
    },
    framework: {
      id: safe.frameworkId,
      name: safe.summary.frameworkName,
      version: safe.frameworkVersion,
      licensingStatus: framework?.licensingStatus ?? 'identifiers_and_original_summaries_only',
      licensingNotice: framework?.licensingNotice ?? '',
    },
    evaluationMetadata: {
      evaluationId: safe.id,
      evaluatedAt: safe.evaluatedAt,
      evaluatedBy: safe.evaluatedBy,
      correlationId: safe.correlationId,
      scopeLabel: safe.scopeLabel,
      scopeAssessmentId: safe.scopeAssessmentId,
      scopeTargetUrl: safe.scopeTargetUrl,
    },
    summary: safe.summary,
    controls: safe.controls,
    riskAcceptances: safe.riskAcceptances,
  };
}

export function renderComplianceReportHtml(snapshot: ComplianceEvaluationSnapshot): string {
  const safe = sanitizeSnapshot(snapshot);
  const framework = getFrameworkById(safe.frameworkId);
  const s = safe.summary;
  const ed = s.evidenceDistinction;

  const controlsRowsHtml = safe.controls
    .map((ctrl) => {
      const evidenceLines =
        ctrl.evidenceItems.length > 0
          ? `<ul class="ev-list">${ctrl.evidenceItems
              .map(
                (ev) =>
                  `<li><strong>${escapeHtml(ev.sourceLabel)}</strong> [${escapeHtml(
                    ev.reliabilityTier
                  )} | ${escapeHtml(ev.result)} | ${escapeHtml(ev.freshness)} (${ev.ageDays}d)] — ${escapeHtml(
                    ev.summary
                  )} <code>${escapeHtml(ev.evidenceId)}</code></li>`
              )
              .join('')}</ul>`
          : '<span class="muted">No evidence collected</span>';

      const missingHtml =
        ctrl.missingEvidence.length > 0
          ? `<div class="missing"><strong>Gaps / Missing Evidence:</strong> ${escapeHtml(
              ctrl.missingEvidence.join(' ')
            )}</div>`
          : '';

      const riskHtml = ctrl.hasActiveRiskAcceptance
        ? `<div class="risk-tag">Active Risk Acceptance: ${escapeHtml(
            ctrl.activeRiskAcceptanceIds.join(', ')
          )} (Technical compliance outcome is NOT overridden)</div>`
        : ctrl.hasExpiredRiskAcceptance
          ? `<div class="risk-tag expired">Expired Risk Acceptance: ${escapeHtml(
              ctrl.expiredRiskAcceptanceIds.join(', ')
            )}</div>`
          : '';

      return `
        <tr>
          <td><code>${escapeHtml(ctrl.controlId)}</code></td>
          <td>
            <div class="ctrl-title">${escapeHtml(ctrl.title)}</div>
            <div class="muted">${escapeHtml(ctrl.category)} · ${escapeHtml(ctrl.automationSupport)}</div>
          </td>
          <td><span class="badge ${outcomeBadgeClass(ctrl.outcome)}">${escapeHtml(
            outcomeLabel(ctrl.outcome)
          )}</span></td>
          <td>
            <div>${escapeHtml(ctrl.rationale)}</div>
            ${riskHtml}
            ${missingHtml}
            ${evidenceLines}
          </td>
        </tr>`;
    })
    .join('\n');

  const riskRowsHtml =
    safe.riskAcceptances.length > 0
      ? safe.riskAcceptances
          .map(
            (r) => `
          <tr>
            <td><code>${escapeHtml(r.id)}</code></td>
            <td><code>${escapeHtml(r.controlId)}</code></td>
            <td>${escapeHtml(r.exceptionType)}</td>
            <td><span class="badge ${
              r.status === 'approved'
                ? 'badge-warn'
                : r.status === 'expired'
                  ? 'badge-fail'
                  : 'badge-neutral'
            }">${escapeHtml(r.status)}</span></td>
            <td>${escapeHtml(r.riskOwner)}</td>
            <td>${escapeHtml(r.requesterUsername)} → ${escapeHtml(r.approverUsername ?? 'Pending')}</td>
            <td>${escapeHtml(r.expiresAt)}</td>
            <td>${escapeHtml(r.businessJustification)}</td>
          </tr>`
          )
          .join('\n')
      : '<tr><td colspan="8" class="muted">No risk acceptances or exceptions recorded for this framework.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SoVaEye Compliance Report — ${escapeHtml(s.frameworkName)} (${escapeHtml(safe.id)})</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }
    .container { max-width: 1120px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 32px; }
    h1 { margin: 0 0 8px 0; font-size: 24px; color: #0f172a; }
    h2 { margin: 28px 0 12px 0; font-size: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; color: #1e293b; }
    .meta { font-size: 13px; color: #475569; margin-bottom: 16px; }
    .disclaimer { background: #fffbeb; border: 1px solid #f59e0b; border-left: 4px solid #d97706; padding: 12px 16px; border-radius: 4px; font-size: 13px; color: #78350f; margin: 16px 0; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }
    .kpi { border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; background: #f8fafc; }
    .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: #64748b; }
    .kpi-value { font-size: 22px; font-weight: 700; color: #0f172a; margin-top: 4px; }
    .kpi-sub { font-size: 11px; color: #475569; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 12px; }
    th, td { border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 600; color: #334155; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-weight: 600; font-size: 11px; white-space: nowrap; }
    .badge-pass { background: #dcfce7; color: #166534; }
    .badge-warn { background: #fef3c7; color: #92400e; }
    .badge-fail { background: #fee2e2; color: #991b1b; }
    .badge-muted { background: #e2e8f0; color: #475569; }
    .badge-neutral { background: #f1f5f9; color: #334155; }
    .ctrl-title { font-weight: 600; color: #0f172a; }
    .muted { color: #64748b; font-size: 11px; }
    .ev-list { margin: 6px 0 0 16px; padding: 0; }
    .ev-list li { margin-bottom: 4px; }
    .missing { margin-top: 6px; color: #92400e; font-size: 11px; }
    .risk-tag { margin-top: 6px; padding: 4px 8px; background: #fef3c7; border: 1px solid #fcd34d; border-radius: 4px; font-size: 11px; color: #78350f; }
    .risk-tag.expired { background: #fee2e2; border-color: #fca5a5; color: #991b1b; }
    .formula-box { background: #f8fafc; border: 1px solid #e2e8f0; padding: 12px; border-radius: 6px; font-size: 12px; }
  </style>
</head>
<body>
  <div class="container">
    <h1>SoVaEye Evidence-Backed Compliance Report</h1>
    <div class="meta">
      <strong>Framework:</strong> ${escapeHtml(s.frameworkName)} (v${escapeHtml(safe.frameworkVersion)}) ·
      <strong>Evaluation ID:</strong> <code>${escapeHtml(safe.id)}</code> ·
      <strong>Evaluated At:</strong> ${escapeHtml(safe.evaluatedAt)} ·
      <strong>Evaluated By:</strong> ${escapeHtml(safe.evaluatedBy)} ·
      <strong>Scope:</strong> ${escapeHtml(safe.scopeLabel)} ·
      <strong>Freshness Window:</strong> ${safe.evidenceFreshnessMaxDays} days
    </div>

    <div class="disclaimer">
      <strong>Non-Certification Notice:</strong> ${escapeHtml(s.nonCertificationDisclaimer)}
      ${framework ? `<br/><strong>Framework Licensing Notice:</strong> ${escapeHtml(framework.licensingNotice)}` : ''}
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Strict Compliance</div>
        <div class="kpi-value">${s.strictCompliancePercent}%</div>
        <div class="kpi-sub">${s.countsByOutcome.compliant} of ${s.applicableControls} applicable controls</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Evidence Coverage</div>
        <div class="kpi-value">${s.evidenceCoveragePercent}%</div>
        <div class="kpi-sub">${s.assessedControls} assessed · ${s.unassessedControls} unassessed/insufficient</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Non-Compliant Controls</div>
        <div class="kpi-value">${s.countsByOutcome.non_compliant}</div>
        <div class="kpi-sub">${s.countsByOutcome.partially_compliant} partially compliant</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Active Risk Acceptances</div>
        <div class="kpi-value">${ed.controlsWithActiveRiskAcceptance}</div>
        <div class="kpi-sub">${ed.controlsWithExpiredRiskAcceptance} expired exception(s)</div>
      </div>
    </div>

    <h2>1. Methodology &amp; Evidence Reliability Distinction</h2>
    <div class="formula-box">
      <div><strong>Strict Compliance Formula:</strong> <code>${escapeHtml(s.strictComplianceFormula)}</code></div>
      <div><strong>Evidence Coverage Formula:</strong> <code>${escapeHtml(s.evidenceCoverageFormula)}</code></div>
      <div style="margin-top:6px;">${escapeHtml(s.methodologyNote)}</div>
    </div>
    <table>
      <thead>
        <tr>
          <th>Evidence Category</th>
          <th>Count</th>
          <th>Governance Interpretation</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td>Verified Technical Evidence (Direct Automated)</td>
          <td>${ed.verifiedTechnicalItems}</td>
          <td>Observed directly from completed non-simulated SoVaEye assessments or live operational telemetry.</td>
        </tr>
        <tr>
          <td>Manual Assessment Attestations</td>
          <td>${ed.manualAssessmentItems}</td>
          <td>Human-reviewed governance attestations with reviewer identity and timestamp.</td>
        </tr>
        <tr>
          <td>Inferred / Partial Mappings</td>
          <td>${ed.inferredPartialItems}</td>
          <td>Supporting technical indicators that cannot independently prove full compliance.</td>
        </tr>
        <tr>
          <td>Simulated Non-Authoritative Evidence</td>
          <td>${ed.simulatedNonAuthoritativeItems}</td>
          <td>Synthetic simulation telemetry; strictly excluded from achieving compliant status.</td>
        </tr>
        <tr>
          <td>Controls with Missing or Stale Evidence</td>
          <td>${ed.controlsWithMissingEvidence} missing / ${ed.controlsWithStaleEvidence} stale</td>
          <td>Controls requiring additional collection or re-assessment within ${safe.evidenceFreshnessMaxDays} days.</td>
        </tr>
        <tr>
          <td>Manual-Only (Non-Automatable) Controls</td>
          <td>${ed.unsupportedManualOnlyControls}</td>
          <td>Controls that cannot be verified by automated scanners and require human attestation.</td>
        </tr>
      </tbody>
    </table>

    <h2>2. Risk Acceptances, Compensating Controls &amp; Expired Exceptions</h2>
    <table>
      <thead>
        <tr>
          <th>Exception ID</th>
          <th>Control</th>
          <th>Type</th>
          <th>Status</th>
          <th>Risk Owner</th>
          <th>Requester → Approver</th>
          <th>Expires At</th>
          <th>Justification</th>
        </tr>
      </thead>
      <tbody>
        ${riskRowsHtml}
      </tbody>
    </table>

    <h2>3. Control-by-Control Evaluation Traceability</h2>
    <table>
      <thead>
        <tr>
          <th style="width:90px;">Control ID</th>
          <th style="width:210px;">Control &amp; Automation Support</th>
          <th style="width:130px;">Outcome</th>
          <th>Rationale, Gaps &amp; Traceable Evidence</th>
        </tr>
      </thead>
      <tbody>
        ${controlsRowsHtml}
      </tbody>
    </table>
  </div>
</body>
</html>`;
}

export async function renderComplianceReportPdfBuffer(
  snapshot: ComplianceEvaluationSnapshot
): Promise<Buffer> {
  const safe = sanitizeSnapshot(snapshot);
  const framework = getFrameworkById(safe.frameworkId);
  const s = safe.summary;
  const ed = s.evidenceDistinction;

  return new Promise<Buffer>((resolve, reject) => {
    const doc = new PDFDocument({
      size: 'A4',
      margin: 44,
      info: {
        Title: `SoVaEye Compliance Report - ${s.frameworkName}`,
        Author: 'SoVaEye Enterprise Governance Engine',
        Subject: `Evidence-backed compliance evaluation ${safe.id}`,
      },
    });

    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    // Header
    doc.fontSize(18).fillColor('#0f172a').text('SoVaEye Evidence-Backed Compliance Report');
    doc.moveDown(0.3);
    doc
      .fontSize(10)
      .fillColor('#334155')
      .text(`Framework: ${s.frameworkName} (v${safe.frameworkVersion})`)
      .text(`Evaluation ID: ${safe.id}   |   Evaluated At: ${safe.evaluatedAt}`)
      .text(`Evaluated By: ${safe.evaluatedBy}   |   Scope: ${safe.scopeLabel}`)
      .text(
        `Evidence Freshness Window: ${safe.evidenceFreshnessMaxDays} days   |   Simulation Included: ${safe.includeSimulated ? 'Yes (non-authoritative only)' : 'No'}`
      );

    doc.moveDown(0.6);
    doc
      .fontSize(9)
      .fillColor('#92400e')
      .text(`NON-CERTIFICATION DISCLAIMER: ${s.nonCertificationDisclaimer}`);
    if (framework) {
      doc.moveDown(0.25);
      doc.fillColor('#475569').text(`FRAMEWORK LICENSING: ${framework.licensingNotice}`);
    }

    // Executive Summary
    doc.moveDown(0.8);
    doc.fontSize(13).fillColor('#0f172a').text('1. Executive Summary & Scoring Methodology');
    doc.moveDown(0.3);
    doc
      .fontSize(10)
      .fillColor('#1e293b')
      .text(
        `Strict Compliance: ${s.strictCompliancePercent}% (${s.countsByOutcome.compliant}/${s.applicableControls} applicable controls)`
      )
      .text(
        `Evidence Coverage: ${s.evidenceCoveragePercent}% (${s.assessedControls} assessed, ${s.unassessedControls} unassessed/insufficient)`
      )
      .text(
        `Outcome Counts — Compliant: ${s.countsByOutcome.compliant} | Partially Compliant: ${s.countsByOutcome.partially_compliant} | Non-Compliant: ${s.countsByOutcome.non_compliant} | Insufficient Evidence: ${s.countsByOutcome.insufficient_evidence} | Not Assessed: ${s.countsByOutcome.not_assessed} | Not Applicable: ${s.countsByOutcome.not_applicable}`
      );
    doc.moveDown(0.3);
    doc
      .fontSize(8.5)
      .fillColor('#475569')
      .text(`Strict Formula: ${s.strictComplianceFormula}`)
      .text(`Coverage Formula: ${s.evidenceCoverageFormula}`)
      .text(`Methodology: ${s.methodologyNote}`);

    // Evidence Distinction
    doc.moveDown(0.8);
    doc.fontSize(13).fillColor('#0f172a').text('2. Evidence Reliability Distinction');
    doc.moveDown(0.3);
    doc
      .fontSize(9.5)
      .fillColor('#1e293b')
      .text(`- Verified Technical Evidence Items (Direct): ${ed.verifiedTechnicalItems}`)
      .text(`- Manual Governance Attestations: ${ed.manualAssessmentItems}`)
      .text(`- Inferred / Partial Mappings: ${ed.inferredPartialItems}`)
      .text(`- Simulated Non-Authoritative Items: ${ed.simulatedNonAuthoritativeItems}`)
      .text(
        `- Controls with Missing Evidence: ${ed.controlsWithMissingEvidence}   |   Stale Evidence: ${ed.controlsWithStaleEvidence}`
      )
      .text(`- Manual-Only (Non-Automatable) Controls: ${ed.unsupportedManualOnlyControls}`)
      .text(
        `- Controls with Active Risk Acceptance: ${ed.controlsWithActiveRiskAcceptance}   |   Expired Exceptions: ${ed.controlsWithExpiredRiskAcceptance}`
      );

    // Risk Acceptances
    doc.moveDown(0.8);
    doc.fontSize(13).fillColor('#0f172a').text('3. Risk Acceptances & Exceptions');
    doc.moveDown(0.3);
    if (safe.riskAcceptances.length === 0) {
      doc
        .fontSize(9.5)
        .fillColor('#475569')
        .text('No risk acceptances or exceptions recorded for this framework.');
    } else {
      for (const ra of safe.riskAcceptances) {
        if (doc.y > 720) doc.addPage();
        doc
          .fontSize(9.5)
          .fillColor('#0f172a')
          .text(
            `${ra.controlId} [${ra.exceptionType}] — Status: ${ra.status.toUpperCase()} (ID: ${ra.id})`
          );
        doc
          .fontSize(8.5)
          .fillColor('#475569')
          .text(
            `Owner: ${ra.riskOwner} | Requester: ${ra.requesterUsername} | Approver: ${ra.approverUsername ?? 'Pending'} | Expires: ${ra.expiresAt}`
          )
          .text(`Justification: ${ra.businessJustification.slice(0, 280)}`);
        doc.moveDown(0.3);
      }
    }

    // Control-by-Control Breakdown
    doc.moveDown(0.6);
    doc.fontSize(13).fillColor('#0f172a').text('4. Control-by-Control Evaluation Details');
    doc.moveDown(0.3);

    for (const ctrl of safe.controls) {
      if (doc.y > 700) doc.addPage();
      doc
        .fontSize(10)
        .fillColor('#0f172a')
        .text(`${ctrl.controlId} — ${ctrl.title} [${outcomeLabel(ctrl.outcome)}]`);
      doc
        .fontSize(8.5)
        .fillColor('#475569')
        .text(
          `Category: ${ctrl.category} | Automation: ${ctrl.automationSupport} | Evidence: ${ctrl.evidenceItems.length} (Pass: ${ctrl.passedEvidenceCount}, Fail: ${ctrl.failedEvidenceCount}, Stale: ${ctrl.staleEvidenceCount})`
        )
        .text(`Rationale: ${ctrl.rationale}`);
      if (ctrl.hasActiveRiskAcceptance) {
        doc
          .fillColor('#92400e')
          .text(
            `Active Risk Acceptance: ${ctrl.activeRiskAcceptanceIds.join(', ')} (Compliance outcome preserved)`
          );
      }
      if (ctrl.missingEvidence.length > 0) {
        doc
          .fillColor('#7c2d12')
          .text(`Gaps: ${ctrl.missingEvidence.slice(0, 3).join(' ')}`);
      }
      doc.moveDown(0.35);
    }

    doc.end();
  });
}

export async function writeComplianceReportPdf(
  snapshot: ComplianceEvaluationSnapshot,
  res: Response,
  filename: string
): Promise<void> {
  const buffer = await renderComplianceReportPdfBuffer(snapshot);
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.setHeader('Content-Length', String(buffer.length));
  res.status(200).send(buffer);
}
