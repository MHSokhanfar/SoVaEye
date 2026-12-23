import { redactSecretsDeep } from './modules/specSafety.ts';

export function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function sanitizeReportForExport<T>(report: T): T {
  return redactSecretsDeep(report, 20);
}

export function renderReportHtml(rawReport: any): string {
  const report = sanitizeReportForExport(rawReport);
  const sev = report?.scan_statistics?.severity_counts || {};
  const stats = report?.scan_statistics || {};
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const executed = Array.isArray(stats.scanners_executed) ? stats.scanners_executed : [];
  const insufficient = Array.isArray(stats.scanners_insufficient_evidence)
    ? stats.scanners_insufficient_evidence
    : [];
  const failed = Array.isArray(stats.scanners_failed) ? stats.scanners_failed : [];
  const skipped = Array.isArray(stats.scanners_skipped) ? stats.scanners_skipped : [];
  const isSimulated =
    report?.evidence_origin === 'simulation' ||
    Boolean(report?.simulation_warning) ||
    Boolean(report?.simulation_metadata);
  const simulationBannerText =
    typeof report?.simulation_warning === 'string' && report.simulation_warning.trim()
      ? report.simulation_warning.trim()
      : 'SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE';
  const simMeta = report?.simulation_metadata || null;

  const findingsHtml = findings
    .map((f: any) => {
      const refs = Array.isArray(f.evidence_references) ? f.evidence_references : [];
      const excerpt =
        typeof f.redacted_evidence_excerpt === 'string' && f.redacted_evidence_excerpt.trim()
          ? f.redacted_evidence_excerpt.trim()
          : '';
      const originLabel =
        f.evidence_origin || (isSimulated ? 'simulation' : undefined);
      return `
      <article class="finding">
        <div class="fhead">
          <h3>${escapeHtml(f.id)} — ${escapeHtml(f.title)}</h3>
          <span>${escapeHtml(f.severity)} · ${escapeHtml(f.status)} · State: ${escapeHtml(f.result_status || 'N/A')} · Confidence: ${escapeHtml(f.confidence)} · CVSS: ${escapeHtml(f.cvss_score ?? 'N/A')}${originLabel ? ` · Origin: ${escapeHtml(originLabel)}` : ''}</span>
        </div>
        <p><strong>Category:</strong> ${escapeHtml(f.category)} | <strong>Endpoint:</strong> <code>${escapeHtml(f.affected_url)}</code></p>
        <p>${escapeHtml(f.summary)}</p>
        <p><strong>Business Impact:</strong> ${escapeHtml(f.business_impact)}</p>
        <p><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</p>
        ${
          refs.length > 0
            ? `<p><strong>Evidence References:</strong> ${refs.map((r: string) => `<code>${escapeHtml(r)}</code>`).join(', ')}</p>`
            : ''
        }
        ${
          excerpt
            ? `<p><strong>Redacted Evidence Excerpt:</strong> <code>${escapeHtml(excerpt)}</code></p>`
            : ''
        }
        ${f.limitations ? `<p><strong>Scope / Limitations:</strong> ${escapeHtml(f.limitations)}</p>` : ''}
        <pre>${escapeHtml(JSON.stringify(f.evidence || {}, null, 2))}</pre>
      </article>`;
    })
    .join('\n');

  const simulationOverviewBanner = isSimulated
    ? `<div class="sim-banner" role="alert">
      <strong>${escapeHtml(simulationBannerText)}</strong>
      <p>Evidence Origin: <code>simulation</code>${
        simMeta
          ? ` | Environment: <code>${escapeHtml(simMeta.environment_id ?? simMeta.environmentId)}</code> | Scenario: <code>${escapeHtml(simMeta.scenario_id ?? simMeta.scenarioId)}</code> | Seed: <code>${escapeHtml(simMeta.seed)}</code> | Real Vendor Verified: <code>0/11</code>`
          : ' | Real Vendor Verified: <code>0/11</code>'
      }. This report was generated in an offline synthetic simulation environment and does not represent real customer or vendor appliance verification.</p>
    </div>`
    : '';

  const simulationSectionNote = isSimulated
    ? `<p class="sim-inline"><strong>${escapeHtml(simulationBannerText)}</strong> — All records in this section carry <code>evidence_origin: simulation</code>.</p>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${isSimulated ? '[SIMULATION] ' : ''}SoVaEye Security Assessment Report — ${escapeHtml(report?.assessment_scope?.target_url)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.55; }
    main { max-width: 1020px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 32px; }
    .sim-banner { border: 2px solid #d97706; background: #fffbeb; color: #78350f; border-radius: 8px; padding: 14px 16px; margin-bottom: 20px; }
    .sim-banner strong { display: block; font-size: 0.98rem; letter-spacing: 0.02em; }
    .sim-banner p { margin: 6px 0 0; font-size: 0.88rem; }
    .sim-inline { border-left: 4px solid #d97706; background: #fffbeb; color: #78350f; padding: 8px 12px; font-size: 0.88rem; border-radius: 4px; }
    .grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin: 16px 0; }
    .stat { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; }
    .stat strong { display: block; font-size: 1.4rem; }
    .meta { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 16px; margin: 16px 0; background: #f8fafc; font-size: 0.9rem; }
    .finding { border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin: 14px 0; }
    .fhead { display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; align-items: baseline; }
    .fhead h3 { margin: 0; font-size: 1.05rem; }
    pre { background: #0f172a; color: #f8fafc; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 0.85rem; }
    code { background: #f1f5f9; padding: 2px 5px; border-radius: 4px; }
  </style>
</head>
<body>
  <main>
    ${simulationOverviewBanner}
    <h1>SoVaEye v${escapeHtml(report?.project?.version || '1.0.1')} — ${isSimulated ? 'Simulated' : 'Authorized'} Security Assessment Report</h1>
    <p><strong>Target:</strong> <code>${escapeHtml(report?.assessment_scope?.target_url)}</code> | <strong>Profile:</strong> ${escapeHtml(report?.assessment_scope?.scan_profile)}${isSimulated ? ' | <strong>Evidence Origin:</strong> <code>simulation</code>' : ''}</p>
    <h2>Executive Summary</h2>
    ${simulationSectionNote}
    <p>${escapeHtml(report?.executive_summary)}</p>
    <div class="grid">
      <div class="stat"><span>Critical</span><strong>${escapeHtml(sev.Critical ?? 0)}</strong></div>
      <div class="stat"><span>High</span><strong>${escapeHtml(sev.High ?? 0)}</strong></div>
      <div class="stat"><span>Medium</span><strong>${escapeHtml(sev.Medium ?? 0)}</strong></div>
      <div class="stat"><span>Low</span><strong>${escapeHtml(sev.Low ?? 0)}</strong></div>
      <div class="stat"><span>Informational</span><strong>${escapeHtml(sev.Informational ?? 0)}</strong></div>
    </div>
    <section class="meta">
      <strong>Scanner Execution Breakdown:</strong>
      Executed: ${escapeHtml(executed.length)} (${escapeHtml(executed.join(', ') || 'none')}) |
      Insufficient Evidence: ${escapeHtml(insufficient.length)} |
      Failed: ${escapeHtml(failed.length)} |
      Skipped: ${escapeHtml(skipped.length)}
    </section>
    <h2>Security Findings (${findings.length})</h2>
    ${simulationSectionNote}
    ${findingsHtml || '<p>No findings recorded.</p>'}
    <h2>Assessment Limitations</h2>
    <ul>${(report?.assessment_limitations || []).map((l: string) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>
  </main>
</body>
</html>`;
}

export const SUPPORTED_REPORT_EXPORT_FORMATS = [
  'json',
  'html',
  'pdf',
  'sarif',
  'csv',
  'md',
] as const;

export type ReportExportFormat = (typeof SUPPORTED_REPORT_EXPORT_FORMATS)[number];

/**
 * RFC 4180 + OWASP CSV Formula Injection hardened cell serializer.
 * Neutralizes leading =, +, -, @, tab, or carriage-return triggers (even after whitespace)
 * so exported findings cannot execute formulas when opened in spreadsheet software.
 */
export function escapeCsvFormulaCell(value: unknown): string {
  const raw = String(value ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const trimmedStart = raw.replace(/^[ \t]+/, '');
  const needsFormulaGuard =
    /^[=+\-@\t\r]/.test(raw) || (trimmedStart.length > 0 && /^[=+\-@]/.test(trimmedStart));
  const safe = needsFormulaGuard ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

function mapSeverityToSarifLevel(severity: unknown): 'error' | 'warning' | 'note' {
  const normalized = String(severity || '').toLowerCase();
  if (normalized === 'critical' || normalized === 'high') return 'error';
  if (normalized === 'medium') return 'warning';
  return 'note';
}

function mapSeverityToSecuritySeverity(severity: unknown, cvssScore: unknown): string {
  if (typeof cvssScore === 'number' && Number.isFinite(cvssScore) && cvssScore >= 0 && cvssScore <= 10) {
    return cvssScore.toFixed(1);
  }
  const normalized = String(severity || '').toLowerCase();
  if (normalized === 'critical') return '9.5';
  if (normalized === 'high') return '7.5';
  if (normalized === 'medium') return '5.0';
  if (normalized === 'low') return '3.0';
  return '1.0';
}

function extractCweTags(finding: any): string[] {
  const tags = new Set<string>(['security']);
  if (finding?.category) {
    tags.add(String(finding.category));
  }
  const refs: string[] = Array.isArray(finding?.references) ? finding.references.map(String) : [];
  const textPool = [
    String(finding?.id || ''),
    String(finding?.title || ''),
    String(finding?.summary || ''),
    ...refs,
  ].join(' ');
  const cweMatches = textPool.match(/CWE-\d+/gi) || [];
  for (const m of cweMatches) {
    tags.add(m.toUpperCase());
  }
  return Array.from(tags);
}

/**
 * Generates an OASIS SARIF 2.1.0 compliant security findings document suitable
 * for GitHub Code Scanning, SIEM ingestion, and CI/CD quality gates.
 * Strictly preserves simulation provenance so simulated runs are never mistaken for live targets.
 */
export function buildSarif210Report(
  rawReport: any,
  options: { version?: string } = {}
): Record<string, unknown> {
  const report = sanitizeReportForExport(rawReport);
  const findings: any[] = Array.isArray(report?.findings) ? report.findings : [];
  const version = String(options.version || report?.project?.version || '1.0.1');
  const targetUrl = String(report?.assessment_scope?.target_url || 'unknown-target');
  const isSimulated =
    report?.evidence_origin === 'simulation' ||
    Boolean(report?.simulation_warning) ||
    Boolean(report?.simulation_metadata);
  const evidenceOrigin = String(report?.evidence_origin || (isSimulated ? 'simulation' : 'live_target'));

  const rulesMap = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];

  for (const f of findings) {
    const ruleId = String(f?.id || 'SOVAEYE-FINDING').trim() || 'SOVAEYE-FINDING';
    const tags = extractCweTags(f);
    if (isSimulated) {
      tags.push('evidence-origin:simulation');
    }

    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: String(f?.scanner_name || f?.category || ruleId).replace(/[^A-Za-z0-9_.-]/g, '_'),
        shortDescription: {
          text: String(f?.title || ruleId),
        },
        fullDescription: {
          text: String(f?.summary || f?.title || 'Security posture finding detected by SoVaEye.'),
        },
        help: {
          text: String(f?.remediation || 'Review technical evidence and apply least-privilege hardening.'),
          markdown: [
            `### ${String(f?.title || ruleId)}`,
            '',
            String(f?.summary || ''),
            '',
            '**Business Impact**',
            String(f?.business_impact || 'Not specified.'),
            '',
            '**Remediation Guidance**',
            String(f?.remediation || 'Not specified.'),
          ].join('\n'),
        },
        defaultConfiguration: {
          level: mapSeverityToSarifLevel(f?.severity),
        },
        properties: {
          tags,
          precision: String(f?.confidence || 'medium').toLowerCase(),
          'security-severity': mapSeverityToSecuritySeverity(f?.severity, f?.cvss_score),
        },
      });
    }

    const artifactUri = String(f?.affected_url || targetUrl);
    results.push({
      ruleId,
      level: mapSeverityToSarifLevel(f?.severity),
      message: {
        text: `${String(f?.title || ruleId)}: ${String(f?.summary || '')}`.trim(),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: artifactUri,
            },
          },
          logicalLocations: [
            {
              fullyQualifiedName: `${String(f?.scanner_name || 'sovaeye')}::${artifactUri}`,
              kind: 'endpoint',
            },
          ],
        },
      ],
      partialFingerprints: {
        sovaeyeFindingKey: `${ruleId}::${artifactUri}`,
      },
      properties: {
        severity: String(f?.severity || 'Informational'),
        status: String(f?.status || 'Observed'),
        resultStatus: String(f?.result_status || 'fail'),
        confidence: String(f?.confidence || 'Medium'),
        cvssScore: f?.cvss_score ?? null,
        category: String(f?.category || 'General'),
        scannerName: String(f?.scanner_name || 'SoVaEye'),
        evidenceOrigin: String(f?.evidence_origin || evidenceOrigin),
        ...(isSimulated
          ? {
              simulationWarning:
                report?.simulation_warning || 'SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE',
            }
          : {}),
      },
    });
  }

  return {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'SoVaEye',
            fullName: 'SoVaEye Enterprise Defensive Security Assessment Platform',
            version,
            semanticVersion: version,
            organization: 'Mohammad Hossein Sokhanfar',
            informationUri: 'https://github.com/mhusokhanfar/SoVaEye',
            rules: Array.from(rulesMap.values()),
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: String(report?.scan_statistics?.completed_at || new Date().toISOString()),
            properties: {
              targetUrl,
              scanProfile: String(report?.assessment_scope?.scan_profile || 'standard'),
              evidenceOrigin,
              ...(isSimulated
                ? {
                    simulationWarning:
                      report?.simulation_warning ||
                      'SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE',
                    realVendorVerified: '0/11',
                  }
                : {}),
            },
          },
        ],
        results,
      },
    ],
  };
}

/**
 * Generates an OWASP formula-injection hardened RFC 4180 CSV export of report findings.
 */
export function buildFindingsCsvReport(rawReport: any): string {
  const report = sanitizeReportForExport(rawReport);
  const findings: any[] = Array.isArray(report?.findings) ? report.findings : [];
  const defaultOrigin = String(
    report?.evidence_origin ||
      (report?.simulation_warning || report?.simulation_metadata ? 'simulation' : 'live_target')
  );
  const defaultTarget = String(report?.assessment_scope?.target_url || '');

  const header = [
    'finding_id',
    'severity',
    'status',
    'result_status',
    'confidence',
    'cvss_score',
    'category',
    'title',
    'scanner_name',
    'affected_url',
    'evidence_origin',
    'references',
    'summary',
    'remediation',
  ].join(',');

  const rows = findings.map((f) =>
    [
      escapeCsvFormulaCell(f?.id ?? ''),
      escapeCsvFormulaCell(f?.severity ?? ''),
      escapeCsvFormulaCell(f?.status ?? ''),
      escapeCsvFormulaCell(f?.result_status ?? ''),
      escapeCsvFormulaCell(f?.confidence ?? ''),
      escapeCsvFormulaCell(f?.cvss_score ?? ''),
      escapeCsvFormulaCell(f?.category ?? ''),
      escapeCsvFormulaCell(f?.title ?? ''),
      escapeCsvFormulaCell(f?.scanner_name ?? ''),
      escapeCsvFormulaCell(f?.affected_url ?? defaultTarget),
      escapeCsvFormulaCell(f?.evidence_origin ?? defaultOrigin),
      escapeCsvFormulaCell(Array.isArray(f?.references) ? f.references.join('; ') : ''),
      escapeCsvFormulaCell(f?.summary ?? ''),
      escapeCsvFormulaCell(f?.remediation ?? ''),
    ].join(',')
  );

  return [header, ...rows].join('\n');
}

/**
 * Generates a clean GitHub-Flavored Markdown report for issues, PRs, and operator handoffs.
 */
export function buildMarkdownExecutiveReport(rawReport: any): string {
  const report = sanitizeReportForExport(rawReport);
  const version = String(report?.project?.version || '1.0.1');
  const targetUrl = String(report?.assessment_scope?.target_url || 'unknown-target');
  const profile = String(report?.assessment_scope?.scan_profile || 'standard');
  const sev = report?.scan_statistics?.severity_counts || {};
  const findings: any[] = Array.isArray(report?.findings) ? report.findings : [];
  const isSimulated =
    report?.evidence_origin === 'simulation' ||
    Boolean(report?.simulation_warning) ||
    Boolean(report?.simulation_metadata);

  const lines: string[] = [];
  lines.push(`# SoVaEye v${version} — ${isSimulated ? 'Simulated' : 'Authorized'} Security Assessment Report`);
  lines.push('');
  if (isSimulated) {
    lines.push(
      `> **WARNING:** ${String(report?.simulation_warning || 'SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE')} (\`evidence_origin: simulation\`, Real Vendor Verified: \`0/11\`).`
    );
    lines.push('');
  }
  lines.push(`- **Target:** \`${targetUrl}\``);
  lines.push(`- **Profile:** \`${profile}\``);
  lines.push(`- **Evidence Origin:** \`${String(report?.evidence_origin || (isSimulated ? 'simulation' : 'live_target'))}\``);
  lines.push(`- **Total Findings:** ${findings.length}`);
  lines.push('');
  lines.push('## Executive Summary');
  lines.push('');
  lines.push(String(report?.executive_summary || 'No executive summary provided.'));
  lines.push('');
  lines.push('| Critical | High | Medium | Low | Informational |');
  lines.push('| :---: | :---: | :---: | :---: | :---: |');
  lines.push(
    `| ${Number(sev.Critical ?? 0)} | ${Number(sev.High ?? 0)} | ${Number(sev.Medium ?? 0)} | ${Number(sev.Low ?? 0)} | ${Number(sev.Informational ?? 0)} |`
  );
  lines.push('');
  lines.push(`## Findings (${findings.length})`);
  lines.push('');
  if (findings.length === 0) {
    lines.push('_No security findings recorded in this assessment._');
  } else {
    for (const f of findings) {
      lines.push(`### ${String(f?.id || 'FINDING')} — ${String(f?.title || 'Untitled Finding')}`);
      lines.push('');
      lines.push(
        `- **Severity:** ${String(f?.severity || 'Informational')} | **Status:** ${String(f?.status || 'Observed')} | **Confidence:** ${String(f?.confidence || 'Medium')} | **CVSS:** ${f?.cvss_score ?? 'N/A'}`
      );
      lines.push(
        `- **Category:** ${String(f?.category || 'General')} | **Scanner:** \`${String(f?.scanner_name || 'SoVaEye')}\` | **Endpoint:** \`${String(f?.affected_url || targetUrl)}\``
      );
      lines.push('');
      lines.push(String(f?.summary || ''));
      lines.push('');
      if (f?.business_impact) {
        lines.push(`**Business Impact:** ${String(f.business_impact)}`);
        lines.push('');
      }
      if (f?.remediation) {
        lines.push(`**Remediation:** ${String(f.remediation)}`);
        lines.push('');
      }
    }
  }

  const limitations: string[] = Array.isArray(report?.assessment_limitations)
    ? report.assessment_limitations.map(String)
    : [];
  if (limitations.length > 0) {
    lines.push('## Assessment Limitations');
    lines.push('');
    for (const lim of limitations) {
      lines.push(`- ${lim}`);
    }
    lines.push('');
  }

  return `${lines.join('\n').trim()}\n`;
}
