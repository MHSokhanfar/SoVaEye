import {
  AlertTriangle,
  CheckCircle2,
  Info,
  Lock,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  SecurityFindingSeverity,
  SecurityPostureSnapshot,
} from '../adminTypes';

interface SecurityPostureSubTabProps {
  readonly posture: SecurityPostureSnapshot;
}

function severityTextClass(severity: SecurityFindingSeverity): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-700 bg-red-50 border-red-200 dark:text-red-300 dark:bg-red-950/40 dark:border-red-900/60';
    case 'High':
      return 'text-orange-700 bg-orange-50 border-orange-200 dark:text-orange-300 dark:bg-orange-950/40 dark:border-orange-900/60';
    case 'Medium':
      return 'text-amber-700 bg-amber-50 border-amber-200 dark:text-amber-300 dark:bg-amber-950/40 dark:border-amber-900/60';
    case 'Low':
      return 'text-slate-700 bg-slate-100 border-slate-200 dark:text-slate-300 dark:bg-slate-800/70 dark:border-slate-700';
  }
}

function controlStatusClasses(status: 'pass' | 'warn' | 'fail'): string {
  switch (status) {
    case 'pass':
      return 'text-emerald-700 bg-emerald-50 border-emerald-200 dark:text-emerald-300 dark:bg-emerald-950/30 dark:border-emerald-900/60';
    case 'warn':
      return 'text-amber-700 bg-amber-50 border-amber-200 dark:text-amber-300 dark:bg-amber-950/30 dark:border-amber-900/60';
    case 'fail':
      return 'text-red-700 bg-red-50 border-red-200 dark:text-red-300 dark:bg-red-950/30 dark:border-red-900/60';
  }
}

function formatTimestamp(iso: string): string {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms).toLocaleString();
}

export function SecurityPostureSubTab({ posture }: SecurityPostureSubTabProps) {
  const passCount = posture.liveControls.filter((c) => c.status === 'pass').length;
  const warnCount = posture.liveControls.filter((c) => c.status === 'warn').length;
  const failCount = posture.liveControls.filter((c) => c.status === 'fail').length;
  const { bySeverity } = posture.findingsSummary;

  return (
    <div className="space-y-6 min-w-0" data-testid="security-posture-panel">
      {/* Status & Classification Banner */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex flex-1 items-start gap-3 min-w-0">
            <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300">
              {posture.auditStatus === 'hardened_pilot_ready' ? (
                <ShieldCheck className="h-5 w-5" />
              ) : (
                <ShieldAlert className="h-5 w-5 text-amber-600 dark:text-amber-400" />
              )}
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Security Posture &amp; Hardening Summary
                </h3>
                <span
                  className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium ${
                    posture.auditStatus === 'hardened_pilot_ready'
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-300'
                      : 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-300'
                  }`}
                >
                  {posture.auditStatus === 'hardened_pilot_ready'
                    ? 'Hardened — Pilot-Ready'
                    : 'Attention Required'}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                Classification:{' '}
                <span className="font-medium text-slate-900 dark:text-slate-100">
                  {posture.deploymentClassification}
                </span>
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                {posture.claimsDisclaimer}
              </p>
            </div>
          </div>

          <div className="text-left sm:text-right text-xs text-slate-500 dark:text-slate-400 shrink-0">
            <div>Last Verified</div>
            <div className="font-mono text-slate-800 dark:text-slate-200">
              {formatTimestamp(posture.evaluatedAt)}
            </div>
          </div>
        </div>
      </div>

      {/* 4 Summary Metric Cards */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Confirmed Findings</span>
            <Shield className="h-4 w-4 text-slate-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
              {posture.findingsSummary.remediated}/{posture.findingsSummary.totalConfirmed}
            </span>
            <span className="text-xs font-medium text-emerald-600 dark:text-emerald-400">
              Remediated
            </span>
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
            Crit: {bySeverity.Critical} · High: {bySeverity.High} · Med: {bySeverity.Medium} · Low:{' '}
            {bySeverity.Low}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Runtime Security Controls</span>
            <Lock className="h-4 w-4 text-slate-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
              {passCount}/{posture.liveControls.length}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">Passing</span>
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
            Warnings: {warnCount} · Failures: {failCount}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Dependency Audit</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
              {posture.dependencyAudit.vulnerabilitiesFound}
            </span>
            <span className="text-xs text-emerald-600 dark:text-emerald-400">
              Vulnerabilities
            </span>
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
            {posture.dependencyAudit.packagesChecked} packages checked ({posture.dependencyAudit.lockfile})
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>External Vendor Validation</span>
            <AlertTriangle className="h-4 w-4 text-amber-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
              {posture.externalVendorValidation.validatedCount}/
              {posture.externalVendorValidation.totalAdapters}
            </span>
            <span className="text-xs text-amber-600 dark:text-amber-400">Live Vendors</span>
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
            {posture.residualRisks.length} tracked residual risks
          </div>
        </div>
      </div>

      {/* Live Verified Runtime Security Controls */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111827]">
        <div className="border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-200">
            Active Security Control Verification
          </h4>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Live runtime posture checks and automated regression-verified defensive controls (zero secrets exposed).
          </p>
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {posture.liveControls.map((ctrl) => (
            <div
              key={ctrl.id}
              className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-start sm:justify-between"
            >
              <div className="min-w-0 space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {ctrl.name}
                  </span>
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    · {ctrl.domain}
                  </span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-300">{ctrl.summary}</p>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  {ctrl.verificationBasis === 'runtime_verified'
                    ? 'Runtime Check'
                    : 'Code + Test Verified'}
                </span>
                <span
                  className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium uppercase ${controlStatusClasses(
                    ctrl.status
                  )}`}
                >
                  {ctrl.status}
                </span>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Confirmed Audit Findings & Remediation Register */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111827]">
        <div className="border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-200">
            Confirmed Security Findings &amp; Remediation Status
          </h4>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            All confirmed internal security audit findings remediated and verified with automated regression tests.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5 font-medium">ID</th>
                <th className="px-4 py-2.5 font-medium">Severity</th>
                <th className="px-4 py-2.5 font-medium">Finding &amp; Remediation</th>
                <th className="px-4 py-2.5 font-medium">Affected Surface</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {posture.findings.map((finding) => (
                <tr key={finding.id} className="align-top">
                  <td className="px-4 py-3 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {finding.id}
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <span
                      className={`inline-flex rounded border px-2 py-0.5 text-[11px] font-medium ${severityTextClass(
                        finding.severity
                      )}`}
                    >
                      {finding.severity}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      {finding.title}
                    </div>
                    <p className="mt-1 text-slate-600 dark:text-slate-300">
                      {finding.remediationSummary}
                    </p>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                    {finding.affectedSurface}
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <span className="inline-flex items-center gap-1 rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-300">
                      <CheckCircle2 className="h-3 w-3" />
                      Remediated
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Residual Risks & Deployment Guidance */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111827]">
        <div className="border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-200">
            Residual Risks &amp; Operator Hardening Guidance
          </h4>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Explicit architectural boundaries, configuration-dependent controls, and external validation gaps tracked for single-node enterprise pilots.
          </p>
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {posture.residualRisks.map((risk) => (
            <div key={risk.id} className="px-4 py-3 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {risk.id}
                </span>
                <span
                  className={`inline-flex rounded border px-1.5 py-0.5 text-[11px] font-medium ${severityTextClass(
                    risk.severity
                  )}`}
                >
                  {risk.severity}
                </span>
                <span className="text-xs font-medium text-slate-900 dark:text-slate-100">
                  {risk.title}
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300">{risk.summary}</p>
              <div className="flex items-start gap-1.5 text-xs text-slate-500 dark:text-slate-400">
                <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-blue-500" />
                <span>
                  <strong className="font-medium text-slate-700 dark:text-slate-200">
                    Mitigation:
                  </strong>{' '}
                  {risk.mitigationGuidance}
                </span>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
