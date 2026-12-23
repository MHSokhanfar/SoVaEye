import { useState } from 'react';
import {
  ArrowRight,
  CalendarClock,
  Play,
} from 'lucide-react';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  Input,
  Panel,
  PanelHeader,
  StatMetric,
  StatusIndicator,
} from '../../ui';
import type {
  HealthCheckCategory,
  SelfHealthOverviewSnapshot,
} from '../adminTypes';
import {
  formatDurationMs,
  formatTimestamp,
  HEALTH_CATEGORY_LABELS,
  healthStateLabel,
  healthStateTone,
  severityTone,
} from './healthUiHelpers';

interface HealthOverviewSubTabProps {
  readonly overview: SelfHealthOverviewSnapshot;
  readonly canRun: boolean;
  readonly canManageSchedule: boolean;
  readonly running: boolean;
  readonly onRunCategory: (category: HealthCheckCategory) => Promise<void>;
  readonly onSaveSchedule: (patch: {
    scheduleEnabled: boolean;
    intervalMinutes: number;
  }) => Promise<void>;
  readonly onInspectDiagnostics: (category?: HealthCheckCategory) => void;
  readonly onOpenRemediation: () => void;
}

export function HealthOverviewSubTab({
  overview,
  canRun,
  canManageSchedule,
  running,
  onRunCategory,
  onSaveSchedule,
  onInspectDiagnostics,
  onOpenRemediation,
}: HealthOverviewSubTabProps) {
  const [scheduleEnabled, setScheduleEnabled] = useState(overview.schedule.scheduleEnabled);
  const [intervalMinutes, setIntervalMinutes] = useState(
    String(overview.schedule.intervalMinutes)
  );
  const [savingSchedule, setSavingSchedule] = useState(false);
  const [scheduleFeedback, setScheduleFeedback] = useState<string | null>(null);
  const [scheduleError, setScheduleError] = useState<string | null>(null);

  const handleScheduleSubmit = async () => {
    setScheduleFeedback(null);
    setScheduleError(null);
    const parsed = Number(intervalMinutes);
    if (!Number.isFinite(parsed) || parsed < 5 || parsed > 1440) {
      setScheduleError('Interval must be between 5 and 1440 minutes.');
      return;
    }
    setSavingSchedule(true);
    try {
      await onSaveSchedule({
        scheduleEnabled,
        intervalMinutes: Math.floor(parsed),
      });
      setScheduleFeedback('Scheduled health check policy updated.');
    } catch (err) {
      setScheduleError(
        err instanceof Error ? err.message : 'Failed to save schedule configuration.'
      );
    } finally {
      setSavingSchedule(false);
    }
  };

  const dist = overview.componentDistribution;
  const disabledOrNa = dist.disabled + dist.not_applicable;
  const unknownOrTimedOut = dist.unknown + dist.timed_out;
  const toMetricTone = (
    t: ReturnType<typeof healthStateTone>
  ): 'neutral' | 'danger' | 'warning' | 'success' | 'accent' =>
    t === 'info' ? 'accent' : t;

  return (
    <div className="space-y-6 min-w-0 max-w-full" data-testid="system-health-overview">
      {/* Top KPI Strip: Health vs. Readiness Synthesis */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatMetric
          label="Overall Self-Health"
          value={healthStateLabel(overview.overallHealthState)}
          tone={toMetricTone(healthStateTone(overview.overallHealthState))}
          subtext={
            overview.latestRun
              ? `Last run ${formatTimestamp(overview.latestRun.completedAt ?? overview.latestRun.startedAt)} (${formatDurationMs(overview.latestRun.durationMs)})`
              : `${overview.registeredChecksCount} read-only checks registered`
          }
        />
        <StatMetric
          label="Deployment Readiness"
          value={healthStateLabel(overview.readiness.overallReadinessState)}
          tone={toMetricTone(healthStateTone(overview.readiness.overallReadinessState))}
          subtext={`${overview.readiness.deploymentClassification} · ${overview.readiness.blockingIssuesCount} blocking, ${overview.readiness.warningsCount} warnings`}
        />
        <StatMetric
          label="Open Diagnostic Findings"
          value={String(overview.openFindingsCounts.total)}
          tone={
            overview.openFindingsCounts.critical > 0 || overview.openFindingsCounts.high > 0
              ? 'danger'
              : overview.openFindingsCounts.medium > 0
                ? 'warning'
                : 'success'
          }
          subtext={`${overview.openFindingsCounts.critical} Critical · ${overview.openFindingsCounts.high} High · ${overview.openFindingsCounts.medium} Medium · ${overview.openFindingsCounts.low} Low`}
        />
        <StatMetric
          label="Checks Evaluated"
          value={`${dist.healthy}/${dist.total || overview.registeredChecksCount}`}
          tone={
            dist.unhealthy > 0
              ? 'danger'
              : dist.degraded > 0 || unknownOrTimedOut > 0
                ? 'warning'
                : 'success'
          }
          subtext={`${dist.degraded} Degraded · ${dist.unhealthy} Unhealthy · ${disabledOrNa} N/A or Disabled`}
        />
      </div>

      {/* Deployment Classification & Readiness Posture */}
      <Panel>
        <PanelHeader
          title="Health vs. Deployment Readiness Synthesis"
          description="Operational self-health evaluates live runtime subsystems; deployment readiness reflects installation readiness, SecretVault, backup posture, and external vendor validation scope."
          actions={
            <Badge tone="info">{overview.readiness.deploymentClassification}</Badge>
          }
        />
        <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-md border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-900/40">
            <div className="text-slate-500 dark:text-slate-400">Topology</div>
            <div className="mt-1 font-medium text-slate-900 dark:text-slate-100">
              {overview.readiness.deploymentTopology}
            </div>
          </div>
          <div className="rounded-md border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-900/40">
            <div className="text-slate-500 dark:text-slate-400">First-Run Setup &amp; Vault</div>
            <div className="mt-1 flex flex-wrap items-center gap-2 font-medium text-slate-900 dark:text-slate-100">
              <StatusIndicator
                label={overview.readiness.setupCompleted ? 'Setup Complete' : 'Setup Pending'}
                tone={overview.readiness.setupCompleted ? 'success' : 'warning'}
              />
              <span className="text-slate-400">·</span>
              <StatusIndicator
                label={overview.readiness.secretVaultReady ? 'Vault Active' : 'Vault Missing'}
                tone={overview.readiness.secretVaultReady ? 'success' : 'danger'}
              />
            </div>
          </div>
          <div className="rounded-md border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-900/40">
            <div className="text-slate-500 dark:text-slate-400">Backup Posture</div>
            <div className="mt-1">
              <StatusIndicator
                label={
                  overview.readiness.backupConfigured
                    ? 'Verified Backup Present'
                    : 'No Verified Baseline Backup'
                }
                tone={overview.readiness.backupConfigured ? 'success' : 'warning'}
              />
            </div>
          </div>
          <div className="rounded-md border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-900/40">
            <div className="text-slate-500 dark:text-slate-400">External Vendor Validation</div>
            <div className="mt-1 font-medium text-slate-700 dark:text-slate-200">
              {overview.readiness.externalVendorVerificationPosture}
            </div>
          </div>
        </div>
      </Panel>

      {/* Domain Category Health Matrix */}
      <Panel>
        <PanelHeader
          title="Subsystem Health by Domain"
          description="Every built-in check is read-only and never probes external vendors or AI providers without explicit admin action."
        />
        <DataTableContainer>
          <table className="w-full min-w-[640px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <th className="px-3 py-2 font-medium">Domain</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Healthy</th>
                <th className="px-3 py-2 font-medium">Degraded</th>
                <th className="px-3 py-2 font-medium">Unhealthy</th>
                <th className="px-3 py-2 font-medium">Disabled / N/A</th>
                <th className="px-3 py-2 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {overview.categorySummaries.map((cat) => (
                <tr
                  key={cat.category}
                  className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30"
                >
                  <td className="px-3 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                    {HEALTH_CATEGORY_LABELS[cat.category]}
                  </td>
                  <td className="px-3 py-2.5">
                    <StatusIndicator
                      label={healthStateLabel(cat.worstState)}
                      tone={healthStateTone(cat.worstState)}
                    />
                  </td>
                  <td className="px-3 py-2.5 tabular-nums text-emerald-700 dark:text-emerald-400">
                    {cat.healthy}
                  </td>
                  <td className="px-3 py-2.5 tabular-nums text-amber-700 dark:text-amber-400">
                    {cat.degraded}
                  </td>
                  <td className="px-3 py-2.5 tabular-nums text-red-700 dark:text-red-400">
                    {cat.unhealthy}
                  </td>
                  <td className="px-3 py-2.5 tabular-nums text-slate-500 dark:text-slate-400">
                    {cat.disabledOrNa}
                  </td>
                  <td className="px-3 py-2.5 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => onInspectDiagnostics(cat.category)}
                      >
                        Inspect
                      </Button>
                      {canRun && (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={running}
                          icon={<Play className="h-3 w-3" />}
                          onClick={() => void onRunCategory(cat.category)}
                        >
                          Run
                        </Button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </DataTableContainer>
      </Panel>

      {/* Top Actionable Findings + Recent Transitions */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Panel>
          <PanelHeader
            title="Top Actionable Diagnostic Findings"
            description="Open degraded, unhealthy, or timed-out checks ranked by operational severity."
            actions={
              <Button
                variant="ghost"
                size="sm"
                icon={<ArrowRight className="h-3.5 w-3.5" />}
                onClick={() => onInspectDiagnostics()}
              >
                All Diagnostics
              </Button>
            }
          />
          {overview.topActionableFindings.length === 0 ? (
            <EmptyState
              title="No Open Diagnostic Findings"
              description="All evaluated checks are currently healthy, disabled, or not applicable."
            />
          ) : (
            <div className="space-y-3">
              {overview.topActionableFindings.slice(0, 5).map((f) => (
                <div
                  key={f.id}
                  className="rounded-md border border-slate-200 p-3 dark:border-slate-800"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <Badge tone={severityTone(f.severity)}>{f.severity}</Badge>
                      <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {f.component}
                      </span>
                    </div>
                    <StatusIndicator
                      label={healthStateLabel(f.currentState)}
                      tone={healthStateTone(f.currentState)}
                    />
                  </div>
                  <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-300">
                    {f.evidenceSummary}
                  </p>
                  <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                    <span>
                      Seen {f.occurrenceCount}× · Last {formatTimestamp(f.lastDetectedAt)}
                    </span>
                    {f.recommendedRemediation.mode === 'allowlisted_automated' ? (
                      <button
                        type="button"
                        onClick={onOpenRemediation}
                        className="font-medium text-blue-600 hover:underline dark:text-blue-400"
                      >
                        Guided Remediation Available →
                      </button>
                    ) : (
                      <span>Advisory Guidance</span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <div className="space-y-6 min-w-0">
          {/* Regressions & Recoveries */}
          <Panel>
            <PanelHeader
              title="Latest Run Regressions & Recoveries"
              description="Component state transitions compared against the immediately preceding completed run."
            />
            {overview.recentRegressions.length === 0 &&
            overview.recentRecoveries.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                No regressions or recoveries detected between recent completed runs.
              </p>
            ) : (
              <div className="space-y-2.5 text-xs">
                {overview.recentRegressions.map((t) => (
                  <div
                    key={`reg-${t.checkId}`}
                    className="flex items-start justify-between gap-2 rounded-md border border-red-200/80 bg-red-50/40 p-2.5 dark:border-red-900/60 dark:bg-red-950/20"
                  >
                    <div className="min-w-0">
                      <div className="font-semibold text-red-800 dark:text-red-300">
                        Regression: {t.component}
                      </div>
                      <div className="mt-0.5 text-slate-600 dark:text-slate-300">
                        {t.previousState ? healthStateLabel(t.previousState) : 'New'} →{' '}
                        {healthStateLabel(t.currentState)}
                      </div>
                    </div>
                    <Badge tone="danger">Regressed</Badge>
                  </div>
                ))}
                {overview.recentRecoveries.map((t) => (
                  <div
                    key={`rec-${t.checkId}`}
                    className="flex items-start justify-between gap-2 rounded-md border border-emerald-200/80 bg-emerald-50/40 p-2.5 dark:border-emerald-900/60 dark:bg-emerald-950/20"
                  >
                    <div className="min-w-0">
                      <div className="font-semibold text-emerald-800 dark:text-emerald-300">
                        Recovered: {t.component}
                      </div>
                      <div className="mt-0.5 text-slate-600 dark:text-slate-300">
                        {t.previousState ? healthStateLabel(t.previousState) : 'Unknown'} →{' '}
                        {healthStateLabel(t.currentState)}
                      </div>
                    </div>
                    <Badge tone="success">Recovered</Badge>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          {/* Scheduled Health Check Controls */}
          <Panel>
            <PanelHeader
              title="Scheduled Self-Health Policy"
              description="Runs inside the existing observability loop with non-overlapping run protection."
              actions={<CalendarClock className="h-4 w-4 text-slate-400" />}
            />
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-md border border-slate-200 bg-slate-50/60 p-2.5 dark:border-slate-800 dark:bg-slate-900/40">
                  <div className="text-slate-500 dark:text-slate-400">Last Scheduled Run</div>
                  <div className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                    {formatTimestamp(overview.schedule.lastScheduledRunAt)}
                  </div>
                </div>
                <div className="rounded-md border border-slate-200 bg-slate-50/60 p-2.5 dark:border-slate-800 dark:bg-slate-900/40">
                  <div className="text-slate-500 dark:text-slate-400">Next Scheduled Run</div>
                  <div className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                    {overview.schedule.scheduleEnabled
                      ? formatTimestamp(overview.schedule.nextScheduledRunAt)
                      : 'Paused'}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-end gap-3 pt-1">
                <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-200">
                  <input
                    type="checkbox"
                    checked={scheduleEnabled}
                    disabled={!canManageSchedule}
                    onChange={(e) => setScheduleEnabled(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                  />
                  Enable Periodic Self-Health Checks
                </label>

                <div className="w-36">
                  <label
                    htmlFor="health-schedule-interval"
                    className="mb-1 block text-[11px] font-medium text-slate-500 dark:text-slate-400"
                  >
                    Interval (min)
                  </label>
                  <Input
                    id="health-schedule-interval"
                    type="number"
                    min={5}
                    max={1440}
                    disabled={!canManageSchedule}
                    value={intervalMinutes}
                    onChange={(e) => setIntervalMinutes(e.target.value)}
                  />
                </div>

                {canManageSchedule && (
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={savingSchedule}
                    onClick={() => void handleScheduleSubmit()}
                  >
                    {savingSchedule ? 'Saving...' : 'Save Schedule'}
                  </Button>
                )}
              </div>

              {scheduleFeedback && (
                <p className="text-xs text-emerald-700 dark:text-emerald-400">
                  {scheduleFeedback}
                </p>
              )}
              {scheduleError && (
                <p className="text-xs text-red-600 dark:text-red-400">{scheduleError}</p>
              )}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
