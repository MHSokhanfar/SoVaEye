import { useEffect, useState } from 'react';
import {
  CalendarClock,
  Clock,
  Play,
  RefreshCw,
  Save,
  ShieldCheck,
} from 'lucide-react';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  Input,
  Panel,
  PanelHeader,
  Select,
  StatusIndicator,
} from '../ui';
import type {
  BackupScheduleFrequencyDto,
  BackupSchedulerStatusDto,
  MissedSchedulePolicyDto,
  ScheduledBackupRunDto,
} from './adminTypes';

const DAYS_OF_WEEK = [
  { value: 0, label: 'Sunday' },
  { value: 1, label: 'Monday' },
  { value: 2, label: 'Tuesday' },
  { value: 3, label: 'Wednesday' },
  { value: 4, label: 'Thursday' },
  { value: 5, label: 'Friday' },
  { value: 6, label: 'Saturday' },
];

const COMMON_TIMEZONES = [
  'UTC',
  'America/New_York',
  'America/Chicago',
  'America/Denver',
  'America/Los_Angeles',
  'Europe/London',
  'Europe/Berlin',
  'Asia/Tokyo',
  'Asia/Singapore',
  'Australia/Sydney',
];

interface BackupSchedulePanelProps {
  schedulerStatus: BackupSchedulerStatusDto | null;
  scheduleHistory: ScheduledBackupRunDto[];
  remoteEnabledAndConfigured: boolean;
  canCreate: boolean;
  canManageSchedule: boolean;
  authHeaders: Record<string, string> | null;
  onInvalidateSession: () => void;
  onFeedback: (feedback: { tone: 'success' | 'error'; text: string }) => void;
  onRefreshAll: () => Promise<void>;
}

function formatRunStatus(status: ScheduledBackupRunDto['status']): {
  label: string;
  tone: 'success' | 'warning' | 'danger' | 'info' | 'neutral';
} {
  switch (status) {
    case 'succeeded':
      return { label: 'Succeeded', tone: 'success' };
    case 'in_progress':
      return { label: 'Running', tone: 'info' };
    case 'skipped_locked':
      return { label: 'Skipped (Locked)', tone: 'warning' };
    case 'skipped_restore_in_progress':
      return { label: 'Skipped (Restore Active)', tone: 'warning' };
    case 'interrupted':
      return { label: 'Interrupted', tone: 'warning' };
    default:
      return { label: 'Failed', tone: 'danger' };
  }
}

export function BackupSchedulePanel({
  schedulerStatus,
  scheduleHistory,
  remoteEnabledAndConfigured,
  canCreate,
  canManageSchedule,
  authHeaders,
  onInvalidateSession,
  onFeedback,
  onRefreshAll,
}: BackupSchedulePanelProps) {
  const cfg = schedulerStatus?.config;

  const [enabled, setEnabled] = useState<boolean>(cfg?.enabled ?? false);
  const [frequency, setFrequency] = useState<BackupScheduleFrequencyDto>(
    cfg?.frequency ?? 'daily'
  );
  const [dayOfWeek, setDayOfWeek] = useState<string>(String(cfg?.dayOfWeek ?? 0));
  const [hour, setHour] = useState<string>(String(cfg?.hour ?? 2));
  const [minute, setMinute] = useState<string>(String(cfg?.minute ?? 0));
  const [timezone, setTimezone] = useState<string>(cfg?.timezone ?? 'UTC');
  const [enforceLocalRetention, setEnforceLocalRetention] = useState<boolean>(
    cfg?.enforceLocalRetention ?? true
  );
  const [replicateToRemote, setReplicateToRemote] = useState<boolean>(
    cfg?.replicateToRemote ?? false
  );
  const [enforceRemoteRetention, setEnforceRemoteRetention] = useState<boolean>(
    cfg?.enforceRemoteRetention ?? false
  );
  const [missedRunPolicy, setMissedRunPolicy] = useState<MissedSchedulePolicyDto>(
    cfg?.missedRunPolicy ?? 'run_once_on_startup'
  );
  const [timeoutSec, setTimeoutSec] = useState<string>(
    String(Math.round((cfg?.executionTimeoutMs ?? 120_000) / 1000))
  );

  const [saving, setSaving] = useState<boolean>(false);
  const [runningNow, setRunningNow] = useState<boolean>(false);

  useEffect(() => {
    if (!cfg) return;
    setEnabled(cfg.enabled);
    setFrequency(cfg.frequency);
    setDayOfWeek(String(cfg.dayOfWeek));
    setHour(String(cfg.hour));
    setMinute(String(cfg.minute));
    setTimezone(cfg.timezone);
    setEnforceLocalRetention(cfg.enforceLocalRetention);
    setReplicateToRemote(cfg.replicateToRemote);
    setEnforceRemoteRetention(cfg.enforceRemoteRetention);
    setMissedRunPolicy(cfg.missedRunPolicy);
    setTimeoutSec(String(Math.round(cfg.executionTimeoutMs / 1000)));
  }, [cfg]);

  const handleSaveSchedule = async () => {
    if (!authHeaders || !canManageSchedule) return;
    const hourNum = Number.parseInt(hour, 10);
    const minuteNum = Number.parseInt(minute, 10);
    const dowNum = Number.parseInt(dayOfWeek, 10);
    const timeoutNum = Number.parseInt(timeoutSec, 10);

    if (
      !Number.isInteger(hourNum) ||
      hourNum < 0 ||
      hourNum > 23 ||
      !Number.isInteger(minuteNum) ||
      minuteNum < 0 ||
      minuteNum > 59
    ) {
      onFeedback({
        tone: 'error',
        text: 'Hour must be 0–23 and minute must be 0–59.',
      });
      return;
    }
    if (!Number.isInteger(timeoutNum) || timeoutNum < 10 || timeoutNum > 600) {
      onFeedback({
        tone: 'error',
        text: 'Execution timeout must be between 10 and 600 seconds.',
      });
      return;
    }

    setSaving(true);
    try {
      const resp = await fetch('/api/ops/backups/schedule', {
        method: 'PUT',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          enabled,
          frequency,
          dayOfWeek: dowNum,
          hour: hourNum,
          minute: minuteNum,
          timezone: timezone.trim() || 'UTC',
          enforceLocalRetention,
          replicateToRemote,
          enforceRemoteRetention,
          missedRunPolicy,
          executionTimeoutMs: timeoutNum * 1000,
        }),
      });
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        onFeedback({
          tone: 'error',
          text: data?.error || 'Failed to save automated backup schedule.',
        });
        return;
      }
      const nextAt = data.status?.nextScheduledRunAt
        ? ` Next run: ${new Date(data.status.nextScheduledRunAt).toLocaleString()}.`
        : '';
      onFeedback({
        tone: 'success',
        text: `Automated backup schedule saved (${enabled ? `${frequency} at ${String(hourNum).padStart(2, '0')}:${String(minuteNum).padStart(2, '0')} ${timezone.trim() || 'UTC'}` : 'disabled'}).${nextAt}`,
      });
      await onRefreshAll();
    } finally {
      setSaving(false);
    }
  };

  const handleRunScheduledNow = async () => {
    if (!authHeaders || !canCreate) return;
    setRunningNow(true);
    try {
      const resp = await fetch('/api/ops/backups/schedule/run-now', {
        method: 'POST',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ label: 'scheduled-manual' }),
      });
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      const run = data.run as ScheduledBackupRunDto | undefined;
      if (!resp.ok) {
        onFeedback({
          tone: 'error',
          text:
            run?.errorMessage ||
            data?.error ||
            'Scheduled backup execution did not succeed.',
        });
        await onRefreshAll();
        return;
      }
      const replNote = run?.replicationAttempted
        ? ` · Off-site replication: ${run.replicationStatus ?? 'unknown'}`
        : '';
      onFeedback({
        tone: 'success',
        text: `Scheduled backup pipeline completed: "${run?.fileName ?? 'snapshot'}" verified${replNote}.`,
      });
      await onRefreshAll();
    } finally {
      setRunningNow(false);
    }
  };

  return (
    <div className="space-y-5" data-testid="backup-schedule-section">
      {/* Schedule Status Bar */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <CalendarClock className="h-3.5 w-3.5" />
            Scheduler State
          </div>
          <div className="mt-1.5 flex items-center gap-2">
            <StatusIndicator
              label={
                schedulerStatus?.inProgress
                  ? 'Execution In Progress'
                  : cfg?.enabled
                    ? 'Active & Armed'
                    : 'Disabled'
              }
              tone={
                schedulerStatus?.inProgress
                  ? 'info'
                  : cfg?.enabled
                    ? 'success'
                    : 'neutral'
              }
            />
            {schedulerStatus?.missedSchedulePending && (
              <Badge tone="warning">Missed Slot Pending</Badge>
            )}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            Single-flight lock · Restore mutual exclusion enforced
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <Clock className="h-3.5 w-3.5" />
            Next Scheduled Run
          </div>
          <div
            className="mt-1 font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100"
            data-testid="next-scheduled-run-display"
          >
            {schedulerStatus?.nextScheduledRunAt
              ? new Date(schedulerStatus.nextScheduledRunAt).toLocaleString()
              : 'Not scheduled'}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
            Timezone: <span className="font-mono">{cfg?.timezone ?? 'UTC'}</span>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <ShieldCheck className="h-3.5 w-3.5" />
            Last Successful Scheduled Run
          </div>
          <div
            className="mt-1 truncate font-mono text-xs font-semibold text-slate-900 dark:text-slate-100"
            data-testid="last-successful-run-display"
          >
            {schedulerStatus?.lastSuccessfulRun?.completedAt
              ? new Date(schedulerStatus.lastSuccessfulRun.completedAt).toLocaleString()
              : 'None recorded yet'}
          </div>
          <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
            {schedulerStatus?.lastSuccessfulRun?.fileName ?? 'Run pipeline to verify schedule'}
          </div>
        </div>
      </div>

      {/* Schedule Configuration Form */}
      <Panel data-testid="backup-schedule-config-panel">
        <PanelHeader
          title="Automated Backup Schedule Configuration"
          description="Persisted durably in SQLite settings. Uses single-flight locking, skips automatically during active restores, and recovers missed slots across restarts according to policy."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                onClick={() => void onRefreshAll()}
              >
                Refresh
              </Button>
              {canCreate && (
                <Button
                  variant="primary"
                  size="sm"
                  data-testid="run-scheduled-backup-now-btn"
                  loading={runningNow || Boolean(schedulerStatus?.inProgress)}
                  icon={<Play className="h-3.5 w-3.5" />}
                  onClick={() => void handleRunScheduledNow()}
                >
                  Run Scheduled Pipeline Now
                </Button>
              )}
            </div>
          }
        />

        <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="flex flex-col justify-end">
            <label className="flex min-h-[40px] cursor-pointer items-center gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs font-medium text-slate-800 dark:border-slate-700 dark:text-slate-200">
              <input
                type="checkbox"
                id="schedule-enabled-checkbox"
                data-testid="schedule-enabled-checkbox"
                checked={enabled}
                disabled={!canManageSchedule}
                onChange={(e) => setEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>Enable Automated Schedule</span>
            </label>
          </div>

          <Select
            id="schedule-frequency-select"
            label="Frequency"
            value={frequency}
            disabled={!canManageSchedule}
            onChange={(e) => setFrequency(e.target.value as BackupScheduleFrequencyDto)}
          >
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
          </Select>

          {frequency === 'weekly' ? (
            <Select
              id="schedule-dow-select"
              label="Day of Week"
              value={dayOfWeek}
              disabled={!canManageSchedule}
              onChange={(e) => setDayOfWeek(e.target.value)}
            >
              {DAYS_OF_WEEK.map((d) => (
                <option key={d.value} value={String(d.value)}>
                  {d.label}
                </option>
              ))}
            </Select>
          ) : (
            <Select
              id="schedule-missed-policy-select"
              label="Missed-Schedule Recovery"
              value={missedRunPolicy}
              disabled={!canManageSchedule}
              onChange={(e) => setMissedRunPolicy(e.target.value as MissedSchedulePolicyDto)}
            >
              <option value="run_once_on_startup">Run once on startup</option>
              <option value="skip">Skip missed slot</option>
            </Select>
          )}

          <div className="grid grid-cols-2 gap-2">
            <Input
              id="schedule-hour-input"
              label="Hour (0–23)"
              type="number"
              min={0}
              max={23}
              value={hour}
              disabled={!canManageSchedule}
              onChange={(e) => setHour(e.target.value)}
            />
            <Input
              id="schedule-minute-input"
              label="Minute (0–59)"
              type="number"
              min={0}
              max={59}
              value={minute}
              disabled={!canManageSchedule}
              onChange={(e) => setMinute(e.target.value)}
            />
          </div>

          <div>
            <Input
              id="schedule-timezone-input"
              label="IANA Timezone"
              list="sovaeye-iana-timezones"
              value={timezone}
              disabled={!canManageSchedule}
              onChange={(e) => setTimezone(e.target.value)}
              placeholder="UTC or America/Los_Angeles"
            />
            <datalist id="sovaeye-iana-timezones">
              {COMMON_TIMEZONES.map((tz) => (
                <option key={tz} value={tz} />
              ))}
            </datalist>
          </div>

          {frequency === 'weekly' && (
            <Select
              id="schedule-missed-policy-weekly-select"
              label="Missed-Schedule Recovery"
              value={missedRunPolicy}
              disabled={!canManageSchedule}
              onChange={(e) => setMissedRunPolicy(e.target.value as MissedSchedulePolicyDto)}
            >
              <option value="run_once_on_startup">Run once on startup</option>
              <option value="skip">Skip missed slot</option>
            </Select>
          )}

          <Input
            id="schedule-timeout-input"
            label="Execution Timeout (Sec)"
            type="number"
            min={10}
            max={600}
            value={timeoutSec}
            disabled={!canManageSchedule}
            onChange={(e) => setTimeoutSec(e.target.value)}
          />
        </div>

        {/* Post-Backup Automation Toggles */}
        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
          <label className="flex cursor-pointer items-start gap-2.5 rounded-md border border-slate-200 px-3 py-2.5 text-xs dark:border-slate-800">
            <input
              type="checkbox"
              id="schedule-local-retention-checkbox"
              checked={enforceLocalRetention}
              disabled={!canManageSchedule}
              onChange={(e) => setEnforceLocalRetention(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
            />
            <div>
              <div className="font-medium text-slate-900 dark:text-slate-100">
                Enforce Local Retention
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                Prunes expired local backups while protecting latest known-good.
              </div>
            </div>
          </label>

          <label className="flex cursor-pointer items-start gap-2.5 rounded-md border border-slate-200 px-3 py-2.5 text-xs dark:border-slate-800">
            <input
              type="checkbox"
              id="schedule-replicate-remote-checkbox"
              checked={replicateToRemote}
              disabled={!canManageSchedule}
              onChange={(e) => setReplicateToRemote(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
            />
            <div>
              <div className="font-medium text-slate-900 dark:text-slate-100">
                Replicate to Off-Site Storage
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {remoteEnabledAndConfigured
                  ? 'Uploads verified snapshot + manifest and checks remote SHA-256.'
                  : 'Configure and enable S3-compatible off-site storage first.'}
              </div>
            </div>
          </label>

          <label className="flex cursor-pointer items-start gap-2.5 rounded-md border border-slate-200 px-3 py-2.5 text-xs dark:border-slate-800">
            <input
              type="checkbox"
              id="schedule-remote-retention-checkbox"
              checked={enforceRemoteRetention}
              disabled={!canManageSchedule || !replicateToRemote}
              onChange={(e) => setEnforceRemoteRetention(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
            />
            <div>
              <div className="font-medium text-slate-900 dark:text-slate-100">
                Enforce Remote Retention
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                Applies independent remote retention after verified replication.
              </div>
            </div>
          </label>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
          {canManageSchedule ? (
            <Button
              variant="primary"
              size="sm"
              data-testid="save-schedule-btn"
              loading={saving}
              icon={<Save className="h-3.5 w-3.5" />}
              onClick={() => void handleSaveSchedule()}
            >
              Save Schedule Configuration
            </Button>
          ) : (
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Updating automated schedules requires backups.create and system.operations.manage permissions.
            </span>
          )}
          {cfg?.updatedAt && (
            <span className="text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
              Updated {new Date(cfg.updatedAt).toLocaleString()}
              {cfg.updatedBy ? ` by ${cfg.updatedBy}` : ''}
            </span>
          )}
        </div>
      </Panel>

      {/* Scheduled Execution History */}
      <Panel padded={false} data-testid="schedule-history-panel">
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title={`Scheduled Backup Execution History (${scheduleHistory.length})`}
            description="Persisted atomically in the backup directory so scheduled runs, missed-slot recoveries, and lock skips survive restarts and database rollbacks."
          />
        </div>

        {scheduleHistory.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No scheduled executions recorded yet"
              description="Enable a schedule or click Run Scheduled Pipeline Now to verify automated execution."
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[820px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Started</th>
                  <th className="px-4 py-3">Trigger</th>
                  <th className="px-4 py-3">Outcome</th>
                  <th className="px-4 py-3">Snapshot</th>
                  <th className="px-4 py-3">Replication &amp; Retention</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {scheduleHistory.map((run) => {
                  const st = formatRunStatus(run.status);
                  return (
                    <tr key={run.runId} data-testid={`schedule-run-row-${run.runId}`}>
                      <td className="px-4 py-3 tabular-nums text-slate-600 dark:text-slate-400">
                        {new Date(run.startedAt).toLocaleString()}
                      </td>
                      <td className="px-4 py-3">
                        <Badge tone="neutral">{run.trigger}</Badge>
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator label={st.label} tone={st.tone} />
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-900 dark:text-slate-100">
                        <div>{run.fileName ?? '—'}</div>
                        {run.errorMessage && (
                          <div className="mt-0.5 font-sans text-[11px] text-red-700 dark:text-red-400">
                            {run.errorMessage}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-[11px] text-slate-600 dark:text-slate-400">
                        <div>
                          Local pruned: <span className="font-mono">{run.localRetentionDeleted}</span>
                          {' · '}
                          Remote pruned: <span className="font-mono">{run.remoteRetentionDeleted}</span>
                        </div>
                        {run.replicationAttempted && (
                          <div className="mt-0.5">
                            Off-site:{' '}
                            <span className="font-mono font-medium">
                              {run.replicationStatus ?? 'unknown'}
                            </span>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>
    </div>
  );
}
