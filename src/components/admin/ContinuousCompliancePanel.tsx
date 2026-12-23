import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  Wrench,
} from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  ErrorState,
  Input,
  LoadingSkeleton,
  Panel,
  PanelHeader,
  Select,
  StatMetric,
  StatusIndicator,
} from '../ui';

type FrameworkId = 'iso_27001_2022' | 'nist_csf_2_0' | 'cis_controls_v8_1';

interface ScheduleRow {
  id: string;
  name: string;
  frameworkId: FrameworkId;
  scopeLabel: string;
  interval: 'daily' | 'weekly' | 'monthly';
  timezone: string;
  dayOfWeek: number;
  dayOfMonth: number;
  hour: number;
  minute: number;
  evidenceFreshnessMaxDays: number;
  enabled: boolean;
  lastRunAt: string | null;
  lastSuccessfulAt: string | null;
  nextRunAt: string | null;
  missedScheduleCount: number;
  consecutiveFailures: number;
  version: number;
}

interface SchedulerStatus {
  running: boolean;
  activeEvaluationsCount: number;
  maxConcurrentEvaluations: number;
  totalSchedules: number;
  enabledSchedules: number;
  schedulesWithMissedRuns: number;
  recoveredInterruptedOnBoot: number;
  lastTickAt: string | null;
}

interface ScheduleRunRow {
  id: string;
  scheduleId: string;
  frameworkId: string;
  slotKey: string;
  triggerType: string;
  status: string;
  evaluationId: string | null;
  driftEventsDetected: number;
  criticalRegressionsDetected: number;
  startedAt: string;
  completedAt: string | null;
  errorMessage: string | null;
}

interface DriftEventRow {
  id: string;
  previousEvaluationId: string;
  newEvaluationId: string;
  frameworkId: FrameworkId;
  controlId: string;
  driftType: string;
  previousOutcome: string;
  newOutcome: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  reason: string;
  evidenceReferences: string[];
  detectedAt: string;
  acknowledgedAt: string | null;
  acknowledgedBy: string | null;
}

export interface RemediationPrefillSource {
  sourceType: 'drift_event' | 'control';
  sourceId: string;
  frameworkId: FrameworkId;
  controlId: string;
  driftEventId?: string;
  title: string;
  description: string;
  priority: 'critical' | 'high' | 'medium' | 'low';
}

function frameworkLabel(fwId: string): string {
  if (fwId === 'iso_27001_2022') return 'ISO/IEC 27001:2022';
  if (fwId === 'nist_csf_2_0') return 'NIST CSF 2.0';
  if (fwId === 'cis_controls_v8_1') return 'CIS Controls v8.1';
  return fwId;
}

function severityTone(sev: string): 'danger' | 'warning' | 'info' | 'neutral' | 'success' {
  if (sev === 'critical') return 'danger';
  if (sev === 'high' || sev === 'medium') return 'warning';
  if (sev === 'info') return 'info';
  return 'neutral';
}

export function ContinuousCompliancePanel({
  onOpenRemediationFromDrift,
}: {
  onOpenRemediationFromDrift?: (prefill: RemediationPrefillSource) => void;
}) {
  const { authHeaders, hasPermission, invalidateSession } = useAuth();
  const canManageSchedules = hasPermission('compliance.schedules.manage');
  const canAssess = hasPermission('compliance.assess');
  const canCreateRemediation = hasPermission('remediation.create');

  const [status, setStatus] = useState<SchedulerStatus | null>(null);
  const [schedules, setSchedules] = useState<ScheduleRow[]>([]);
  const [runs, setRuns] = useState<ScheduleRunRow[]>([]);
  const [driftEvents, setDriftEvents] = useState<DriftEventRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Create schedule form
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [frameworkId, setFrameworkId] = useState<FrameworkId>('iso_27001_2022');
  const [interval, setInterval] = useState<'daily' | 'weekly' | 'monthly'>('daily');
  const [timezone, setTimezone] = useState('UTC');
  const [hour, setHour] = useState('2');
  const [minute, setMinute] = useState('0');
  const [dayOfWeek, setDayOfWeek] = useState('1');
  const [dayOfMonth, setDayOfMonth] = useState('1');
  const [freshnessDays, setFreshnessDays] = useState('30');
  const [scopeLabel, setScopeLabel] = useState('Enterprise Production');
  const [creating, setCreating] = useState(false);

  const loadAll = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const [schedResp, runsResp, driftResp] = await Promise.all([
        fetch('/api/compliance/schedules', { credentials: 'include', headers: authHeaders }),
        fetch('/api/compliance/schedule-runs?limit=20', {
          credentials: 'include',
          headers: authHeaders,
        }),
        fetch('/api/compliance/drift?limit=40', {
          credentials: 'include',
          headers: authHeaders,
        }),
      ]);

      if (schedResp.status === 401 || runsResp.status === 401 || driftResp.status === 401) {
        invalidateSession();
        return;
      }
      const [schedJson, runsJson, driftJson] = await Promise.all([
        schedResp.json(),
        runsResp.json(),
        driftResp.json(),
      ]);
      if (!schedResp.ok) throw new Error(schedJson?.error || 'Failed to load schedules.');
      if (!runsResp.ok) throw new Error(runsJson?.error || 'Failed to load schedule runs.');
      if (!driftResp.ok) throw new Error(driftJson?.error || 'Failed to load compliance drift.');

      setStatus(schedJson.status as SchedulerStatus);
      setSchedules(Array.isArray(schedJson.schedules) ? (schedJson.schedules as ScheduleRow[]) : []);
      setRuns(Array.isArray(runsJson.runs) ? (runsJson.runs as ScheduleRunRow[]) : []);
      setDriftEvents(Array.isArray(driftJson.events) ? (driftJson.events as DriftEventRow[]) : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load continuous compliance data.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleCreateSchedule = async () => {
    if (!authHeaders || !canManageSchedules) return;
    setCreating(true);
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch('/api/compliance/schedules', {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name,
          frameworkId,
          interval,
          timezone,
          hour: Number(hour),
          minute: Number(minute),
          dayOfWeek: Number(dayOfWeek),
          dayOfMonth: Number(dayOfMonth),
          evidenceFreshnessMaxDays: Number(freshnessDays),
          scopeLabel,
          enabled: true,
        }),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to create compliance schedule.');
      setBanner(`Schedule "${data.schedule.name}" created (next run: ${data.schedule.nextRunAt ?? 'pending'}).`);
      setName('');
      setShowCreate(false);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create schedule.');
    } finally {
      setCreating(false);
    }
  };

  const handleToggleSchedule = async (sched: ScheduleRow) => {
    if (!authHeaders || !canManageSchedules) return;
    setBusyId(sched.id);
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch(`/api/compliance/schedules/${sched.id}`, {
        method: 'PATCH',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: !sched.enabled,
          expectedVersion: sched.version,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to update schedule.');
      setBanner(`Schedule "${sched.name}" ${!sched.enabled ? 'enabled' : 'paused'}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to toggle schedule.');
    } finally {
      setBusyId(null);
    }
  };

  const handleTriggerSchedule = async (sched: ScheduleRow) => {
    if (!authHeaders || !canManageSchedules) return;
    setBusyId(sched.id);
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch(`/api/compliance/schedules/${sched.id}/trigger`, {
        method: 'POST',
        credentials: 'include',
        headers: authHeaders,
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to execute schedule run.');
      const driftCount = Array.isArray(data.driftEvents) ? data.driftEvents.length : 0;
      setBanner(
        `Triggered deterministic evaluation for "${sched.name}" (${data.run?.status ?? 'completed'}; ${driftCount} drift event(s) detected).`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to run compliance schedule.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteSchedule = async (sched: ScheduleRow) => {
    if (!authHeaders || !canManageSchedules) return;
    setBusyId(sched.id);
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch(`/api/compliance/schedules/${sched.id}`, {
        method: 'DELETE',
        credentials: 'include',
        headers: authHeaders,
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to delete schedule.');
      setBanner(`Schedule "${sched.name}" deleted.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete schedule.');
    } finally {
      setBusyId(null);
    }
  };

  const handleAckDrift = async (driftId: string) => {
    if (!authHeaders || !canAssess) return;
    setBusyId(driftId);
    setError(null);
    try {
      const resp = await fetch(`/api/compliance/drift/${driftId}/acknowledge`, {
        method: 'POST',
        credentials: 'include',
        headers: authHeaders,
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to acknowledge drift event.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to acknowledge drift.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5" data-testid="continuous-compliance-panel">
      <Panel>
        <PanelHeader
          title="Continuous Compliance Scheduling & Drift Detection"
          description="Recurring deterministic evaluations with IANA timezone support, restart-safe missed-run detection, duplicate-slot prevention, and automatic snapshot-to-snapshot drift analysis."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {canManageSchedules && (
                <Button
                  variant="primary"
                  size="sm"
                  icon={<Plus className="h-3.5 w-3.5" />}
                  data-testid="toggle-create-schedule-btn"
                  onClick={() => setShowCreate((v) => !v)}
                >
                  {showCreate ? 'Close Form' : 'New Schedule'}
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                loading={loading}
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                onClick={() => void loadAll()}
              >
                Refresh
              </Button>
            </div>
          }
        />

        {status && (
          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <StatMetric
              label="Scheduler Status"
              value={status.running ? 'Running' : 'Standby'}
              subtext={`Concurrency ${status.activeEvaluationsCount}/${status.maxConcurrentEvaluations}`}
              tone={status.running ? 'success' : 'neutral'}
            />
            <StatMetric
              label="Enabled Schedules"
              value={`${status.enabledSchedules}/${status.totalSchedules}`}
              subtext={`Recovered on boot: ${status.recoveredInterruptedOnBoot}`}
            />
            <StatMetric
              label="Missed Schedule Flags"
              value={`${status.schedulesWithMissedRuns}`}
              subtext="Schedules with elapsed missed slots"
              tone={status.schedulesWithMissedRuns > 0 ? 'warning' : 'neutral'}
            />
            <StatMetric
              label="Detected Drift Events"
              value={`${driftEvents.length}`}
              subtext={`${driftEvents.filter((d) => !d.acknowledgedAt).length} unacknowledged`}
              tone={driftEvents.some((d) => d.severity === 'critical' && !d.acknowledgedAt) ? 'danger' : 'neutral'}
            />
          </div>
        )}

        {showCreate && canManageSchedules && (
          <div
            data-testid="create-schedule-form"
            className="mt-4 space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-[#0D1424]"
          >
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Create Recurring Compliance Schedule
            </div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Input
                id="sched-name"
                label="Schedule Name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Daily ISO 27001 Check"
              />
              <Select
                id="sched-framework"
                label="Framework"
                value={frameworkId}
                onChange={(e) => setFrameworkId(e.target.value as FrameworkId)}
              >
                <option value="iso_27001_2022">ISO/IEC 27001:2022</option>
                <option value="nist_csf_2_0">NIST CSF 2.0</option>
                <option value="cis_controls_v8_1">CIS Controls v8.1</option>
              </Select>
              <Select
                id="sched-interval"
                label="Cadence"
                value={interval}
                onChange={(e) => setInterval(e.target.value as 'daily' | 'weekly' | 'monthly')}
              >
                <option value="daily">Daily</option>
                <option value="weekly">Weekly</option>
                <option value="monthly">Monthly</option>
              </Select>
              <Input
                id="sched-timezone"
                label="IANA Timezone"
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                placeholder="UTC or America/New_York"
              />
              <Input
                id="sched-hour"
                label="Hour (0-23)"
                type="number"
                min={0}
                max={23}
                value={hour}
                onChange={(e) => setHour(e.target.value)}
              />
              <Input
                id="sched-minute"
                label="Minute (0-59)"
                type="number"
                min={0}
                max={59}
                value={minute}
                onChange={(e) => setMinute(e.target.value)}
              />
              {interval === 'weekly' && (
                <Select
                  id="sched-dow"
                  label="Day of Week"
                  value={dayOfWeek}
                  onChange={(e) => setDayOfWeek(e.target.value)}
                >
                  <option value="0">Sunday</option>
                  <option value="1">Monday</option>
                  <option value="2">Tuesday</option>
                  <option value="3">Wednesday</option>
                  <option value="4">Thursday</option>
                  <option value="5">Friday</option>
                  <option value="6">Saturday</option>
                </Select>
              )}
              {interval === 'monthly' && (
                <Input
                  id="sched-dom"
                  label="Day of Month (1-31)"
                  type="number"
                  min={1}
                  max={31}
                  value={dayOfMonth}
                  onChange={(e) => setDayOfMonth(e.target.value)}
                />
              )}
              <Input
                id="sched-freshness"
                label="Evidence Freshness (Days)"
                type="number"
                min={1}
                max={365}
                value={freshnessDays}
                onChange={(e) => setFreshnessDays(e.target.value)}
              />
              <Input
                id="sched-scope"
                label="Scope Label"
                value={scopeLabel}
                onChange={(e) => setScopeLabel(e.target.value)}
              />
            </div>
            <div className="flex items-center gap-2 pt-1">
              <Button
                variant="primary"
                size="sm"
                loading={creating}
                data-testid="submit-create-schedule-btn"
                onClick={() => void handleCreateSchedule()}
              >
                Create Schedule
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
            </div>
          </div>
        )}
      </Panel>

      {banner && (
        <div
          data-testid="continuous-compliance-banner"
          className="flex items-center gap-2 rounded-lg border border-emerald-300/70 bg-emerald-50/80 px-4 py-2.5 text-xs text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-950/30 dark:text-emerald-200"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{banner}</span>
        </div>
      )}

      {error && <ErrorState message={error} onRetry={() => void loadAll()} />}

      {/* Active Schedules Table */}
      <Panel padded={false}>
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 text-xs font-semibold text-slate-900 dark:border-slate-800 dark:text-slate-100">
          <span>Configured Compliance Schedules ({schedules.length})</span>
        </div>
        {loading && schedules.length === 0 ? (
          <div className="p-5">
            <LoadingSkeleton rows={3} />
          </div>
        ) : schedules.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No recurring compliance schedules configured"
              description="Create a daily, weekly, or monthly schedule to automate deterministic evaluations and drift detection."
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[760px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Schedule &amp; Scope</th>
                  <th className="px-4 py-2.5">Cadence / TZ</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Last / Next Run</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {schedules.map((s) => (
                  <tr key={s.id} className="align-top">
                    <td className="px-4 py-3">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {s.name}
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-500">
                        {frameworkLabel(s.frameworkId)} · {s.scopeLabel} · Freshness{' '}
                        {s.evidenceFreshnessMaxDays}d
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                      <div>
                        {s.interval} @ {String(s.hour).padStart(2, '0')}:
                        {String(s.minute).padStart(2, '0')}
                      </div>
                      <div className="text-slate-500">{s.timezone}</div>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <StatusIndicator
                        label={s.enabled ? 'Enabled' : 'Paused'}
                        tone={s.enabled ? 'success' : 'neutral'}
                      />
                      {s.missedScheduleCount > 0 && (
                        <div className="mt-1 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                          Missed runs: {s.missedScheduleCount}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] tabular-nums text-slate-600 dark:text-slate-400">
                      <div>Last: {s.lastRunAt ? new Date(s.lastRunAt).toLocaleString() : 'Never'}</div>
                      <div>Next: {s.nextRunAt ? new Date(s.nextRunAt).toLocaleString() : '—'}</div>
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      {canManageSchedules && (
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={busyId === s.id}
                            icon={<Play className="h-3 w-3" />}
                            data-testid={`trigger-schedule-${s.id}`}
                            onClick={() => void handleTriggerSchedule(s)}
                          >
                            Run Now
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            loading={busyId === s.id}
                            icon={
                              s.enabled ? (
                                <Pause className="h-3 w-3" />
                              ) : (
                                <Play className="h-3 w-3" />
                              )
                            }
                            onClick={() => void handleToggleSchedule(s)}
                          >
                            {s.enabled ? 'Pause' : 'Resume'}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            loading={busyId === s.id}
                            icon={<Trash2 className="h-3 w-3 text-rose-500" />}
                            onClick={() => void handleDeleteSchedule(s)}
                          >
                            Delete
                          </Button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>

      {/* Compliance Drift Events Table */}
      <Panel padded={false}>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 text-xs dark:border-slate-800">
          <span className="font-semibold text-slate-900 dark:text-slate-100">
            Detected Compliance Drift ({driftEvents.length})
          </span>
          <span className="text-[11px] text-slate-500">
            Simulated non-authoritative evidence is strictly excluded from drift evaluation.
          </span>
        </div>
        {driftEvents.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No compliance drift detected yet"
              description="Run consecutive evaluations on a framework to detect outcome regressions, evidence freshness degradation, or expired exceptions."
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[780px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Control &amp; Type</th>
                  <th className="px-4 py-2.5">Transition</th>
                  <th className="px-4 py-2.5">Severity</th>
                  <th className="px-4 py-2.5">Reason &amp; Evidence</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {driftEvents.map((d) => (
                  <tr key={d.id} className="align-top">
                    <td className="px-4 py-3 whitespace-nowrap">
                      <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {d.controlId}
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {frameworkLabel(d.frameworkId)}
                      </div>
                      <div className="mt-1 font-mono text-[10px] text-slate-500">
                        {d.driftType}
                      </div>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap font-mono text-[11px]">
                      {d.previousOutcome} → {d.newOutcome}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <Badge tone={severityTone(d.severity)}>{d.severity.toUpperCase()}</Badge>
                    </td>
                    <td className="px-4 py-3 max-w-md text-[11px] text-slate-600 dark:text-slate-300">
                      <div>{d.reason}</div>
                      <div className="mt-1 font-mono text-[10px] text-slate-500">
                        Detected {new Date(d.detectedAt).toLocaleString()}
                        {d.acknowledgedBy ? ` · Ack by ${d.acknowledgedBy}` : ''}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        {canCreateRemediation && onOpenRemediationFromDrift && (
                          <Button
                            variant="secondary"
                            size="sm"
                            icon={<Wrench className="h-3 w-3" />}
                            onClick={() =>
                              onOpenRemediationFromDrift({
                                sourceType: 'drift_event',
                                sourceId: d.id,
                                frameworkId: d.frameworkId,
                                controlId: d.controlId,
                                driftEventId: d.id,
                                title: `Remediate ${d.controlId} (${d.driftType})`,
                                description: d.reason,
                                priority:
                                  d.severity === 'critical'
                                    ? 'critical'
                                    : d.severity === 'high'
                                      ? 'high'
                                      : 'medium',
                              })
                            }
                          >
                            Open Remediation
                          </Button>
                        )}
                        {canAssess && !d.acknowledgedAt && (
                          <Button
                            variant="ghost"
                            size="sm"
                            loading={busyId === d.id}
                            onClick={() => void handleAckDrift(d.id)}
                          >
                            Acknowledge
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>

      {/* Recent Schedule Runs */}
      {runs.length > 0 && (
        <Panel padded={false}>
          <div className="border-b border-slate-200 px-5 py-3.5 text-xs font-semibold text-slate-900 dark:border-slate-800 dark:text-slate-100">
            Recent Schedule Executions ({runs.length})
          </div>
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[700px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2">Started</th>
                  <th className="px-4 py-2">Framework &amp; Slot</th>
                  <th className="px-4 py-2">Trigger</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2 text-right">Drift / Crit.</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {runs.slice(0, 10).map((r) => (
                  <tr key={r.id}>
                    <td className="px-4 py-2 font-mono text-[11px] tabular-nums text-slate-600 dark:text-slate-400">
                      {new Date(r.startedAt).toLocaleString()}
                    </td>
                    <td className="px-4 py-2">
                      <div className="font-medium text-slate-800 dark:text-slate-200">
                        {frameworkLabel(r.frameworkId)}
                      </div>
                      <div className="font-mono text-[10px] text-slate-500">{r.slotKey}</div>
                    </td>
                    <td className="px-4 py-2">
                      <Badge tone="neutral">{r.triggerType}</Badge>
                    </td>
                    <td className="px-4 py-2">
                      <StatusIndicator
                        label={r.status}
                        tone={
                          r.status === 'completed'
                            ? 'success'
                            : r.status === 'failed' || r.status === 'interrupted'
                              ? 'danger'
                              : 'warning'
                        }
                      />
                    </td>
                    <td className="px-4 py-2 text-right font-mono tabular-nums">
                      {r.driftEventsDetected} /{' '}
                      <span
                        className={
                          r.criticalRegressionsDetected > 0
                            ? 'font-semibold text-rose-600 dark:text-rose-400'
                            : 'text-slate-500'
                        }
                      >
                        {r.criticalRegressionsDetected}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        </Panel>
      )}
    </div>
  );
}
