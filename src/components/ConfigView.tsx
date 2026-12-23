import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  CalendarClock,
  CheckCircle2,
  Copy,
  FileCheck2,
  Play,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type {
  AIProviderId,
  AssessmentProfile,
  NotificationSettings,
  PluginDescriptor,
  ScanReport,
  ScheduleIntervalUnit,
  ScheduleSettings,
  ScheduledAuthorizationRecord,
} from '../types/sovaeye';
import {
  AI_PROVIDER_CATALOG,
  buildNotificationPreview,
  formatScheduleSummary,
  generateYamlConfig,
  scheduleToCronExpression,
} from '../utils/assessmentUtils';
import { validateScheduledAuthorization } from '../scanners/authorization';
import { useAuth } from '../context/OperatorAuthContext';

interface ConfigViewProps {
  targetUrl: string;
  profile: AssessmentProfile;
  selectedProvider: AIProviderId;
  authorizationConfirmed: boolean;
  plugins: PluginDescriptor[];
  disabledPlugins: string[];
  schedule: ScheduleSettings;
  onUpdateSchedule: (next: Partial<ScheduleSettings>) => void;
  scheduledAuthorization: ScheduledAuthorizationRecord | null;
  onSaveScheduledAuthorization: (record: ScheduledAuthorizationRecord) => void;
  onRevokeScheduledAuthorization: () => void;
  onTriggerScheduledRunNow: () => void;
  isAssessing: boolean;
  report: ScanReport | null;
}

const SCHEDULE_PRESETS: Array<{
  label: string;
  value: number;
  unit: ScheduleIntervalUnit;
}> = [
  { label: 'Every 15 min', value: 15, unit: 'minutes' },
  { label: 'Hourly', value: 1, unit: 'hours' },
  { label: 'Every 6 hrs', value: 6, unit: 'hours' },
  { label: 'Daily', value: 1, unit: 'days' },
  { label: 'Weekly', value: 1, unit: 'weekly' },
];

function toDatetimeLocalValue(iso: string | undefined): string {
  const date = iso ? new Date(iso) : new Date(Date.now() + 24 * 60 * 60 * 1000);
  if (Number.isNaN(date.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(
    date.getHours()
  )}:${pad(date.getMinutes())}`;
}

export function ConfigView({
  targetUrl,
  profile,
  selectedProvider,
  authorizationConfirmed,
  plugins,
  disabledPlugins,
  schedule,
  onUpdateSchedule,
  scheduledAuthorization,
  onSaveScheduledAuthorization,
  onRevokeScheduledAuthorization,
  onTriggerScheduledRunNow,
  isAssessing,
  report,
}: ConfigViewProps) {
  const { authHeaders } = useAuth();
  const [aiEnabled, setAiEnabled] = useState(selectedProvider !== 'none');
  const [maxDepth, setMaxDepth] = useState(3);
  const [maxRequests, setMaxRequests] = useState(300);
  const [notifications, setNotifications] = useState<NotificationSettings>({
    emailEnabled: false,
    slackEnabled: true,
    discordEnabled: false,
    notifyOnComplete: true,
    notifyOnHighSeverity: true,
    notifyOnFailure: true,
  });

  const executablePlugins = useMemo(
    () =>
      plugins.filter(
        (p) => p.executable === true && p.implementationStatus === 'implemented'
      ),
    [plugins]
  );

  const activeExecutableModuleIds = useMemo(() => {
    const disabledSet = new Set(disabledPlugins);
    return executablePlugins
      .filter((p) => {
        const id = p.id ?? p.name;
        const supported = p.supportedProfiles ?? ['passive', 'standard'];
        return !disabledSet.has(id) && supported.includes(profile);
      })
      .map((p) => p.id ?? p.name);
  }, [executablePlugins, disabledPlugins, profile]);

  // Scheduled Authorization Record form state
  const [authTargetScope, setAuthTargetScope] = useState(
    scheduledAuthorization?.targetScope ?? targetUrl
  );
  const [authOrg, setAuthOrg] = useState(
    scheduledAuthorization?.organizationOrProject ?? ''
  );
  const [authUser, setAuthUser] = useState(
    scheduledAuthorization?.authorizingUser ?? ''
  );
  const [authProfile, setAuthProfile] = useState<AssessmentProfile>(
    scheduledAuthorization?.allowedProfile ?? profile
  );
  const [authExpiresLocal, setAuthExpiresLocal] = useState(() =>
    toDatetimeLocalValue(scheduledAuthorization?.expiresAt)
  );
  const [authPermittedModules, setAuthPermittedModules] = useState<string[]>(
    scheduledAuthorization?.permittedModules ?? activeExecutableModuleIds
  );
  const [authFormError, setAuthFormError] = useState<string | null>(null);
  const [authSavedNotice, setAuthSavedNotice] = useState<string | null>(null);

  useEffect(() => {
    if (scheduledAuthorization) {
      setAuthTargetScope(scheduledAuthorization.targetScope);
      setAuthOrg(scheduledAuthorization.organizationOrProject);
      setAuthUser(scheduledAuthorization.authorizingUser);
      setAuthProfile(scheduledAuthorization.allowedProfile);
      setAuthExpiresLocal(toDatetimeLocalValue(scheduledAuthorization.expiresAt));
      setAuthPermittedModules(scheduledAuthorization.permittedModules);
    } else if (authPermittedModules.length === 0 && activeExecutableModuleIds.length > 0) {
      setAuthPermittedModules(activeExecutableModuleIds);
    }
  }, [scheduledAuthorization, activeExecutableModuleIds]);

  const scheduledAuthValidation = useMemo(
    () =>
      validateScheduledAuthorization(scheduledAuthorization, {
        targetUrl,
        profile,
        requestedModuleIds: activeExecutableModuleIds,
      }),
    [scheduledAuthorization, targetUrl, profile, activeExecutableModuleIds]
  );

  const [yamlText, setYamlText] = useState(() =>
    generateYamlConfig({
      targetUrl,
      profile,
      aiEnabled: selectedProvider !== 'none',
      provider: selectedProvider,
      maxDepth: 3,
      maxRequests: 300,
      authorizationConfirmed,
      notifications: {
        emailEnabled: false,
        slackEnabled: true,
        discordEnabled: false,
        notifyOnComplete: true,
        notifyOnHighSeverity: true,
        notifyOnFailure: true,
      },
      disabledPlugins,
      schedule,
    })
  );
  const [validationState, setValidationState] = useState<{
    valid: boolean;
    errors: string[];
    warnings: string[];
  } | null>(null);
  const [copied, setCopied] = useState(false);

  // Keep YAML synced when target, plugins, schedule, or authorization changes
  useEffect(() => {
    setYamlText(
      generateYamlConfig({
        targetUrl,
        profile,
        aiEnabled,
        provider: selectedProvider,
        maxDepth,
        maxRequests,
        authorizationConfirmed,
        notifications,
        disabledPlugins,
        schedule,
      })
    );
    setValidationState(null);
  }, [
    targetUrl,
    profile,
    aiEnabled,
    selectedProvider,
    maxDepth,
    maxRequests,
    authorizationConfirmed,
    notifications,
    disabledPlugins,
    schedule,
  ]);

  const handleTogglePermittedModule = (moduleId: string) => {
    setAuthPermittedModules((prev) =>
      prev.includes(moduleId)
        ? prev.filter((id) => id !== moduleId)
        : [...prev, moduleId]
    );
    setAuthFormError(null);
    setAuthSavedNotice(null);
  };

  const handleSaveAuthRecord = (e: React.FormEvent) => {
    e.preventDefault();
    setAuthFormError(null);
    setAuthSavedNotice(null);

    const parsedExpiry = new Date(authExpiresLocal);
    if (!authExpiresLocal || Number.isNaN(parsedExpiry.getTime())) {
      setAuthFormError('Please specify a valid expiration date and time.');
      return;
    }

    const candidate: ScheduledAuthorizationRecord = {
      id: scheduledAuthorization?.id ?? `auth-${Date.now()}`,
      targetScope: authTargetScope.trim(),
      organizationOrProject: authOrg.trim(),
      authorizingUser: authUser.trim(),
      allowedProfile: authProfile,
      expiresAt: parsedExpiry.toISOString(),
      permittedModules: authPermittedModules,
      createdAt: scheduledAuthorization?.createdAt ?? new Date().toISOString(),
    };

    const check = validateScheduledAuthorization(candidate, {
      targetUrl: candidate.targetScope || targetUrl,
      profile: candidate.allowedProfile,
      requestedModuleIds: candidate.permittedModules,
    });

    if (!check.valid) {
      setAuthFormError(check.errors.join(' '));
      return;
    }

    onSaveScheduledAuthorization(candidate);
    setAuthSavedNotice(
      'Explicit scheduled authorization record saved. Scheduled runs will be validated against this record on both client and backend.'
    );
  };

  const handleValidate = async () => {
    try {
      const resp = await fetch('/api/config/validate', {
        method: 'POST',
        credentials: 'include',
        headers: {
          ...(authHeaders ?? {}),
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ yamlText }),
      });
      const data = await resp.json();
      setValidationState({
        valid: Boolean(data.valid),
        errors: Array.isArray(data.errors) ? data.errors : [],
        warnings: Array.isArray(data.warnings) ? data.warnings : [],
      });
    } catch {
      setValidationState({
        valid: false,
        errors: ['Unable to contact validation endpoint.'],
        warnings: [],
      });
    }
  };

  const handleCopyYaml = async () => {
    await navigator.clipboard.writeText(yamlText);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const notifPreview = buildNotificationPreview(report, notifications);
  const cronExpr = scheduleToCronExpression(schedule.intervalValue, schedule.intervalUnit);
  const scheduleSummary = formatScheduleSummary(schedule);

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 pb-5 dark:border-slate-800">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          YAML Configuration, Scheduling &amp; Authorization Records
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Manage explicit scheduled authorization records, configure recurring non-destructive assessment intervals, and validate <code className="font-mono text-slate-800 dark:text-slate-200">config.yaml</code>.
        </p>
      </div>

      {/* Explicit Scheduled Authorization Record Panel */}
      <section
        className="rounded-lg border border-slate-200 bg-white p-6 dark:bg-[#111827] dark:border-slate-800"
        data-testid="scheduled-authorization-section"
      >
        <div className="flex flex-col justify-between gap-3 border-b border-slate-100 pb-4 sm:flex-row sm:items-center dark:border-slate-800/70">
          <div className="flex items-start gap-2.5">
            <FileCheck2 className="mt-0.5 h-5 w-5 text-slate-700 shrink-0 dark:text-slate-300" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Explicit Scheduled Authorization Record
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Scheduled assessments never auto-confirm authorization. An explicit, non-expired record matching the target scope, profile, and enabled modules is required.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {scheduledAuthValidation.valid ? (
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                <CheckCircle2 className="h-4 w-4" />
                Authorized &amp; Active
              </span>
            ) : scheduledAuthorization ? (
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700 dark:text-red-400">
                <ShieldAlert className="h-4 w-4" />
                {scheduledAuthValidation.code === 'AUTHORIZATION_EXPIRED'
                  ? 'Expired'
                  : 'Scope / Policy Mismatch'}
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-amber-400">
                <AlertTriangle className="h-4 w-4" />
                No Authorization Record
              </span>
            )}
          </div>
        </div>

        <form onSubmit={handleSaveAuthRecord} className="mt-5 space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <label className="block text-xs">
              <div className="flex items-center justify-between">
                <span className="font-medium text-slate-700 dark:text-slate-300">Authorized Target Scope</span>
                <button
                  type="button"
                  onClick={() => setAuthTargetScope(targetUrl)}
                  className="text-[11px] font-medium text-slate-600 underline decoration-slate-300 underline-offset-2 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                >
                  Use Current Target
                </button>
              </div>
              <input
                type="text"
                required
                value={authTargetScope}
                onChange={(e) => setAuthTargetScope(e.target.value)}
                placeholder="https://sandbox.sovaeye.local"
                className="mt-1.5 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:border-slate-700 dark:text-slate-100"
              />
            </label>

            <label className="block text-xs">
              <span className="font-medium text-slate-700 dark:text-slate-300">Authorized Organization or Project</span>
              <input
                type="text"
                required
                value={authOrg}
                onChange={(e) => setAuthOrg(e.target.value)}
                placeholder="e.g., Security Engineering / Platform App"
                className="mt-1.5 w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:border-slate-700 dark:text-slate-100"
              />
            </label>

            <label className="block text-xs">
              <span className="font-medium text-slate-700 dark:text-slate-300">Authorizing User</span>
              <input
                type="text"
                required
                value={authUser}
                onChange={(e) => setAuthUser(e.target.value)}
                placeholder="e.g., Jane Doe (security-lead@org.example)"
                className="mt-1.5 w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:border-slate-700 dark:text-slate-100"
              />
            </label>

            <label className="block text-xs">
              <span className="font-medium text-slate-700 dark:text-slate-300">Allowed Assessment Profile</span>
              <select
                aria-label="Authorized assessment profile"
                value={authProfile}
                onChange={(e) => setAuthProfile(e.target.value as AssessmentProfile)}
                className="mt-1.5 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              >
                <option value="passive">passive (Read-Only Default)</option>
                <option value="standard">standard (Passive + Harmless Canary)</option>
              </select>
            </label>

            <label className="block text-xs sm:col-span-2">
              <span className="font-medium text-slate-700 dark:text-slate-300">Authorization Expiration (Local Time)</span>
              <input
                type="datetime-local"
                required
                value={authExpiresLocal}
                onChange={(e) => setAuthExpiresLocal(e.target.value)}
                className="mt-1.5 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:border-slate-700 dark:text-slate-100"
              />
            </label>
          </div>

          <div className="rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-4 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Permitted Executable Modules ({authPermittedModules.length} of{' '}
                {executablePlugins.length} selected)
              </span>
              <div className="flex items-center gap-3 text-xs">
                <button
                  type="button"
                  onClick={() => setAuthPermittedModules(activeExecutableModuleIds)}
                  className="font-medium text-slate-700 underline decoration-slate-300 underline-offset-2 hover:text-slate-950 dark:text-slate-300"
                >
                  Match Currently Enabled
                </button>
                <button
                  type="button"
                  onClick={() =>
                    setAuthPermittedModules(executablePlugins.map((p) => p.id ?? p.name))
                  }
                  className="font-medium text-slate-700 underline decoration-slate-300 underline-offset-2 hover:text-slate-950 dark:text-slate-300"
                >
                  Select All Executable
                </button>
              </div>
            </div>

            <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {executablePlugins.map((plugin) => {
                const id = plugin.id ?? plugin.name;
                const checked = authPermittedModules.includes(id);
                return (
                  <label
                    key={id}
                    className="flex cursor-pointer items-center gap-2 rounded border border-slate-200 bg-white px-2.5 py-1.5 text-xs hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-800"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => handleTogglePermittedModule(id)}
                      className="h-3.5 w-3.5 rounded border-slate-300 text-slate-900 dark:border-slate-700 dark:text-slate-100"
                    />
                    <span className="truncate font-mono text-[11px] text-slate-800 dark:text-slate-200">
                      {id}
                    </span>
                  </label>
                );
              })}
            </div>
          </div>

          {authFormError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{authFormError}</span>
            </div>
          )}

          {authSavedNotice && (
            <div
              role="status"
              className="flex items-start gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-800 dark:bg-emerald-950/35 dark:border-emerald-800/60 dark:text-emerald-300"
            >
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
              <span>{authSavedNotice}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2">
            {scheduledAuthorization ? (
              <button
                type="button"
                onClick={() => {
                  onRevokeScheduledAuthorization();
                  setAuthSavedNotice(null);
                }}
                className="inline-flex items-center gap-1.5 rounded-md border border-red-200 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 dark:bg-[#111827] dark:border-red-900/60 dark:text-red-400"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Revoke Authorization Record</span>
              </button>
            ) : (
              <span className="text-xs text-slate-500 dark:text-slate-400">
                Required before arming recurring scans or running scheduled checks.
              </span>
            )}

            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              <FileCheck2 className="h-3.5 w-3.5" />
              <span>
                {scheduledAuthorization
                  ? 'Update Authorization Record'
                  : 'Create Authorization Record'}
              </span>
            </button>
          </div>
        </form>
      </section>

      {/* Recurring Scan Schedule Panel */}
      <section className="rounded-lg border border-slate-200 bg-white p-6 dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-col justify-between gap-3 border-b border-slate-100 pb-4 sm:flex-row sm:items-center dark:border-slate-800/70">
          <div className="flex items-start gap-2.5">
            <CalendarClock className="mt-0.5 h-5 w-5 text-slate-700 shrink-0 dark:text-slate-300" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Recurring Scan Schedule
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Automate periodic non-destructive assessments for <code className="font-mono text-slate-700 dark:text-slate-300">{targetUrl}</code> under an active Scheduled Authorization Record.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
              {schedule.enabled && scheduledAuthValidation.valid ? (
                <span className="text-emerald-700 font-semibold dark:text-emerald-400">Active · {scheduleSummary}</span>
              ) : (
                'Paused'
              )}
            </span>
            <button
              type="button"
              role="switch"
              disabled={!schedule.enabled && !scheduledAuthValidation.valid}
              aria-checked={schedule.enabled}
              aria-label="Enable recurring scan schedule"
              onClick={() => {
                // Never auto-confirm authorization; enabling requires a valid explicit record
                if (!schedule.enabled && !scheduledAuthValidation.valid) return;
                onUpdateSchedule({ enabled: !schedule.enabled });
              }}
              className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus:outline-none focus:ring-2 focus:ring-slate-900 focus:ring-offset-2 ${
                !schedule.enabled && !scheduledAuthValidation.valid
                  ? 'cursor-not-allowed bg-slate-200 dark:bg-slate-700 opacity-60'
                  : schedule.enabled
                    ? 'cursor-pointer bg-slate-900 dark:bg-blue-600' : 'cursor-pointer bg-slate-300'
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform dark:bg-[#111827] ${
                  schedule.enabled ? 'translate-x-6' : 'translate-x-1'
                }`}
              />
            </button>
          </div>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-7 space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              {SCHEDULE_PRESETS.map((preset) => {
                const isSelected =
                  schedule.intervalValue === preset.value &&
                  schedule.intervalUnit === preset.unit;
                return (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() =>
                      onUpdateSchedule({
                        intervalValue: preset.value,
                        intervalUnit: preset.unit,
                      })
                    }
                    className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                      isSelected
                        ? 'bg-slate-900 text-white dark:bg-blue-600' : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-800 dark:text-slate-300'
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <label className="block text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">Interval Value</span>
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={schedule.intervalValue}
                  onChange={(e) => {
                    const val = Math.max(1, Math.min(365, Number(e.target.value) || 1));
                    onUpdateSchedule({ intervalValue: val });
                  }}
                  className="mt-1.5 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums text-slate-900 focus:border-slate-900 focus:outline-none dark:border-slate-700 dark:text-slate-100"
                />
              </label>

              <label className="block text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">Interval Unit</span>
                <select
                  aria-label="Schedule interval unit"
                  value={schedule.intervalUnit}
                  onChange={(e) =>
                    onUpdateSchedule({
                      intervalUnit: e.target.value as ScheduleIntervalUnit,
                    })
                  }
                  className="mt-1.5 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                >
                  <option value="minutes">Minutes</option>
                  <option value="hours">Hours</option>
                  <option value="days">Days</option>
                  <option value="weekly">Weeks</option>
                </select>
              </label>

              <div className="block text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">CLI Cron Expression</span>
                <div className="mt-1.5 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm tabular-nums text-slate-800 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-200">
                  {cronExpr}
                </div>
              </div>
            </div>

            {!scheduledAuthValidation.valid && (
              <div
                role="alert"
                data-testid="schedule-blocked-notice"
                className="rounded-md border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900 space-y-1 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200"
              >
                <p className="font-semibold">Scheduled execution blocked:</p>
                {scheduledAuthValidation.errors.map((err, i) => (
                  <p key={i}>• {err}</p>
                ))}
              </div>
            )}
          </div>

          <div className="lg:col-span-5 flex flex-col justify-between rounded-md border border-slate-200 bg-slate-50 p-4 text-xs dark:bg-[#0D1424] dark:border-slate-800">
            <dl className="grid grid-cols-2 gap-3">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Schedule Status</dt>
                <dd className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {schedule.enabled && scheduledAuthValidation.valid ? scheduleSummary : 'Disabled'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Automated Runs</dt>
                <dd className="mt-0.5 font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  {schedule.runsCompleted}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Next Scheduled Run</dt>
                <dd className="mt-0.5 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                  {schedule.enabled && scheduledAuthValidation.valid && schedule.nextRunAt
                    ? new Date(schedule.nextRunAt).toLocaleString()
                    : '—'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Last Completed Run</dt>
                <dd className="mt-0.5 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                  {schedule.lastRunAt
                    ? new Date(schedule.lastRunAt).toLocaleTimeString()
                    : 'Never'}
                </dd>
              </div>
            </dl>

            <button
              type="button"
              disabled={isAssessing || !scheduledAuthValidation.valid}
              onClick={onTriggerScheduledRunNow}
              className="mt-4 inline-flex w-full items-center justify-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-200"
            >
              <Play className="h-3.5 w-3.5" />
              <span>{isAssessing ? 'Running Assessment...' : 'Run Scheduled Check Now'}</span>
            </button>
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left: YAML Editor & Validation */}
        <section className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-6 flex flex-col dark:bg-[#111827] dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-4 dark:border-slate-800/70">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">config.yaml Builder</h2>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleCopyYaml}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
              >
                <Copy className="h-3.5 w-3.5" />
                <span>{copied ? 'Copied' : 'Copy YAML'}</span>
              </button>
              <button
                type="button"
                onClick={handleValidate}
                className="rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                Validate YAML
              </button>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-3 gap-3 text-xs">
            <label className="block">
              <span className="font-medium text-slate-700 dark:text-slate-300">Max Crawl Depth</span>
              <input
                type="number"
                min={0}
                max={10}
                value={maxDepth}
                onChange={(e) => setMaxDepth(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-slate-900 tabular-nums dark:border-slate-700 dark:text-slate-100"
              />
            </label>
            <label className="block">
              <span className="font-medium text-slate-700 dark:text-slate-300">Max Requests</span>
              <input
                type="number"
                min={1}
                max={5000}
                value={maxRequests}
                onChange={(e) => setMaxRequests(Number(e.target.value))}
                className="mt-1 w-full rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-slate-900 tabular-nums dark:border-slate-700 dark:text-slate-100"
              />
            </label>
            <label className="flex items-end pb-1.5 gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={aiEnabled}
                onChange={(e) => setAiEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-slate-900 dark:border-slate-700 dark:text-slate-100"
              />
              <span className="font-medium text-slate-700 dark:text-slate-300">Enable CLI AI</span>
            </label>
          </div>

          {validationState && (
            <div
              className={`mt-4 rounded-md border px-4 py-3 text-xs ${
                validationState.valid
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:bg-emerald-950/35 dark:border-emerald-800/60 dark:text-emerald-300' : 'border-red-200 bg-red-50 text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400'
              }`}
            >
              <div className="flex items-center gap-2 font-semibold">
                {validationState.valid ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                ) : (
                  <ShieldAlert className="h-4 w-4 text-red-600 dark:text-red-400" />
                )}
                <span>
                  {validationState.valid
                    ? 'Configuration passed schema validation.'
                    : 'Configuration validation failed.'}
                </span>
              </div>
              {validationState.errors.map((err, i) => (
                <p key={i} className="mt-1 font-mono">
                  • {err}
                </p>
              ))}
              {validationState.warnings.map((warn, i) => (
                <p key={i} className="mt-1 text-amber-800 dark:text-amber-300">
                  Warning: {warn}
                </p>
              ))}
            </div>
          )}

          <textarea
            aria-label="YAML configuration editor"
            value={yamlText}
            onChange={(e) => {
              setYamlText(e.target.value);
              setValidationState(null);
            }}
            rows={16}
            spellCheck={false}
            className="mt-4 w-full flex-1 rounded-md border border-slate-300 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-100 focus:border-slate-900 focus:outline-none dark:border-slate-700"
          />
        </section>

        {/* Right: AI Providers Matrix & Notification Sanitization */}
        <div className="lg:col-span-5 space-y-6">
          <section className="rounded-lg border border-slate-200 bg-white p-6 dark:bg-[#111827] dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 border-b border-slate-100 pb-3 dark:border-slate-800/70 dark:text-slate-100">
              Supported AI Providers (Env-Only Credentials)
            </h2>
            <div className="mt-3 divide-y divide-slate-100 text-xs dark:divide-slate-800/70">
              {AI_PROVIDER_CATALOG.map((p) => (
                <div key={p.id} className="py-2.5 flex items-start justify-between gap-3">
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{p.label}</div>
                    <div className="text-slate-500 mt-0.5 dark:text-slate-400">{p.notes}</div>
                  </div>
                  <div className="text-right shrink-0 font-mono text-slate-700 dark:text-slate-300">
                    <div>{p.defaultModel}</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">{p.envVar}</div>
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-lg border border-slate-200 bg-white p-6 dark:bg-[#111827] dark:border-slate-800">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3 dark:border-slate-800/70">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Notification Channels</h2>
              <Bell className="h-4 w-4 text-slate-400" />
            </div>

            <div className="mt-4 grid grid-cols-3 gap-3 text-xs">
              {(
                [
                  ['emailEnabled', 'SMTP Email'],
                  ['slackEnabled', 'Slack Webhook'],
                  ['discordEnabled', 'Discord Webhook'],
                ] as const
              ).map(([field, label]) => (
                <label
                  key={field}
                  className="flex cursor-pointer items-center gap-2 rounded-md border border-slate-200 px-3 py-2 hover:bg-slate-50 dark:hover:bg-slate-800/60 dark:border-slate-800"
                >
                  <input
                    type="checkbox"
                    checked={notifications[field]}
                    onChange={(e) =>
                      setNotifications({ ...notifications, [field]: e.target.checked })
                    }
                    className="h-3.5 w-3.5 rounded border-slate-300 text-slate-900 dark:border-slate-700 dark:text-slate-100"
                  />
                  <span className="font-medium text-slate-800 dark:text-slate-200">{label}</span>
                </label>
              ))}
            </div>

            <div className="mt-4">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Sanitized Notification Payload Preview
              </div>
              <pre className="mt-1.5 overflow-x-auto rounded-md bg-slate-900 p-3 font-mono text-xs leading-relaxed text-slate-100 dark:bg-blue-600">
                {notifPreview}
              </pre>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
