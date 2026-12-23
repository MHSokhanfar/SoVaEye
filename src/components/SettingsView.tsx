import { useCallback, useEffect, useState } from 'react';
import {
  Database,
  Download,
  Lock,
  LogOut,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { useOperatorAuth } from '../context/OperatorAuthContext';
import { ConfigView } from './ConfigView';
import type {
  AIProviderId,
  AssessmentProfile,
  PluginDescriptor,
  ScanReport,
  ScheduleSettings,
  ScheduledAuthorizationRecord,
} from '../types/sovaeye';
import {
  Button,
  ErrorState,
  PageHeader,
  Panel,
  PanelHeader,
  PermissionDeniedState,
  StatusIndicator,
  Tabs,
} from './ui';

interface SettingsViewProps {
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

interface DiagnosticsPayload {
  app?: string;
  version?: string;
  classification?: string;
  uptimeSeconds?: number;
  database?: {
    schemaVersion?: number;
    integrityOk?: boolean;
    tableCounts?: Record<string, number>;
  };
  concurrency?: {
    activeAssessments?: number;
    maxConcurrentAssessments?: number;
    activeSimulations?: number;
    maxConcurrentSimulations?: number;
  };
  [key: string]: unknown;
}

export function SettingsView(props: SettingsViewProps) {
  const { theme, setTheme } = useTheme();
  const { authToken, authHeaders, operatorId, authStatus, openAuthModal, signOut, invalidateSession } =
    useOperatorAuth();

  const [subTab, setSubTab] = useState<'preferences' | 'schedule_yaml' | 'diagnostics'>(
    'preferences'
  );
  const [health, setHealth] = useState<{ status?: string; uptimeSeconds?: number } | null>(null);
  const [readiness, setReadiness] = useState<{
    ready?: boolean;
    checks?: Record<string, unknown>;
  } | null>(null);
  const [diagnostics, setDiagnostics] = useState<DiagnosticsPayload | null>(null);
  const [diagLoading, setDiagLoading] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [opsNotice, setOpsNotice] = useState<string | null>(null);
  const [creatingBackup, setCreatingBackup] = useState(false);
  const [exportingConfig, setExportingConfig] = useState(false);

  const loadDiagnostics = useCallback(async () => {
    setDiagLoading(true);
    setDiagError(null);
    try {
      const [hResp, rResp] = await Promise.all([fetch('/api/health'), fetch('/api/ready')]);
      if (hResp.ok) setHealth(await hResp.json());
      if (rResp.ok) setReadiness(await rResp.json());

      if (authHeaders) {
        const dResp = await fetch('/api/ops/diagnostics', { headers: authHeaders });
        if (dResp.status === 401) {
          invalidateSession();
          setDiagnostics(null);
        } else if (dResp.ok) {
          setDiagnostics(await dResp.json());
        } else {
          const err = await dResp.json().catch(() => ({}));
          setDiagError(err?.error || `Diagnostics request failed (HTTP ${dResp.status}).`);
        }
      } else {
        setDiagnostics(null);
      }
    } catch {
      setDiagError('Unable to reach backend operational endpoints.');
    } finally {
      setDiagLoading(false);
    }
  }, [authHeaders, invalidateSession]);

  useEffect(() => {
    if (subTab === 'diagnostics') {
      void loadDiagnostics();
    }
  }, [subTab, loadDiagnostics]);

  const handleCreateBackup = async () => {
    if (!authHeaders) return;
    setCreatingBackup(true);
    setOpsNotice(null);
    setDiagError(null);
    try {
      const resp = await fetch('/api/ops/backup', {
        method: 'POST',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ label: 'settings-ui' }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data?.error || `Backup failed (HTTP ${resp.status}).`);
      }
      setOpsNotice(
        `Verified SQLite backup created: ${data.manifest?.fileName || data.manifest?.backupId} (SHA-256: ${String(
          data.manifest?.sha256 || ''
        ).slice(0, 16)}...)`
      );
      await loadDiagnostics();
    } catch (err) {
      setDiagError(err instanceof Error ? err.message : 'Backup failed.');
    } finally {
      setCreatingBackup(false);
    }
  };

  const handleExportSanitizedConfig = async () => {
    if (!authHeaders) return;
    setExportingConfig(true);
    setOpsNotice(null);
    setDiagError(null);
    try {
      const resp = await fetch('/api/ops/config-export', { headers: authHeaders });
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new Error(err?.error || `Export failed (HTTP ${resp.status}).`);
      }
      const data = await resp.json();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'sovaeye_sanitized_config.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setOpsNotice('Exported secret-free configuration snapshot (zero credential values included).');
    } catch (err) {
      setDiagError(err instanceof Error ? err.message : 'Config export failed.');
    } finally {
      setExportingConfig(false);
    }
  };

  return (
    <div className="space-y-6" data-testid="settings-workspace">
      <PageHeader
        title="Settings & Operational Configuration"
        description="Configure interface theme, manage in-memory operator authentication, schedule authorized recurring scans, validate YAML configs, and run SQLite operational diagnostics."
        breadcrumbs={[{ label: 'Governance' }, { label: 'Settings' }]}
      />

      <Tabs
        ariaLabel="Settings sections"
        activeId={subTab}
        onChange={setSubTab}
        options={[
          { id: 'preferences', label: 'Appearance & Session' },
          { id: 'schedule_yaml', label: 'Schedules, Authorization & YAML' },
          { id: 'diagnostics', label: 'Diagnostics & Backups' },
        ]}
      />

      {subTab === 'preferences' && (
        <div className="grid gap-6 lg:grid-cols-2">
          {/* Theme Preference */}
          <Panel>
            <PanelHeader
              title="Interface Theme"
              description="Refined dark theme is the primary enterprise experience; switch to light theme at any time."
            />
            <div className="mt-4 grid grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setTheme('dark')}
                data-testid="settings-theme-dark"
                className={`flex items-center gap-3 rounded-lg border p-4 text-left transition-colors ${
                  theme === 'dark'
                    ? 'border-blue-500 bg-blue-50/60 dark:border-blue-500 dark:bg-blue-950/30'
                    : 'border-slate-200 hover:border-slate-300 dark:border-slate-800 dark:hover:border-slate-700'
                }`}
              >
                <Moon className="h-5 w-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
                <div>
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Dark Theme
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    Primary SOC operations palette
                  </div>
                </div>
              </button>

              <button
                type="button"
                onClick={() => setTheme('light')}
                data-testid="settings-theme-light"
                className={`flex items-center gap-3 rounded-lg border p-4 text-left transition-colors ${
                  theme === 'light'
                    ? 'border-blue-500 bg-blue-50/60 dark:border-blue-500 dark:bg-blue-950/30'
                    : 'border-slate-200 hover:border-slate-300 dark:border-slate-800 dark:hover:border-slate-700'
                }`}
              >
                <Sun className="h-5 w-5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
                <div>
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Light Theme
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    Complementary high-contrast light mode
                  </div>
                </div>
              </button>
            </div>
          </Panel>

          {/* Operator Session Controls */}
          <Panel>
            <PanelHeader
              title="Enterprise Session & Security Posture"
              description="Sessions use HttpOnly cookies with server-stored SHA-256 digests and in-memory CSRF tokens; no credentials are persisted in browser storage."
            />
            <div className="mt-4 space-y-4">
              <div className="flex items-center justify-between rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-xs dark:border-slate-800 dark:bg-[#0D1424]">
                <div className="flex items-center gap-2.5">
                  {authToken ? (
                    <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <Lock className="h-4 w-4 text-slate-400" />
                  )}
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      {authToken && operatorId
                        ? `Signed in as @${operatorId}`
                        : 'No active enterprise session'}
                    </div>
                    <div className="text-slate-500 dark:text-slate-400">
                      Mode: {authStatus?.bootstrapped ? 'Enterprise IAM & RBAC' : 'Bootstrap Required'} · Classification: Pilot-Ready
                    </div>
                  </div>
                </div>
                <StatusIndicator
                  label={authToken ? 'Authenticated' : 'Locked'}
                  tone={authToken ? 'success' : 'neutral'}
                />
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {authToken ? (
                  <Button
                    variant="danger"
                    size="sm"
                    icon={<LogOut className="h-3.5 w-3.5" />}
                    onClick={() => void signOut()}
                  >
                    Sign Out Session
                  </Button>
                ) : (
                  <Button variant="primary" size="sm" onClick={openAuthModal}>
                    Sign In as Operator
                  </Button>
                )}
              </div>
            </div>
          </Panel>
        </div>
      )}

      {subTab === 'schedule_yaml' && <ConfigView {...props} />}

      {subTab === 'diagnostics' && (
        <div className="space-y-5">
          <div className="grid gap-4 md:grid-cols-2">
            <Panel>
              <PanelHeader
                title="Service Health"
                description="GET /api/health liveness probe"
                actions={
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={diagLoading}
                    icon={<RefreshCw className="h-3.5 w-3.5" />}
                    onClick={() => void loadDiagnostics()}
                  >
                    Check Now
                  </Button>
                }
              />
              <div className="mt-3 flex items-center justify-between text-xs text-slate-600 dark:text-slate-300">
                <span>Status</span>
                <StatusIndicator
                  label={health?.status === 'ok' ? 'Healthy' : 'Unknown'}
                  tone={health?.status === 'ok' ? 'success' : 'warning'}
                />
              </div>
              <div className="mt-2 flex items-center justify-between text-xs text-slate-600 dark:text-slate-300">
                <span>Uptime</span>
                <span className="font-mono tabular-nums">
                  {typeof health?.uptimeSeconds === 'number' ? `${health.uptimeSeconds}s` : '—'}
                </span>
              </div>
            </Panel>

            <Panel>
              <PanelHeader
                title="Readiness & SQLite Migrations"
                description="GET /api/ready database check"
              />
              <div className="mt-3 flex items-center justify-between text-xs text-slate-600 dark:text-slate-300">
                <span>Ready for Traffic</span>
                <StatusIndicator
                  label={readiness?.ready ? 'Ready' : 'Not Ready'}
                  tone={readiness?.ready ? 'success' : 'danger'}
                />
              </div>
              <div className="mt-2 flex items-center justify-between text-xs text-slate-600 dark:text-slate-300">
                <span>Database / Migrations</span>
                <span className="font-mono">
                  {String(readiness?.checks?.database ?? '—')} /{' '}
                  {String(readiness?.checks?.migrations ?? '—')}
                </span>
              </div>
            </Panel>
          </div>

          {opsNotice && (
            <div className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs text-emerald-900 dark:border-emerald-800/60 dark:bg-emerald-950/30 dark:text-emerald-200">
              {opsNotice}
            </div>
          )}
          {diagError && <ErrorState message={diagError} onRetry={() => void loadDiagnostics()} />}

          {!authToken ? (
            <PermissionDeniedState
              title="Operator Authentication Required for Protected Diagnostics & Backups"
              description="Sign in to inspect SQLite table metrics (GET /api/ops/diagnostics), trigger verified database backups (POST /api/ops/backup), or export secret-free configuration snapshots."
              onAuthenticate={openAuthModal}
            />
          ) : (
            <Panel>
              <PanelHeader
                title="Protected Runtime Diagnostics & Maintenance"
                description="Live SQLite WAL persistence metrics, bounded concurrency status, and secret-free operational tools."
                actions={
                  <>
                    <Button
                      variant="secondary"
                      size="sm"
                      loading={exportingConfig}
                      icon={<Download className="h-3.5 w-3.5" />}
                      onClick={() => void handleExportSanitizedConfig()}
                    >
                      Export Sanitized Config
                    </Button>
                    <Button
                      variant="primary"
                      size="sm"
                      loading={creatingBackup}
                      icon={<Database className="h-3.5 w-3.5" />}
                      onClick={() => void handleCreateBackup()}
                    >
                      Create Verified Backup
                    </Button>
                  </>
                }
              />
              {diagnostics ? (
                <pre className="mt-4 max-h-96 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-4 font-mono text-xs text-slate-800 dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-200">
                  {JSON.stringify(diagnostics, null, 2)}
                </pre>
              ) : (
                <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
                  Loading protected diagnostics...
                </p>
              )}
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
