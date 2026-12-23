import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Lock, RefreshCw, Save, ServerCog } from 'lucide-react';
import { useOperatorAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  ErrorState,
  Input,
  LoadingSkeleton,
  Panel,
  PanelHeader,
  Select,
  StatusIndicator,
} from '../ui';
import type { PlatformConfigDto } from './adminTypes';

export function PlatformConfigTab() {
  const { authHeaders, invalidateSession } = useOperatorAuth();
  const [config, setConfig] = useState<PlatformConfigDto | null>(null);
  const [orgName, setOrgName] = useState<string>('');
  const [defaultProfile, setDefaultProfile] = useState<'passive' | 'standard'>('passive');
  const [defaultFormat, setDefaultFormat] = useState<'html' | 'pdf' | 'json'>('html');

  const [loading, setLoading] = useState<boolean>(true);
  const [saving, setSaving] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [saveFeedback, setSaveFeedback] = useState<{
    tone: 'success' | 'error';
    text: string;
  } | null>(null);

  const fetchConfig = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch('/api/admin/platform-config', { headers: authHeaders });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Unable to load platform configuration.');
      }
      const dto = data as PlatformConfigDto;
      setConfig(dto);
      setOrgName(dto.editable.organizationDisplayName);
      setDefaultProfile(dto.editable.defaultAssessmentProfile);
      setDefaultFormat(dto.editable.defaultReportFormat);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load platform configuration.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession]);

  useEffect(() => {
    void fetchConfig();
  }, [fetchConfig]);

  const handleSave = async () => {
    if (!authHeaders) return;
    setSaving(true);
    setSaveFeedback(null);
    try {
      const resp = await fetch('/api/admin/platform-config', {
        method: 'PATCH',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          organizationDisplayName: orgName.trim(),
          defaultAssessmentProfile: defaultProfile,
          defaultReportFormat: defaultFormat,
        }),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setSaveFeedback({
          tone: 'error',
          text: data?.error || 'Unable to update editable settings.',
        });
        return;
      }
      setSaveFeedback({
        tone: 'success',
        text: 'Editable platform defaults saved to SQLite and audited.',
      });
      await fetchConfig();
    } finally {
      setSaving(false);
    }
  };

  if (loading && !config) {
    return <LoadingSkeleton rows={5} />;
  }

  if (error || !config) {
    return (
      <ErrorState
        message={error ?? 'Configuration payload unavailable.'}
        onRetry={() => void fetchConfig()}
      />
    );
  }

  return (
    <div className="space-y-5" data-testid="admin-platform-config-tab">
      {saveFeedback && (
        <div
          role={saveFeedback.tone === 'error' ? 'alert' : 'status'}
          data-testid="platform-config-feedback"
          className={`flex items-center gap-2 rounded-lg border px-4 py-3 text-xs ${
            saveFeedback.tone === 'success'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
              : 'border-red-200 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200'
          }`}
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{saveFeedback.text}</span>
        </div>
      )}

      {/* 1. Editable Settings */}
      <Panel>
        <PanelHeader
          title="1. Editable Platform Defaults"
          description="Persisted in SQLite app_settings and audited on change. Does not weaken security guardrails."
          actions={
            <div className="flex items-center gap-2">
              <Badge tone="info">Editable via GUI</Badge>
              <Button
                variant="secondary"
                size="sm"
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                onClick={() => void fetchConfig()}
              >
                Reload
              </Button>
            </div>
          }
        />

        <div className="mt-4 grid gap-4 md:grid-cols-3">
          <Input
            id="admin-cfg-org-name"
            label="Organization Display Name"
            value={orgName}
            onChange={(e) => setOrgName(e.target.value)}
            hint="Displayed on governance metadata (2–80 chars)."
          />
          <Select
            id="admin-cfg-default-profile"
            label="Default Assessment Profile"
            value={defaultProfile}
            onChange={(e) =>
              setDefaultProfile(e.target.value as 'passive' | 'standard')
            }
            hint="Non-destructive read-only assessment default."
          >
            <option value="passive">Passive (Zero Active Probes)</option>
            <option value="standard">Standard (Authorized Safe Checks)</option>
          </Select>
          <Select
            id="admin-cfg-default-format"
            label="Default Report Export Format"
            value={defaultFormat}
            onChange={(e) =>
              setDefaultFormat(e.target.value as 'html' | 'pdf' | 'json')
            }
            hint="Preferred report format for operator downloads."
          >
            <option value="html">HTML Report</option>
            <option value="pdf">PDF Executive Report</option>
            <option value="json">Structured JSON</option>
          </Select>
        </div>

        <div className="mt-4 flex justify-end">
          <Button
            variant="primary"
            size="sm"
            data-testid="save-platform-config-btn"
            loading={saving}
            icon={<Save className="h-3.5 w-3.5" />}
            onClick={() => void handleSave()}
          >
            Save Editable Settings
          </Button>
        </div>
      </Panel>

      {/* 2. Environment-Managed Settings */}
      <Panel>
        <PanelHeader
          title="2. Environment-Managed Runtime Settings"
          description="Controlled strictly by server environment variables at boot. Cannot be overwritten from the browser."
          actions={<Badge tone="warning">Environment-Managed (Read-Only)</Badge>}
        />
        <dl className="mt-4 grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
          {[
            ['NODE_ENV', config.environmentManaged.nodeEnv],
            ['Server Port', String(config.environmentManaged.port)],
            [
              'Max Concurrent Assessments',
              String(config.environmentManaged.maxConcurrentAssessments),
            ],
            [
              'Per-Assessment Timeout',
              `${config.environmentManaged.assessmentTimeoutMs} ms`,
            ],
            ['Data Retention Policy', `${config.environmentManaged.retentionDays} days`],
            [
              'Require Auth for All APIs',
              config.environmentManaged.requireAuthForAllApis ? 'Enforced' : 'Protected routes only',
            ],
            [
              'Source Browser Enabled',
              config.environmentManaged.enableSourceBrowser ? 'Enabled' : 'Disabled',
            ],
            [
              'Operator Passcode Env',
              config.environmentManaged.operatorPasscodeConfigured
                ? 'Configured'
                : 'Dev Ephemeral',
            ],
            [
              'Provider Secret Master Key',
              config.environmentManaged.providerSecretKeyValid
                ? 'Configured & Valid (32-byte)'
                : config.environmentManaged.providerSecretKeyConfigured
                  ? 'Configured (Invalid Format)'
                  : 'Unset (Fail-Closed)',
            ],
            [
              'Ollama Private LAN Policy',
              config.environmentManaged.ollamaLanEnabled
                ? 'Allowed (RFC1918 IPv4)'
                : 'Loopback Only (Default)',
            ],
            [
              'Extra Allowed Cloud AI Hosts',
              String(config.environmentManaged.extraAllowedAiHostsCount),
            ],
          ].map(([label, value]) => (
            <div
              key={label}
              className="rounded-md border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 dark:border-slate-800 dark:bg-[#0D1424]"
            >
              <dt className="flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                <ServerCog className="h-3 w-3" /> {label}
              </dt>
              <dd className="mt-1 font-mono font-medium text-slate-900 dark:text-slate-100">
                {value}
              </dd>
            </div>
          ))}
        </dl>
      </Panel>

      {/* 3. Read-Only System Invariants */}
      <Panel>
        <PanelHeader
          title="3. Read-Only System Architecture & Catalog Invariants"
          description="Immutable platform architecture and authoritative verification baselines."
          actions={<Badge tone="neutral">Read-Only System</Badge>}
        />
        <dl className="mt-4 grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
          {[
            ['Operational Classification', config.classification],
            ['Persistence Engine', config.readOnlySystem.storageEngine],
            ['SQLite Schema Version', `v${config.readOnlySystem.schemaVersion}`],
            ['Web & API Security Scanners', config.readOnlySystem.webApiScanners],
            ['Enterprise Assessment Modules', config.readOnlySystem.enterpriseModules],
            ['Base Infrastructure Adapters', config.readOnlySystem.baseInfrastructureAdapters],
            ['AI Secret Encryption', config.readOnlySystem.secretEncryptionAlgorithm],
            [
              'Simulation Provenance Banner',
              config.readOnlySystem.simulationBannerEnforced ? 'Always Enforced' : 'Off',
            ],
            [
              'Configured AI Providers',
              `${config.readOnlySystem.configuredAiProvidersCount} (Default: ${config.readOnlySystem.defaultAiProvider ?? 'None'})`,
            ],
          ].map(([label, value]) => (
            <div
              key={label}
              className="rounded-md border border-slate-200 px-3.5 py-2.5 dark:border-slate-800"
            >
              <dt className="flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                <Lock className="h-3 w-3" /> {label}
              </dt>
              <dd className="mt-1 font-medium text-slate-900 dark:text-slate-100">{value}</dd>
            </div>
          ))}
        </dl>
      </Panel>

      {/* 4. Planned / Unsupported Capabilities */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="4. Planned & Unsupported Enterprise Capabilities"
            description="Explicit scope boundaries so operators never mistake post-pilot roadmap items for active controls."
            actions={<Badge tone="neutral">Not Active in Pilot-Ready</Badge>}
          />
        </div>
        <div className="divide-y divide-slate-200 text-xs dark:divide-slate-800">
          {config.plannedOrUnsupported.map((item) => (
            <div
              key={item.id}
              className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5"
            >
              <div>
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {item.name}
                </div>
                <p className="mt-0.5 text-slate-500 dark:text-slate-400">{item.note}</p>
              </div>
              <StatusIndicator
                label={item.status === 'planned' ? 'Planned' : 'Unsupported'}
                tone={item.status === 'planned' ? 'warning' : 'neutral'}
              />
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
