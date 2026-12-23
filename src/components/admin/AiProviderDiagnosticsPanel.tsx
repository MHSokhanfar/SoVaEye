import {
  Activity,
  KeyRound,
  Lock,
  Plus,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Button, Panel, PanelHeader, StatusIndicator, type StatusTone } from '../ui';
import type {
  AiProviderDefinitionDto,
  AiProviderDiagnosticsDto,
  ManagedAiProviderType,
} from './adminTypes';

const PROVIDER_ORDER: readonly ManagedAiProviderType[] = [
  'openai',
  'anthropic',
  'xai',
  'gemini',
  'ollama',
];

function getRuntimeTone(diagnostics: AiProviderDiagnosticsDto): {
  label: string;
  tone: StatusTone;
} {
  const { runtime } = diagnostics;
  if (runtime.ready) {
    if (runtime.healthStatus === 'test_successful') {
      return { label: 'Active & Verified', tone: 'success' };
    }
    if (runtime.source === 'legacy_env_gemini') {
      return { label: 'Env Fallback Active', tone: 'info' };
    }
    return { label: 'Active (Untested)', tone: 'warning' };
  }
  if (runtime.reasonCode === 'DEFAULT_PROVIDER_UNHEALTHY') {
    return { label: 'Blocked (Unhealthy Default)', tone: 'danger' };
  }
  return { label: 'Not Configured', tone: 'neutral' };
}

export interface AiProviderDiagnosticsPanelProps {
  diagnostics: AiProviderDiagnosticsDto;
  catalog: Record<ManagedAiProviderType, AiProviderDefinitionDto>;
  canManage: boolean;
  rotatingKeys: boolean;
  onRotateKeys: () => void;
  onQuickAddProvider: (providerType: ManagedAiProviderType) => void;
}

export function AiProviderDiagnosticsPanel({
  diagnostics,
  catalog,
  canManage,
  rotatingKeys,
  onRotateKeys,
  onQuickAddProvider,
}: AiProviderDiagnosticsPanelProps) {
  const { runtime, vault, networkPolicy, providersByType } = diagnostics;
  const runtimeBadge = getRuntimeTone(diagnostics);

  const sourceLabel =
    runtime.source === 'managed_provider'
      ? 'Managed Default Provider (AES-256-GCM)'
      : runtime.source === 'legacy_env_gemini'
        ? 'Legacy Server Env (GEMINI_API_KEY)'
        : 'None';

  return (
    <div className="space-y-4" data-testid="ai-provider-diagnostics-panel">
      {/* Secret Vault Status Strip */}
      {!vault.persistentStorageEnabled ? (
        <div
          role="alert"
          data-testid="vault-disabled-banner"
          className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/30 dark:text-amber-200"
        >
          <div className="flex items-start gap-3">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
            <div className="space-y-1">
              <div className="font-semibold">
                Encrypted API-Key Persistence Disabled (Fail-Closed Secret Policy)
              </div>
              <p className="leading-relaxed opacity-90">
                {vault.configurationError ||
                  'SOVAEYE_PROVIDER_SECRET_KEY is not configured with a valid 32-byte key (64 hex chars or 44-char base64) on the server to persist encrypted cloud API keys.'}{' '}
                Local <span className="font-semibold">Ollama</span> without an API key remains
                available.
              </p>
            </div>
          </div>
        </div>
      ) : (
        <div
          data-testid="vault-enabled-banner"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-200 bg-emerald-50/70 px-4 py-3 text-xs text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/25 dark:text-emerald-200"
        >
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
            <span>
              Server-side <span className="font-mono font-semibold">AES-256-GCM</span> secret
              vault active · Key fingerprint{' '}
              <span className="font-mono">{vault.keyFingerprint}</span> · Master key external to
              SQLite · External KMS not integrated.
            </span>
          </div>
          {canManage && vault.previousKeyConfigured && (
            <Button
              variant="secondary"
              size="sm"
              loading={rotatingKeys}
              icon={<KeyRound className="h-3.5 w-3.5" />}
              onClick={onRotateKeys}
            >
              Rotate Encrypted Keys
            </Button>
          )}
        </div>
      )}

      {/* Unified Runtime Consumption & Transport Policy Panel (Hairline Dividers, Zero Nested Cards) */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Runtime Consumption & Security Diagnostics"
            description="Authoritative resolution used by POST /api/ai/analyze and server-side transport boundaries across all five AI providers."
            actions={<StatusIndicator label={runtimeBadge.label} tone={runtimeBadge.tone} />}
          />
        </div>

        <div className="grid divide-y divide-slate-200 lg:grid-cols-2 lg:divide-x lg:divide-y-0 dark:divide-slate-800">
          {/* Active Runtime Target */}
          <div className="p-5" data-testid="ai-runtime-resolution-section">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <Activity className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
              <span>Active Runtime Target (POST /api/ai/analyze)</span>
            </div>

            <dl className="mt-3 grid grid-cols-1 gap-x-6 gap-y-2.5 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Resolution Source</dt>
                <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                  {sourceLabel}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Resolved Provider</dt>
                <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                  {runtime.providerName ?? 'None active'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Active Model</dt>
                <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                  {runtime.model ?? '—'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Endpoint</dt>
                <dd className="mt-0.5 truncate font-mono text-slate-700 dark:text-slate-300">
                  {runtime.baseUrl ?? '—'}
                </dd>
              </div>
            </dl>

            <p className="mt-3 border-t border-slate-100 pt-2.5 text-xs leading-relaxed text-slate-600 dark:border-slate-800/70 dark:text-slate-400">
              {runtime.reason}
            </p>
          </div>

          {/* Transport & SSRF Security Policy */}
          <div className="p-5" data-testid="ai-network-policy-section">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <Lock className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
              <span>Transport, TLS &amp; SSRF Guardrails</span>
            </div>

            <dl className="mt-3 grid grid-cols-1 gap-x-6 gap-y-2.5 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Cloud Transport</dt>
                <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                  HTTPS-only · Strict TLS · 0 Redirects
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Ollama Network Scope</dt>
                <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                  {networkPolicy.ollamaLanAllowed
                    ? 'Loopback + RFC1918 LAN enabled'
                    : 'Loopback only (127.0.0.1 / localhost / ::1)'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Custom Cloud Gateways</dt>
                <dd className="mt-0.5 font-mono text-slate-700 dark:text-slate-300">
                  {networkPolicy.extraAllowedCloudHosts.length > 0
                    ? networkPolicy.extraAllowedCloudHosts.join(', ')
                    : 'Default vendor hosts only'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Secret Storage</dt>
                <dd className="mt-0.5 font-mono text-slate-700 dark:text-slate-300">
                  {vault.persistentStorageEnabled
                    ? `AES-256-GCM (fp:${vault.keyFingerprint})`
                    : 'Fail-closed (key missing)'}
                </dd>
              </div>
            </dl>

            <p className="mt-3 border-t border-slate-100 pt-2.5 text-[11px] leading-relaxed text-slate-500 dark:border-slate-800/70 dark:text-slate-400">
              {diagnostics.verificationNotice}
            </p>
          </div>
        </div>

        {/* 5-Provider Coverage Matrix */}
        <div className="border-t border-slate-200 dark:border-slate-800">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[740px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Supported Provider</th>
                  <th className="px-4 py-2.5">Default Model</th>
                  <th className="px-4 py-2.5">Auth &amp; Completion Transport</th>
                  <th className="px-4 py-2.5">Configured / Verified</th>
                  {canManage && <th className="px-4 py-2.5 text-right">Quick Setup</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {PROVIDER_ORDER.map((type) => {
                  const def = catalog[type];
                  const stats = providersByType[type];
                  if (!def) return null;
                  return (
                    <tr key={type} data-testid={`provider-coverage-row-${type}`}>
                      <td className="px-4 py-2.5">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          {def.displayName}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          {def.isLocalProvider ? 'Local / Private Runtime' : def.vendor}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-800 dark:text-slate-200">
                        {def.defaultModel}
                      </td>
                      <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">
                        <div className="font-mono text-[11px]">{def.authHeaderDescription}</div>
                        <div className="text-[11px] opacity-80">
                          {def.completionEndpointDescription ?? def.connectivityProbeDescription}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {stats.configured} configured ·{' '}
                        <span
                          className={
                            stats.healthy > 0
                              ? 'font-semibold text-emerald-700 dark:text-emerald-400'
                              : ''
                          }
                        >
                          {stats.healthy} verified
                        </span>
                        {stats.failed > 0 && (
                          <span className="text-red-600 dark:text-red-400">
                            {' · '}
                            {stats.failed} failed
                          </span>
                        )}
                      </td>
                      {canManage && (
                        <td className="px-4 py-2.5 text-right">
                          <Button
                            variant="ghost"
                            size="sm"
                            data-testid={`quick-add-${type}`}
                            icon={<Plus className="h-3 w-3" />}
                            onClick={() => onQuickAddProvider(type)}
                          >
                            Configure
                          </Button>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </Panel>
    </div>
  );
}
