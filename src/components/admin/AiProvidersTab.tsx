import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Edit3,
  Eye,
  Plus,
  RefreshCw,
  Star,
  Trash2,
  Wifi,
  XCircle,
} from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import {
  Button,
  ConfirmDialog,
  DataTableContainer,
  EmptyState,
  ErrorState,
  LoadingSkeleton,
  Panel,
  PanelHeader,
  StatMetric,
  StatusIndicator,
  type StatusTone,
} from '../ui';
import { AiProviderDiagnosticsPanel } from './AiProviderDiagnosticsPanel';
import {
  AiProviderFormModal,
  type ProviderFormState,
} from './AiProviderFormModal';
import type {
  AiProviderDefinitionDto,
  AiProviderDiagnosticsDto,
  AiProvidersSummaryDto,
  ManagedAiProviderDto,
  ManagedAiProviderType,
  ProviderConnectionStatus,
  ProviderConnectivityResultDto,
} from './adminTypes';

function formatHealthStatus(status: ProviderConnectionStatus): {
  label: string;
  tone: StatusTone;
} {
  switch (status) {
    case 'test_successful':
      return { label: 'Connected', tone: 'success' };
    case 'untested':
      return { label: 'Untested', tone: 'neutral' };
    case 'invalid_credentials':
      return { label: 'Invalid Credentials', tone: 'danger' };
    case 'rate_limited':
      return { label: 'Rate Limited', tone: 'warning' };
    case 'model_unavailable':
      return { label: 'Model Unavailable', tone: 'warning' };
    case 'timeout':
      return { label: 'Timed Out', tone: 'warning' };
    case 'unsupported_endpoint':
      return { label: 'Unsupported Endpoint', tone: 'danger' };
    case 'provider_unavailable':
      return { label: 'Provider Unavailable', tone: 'danger' };
    case 'config_invalid':
      return { label: 'Config Invalid', tone: 'danger' };
    default:
      return { label: 'Connection Failed', tone: 'danger' };
  }
}

function formatIsoShort(iso: string | null): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

function buildInitialFormState(
  catalog: Record<ManagedAiProviderType, AiProviderDefinitionDto>,
  existing?: ManagedAiProviderDto | null,
  preferredType: ManagedAiProviderType = 'openai'
): ProviderFormState {
  if (existing) {
    const def = catalog[existing.providerType];
    const suggestedIds = new Set(def?.suggestedModels.map((m) => m.id) ?? []);
    const allKnown = new Set([...suggestedIds, ...existing.discoveredModels]);
    const isCustom = Boolean(existing.customModelId) || !allKnown.has(existing.model);
    return {
      name: existing.name,
      providerType: existing.providerType,
      baseUrl: existing.baseUrl,
      model: isCustom ? def?.defaultModel ?? existing.model : existing.model,
      customModelId: existing.customModelId ?? (isCustom ? existing.model : ''),
      apiKey: '',
      clearApiKey: false,
      timeoutMs: String(existing.timeoutMs),
      maxOutputTokens: String(existing.maxOutputTokens),
      temperature:
        existing.parameters.temperature !== undefined &&
        existing.parameters.temperature !== null
          ? String(existing.parameters.temperature)
          : '',
      topP:
        existing.parameters.topP !== undefined && existing.parameters.topP !== null
          ? String(existing.parameters.topP)
          : '',
      enabled: existing.enabled,
      isDefault: existing.isDefault,
    };
  }

  const def = catalog[preferredType] ?? catalog.openai;
  return {
    name: `${def.displayName} Primary`,
    providerType: def.type,
    baseUrl: def.defaultBaseUrl,
    model: def.defaultModel,
    customModelId: '',
    apiKey: '',
    clearApiKey: false,
    timeoutMs: String(def.defaultTimeoutMs),
    maxOutputTokens: String(def.defaultMaxOutputTokens),
    temperature: '',
    topP: '',
    enabled: true,
    isDefault: false,
  };
}

export function AiProvidersTab() {
  const { authHeaders, hasPermission, invalidateSession } = useAuth();
  const canManage = hasPermission('ai_providers.manage');

  const [providers, setProviders] = useState<ManagedAiProviderDto[]>([]);
  const [summary, setSummary] = useState<AiProvidersSummaryDto | null>(null);
  const [diagnostics, setDiagnostics] = useState<AiProviderDiagnosticsDto | null>(null);
  const [catalog, setCatalog] = useState<
    Record<ManagedAiProviderType, AiProviderDefinitionDto> | null
  >(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [bannerMsg, setBannerMsg] = useState<{
    tone: 'success' | 'error';
    text: string;
  } | null>(null);

  const [selectedProviderId, setSelectedProviderId] = useState<string | null>(null);
  const [busyProviderId, setBusyProviderId] = useState<string | null>(null);
  const [rotatingKeys, setRotatingKeys] = useState<boolean>(false);

  // Add / Edit modal state
  const [modalOpen, setModalOpen] = useState<boolean>(false);
  const [editingProvider, setEditingProvider] = useState<ManagedAiProviderDto | null>(null);
  const [form, setForm] = useState<ProviderFormState | null>(null);
  const [savingForm, setSavingForm] = useState<boolean>(false);
  const [testingDraft, setTestingDraft] = useState<boolean>(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [draftTestResult, setDraftTestResult] =
    useState<ProviderConnectivityResultDto | null>(null);

  // Delete confirmation dialog state
  const [deleteTarget, setDeleteTarget] = useState<ManagedAiProviderDto | null>(null);
  const [deleting, setDeleting] = useState<boolean>(false);

  const fetchProviders = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch('/api/ai-providers', {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || `Failed to load AI providers (HTTP ${resp.status}).`);
      }
      const list = Array.isArray(data.providers)
        ? (data.providers as ManagedAiProviderDto[])
        : [];
      setProviders(list);
      setSummary(data.summary ?? null);
      setDiagnostics(data.diagnostics ?? null);
      setCatalog(data.catalog ?? null);
      setSelectedProviderId((prev) =>
        prev && list.some((p) => p.id === prev) ? prev : list[0]?.id ?? null
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch AI provider inventory.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession]);

  useEffect(() => {
    void fetchProviders();
  }, [fetchProviders]);

  const selectedProvider = useMemo(
    () => providers.find((p) => p.id === selectedProviderId) ?? null,
    [providers, selectedProviderId]
  );

  const openAddModal = (preferredType: ManagedAiProviderType = 'openai') => {
    if (!catalog || !canManage) return;
    setEditingProvider(null);
    setForm(buildInitialFormState(catalog, null, preferredType));
    setFormError(null);
    setDraftTestResult(null);
    setModalOpen(true);
  };

  const openEditModal = (provider: ManagedAiProviderDto) => {
    if (!catalog || !canManage) return;
    setEditingProvider(provider);
    setForm(buildInitialFormState(catalog, provider));
    setFormError(null);
    setDraftTestResult(null);
    setModalOpen(true);
  };

  const handleProviderTypeChange = (nextType: ManagedAiProviderType) => {
    if (!catalog || !form || editingProvider) return;
    const def = catalog[nextType];
    setDraftTestResult(null);
    setFormError(null);
    setForm({
      ...form,
      providerType: nextType,
      name: `${def.displayName} Primary`,
      baseUrl: def.defaultBaseUrl,
      model: def.defaultModel,
      customModelId: '',
      timeoutMs: String(def.defaultTimeoutMs),
      maxOutputTokens: String(def.defaultMaxOutputTokens),
      topP: def.supportsTopP ? form.topP : '',
      apiKey: '',
      clearApiKey: false,
    });
  };

  const buildPayloadFromForm = (f: ProviderFormState) => {
    const def = catalog?.[f.providerType];
    const parameters: { temperature?: number; topP?: number } = {};
    if (def?.supportsTemperature && f.temperature.trim() !== '') {
      parameters.temperature = Number(f.temperature);
    }
    if (def?.supportsTopP && f.topP.trim() !== '') {
      parameters.topP = Number(f.topP);
    }
    const effectiveCustom = f.customModelId.trim();
    return {
      name: f.name.trim(),
      providerType: f.providerType,
      baseUrl: f.baseUrl.trim(),
      model: effectiveCustom || f.model.trim(),
      customModelId: effectiveCustom || null,
      timeoutMs: Number(f.timeoutMs),
      maxOutputTokens: Number(f.maxOutputTokens),
      parameters,
      enabled: f.enabled,
      ...(editingProvider ? {} : { isDefault: f.isDefault }),
      ...(f.clearApiKey
        ? { clearApiKey: true }
        : f.apiKey.trim()
          ? { apiKey: f.apiKey.trim() }
          : {}),
    };
  };

  const handleTestDraft = async () => {
    if (!authHeaders || !form || !canManage) return;
    setTestingDraft(true);
    setFormError(null);
    setDraftTestResult(null);
    try {
      const effectiveModel = form.customModelId.trim() || form.model.trim();
      const resp = await fetch('/api/ai-providers/test-draft', {
        method: 'POST',
        credentials: 'include',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          providerId: editingProvider?.id,
          providerType: form.providerType,
          baseUrl: form.baseUrl.trim(),
          model: effectiveModel,
          apiKey: form.apiKey.trim() || undefined,
          timeoutMs: Number(form.timeoutMs),
        }),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setFormError(data?.error || 'Connectivity test failed.');
        return;
      }
      setDraftTestResult(data.result as ProviderConnectivityResultDto);
    } catch {
      setFormError('Network error while contacting provider connectivity test endpoint.');
    } finally {
      setTestingDraft(false);
    }
  };

  const handleSaveProvider = async () => {
    if (!authHeaders || !form || !canManage) return;
    setSavingForm(true);
    setFormError(null);
    try {
      const payload = buildPayloadFromForm(form);
      const url = editingProvider
        ? `/api/ai-providers/${encodeURIComponent(editingProvider.id)}`
        : '/api/ai-providers';
      const method = editingProvider ? 'PUT' : 'POST';
      const resp = await fetch(url, {
        method,
        credentials: 'include',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setFormError(data?.error || 'Unable to save provider configuration.');
        return;
      }
      const saved = data.provider as ManagedAiProviderDto;
      setModalOpen(false);
      setBannerMsg({
        tone: 'success',
        text: editingProvider
          ? `Updated AI provider "${saved.name}".`
          : `Saved AI provider "${saved.name}". Run Test to verify live reachability and model availability.`,
      });
      setSelectedProviderId(saved.id);
      await fetchProviders();
    } catch {
      setFormError('Network error while saving AI provider configuration.');
    } finally {
      setSavingForm(false);
    }
  };

  const handleRunTest = async (provider: ManagedAiProviderDto, refreshModels = false) => {
    if (!authHeaders || !canManage) return;
    setBusyProviderId(provider.id);
    setBannerMsg(null);
    try {
      const endpoint = refreshModels
        ? `/api/ai-providers/${encodeURIComponent(provider.id)}/refresh-models`
        : `/api/ai-providers/${encodeURIComponent(provider.id)}/test`;
      const resp = await fetch(endpoint, {
        method: 'POST',
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setBannerMsg({
          tone: 'error',
          text: data?.error || 'Connectivity test failed.',
        });
        return;
      }
      const result = data.result as ProviderConnectivityResultDto;
      setBannerMsg({
        tone: result.checks.testSuccessful ? 'success' : 'error',
        text: result.message,
      });
      setSelectedProviderId(provider.id);
      await fetchProviders();
    } catch {
      setBannerMsg({ tone: 'error', text: 'Network error while testing AI provider.' });
    } finally {
      setBusyProviderId(null);
    }
  };

  const handleToggleEnabled = async (provider: ManagedAiProviderDto) => {
    if (!authHeaders || !canManage) return;
    setBusyProviderId(provider.id);
    setBannerMsg(null);
    try {
      const resp = await fetch(
        `/api/ai-providers/${encodeURIComponent(provider.id)}/enabled`,
        {
          method: 'POST',
          credentials: 'include',
          headers: { ...authHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: !provider.enabled }),
        }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setBannerMsg({ tone: 'error', text: data?.error || 'Failed to update status.' });
        return;
      }
      setBannerMsg({
        tone: 'success',
        text: `${provider.name} is now ${!provider.enabled ? 'enabled' : 'disabled'}.`,
      });
      await fetchProviders();
    } finally {
      setBusyProviderId(null);
    }
  };

  const handleSetDefault = async (provider: ManagedAiProviderDto) => {
    if (!authHeaders || !canManage) return;
    setBusyProviderId(provider.id);
    setBannerMsg(null);
    try {
      const resp = await fetch(
        `/api/ai-providers/${encodeURIComponent(provider.id)}/default`,
        {
          method: 'POST',
          credentials: 'include',
          headers: authHeaders,
        }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setBannerMsg({
          tone: 'error',
          text: data?.error || 'Unable to set default provider.',
        });
        return;
      }
      setBannerMsg({
        tone: 'success',
        text: `"${provider.name}" is now the active default AI runtime provider.`,
      });
      await fetchProviders();
    } finally {
      setBusyProviderId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!authHeaders || !deleteTarget || !canManage) return;
    setDeleting(true);
    try {
      const resp = await fetch(
        `/api/ai-providers/${encodeURIComponent(deleteTarget.id)}`,
        {
          method: 'DELETE',
          credentials: 'include',
          headers: authHeaders,
        }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setBannerMsg({ tone: 'error', text: data?.error || 'Delete failed.' });
        return;
      }
      setBannerMsg({
        tone: 'success',
        text: `Deleted AI provider "${deleteTarget.name}".`,
      });
      setDeleteTarget(null);
      await fetchProviders();
    } finally {
      setDeleting(false);
    }
  };

  const handleRotateKeys = async () => {
    if (!authHeaders || !canManage) return;
    setRotatingKeys(true);
    setBannerMsg(null);
    try {
      const resp = await fetch('/api/ai-providers/rotate-keys', {
        method: 'POST',
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setBannerMsg({ tone: 'error', text: data?.error || 'Key rotation failed.' });
        return;
      }
      setBannerMsg({
        tone: 'success',
        text: `Encryption key rotation complete: ${data.rotatedCount} re-encrypted, ${data.unchangedCount} already current, ${data.failedIds?.length ?? 0} failed.`,
      });
      await fetchProviders();
    } finally {
      setRotatingKeys(false);
    }
  };

  if (loading && !catalog) {
    return <LoadingSkeleton rows={5} />;
  }

  if (error) {
    return <ErrorState message={error} onRetry={() => void fetchProviders()} />;
  }

  return (
    <div className="space-y-5" data-testid="admin-ai-providers-tab">
      {/* Read-Only RBAC Notice for ai_providers.view without ai_providers.manage */}
      {!canManage && (
        <div
          data-testid="ai-providers-readonly-notice"
          className="flex items-center gap-2.5 rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs text-slate-600 dark:border-slate-800 dark:bg-[#111827] dark:text-slate-300"
        >
          <Eye className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
          <span>
            Read-only access (<span className="font-mono">ai_providers.view</span>). Modifying
            credentials, running connectivity probes, or rotating vault keys requires{' '}
            <span className="font-mono">ai_providers.manage</span>.
          </span>
        </div>
      )}

      {/* Feedback Banner */}
      {bannerMsg && (
        <div
          role={bannerMsg.tone === 'error' ? 'alert' : 'status'}
          data-testid="ai-provider-feedback-banner"
          className={`flex items-start justify-between gap-3 rounded-lg border px-4 py-3 text-xs ${
            bannerMsg.tone === 'success'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
              : 'border-red-200 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200'
          }`}
        >
          <div className="flex items-start gap-2">
            {bannerMsg.tone === 'success' ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            ) : (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            )}
            <span>{bannerMsg.text}</span>
          </div>
          <button
            type="button"
            onClick={() => setBannerMsg(null)}
            className="text-xs underline opacity-75 hover:opacity-100"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Configured Providers"
          value={summary?.total ?? providers.length}
          subtext={`${summary?.enabled ?? 0} enabled across 5 supported vendors`}
        />
        <StatMetric
          label="Verified Connected"
          value={summary?.healthy ?? 0}
          subtext={`${summary?.untested ?? 0} untested`}
          tone={(summary?.healthy ?? 0) > 0 ? 'success' : 'neutral'}
        />
        <StatMetric
          label="Failed Health Checks"
          value={summary?.failed ?? 0}
          subtext="Blocked from becoming default"
          tone={(summary?.failed ?? 0) > 0 ? 'danger' : 'neutral'}
        />
        <StatMetric
          label="Active Runtime Provider"
          value={(() => {
            const rt = diagnostics?.runtime;
            if (!rt?.ready) return 'None';
            if (rt.source === 'legacy_env_gemini') return 'Gemini (Env)';
            if (rt.providerType && catalog?.[rt.providerType]) {
              return catalog[rt.providerType].displayName;
            }
            return rt.providerName ?? summary?.defaultProviderName ?? 'Managed';
          })()}
          subtext={(() => {
            const rt = diagnostics?.runtime;
            if (!rt?.ready) return 'Configure and set default';
            if (rt.source === 'legacy_env_gemini') {
              return `GEMINI_API_KEY · ${rt.model ?? 'default'}`;
            }
            const namePrefix = rt.providerName ? `${rt.providerName} · ` : '';
            return `${namePrefix}${rt.model ?? 'default'}`;
          })()}
          tone={diagnostics?.runtime.ready ? 'accent' : 'neutral'}
        />
      </div>

      {/* Configured AI Providers Table */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Managed AI Provider Configurations"
            description="Single authoritative configuration store for OpenAI, Anthropic Claude, xAI Grok, Google Gemini, and Ollama."
            actions={
              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<RefreshCw className="h-3.5 w-3.5" />}
                  onClick={() => void fetchProviders()}
                >
                  Refresh
                </Button>
                {canManage && (
                  <Button
                    variant="primary"
                    size="sm"
                    data-testid="add-ai-provider-btn"
                    icon={<Plus className="h-3.5 w-3.5" />}
                    onClick={() => openAddModal('openai')}
                  >
                    Add Provider
                  </Button>
                )}
              </div>
            }
          />
        </div>

        {providers.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No AI providers configured yet"
              description="Add OpenAI, Anthropic Claude, xAI Grok, Google Gemini, or a local Ollama runtime to encrypt credentials in SecretVault, verify connectivity, discover models, and serve SoVaEye runtime summarization."
              action={
                canManage ? (
                  <Button
                    variant="primary"
                    size="sm"
                    icon={<Plus className="h-3.5 w-3.5" />}
                    onClick={() => openAddModal('openai')}
                  >
                    Add First AI Provider
                  </Button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[780px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Provider Name</th>
                  <th className="px-4 py-3">Vendor</th>
                  <th className="px-4 py-3">Active Model</th>
                  <th className="px-4 py-3">Credentials</th>
                  <th className="px-4 py-3">Health</th>
                  <th className="px-4 py-3">Last Tested</th>
                  {canManage && <th className="px-4 py-3 text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {providers.map((provider) => {
                  const health = formatHealthStatus(provider.healthStatus);
                  const isBusy = busyProviderId === provider.id;
                  const isSelected = selectedProviderId === provider.id;
                  const def = catalog?.[provider.providerType];
                  return (
                    <tr
                      key={provider.id}
                      data-testid={`provider-row-${provider.id}`}
                      onClick={() => setSelectedProviderId(provider.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-blue-50/50 dark:bg-blue-950/20'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">
                            {provider.name}
                          </span>
                          {provider.isDefault && (
                            <span className="font-mono text-[11px] font-semibold text-blue-700 dark:text-blue-400">
                              [Default]
                            </span>
                          )}
                          {!provider.enabled && (
                            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                              [Disabled]
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {provider.baseUrl}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-slate-700 dark:text-slate-300">
                        {def?.displayName ?? provider.providerType}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-800 dark:text-slate-200">
                        {provider.model}
                      </td>
                      <td className="px-4 py-3">
                        {provider.hasApiKey ? (
                          <span className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400">
                            Encrypted ({provider.apiKeyMaskedHint ?? '••••'})
                          </span>
                        ) : def?.requiresApiKey ? (
                          <span className="text-amber-700 dark:text-amber-400">Key missing</span>
                        ) : (
                          <span className="text-slate-500 dark:text-slate-400">Not required</span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator label={health.label} tone={health.tone} />
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-400">
                        <div className="tabular-nums">{formatIsoShort(provider.lastTestedAt)}</div>
                        {provider.lastLatencyMs !== null && (
                          <div className="font-mono text-[11px] tabular-nums opacity-75">
                            {provider.lastLatencyMs} ms
                          </div>
                        )}
                      </td>
                      {canManage && (
                        <td
                          className="px-4 py-3 text-right"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={!provider.enabled || isBusy}
                              loading={isBusy}
                              data-testid={`test-provider-${provider.id}`}
                              icon={<Wifi className="h-3 w-3" />}
                              onClick={() => void handleRunTest(provider, false)}
                            >
                              Test
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={isBusy}
                              aria-label={`Edit ${provider.name}`}
                              data-testid={`edit-provider-${provider.id}`}
                              onClick={() => openEditModal(provider)}
                            >
                              <Edit3 className="h-3.5 w-3.5" />
                            </Button>
                            {!provider.isDefault && (
                              <Button
                                variant="ghost"
                                size="sm"
                                disabled={!provider.enabled || isBusy}
                                title="Set as default runtime provider"
                                aria-label={`Set ${provider.name} as default`}
                                data-testid={`default-provider-${provider.id}`}
                                onClick={() => void handleSetDefault(provider)}
                              >
                                <Star className="h-3.5 w-3.5" />
                              </Button>
                            )}
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={isBusy}
                              data-testid={`toggle-provider-${provider.id}`}
                              onClick={() => void handleToggleEnabled(provider)}
                            >
                              {provider.enabled ? 'Disable' : 'Enable'}
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={isBusy}
                              aria-label={`Delete ${provider.name}`}
                              data-testid={`delete-provider-${provider.id}`}
                              onClick={() => setDeleteTarget(provider)}
                              className="text-red-600 hover:text-red-700 dark:text-red-400"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>

      {/* Selected Provider Inspector (Hairline Split — Zero Nested Cards) */}
      {selectedProvider && catalog && (
        <Panel padded={false} data-testid="provider-detail-panel">
          <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
            <PanelHeader
              title={`Provider Verification & Diagnostics — ${selectedProvider.name}`}
              description={`${catalog[selectedProvider.providerType].displayName} · Probe: ${catalog[selectedProvider.providerType].connectivityProbeDescription} · Runtime: ${catalog[selectedProvider.providerType].completionEndpointDescription ?? 'Supported'}`}
              actions={
                canManage ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={!selectedProvider.enabled || busyProviderId === selectedProvider.id}
                      loading={busyProviderId === selectedProvider.id}
                      data-testid="provider-detail-refresh-models-btn"
                      icon={<RefreshCw className="h-3.5 w-3.5" />}
                      onClick={() => void handleRunTest(selectedProvider, true)}
                    >
                      Refresh Models
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={<Edit3 className="h-3.5 w-3.5" />}
                      onClick={() => openEditModal(selectedProvider)}
                    >
                      Edit Configuration
                    </Button>
                  </div>
                ) : undefined
              }
            />
          </div>

          <div className="grid divide-y divide-slate-200 lg:grid-cols-2 lg:divide-x lg:divide-y-0 dark:divide-slate-800">
            {/* 5-step verification breakdown */}
            <div className="p-5">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Connectivity Verification Checks
              </div>
              {selectedProvider.lastChecks ? (
                <ul className="mt-3 divide-y divide-slate-100 text-xs dark:divide-slate-800/70">
                  {(
                    [
                      ['Configuration valid', selectedProvider.lastChecks.configurationValid],
                      ['Provider reachable', selectedProvider.lastChecks.providerReachable],
                      [
                        'Authentication successful',
                        selectedProvider.lastChecks.authenticationSuccessful,
                      ],
                      ['Selected model available', selectedProvider.lastChecks.modelAvailable],
                      ['Overall connectivity test', selectedProvider.lastChecks.testSuccessful],
                    ] as const
                  ).map(([label, val]) => (
                    <li key={label} className="flex items-center justify-between py-2">
                      <span className="text-slate-600 dark:text-slate-300">{label}</span>
                      {val === true ? (
                        <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> Passed
                        </span>
                      ) : val === false ? (
                        <span className="inline-flex items-center gap-1 font-medium text-red-600 dark:text-red-400">
                          <XCircle className="h-3.5 w-3.5" aria-hidden="true" /> Failed
                        </span>
                      ) : (
                        <span className="text-slate-400">Not evaluated</span>
                      )}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-2.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                  No connectivity test has been executed since the last configuration change. Click{' '}
                  <span className="font-semibold">Test</span> to run a live server-side probe.
                </p>
              )}

              {selectedProvider.lastErrorMessage && (
                <div className="mt-3 rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
                  <div className="font-semibold">
                    Last Diagnostic Error ({selectedProvider.lastErrorCode ?? 'ERROR'})
                  </div>
                  <p className="mt-1 leading-relaxed">{selectedProvider.lastErrorMessage}</p>
                </div>
              )}
            </div>

            {/* Parameters & Discovered Models */}
            <div className="p-5">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Runtime Parameters &amp; Discovered Models
              </div>
              <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Active Model</dt>
                  <dd className="mt-0.5 font-mono font-medium text-slate-900 dark:text-slate-100">
                    {selectedProvider.model}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Timeout / Max Tokens</dt>
                  <dd className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {selectedProvider.timeoutMs} ms · {selectedProvider.maxOutputTokens} tok
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Last Success</dt>
                  <dd className="mt-0.5 tabular-nums text-slate-900 dark:text-slate-100">
                    {formatIsoShort(selectedProvider.lastSuccessAt)}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">API Key Vault State</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                    {selectedProvider.hasApiKey
                      ? `${selectedProvider.apiKeyMaskedHint} (fp:${selectedProvider.apiKeyFingerprint ?? 'n/a'})`
                      : 'None configured'}
                  </dd>
                </div>
              </dl>

              <div className="mt-4 border-t border-slate-100 pt-3 dark:border-slate-800/70">
                <div className="mb-2 flex items-center justify-between text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  <span className="inline-flex items-center gap-1.5">
                    <Cpu className="h-3.5 w-3.5" aria-hidden="true" /> Discovered Models (
                    <span className="tabular-nums">{selectedProvider.discoveredModels.length}</span>)
                  </span>
                </div>
                {selectedProvider.discoveredModels.length > 0 ? (
                  <div className="max-h-28 overflow-y-auto font-mono text-[11px] leading-relaxed text-slate-700 dark:text-slate-300">
                    {selectedProvider.discoveredModels.map((m, idx) => (
                      <span
                        key={m}
                        className={
                          m === selectedProvider.model
                            ? 'font-semibold text-blue-700 dark:text-blue-400'
                            : ''
                        }
                      >
                        {m}
                        {idx < selectedProvider.discoveredModels.length - 1 ? ', ' : ''}
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    No models cached yet. Run Refresh Models to query the provider catalog.
                  </p>
                )}
              </div>
            </div>
          </div>
        </Panel>
      )}

      {/* Runtime Consumption, Security Posture & 5-Provider Coverage Matrix */}
      {diagnostics && catalog && (
        <AiProviderDiagnosticsPanel
          diagnostics={diagnostics}
          catalog={catalog}
          canManage={canManage}
          rotatingKeys={rotatingKeys}
          onRotateKeys={() => void handleRotateKeys()}
          onQuickAddProvider={(type) => openAddModal(type)}
        />
      )}

      {/* Add / Edit Provider Modal */}
      {modalOpen && form && catalog && canManage && (
        <AiProviderFormModal
          open={modalOpen}
          editingProvider={editingProvider}
          form={form}
          catalog={catalog}
          savingForm={savingForm}
          testingDraft={testingDraft}
          formError={formError}
          draftTestResult={draftTestResult}
          onClose={() => setModalOpen(false)}
          onChangeForm={setForm}
          onChangeProviderType={handleProviderTypeChange}
          onTestDraft={() => void handleTestDraft()}
          onSave={() => void handleSaveProvider()}
        />
      )}

      {/* Delete Confirmation Dialog */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => void handleConfirmDelete()}
        title="Delete AI Provider Configuration"
        description={`Are you sure you want to permanently remove "${deleteTarget?.name ?? ''}" and its encrypted API key blob from SQLite? This action is audited and cannot be undone.`}
        confirmLabel="Delete Provider"
        destructive
        loading={deleting}
      />
    </div>
  );
}
