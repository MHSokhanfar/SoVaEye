import { CheckCircle2, Wifi, XCircle } from 'lucide-react';
import { Button, Input, Modal, Select } from '../ui';
import type {
  AiProviderDefinitionDto,
  ManagedAiProviderDto,
  ManagedAiProviderType,
  ProviderConnectionStatus,
  ProviderConnectivityResultDto,
} from './adminTypes';

export interface ProviderFormState {
  name: string;
  providerType: ManagedAiProviderType;
  baseUrl: string;
  model: string;
  customModelId: string;
  apiKey: string;
  clearApiKey: boolean;
  timeoutMs: string;
  maxOutputTokens: string;
  temperature: string;
  topP: string;
  enabled: boolean;
  isDefault: boolean;
}

const PROVIDER_TYPES_ORDER: readonly ManagedAiProviderType[] = [
  'openai',
  'anthropic',
  'xai',
  'gemini',
  'ollama',
];

function statusLabel(status: ProviderConnectionStatus): string {
  switch (status) {
    case 'test_successful':
      return 'Connected';
    case 'untested':
      return 'Untested';
    case 'invalid_credentials':
      return 'Invalid Credentials';
    case 'rate_limited':
      return 'Rate Limited';
    case 'model_unavailable':
      return 'Model Unavailable';
    case 'timeout':
      return 'Timed Out';
    case 'unsupported_endpoint':
      return 'Unsupported Endpoint';
    case 'provider_unavailable':
      return 'Provider Unavailable';
    case 'config_invalid':
      return 'Config Invalid';
    default:
      return 'Connection Failed';
  }
}

export interface AiProviderFormModalProps {
  open: boolean;
  editingProvider: ManagedAiProviderDto | null;
  form: ProviderFormState;
  catalog: Record<ManagedAiProviderType, AiProviderDefinitionDto>;
  savingForm: boolean;
  testingDraft: boolean;
  formError: string | null;
  draftTestResult: ProviderConnectivityResultDto | null;
  onClose: () => void;
  onChangeForm: (next: ProviderFormState) => void;
  onChangeProviderType: (nextType: ManagedAiProviderType) => void;
  onTestDraft: () => void;
  onSave: () => void;
}

export function AiProviderFormModal({
  open,
  editingProvider,
  form,
  catalog,
  savingForm,
  testingDraft,
  formError,
  draftTestResult,
  onClose,
  onChangeForm,
  onChangeProviderType,
  onTestDraft,
  onSave,
}: AiProviderFormModalProps) {
  const activeDef = catalog[form.providerType];
  if (!activeDef) return null;

  const availableModels = (() => {
    const seen = new Set<string>();
    const options: Array<{ id: string; label: string }> = [];
    for (const m of activeDef.suggestedModels) {
      seen.add(m.id);
      options.push(m);
    }
    const extra = [
      ...(editingProvider?.discoveredModels ?? []),
      ...(draftTestResult?.discoveredModels ?? []),
    ];
    for (const id of extra) {
      if (!seen.has(id)) {
        seen.add(id);
        options.push({ id, label: `${id} (discovered)` });
      }
    }
    return options;
  })();

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={
        editingProvider
          ? `Edit AI Provider — ${editingProvider.name}`
          : `Add AI Provider — ${activeDef.displayName}`
      }
      description="API keys are encrypted server-side with AES-256-GCM and are never persisted in browser storage or returned in plaintext."
      maxWidth="max-w-2xl"
      footer={
        <>
          <Button
            variant="secondary"
            size="sm"
            onClick={onClose}
            disabled={savingForm || testingDraft}
          >
            Cancel
          </Button>
          <Button
            variant="secondary"
            size="sm"
            data-testid="provider-modal-test-btn"
            loading={testingDraft}
            disabled={savingForm}
            icon={<Wifi className="h-3.5 w-3.5" />}
            onClick={onTestDraft}
          >
            Test &amp; Discover Models
          </Button>
          <Button
            variant="primary"
            size="sm"
            data-testid="provider-modal-save-btn"
            loading={savingForm}
            disabled={testingDraft}
            onClick={onSave}
          >
            {editingProvider ? 'Save Changes' : 'Save Provider'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {formError && (
          <div
            role="alert"
            data-testid="provider-modal-error"
            className="rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200"
          >
            {formError}
          </div>
        )}

        {draftTestResult && (
          <div
            data-testid="provider-draft-test-result"
            className={`rounded-md border px-3.5 py-3 text-xs ${
              draftTestResult.checks.testSuccessful
                ? 'border-emerald-200 bg-emerald-50 text-emerald-950 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
                : 'border-amber-200 bg-amber-50 text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
              <span>
                Probe Result: {statusLabel(draftTestResult.status)}
                {draftTestResult.httpStatus !== null
                  ? ` (HTTP ${draftTestResult.httpStatus})`
                  : ''}
              </span>
              <span className="font-mono tabular-nums">
                {draftTestResult.latencyMs} ms · {draftTestResult.discoveredModels.length} models
              </span>
            </div>
            <p className="mt-1 leading-relaxed">{draftTestResult.message}</p>
            <div className="mt-2.5 grid grid-cols-2 gap-x-4 gap-y-1 border-t border-current/15 pt-2 text-[11px] sm:grid-cols-4">
              {(
                [
                  ['Config', draftTestResult.checks.configurationValid],
                  ['Reachable', draftTestResult.checks.providerReachable],
                  ['Auth', draftTestResult.checks.authenticationSuccessful],
                  ['Model', draftTestResult.checks.modelAvailable],
                ] as const
              ).map(([label, ok]) => (
                <span key={label} className="inline-flex items-center gap-1">
                  {ok === true ? (
                    <CheckCircle2 className="h-3 w-3 shrink-0" />
                  ) : ok === false ? (
                    <XCircle className="h-3 w-3 shrink-0" />
                  ) : null}
                  <span>
                    {label}: {ok === true ? 'Pass' : ok === false ? 'Fail' : 'N/A'}
                  </span>
                </span>
              ))}
            </div>
          </div>
        )}

        <div className="grid gap-4 sm:grid-cols-2">
          <Select
            id="ai-provider-type"
            label="Provider"
            value={form.providerType}
            disabled={Boolean(editingProvider)}
            onChange={(e) =>
              onChangeProviderType(e.target.value as ManagedAiProviderType)
            }
            hint={activeDef.description}
          >
            {PROVIDER_TYPES_ORDER.map((type) => (
              <option key={type} value={type}>
                {catalog[type].displayName}
              </option>
            ))}
          </Select>

          <Input
            id="ai-provider-name"
            label="Display Name"
            value={form.name}
            onChange={(e) => onChangeForm({ ...form, name: e.target.value })}
            placeholder={`e.g. Corporate ${activeDef.displayName}`}
          />
        </div>

        <Input
          id="ai-provider-base-url"
          label={activeDef.isLocalProvider ? 'Ollama Local Service URL' : 'Base Endpoint URL'}
          value={form.baseUrl}
          onChange={(e) => onChangeForm({ ...form, baseUrl: e.target.value })}
          hint={
            activeDef.isLocalProvider
              ? 'Loopback (127.0.0.1, localhost, ::1) by default. Private RFC1918 LAN IPs require SOVAEYE_ALLOW_LAN_OLLAMA=true. Metadata endpoints are always blocked.'
              : `HTTPS required. Default allowed host: ${activeDef.allowedDefaultHosts.join(', ')}. Custom enterprise gateways require SOVAEYE_ALLOWED_AI_PROVIDER_HOSTS.`
          }
        />

        {/* Write-Only Encrypted Credential Section */}
        <div className="space-y-2 border-y border-slate-200 py-3.5 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              API Key {activeDef.requiresApiKey ? '(Required for Cloud Auth)' : '(Optional)'}
            </span>
            {editingProvider?.hasApiKey && (
              <span className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400">
                Stored encrypted ({editingProvider.apiKeyMaskedHint})
              </span>
            )}
          </div>
          <Input
            id="ai-provider-api-key"
            type="password"
            autoComplete="new-password"
            value={form.apiKey}
            disabled={form.clearApiKey}
            onChange={(e) => onChangeForm({ ...form, apiKey: e.target.value })}
            placeholder={
              editingProvider?.hasApiKey
                ? 'Leave blank to preserve existing encrypted key, or enter new key to replace'
                : activeDef.requiresApiKey
                  ? 'Paste provider API key (encrypted with AES-256-GCM on server)'
                  : 'Optional Bearer token if local Ollama is fronted by an auth proxy'
            }
            hint={`Auth transport: ${activeDef.authHeaderDescription}`}
          />
          {editingProvider?.hasApiKey && (
            <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={form.clearApiKey}
                onChange={(e) =>
                  onChangeForm({
                    ...form,
                    clearApiKey: e.target.checked,
                    apiKey: e.target.checked ? '' : form.apiKey,
                  })
                }
                className="h-4 w-4 rounded border-slate-300"
              />
              Remove stored encrypted API key for this provider
            </label>
          )}
        </div>

        {/* Model Selection & Custom Override */}
        <div className="grid gap-4 sm:grid-cols-2">
          <Select
            id="ai-provider-model"
            label="Model Selection"
            value={form.model}
            onChange={(e) => onChangeForm({ ...form, model: e.target.value })}
          >
            {availableModels.map((m) => (
              <option key={m.id} value={m.id}>
                {m.label}
              </option>
            ))}
          </Select>

          <Input
            id="ai-provider-custom-model"
            label="Custom Model ID (Optional Override)"
            value={form.customModelId}
            onChange={(e) => onChangeForm({ ...form, customModelId: e.target.value })}
            placeholder="e.g. llama3.1:8b or fine-tuned deployment ID"
            hint="Takes precedence over the dropdown model when specified."
          />
        </div>

        {/* Bounded Provider Parameters */}
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Input
            id="ai-provider-timeout"
            label="Timeout (ms)"
            type="number"
            min={2000}
            max={60000}
            value={form.timeoutMs}
            onChange={(e) => onChangeForm({ ...form, timeoutMs: e.target.value })}
          />
          <Input
            id="ai-provider-max-tokens"
            label="Max Output Tokens"
            type="number"
            min={64}
            max={128000}
            value={form.maxOutputTokens}
            onChange={(e) => onChangeForm({ ...form, maxOutputTokens: e.target.value })}
          />
          {activeDef.supportsTemperature && (
            <Input
              id="ai-provider-temperature"
              label="Temperature (0–2)"
              type="number"
              step="0.1"
              min={0}
              max={2}
              value={form.temperature}
              onChange={(e) => onChangeForm({ ...form, temperature: e.target.value })}
              placeholder="Default"
            />
          )}
          {activeDef.supportsTopP && (
            <Input
              id="ai-provider-top-p"
              label="Top-P (0–1)"
              type="number"
              step="0.05"
              min={0.05}
              max={1}
              value={form.topP}
              onChange={(e) => onChangeForm({ ...form, topP: e.target.value })}
              placeholder="Default"
            />
          )}
        </div>

        <div className="flex flex-wrap items-center gap-5 pt-1 text-xs text-slate-700 dark:text-slate-300">
          <label className="inline-flex items-center gap-2">
            <input
              type="checkbox"
              checked={form.enabled}
              onChange={(e) =>
                onChangeForm({
                  ...form,
                  enabled: e.target.checked,
                  isDefault: e.target.checked ? form.isDefault : false,
                })
              }
              className="h-4 w-4 rounded border-slate-300"
            />
            Enable provider for runtime consumption and connectivity probes
          </label>
          {!editingProvider && (
            <label className="inline-flex items-center gap-2">
              <input
                type="checkbox"
                checked={form.isDefault}
                disabled={!form.enabled}
                onChange={(e) => onChangeForm({ ...form, isDefault: e.target.checked })}
                className="h-4 w-4 rounded border-slate-300"
              />
              Set as active default runtime provider
            </label>
          )}
        </div>
      </div>
    </Modal>
  );
}
