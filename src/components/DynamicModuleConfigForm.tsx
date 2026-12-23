import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Plus,
  RotateCcw,
  Save,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import type { PluginDescriptor, ScannerConfigFieldSchema } from '../types/sovaeye';
import { useAuth } from '../context/OperatorAuthContext';

interface DynamicModuleConfigFormProps {
  plugin: PluginDescriptor;
  savedSettings: Record<string, unknown> | undefined;
  onSaveValidated: (moduleId: string, normalized: Record<string, unknown>) => void;
}

function buildDefaultDraft(
  schema: Record<string, ScannerConfigFieldSchema>,
  saved: Record<string, unknown> | undefined
): Record<string, unknown> {
  const draft: Record<string, unknown> = {};
  for (const [key, field] of Object.entries(schema)) {
    const existing = saved?.[key];
    if (existing !== undefined) {
      draft[key] = Array.isArray(existing) ? [...existing] : existing;
    } else if (field.default !== undefined) {
      draft[key] = Array.isArray(field.default) ? [...field.default] : field.default;
    } else if (field.type === 'boolean') {
      draft[key] = false;
    } else if (field.type === 'number') {
      draft[key] = field.min ?? 0;
    } else if (field.type === 'string_list') {
      draft[key] = [];
    } else if (field.type === 'enum' && field.enum && field.enum.length > 0) {
      draft[key] = field.enum[0];
    } else {
      draft[key] = '';
    }
  }
  return draft;
}

function formatFieldLabel(key: string, field: ScannerConfigFieldSchema): string {
  if (field.label) return field.label;
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function DynamicModuleConfigForm({
  plugin,
  savedSettings,
  onSaveValidated,
}: DynamicModuleConfigFormProps) {
  const { authHeaders } = useAuth();
  const moduleId = plugin.id ?? plugin.name;
  const schema = useMemo(
    () => plugin.configurationSchema ?? {},
    [plugin.configurationSchema]
  );
  const schemaEntries = useMemo(() => Object.entries(schema), [schema]);
  const isExecutable = plugin.executable === true;

  const [draft, setDraft] = useState<Record<string, unknown>>(() =>
    buildDefaultDraft(schema, savedSettings)
  );
  const [listInputs, setListInputs] = useState<Record<string, string>>({});
  const [fieldErrors, setFieldErrors] = useState<Record<string, string[]>>({});
  const [generalErrors, setGeneralErrors] = useState<string[]>([]);
  const [isSaving, setIsSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  useEffect(() => {
    setDraft(buildDefaultDraft(schema, savedSettings));
  }, [moduleId, schema, savedSettings]);

  useEffect(() => {
    setListInputs({});
    setFieldErrors({});
    setGeneralErrors([]);
    setSavedNotice(null);
  }, [moduleId]);

  const updateField = (key: string, value: unknown) => {
    setDraft((prev) => ({ ...prev, [key]: value }));
    setFieldErrors((prev) => {
      if (!prev[key]) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
    setGeneralErrors([]);
    setSavedNotice(null);
  };

  const handleAddListItem = (key: string) => {
    const raw = (listInputs[key] ?? '').trim();
    if (!raw) return;
    const current = Array.isArray(draft[key]) ? (draft[key] as string[]) : [];
    updateField(key, [...current, raw]);
    setListInputs((prev) => ({ ...prev, [key]: '' }));
  };

  const handleRemoveListItem = (key: string, index: number) => {
    const current = Array.isArray(draft[key]) ? (draft[key] as string[]) : [];
    updateField(
      key,
      current.filter((_, idx) => idx !== index)
    );
  };

  const validateAndPersist = async (candidate: Record<string, unknown>, notice: string) => {
    setIsSaving(true);
    setFieldErrors({});
    setGeneralErrors([]);
    setSavedNotice(null);

    // Prepare payload matching field types while keeping invalid numeric inputs detectable
    const payload: Record<string, unknown> = {};
    for (const [key, field] of schemaEntries) {
      const val = candidate[key];
      if (field.type === 'number') {
        if (typeof val === 'string') {
          payload[key] = val.trim() === '' ? '' : Number(val);
        } else {
          payload[key] = val;
        }
      } else {
        payload[key] = val;
      }
    }

    try {
      const resp = await fetch('/api/plugins/validate-settings', {
        method: 'POST',
        credentials: 'include',
        headers: {
          ...(authHeaders ?? {}),
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          moduleId,
          settings: payload,
        }),
      });
      const data = await resp.json().catch(() => null);

      if (!resp.ok || !data?.valid) {
        const nextFieldErrors: Record<string, string[]> =
          data?.fieldErrors && typeof data.fieldErrors === 'object'
            ? (data.fieldErrors as Record<string, string[]>)
            : {};
        const allErrors: string[] = Array.isArray(data?.errors)
          ? (data.errors as string[])
          : [data?.error || 'Backend validation rejected the module settings.'];

        const mappedKeys = new Set(Object.keys(nextFieldErrors));
        const unmapped = allErrors.filter((err) => {
          for (const k of mappedKeys) {
            if (nextFieldErrors[k]?.includes(err)) return false;
          }
          return true;
        });

        setFieldErrors(nextFieldErrors);
        setGeneralErrors(unmapped);
        return;
      }

      const normalized =
        data.normalized && typeof data.normalized === 'object'
          ? (data.normalized as Record<string, unknown>)
          : payload;

      setDraft(buildDefaultDraft(schema, normalized));
      onSaveValidated(moduleId, normalized);
      setSavedNotice(notice);
    } catch {
      setGeneralErrors(['Unable to contact backend settings validation endpoint.']);
    } finally {
      setIsSaving(false);
    }
  };

  const handleResetDefaults = () => {
    const defaults = buildDefaultDraft(schema, undefined);
    setDraft(defaults);
    setListInputs({});
    void validateAndPersist(defaults, 'Defaults restored and validated.');
  };

  if (schemaEntries.length === 0) {
    return (
      <div className="rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400">
        <div className="flex items-center gap-2 font-medium text-slate-800 dark:text-slate-200">
          <SlidersHorizontal className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
          <span>No Configurable Parameters</span>
        </div>
        <p className="mt-1 leading-relaxed text-slate-500 dark:text-slate-400">
          This module executes with fixed safe defaults and does not expose user-configurable schema fields.
        </p>
      </div>
    );
  }

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!isExecutable) return;
        void validateAndPersist(draft, 'Settings validated and saved.');
      }}
      className="space-y-4"
      data-testid={`module-config-form-${moduleId}`}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <SlidersHorizontal className="h-4 w-4 text-slate-600 dark:text-slate-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Module Configuration</h3>
        </div>
        <span className="font-mono text-[11px] text-slate-500 tabular-nums dark:text-slate-400">
          {schemaEntries.length} parameter{schemaEntries.length === 1 ? '' : 's'}
        </span>
      </div>

      {!isExecutable && (
        <div className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-300">
          This module is currently{' '}
          <strong className="font-semibold">
            {plugin.implementationStatus === 'unavailable' ? 'unavailable' : 'planned'}
          </strong>
          . Configuration controls are read-only until native execution is implemented.
        </div>
      )}

      <div className="space-y-4">
        {schemaEntries.map(([key, field]) => {
          const inputId = `cfg-${moduleId}-${key}`;
          const errorsForField = fieldErrors[key] ?? [];
          const hasError = errorsForField.length > 0;
          const label = formatFieldLabel(key, field);

          return (
            <div
              key={key}
              className={`rounded-md border p-3.5 transition-colors ${
                hasError
                  ? 'border-red-300 bg-red-50/40 dark:border-red-800/70' : 'border-slate-200 bg-slate-50/60 dark:bg-[#0D1424] dark:border-slate-800'
              }`}
            >
              {field.type === 'boolean' && (
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <label
                      htmlFor={inputId}
                      className="block text-xs font-semibold text-slate-900 dark:text-slate-100"
                    >
                      {label}
                    </label>
                    <p className="mt-0.5 text-xs text-slate-500 leading-relaxed dark:text-slate-400">
                      {field.description}
                    </p>
                  </div>
                  <button
                    id={inputId}
                    type="button"
                    role="switch"
                    disabled={!isExecutable || isSaving}
                    aria-checked={Boolean(draft[key])}
                    aria-label={label}
                    onClick={() => updateField(key, !draft[key])}
                    className={`relative mt-0.5 inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full transition-colors focus:outline-none focus:ring-2 focus:ring-slate-900 focus:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 ${
                      draft[key] ? 'bg-slate-900 dark:bg-blue-600' : 'bg-slate-300'
                    }`}
                  >
                    <span
                      className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                        draft[key] ? 'translate-x-4.5' : 'translate-x-1'
                      }`}
                    />
                  </button>
                </div>
              )}

              {field.type === 'number' && (
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor={inputId}
                      className="text-xs font-semibold text-slate-900 dark:text-slate-100"
                    >
                      {label}
                    </label>
                    {(field.min !== undefined || field.max !== undefined) && (
                      <span className="font-mono text-[11px] text-slate-500 tabular-nums dark:text-slate-400">
                        {field.min !== undefined && field.max !== undefined
                          ? `Range: ${field.min}–${field.max}`
                          : field.min !== undefined
                            ? `Min: ${field.min}`
                            : `Max: ${field.max}`}
                      </span>
                    )}
                  </div>
                  <p className="mt-0.5 text-xs text-slate-500 leading-relaxed dark:text-slate-400">
                    {field.description}
                  </p>
                  <input
                    id={inputId}
                    type="number"
                    disabled={!isExecutable || isSaving}
                    value={
                      draft[key] === undefined || draft[key] === null
                        ? ''
                        : String(draft[key])
                    }
                    onChange={(e) => updateField(key, e.target.value)}
                    className={`mt-2 w-full rounded-md border bg-white px-3 py-1.5 font-mono text-sm tabular-nums text-slate-900 focus:outline-none disabled:cursor-not-allowed disabled:bg-slate-100 dark:bg-[#111827] dark:text-slate-100 ${
                      hasError
                        ? 'border-red-400 focus:border-red-600' : 'border-slate-300 focus:border-slate-900 dark:border-slate-700'
                    }`}
                  />
                </div>
              )}

              {field.type === 'string' && (
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor={inputId}
                      className="text-xs font-semibold text-slate-900 dark:text-slate-100"
                    >
                      {label}
                    </label>
                    {field.maxLength !== undefined && (
                      <span className="font-mono text-[11px] text-slate-500 tabular-nums dark:text-slate-400">
                        Max {field.maxLength} chars
                      </span>
                    )}
                  </div>
                  <p className="mt-0.5 text-xs text-slate-500 leading-relaxed dark:text-slate-400">
                    {field.description}
                  </p>
                  <input
                    id={inputId}
                    type="text"
                    disabled={!isExecutable || isSaving}
                    placeholder={field.placeholder ?? ''}
                    value={typeof draft[key] === 'string' ? (draft[key] as string) : ''}
                    onChange={(e) => updateField(key, e.target.value)}
                    className={`mt-2 w-full rounded-md border bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:outline-none disabled:cursor-not-allowed disabled:bg-slate-100 dark:bg-[#111827] dark:text-slate-100 dark:placeholder:text-slate-500 ${
                      hasError
                        ? 'border-red-400 focus:border-red-600' : 'border-slate-300 focus:border-slate-900 dark:border-slate-700'
                    }`}
                  />
                </div>
              )}

              {field.type === 'enum' && (
                <div>
                  <label
                    htmlFor={inputId}
                    className="block text-xs font-semibold text-slate-900 dark:text-slate-100"
                  >
                    {label}
                  </label>
                  <p className="mt-0.5 text-xs text-slate-500 leading-relaxed dark:text-slate-400">
                    {field.description}
                  </p>
                  <select
                    id={inputId}
                    disabled={!isExecutable || isSaving}
                    value={typeof draft[key] === 'string' ? (draft[key] as string) : ''}
                    onChange={(e) => updateField(key, e.target.value)}
                    className={`mt-2 w-full rounded-md border bg-white px-3 py-1.5 text-sm text-slate-900 focus:outline-none disabled:cursor-not-allowed disabled:bg-slate-100 dark:bg-[#111827] dark:text-slate-100 ${
                      hasError
                        ? 'border-red-400 focus:border-red-600' : 'border-slate-300 focus:border-slate-900 dark:border-slate-700'
                    }`}
                  >
                    {(field.enum ?? []).map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {field.type === 'string_list' && (
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor={inputId}
                      className="text-xs font-semibold text-slate-900 dark:text-slate-100"
                    >
                      {label}
                    </label>
                    <span className="font-mono text-[11px] text-slate-500 tabular-nums dark:text-slate-400">
                      {(Array.isArray(draft[key]) ? draft[key].length : 0)}
                      {field.maxItems !== undefined ? ` / ${field.maxItems}` : ''} items
                    </span>
                  </div>
                  <p className="mt-0.5 text-xs text-slate-500 leading-relaxed dark:text-slate-400">
                    {field.description}
                  </p>

                  <div className="mt-2 flex gap-2">
                    <input
                      id={inputId}
                      type="text"
                      disabled={!isExecutable || isSaving}
                      placeholder={field.placeholder ?? 'Add value...'}
                      value={listInputs[key] ?? ''}
                      onChange={(e) =>
                        setListInputs((prev) => ({ ...prev, [key]: e.target.value }))
                      }
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          handleAddListItem(key);
                        }
                      }}
                      className={`flex-1 rounded-md border bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:outline-none disabled:cursor-not-allowed disabled:bg-slate-100 dark:bg-[#111827] dark:text-slate-100 dark:placeholder:text-slate-500 ${
                        hasError
                          ? 'border-red-400 focus:border-red-600' : 'border-slate-300 focus:border-slate-900 dark:border-slate-700'
                      }`}
                    />
                    <button
                      type="button"
                      disabled={!isExecutable || isSaving || !(listInputs[key] ?? '').trim()}
                      onClick={() => handleAddListItem(key)}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      <span>Add</span>
                    </button>
                  </div>

                  {Array.isArray(draft[key]) && (draft[key] as string[]).length > 0 ? (
                    <ul className="mt-2.5 flex flex-wrap gap-1.5">
                      {(draft[key] as string[]).map((item, idx) => (
                        <li
                          key={`${item}-${idx}`}
                          className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-xs text-slate-800 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-200"
                        >
                          <span className="max-w-[200px] truncate">{item}</span>
                          {isExecutable && (
                            <button
                              type="button"
                              aria-label={`Remove ${item} from ${label}`}
                              onClick={() => handleRemoveListItem(key, idx)}
                              className="text-slate-400 hover:text-red-600"
                            >
                              <X className="h-3 w-3" />
                            </button>
                          )}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-2 font-mono text-[11px] text-slate-400">
                      No values configured.
                    </p>
                  )}
                </div>
              )}

              {hasError && (
                <div
                  role="alert"
                  data-testid={`field-error-${key}`}
                  className="mt-2 space-y-1 text-xs text-red-700 dark:text-red-400"
                >
                  {errorsForField.map((msg, i) => (
                    <p key={i} className="flex items-start gap-1.5">
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-600 dark:text-red-400" />
                      <span>{msg}</span>
                    </p>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {generalErrors.length > 0 && (
        <div
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 space-y-1 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400"
        >
          {generalErrors.map((err, i) => (
            <p key={i} className="flex items-start gap-1.5">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{err}</span>
            </p>
          ))}
        </div>
      )}

      {savedNotice && (
        <div
          role="status"
          className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-medium text-emerald-800 dark:bg-emerald-950/35 dark:border-emerald-800/60 dark:text-emerald-300"
        >
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
          <span>{savedNotice}</span>
        </div>
      )}

      {isExecutable && (
        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <button
            type="button"
            disabled={isSaving}
            onClick={handleResetDefaults}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Reset Defaults</span>
          </button>
          <button
            type="submit"
            disabled={isSaving}
            className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            <Save className="h-3.5 w-3.5" />
            <span>{isSaving ? 'Validating...' : 'Save & Validate'}</span>
          </button>
        </div>
      )}
    </form>
  );
}
