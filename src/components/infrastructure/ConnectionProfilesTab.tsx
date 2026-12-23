import { useEffect, useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, KeyRound, Plus, Trash2 } from 'lucide-react';
import type {
  ConnectionMethod,
  CredentialCategory,
  CredentialStorageBackend,
  InfrastructureAdapterMetadata,
  InfrastructureConnectionProfile,
  InfrastructureCredentialReference,
  InfrastructureOperation,
  PlatformFamilyId,
} from '../../infrastructure/types';

interface ConnectionProfilesTabProps {
  authToken: string | null;
  adapters: InfrastructureAdapterMetadata[];
  profiles: InfrastructureConnectionProfile[];
  credentials: InfrastructureCredentialReference[];
  preselectedAdapter: InfrastructureAdapterMetadata | null;
  onRefreshProfilesAndCredentials: () => Promise<void>;
  onTestProfile: (profileId: string) => void;
}

const IMPLEMENTED_CRED_OPTIONS: Array<{ value: CredentialCategory; label: string }> = [
  { value: 'api_token', label: 'API Bearer Token' },
  { value: 'api_key', label: 'API Key / Signed Access Key' },
  { value: 'oauth2_client_credentials', label: 'OAuth2 Client Credentials' },
  { value: 'ssh_private_key', label: 'SSH Private Key (PEM/OpenSSH)' },
  { value: 'ssh_password', label: 'SSH Username + Password' },
  { value: 'windows_username_password', label: 'Windows / WinRM Username + Password' },
  { value: 'windows_integrated', label: 'Windows Integrated / Negotiate' },
  { value: 'certificate', label: 'Client TLS Certificate' },
  { value: 'none', label: 'Offline / No Credential' },
];

const CATEGORIES_WITH_USERNAME: readonly CredentialCategory[] = [
  'ssh_password',
  'ssh_private_key',
  'windows_username_password',
  'windows_integrated',
  'oauth2_client_credentials',
  'api_key',
];

function defaultPortForMethod(method: ConnectionMethod): string {
  switch (method) {
    case 'https_rest':
      return '443';
    case 'ssh':
      return '22';
    case 'winrm':
      return '5986';
    case 'ldaps':
      return '636';
    default:
      return '';
  }
}

export function ConnectionProfilesTab({
  authToken,
  adapters,
  profiles,
  credentials,
  preselectedAdapter,
  onRefreshProfilesAndCredentials,
  onTestProfile,
}: ConnectionProfilesTabProps) {
  const executableAdapters = useMemo(() => adapters.filter((a) => a.executable), [adapters]);
  const plannedAdapters = useMemo(() => adapters.filter((a) => !a.executable), [adapters]);

  // Credential reference creation form state (secret never persisted to localStorage)
  const [showCredForm, setShowCredForm] = useState(false);
  const [credLabel, setCredLabel] = useState('');
  const [credCategory, setCredCategory] = useState<CredentialCategory>('api_token');
  const [credBackend, setCredBackend] = useState<CredentialStorageBackend>('ephemeral_memory');
  const [credEnvVar, setCredEnvVar] = useState('');
  const [credSecret, setCredSecret] = useState('');
  const [credUsername, setCredUsername] = useState('');
  const [credHeaderName, setCredHeaderName] = useState('X-API-Key');
  const [credPlatform, setCredPlatform] = useState<PlatformFamilyId>('cloud_platforms');
  const [credSubmitting, setCredSubmitting] = useState(false);
  const [credError, setCredError] = useState<string | null>(null);
  const [credSuccess, setCredSuccess] = useState<string | null>(null);

  // Connection profile creation form state
  const defaultAdapter = preselectedAdapter ?? executableAdapters[0] ?? adapters[0] ?? null;
  const [displayName, setDisplayName] = useState('');
  const [adapterId, setAdapterId] = useState(defaultAdapter?.id ?? 'https_rest_baseline');
  const [platformFamily, setPlatformFamily] = useState<PlatformFamilyId>(
    defaultAdapter?.platformFamily ?? 'cloud_platforms'
  );
  const [connectionMethod, setConnectionMethod] = useState<ConnectionMethod>(
    defaultAdapter?.supportedConnectionMethods[0] ?? 'https_rest'
  );
  const [vendor, setVendor] = useState<string>(defaultAdapter?.supportedVendors?.[0] ?? '');
  const [targetHost, setTargetHost] = useState('');
  const [basePath, setBasePath] = useState('/');
  const [authorizationScope, setAuthorizationScope] = useState('');
  const [credentialRefId, setCredentialRefId] = useState<string>('');
  const [sshHostKeyFingerprint, setSshHostKeyFingerprint] = useState('');
  const [adapterConfigValues, setAdapterConfigValues] = useState<Record<string, string>>({});
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [port, setPort] = useState(
    defaultPortForMethod(defaultAdapter?.supportedConnectionMethods[0] ?? 'https_rest')
  );
  const [connectionTimeoutMs, setConnectionTimeoutMs] = useState('8000');
  const [expectedServerName, setExpectedServerName] = useState('');
  const [submittingProfile, setSubmittingProfile] = useState(false);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string[]>>({});
  const [profileSuccess, setProfileSuccess] = useState<string | null>(null);

  useEffect(() => {
    if (preselectedAdapter) {
      setAdapterId(preselectedAdapter.id);
      setPlatformFamily(preselectedAdapter.platformFamily);
      const nextMethod = preselectedAdapter.supportedConnectionMethods[0] ?? 'https_rest';
      setConnectionMethod(nextMethod);
      setPort(defaultPortForMethod(nextMethod));
      setVendor(preselectedAdapter.supportedVendors?.[0] ?? '');
      setAdapterConfigValues({});
      setCredentialRefId('');
    }
  }, [preselectedAdapter]);

  const selectedAdapterMeta = useMemo(
    () => adapters.find((a) => a.id === adapterId) ?? null,
    [adapters, adapterId]
  );

  const schemaFields = useMemo(() => {
    const schema = selectedAdapterMeta?.configurationSchema;
    if (!schema || typeof schema !== 'object') return [];
    const props = (schema as { properties?: Record<string, Record<string, unknown>> }).properties;
    if (!props || typeof props !== 'object') return [];
    const excluded = new Set(['basePath', 'vendor', 'hostKeyFingerprintSha256']);
    return Object.entries(props)
      .filter(([key]) => !excluded.has(key))
      .map(([key, def]) => ({
        key,
        description: typeof def?.description === 'string' ? def.description : '',
        defaultValue:
          typeof def?.default === 'string' || typeof def?.default === 'number'
            ? String(def.default)
            : '',
      }));
  }, [selectedAdapterMeta]);

  const compatibleCredentials = useMemo(() => {
    if (!selectedAdapterMeta) return credentials;
    return credentials.filter(
      (c) =>
        c.allowedPlatforms.includes(selectedAdapterMeta.platformFamily) &&
        selectedAdapterMeta.requiredCredentialCategories.includes(c.category)
    );
  }, [credentials, selectedAdapterMeta]);

  const handleAdapterChange = (nextAdapterId: string) => {
    setAdapterId(nextAdapterId);
    const meta = adapters.find((a) => a.id === nextAdapterId);
    if (meta) {
      setPlatformFamily(meta.platformFamily);
      const nextMethod = meta.supportedConnectionMethods[0] ?? 'https_rest';
      setConnectionMethod(nextMethod);
      setPort(defaultPortForMethod(nextMethod));
      setVendor(meta.supportedVendors?.[0] ?? '');
      setAdapterConfigValues({});
      setCredentialRefId('');
    }
  };

  const handleMethodChange = (nextMethod: ConnectionMethod) => {
    setConnectionMethod(nextMethod);
    setPort(defaultPortForMethod(nextMethod));
  };

  const handleCreateCredential = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authToken) return;
    setCredSubmitting(true);
    setCredError(null);
    setCredSuccess(null);

    try {
      const resp = await fetch('/api/infrastructure/credentials', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          label: credLabel,
          category: credCategory,
          storageBackend: credBackend,
          ...(credBackend === 'environment_variable'
            ? { envVarName: credEnvVar }
            : credCategory !== 'none'
              ? { secretValue: credSecret }
              : {}),
          ...(CATEGORIES_WITH_USERNAME.includes(credCategory) && credUsername.trim()
            ? { username: credUsername.trim() }
            : {}),
          ...(credCategory === 'api_key' ? { headerName: credHeaderName } : {}),
          allowedPlatforms: [credPlatform],
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setCredError(data?.error || `Failed to create credential reference (HTTP ${resp.status}).`);
        return;
      }
      // Immediately clear secret input from component memory
      setCredSecret('');
      setCredLabel('');
      setCredEnvVar('');
      setCredUsername('');
      setCredSuccess(
        `Registered credential reference '${data.credential?.label}' (secret never returned).`
      );
      setShowCredForm(false);
      await onRefreshProfilesAndCredentials();
    } catch {
      setCredError('Network error while contacting credential service.');
    } finally {
      setCredSubmitting(false);
    }
  };

  const handleDeleteCredential = async (id: string) => {
    if (!authToken) return;
    setCredError(null);
    const resp = await fetch(`/api/infrastructure/credentials/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (!resp.ok) {
      const data = await resp.json().catch(() => ({}));
      setCredError(data?.error || 'Unable to delete credential reference.');
      return;
    }
    await onRefreshProfilesAndCredentials();
  };

  const handleCreateProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authToken) return;
    setSubmittingProfile(true);
    setProfileError(null);
    setFieldErrors({});
    setProfileSuccess(null);

    const allowedOps: InfrastructureOperation[] =
      connectionMethod === 'offline_snapshot'
        ? ['validate_connection', 'ingest_offline_snapshot']
        : ['validate_connection', 'collect_readonly_metadata', 'collect_readonly_config'];

    const cleanedAdapterConfig: Record<string, string> = {};
    for (const [k, v] of Object.entries(adapterConfigValues)) {
      if (v.trim()) cleanedAdapterConfig[k] = v.trim();
    }

    try {
      const resp = await fetch('/api/infrastructure/profiles', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          displayName,
          platformFamily,
          adapterId,
          ...(vendor.trim() ? { vendor: vendor.trim() } : {}),
          ...(Object.keys(cleanedAdapterConfig).length > 0
            ? { adapterConfig: cleanedAdapterConfig }
            : {}),
          targetHost,
          ...(connectionMethod === 'https_rest' ? { basePath } : {}),
          connectionMethod,
          ...(port.trim() ? { port: Number(port) } : {}),
          credentialRefId: credentialRefId || null,
          tlsSettings: {
            verifyCertificates: true,
            allowSelfSigned: false,
            ...(expectedServerName.trim() ? { expectedServerName: expectedServerName.trim() } : {}),
          },
          ...(connectionMethod === 'ssh'
            ? {
                sshSettings: {
                  requireHostKeyVerification: true,
                  hostKeyFingerprintSha256: sshHostKeyFingerprint.trim(),
                },
              }
            : {}),
          connectionTimeoutMs: Number(connectionTimeoutMs) || 8000,
          allowedOperations: allowedOps,
          authorizationScope: authorizationScope || targetHost,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setProfileError(data?.error || `Profile validation failed (HTTP ${resp.status}).`);
        if (data?.fieldErrors && typeof data.fieldErrors === 'object') {
          setFieldErrors(data.fieldErrors as Record<string, string[]>);
        }
        return;
      }

      setDisplayName('');
      setTargetHost('');
      setAuthorizationScope('');
      setSshHostKeyFingerprint('');
      setAdapterConfigValues({});
      setProfileSuccess(`Saved connection profile '${data.profile?.displayName}'.`);
      await onRefreshProfilesAndCredentials();
    } catch {
      setProfileError('Network error while saving connection profile.');
    } finally {
      setSubmittingProfile(false);
    }
  };

  const handleDeleteProfile = async (id: string) => {
    if (!authToken) return;
    setProfileError(null);
    const resp = await fetch(`/api/infrastructure/profiles/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (!resp.ok) {
      const data = await resp.json().catch(() => ({}));
      setProfileError(data?.error || 'Unable to delete connection profile.');
      return;
    }
    await onRefreshProfilesAndCredentials();
  };

  if (!authToken) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white px-6 py-10 text-center dark:bg-[#111827] dark:border-slate-800">
        <KeyRound className="mx-auto h-7 w-7 text-slate-400" aria-hidden="true" />
        <h2 className="mt-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
          Operator Session Required for Connection Profiles
        </h2>
        <p className="mx-auto mt-1.5 max-w-lg text-xs text-slate-600 dark:text-slate-400">
          To prevent unauthenticated access to target profiles and server-side credential references, sign in or claim an operator passcode in the banner above before managing profiles.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Credential Reference Inventory (Zero secret exposure) */}
      <section className="rounded-lg border border-slate-200 bg-white dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Server-Side Credential References ({credentials.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              All 9 credential categories are supported server-side. Secrets are held only in ephemeral server memory or environment variables and are never returned to the UI.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setShowCredForm((prev) => !prev);
              setCredError(null);
              setCredSuccess(null);
            }}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{showCredForm ? 'Cancel' : 'Add Credential Reference'}</span>
          </button>
        </div>

        {credError && (
          <div role="alert" className="border-b border-red-200 bg-red-50 px-5 py-2.5 text-xs text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400">
            {credError}
          </div>
        )}
        {credSuccess && (
          <div className="border-b border-emerald-200 bg-emerald-50 px-5 py-2.5 text-xs text-emerald-800 dark:bg-emerald-950/35 dark:border-emerald-800/60 dark:text-emerald-300">
            {credSuccess}
          </div>
        )}

        {showCredForm && (
          <form
            onSubmit={handleCreateCredential}
            className="grid grid-cols-1 gap-4 border-b border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-5 sm:grid-cols-2 lg:grid-cols-3 dark:border-slate-800"
          >
            <div>
              <label htmlFor="cred-label" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Reference Label
              </label>
              <input
                id="cred-label"
                type="text"
                required
                value={credLabel}
                onChange={(e) => setCredLabel(e.target.value)}
                placeholder="e.g. Linux Readonly Auditor Key"
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              />
            </div>

            <div>
              <label htmlFor="cred-category" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Authentication Category
              </label>
              <select
                id="cred-category"
                value={credCategory}
                onChange={(e) => setCredCategory(e.target.value as CredentialCategory)}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              >
                {IMPLEMENTED_CRED_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="cred-platform" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Permitted Platform Family
              </label>
              <select
                id="cred-platform"
                value={credPlatform}
                onChange={(e) => setCredPlatform(e.target.value as PlatformFamilyId)}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              >
                <option value="cloud_platforms">Cloud Platforms</option>
                <option value="security_products">Security Products</option>
                <option value="vmware">VMware</option>
                <option value="containers_orchestration">Containers and Orchestration</option>
                <option value="network_devices">Network Devices</option>
                <option value="linux">Linux</option>
                <option value="windows">Windows</option>
                <option value="storage_backup">Storage and Backup</option>
                <option value="identity_infrastructure">Identity Infrastructure</option>
              </select>
            </div>

            <div>
              <label htmlFor="cred-backend" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Storage Mechanism
              </label>
              <select
                id="cred-backend"
                value={credBackend}
                onChange={(e) => setCredBackend(e.target.value as CredentialStorageBackend)}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              >
                <option value="ephemeral_memory">Ephemeral Server Memory (Cleared on Restart)</option>
                <option value="environment_variable">Server Environment Variable (process.env)</option>
              </select>
            </div>

            {CATEGORIES_WITH_USERNAME.includes(credCategory) && (
              <div>
                <label htmlFor="cred-username" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  {credCategory === 'oauth2_client_credentials'
                    ? 'OAuth2 Client ID'
                    : credCategory === 'api_key'
                      ? 'Access Key ID / Username (Optional)'
                      : 'Username / Bind DN'}
                </label>
                <input
                  id="cred-username"
                  type="text"
                  value={credUsername}
                  onChange={(e) => setCredUsername(e.target.value)}
                  placeholder={
                    credCategory === 'oauth2_client_credentials'
                      ? 'client-id-readonly'
                      : credCategory === 'windows_username_password'
                        ? 'DOMAIN\\readonly_audit'
                        : 'readonly-auditor'
                  }
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                />
              </div>
            )}

            {credCategory !== 'none' && credBackend === 'environment_variable' && (
              <div>
                <label htmlFor="cred-env" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Server Environment Variable Name
                </label>
                <input
                  id="cred-env"
                  type="text"
                  required
                  value={credEnvVar}
                  onChange={(e) => setCredEnvVar(e.target.value.toUpperCase())}
                  placeholder="INFRA_READONLY_SECRET"
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                />
              </div>
            )}

            {credCategory !== 'none' && credBackend === 'ephemeral_memory' && (
              <div className={credCategory === 'ssh_private_key' ? 'sm:col-span-2' : ''}>
                <label htmlFor="cred-secret" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  {credCategory === 'ssh_private_key'
                    ? 'SSH Private Key PEM (Write-Only)'
                    : 'Secret Value (Write-Only)'}
                </label>
                {credCategory === 'ssh_private_key' ? (
                  <textarea
                    id="cred-secret"
                    rows={3}
                    required
                    value={credSecret}
                    onChange={(e) => setCredSecret(e.target.value)}
                    placeholder="[REDACTED_PEM_KEY_PLACEHOLDER]"
                    className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-[11px] text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                  />
                ) : (
                  <input
                    id="cred-secret"
                    type="password"
                    required
                    autoComplete="new-password"
                    value={credSecret}
                    onChange={(e) => setCredSecret(e.target.value)}
                    placeholder="Never displayed again after saving"
                    className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                  />
                )}
              </div>
            )}

            {credCategory === 'api_key' && (
              <div>
                <label htmlFor="cred-header" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  HTTP Header Name
                </label>
                <input
                  id="cred-header"
                  type="text"
                  value={credHeaderName}
                  onChange={(e) => setCredHeaderName(e.target.value)}
                  placeholder="X-API-Key"
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                />
              </div>
            )}

            <div className="sm:col-span-2 lg:col-span-3 flex items-center justify-end gap-2">
              <button
                type="submit"
                disabled={credSubmitting}
                className="rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                {credSubmitting ? 'Saving Reference...' : 'Save Credential Reference'}
              </button>
            </div>
          </form>
        )}

        {credentials.length === 0 ? (
          <div className="px-5 py-6 text-xs text-slate-500 dark:text-slate-400">
            No server-side credential references registered yet. Offline snapshot profiles can run without credentials; live SSH, WinRM, LDAPS, and HTTPS REST profiles require an authorized credential reference.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-600 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400">
                  <th className="px-5 py-2">Label / ID</th>
                  <th className="px-3 py-2">Category</th>
                  <th className="px-3 py-2">Storage</th>
                  <th className="px-3 py-2">Secret State</th>
                  <th className="px-5 py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {credentials.map((cred) => (
                  <tr key={cred.id} data-testid={`cred-row-${cred.id}`}>
                    <td className="px-5 py-2.5">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">{cred.label}</div>
                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {cred.id}
                        {cred.username ? ` · ${cred.username}` : ''}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-700 dark:text-slate-300">{cred.category}</td>
                    <td className="px-3 py-2.5 text-slate-600 dark:text-slate-400">
                      {cred.storageBackend === 'environment_variable'
                        ? `process.env.${cred.envVarName}`
                        : 'Ephemeral Memory'}
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={
                          cred.hasSecretConfigured
                            ? 'font-medium text-emerald-700 dark:text-emerald-400' : 'font-medium text-amber-700 dark:text-amber-400'
                        }
                      >
                        {cred.hasSecretConfigured ? 'Configured (Redacted)' : 'Missing Env Secret'}
                      </span>
                    </td>
                    <td className="px-5 py-2.5 text-right">
                      <button
                        type="button"
                        aria-label={`Delete credential ${cred.label}`}
                        onClick={() => void handleDeleteCredential(cred.id)}
                        className="inline-flex items-center gap-1 rounded px-2 py-1 text-slate-500 hover:bg-red-50 hover:text-red-700 dark:text-slate-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Delete</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Connection Profile Creation & List */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <form
          onSubmit={handleCreateProfile}
          className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 space-y-4 self-start dark:bg-[#111827] dark:border-slate-800"
          data-testid="create-profile-form"
        >
          <div className="border-b border-slate-200 pb-3 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Create Connection Profile</h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              All 11 Base Infrastructure Adapters are executable. Targets are validated against IP safety policies and locked to an explicit read-only authorization scope.
            </p>
          </div>

          {profileError && (
            <div role="alert" className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400">
              {profileError}
            </div>
          )}
          {profileSuccess && (
            <div className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800 dark:bg-emerald-950/35 dark:border-emerald-800/60 dark:text-emerald-300">
              {profileSuccess}
            </div>
          )}

          <div>
            <label htmlFor="profile-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Profile Display Name
            </label>
            <input
              id="profile-name"
              type="text"
              required
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="e.g. Prod Linux Bastion Read-Only"
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
            />
            {fieldErrors.displayName && (
              <p className="mt-1 text-[11px] text-red-600 dark:text-red-400">{fieldErrors.displayName.join(' ')}</p>
            )}
          </div>

          <div>
            <label htmlFor="profile-adapter" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Infrastructure Adapter ({executableAdapters.length} Implemented)
            </label>
            <select
              id="profile-adapter"
              value={adapterId}
              onChange={(e) => handleAdapterChange(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
            >
              <optgroup label="Implemented Base Adapters (Executable)">
                {executableAdapters.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.displayName} ({a.id})
                  </option>
                ))}
              </optgroup>
              {plannedAdapters.length > 0 && (
                <optgroup label="Planned Adapters">
                  {plannedAdapters.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.displayName} — Planned
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
            {fieldErrors.adapterId && (
              <p className="mt-1 text-[11px] text-red-600 dark:text-red-400">{fieldErrors.adapterId.join(' ')}</p>
            )}
          </div>

          {selectedAdapterMeta?.supportedVendors && selectedAdapterMeta.supportedVendors.length > 0 && (
            <div>
              <label htmlFor="profile-vendor" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Target Vendor / Provider Connector
              </label>
              <select
                id="profile-vendor"
                value={vendor}
                onChange={(e) => setVendor(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              >
                {selectedAdapterMeta.supportedVendors.map((v) => (
                  <option key={v} value={v}>
                    {v}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="profile-method" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Connection Method
              </label>
              <select
                id="profile-method"
                value={connectionMethod}
                onChange={(e) => handleMethodChange(e.target.value as ConnectionMethod)}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              >
                {(selectedAdapterMeta?.supportedConnectionMethods ?? ['https_rest']).map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="profile-cred" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Credential Reference
              </label>
              <select
                id="profile-cred"
                value={credentialRefId}
                onChange={(e) => setCredentialRefId(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              >
                <option value="">None (Unauthenticated / Offline)</option>
                {compatibleCredentials.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.label} ({c.category})
                  </option>
                ))}
              </select>
              {fieldErrors.credentialRefId && (
                <p className="mt-1 text-[11px] text-red-600 dark:text-red-400">
                  {fieldErrors.credentialRefId.join(' ')}
                </p>
              )}
            </div>
          </div>

          <div>
            <label htmlFor="profile-target" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              {connectionMethod === 'offline_snapshot'
                ? 'Offline Asset Identifier'
                : 'Target Hostname (Public FQDN or IP)'}
            </label>
            <input
              id="profile-target"
              type="text"
              required
              value={targetHost}
              onChange={(e) => {
                setTargetHost(e.target.value);
                if (!authorizationScope || authorizationScope === targetHost) {
                  setAuthorizationScope(e.target.value);
                }
              }}
              placeholder={
                connectionMethod === 'offline_snapshot'
                  ? 'e.g. airgap-firewall-01'
                  : 'e.g. infra-target.example.com'
              }
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
            />
            {fieldErrors.targetHost && (
              <p data-testid="profile-target-error" className="mt-1 text-[11px] text-red-600 dark:text-red-400">
                {fieldErrors.targetHost.join(' ')}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="profile-scope" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Locked Authorization Scope
            </label>
            <input
              id="profile-scope"
              type="text"
              required
              value={authorizationScope}
              onChange={(e) => setAuthorizationScope(e.target.value)}
              placeholder="Must match target host exactly"
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
            />
            {fieldErrors.authorizationScope && (
              <p className="mt-1 text-[11px] text-red-600 dark:text-red-400">
                {fieldErrors.authorizationScope.join(' ')}
              </p>
            )}
          </div>

          {connectionMethod === 'ssh' && (
            <div>
              <label htmlFor="profile-ssh-fp" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Enrolled SSH Host Key SHA-256 Fingerprint (Required)
              </label>
              <input
                id="profile-ssh-fp"
                type="text"
                required
                value={sshHostKeyFingerprint}
                onChange={(e) => setSshHostKeyFingerprint(e.target.value)}
                placeholder="SHA256:..."
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              />
              {fieldErrors.sshSettings && (
                <p className="mt-1 text-[11px] text-red-600 dark:text-red-400">
                  {fieldErrors.sshSettings.join(' ')}
                </p>
              )}
            </div>
          )}

          {schemaFields.length > 0 && (
            <div className="space-y-2.5 border-t border-slate-200 pt-3 dark:border-slate-800">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Adapter Configuration (Non-Secret)
              </div>
              {schemaFields.map((field) => (
                <div key={field.key}>
                  <label
                    htmlFor={`adapter-cfg-${field.key}`}
                    className="block font-mono text-[11px] font-medium text-slate-600 dark:text-slate-400"
                  >
                    {field.key}
                  </label>
                  <input
                    id={`adapter-cfg-${field.key}`}
                    type="text"
                    value={adapterConfigValues[field.key] ?? ''}
                    onChange={(e) =>
                      setAdapterConfigValues((prev) => ({
                        ...prev,
                        [field.key]: e.target.value,
                      }))
                    }
                    placeholder={field.description || field.defaultValue || field.key}
                    className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                  />
                </div>
              ))}
            </div>
          )}

          {/* Progressive Disclosure: Advanced Connection Security Settings */}
          <div className="border-t border-slate-200 pt-3 dark:border-slate-800">
            <button
              type="button"
              aria-expanded={showAdvanced}
              onClick={() => setShowAdvanced((prev) => !prev)}
              className="flex w-full items-center justify-between text-xs font-medium text-slate-700 hover:text-slate-950 dark:text-slate-300"
            >
              <span>Advanced Security &amp; Timeout Settings</span>
              {showAdvanced ? (
                <ChevronDown className="h-4 w-4 text-slate-500 dark:text-slate-400" aria-hidden="true" />
              ) : (
                <ChevronRight className="h-4 w-4 text-slate-500 dark:text-slate-400" aria-hidden="true" />
              )}
            </button>
            {showAdvanced && (
              <div className="mt-3 grid grid-cols-2 gap-3">
                {connectionMethod === 'https_rest' && (
                  <div className="col-span-2">
                    <label htmlFor="profile-basepath" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Read-Only API Path
                    </label>
                    <input
                      id="profile-basepath"
                      type="text"
                      value={basePath}
                      onChange={(e) => setBasePath(e.target.value)}
                      placeholder="/api/v1/status"
                      className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                    />
                  </div>
                )}
                {connectionMethod !== 'offline_snapshot' && (
                  <div>
                    <label htmlFor="profile-port" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Port
                    </label>
                    <input
                      id="profile-port"
                      type="number"
                      min={1}
                      max={65535}
                      value={port}
                      onChange={(e) => setPort(e.target.value)}
                      className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                    />
                  </div>
                )}
                <div>
                  <label htmlFor="profile-timeout" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Timeout (ms)
                  </label>
                  <input
                    id="profile-timeout"
                    type="number"
                    min={1000}
                    max={30000}
                    value={connectionTimeoutMs}
                    onChange={(e) => setConnectionTimeoutMs(e.target.value)}
                    className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                  />
                </div>
                {(connectionMethod === 'https_rest' ||
                  connectionMethod === 'winrm' ||
                  connectionMethod === 'ldaps') && (
                  <div className="col-span-2">
                    <label htmlFor="profile-sni" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Expected TLS Server Name (Optional)
                    </label>
                    <input
                      id="profile-sni"
                      type="text"
                      value={expectedServerName}
                      onChange={(e) => setExpectedServerName(e.target.value)}
                      placeholder="TLS certificate verification is always enforced"
                      className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                    />
                  </div>
                )}
              </div>
            )}
          </div>

          <button
            type="submit"
            disabled={submittingProfile}
            className="w-full rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            {submittingProfile ? 'Validating & Saving Profile...' : 'Save Connection Profile'}
          </button>
        </form>

        {/* Saved Profiles Table */}
        <section className="lg:col-span-7 rounded-lg border border-slate-200 bg-white overflow-hidden self-start dark:bg-[#111827] dark:border-slate-800">
          <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Configured Connection Profiles ({profiles.length})
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Server-side connection profiles with locked authorization scope and zero embedded credentials.
            </p>
          </div>

          {profiles.length === 0 ? (
            <div className="px-6 py-12 text-center text-xs text-slate-500 dark:text-slate-400">
              No connection profiles configured yet. Create a read-only HTTPS/REST, SSH, WinRM, LDAPS, or Offline Snapshot profile on the left to test staged connection validation and evidence collection.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-600 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400">
                    <th className="px-5 py-2.5">Profile / Target</th>
                    <th className="px-3 py-2.5">Adapter &amp; Method</th>
                    <th className="px-3 py-2.5">Status</th>
                    <th className="px-5 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {profiles.map((profile) => (
                    <tr key={profile.id} data-testid={`profile-row-${profile.id}`}>
                      <td className="px-5 py-3">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">{profile.displayName}</div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {profile.targetHost}
                          {profile.port ? `:${profile.port}` : ''} · scope: {profile.authorizationScope}
                        </div>
                      </td>
                      <td className="px-3 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                        <div>{profile.adapterId}</div>
                        <div className="text-slate-500 dark:text-slate-400">
                          {profile.connectionMethod}
                          {profile.vendor ? ` · ${profile.vendor}` : ''}
                        </div>
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <span
                          className={
                            profile.status === 'verified'
                              ? 'font-semibold text-emerald-700'
                              : profile.status === 'validation_failed'
                                ? 'font-semibold text-red-700 dark:text-red-400' : 'font-medium text-slate-500 dark:text-slate-400'
                          }
                        >
                          {profile.status.replace('_', ' ')}
                        </span>
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onTestProfile(profile.id)}
                            className="rounded-md bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
                          >
                            Test / Collect
                          </button>
                          <button
                            type="button"
                            aria-label={`Delete profile ${profile.displayName}`}
                            onClick={() => void handleDeleteProfile(profile.id)}
                            className="rounded px-2 py-1 text-slate-500 hover:bg-red-50 hover:text-red-700 dark:text-slate-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
