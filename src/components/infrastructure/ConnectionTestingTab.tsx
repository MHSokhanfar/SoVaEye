import { useEffect, useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  Database,
  KeyRound,
  Play,
  ShieldAlert,
  Square,
  XCircle,
} from 'lucide-react';
import type {
  AdapterExecutionStatus,
  ConnectionValidationResult,
  InfrastructureConnectionProfile,
  InfrastructureExecutionResult,
  ValidationStageName,
} from '../../infrastructure/types';

interface ConnectionTestingTabProps {
  authToken: string | null;
  operatorId: string | null;
  profiles: InfrastructureConnectionProfile[];
  initialProfileId: string | null;
  onValidationCompleted: () => Promise<void>;
}

const STAGE_LABELS: Record<ValidationStageName, string> = {
  configuration: '1. Configuration Validation',
  credential: '2. Credential Reference',
  reachability: '3. Safe Network Reachability / Input',
  authentication: '4. Authentication',
  platform_identification: '5. Platform Identification',
  permissions: '6. Read-Only Permissions',
};

const ALL_STAGES: readonly ValidationStageName[] = [
  'configuration',
  'credential',
  'reachability',
  'authentication',
  'platform_identification',
  'permissions',
];

const EXECUTION_STATUS_META: Record<
  AdapterExecutionStatus,
  { label: string; colorClass: string }
> = {
  configuration_valid: {
    label: 'Configuration Valid (Not Connected)',
    colorClass: 'text-slate-700 dark:text-slate-300',
  },
  connection_successful: {
    label: 'Connection Successful',
    colorClass: 'text-emerald-700 dark:text-emerald-400',
  },
  authentication_successful: {
    label: 'Authentication Successful',
    colorClass: 'text-emerald-700 dark:text-emerald-400',
  },
  collection_successful: {
    label: 'Collection Successful',
    colorClass: 'text-emerald-700 dark:text-emerald-400',
  },
  insufficient_evidence: {
    label: 'Insufficient Evidence',
    colorClass: 'text-amber-700 dark:text-amber-400',
  },
  unsupported: {
    label: 'Unsupported Vendor / Protocol',
    colorClass: 'text-amber-700 dark:text-amber-400',
  },
  connection_failed: {
    label: 'Connection Failed',
    colorClass: 'text-red-700 dark:text-red-400',
  },
};

const DEFAULT_OFFLINE_SAMPLE = JSON.stringify(
  {
    product: 'Enterprise Firewall Appliance',
    version: '10.2.4',
    managementPlane: {
      httpsOnly: true,
      sshHostKeyRequired: true,
      snmpV1Enabled: false,
    },
  },
  null,
  2
);

export function ConnectionTestingTab({
  authToken,
  operatorId,
  profiles,
  initialProfileId,
  onValidationCompleted,
}: ConnectionTestingTabProps) {
  const [selectedProfileId, setSelectedProfileId] = useState<string>(initialProfileId ?? '');
  const [authorizingIdentity, setAuthorizingIdentity] = useState(operatorId || '');
  const [ticketRef, setTicketRef] = useState('CHG-READONLY-001');
  const [hoursValid, setHoursValid] = useState(4);
  const [offlineFilename, setOfflineFilename] = useState('appliance-snapshot.json');
  const [offlineContent, setOfflineContent] = useState(DEFAULT_OFFLINE_SAMPLE);

  const [testing, setTesting] = useState(false);
  const [collecting, setCollecting] = useState(false);
  const [testError, setTestError] = useState<string | null>(null);
  const [result, setResult] = useState<ConnectionValidationResult | null>(null);
  const [collectionResult, setCollectionResult] = useState<
    (InfrastructureExecutionResult & { runId?: string }) | null
  >(null);
  const activeAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (initialProfileId && profiles.some((p) => p.id === initialProfileId)) {
      setSelectedProfileId(initialProfileId);
    } else if (!selectedProfileId && profiles.length > 0) {
      setSelectedProfileId(profiles[0].id);
    }
  }, [initialProfileId, profiles, selectedProfileId]);

  useEffect(() => {
    if (operatorId && !authorizingIdentity) {
      setAuthorizingIdentity(operatorId);
    }
  }, [operatorId, authorizingIdentity]);

  const selectedProfile = useMemo(
    () => profiles.find((p) => p.id === selectedProfileId) ?? null,
    [profiles, selectedProfileId]
  );

  const buildAuthorizationPayload = (profile: InfrastructureConnectionProfile) => {
    const expiresAt = new Date(
      Date.now() + Math.max(1, hoursValid) * 60 * 60 * 1000
    ).toISOString();
    return {
      id: `auth_${Date.now()}`,
      targetScope: profile.authorizationScope,
      platformScope: [profile.platformFamily],
      allowedConnectionMethods: [profile.connectionMethod],
      permittedOperations: [...profile.allowedOperations],
      expiresAt,
      authorizingIdentity: authorizingIdentity.trim(),
      operationMode: 'read_only' as const,
      ticketOrReference: ticketRef.trim() || undefined,
      createdAt: new Date().toISOString(),
    };
  };

  const handleCancelActive = () => {
    activeAbortRef.current?.abort();
    activeAbortRef.current = null;
  };

  const handleRunTest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authToken || !selectedProfile) return;
    setTesting(true);
    setTestError(null);
    setResult(null);

    const controller = new AbortController();
    activeAbortRef.current = controller;

    try {
      const resp = await fetch('/api/infrastructure/connections/validate', {
        method: 'POST',
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          profileId: selectedProfile.id,
          authorization: buildAuthorizationPayload(selectedProfile),
          ...(selectedProfile.connectionMethod === 'offline_snapshot'
            ? {
                offlineSnapshot: {
                  filename: offlineFilename,
                  rawContent: offlineContent,
                  sourceLabel: 'gui_offline_validation',
                },
              }
            : {}),
        }),
      });

      const data = await resp.json().catch(() => null);
      if (!data || typeof data !== 'object' || !Array.isArray(data.stages)) {
        setTestError(data?.error || `Connection validation failed with HTTP ${resp.status}.`);
        return;
      }
      setResult(data as ConnectionValidationResult);
      await onValidationCompleted();
    } catch (err) {
      if ((err as Error)?.name === 'AbortError') {
        setTestError('Connection test cancelled by operator.');
      } else {
        setTestError('Network error while contacting /api/infrastructure/connections/validate.');
      }
    } finally {
      activeAbortRef.current = null;
      setTesting(false);
    }
  };

  const handleRunCollection = async () => {
    if (!authToken || !selectedProfile) return;
    setCollecting(true);
    setTestError(null);
    setCollectionResult(null);

    const controller = new AbortController();
    activeAbortRef.current = controller;

    const operation =
      selectedProfile.connectionMethod === 'offline_snapshot'
        ? 'ingest_offline_snapshot'
        : selectedProfile.allowedOperations.includes('collect_readonly_config')
          ? 'collect_readonly_config'
          : 'collect_readonly_metadata';

    try {
      const resp = await fetch('/api/infrastructure/connections/collect', {
        method: 'POST',
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          profileId: selectedProfile.id,
          operation,
          authorization: buildAuthorizationPayload(selectedProfile),
          ...(selectedProfile.connectionMethod === 'offline_snapshot'
            ? {
                offlineSnapshot: {
                  filename: offlineFilename,
                  rawContent: offlineContent,
                  sourceLabel: 'gui_offline_collection',
                },
              }
            : {}),
        }),
      });

      const data = await resp.json().catch(() => null);
      if (!data || typeof data !== 'object' || !Array.isArray(data.evidence)) {
        setTestError(data?.error || `Read-only collection failed with HTTP ${resp.status}.`);
        return;
      }
      setCollectionResult(data as InfrastructureExecutionResult & { runId?: string });
    } catch (err) {
      if ((err as Error)?.name === 'AbortError') {
        setTestError('Read-only collection cancelled by operator.');
      } else {
        setTestError('Network error while contacting /api/infrastructure/connections/collect.');
      }
    } finally {
      activeAbortRef.current = null;
      setCollecting(false);
    }
  };

  if (!authToken) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white px-6 py-10 text-center dark:bg-[#111827] dark:border-slate-800">
        <KeyRound className="mx-auto h-7 w-7 text-slate-400" aria-hidden="true" />
        <h2 className="mt-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
          Operator Session Required for Connection Testing
        </h2>
        <p className="mx-auto mt-1.5 max-w-lg text-xs text-slate-600 dark:text-slate-400">
          Sign in or claim an operator passcode in the banner above before running authorized connection validation tests or read-only evidence collection.
        </p>
      </div>
    );
  }

  const busy = testing || collecting;

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      {/* Left: Explicit Read-Only Authorization & Test/Collection Controls */}
      <form
        onSubmit={handleRunTest}
        className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 space-y-4 self-start dark:bg-[#111827] dark:border-slate-800"
      >
        <div className="border-b border-slate-200 pb-3 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Authorized Read-Only Connection Test &amp; Collection
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Every operation validates an explicit time-bounded read-only authorization record on the backend before executing.
          </p>
        </div>

        <div>
          <label htmlFor="test-profile" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
            Connection Profile
          </label>
          <select
            id="test-profile"
            value={selectedProfileId}
            onChange={(e) => {
              setSelectedProfileId(e.target.value);
              setResult(null);
              setCollectionResult(null);
            }}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          >
            {profiles.length === 0 && <option value="">No profiles available</option>}
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.displayName} ({p.adapterId} · {p.targetHost})
              </option>
            ))}
          </select>
        </div>

        {selectedProfile && (
          <div className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2.5 text-xs text-slate-700 space-y-1 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-300">
            <div>
              <span className="text-slate-500 dark:text-slate-400">Target Scope: </span>
              <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                {selectedProfile.authorizationScope}
              </span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400">Transport: </span>
              <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                {selectedProfile.connectionMethod}
                {selectedProfile.vendor ? ` · ${selectedProfile.vendor}` : ''}
              </span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400">Operation Mode: </span>
              <span className="font-mono font-medium text-emerald-700 dark:text-emerald-400">read_only (Enforced)</span>
            </div>
          </div>
        )}

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label htmlFor="auth-identity" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Authorizing Identity
            </label>
            <input
              id="auth-identity"
              type="text"
              required
              value={authorizingIdentity}
              onChange={(e) => setAuthorizingIdentity(e.target.value)}
              placeholder="sec-architect@org.example"
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="auth-hours" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Authorization Window (hrs)
            </label>
            <input
              id="auth-hours"
              type="number"
              min={1}
              max={72}
              value={hoursValid}
              onChange={(e) => setHoursValid(Number(e.target.value))}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
            />
          </div>
        </div>

        <div>
          <label htmlFor="auth-ticket" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
            Change / Authorization Reference (Optional)
          </label>
          <input
            id="auth-ticket"
            type="text"
            value={ticketRef}
            onChange={(e) => setTicketRef(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>

        {selectedProfile?.connectionMethod === 'offline_snapshot' && (
          <div className="space-y-3 border-t border-slate-200 pt-3 dark:border-slate-800">
            <div>
              <label htmlFor="offline-filename" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Offline Snapshot Filename (.json, .yaml, .yml, .txt, .conf)
              </label>
              <input
                id="offline-filename"
                type="text"
                required
                value={offlineFilename}
                onChange={(e) => setOfflineFilename(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="offline-content" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Offline Snapshot Content (Treated as Untrusted Input)
              </label>
              <textarea
                id="offline-content"
                rows={6}
                required
                value={offlineContent}
                onChange={(e) => setOfflineContent(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-[11px] text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              />
            </div>
          </div>
        )}

        {testError && (
          <div role="alert" className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400">
            {testError}
          </div>
        )}

        <div className="flex flex-col gap-2 sm:flex-row">
          <button
            type="submit"
            disabled={busy || !selectedProfile}
            data-testid="run-connection-test-btn"
            className="inline-flex flex-1 items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{testing ? 'Validating...' : 'Test Connection'}</span>
          </button>

          <button
            type="button"
            disabled={busy || !selectedProfile}
            data-testid="run-readonly-collect-btn"
            onClick={() => void handleRunCollection()}
            className="inline-flex flex-1 items-center justify-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-900 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-100"
          >
            <Database className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{collecting ? 'Collecting...' : 'Run Read-Only Collection'}</span>
          </button>

          {busy && (
            <button
              type="button"
              onClick={handleCancelActive}
              className="inline-flex items-center justify-center gap-1.5 rounded-md border border-red-300 bg-red-50 px-3 py-2 text-xs font-medium text-red-700 hover:bg-red-100 dark:bg-red-950/35 dark:border-red-800/70 dark:text-red-400"
            >
              <Square className="h-3 w-3" aria-hidden="true" />
              <span>Cancel</span>
            </button>
          )}
        </div>
      </form>

      {/* Right: Staged Validation & Read-Only Collection Reports */}
      <div className="lg:col-span-7 space-y-6 self-start">
        <section
          className="rounded-lg border border-slate-200 bg-white p-6 dark:bg-[#111827] dark:border-slate-800"
          data-testid="connection-validation-results"
        >
          <div className="border-b border-slate-200 pb-4 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Staged Connection Validation Results
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Explicitly separates configuration validity, reachability, authentication, verified platform identity, and read-only permissions.
            </p>
          </div>

          {!result ? (
            <div className="py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              Select a connection profile and click <strong>Test Connection</strong> to run staged validation.
            </div>
          ) : (
            <div className="mt-4 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
                <div>
                  <div
                    className={`text-sm font-bold ${
                      result.executionStatus
                        ? EXECUTION_STATUS_META[result.executionStatus].colorClass
                        : result.overallStatus === 'passed'
                          ? 'text-emerald-700'
                          : result.overallStatus === 'not_implemented'
                            ? 'text-amber-700 dark:text-amber-400' : 'text-red-700 dark:text-red-400'
                    }`}
                  >
                    {result.executionStatus
                      ? EXECUTION_STATUS_META[result.executionStatus].label
                      : result.overallStatus === 'passed'
                        ? 'Validation Passed'
                        : result.overallStatus === 'not_implemented'
                          ? 'Adapter Not Implemented'
                          : 'Validation Failed'}
                  </div>
                  <p className="mt-1 text-xs text-slate-700 dark:text-slate-300">{result.message}</p>
                  <div className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    Code: {result.code} · {result.timestamp}
                  </div>
                </div>

                <div className="text-right text-xs">
                  <div className="text-slate-500 dark:text-slate-400">Measured Latency</div>
                  <div className="mt-0.5 font-mono text-base font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    {result.latencyMs !== null ? `${result.latencyMs} ms` : 'Not measured'}
                  </div>
                </div>
              </div>

              {result.platformIdentity && (
                <div className="rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-xs dark:bg-[#0D1424] dark:border-slate-800">
                  <div className="font-semibold text-slate-900 dark:text-slate-100">Verified Platform Identity</div>
                  <div className="mt-1 text-slate-700 dark:text-slate-300">
                    {result.platformIdentity.product}
                    {result.platformIdentity.version ? ` v${result.platformIdentity.version}` : ''} ·{' '}
                    <span className="font-mono text-slate-500 dark:text-slate-400">
                      source: {result.platformIdentity.evidenceSource}
                    </span>
                  </div>
                </div>
              )}

              <div className="divide-y divide-slate-100 border-t border-b border-slate-100 dark:border-slate-800/70 dark:divide-slate-800/70">
                {ALL_STAGES.map((stageName) => {
                  const entry = result.stages.find((s) => s.stage === stageName);
                  const outcome = entry?.status ?? 'skipped';
                  return (
                    <div
                      key={stageName}
                      data-testid={`validation-stage-${stageName}`}
                      className="flex items-start justify-between gap-4 py-3"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {STAGE_LABELS[stageName]}
                        </div>
                        <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
                          {entry?.message ?? 'Not executed because an earlier validation stage stopped.'}
                        </p>
                      </div>
                      <div className="shrink-0 text-right text-xs whitespace-nowrap">
                        {outcome === 'passed' ? (
                          <span className="inline-flex items-center gap-1 font-semibold text-emerald-700 dark:text-emerald-400">
                            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                            Passed
                          </span>
                        ) : outcome === 'failed' ? (
                          <span className="inline-flex items-center gap-1 font-semibold text-red-700 dark:text-red-400">
                            <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                            Failed
                          </span>
                        ) : outcome === 'not_implemented' ? (
                          <span className="inline-flex items-center gap-1 font-semibold text-amber-700 dark:text-amber-400">
                            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                            Not Implemented
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 font-medium text-slate-500 dark:text-slate-400">
                            <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                            {outcome === 'unverified' ? 'Unverified' : 'Skipped'}
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>

              {result.limitations && result.limitations.length > 0 && (
                <div className="rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs text-slate-600 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400">
                  <div className="font-semibold text-slate-900 dark:text-slate-100">Adapter Limitations</div>
                  <ul className="mt-1 list-disc pl-4 space-y-0.5">
                    {result.limitations.map((lim) => (
                      <li key={lim}>{lim}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </section>

        {/* Read-Only Evidence Collection Results */}
        {collectionResult && (
          <section
            className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 dark:bg-[#111827] dark:border-slate-800"
            data-testid="connection-collection-results"
          >
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Read-Only Evidence Collection Output
                </h2>
                <div
                  className={`mt-1 text-xs font-bold ${
                    collectionResult.executionStatus
                      ? EXECUTION_STATUS_META[collectionResult.executionStatus].colorClass
                      : collectionResult.status === 'completed'
                        ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-700 dark:text-red-400'
                  }`}
                >
                  {collectionResult.executionStatus
                    ? EXECUTION_STATUS_META[collectionResult.executionStatus].label
                    : collectionResult.status}
                </div>
                {collectionResult.errorMessage && (
                  <p className="mt-1 text-xs text-red-700 dark:text-red-400">{collectionResult.errorMessage}</p>
                )}
              </div>
              <div className="text-right font-mono text-xs text-slate-600 tabular-nums dark:text-slate-400">
                <div>{collectionResult.evidence.length} evidence artifacts</div>
                <div>{collectionResult.findings.length} normalized findings</div>
              </div>
            </div>

            {collectionResult.evidence.length > 0 && (
              <div>
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Collected Evidence (SHA-256 Verified &amp; Secret-Redacted)
                </h3>
                <div className="mt-2 divide-y divide-slate-100 border-t border-b border-slate-100 dark:border-slate-800/70 dark:divide-slate-800/70">
                  {collectionResult.evidence.map((ev) => (
                    <div key={ev.evidenceId} className="py-2 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {ev.evidenceType}
                        </span>
                        <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                          sha256:{ev.integrity.digest.slice(0, 16)}…
                        </span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">
                        {ev.sourceType} · {ev.collectionMethod} · {ev.integrity.byteLength} bytes
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {collectionResult.findings.length > 0 && (
              <div>
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Normalized Security Findings
                </h3>
                <div className="mt-2 divide-y divide-slate-100 border-t border-b border-slate-100 dark:border-slate-800/70 dark:divide-slate-800/70">
                  {collectionResult.findings.map((f) => (
                    <div key={f.id} className="py-2.5 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{f.title}</span>
                        <span className="font-mono text-[11px] font-semibold uppercase text-slate-700 dark:text-slate-300">
                          {f.severity}
                        </span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">{f.description}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {collectionResult.partialErrors && collectionResult.partialErrors.length > 0 && (
              <div className="rounded-md border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200">
                <div className="font-semibold">Partial Collection Errors</div>
                <ul className="mt-1 list-disc pl-4 space-y-0.5">
                  {collectionResult.partialErrors.map((pe, idx) => (
                    <li key={`${pe.code}-${idx}`}>
                      <span className="font-mono">{pe.resource}</span>: {pe.message} ({pe.code})
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        )}
      </div>
    </div>
  );
}
