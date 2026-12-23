import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode2,
  FileJson,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import type {
  SimulationEnvironmentProfile,
  SimulationRunDetail,
  SimulationRunSummary,
  SimulationScenarioDefinition,
} from '../../infrastructure/simulation/types';
import { ConfirmDialog } from '../ui';

interface SimulationTabProps {
  authToken: string | null;
  operatorId: string | null;
}

const WARNING_TEXT = 'SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE';

export function SimulationTab({ authToken, operatorId }: SimulationTabProps) {
  const [environments, setEnvironments] = useState<SimulationEnvironmentProfile[]>([]);
  const [scenarios, setScenarios] = useState<SimulationScenarioDefinition[]>([]);
  const [runs, setRuns] = useState<SimulationRunSummary[]>([]);
  const [selectedEnvId, setSelectedEnvId] = useState<string>('env_small_enterprise');
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>('baseline_assessment');
  const [seedInput, setSeedInput] = useState<string>('');
  const [activeRun, setActiveRun] = useState<SimulationRunDetail | null>(null);
  const [loadingCatalog, setLoadingCatalog] = useState(false);
  const [running, setRunning] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [confirmResetOpen, setConfirmResetOpen] = useState(false);
  const [exportingFormat, setExportingFormat] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const authHeaders = useMemo(
    () => (authToken ? { Authorization: `Bearer ${authToken}` } : undefined),
    [authToken]
  );

  const loadSimulationData = useCallback(async () => {
    if (!authHeaders) {
      setEnvironments([]);
      setScenarios([]);
      setRuns([]);
      setActiveRun(null);
      return;
    }
    setLoadingCatalog(true);
    setError(null);
    try {
      const [envResp, scenResp, runsResp] = await Promise.all([
        fetch('/api/simulation/environments', { headers: authHeaders }),
        fetch('/api/simulation/scenarios', { headers: authHeaders }),
        fetch('/api/simulation/runs?limit=25', { headers: authHeaders }),
      ]);
      if (!envResp.ok || !scenResp.ok || !runsResp.ok) {
        throw new Error('Failed to load simulation catalog and runs from backend.');
      }
      const envData = await envResp.json();
      const scenData = await scenResp.json();
      const runsData = await runsResp.json();

      const nextEnvs = Array.isArray(envData?.environments) ? envData.environments : [];
      const nextScenarios = Array.isArray(scenData?.scenarios) ? scenData.scenarios : [];
      const nextRuns = Array.isArray(runsData?.runs) ? runsData.runs : [];

      setEnvironments(nextEnvs);
      setScenarios(nextScenarios);
      setRuns(nextRuns);

      if (nextEnvs.length > 0 && !nextEnvs.some((e: SimulationEnvironmentProfile) => e.id === selectedEnvId)) {
        setSelectedEnvId(nextEnvs[0].id);
      }
      if (nextRuns.length > 0 && !activeRun) {
        const detailResp = await fetch(`/api/simulation/runs/${encodeURIComponent(nextRuns[0].runId)}`, {
          headers: authHeaders,
        });
        if (detailResp.ok) {
          const detailData = await detailResp.json();
          if (detailData?.run) setActiveRun(detailData.run);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach simulation endpoints.');
    } finally {
      setLoadingCatalog(false);
    }
  }, [authHeaders, selectedEnvId, activeRun]);

  useEffect(() => {
    void loadSimulationData();
  }, [authToken]);

  const selectedEnv = useMemo(
    () => environments.find((e) => e.id === selectedEnvId) ?? null,
    [environments, selectedEnvId]
  );

  const selectedScenario = useMemo(
    () => scenarios.find((s) => s.id === selectedScenarioId) ?? null,
    [scenarios, selectedScenarioId]
  );

  const handleLoadRun = async (runId: string) => {
    if (!authHeaders) return;
    setError(null);
    try {
      const resp = await fetch(`/api/simulation/runs/${encodeURIComponent(runId)}`, {
        headers: authHeaders,
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        throw new Error(body?.error || `Failed to load run '${runId}'.`);
      }
      const data = await resp.json();
      setActiveRun(data.run ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load simulation run detail.');
    }
  };

  const handleRunSimulation = async () => {
    if (!authHeaders || !selectedEnvId) return;
    setRunning(true);
    setError(null);
    setNotice(null);
    try {
      const payload: Record<string, unknown> = {
        environmentId: selectedEnvId,
        scenarioId: selectedScenarioId,
      };
      if (seedInput.trim() !== '') {
        const parsed = Number(seedInput.trim());
        if (!Number.isFinite(parsed)) {
          setError('Seed must be a finite integer.');
          setRunning(false);
          return;
        }
        payload.seed = Math.trunc(parsed);
      }

      const resp = await fetch('/api/simulation/runs', {
        method: 'POST',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || !data?.run) {
        throw new Error(data?.error || `Simulation failed (HTTP ${resp.status}).`);
      }
      setActiveRun(data.run);
      setNotice(
        `Completed offline simulation ${data.run.runId} (${data.run.environmentId} · ${data.run.scenarioId} · seed ${data.run.seed}).`
      );
      const listResp = await fetch('/api/simulation/runs?limit=25', { headers: authHeaders });
      if (listResp.ok) {
        const listData = await listResp.json();
        setRuns(Array.isArray(listData?.runs) ? listData.runs : []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Simulation execution failed.');
    } finally {
      setRunning(false);
    }
  };

  const handleResetSimulation = async () => {
    if (!authHeaders) return;
    setResetting(true);
    setError(null);
    setNotice(null);
    try {
      const resp = await fetch('/api/simulation/reset', {
        method: 'POST',
        headers: authHeaders,
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data?.error || 'Failed to reset simulation state.');
      }
      setActiveRun(null);
      setRuns([]);
      setNotice(
        `Cleared ${data.clearedRuns ?? 0} simulated runs. Real connection profiles and vendor verification status (0/11) were untouched.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reset simulation state.');
    } finally {
      setResetting(false);
    }
  };

  const handleExport = async (format: 'html' | 'pdf' | 'json') => {
    if (!authHeaders || !activeRun) return;
    setExportingFormat(format);
    setError(null);
    try {
      const resp = await fetch(
        `/api/simulation/runs/${encodeURIComponent(activeRun.runId)}/export`,
        {
          method: 'POST',
          headers: {
            ...authHeaders,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ format }),
        }
      );
      if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        throw new Error(body?.error || `Export failed (HTTP ${resp.status}).`);
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `sovaeye_simulation_${activeRun.runId}.${format}`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      setNotice(`Exported simulated ${format.toUpperCase()} report for ${activeRun.runId}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed.');
    } finally {
      setExportingFormat(null);
    }
  };

  if (!authToken) {
    return (
      <div
        data-testid="simulation-auth-required"
        className="rounded-lg border border-slate-200 bg-white px-6 py-10 text-center dark:bg-[#111827] dark:border-slate-800"
      >
        <Lock className="mx-auto h-7 w-7 text-slate-400" aria-hidden="true" />
        <h2 className="mt-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
          Operator Session Required for Offline Enterprise Simulation
        </h2>
        <p className="mx-auto mt-1 max-w-lg text-xs text-slate-600 dark:text-slate-400">
          Sign in or claim the operator session above to launch offline simulated enterprise assessments, fault injection scenarios, and evidence integrity validation.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-5" data-testid="simulation-tab-root">
      {/* Persistent Simulation Warning Banner */}
      <div
        role="alert"
        data-testid="simulation-warning-banner"
        className="flex items-start gap-2.5 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-700/70 dark:text-amber-200"
      >
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
        <div>
          <div className="font-semibold tracking-wide">{WARNING_TEXT}</div>
          <p className="mt-0.5 text-amber-800 dark:text-amber-300">
            Strictly offline synthetic execution exercising real SoVaEye adapters, modules, and normalizers. All artifacts carry{' '}
            <span className="font-mono font-semibold">evidence_origin: simulation</span>. Simulation runs never alter real connection profiles or real vendor verification status (<span className="font-mono font-semibold">Real vendor verified: 0/11</span>).
          </p>
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-md border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400">
          {error}
        </div>
      )}

      {notice && (
        <div className="rounded-md border border-slate-200 bg-slate-50 px-4 py-2.5 text-xs text-slate-700 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-300">
          {notice}
        </div>
      )}

      {/* Control Panel: Environment + Scenario + Seed + Actions */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 dark:bg-[#111827] dark:border-slate-800">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3 dark:border-slate-800/70">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Offline Enterprise Simulation Runner
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Operator: <span className="font-mono">{operatorId}</span> · 5 deterministic enterprise environments · 25 scenarios (baseline + 24 fault injections)
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void loadSimulationData()}
              disabled={loadingCatalog}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={() => setConfirmResetOpen(true)}
              disabled={resetting || running}
              data-testid="simulation-reset-btn"
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{resetting ? 'Resetting...' : 'Reset Simulation State'}</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
          <div className="md:col-span-5">
            <label htmlFor="sim-env-select" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
              Enterprise Environment Profile
            </label>
            <select
              id="sim-env-select"
              data-testid="sim-env-select"
              value={selectedEnvId}
              onChange={(e) => setSelectedEnvId(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
            >
              {environments.map((env) => (
                <option key={env.id} value={env.id}>
                  {env.name} ({env.targets.length} targets)
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-4">
            <label htmlFor="sim-scenario-select" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
              Execution / Fault Scenario
            </label>
            <select
              id="sim-scenario-select"
              data-testid="sim-scenario-select"
              value={selectedScenarioId}
              onChange={(e) => setSelectedScenarioId(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
            >
              {scenarios.map((scen) => (
                <option key={scen.id} value={scen.id}>
                  {scen.name} [{scen.category}]
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-3 flex flex-col justify-end">
            <label htmlFor="sim-seed-input" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
              Deterministic Seed (optional)
            </label>
            <div className="mt-1 flex gap-2">
              <input
                id="sim-seed-input"
                type="number"
                value={seedInput}
                onChange={(e) => setSeedInput(e.target.value)}
                placeholder={selectedScenario ? String(selectedScenario.defaultSeed) : '80101'}
                className="w-full min-w-0 rounded-md border border-slate-300 bg-white px-2.5 py-2 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              />
              <button
                type="button"
                onClick={() => void handleRunSimulation()}
                disabled={running || loadingCatalog || !selectedEnvId}
                data-testid="simulation-run-btn"
                className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{running ? 'Running...' : 'Run Simulation'}</span>
              </button>
            </div>
          </div>
        </div>

        {/* Selected Environment & Scenario Context */}
        {selectedEnv && (
          <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs space-y-2 dark:bg-[#0D1424] dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                {selectedEnv.name} · <span className="font-mono text-slate-600 dark:text-slate-400">{selectedEnv.id}</span>
              </span>
              <span className="font-mono text-[11px] text-slate-600 dark:text-slate-400">
                Archetype: {selectedEnv.organizationArchetype} · {selectedEnv.targets.length} Synthetic Targets
              </span>
            </div>
            <p className="text-slate-600 dark:text-slate-400">{selectedEnv.description}</p>
            {selectedScenario && (
              <p className="text-slate-700 dark:text-slate-300">
                <span className="font-semibold">Selected Scenario:</span> {selectedScenario.description}
              </p>
            )}
            <div className="overflow-x-auto pt-1">
              <table className="w-full min-w-[600px] border-collapse text-left text-[11px]">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <th className="py-1.5 pr-3 font-medium">Synthetic Target</th>
                    <th className="py-1.5 pr-3 font-medium">Adapter</th>
                    <th className="py-1.5 pr-3 font-medium">Host</th>
                    <th className="py-1.5 pr-3 font-medium">Simulation Mode</th>
                    <th className="py-1.5 font-medium">Protocol</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70">
                  {selectedEnv.targets.map((t) => (
                    <tr key={t.targetId}>
                      <td className="py-1.5 pr-3 font-mono text-slate-800 dark:text-slate-200">{t.targetId}</td>
                      <td className="py-1.5 pr-3 font-mono text-slate-700 dark:text-slate-300">{t.adapterId}</td>
                      <td className="py-1.5 pr-3 font-mono text-slate-600 dark:text-slate-400">{t.targetHost}:{t.port}</td>
                      <td className="py-1.5 pr-3 font-mono text-slate-600 dark:text-slate-400">{t.simulationMode}</td>
                      <td className="py-1.5 font-mono text-slate-600 dark:text-slate-400">{t.connectionMethod}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* Run History Selector */}
      {runs.length > 0 && (
        <section className="rounded-lg border border-slate-200 bg-white p-4 dark:bg-[#111827] dark:border-slate-800">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Simulated Run History ({runs.length})
          </h3>
          <div className="mt-2.5 flex flex-wrap gap-2">
            {runs.slice(0, 10).map((r) => {
              const selected = activeRun?.runId === r.runId;
              return (
                <button
                  key={r.runId}
                  type="button"
                  onClick={() => void handleLoadRun(r.runId)}
                  className={`rounded-md border px-3 py-1.5 text-left text-xs transition-colors ${
                    selected
                      ? 'border-slate-900 bg-slate-900 text-white dark:bg-blue-600 dark:border-blue-500' : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-800 dark:text-slate-300'
                  }`}
                >
                  <div className="font-mono font-medium">{r.runId}</div>
                  <div className={`text-[11px] ${selected ? 'text-slate-300' : 'text-slate-500 dark:text-slate-400'}`}>
                    {r.environmentId} · {r.scenarioId} · {r.totalFindings} findings
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {/* Active Simulation Run Details */}
      {activeRun && (
        <section className="space-y-4" data-testid="simulation-run-detail">
          {/* Overview + Integrity + Export Actions */}
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 dark:bg-[#111827] dark:border-slate-800">
            <div className="flex flex-col justify-between gap-3 border-b border-slate-100 pb-3 md:flex-row md:items-center dark:border-slate-800/70">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Simulation Run <span className="font-mono">{activeRun.runId}</span>
                  </h3>
                  <span className="rounded border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-800 dark:bg-amber-950/35 dark:border-amber-700/70 dark:text-amber-300">
                    evidence_origin: {activeRun.evidence_origin}
                  </span>
                  <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-700 dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-300">
                    {activeRun.status}
                  </span>
                </div>
                <p className="mt-1 font-mono text-xs text-slate-600 dark:text-slate-400">
                  {activeRun.environmentName} ({activeRun.environmentId}) · Scenario: {activeRun.scenarioId} · Seed: {activeRun.seed} · {activeRun.durationMs}ms
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleExport('html')}
                  disabled={exportingFormat !== null}
                  data-testid="sim-export-html"
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
                >
                  <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{exportingFormat === 'html' ? 'Exporting...' : 'Export HTML'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport('pdf')}
                  disabled={exportingFormat !== null}
                  data-testid="sim-export-pdf"
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{exportingFormat === 'pdf' ? 'Exporting...' : 'Export PDF'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport('json')}
                  disabled={exportingFormat !== null}
                  data-testid="sim-export-json"
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-200"
                >
                  <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{exportingFormat === 'json' ? 'Exporting...' : 'Export JSON'}</span>
                </button>
              </div>
            </div>

            {/* Key Counters */}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5 text-xs">
              <div className="rounded border border-slate-200 p-3 dark:border-slate-800">
                <div className="text-slate-500 dark:text-slate-400">Evidence Integrity</div>
                <div className="mt-1 flex items-center gap-1.5 font-mono text-sm font-semibold">
                  {activeRun.evidenceIntegrity?.valid ? (
                    <CheckCircle2 className="h-4 w-4 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="h-4 w-4 text-red-700 dark:text-red-400" aria-hidden="true" />
                  )}
                  <span
                    className={
                      activeRun.evidenceIntegrity?.valid ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-700 dark:text-red-400'
                    }
                  >
                    {activeRun.evidenceIntegrity
                      ? `${activeRun.evidenceIntegrity.checks.filter((c) => c.passed).length}/${activeRun.evidenceIntegrity.checks.length}`
                      : 'N/A'}
                  </span>
                </div>
              </div>
              <div className="rounded border border-slate-200 p-3 dark:border-slate-800">
                <div className="text-slate-500 dark:text-slate-400">Evidence Records</div>
                <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  {activeRun.evidence.length}
                </div>
              </div>
              <div className="rounded border border-slate-200 p-3 dark:border-slate-800">
                <div className="text-slate-500 dark:text-slate-400">Critical / High</div>
                <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-red-700 dark:text-red-400">
                  {activeRun.severityCounts.Critical ?? 0} / {activeRun.severityCounts.High ?? 0}
                </div>
              </div>
              <div className="rounded border border-slate-200 p-3 dark:border-slate-800">
                <div className="text-slate-500 dark:text-slate-400">Medium / Low</div>
                <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-amber-700 dark:text-amber-400">
                  {activeRun.severityCounts.Medium ?? 0} / {activeRun.severityCounts.Low ?? 0}
                </div>
              </div>
              <div className="rounded border border-slate-200 p-3 dark:border-slate-800">
                <div className="text-slate-500 dark:text-slate-400">Total Findings</div>
                <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  {activeRun.soVaEyeFindings.length}
                </div>
              </div>
            </div>

            {/* Adapter Execution Table */}
            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-2 dark:text-slate-400">
                Adapter Execution Results ({activeRun.adapterExecutions.length})
              </h4>
              <div className="overflow-x-auto rounded border border-slate-200 dark:border-slate-800">
                <table className="w-full min-w-[740px] border-collapse text-left text-xs">
                  <thead className="bg-slate-50 text-[11px] text-slate-600 dark:bg-[#0D1424] dark:text-slate-400">
                    <tr className="border-b border-slate-200 dark:border-slate-800">
                      <th className="px-3 py-2 font-medium">Adapter</th>
                      <th className="px-3 py-2 font-medium">Synthetic Target</th>
                      <th className="px-3 py-2 font-medium">Transport</th>
                      <th className="px-3 py-2 font-medium">Auth / Conn / Collect</th>
                      <th className="px-3 py-2 font-medium">Status</th>
                      <th className="px-3 py-2 font-medium text-right">Evidence</th>
                      <th className="px-3 py-2 font-medium text-right">Findings</th>
                      <th className="px-3 py-2 font-medium">Classification</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                    {activeRun.adapterExecutions.map((ar) => (
                      <tr key={ar.syntheticTargetId}>
                        <td className="px-3 py-2 font-mono text-slate-900 dark:text-slate-100">{ar.adapterId}</td>
                        <td className="px-3 py-2 font-mono text-slate-600 dark:text-slate-400">{ar.syntheticTargetId}</td>
                        <td className="px-3 py-2 font-mono text-slate-600 dark:text-slate-400">{ar.transportType}</td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                          {ar.authenticationOutcome} / {ar.connectionOutcome} / {ar.collectionOutcome}
                        </td>
                        <td className="px-3 py-2 font-mono text-slate-800 dark:text-slate-200">{ar.resultStatus}</td>
                        <td className="px-3 py-2 font-mono text-right tabular-nums text-slate-800 dark:text-slate-200">
                          {ar.evidenceCount}
                        </td>
                        <td className="px-3 py-2 font-mono text-right tabular-nums text-slate-800 dark:text-slate-200">
                          {ar.findingCount}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                          {ar.errorClassification || ar.simulationMode}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Findings & Evidence Provenance Table */}
            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-2 dark:text-slate-400">
                Normalized Simulated Findings ({activeRun.soVaEyeFindings.length}) — {WARNING_TEXT}
              </h4>
              <div className="overflow-x-auto rounded border border-slate-200 dark:border-slate-800">
                <table className="w-full min-w-[700px] border-collapse text-left text-xs">
                  <thead className="bg-slate-50 text-[11px] text-slate-600 dark:bg-[#0D1424] dark:text-slate-400">
                    <tr className="border-b border-slate-200 dark:border-slate-800">
                      <th className="px-3 py-2 font-medium">ID</th>
                      <th className="px-3 py-2 font-medium">Severity</th>
                      <th className="px-3 py-2 font-medium">Title &amp; Target</th>
                      <th className="px-3 py-2 font-medium">State</th>
                      <th className="px-3 py-2 font-medium">Evidence Refs</th>
                      <th className="px-3 py-2 font-medium">Origin</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                    {activeRun.soVaEyeFindings.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="px-3 py-5 text-center text-slate-500 dark:text-slate-400">
                          No findings produced for this simulation scenario.
                        </td>
                      </tr>
                    ) : (
                      activeRun.soVaEyeFindings.slice(0, 40).map((f, i) => (
                        <tr key={`${f.id}:${i}`}>
                          <td className="px-3 py-2 font-mono text-slate-700 dark:text-slate-300">{f.id}</td>
                          <td className="px-3 py-2 font-medium text-slate-900 dark:text-slate-100">{f.severity}</td>
                          <td className="px-3 py-2">
                            <div className="font-medium text-slate-900 dark:text-slate-100">{f.title}</div>
                            <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{f.affected_url}</div>
                          </td>
                          <td className="px-3 py-2 font-mono text-slate-700 dark:text-slate-300">
                            {f.result_status || f.status}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                            {f.evidence_references?.length ? f.evidence_references.join(', ') : '—'}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-amber-800 dark:text-amber-300">
                            {f.evidence_origin || 'simulation'}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </section>
      )}

      <ConfirmDialog
        open={confirmResetOpen}
        onClose={() => setConfirmResetOpen(false)}
        onConfirm={() => {
          setConfirmResetOpen(false);
          void handleResetSimulation();
        }}
        title="Reset Simulation State"
        description="Clear all persisted offline simulation runs from SQLite? Real connection profiles, credentials, and external vendor verification counters (0/11) will remain completely untouched."
        confirmLabel="Clear Simulation Runs"
        destructive
        loading={resetting}
      />
    </div>
  );
}
