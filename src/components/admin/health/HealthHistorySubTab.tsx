import { useState } from 'react';
import { GitCompareArrows } from 'lucide-react';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  Panel,
  PanelHeader,
  Select,
  StatusIndicator,
} from '../../ui';
import type {
  HealthCheckRunRecord,
  HealthRunComparison,
} from '../adminTypes';
import {
  formatDurationMs,
  formatTimestamp,
  healthStateLabel,
  healthStateTone,
} from './healthUiHelpers';

interface HealthHistorySubTabProps {
  readonly runs: readonly HealthCheckRunRecord[];
  readonly totalRuns: number;
  readonly comparison: HealthRunComparison | null;
  readonly comparing: boolean;
  readonly onCompareRuns: (baseRunId: string, targetRunId: string) => Promise<void>;
}

export function HealthHistorySubTab({
  runs,
  totalRuns,
  comparison,
  comparing,
  onCompareRuns,
}: HealthHistorySubTabProps) {
  const completedRuns = runs.filter((r) => r.status === 'completed');
  const [baseRunId, setBaseRunId] = useState(
    completedRuns[1]?.id ?? completedRuns[0]?.id ?? ''
  );
  const [targetRunId, setTargetRunId] = useState(completedRuns[0]?.id ?? '');
  const [compareError, setCompareError] = useState<string | null>(null);

  const handleCompare = async () => {
    setCompareError(null);
    const base = baseRunId || completedRuns[1]?.id || completedRuns[0]?.id || '';
    const target = targetRunId || completedRuns[0]?.id || '';
    if (!base || !target) {
      setCompareError('Select two completed health-check runs to compare.');
      return;
    }
    try {
      await onCompareRuns(base, target);
    } catch (err) {
      setCompareError(err instanceof Error ? err.message : 'Run comparison failed.');
    }
  };

  return (
    <div className="space-y-6 min-w-0 max-w-full" data-testid="system-health-history">
      {/* Side-by-Side Run Comparison */}
      <Panel>
        <PanelHeader
          title="Compare Health Check Runs"
          description="Highlight regressions, recoveries, and persistent issues between two persisted health check runs."
        />
        {completedRuns.length < 2 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            At least two completed health-check runs are required to compare historical state transitions.
          </p>
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div>
                <label
                  htmlFor="health-compare-base"
                  className="mb-1 block text-[11px] font-medium text-slate-500 dark:text-slate-400"
                >
                  Baseline Run (Earlier)
                </label>
                <Select
                  id="health-compare-base"
                  value={baseRunId || completedRuns[1]?.id || ''}
                  onChange={(e) => setBaseRunId(e.target.value)}
                >
                  {completedRuns.map((r) => (
                    <option key={r.id} value={r.id}>
                      {formatTimestamp(r.startedAt)} — {healthStateLabel(r.overallState)} ({r.triggerType})
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <label
                  htmlFor="health-compare-target"
                  className="mb-1 block text-[11px] font-medium text-slate-500 dark:text-slate-400"
                >
                  Target Run (Later)
                </label>
                <Select
                  id="health-compare-target"
                  value={targetRunId || completedRuns[0]?.id || ''}
                  onChange={(e) => setTargetRunId(e.target.value)}
                >
                  {completedRuns.map((r) => (
                    <option key={r.id} value={r.id}>
                      {formatTimestamp(r.startedAt)} — {healthStateLabel(r.overallState)} ({r.triggerType})
                    </option>
                  ))}
                </Select>
              </div>
              <div className="flex items-end">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={comparing}
                  icon={<GitCompareArrows className="h-3.5 w-3.5" />}
                  onClick={() => void handleCompare()}
                >
                  {comparing ? 'Comparing...' : 'Compare Runs'}
                </Button>
              </div>
            </div>

            {compareError && (
              <p className="text-xs text-red-600 dark:text-red-400">{compareError}</p>
            )}

            {comparison && (
              <div className="space-y-3 rounded-md border border-slate-200 bg-slate-50/50 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-900/30">
                <div className="flex flex-wrap items-center gap-3">
                  <Badge tone={comparison.regressions.length > 0 ? 'danger' : 'neutral'}>
                    {comparison.regressions.length} Regressions
                  </Badge>
                  <Badge tone={comparison.recoveries.length > 0 ? 'success' : 'neutral'}>
                    {comparison.recoveries.length} Recoveries
                  </Badge>
                  <Badge tone={comparison.persistentIssues.length > 0 ? 'warning' : 'neutral'}>
                    {comparison.persistentIssues.length} Persistent Issues
                  </Badge>
                </div>

                {comparison.regressions.length === 0 &&
                comparison.recoveries.length === 0 &&
                comparison.persistentIssues.length === 0 ? (
                  <p className="text-slate-500 dark:text-slate-400">
                    All compared components remained stable and healthy between these two runs.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {[
                      ...comparison.regressions,
                      ...comparison.recoveries,
                      ...comparison.persistentIssues,
                    ].map((t) => (
                      <div
                        key={`${t.transitionType}-${t.checkId}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-200 bg-white px-3 py-2 dark:border-slate-800 dark:bg-slate-950"
                      >
                        <div>
                          <span className="font-medium text-slate-900 dark:text-slate-100">
                            {t.component}
                          </span>{' '}
                          <span className="text-slate-500 dark:text-slate-400">
                            ({t.previousState ? healthStateLabel(t.previousState) : 'New'} →{' '}
                            {healthStateLabel(t.currentState)})
                          </span>
                        </div>
                        <Badge
                          tone={
                            t.transitionType === 'regression'
                              ? 'danger'
                              : t.transitionType === 'recovery'
                                ? 'success'
                                : 'warning'
                          }
                        >
                          {t.transitionType.replace(/_/g, ' ')}
                        </Badge>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </Panel>

      {/* Persisted Run History Table */}
      <Panel>
        <PanelHeader
          title={`Persisted Health Check History (${totalRuns})`}
          description="Immutable SQLite history of manual, category, and scheduled self-health evaluations."
        />
        {runs.length === 0 ? (
          <EmptyState
            title="No Health Check History"
            description="Trigger your first full health check to establish a persisted operational baseline."
          />
        ) : (
          <DataTableContainer>
            <table className="w-full min-w-[720px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <th className="px-3 py-2 font-medium">Started</th>
                  <th className="px-3 py-2 font-medium">Trigger</th>
                  <th className="px-3 py-2 font-medium">Actor</th>
                  <th className="px-3 py-2 font-medium">Overall State</th>
                  <th className="px-3 py-2 font-medium">Checks</th>
                  <th className="px-3 py-2 font-medium">Transitions</th>
                  <th className="px-3 py-2 font-medium">Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {runs.map((r) => (
                  <tr key={r.id}>
                    <td className="px-3 py-2.5 text-slate-900 dark:text-slate-100">
                      <div>{formatTimestamp(r.startedAt)}</div>
                      <div className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                        {r.id.slice(0, 12)}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 capitalize text-slate-600 dark:text-slate-300">
                      {r.triggerType}
                    </td>
                    <td className="px-3 py-2.5 text-slate-600 dark:text-slate-300">
                      {r.triggeredBy}
                    </td>
                    <td className="px-3 py-2.5">
                      <StatusIndicator
                        label={
                          r.status === 'completed'
                            ? healthStateLabel(r.overallState)
                            : r.status
                        }
                        tone={
                          r.status === 'completed'
                            ? healthStateTone(r.overallState)
                            : healthStateTone(r.status)
                        }
                      />
                    </td>
                    <td className="px-3 py-2.5 tabular-nums text-slate-600 dark:text-slate-300">
                      {r.summaryCounts.healthy} ok · {r.summaryCounts.degraded} deg ·{' '}
                      {r.summaryCounts.unhealthy} fail
                    </td>
                    <td className="px-3 py-2.5 text-slate-600 dark:text-slate-300">
                      {r.regressionCount > 0 && (
                        <span className="mr-2 font-medium text-red-600 dark:text-red-400">
                          +{r.regressionCount} reg
                        </span>
                      )}
                      {r.recoveryCount > 0 && (
                        <span className="font-medium text-emerald-600 dark:text-emerald-400">
                          +{r.recoveryCount} rec
                        </span>
                      )}
                      {r.regressionCount === 0 && r.recoveryCount === 0 && 'Stable'}
                    </td>
                    <td className="px-3 py-2.5 tabular-nums text-slate-500 dark:text-slate-400">
                      {formatDurationMs(r.durationMs)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>
    </div>
  );
}
