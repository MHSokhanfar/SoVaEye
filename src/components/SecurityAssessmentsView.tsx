import { useState } from 'react';
import { RefreshCw, StopCircle, Trash2 } from 'lucide-react';
import type {
  AIProviderId,
  AssessmentLogEntry,
  PluginDescriptor,
  ScanHistoryEntry,
  ScanReport,
} from '../types/sovaeye';
import type { ServerAssessmentRecord } from '../utils/dashboardMetrics';
import { useOperatorAuth } from '../context/OperatorAuthContext';
import { WorkbenchView } from './WorkbenchView';
import { HistoryView } from './HistoryView';
import { ComparisonView } from './ComparisonView';
import {
  Button,
  ConfirmDialog,
  DataTableContainer,
  EmptyState,
  PageHeader,
  PermissionDeniedState,
  StatusIndicator,
  Tabs,
} from './ui';

export type AssessmentWorkspaceTab = 'runner' | 'history' | 'comparison' | 'server_runs';

interface SecurityAssessmentsViewProps {
  subTab: AssessmentWorkspaceTab;
  onSubTabChange: (tab: AssessmentWorkspaceTab) => void;
  // Workbench runner props
  targetUrl: string;
  onTargetUrlChange: (url: string) => void;
  profile: 'passive' | 'standard';
  onProfileChange: (p: 'passive' | 'standard') => void;
  selectedProvider: AIProviderId;
  onProviderChange: (p: AIProviderId) => void;
  authorizationConfirmed: boolean;
  onAuthorizationChange: (v: boolean) => void;
  isAssessing: boolean;
  onCancelAssessment: () => void;
  assessError: string | null;
  report: ScanReport | null;
  assessmentLogs: AssessmentLogEntry[];
  onClearLogs: () => void;
  plugins: PluginDescriptor[];
  loadingPlugins: boolean;
  pluginsError: string | null;
  onRetryPlugins: () => void;
  disabledPlugins: string[];
  onTogglePlugin: (pluginId: string) => void;
  scheduleSummary: string;
  apiSpecText: string;
  onApiSpecTextChange: (v: string) => void;
  graphqlSchemaText: string;
  onGraphqlSchemaTextChange: (v: string) => void;
  graphqlGatewayConfigText: string;
  onGraphqlGatewayConfigTextChange: (v: string) => void;
  clientSourceText: string;
  onClientSourceTextChange: (v: string) => void;
  onRunAssessment: () => void;
  onOpenReports: () => void;
  onOpenPlugins: (pluginId?: string) => void;
  // History & Comparison props
  scanHistory: ScanHistoryEntry[];
  activeHistoryId: string | null;
  comparePair: { baselineId: string | null; currentId: string | null };
  onComparePairChange: (pair: { baselineId: string | null; currentId: string | null }) => void;
  onViewHistoryEntry: (entry: ScanHistoryEntry) => void;
  onDeleteHistoryEntry: (id: string) => void;
  onResetBaselines: () => void;
  // Persisted SQLite server assessments
  serverAssessments: ServerAssessmentRecord[];
  onRefreshServerAssessments: () => Promise<void>;
}

export function SecurityAssessmentsView({
  subTab,
  onSubTabChange,
  onCancelAssessment,
  scanHistory,
  activeHistoryId,
  comparePair,
  onComparePairChange,
  onViewHistoryEntry,
  onDeleteHistoryEntry,
  onResetBaselines,
  serverAssessments,
  onRefreshServerAssessments,
  ...workbenchProps
}: SecurityAssessmentsViewProps) {
  const { authToken, authHeaders, openAuthModal } = useOperatorAuth();
  const [busyId, setBusyId] = useState<string | null>(null);
  const [serverActionError, setServerActionError] = useState<string | null>(null);
  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null);

  const handleCancelServerRun = async (id: string) => {
    if (!authHeaders) return;
    setBusyId(id);
    setServerActionError(null);
    try {
      const resp = await fetch(`/api/assessments/${encodeURIComponent(id)}/cancel`, {
        method: 'POST',
        headers: authHeaders,
      });
      if (!resp.ok) {
        const d = await resp.json().catch(() => ({}));
        setServerActionError(d?.error || `Cancel failed (HTTP ${resp.status}).`);
      }
      await onRefreshServerAssessments();
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteServerRun = async () => {
    if (!authHeaders || !pendingDeleteId) return;
    const id = pendingDeleteId;
    setBusyId(id);
    setServerActionError(null);
    try {
      const resp = await fetch(`/api/assessments/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: authHeaders,
      });
      if (!resp.ok) {
        const d = await resp.json().catch(() => ({}));
        setServerActionError(d?.error || `Delete failed (HTTP ${resp.status}).`);
      }
      setPendingDeleteId(null);
      await onRefreshServerAssessments();
    } finally {
      setBusyId(null);
    }
  };

  const statusTone = (status: ServerAssessmentRecord['status']) => {
    if (status === 'completed') return 'success' as const;
    if (status === 'running' || status === 'queued') return 'info' as const;
    if (status === 'cancelled' || status === 'timed_out') return 'warning' as const;
    return 'danger' as const;
  };

  return (
    <div className="space-y-6" data-testid="assessments-workspace">
      <PageHeader
        title="Security Assessments"
        description="Configure target scope, confirm written authorization, execute non-destructive assessments, inspect run history, compare posture deltas, and manage persisted SQLite runs."
        breadcrumbs={[{ label: 'Operations' }, { label: 'Security Assessments' }]}
        actions={
          workbenchProps.isAssessing ? (
            <Button
              variant="danger"
              size="sm"
              icon={<StopCircle className="h-3.5 w-3.5" />}
              onClick={onCancelAssessment}
            >
              Cancel Active Stream
            </Button>
          ) : undefined
        }
      />

      <Tabs
        ariaLabel="Security assessment workflows"
        activeId={subTab}
        onChange={onSubTabChange}
        options={[
          { id: 'runner', label: 'Assessment Runner' },
          { id: 'history', label: 'Run History', count: scanHistory.length },
          { id: 'comparison', label: 'Posture Comparison' },
          { id: 'server_runs', label: 'SQLite Run Queue', count: serverAssessments.length },
        ]}
      />

      {subTab === 'runner' && <WorkbenchView {...workbenchProps} />}

      {subTab === 'history' && (
        <HistoryView
          history={scanHistory}
          activeHistoryId={activeHistoryId}
          onViewReport={onViewHistoryEntry}
          onOpenComparison={(baselineId, currentId) => {
            onComparePairChange({ baselineId, currentId });
            onSubTabChange('comparison');
          }}
          onDeleteEntry={onDeleteHistoryEntry}
          onResetBaselines={onResetBaselines}
        />
      )}

      {subTab === 'comparison' && (
        <ComparisonView
          history={scanHistory}
          initialBaselineId={comparePair.baselineId}
          initialCurrentId={comparePair.currentId}
          onViewReport={onViewHistoryEntry}
        />
      )}

      {subTab === 'server_runs' && (
        <div className="space-y-4">
          {!authToken ? (
            <PermissionDeniedState
              title="Operator Authentication Required for SQLite Assessment Queue"
              description="Persisted backend assessment runs and server-side cancellation (GET /api/assessments) require an authenticated operator session."
              onAuthenticate={openAuthModal}
            />
          ) : (
            <>
              <div className="flex items-center justify-between gap-3">
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Persisted server assessment records from SQLite (`GET /api/assessments`). Active runs can be cancelled server-side.
                </p>
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<RefreshCw className="h-3.5 w-3.5" />}
                  onClick={() => void onRefreshServerAssessments()}
                >
                  Refresh Queue
                </Button>
              </div>

              {serverActionError && (
                <div
                  role="alert"
                  className="rounded-md border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300"
                >
                  {serverActionError}
                </div>
              )}

              {serverAssessments.length === 0 ? (
                <EmptyState
                  title="No persisted SQLite assessments yet"
                  description="Execute an assessment from the Assessment Runner tab to record runs in the backend SQLite queue."
                  action={
                    <Button variant="primary" size="sm" onClick={() => onSubTabChange('runner')}>
                      Open Assessment Runner
                    </Button>
                  }
                />
              ) : (
                <DataTableContainer>
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                      <tr>
                        <th className="px-4 py-3 font-medium">Run ID</th>
                        <th className="px-4 py-3 font-medium">Target</th>
                        <th className="px-4 py-3 font-medium">Profile</th>
                        <th className="px-4 py-3 font-medium">Status</th>
                        <th className="px-4 py-3 font-medium">Started</th>
                        <th className="px-4 py-3 text-right font-medium">Controls</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {serverAssessments.map((run) => (
                        <tr
                          key={run.id}
                          className="hover:bg-slate-50 dark:hover:bg-slate-800/40"
                        >
                          <td className="px-4 py-3 font-mono text-slate-700 dark:text-slate-300">
                            {run.id}
                          </td>
                          <td className="max-w-xs truncate px-4 py-3 font-mono text-slate-900 dark:text-slate-100">
                            {run.targetUrl}
                          </td>
                          <td className="px-4 py-3 font-mono text-slate-600 dark:text-slate-300">
                            {run.profile}
                          </td>
                          <td className="px-4 py-3">
                            <StatusIndicator label={run.status} tone={statusTone(run.status)} />
                          </td>
                          <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                            {new Date(run.startedAt).toLocaleString()}
                          </td>
                          <td className="px-4 py-3 text-right">
                            <div className="inline-flex items-center gap-2">
                              {(run.status === 'running' || run.status === 'queued') && (
                                <Button
                                  variant="danger"
                                  size="sm"
                                  loading={busyId === run.id}
                                  icon={<StopCircle className="h-3.5 w-3.5" />}
                                  onClick={() => void handleCancelServerRun(run.id)}
                                >
                                  Cancel
                                </Button>
                              )}
                              {run.status !== 'running' && run.status !== 'queued' && (
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  loading={busyId === run.id}
                                  icon={<Trash2 className="h-3.5 w-3.5" />}
                                  onClick={() => setPendingDeleteId(run.id)}
                                >
                                  Delete
                                </Button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </DataTableContainer>
              )}
            </>
          )}

          <ConfirmDialog
            open={pendingDeleteId !== null}
            onClose={() => setPendingDeleteId(null)}
            onConfirm={() => void handleDeleteServerRun()}
            title="Delete Persisted Assessment Run"
            description={`Are you sure you want to delete assessment record "${pendingDeleteId}" from SQLite? This action is audited and cannot be undone.`}
            confirmLabel="Delete Record"
            destructive
            loading={busyId === pendingDeleteId}
          />
        </div>
      )}
    </div>
  );
}
