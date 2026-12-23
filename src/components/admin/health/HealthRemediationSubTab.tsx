import { useState } from 'react';
import { CheckCircle2, RefreshCw, ShieldAlert, Wrench } from 'lucide-react';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  Input,
  Modal,
  Panel,
  PanelHeader,
  Select,
  StatusIndicator,
} from '../../ui';
import type {
  AllowlistedRemediationActionDefinition,
  HealthDiagnosticFinding,
  RemediationExecutionRecord,
} from '../adminTypes';
import {
  executionStatusTone,
  formatTimestamp,
  healthStateLabel,
  healthStateTone,
  riskLevelTone,
} from './healthUiHelpers';

interface HealthRemediationSubTabProps {
  readonly actions: readonly AllowlistedRemediationActionDefinition[];
  readonly executions: readonly RemediationExecutionRecord[];
  readonly canExecute: boolean;
  readonly canVerify: boolean;
  readonly selectedFinding: HealthDiagnosticFinding | null;
  readonly onClearSelectedFinding: () => void;
  readonly onExecuteAction: (input: {
    actionId: string;
    findingId?: string | null;
    approved: boolean;
    approvalNote: string;
    params?: Record<string, unknown>;
  }) => Promise<RemediationExecutionRecord>;
  readonly onReverifyExecution: (executionId: string) => Promise<void>;
}

const CIRCUIT_BREAKER_OPTIONS = [
  { value: 'ai_providers', label: 'AI Providers' },
  { value: 'slack_webhooks', label: 'Slack Webhooks' },
  { value: 'webhook_delivery', label: 'Generic Webhook Delivery' },
  { value: 'splunk_hec', label: 'Splunk HEC' },
  { value: 'splunk_es_rest', label: 'Splunk ES REST (Read-Only)' },
  { value: 's3_backup_storage', label: 'S3-Compatible Backup Storage' },
];

export function HealthRemediationSubTab({
  actions,
  executions,
  canExecute,
  canVerify,
  selectedFinding,
  onClearSelectedFinding,
  onExecuteAction,
  onReverifyExecution,
}: HealthRemediationSubTabProps) {
  const [modalAction, setModalAction] =
    useState<AllowlistedRemediationActionDefinition | null>(null);
  const [approvalChecked, setApprovalChecked] = useState(false);
  const [approvalNote, setApprovalNote] = useState('');
  const [integrationKey, setIntegrationKey] = useState('webhook_delivery');
  const [executing, setExecuting] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);

  const openApprovalModal = (action: AllowlistedRemediationActionDefinition) => {
    setActionError(null);
    setActionSuccess(null);
    setApprovalChecked(false);
    setApprovalNote('');
    setModalAction(action);
  };

  const handleConfirmExecute = async () => {
    if (!modalAction) return;
    setActionError(null);
    if (!approvalChecked || approvalNote.trim().length < 4) {
      setActionError(
        'Explicit administrator confirmation checkbox and an approval reason (min 4 characters) are required.'
      );
      return;
    }
    setExecuting(true);
    try {
      const record = await onExecuteAction({
        actionId: modalAction.actionId,
        findingId: selectedFinding?.id ?? null,
        approved: true,
        approvalNote: approvalNote.trim(),
        params:
          modalAction.actionId === 'reset_open_circuit_breaker'
            ? { integrationKey }
            : undefined,
      });
      if (record.status === 'succeeded') {
        setActionSuccess(
          `${modalAction.title}: ${record.executionResult.summary} (Verification: ${record.verificationResult.summary})`
        );
        setModalAction(null);
        onClearSelectedFinding();
      } else {
        setActionError(
          record.preconditionResult.passed
            ? record.executionResult.summary
            : `Precondition not met: ${record.preconditionResult.summary}`
        );
      }
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Remediation execution failed.'
      );
    } finally {
      setExecuting(false);
    }
  };

  const handleReverify = async (executionId: string) => {
    setVerifyingId(executionId);
    try {
      await onReverifyExecution(executionId);
    } finally {
      setVerifyingId(null);
    }
  };

  return (
    <div className="space-y-6 min-w-0 max-w-full" data-testid="system-health-remediation">
      {/* Safety Guardrails Notice */}
      <Panel>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-2.5 text-xs">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
            <div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Strict Remediation Safety Policy
              </div>
              <p className="mt-0.5 text-slate-600 dark:text-slate-300">
                Advisory guidance is the default. Only explicitly allowlisted, reversible internal
                actions can be invoked here, and every execution requires explicit administrator
                approval, precondition verification, immutable audit logging, and post-action
                health verification. Arbitrary shell commands, policy/IAM/credential mutation, and
                automatic database corruption repair are permanently prohibited.
              </p>
            </div>
          </div>
        </div>
      </Panel>

      {selectedFinding && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-blue-200 bg-blue-50/60 px-3.5 py-2.5 text-xs dark:border-blue-900/60 dark:bg-blue-950/30">
          <div>
            <span className="font-semibold text-blue-900 dark:text-blue-200">
              Linked Diagnostic Finding:
            </span>{' '}
            <span className="text-blue-800 dark:text-blue-300">
              {selectedFinding.component} ({selectedFinding.checkId})
            </span>
          </div>
          <Button variant="ghost" size="sm" onClick={onClearSelectedFinding}>
            Clear Link
          </Button>
        </div>
      )}

      {actionSuccess && (
        <div className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50/70 px-3.5 py-2.5 text-xs text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{actionSuccess}</span>
        </div>
      )}

      {/* Allowlisted Remediation Catalog */}
      <Panel>
        <PanelHeader
          title={`Allowlisted Guided Remediation Actions (${actions.length})`}
          description="Each action validates live runtime preconditions before executing and immediately re-runs its mapped verification check."
        />
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {actions.map((action) => {
            const isHighlighted =
              selectedFinding?.recommendedRemediation.actionId === action.actionId;
            return (
              <div
                key={action.actionId}
                className={`flex flex-col justify-between rounded-md border p-4 text-xs ${
                  isHighlighted
                    ? 'border-blue-400 bg-blue-50/30 dark:border-blue-600 dark:bg-blue-950/20'
                    : 'border-slate-200 dark:border-slate-800'
                }`}
                data-testid={`remediation-action-${action.actionId}`}
              >
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {action.title}
                      </div>
                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {action.actionId}
                      </div>
                    </div>
                    <Badge tone={riskLevelTone(action.riskLevel)}>
                      {action.riskLevel} Risk
                    </Badge>
                  </div>
                  <p className="text-slate-600 dark:text-slate-300">{action.description}</p>
                  <div className="space-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                    <div>
                      <span className="font-medium text-slate-700 dark:text-slate-300">
                        Expected Impact:
                      </span>{' '}
                      {action.expectedImpact}
                    </div>
                    <div>
                      <span className="font-medium text-slate-700 dark:text-slate-300">
                        Reversibility:
                      </span>{' '}
                      {action.reversibility}
                    </div>
                    <div>
                      <span className="font-medium text-slate-700 dark:text-slate-300">
                        Post-Verification:
                      </span>{' '}
                      {action.verificationMethod}
                    </div>
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    RBAC: {action.requiredPermission}
                  </span>
                  <Button
                    variant={isHighlighted ? 'primary' : 'secondary'}
                    size="sm"
                    disabled={!canExecute}
                    icon={<Wrench className="h-3.5 w-3.5" />}
                    onClick={() => openApprovalModal(action)}
                  >
                    Review &amp; Execute
                  </Button>
                </div>
              </div>
            );
          })}
        </div>
      </Panel>

      {/* Execution & Verification Audit Log */}
      <Panel>
        <PanelHeader
          title={`Remediation Execution History (${executions.length})`}
          description="Persisted history of approved and rejected remediation invocations with post-action verification outcomes."
        />
        {executions.length === 0 ? (
          <EmptyState
            title="No Remediation Executions Yet"
            description="Approved allowlisted remediation actions will be recorded here and in the immutable audit log."
          />
        ) : (
          <DataTableContainer>
            <table className="w-full min-w-[760px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <th className="px-3 py-2 font-medium">Started</th>
                  <th className="px-3 py-2 font-medium">Action</th>
                  <th className="px-3 py-2 font-medium">Approved By</th>
                  <th className="px-3 py-2 font-medium">Execution</th>
                  <th className="px-3 py-2 font-medium">Verification</th>
                  <th className="px-3 py-2 text-right font-medium">Re-Verify</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {executions.map((ex) => (
                  <tr key={ex.id}>
                    <td className="px-3 py-2.5 text-slate-600 dark:text-slate-300">
                      {formatTimestamp(ex.startedAt)}
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                        {ex.actionId}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {ex.executionResult.summary || ex.preconditionResult.summary}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-slate-600 dark:text-slate-300">
                      <div>{ex.approvedBy}</div>
                      {ex.approvalNote && (
                        <div className="max-w-[180px] truncate text-[11px] text-slate-500 dark:text-slate-400">
                          “{ex.approvalNote}”
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2.5">
                      <StatusIndicator
                        label={ex.status}
                        tone={executionStatusTone(ex.status)}
                      />
                    </td>
                    <td className="px-3 py-2.5">
                      {ex.verificationResult.checkStateAfter ? (
                        <StatusIndicator
                          label={healthStateLabel(ex.verificationResult.checkStateAfter)}
                          tone={healthStateTone(ex.verificationResult.checkStateAfter)}
                        />
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 text-right">
                      {canVerify && ex.status !== 'rejected' && (
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={verifyingId === ex.id}
                          icon={<RefreshCw className="h-3 w-3" />}
                          onClick={() => void handleReverify(ex.id)}
                        >
                          {verifyingId === ex.id ? 'Checking...' : 'Verify'}
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>

      {/* Explicit Approval Modal */}
      <Modal
        open={modalAction !== null}
        onClose={() => {
          if (!executing) setModalAction(null);
        }}
        title={modalAction ? `Approve Remediation: ${modalAction.title}` : 'Approve Remediation'}
        description="Review prerequisites, expected impact, and rollback guidance before explicitly authorizing execution."
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={executing}
              onClick={() => setModalAction(null)}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={executing || !approvalChecked || approvalNote.trim().length < 4}
              data-testid="confirm-remediation-execute-btn"
              onClick={() => void handleConfirmExecute()}
            >
              {executing ? 'Executing & Verifying...' : 'Approve & Execute Action'}
            </Button>
          </>
        }
      >
        {modalAction && (
          <div className="space-y-4 text-xs">
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-900/50">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Prerequisites
              </div>
              <ul className="mt-1 list-disc space-y-1 pl-4 text-slate-600 dark:text-slate-300">
                {modalAction.prerequisites.map((p, idx) => (
                  <li key={idx}>{p}</li>
                ))}
              </ul>
              <div className="mt-2.5 font-semibold text-slate-900 dark:text-slate-100">
                Rollback Guidance
              </div>
              <p className="mt-0.5 text-slate-600 dark:text-slate-300">
                {modalAction.rollbackGuidance}
              </p>
            </div>

            {modalAction.actionId === 'reset_open_circuit_breaker' && (
              <div>
                <label
                  htmlFor="remediation-cb-key"
                  className="mb-1 block font-medium text-slate-700 dark:text-slate-200"
                >
                  Target Integration Circuit Breaker
                </label>
                <Select
                  id="remediation-cb-key"
                  value={integrationKey}
                  onChange={(e) => setIntegrationKey(e.target.value)}
                >
                  {CIRCUIT_BREAKER_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </Select>
              </div>
            )}

            <div>
              <label
                htmlFor="remediation-approval-note"
                className="mb-1 block font-medium text-slate-700 dark:text-slate-200"
              >
                Approval Reason / Change Ticket (Required for Audit Trail)
              </label>
              <Input
                id="remediation-approval-note"
                data-testid="remediation-approval-note"
                value={approvalNote}
                onChange={(e) => setApprovalNote(e.target.value)}
                placeholder="e.g., CHG-4821: Create verified baseline backup after deployment"
              />
            </div>

            <label className="flex items-start gap-2 text-slate-700 dark:text-slate-200">
              <input
                type="checkbox"
                data-testid="remediation-approval-checkbox"
                checked={approvalChecked}
                onChange={(e) => setApprovalChecked(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>
                I explicitly approve executing <strong>{modalAction.title}</strong> and confirm
                the prerequisites and expected impact have been reviewed.
              </span>
            </label>

            {actionError && (
              <div className="rounded-md border border-red-200 bg-red-50 p-2.5 text-red-700 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300">
                {actionError}
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
