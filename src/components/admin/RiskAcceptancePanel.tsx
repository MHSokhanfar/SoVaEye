import { useCallback, useEffect, useState } from 'react';
import { Check, Plus, RefreshCw, ShieldAlert, X } from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  ErrorState,
  Input,
  LoadingSkeleton,
  Panel,
  PanelHeader,
  Select,
  StatMetric,
  StatusIndicator,
} from '../ui';

interface ReviewEntry {
  id: string;
  action: string;
  fromStatus: string | null;
  toStatus: string;
  actorUsername: string;
  notes: string | null;
  createdAt: string;
}

interface RiskAcceptanceRow {
  id: string;
  exceptionType: 'risk_acceptance' | 'control_exception' | 'compensating_control';
  frameworkId: 'iso_27001_2022' | 'nist_csf_2_0' | 'cis_controls_v8_1';
  controlId: string;
  riskOwner: string;
  businessJustification: string;
  compensatingControls: string | null;
  status: 'pending_approval' | 'approved' | 'rejected' | 'expired' | 'revoked' | 'withdrawn';
  requesterUserId: string;
  requesterUsername: string;
  approverUsername: string | null;
  decisionRationale: string | null;
  expiresAt: string;
  reviewDate: string;
  requestedAt: string;
  version: number;
  reviews?: ReviewEntry[];
}

function defaultFutureDate(daysAhead: number): string {
  const dt = new Date(Date.now() + daysAhead * 24 * 60 * 60 * 1000);
  return dt.toISOString().slice(0, 10);
}

function statusTone(status: RiskAcceptanceRow['status']) {
  if (status === 'approved') return 'warning' as const;
  if (status === 'expired' || status === 'rejected' || status === 'revoked')
    return 'danger' as const;
  return 'neutral' as const;
}

export function RiskAcceptancePanel() {
  const { user, authHeaders, hasPermission, invalidateSession } = useAuth();
  const [records, setRecords] = useState<RiskAcceptanceRow[]>([]);
  const [summaryCounts, setSummaryCounts] = useState<Record<string, number>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [showCreate, setShowCreate] = useState(false);

  // Create form state
  const [exceptionType, setExceptionType] = useState<RiskAcceptanceRow['exceptionType']>(
    'risk_acceptance'
  );
  const [frameworkId, setFrameworkId] = useState<RiskAcceptanceRow['frameworkId']>(
    'iso_27001_2022'
  );
  const [controlId, setControlId] = useState('A.8.24');
  const [riskOwner, setRiskOwner] = useState('');
  const [justification, setJustification] = useState('');
  const [compensating, setCompensating] = useState('');
  const [reviewDate, setReviewDate] = useState(() => defaultFutureDate(30));
  const [expiresAt, setExpiresAt] = useState(() => defaultFutureDate(90));
  const [submitting, setSubmitting] = useState(false);

  // Decision state
  const [activeDecisionId, setActiveDecisionId] = useState<string | null>(null);
  const [decisionAction, setDecisionAction] = useState<'approve' | 'reject' | 'revoke' | null>(
    null
  );
  const [decisionRationale, setDecisionRationale] = useState('');
  const [deciding, setDeciding] = useState(false);

  const canRequest = hasPermission('risk_acceptance.request');
  const canApprove = hasPermission('risk_acceptance.approve');

  const loadRecords = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ includeReviews: 'true', limit: '100' });
      if (statusFilter) params.set('status', statusFilter);
      const resp = await fetch(`/api/compliance/risk-acceptances?${params.toString()}`, {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to load risk acceptances.');
      setRecords(Array.isArray(data.records) ? (data.records as RiskAcceptanceRow[]) : []);
      setSummaryCounts(data.summaryCounts ?? {});
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load risk acceptances.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, statusFilter, invalidateSession]);

  useEffect(() => {
    void loadRecords();
  }, [loadRecords]);

  const handleCreate = async () => {
    if (!authHeaders || !canRequest) return;
    setSubmitting(true);
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch('/api/compliance/risk-acceptances', {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          exceptionType,
          frameworkId,
          controlId: controlId.trim(),
          riskOwner: riskOwner.trim(),
          businessJustification: justification.trim(),
          compensatingControls: compensating.trim() || null,
          reviewDate: new Date(`${reviewDate}T00:00:00.000Z`).toISOString(),
          expiresAt: new Date(`${expiresAt}T23:59:59.000Z`).toISOString(),
        }),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Unable to submit risk acceptance request.');
      setBanner(
        `Submitted ${data.record?.id ?? 'request'} for independent approval (Separation of Duties enforced).`
      );
      setShowCreate(false);
      setRiskOwner('');
      setJustification('');
      setCompensating('');
      await loadRecords();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create risk acceptance.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDecision = async (rec: RiskAcceptanceRow) => {
    if (!authHeaders || !decisionAction) return;
    setDeciding(true);
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch(
        `/api/compliance/risk-acceptances/${encodeURIComponent(rec.id)}/${decisionAction}`,
        {
          method: 'POST',
          credentials: 'include',
          headers: { ...authHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            decisionRationale: decisionRationale.trim(),
            expectedVersion: rec.version,
          }),
        }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || `Unable to ${decisionAction} request.`);
      setBanner(`Risk acceptance ${rec.id} transitioned to "${data.record?.status}".`);
      setActiveDecisionId(null);
      setDecisionAction(null);
      setDecisionRationale('');
      await loadRecords();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Decision failed.');
    } finally {
      setDeciding(false);
    }
  };

  const handleWithdraw = async (rec: RiskAcceptanceRow) => {
    if (!authHeaders) return;
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch(
        `/api/compliance/risk-acceptances/${encodeURIComponent(rec.id)}/withdraw`,
        {
          method: 'POST',
          credentials: 'include',
          headers: { ...authHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            reason: 'Withdrawn by requester.',
            expectedVersion: rec.version,
          }),
        }
      );
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Unable to withdraw request.');
      setBanner(`Withdrew pending request ${rec.id}.`);
      await loadRecords();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Withdraw failed.');
    }
  };

  return (
    <div className="space-y-5" data-testid="risk-acceptance-panel">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Pending Approval"
          value={summaryCounts.pending_approval ?? 0}
          tone={(summaryCounts.pending_approval ?? 0) > 0 ? 'warning' : 'neutral'}
        />
        <StatMetric
          label="Active Approved"
          value={summaryCounts.approved ?? 0}
          tone={(summaryCounts.approved ?? 0) > 0 ? 'warning' : 'neutral'}
          subtext="Visible in reports; never overrides failed status"
        />
        <StatMetric
          label="Expired"
          value={summaryCounts.expired ?? 0}
          tone={(summaryCounts.expired ?? 0) > 0 ? 'danger' : 'neutral'}
        />
        <StatMetric
          label="Rejected / Revoked"
          value={(summaryCounts.rejected ?? 0) + (summaryCounts.revoked ?? 0)}
        />
      </div>

      <Panel>
        <PanelHeader
          title="Risk Acceptances, Control Exceptions & Compensating Controls"
          description="Separation of Duties strictly prevents requesters from approving their own exceptions (even as Super Admin). All exceptions require a finite expiration date (<= 365 days)."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <div className="w-40">
                <Select
                  id="ra-status-filter"
                  aria-label="Filter by status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                >
                  <option value="">All Statuses</option>
                  <option value="pending_approval">Pending Approval</option>
                  <option value="approved">Approved</option>
                  <option value="expired">Expired</option>
                  <option value="rejected">Rejected</option>
                  <option value="revoked">Revoked</option>
                  <option value="withdrawn">Withdrawn</option>
                </Select>
              </div>
              {canRequest && (
                <Button
                  variant="primary"
                  size="sm"
                  icon={<Plus className="h-3.5 w-3.5" />}
                  data-testid="new-risk-acceptance-btn"
                  onClick={() => setShowCreate((v) => !v)}
                >
                  New Exception
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                onClick={() => void loadRecords()}
              >
                Refresh
              </Button>
            </div>
          }
        />

        {showCreate && canRequest && (
          <div
            className="mt-4 space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-[#0D1424]"
            data-testid="risk-acceptance-create-form"
          >
            <div className="grid gap-3 sm:grid-cols-3">
              <Select
                id="ra-create-type"
                label="Exception Type"
                value={exceptionType}
                onChange={(e) =>
                  setExceptionType(e.target.value as RiskAcceptanceRow['exceptionType'])
                }
              >
                <option value="risk_acceptance">Risk Acceptance</option>
                <option value="control_exception">Control Exception</option>
                <option value="compensating_control">Compensating Control</option>
              </Select>
              <Select
                id="ra-create-framework"
                label="Framework"
                value={frameworkId}
                onChange={(e) =>
                  setFrameworkId(e.target.value as RiskAcceptanceRow['frameworkId'])
                }
              >
                <option value="iso_27001_2022">ISO/IEC 27001:2022</option>
                <option value="nist_csf_2_0">NIST CSF 2.0</option>
                <option value="cis_controls_v8_1">CIS Controls v8.1</option>
              </Select>
              <Input
                id="ra-create-control"
                label="Control ID"
                value={controlId}
                onChange={(e) => setControlId(e.target.value)}
                placeholder="e.g. A.8.24 or CIS-6.3"
              />
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <Input
                id="ra-create-owner"
                label="Risk Owner"
                value={riskOwner}
                onChange={(e) => setRiskOwner(e.target.value)}
                placeholder="e.g. VP Platform Engineering"
              />
              <Input
                id="ra-create-review"
                label="Review Date (UTC)"
                type="date"
                value={reviewDate}
                onChange={(e) => setReviewDate(e.target.value)}
              />
              <Input
                id="ra-create-expires"
                label="Expiration Date (UTC, max 365d)"
                type="date"
                value={expiresAt}
                onChange={(e) => setExpiresAt(e.target.value)}
              />
            </div>

            <Input
              id="ra-create-justification"
              label="Business Justification (min 15 chars)"
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              placeholder="Explain operational risk context, remediation plan, and scope..."
            />

            <Input
              id="ra-create-compensating"
              label={
                exceptionType === 'compensating_control'
                  ? 'Compensating Controls (Required)'
                  : 'Compensating Controls (Optional)'
              }
              value={compensating}
              onChange={(e) => setCompensating(e.target.value)}
              placeholder="Describe compensating technical or procedural safeguards..."
            />

            <div className="flex items-center gap-2">
              <Button
                variant="primary"
                size="sm"
                loading={submitting}
                data-testid="submit-risk-acceptance-btn"
                onClick={() => void handleCreate()}
              >
                Submit for Approval
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
            </div>
          </div>
        )}
      </Panel>

      {banner && (
        <div className="rounded-lg border border-emerald-300/70 bg-emerald-50/80 px-4 py-2.5 text-xs text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-950/30 dark:text-emerald-200">
          {banner}
        </div>
      )}

      {error && <ErrorState message={error} onRetry={() => void loadRecords()} />}

      {loading && records.length === 0 ? (
        <LoadingSkeleton rows={4} />
      ) : records.length === 0 ? (
        <EmptyState
          title="No risk acceptances or exceptions"
          description="Submit an exception request when documented risk governance approval is needed."
        />
      ) : (
        <Panel padded={false}>
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[780px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Control &amp; Type</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Owner &amp; SoD Chain</th>
                  <th className="px-4 py-2.5">Expires / Review</th>
                  <th className="px-4 py-2.5 text-right">Governance Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {records.map((rec) => {
                  const isRequester =
                    Boolean(user) &&
                    (rec.requesterUserId === user?.userId ||
                      rec.requesterUsername.toLowerCase() ===
                        String(user?.username ?? '').toLowerCase());
                  const canDecidePending =
                    rec.status === 'pending_approval' && canApprove && !isRequester;
                  return (
                    <tr key={rec.id} className="align-top">
                      <td className="px-4 py-3">
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {rec.controlId}{' '}
                          <span className="font-normal text-slate-500">({rec.frameworkId})</span>
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-300">
                          {rec.businessJustification}
                        </div>
                        <div className="mt-1 flex items-center gap-2">
                          <Badge tone="neutral">{rec.exceptionType.replace(/_/g, ' ')}</Badge>
                          <span className="font-mono text-[10px] text-slate-400">
                            {rec.id} · v{rec.version}
                          </span>
                        </div>

                        {activeDecisionId === rec.id && decisionAction && (
                          <div className="mt-3 space-y-2 rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-[#0D1424]">
                            <Input
                              id={`ra-rationale-${rec.id}`}
                              label={`Rationale to ${decisionAction} (min 10 chars)`}
                              value={decisionRationale}
                              onChange={(e) => setDecisionRationale(e.target.value)}
                              placeholder="Document independent reviewer rationale..."
                            />
                            <div className="flex items-center gap-2">
                              <Button
                                variant="primary"
                                size="sm"
                                loading={deciding}
                                onClick={() => void handleDecision(rec)}
                              >
                                Confirm {decisionAction}
                              </Button>
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => {
                                  setActiveDecisionId(null);
                                  setDecisionAction(null);
                                }}
                              >
                                Cancel
                              </Button>
                            </div>
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator
                          label={rec.status.replace(/_/g, ' ')}
                          tone={statusTone(rec.status)}
                        />
                      </td>
                      <td className="px-4 py-3 text-[11px] text-slate-600 dark:text-slate-300">
                        <div>Owner: {rec.riskOwner}</div>
                        <div className="font-mono text-slate-500">
                          Req: {rec.requesterUsername} → Appr: {rec.approverUsername ?? 'Pending'}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] tabular-nums text-slate-600 dark:text-slate-400">
                        <div>Exp: {rec.expiresAt.slice(0, 10)}</div>
                        <div>Rev: {rec.reviewDate.slice(0, 10)}</div>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex flex-wrap justify-end gap-1.5">
                          {canDecidePending && (
                            <>
                              <Button
                                variant="primary"
                                size="sm"
                                icon={<Check className="h-3.5 w-3.5" />}
                                onClick={() => {
                                  setActiveDecisionId(rec.id);
                                  setDecisionAction('approve');
                                }}
                              >
                                Approve
                              </Button>
                              <Button
                                variant="secondary"
                                size="sm"
                                icon={<X className="h-3.5 w-3.5" />}
                                onClick={() => {
                                  setActiveDecisionId(rec.id);
                                  setDecisionAction('reject');
                                }}
                              >
                                Reject
                              </Button>
                            </>
                          )}
                          {rec.status === 'pending_approval' && isRequester && (
                            <div className="flex flex-col items-end gap-1">
                              <span className="inline-flex items-center gap-1 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                                <ShieldAlert className="h-3 w-3" /> Self-approval blocked (SoD)
                              </span>
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => void handleWithdraw(rec)}
                              >
                                Withdraw
                              </Button>
                            </div>
                          )}
                          {rec.status === 'approved' && canApprove && (
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => {
                                setActiveDecisionId(rec.id);
                                setDecisionAction('revoke');
                              }}
                            >
                              Revoke
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </DataTableContainer>
        </Panel>
      )}
    </div>
  );
}
