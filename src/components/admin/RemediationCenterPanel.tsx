import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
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
import type { RemediationPrefillSource } from './ContinuousCompliancePanel';

type FrameworkId = 'iso_27001_2022' | 'nist_csf_2_0' | 'cis_controls_v8_1';
type RemediationPriority = 'critical' | 'high' | 'medium' | 'low';

interface SupportingEvidenceItem {
  id: string;
  summary: string;
  referenceUri: string | null;
  evidenceType: string;
  addedBy: string;
  addedAt: string;
}

interface HistoryRow {
  id: string;
  action: string;
  fromStatus: string | null;
  toStatus: string;
  actorUsername: string;
  fromOwner: string | null;
  toOwner: string | null;
  notes: string | null;
  createdAt: string;
}

interface VerificationRow {
  id: string;
  verifierUsername: string;
  decision: 'verified' | 'failed';
  underlyingCheckType: string;
  underlyingStatePassed: boolean;
  evaluationId: string | null;
  controlOutcomeObserved: string | null;
  findingStatusObserved: string | null;
  rationale: string;
  verifiedAt: string;
}

interface RemediationCaseRow {
  id: string;
  sourceType: string;
  sourceId: string;
  frameworkId: FrameworkId | null;
  controlId: string | null;
  findingId: string | null;
  driftEventId: string | null;
  riskAcceptanceId: string | null;
  title: string;
  description: string;
  recommendedAction: string;
  businessImpact: string;
  priority: RemediationPriority;
  severity: string;
  status: string;
  ownerUserId: string | null;
  ownerUsername: string | null;
  createdByUserId: string;
  createdByUsername: string;
  supportingEvidence: SupportingEvidenceItem[];
  closureNotes: string | null;
  dueAt: string;
  slaTargetHours: number;
  slaBreached: boolean;
  escalationLevel: number;
  reopenCount: number;
  verifiedByUsername: string | null;
  verifiedAt: string | null;
  isOverdue: boolean;
  version: number;
  history?: HistoryRow[];
  verifications?: VerificationRow[];
}

interface RemediationMetrics {
  totalCases: number;
  openCases: number;
  pendingReviewCases: number;
  overdueCases: number;
  reopenedCases: number;
  verifiedCases: number;
  verifiedRemediationRatePercent: number;
  slaCompliancePercent: number;
  byPriority: Record<RemediationPriority, number>;
}

interface SlaPolicyRow {
  priority: RemediationPriority;
  targetHours: number;
  reminderBeforeHours: number;
  autoEscalateOnBreach: boolean;
  version: number;
}

interface SlaBreachRow {
  id: string;
  remediationId: string;
  priority: string;
  breachType: string;
  escalationLevel: number;
  detectedAt: string;
  ownerUsername: string | null;
  summary: string;
}

function statusTone(status: string): 'success' | 'warning' | 'danger' | 'info' | 'neutral' {
  if (status === 'verified') return 'success';
  if (status === 'rejected' || status === 'reopened') return 'danger';
  if (status === 'pending_review') return 'info';
  if (status === 'in_progress' || status === 'assigned' || status === 'open') return 'warning';
  return 'neutral';
}

function priorityTone(p: string): 'danger' | 'warning' | 'info' | 'neutral' {
  if (p === 'critical') return 'danger';
  if (p === 'high') return 'warning';
  if (p === 'medium') return 'info';
  return 'neutral';
}

export function RemediationCenterPanel({
  prefillSource,
  onClearPrefill,
}: {
  prefillSource?: RemediationPrefillSource | null;
  onClearPrefill?: () => void;
}) {
  const { authHeaders, hasPermission, invalidateSession, user } = useAuth();
  const canCreate = hasPermission('remediation.create');
  const canUpdate = hasPermission('remediation.update');
  const canVerify = hasPermission('remediation.verify');
  const canManageSla = hasPermission('remediation.sla.manage');

  const [cases, setCases] = useState<RemediationCaseRow[]>([]);
  const [metrics, setMetrics] = useState<RemediationMetrics | null>(null);
  const [policies, setPolicies] = useState<SlaPolicyRow[]>([]);
  const [breaches, setBreaches] = useState<SlaBreachRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);

  // Filters
  const [statusFilter, setStatusFilter] = useState('');
  const [priorityFilter, setPriorityFilter] = useState('');
  const [overdueOnly, setOverdueOnly] = useState(false);

  // Expanded case detail
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [expandedDetail, setExpandedDetail] = useState<RemediationCaseRow | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  // Create form
  const [showCreate, setShowCreate] = useState(false);
  const [sourceType, setSourceType] = useState<string>('control');
  const [sourceId, setSourceId] = useState('');
  const [frameworkId, setFrameworkId] = useState<string>('iso_27001_2022');
  const [controlId, setControlId] = useState('A.8.24');
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [recommendedAction, setRecommendedAction] = useState('');
  const [businessImpact, setBusinessImpact] = useState('');
  const [priority, setPriority] = useState<RemediationPriority>('high');
  const [ownerUsername, setOwnerUsername] = useState('');
  const [ownerUserId, setOwnerUserId] = useState('');

  // Case workflow inputs
  const [evidenceSummary, setEvidenceSummary] = useState('');
  const [evidenceRef, setEvidenceRef] = useState('');
  const [closureNotes, setClosureNotes] = useState('');
  const [verifyRationale, setVerifyRationale] = useState('');
  const [reopenReason, setReopenReason] = useState('');
  const [assignUsername, setAssignUsername] = useState('');

  // SLA Policies drawer
  const [showSlaPolicies, setShowSlaPolicies] = useState(false);
  const [policyEdits, setPolicyEdits] = useState<
    Record<string, { targetHours: string; reminderBeforeHours: string; autoEscalateOnBreach: boolean }>
  >({});

  useEffect(() => {
    if (prefillSource) {
      setShowCreate(true);
      setSourceType(prefillSource.sourceType);
      setSourceId(prefillSource.sourceId);
      setFrameworkId(prefillSource.frameworkId);
      setControlId(prefillSource.controlId);
      setTitle(prefillSource.title);
      setDescription(prefillSource.description);
      setPriority(prefillSource.priority);
      setRecommendedAction(
        `Investigate underlying control ${prefillSource.controlId} deficiency, apply technical or governance fix, and attach verification evidence.`
      );
      setBusinessImpact('Control regression increases audit and security exposure.');
      onClearPrefill?.();
    }
  }, [prefillSource, onClearPrefill]);

  const loadAll = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (statusFilter) params.set('status', statusFilter);
      if (priorityFilter) params.set('priority', priorityFilter);
      if (overdueOnly) params.set('overdueOnly', 'true');

      const [casesResp, polResp, breachResp] = await Promise.all([
        fetch(`/api/compliance/remediations?${params.toString()}`, {
          credentials: 'include',
          headers: authHeaders,
        }),
        fetch('/api/compliance/remediation-sla-policies', {
          credentials: 'include',
          headers: authHeaders,
        }),
        fetch('/api/compliance/remediation-sla-breaches?limit=25', {
          credentials: 'include',
          headers: authHeaders,
        }),
      ]);

      if (casesResp.status === 401 || polResp.status === 401 || breachResp.status === 401) {
        invalidateSession();
        return;
      }

      const [casesJson, polJson, breachJson] = await Promise.all([
        casesResp.json(),
        polResp.json(),
        breachResp.json(),
      ]);
      if (!casesResp.ok) throw new Error(casesJson?.error || 'Failed to load remediation cases.');
      setCases(Array.isArray(casesJson.cases) ? (casesJson.cases as RemediationCaseRow[]) : []);
      setMetrics((casesJson.metrics as RemediationMetrics) ?? null);

      const loadedPolicies: SlaPolicyRow[] = Array.isArray(polJson.policies)
        ? (polJson.policies as SlaPolicyRow[])
        : [];
      setPolicies(loadedPolicies);
      const editMap: Record<
        string,
        { targetHours: string; reminderBeforeHours: string; autoEscalateOnBreach: boolean }
      > = {};
      for (const p of loadedPolicies) {
        editMap[p.priority] = {
          targetHours: String(p.targetHours),
          reminderBeforeHours: String(p.reminderBeforeHours),
          autoEscalateOnBreach: p.autoEscalateOnBreach,
        };
      }
      setPolicyEdits(editMap);
      setBreaches(
        Array.isArray(breachJson.breaches) ? (breachJson.breaches as SlaBreachRow[]) : []
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch remediation workspace.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession, overdueOnly, priorityFilter, statusFilter]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const loadCaseDetail = useCallback(
    async (id: string) => {
      if (!authHeaders) return;
      try {
        const resp = await fetch(`/api/compliance/remediations/${id}`, {
          credentials: 'include',
          headers: authHeaders,
        });
        const data = await resp.json();
        if (resp.ok && data.remediationCase) {
          setExpandedDetail(data.remediationCase as RemediationCaseRow);
        }
      } catch {
        // Non-fatal detail fetch
      }
    },
    [authHeaders]
  );

  const toggleExpand = (id: string) => {
    if (expandedId === id) {
      setExpandedId(null);
      setExpandedDetail(null);
      return;
    }
    setExpandedId(id);
    void loadCaseDetail(id);
  };

  const handleCreateCase = async () => {
    if (!authHeaders || !canCreate) return;
    setBusyAction('create');
    setError(null);
    setBanner(null);
    try {
      const resolvedSourceId =
        sourceId.trim() || (sourceType === 'control' ? `${frameworkId}:${controlId}` : '');
      const resp = await fetch('/api/compliance/remediations', {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sourceType,
          sourceId: resolvedSourceId,
          frameworkId: frameworkId || null,
          controlId: controlId.trim() || null,
          title,
          description,
          recommendedAction,
          businessImpact,
          priority,
          ownerUserId: ownerUserId.trim() || (ownerUsername.trim() ? `usr_${ownerUsername.trim()}` : null),
          ownerUsername: ownerUsername.trim() || null,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to create remediation case.');
      setBanner(`Traceable remediation case "${data.remediationCase.title}" created (${data.remediationCase.id}).`);
      setShowCreate(false);
      setTitle('');
      setDescription('');
      setRecommendedAction('');
      setBusinessImpact('');
      setSourceId('');
      await loadAll();
      setExpandedId(data.remediationCase.id);
      setExpandedDetail(data.remediationCase as RemediationCaseRow);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create remediation case.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleProgressAction = async (
    c: RemediationCaseRow,
    nextStatus?: 'in_progress' | 'pending_review' | 'cancelled'
  ) => {
    if (!authHeaders || !canUpdate) return;
    setBusyAction(`progress:${c.id}`);
    setError(null);
    setBanner(null);
    try {
      const payload: Record<string, unknown> = {
        expectedVersion: c.version,
      };
      if (nextStatus) payload.status = nextStatus;
      if (closureNotes.trim()) payload.closureNotes = closureNotes.trim();
      if (evidenceSummary.trim()) {
        payload.addEvidence = {
          summary: evidenceSummary.trim(),
          referenceUri: evidenceRef.trim() || null,
          evidenceType: 'configuration_proof',
        };
      }
      const resp = await fetch(`/api/compliance/remediations/${c.id}/progress`, {
        method: 'PATCH',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to update remediation progress.');
      setBanner(`Remediation case updated to "${data.remediationCase.status}".`);
      setEvidenceSummary('');
      setEvidenceRef('');
      setClosureNotes('');
      setExpandedDetail(data.remediationCase as RemediationCaseRow);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update progress.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleAssignOwner = async (c: RemediationCaseRow) => {
    if (!authHeaders || !canCreate || !assignUsername.trim()) return;
    setBusyAction(`assign:${c.id}`);
    setError(null);
    setBanner(null);
    try {
      const cleanName = assignUsername.trim();
      const resp = await fetch(`/api/compliance/remediations/${c.id}/assign`, {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ownerUserId: `usr_${cleanName}`,
          ownerUsername: cleanName,
          expectedVersion: c.version,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to assign remediation owner.');
      setBanner(`Remediation case assigned to "${cleanName}".`);
      setAssignUsername('');
      setExpandedDetail(data.remediationCase as RemediationCaseRow);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to assign owner.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleVerifyCase = async (c: RemediationCaseRow, decision: 'verified' | 'failed') => {
    if (!authHeaders || !canVerify) return;
    setBusyAction(`verify:${c.id}`);
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch(`/api/compliance/remediations/${c.id}/verify`, {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          decision,
          rationale: verifyRationale,
          expectedVersion: c.version,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Remediation verification request failed.');
      if (data.passed) {
        setBanner(`Independent verification PASSED for ${c.id}. Case closed as verified.`);
      } else {
        setError(
          data.failureReason ||
            `Verification failed; case returned to "${data.remediationCase?.status}".`
        );
      }
      setVerifyRationale('');
      setExpandedDetail(data.remediationCase as RemediationCaseRow);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete verification.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleReopenCase = async (c: RemediationCaseRow) => {
    if (!authHeaders || !canUpdate) return;
    setBusyAction(`reopen:${c.id}`);
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch(`/api/compliance/remediations/${c.id}/reopen`, {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          reason: reopenReason,
          expectedVersion: c.version,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to reopen remediation case.');
      setBanner(`Case ${c.id} reopened (#${data.remediationCase.reopenCount}); prior verification history retained.`);
      setReopenReason('');
      setExpandedDetail(data.remediationCase as RemediationCaseRow);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reopen case.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleEvaluateSlas = async () => {
    if (!authHeaders || !canManageSla) return;
    setBusyAction('eval-sla');
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch('/api/compliance/remediation-sla/evaluate', {
        method: 'POST',
        credentials: 'include',
        headers: authHeaders,
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'SLA evaluation failed.');
      const s = data.summary;
      setBanner(
        `SLA evaluation inspected ${s.inspectedOpenCases} open case(s): ${s.newlyOverdueCount} newly overdue, ${s.newlyEscalatedCount} escalated, ${s.remindersIssuedCount} reminder(s), ${s.expiredRiskAcceptancesCount} expired risk acceptance(s).`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to evaluate SLAs.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleSavePolicy = async (p: SlaPolicyRow) => {
    if (!authHeaders || !canManageSla) return;
    const edit = policyEdits[p.priority];
    if (!edit) return;
    setBusyAction(`pol:${p.priority}`);
    setError(null);
    setBanner(null);
    try {
      const resp = await fetch(`/api/compliance/remediation-sla-policies/${p.priority}`, {
        method: 'PUT',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targetHours: Number(edit.targetHours),
          reminderBeforeHours: Number(edit.reminderBeforeHours),
          autoEscalateOnBreach: edit.autoEscalateOnBreach,
          expectedVersion: p.version,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data?.error || 'Failed to update SLA policy.');
      setBanner(`Updated ${p.priority.toUpperCase()} remediation SLA policy (${data.policy.targetHours}h).`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save SLA policy.');
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="space-y-5" data-testid="remediation-center-panel">
      <Panel>
        <PanelHeader
          title="Enterprise Remediation Center & Independent Verification"
          description="Human-executed, traceable remediation workflow with strict Separation of Duties, live control/finding verification gates, and configurable priority SLA enforcement. SoVaEye never executes autonomous infrastructure changes."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {canCreate && (
                <Button
                  variant="primary"
                  size="sm"
                  icon={<Plus className="h-3.5 w-3.5" />}
                  data-testid="toggle-create-remediation-btn"
                  onClick={() => setShowCreate((v) => !v)}
                >
                  {showCreate ? 'Close Form' : 'Open Remediation Case'}
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                icon={<SlidersHorizontal className="h-3.5 w-3.5" />}
                data-testid="toggle-sla-policies-btn"
                onClick={() => setShowSlaPolicies((v) => !v)}
              >
                SLA Policies
              </Button>
              {canManageSla && (
                <Button
                  variant="secondary"
                  size="sm"
                  loading={busyAction === 'eval-sla'}
                  icon={<Clock className="h-3.5 w-3.5" />}
                  onClick={() => void handleEvaluateSlas()}
                >
                  Evaluate SLAs
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                loading={loading}
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                onClick={() => void loadAll()}
              >
                Refresh
              </Button>
            </div>
          }
        />

        {metrics && (
          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <StatMetric
              label="Open Remediations"
              value={`${metrics.openCases}`}
              subtext={`Crit ${metrics.byPriority.critical} · High ${metrics.byPriority.high} · Med ${metrics.byPriority.medium} · Low ${metrics.byPriority.low}`}
            />
            <StatMetric
              label="Pending Verification"
              value={`${metrics.pendingReviewCases}`}
              subtext="Awaiting independent reviewer gate"
              tone={metrics.pendingReviewCases > 0 ? 'neutral' : 'success'}
            />
            <StatMetric
              label="Overdue / SLA Compliance"
              value={`${metrics.overdueCases} / ${metrics.slaCompliancePercent}%`}
              subtext="Active overdue cases & overall SLA rate"
              tone={metrics.overdueCases > 0 ? 'danger' : 'success'}
            />
            <StatMetric
              label="Verified / Reopened"
              value={`${metrics.verifiedCases} / ${metrics.reopenedCases}`}
              subtext={`Verified closure rate ${metrics.verifiedRemediationRatePercent}%`}
              tone={metrics.reopenedCases > 0 ? 'warning' : 'success'}
            />
          </div>
        )}

        {/* Filter bar */}
        <div className="mt-4 grid gap-3 sm:grid-cols-3">
          <Select
            id="rem-filter-status"
            label="Status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="assigned">Assigned</option>
            <option value="in_progress">In Progress</option>
            <option value="pending_review">Pending Verification</option>
            <option value="verified">Verified</option>
            <option value="rejected">Rejected</option>
            <option value="reopened">Reopened</option>
            <option value="cancelled">Cancelled</option>
          </Select>
          <Select
            id="rem-filter-priority"
            label="Priority"
            value={priorityFilter}
            onChange={(e) => setPriorityFilter(e.target.value)}
          >
            <option value="">All Priorities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
          <div className="flex items-end pb-1">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={overdueOnly}
                onChange={(e) => setOverdueOnly(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-blue-600"
              />
              Overdue Cases Only
            </label>
          </div>
        </div>

        {/* Create Traceable Remediation Form */}
        {showCreate && canCreate && (
          <div
            data-testid="create-remediation-form"
            className="mt-4 space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-[#0D1424]"
          >
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Open Traceable Remediation Case (Originating Source Required)
            </div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Select
                id="rem-source-type"
                label="Originating Source Type"
                value={sourceType}
                onChange={(e) => setSourceType(e.target.value)}
              >
                <option value="control">Compliance Control</option>
                <option value="finding">Assessment Finding</option>
                <option value="drift_event">Compliance Drift Event</option>
                <option value="assessment_evidence">Assessment Evidence</option>
                <option value="expired_risk_acceptance">Expired Risk Acceptance</option>
              </Select>
              <Input
                id="rem-source-id"
                label="Source Reference ID"
                value={sourceId}
                onChange={(e) => setSourceId(e.target.value)}
                placeholder="e.g. iso_27001_2022:A.8.24"
              />
              <Select
                id="rem-framework"
                label="Framework (optional)"
                value={frameworkId}
                onChange={(e) => setFrameworkId(e.target.value)}
              >
                <option value="">None</option>
                <option value="iso_27001_2022">ISO/IEC 27001:2022</option>
                <option value="nist_csf_2_0">NIST CSF 2.0</option>
                <option value="cis_controls_v8_1">CIS Controls v8.1</option>
              </Select>
              <Input
                id="rem-control-id"
                label="Control ID (optional)"
                value={controlId}
                onChange={(e) => setControlId(e.target.value)}
                placeholder="e.g. A.8.24"
              />
              <Input
                id="rem-title"
                label="Case Title"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Enforce TLS 1.3 cipher policy on gateway"
              />
              <Select
                id="rem-priority"
                label="Priority (sets SLA)"
                value={priority}
                onChange={(e) => setPriority(e.target.value as RemediationPriority)}
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
              <Input
                id="rem-owner-username"
                label="Owner Username (optional)"
                value={ownerUsername}
                onChange={(e) => setOwnerUsername(e.target.value)}
                placeholder="e.g. secops_engineer"
              />
              <Input
                id="rem-owner-id"
                label="Owner User ID (optional)"
                value={ownerUserId}
                onChange={(e) => setOwnerUserId(e.target.value)}
                placeholder="Auto-derived if blank"
              />
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <Input
                id="rem-description"
                label="Deficiency Description"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Describe the observed deficiency and scope..."
              />
              <Input
                id="rem-action"
                label="Recommended Action"
                value={recommendedAction}
                onChange={(e) => setRecommendedAction(e.target.value)}
                placeholder="Manual remediation steps for the owner..."
              />
              <Input
                id="rem-impact"
                label="Business Impact"
                value={businessImpact}
                onChange={(e) => setBusinessImpact(e.target.value)}
                placeholder="Operational or compliance risk impact..."
              />
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="primary"
                size="sm"
                loading={busyAction === 'create'}
                data-testid="submit-create-remediation-btn"
                onClick={() => void handleCreateCase()}
              >
                Create Remediation Case
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
            </div>
          </div>
        )}

        {/* SLA Policies Editor */}
        {showSlaPolicies && (
          <div
            data-testid="sla-policies-panel"
            className="mt-4 space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-[#0D1424]"
          >
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Configurable Remediation SLA &amp; Escalation Policies
            </div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {policies.map((p) => {
                const edit = policyEdits[p.priority] ?? {
                  targetHours: String(p.targetHours),
                  reminderBeforeHours: String(p.reminderBeforeHours),
                  autoEscalateOnBreach: p.autoEscalateOnBreach,
                };
                return (
                  <div
                    key={p.priority}
                    className="space-y-2 rounded-md border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-[#111827]"
                  >
                    <div className="flex items-center justify-between">
                      <Badge tone={priorityTone(p.priority)}>{p.priority.toUpperCase()}</Badge>
                      <span className="font-mono text-[10px] text-slate-500">v{p.version}</span>
                    </div>
                    <Input
                      id={`sla-target-${p.priority}`}
                      label="Target Hours"
                      type="number"
                      disabled={!canManageSla}
                      value={edit.targetHours}
                      onChange={(e) =>
                        setPolicyEdits((prev) => ({
                          ...prev,
                          [p.priority]: { ...edit, targetHours: e.target.value },
                        }))
                      }
                    />
                    <Input
                      id={`sla-reminder-${p.priority}`}
                      label="Reminder Before (h)"
                      type="number"
                      disabled={!canManageSla}
                      value={edit.reminderBeforeHours}
                      onChange={(e) =>
                        setPolicyEdits((prev) => ({
                          ...prev,
                          [p.priority]: { ...edit, reminderBeforeHours: e.target.value },
                        }))
                      }
                    />
                    {canManageSla && (
                      <Button
                        variant="secondary"
                        size="sm"
                        loading={busyAction === `pol:${p.priority}`}
                        onClick={() => void handleSavePolicy(p)}
                      >
                        Save Policy
                      </Button>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </Panel>

      {banner && (
        <div
          data-testid="remediation-banner"
          className="flex items-center gap-2 rounded-lg border border-emerald-300/70 bg-emerald-50/80 px-4 py-2.5 text-xs text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-950/30 dark:text-emerald-200"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{banner}</span>
        </div>
      )}

      {error && <ErrorState message={error} onRetry={() => void loadAll()} />}

      {/* Remediation Cases Table */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-3.5 text-xs font-semibold text-slate-900 dark:border-slate-800 dark:text-slate-100">
          Remediation Cases ({cases.length})
        </div>
        {loading && cases.length === 0 ? (
          <div className="p-5">
            <LoadingSkeleton rows={4} />
          </div>
        ) : cases.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No matching remediation cases"
              description="Open a traceable remediation case from a compliance control, drift event, assessment finding, or expired risk acceptance."
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[820px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Case &amp; Source</th>
                  <th className="px-4 py-2.5">Priority</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Owner</th>
                  <th className="px-4 py-2.5">SLA Due</th>
                  <th className="px-4 py-2.5 text-right">Workflow</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {cases.map((c) => {
                  const isOpen = expandedId === c.id;
                  const detail = isOpen && expandedDetail?.id === c.id ? expandedDetail : c;
                  const isSelfOwnerOrCreator = Boolean(
                    user &&
                      (user.userId === detail.ownerUserId ||
                        user.userId === detail.createdByUserId ||
                        (detail.ownerUsername &&
                          user.username.toLowerCase() === detail.ownerUsername.toLowerCase()) ||
                        user.username.toLowerCase() === detail.createdByUsername.toLowerCase())
                  );

                  return (
                    <tr key={c.id} className="align-top">
                      <td className="px-4 py-3">
                        <div className="flex items-start gap-2">
                          <button
                            type="button"
                            className="mt-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                            onClick={() => toggleExpand(c.id)}
                            aria-label={`Inspect remediation ${c.id}`}
                          >
                            {isOpen ? (
                              <ChevronDown className="h-4 w-4" />
                            ) : (
                              <ChevronRight className="h-4 w-4" />
                            )}
                          </button>
                          <div>
                            <div className="font-semibold text-slate-900 dark:text-slate-100">
                              {c.title}
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                              {c.sourceType}:{c.sourceId}
                              {c.controlId ? ` · Control ${c.controlId}` : ''}
                            </div>
                          </div>
                        </div>

                        {isOpen && (
                          <div
                            data-testid={`remediation-detail-${c.id}`}
                            className="mt-3 ml-6 space-y-3 rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-[#0D1424]"
                          >
                            <div className="grid gap-2 text-[11px] sm:grid-cols-2">
                              <div>
                                <span className="font-semibold text-slate-700 dark:text-slate-300">
                                  Description:
                                </span>{' '}
                                <span className="text-slate-600 dark:text-slate-400">
                                  {detail.description}
                                </span>
                              </div>
                              <div>
                                <span className="font-semibold text-slate-700 dark:text-slate-300">
                                  Recommended Action:
                                </span>{' '}
                                <span className="text-slate-600 dark:text-slate-400">
                                  {detail.recommendedAction}
                                </span>
                              </div>
                              <div>
                                <span className="font-semibold text-slate-700 dark:text-slate-300">
                                  Business Impact:
                                </span>{' '}
                                <span className="text-slate-600 dark:text-slate-400">
                                  {detail.businessImpact}
                                </span>
                              </div>
                              <div>
                                <span className="font-semibold text-slate-700 dark:text-slate-300">
                                  Created By:
                                </span>{' '}
                                <span className="font-mono text-slate-600 dark:text-slate-400">
                                  {detail.createdByUsername} (v{detail.version} · Reopens:{' '}
                                  {detail.reopenCount})
                                </span>
                              </div>
                            </div>

                            {/* Supporting Evidence */}
                            <div className="border-t border-slate-200 pt-2.5 dark:border-slate-800">
                              <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                                Supporting Evidence ({detail.supportingEvidence.length})
                              </div>
                              {detail.supportingEvidence.length === 0 ? (
                                <p className="mt-1 text-[11px] text-slate-500">
                                  No supporting evidence attached yet. Evidence is mandatory before
                                  independent verification.
                                </p>
                              ) : (
                                <ul className="mt-1 space-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                                  {detail.supportingEvidence.map((ev) => (
                                    <li key={ev.id}>
                                      <span className="font-mono font-medium text-slate-800 dark:text-slate-200">
                                        [{ev.evidenceType}]
                                      </span>{' '}
                                      {ev.summary}
                                      {ev.referenceUri ? ` (${ev.referenceUri})` : ''} —{' '}
                                      <span className="text-slate-500">{ev.addedBy}</span>
                                    </li>
                                  ))}
                                </ul>
                              )}
                            </div>

                            {/* Owner Assignment */}
                            {canCreate &&
                              detail.status !== 'verified' &&
                              detail.status !== 'cancelled' && (
                                <div className="flex flex-wrap items-end gap-2 border-t border-slate-200 pt-2.5 dark:border-slate-800">
                                  <div className="w-52">
                                    <Input
                                      id={`assign-owner-${c.id}`}
                                      label="Assign / Reassign Owner"
                                      value={assignUsername}
                                      onChange={(e) => setAssignUsername(e.target.value)}
                                      placeholder="username"
                                    />
                                  </div>
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    loading={busyAction === `assign:${c.id}`}
                                    onClick={() => void handleAssignOwner(detail)}
                                  >
                                    Assign Owner
                                  </Button>
                                </div>
                              )}

                            {/* Progress & Evidence Submission */}
                            {canUpdate &&
                              detail.status !== 'verified' &&
                              detail.status !== 'cancelled' && (
                                <div className="space-y-2 border-t border-slate-200 pt-2.5 dark:border-slate-800">
                                  <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                                    Update Progress &amp; Attach Evidence
                                  </div>
                                  <div className="grid gap-2 sm:grid-cols-3">
                                    <Input
                                      id={`ev-summary-${c.id}`}
                                      label="Supporting Evidence Summary"
                                      value={evidenceSummary}
                                      onChange={(e) => setEvidenceSummary(e.target.value)}
                                      placeholder="e.g. Updated TLS config & re-ran scanner"
                                    />
                                    <Input
                                      id={`ev-ref-${c.id}`}
                                      label="Reference URI / Ticket"
                                      value={evidenceRef}
                                      onChange={(e) => setEvidenceRef(e.target.value)}
                                      placeholder="e.g. CHG-2026-8841"
                                    />
                                    <Input
                                      id={`closure-notes-${c.id}`}
                                      label="Progress / Closure Notes"
                                      value={closureNotes}
                                      onChange={(e) => setClosureNotes(e.target.value)}
                                      placeholder="Summary of manual remediation..."
                                    />
                                  </div>
                                  <div className="flex flex-wrap items-center gap-2">
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      loading={busyAction === `progress:${c.id}`}
                                      onClick={() =>
                                        void handleProgressAction(detail, 'in_progress')
                                      }
                                    >
                                      Mark In Progress / Save Evidence
                                    </Button>
                                    <Button
                                      variant="primary"
                                      size="sm"
                                      loading={busyAction === `progress:${c.id}`}
                                      data-testid={`submit-review-${c.id}`}
                                      onClick={() =>
                                        void handleProgressAction(detail, 'pending_review')
                                      }
                                    >
                                      Submit for Independent Verification
                                    </Button>
                                  </div>
                                </div>
                              )}

                            {/* Independent Verification Panel (SoD Enforced) */}
                            {canVerify && detail.status === 'pending_review' && (
                              <div className="space-y-2 border-t border-slate-200 pt-2.5 dark:border-slate-800">
                                <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-800 dark:text-slate-200">
                                  <ShieldCheck className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                                  <span>Independent Verification Gate</span>
                                </div>
                                {isSelfOwnerOrCreator ? (
                                  <div
                                    data-testid={`sod-self-verify-warning-${c.id}`}
                                    className="flex items-center gap-2 rounded border border-amber-300/80 bg-amber-50/90 px-3 py-2 text-[11px] text-amber-900 dark:border-amber-500/30 dark:bg-amber-950/30 dark:text-amber-200"
                                  >
                                    <ShieldAlert className="h-4 w-4 shrink-0" />
                                    <span>
                                      Separation of Duties: You are the owner or creator of this
                                      case. Self-verification is strictly prohibited (even for Super
                                      Admin); an independent authorized verifier must review and
                                      verify closure.
                                    </span>
                                  </div>
                                ) : (
                                  <div className="space-y-2">
                                    <Input
                                      id={`verify-rationale-${c.id}`}
                                      label="Independent Verification Rationale (min 10 chars)"
                                      value={verifyRationale}
                                      onChange={(e) => setVerifyRationale(e.target.value)}
                                      placeholder="Document independent evidence check & control re-evaluation..."
                                    />
                                    <div className="flex flex-wrap items-center gap-2">
                                      <Button
                                        variant="primary"
                                        size="sm"
                                        loading={busyAction === `verify:${c.id}`}
                                        onClick={() => void handleVerifyCase(detail, 'verified')}
                                      >
                                        Verify &amp; Close (Live Control Check)
                                      </Button>
                                      <Button
                                        variant="danger"
                                        size="sm"
                                        loading={busyAction === `verify:${c.id}`}
                                        onClick={() => void handleVerifyCase(detail, 'failed')}
                                      >
                                        Reject Verification
                                      </Button>
                                    </div>
                                  </div>
                                )}
                              </div>
                            )}

                            {/* Reopen Case */}
                            {canUpdate &&
                              (detail.status === 'verified' ||
                                detail.status === 'rejected' ||
                                detail.status === 'cancelled') && (
                                <div className="flex flex-wrap items-end gap-2 border-t border-slate-200 pt-2.5 dark:border-slate-800">
                                  <div className="flex-1 min-w-[220px]">
                                    <Input
                                      id={`reopen-reason-${c.id}`}
                                      label="Reopen Reason (retains full history)"
                                      value={reopenReason}
                                      onChange={(e) => setReopenReason(e.target.value)}
                                      placeholder="Regression or incomplete remediation discovered..."
                                    />
                                  </div>
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    icon={<RotateCcw className="h-3.5 w-3.5" />}
                                    loading={busyAction === `reopen:${c.id}`}
                                    onClick={() => void handleReopenCase(detail)}
                                  >
                                    Reopen Case
                                  </Button>
                                </div>
                              )}

                            {/* Verification & History Audit Timeline */}
                            {detail.verifications && detail.verifications.length > 0 && (
                              <div className="border-t border-slate-200 pt-2.5 dark:border-slate-800">
                                <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                                  Independent Verification Log ({detail.verifications.length})
                                </div>
                                <ul className="mt-1 space-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                                  {detail.verifications.map((v) => (
                                    <li key={v.id}>
                                      <span className="font-mono font-semibold">
                                        [{v.decision.toUpperCase()}]
                                      </span>{' '}
                                      by {v.verifierUsername} · check: {v.underlyingCheckType}{' '}
                                      {v.controlOutcomeObserved
                                        ? `(control: ${v.controlOutcomeObserved})`
                                        : ''}{' '}
                                      — {v.rationale}
                                    </li>
                                  ))}
                                </ul>
                              </div>
                            )}

                            {detail.history && detail.history.length > 0 && (
                              <div className="border-t border-slate-200 pt-2.5 dark:border-slate-800">
                                <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                                  Lifecycle &amp; Ownership History ({detail.history.length})
                                </div>
                                <ul className="mt-1 space-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                                  {detail.history.slice(-8).map((h) => (
                                    <li key={h.id}>
                                      <span className="font-mono text-[10px] text-slate-500">
                                        {new Date(h.createdAt).toLocaleString()}
                                      </span>{' '}
                                      <span className="font-mono font-medium text-slate-800 dark:text-slate-200">
                                        {h.action}
                                      </span>{' '}
                                      by {h.actorUsername}
                                      {h.notes ? ` — ${h.notes}` : ''}
                                    </li>
                                  ))}
                                </ul>
                              </div>
                            )}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <Badge tone={priorityTone(c.priority)}>{c.priority.toUpperCase()}</Badge>
                        {c.escalationLevel > 0 && (
                          <div className="mt-1 font-mono text-[10px] font-semibold text-rose-600 dark:text-rose-400">
                            Esc L{c.escalationLevel}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <StatusIndicator
                          label={c.status.replace(/_/g, ' ')}
                          tone={statusTone(c.status)}
                        />
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap text-slate-700 dark:text-slate-300">
                        {c.ownerUsername ?? <span className="text-slate-400">Unassigned</span>}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] tabular-nums whitespace-nowrap">
                        <span
                          className={
                            c.isOverdue || c.slaBreached
                              ? 'font-semibold text-rose-600 dark:text-rose-400'
                              : 'text-slate-600 dark:text-slate-400'
                          }
                        >
                          {new Date(c.dueAt).toLocaleDateString()}
                        </span>
                        {c.isOverdue && (
                          <div className="text-[10px] text-rose-600 dark:text-rose-400">
                            OVERDUE
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <Button variant="ghost" size="sm" onClick={() => toggleExpand(c.id)}>
                          {isOpen ? 'Hide' : 'Manage'}
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>

      {/* Durable SLA Breach Log */}
      {breaches.length > 0 && (
        <Panel padded={false}>
          <div className="border-b border-slate-200 px-5 py-3.5 text-xs font-semibold text-slate-900 dark:border-slate-800 dark:text-slate-100">
            Recent Remediation SLA &amp; Escalation Records ({breaches.length})
          </div>
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[680px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2">Detected</th>
                  <th className="px-4 py-2">Type</th>
                  <th className="px-4 py-2">Priority / Level</th>
                  <th className="px-4 py-2">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {breaches.slice(0, 10).map((b) => (
                  <tr key={b.id}>
                    <td className="px-4 py-2 font-mono text-[11px] tabular-nums text-slate-500">
                      {new Date(b.detectedAt).toLocaleString()}
                    </td>
                    <td className="px-4 py-2">
                      <Badge tone={b.breachType === 'reminder' ? 'info' : 'danger'}>
                        {b.breachType}
                      </Badge>
                    </td>
                    <td className="px-4 py-2 font-mono text-[11px]">
                      {b.priority.toUpperCase()} · L{b.escalationLevel}
                    </td>
                    <td className="px-4 py-2 text-[11px] text-slate-600 dark:text-slate-300">
                      {b.summary}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        </Panel>
      )}
    </div>
  );
}
