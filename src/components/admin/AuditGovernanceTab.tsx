import { useCallback, useEffect, useMemo, useState } from 'react';
import { CheckCircle2, Download, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  ErrorState,
  Input,
  LoadingSkeleton,
  Pagination,
  Panel,
  PanelHeader,
  Select,
  StatusIndicator,
  Tabs,
} from '../ui';
import { ComplianceOverviewPanel } from './ComplianceOverviewPanel';
import { ComplianceControlsPanel } from './ComplianceControlsPanel';
import { RiskAcceptancePanel } from './RiskAcceptancePanel';
import { ManagementGovernancePanel } from './ManagementGovernancePanel';
import {
  ContinuousCompliancePanel,
  type RemediationPrefillSource,
} from './ContinuousCompliancePanel';
import { RemediationCenterPanel } from './RemediationCenterPanel';

interface AuditEventRow {
  sequenceNumber?: number;
  eventId: string;
  timestampUtc: string;
  actorId: string;
  action: string;
  operationCategory?: string;
  targetResource: string;
  outcome: 'success' | 'failure' | 'denied' | 'cancelled' | 'timed_out';
  authorizationDecision?: string;
  correlationId?: string | null;
  prevHash?: string;
  recordHash?: string;
  beforeState?: Record<string, unknown> | null;
  afterState?: Record<string, unknown> | null;
  metadata?: Record<string, unknown>;
}

interface AuditIntegrityResult {
  valid: boolean;
  checkedAtUtc: string;
  totalRecords: number;
  verifiedRecords: number;
  firstSequence: number | null;
  lastSequence: number | null;
  chainHeadHash: string | null;
  criticalAnomalyCount: number;
  warningCount: number;
  anomalies: Array<{
    kind: string;
    severity: string;
    eventId: string;
    message: string;
  }>;
  limitations: string;
}

type GovernanceSubTabId =
  | 'management_overview'
  | 'compliance_overview'
  | 'continuous_compliance'
  | 'remediation_center'
  | 'controls_evidence'
  | 'risk_acceptances'
  | 'audit_trail';

const PAGE_SIZE = 20;

export function AuditGovernanceTab() {
  const { authHeaders, hasAnyPermission, hasPermission, invalidateSession } = useAuth();

  const canViewCompliance = hasPermission('compliance.view');
  const canViewRemediation = hasPermission('remediation.view');
  const canViewManagement = canViewCompliance || canViewRemediation;
  const canViewRisk = hasAnyPermission([
    'compliance.view',
    'risk_acceptance.request',
    'risk_acceptance.approve',
  ]);
  const canViewAudit = hasPermission('audit.view');
  const canVerifyAudit = hasPermission('audit.verify');
  const canExport = hasPermission('audit.export');

  const subTabs = useMemo(() => {
    const list: Array<{ id: GovernanceSubTabId; label: string }> = [];
    if (canViewManagement) {
      list.push({ id: 'management_overview', label: 'Management Overview' });
    }
    if (canViewCompliance) {
      list.push({ id: 'compliance_overview', label: 'Compliance Overview' });
      list.push({ id: 'continuous_compliance', label: 'Continuous Compliance' });
    }
    if (canViewRemediation) {
      list.push({ id: 'remediation_center', label: 'Remediation Center' });
    }
    if (canViewCompliance) {
      list.push({ id: 'controls_evidence', label: 'Controls & Evidence' });
    }
    if (canViewRisk) {
      list.push({ id: 'risk_acceptances', label: 'Risk Acceptances' });
    }
    if (canViewAudit) {
      list.push({ id: 'audit_trail', label: 'Immutable Audit Trail' });
    }
    return list;
  }, [canViewAudit, canViewCompliance, canViewManagement, canViewRemediation, canViewRisk]);

  const [activeSubTab, setActiveSubTab] = useState<GovernanceSubTabId>(
    subTabs[0]?.id ?? 'audit_trail'
  );
  const [selectedFrameworkId, setSelectedFrameworkId] = useState<
    'iso_27001_2022' | 'nist_csf_2_0' | 'cis_controls_v8_1'
  >('iso_27001_2022');
  const [remediationPrefill, setRemediationPrefill] =
    useState<RemediationPrefillSource | null>(null);

  const openRemediationWithPrefill = useCallback((prefill: RemediationPrefillSource) => {
    setRemediationPrefill(prefill);
    setActiveSubTab('remediation_center');
  }, []);

  useEffect(() => {
    if (subTabs.length > 0 && !subTabs.some((t) => t.id === activeSubTab)) {
      setActiveSubTab(subTabs[0].id);
    }
  }, [subTabs, activeSubTab]);

  // Immutable Audit Trail state
  const [events, setEvents] = useState<AuditEventRow[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState<'json' | 'csv' | null>(null);
  const [verifying, setVerifying] = useState<boolean>(false);
  const [integrity, setIntegrity] = useState<AuditIntegrityResult | null>(null);

  // Filters
  const [actionPrefix, setActionPrefix] = useState<string>('');
  const [actorId, setActorId] = useState<string>('');
  const [targetResource, setTargetResource] = useState<string>('');
  const [outcome, setOutcome] = useState<string>('');
  const [fromDate, setFromDate] = useState<string>('');
  const [toDate, setToDate] = useState<string>('');
  const [page, setPage] = useState<number>(1);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const buildFilterParams = useCallback(() => {
    const params = new URLSearchParams();
    params.set('limit', '200');
    if (actionPrefix) params.set('actionPrefix', actionPrefix);
    if (actorId.trim()) params.set('actorId', actorId.trim());
    if (targetResource.trim()) params.set('targetResource', targetResource.trim());
    if (outcome) params.set('outcome', outcome);
    if (fromDate) params.set('fromUtc', new Date(`${fromDate}T00:00:00.000Z`).toISOString());
    if (toDate) params.set('toUtc', new Date(`${toDate}T23:59:59.999Z`).toISOString());
    return params;
  }, [actionPrefix, actorId, targetResource, outcome, fromDate, toDate]);

  const fetchAudit = useCallback(async () => {
    if (!authHeaders || !canViewAudit) return;
    setLoading(true);
    setError(null);
    try {
      const params = buildFilterParams();
      const resp = await fetch(`/api/audit-events?${params.toString()}`, {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Failed to load governance audit log.');
      }
      setEvents(Array.isArray(data.events) ? (data.events as AuditEventRow[]) : []);
      setPage(1);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to query audit events.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, buildFilterParams, canViewAudit, invalidateSession]);

  useEffect(() => {
    if (activeSubTab === 'audit_trail') {
      void fetchAudit();
    }
  }, [activeSubTab, fetchAudit]);

  const handleVerifyIntegrity = async () => {
    if (!authHeaders || !canVerifyAudit) return;
    setVerifying(true);
    setError(null);
    try {
      const resp = await fetch('/api/audit-events/integrity', {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Audit chain verification failed.');
      }
      setIntegrity(data.integrity as AuditIntegrityResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to verify audit hash chain.');
    } finally {
      setVerifying(false);
    }
  };

  const handleExport = async (format: 'json' | 'csv') => {
    if (!authHeaders || !canExport) return;
    setExporting(format);
    setError(null);
    try {
      const params = buildFilterParams();
      params.set('format', format);
      const resp = await fetch(`/api/audit-events/export?${params.toString()}`, {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData?.error || `Audit export failed (HTTP ${resp.status}).`);
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `sovaeye-audit-events.${format}`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to export audit events.');
    } finally {
      setExporting(null);
    }
  };

  const totalPages = Math.max(1, Math.ceil(events.length / PAGE_SIZE));
  const pagedEvents = events.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  return (
    <div className="space-y-5" data-testid="admin-audit-governance-tab">
      {subTabs.length > 1 && (
        <Tabs
          ariaLabel="Compliance and Audit Governance sections"
          activeId={activeSubTab}
          onChange={setActiveSubTab}
          options={subTabs}
        />
      )}

      {activeSubTab === 'management_overview' && canViewManagement && (
        <ManagementGovernancePanel
          onNavigateContinuous={
            canViewCompliance ? () => setActiveSubTab('continuous_compliance') : undefined
          }
          onNavigateRemediation={
            canViewRemediation ? () => setActiveSubTab('remediation_center') : undefined
          }
          onNavigateRisk={canViewRisk ? () => setActiveSubTab('risk_acceptances') : undefined}
        />
      )}

      {activeSubTab === 'compliance_overview' && canViewCompliance && (
        <ComplianceOverviewPanel
          onSelectFrameworkControls={(fwId) => {
            setSelectedFrameworkId(fwId);
            setActiveSubTab('controls_evidence');
          }}
        />
      )}

      {activeSubTab === 'continuous_compliance' && canViewCompliance && (
        <ContinuousCompliancePanel
          onOpenRemediationFromDrift={
            canViewRemediation ? openRemediationWithPrefill : undefined
          }
        />
      )}

      {activeSubTab === 'remediation_center' && canViewRemediation && (
        <RemediationCenterPanel
          prefillSource={remediationPrefill}
          onClearPrefill={() => setRemediationPrefill(null)}
        />
      )}

      {activeSubTab === 'controls_evidence' && canViewCompliance && (
        <ComplianceControlsPanel
          initialFrameworkId={selectedFrameworkId}
          onOpenRemediationFromControl={
            canViewRemediation ? openRemediationWithPrefill : undefined
          }
        />
      )}

      {activeSubTab === 'risk_acceptances' && canViewRisk && <RiskAcceptancePanel />}

      {activeSubTab === 'audit_trail' && canViewAudit && (
        <div className="space-y-5" data-testid="immutable-audit-subtab">
          <Panel>
            <PanelHeader
              title="Tamper-Evident Governance Audit Trail"
              description="Append-only SQLite audit log protected by BEFORE UPDATE/DELETE triggers and monotonic SHA-256 hash chaining. All secret material is scrubbed prior to hashing and storage."
              actions={
                <div className="flex flex-wrap items-center gap-2">
                  {canVerifyAudit && (
                    <Button
                      variant="primary"
                      size="sm"
                      loading={verifying}
                      icon={<ShieldCheck className="h-3.5 w-3.5" />}
                      data-testid="audit-verify-chain-btn"
                      onClick={() => void handleVerifyIntegrity()}
                    >
                      Verify Hash Chain
                    </Button>
                  )}
                  {canExport && (
                    <>
                      <Button
                        variant="secondary"
                        size="sm"
                        loading={exporting === 'json'}
                        icon={<Download className="h-3.5 w-3.5" />}
                        data-testid="audit-export-json-btn"
                        onClick={() => void handleExport('json')}
                      >
                        Export JSON
                      </Button>
                      <Button
                        variant="secondary"
                        size="sm"
                        loading={exporting === 'csv'}
                        icon={<Download className="h-3.5 w-3.5" />}
                        data-testid="audit-export-csv-btn"
                        onClick={() => void handleExport('csv')}
                      >
                        Export CSV
                      </Button>
                    </>
                  )}
                  <Button
                    variant="secondary"
                    size="sm"
                    icon={<RefreshCw className="h-3.5 w-3.5" />}
                    onClick={() => void fetchAudit()}
                  >
                    Apply &amp; Refresh
                  </Button>
                </div>
              }
            />

            {integrity && (
              <div
                data-testid="audit-integrity-result"
                className={`mt-4 rounded-lg border px-4 py-3 text-xs ${
                  integrity.valid
                    ? 'border-emerald-300/70 bg-emerald-50/80 text-emerald-950 dark:border-emerald-500/30 dark:bg-emerald-950/30 dark:text-emerald-200'
                    : 'border-rose-300/70 bg-rose-50/80 text-rose-950 dark:border-rose-500/30 dark:bg-rose-950/30 dark:text-rose-200'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
                  <span className="inline-flex items-center gap-1.5">
                    {integrity.valid ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <ShieldAlert className="h-4 w-4 text-rose-600 dark:text-rose-400" />
                    )}
                    {integrity.valid
                      ? `Hash Chain Verified Intact (${integrity.verifiedRecords}/${integrity.totalRecords} records)`
                      : `Hash Chain Integrity Failure (${integrity.criticalAnomalyCount} critical anomalies)`}
                  </span>
                  <span className="font-mono text-[11px] font-normal">
                    Head Seq #{integrity.lastSequence ?? 0} ·{' '}
                    {integrity.chainHeadHash ? integrity.chainHeadHash.slice(0, 16) : '—'}…
                  </span>
                </div>
                {integrity.anomalies.length > 0 && (
                  <ul className="mt-2 list-disc pl-5 text-[11px]">
                    {integrity.anomalies.slice(0, 5).map((a, idx) => (
                      <li key={`${a.eventId}-${idx}`}>
                        [{a.kind}] {a.message}
                      </li>
                    ))}
                  </ul>
                )}
                <p className="mt-2 text-[11px] opacity-85">{integrity.limitations}</p>
              </div>
            )}

            <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
              <Select
                id="audit-filter-category"
                label="Event Category"
                value={actionPrefix}
                onChange={(e) => setActionPrefix(e.target.value)}
              >
                <option value="">All Categories</option>
                <option value="compliance.">Compliance Governance (compliance.*)</option>
                <option value="compliance.schedule.">
                  Compliance Scheduling (compliance.schedule.*)
                </option>
                <option value="remediation.">Remediation &amp; Verification (remediation.*)</option>
                <option value="risk_acceptance.">Risk Acceptances (risk_acceptance.*)</option>
                <option value="audit.">Audit &amp; Integrity (audit.*)</option>
                <option value="iam.">IAM Users, Roles &amp; Auth (iam.*)</option>
                <option value="rbac.">RBAC Access Denials (rbac.*)</option>
                <option value="ai_provider.">AI Providers (ai_provider.*)</option>
                <option value="delivery.">Webhook Delivery (delivery.*)</option>
                <option value="slack_integration.">Slack Integrations (slack_integration.*)</option>
                <option value="splunk_integration.">Splunk Integrations (splunk_integration.*)</option>
                <option value="splunk.">Splunk CIM Profile Changes (splunk.*)</option>
                <option value="ops.">Backups &amp; Operations (ops.*)</option>
                <option value="assessment.">Assessments (assessment.*)</option>
                <option value="simulation.">Simulation Lab (simulation.*)</option>
              </Select>

              <Select
                id="audit-filter-outcome"
                label="Outcome"
                value={outcome}
                onChange={(e) => setOutcome(e.target.value)}
              >
                <option value="">All Outcomes</option>
                <option value="success">Success</option>
                <option value="failure">Failure</option>
                <option value="denied">Denied</option>
                <option value="cancelled">Cancelled</option>
                <option value="timed_out">Timed Out</option>
              </Select>

              <Input
                id="audit-filter-actor"
                label="Actor"
                value={actorId}
                onChange={(e) => setActorId(e.target.value)}
                placeholder="e.g. superadmin"
              />

              <Input
                id="audit-filter-resource"
                label="Target Resource"
                value={targetResource}
                onChange={(e) => setTargetResource(e.target.value)}
                placeholder="e.g. risk_acceptance:"
              />

              <Input
                id="audit-filter-from"
                label="From Date (UTC)"
                type="date"
                value={fromDate}
                onChange={(e) => setFromDate(e.target.value)}
              />

              <Input
                id="audit-filter-to"
                label="To Date (UTC)"
                type="date"
                value={toDate}
                onChange={(e) => setToDate(e.target.value)}
              />
            </div>
          </Panel>

          {loading && events.length === 0 ? (
            <LoadingSkeleton rows={5} />
          ) : error ? (
            <ErrorState message={error} onRetry={() => void fetchAudit()} />
          ) : events.length === 0 ? (
            <EmptyState
              title="No matching audit events"
              description="Adjust the category, actor, resource, or UTC date range filters to inspect governance records."
            />
          ) : (
            <Panel padded={false}>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 text-xs dark:border-slate-800">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  Matching Audit Events ({events.length})
                </span>
                <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                  <ShieldCheck className="h-3.5 w-3.5" /> SHA-256 hash chain &amp; secret redaction
                  active
                </span>
              </div>

              <DataTableContainer className="rounded-none border-0">
                <table className="w-full min-w-[740px] text-left text-xs">
                  <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                    <tr>
                      <th className="px-3 py-2.5 whitespace-nowrap">Seq</th>
                      <th className="px-3 py-2.5 whitespace-nowrap">Timestamp (UTC)</th>
                      <th className="px-3 py-2.5">Action &amp; Category</th>
                      <th className="px-3 py-2.5 whitespace-nowrap">Actor</th>
                      <th className="px-3 py-2.5">Resource</th>
                      <th className="px-3 py-2.5 whitespace-nowrap">Outcome</th>
                      <th className="px-3 py-2.5 text-right whitespace-nowrap">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {pagedEvents.map((ev) => {
                      const isOpen = expandedId === ev.eventId;
                      return (
                        <tr key={ev.eventId} className="align-top">
                          <td className="px-3 py-2.5 font-mono text-[11px] tabular-nums whitespace-nowrap text-slate-500">
                            #{ev.sequenceNumber ?? '—'}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[11px] tabular-nums whitespace-nowrap text-slate-600 dark:text-slate-400">
                            {new Date(ev.timestampUtc).toLocaleString()}
                          </td>
                          <td className="px-3 py-2.5">
                            <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                              {ev.action}
                            </div>
                            {ev.operationCategory && (
                              <div className="text-[10px] text-slate-500">
                                {ev.operationCategory}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2.5 whitespace-nowrap text-slate-700 dark:text-slate-300">
                            <Badge tone="neutral">{ev.actorId}</Badge>
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                            <div
                              className="max-w-[210px] truncate"
                              title={ev.targetResource}
                            >
                              {ev.targetResource}
                            </div>
                            {isOpen && (
                              <div className="mt-2 max-w-sm space-y-1.5 rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[10px] text-slate-700 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-300">
                                {ev.recordHash && (
                                  <div className="truncate">
                                    hash: {ev.recordHash}
                                  </div>
                                )}
                                {ev.prevHash && (
                                  <div className="truncate text-slate-500">
                                    prev: {ev.prevHash}
                                  </div>
                                )}
                                <pre className="overflow-x-auto">
                                  {JSON.stringify(
                                    {
                                      beforeState: ev.beforeState ?? undefined,
                                      afterState: ev.afterState ?? undefined,
                                      metadata: ev.metadata ?? {},
                                    },
                                    null,
                                    2
                                  )}
                                </pre>
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2.5 whitespace-nowrap">
                            <StatusIndicator
                              label={ev.outcome}
                              tone={
                                ev.outcome === 'success'
                                  ? 'success'
                                  : ev.outcome === 'denied' || ev.outcome === 'failure'
                                    ? 'danger'
                                    : 'warning'
                              }
                            />
                          </td>
                          <td className="px-3 py-2.5 text-right whitespace-nowrap">
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => setExpandedId(isOpen ? null : ev.eventId)}
                            >
                              {isOpen ? 'Hide' : 'Inspect'}
                            </Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </DataTableContainer>

              <Pagination
                page={page}
                totalPages={totalPages}
                totalItems={events.length}
                pageSize={PAGE_SIZE}
                onPageChange={setPage}
              />
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
