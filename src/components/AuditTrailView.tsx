import { useCallback, useEffect, useMemo, useState } from 'react';
import { CheckCircle2, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useAuth, useOperatorAuth } from '../context/OperatorAuthContext';
import {
  Button,
  DataTableContainer,
  EmptyState,
  ErrorState,
  LoadingSkeleton,
  PageHeader,
  Pagination,
  PermissionDeniedState,
  SearchInput,
  Select,
  StatMetric,
  StatusIndicator,
} from './ui';

interface AuditEventRow {
  sequenceNumber?: number;
  eventId: string;
  timestampUtc: string;
  actorId: string;
  action: string;
  targetResource: string;
  outcome: 'success' | 'failure' | 'denied' | 'cancelled' | 'timed_out';
  correlationId?: string | null;
  metadata?: Record<string, unknown>;
}

interface AuditSummary {
  total: number;
  byOutcome?: Record<string, number>;
  latestSequence?: number | null;
}

interface AuditIntegrityCheck {
  valid: boolean;
  totalRecords: number;
  verifiedRecords: number;
  lastSequence: number | null;
  chainHeadHash: string | null;
  criticalAnomalyCount: number;
  limitations: string;
}

const PAGE_SIZE = 20;

export function AuditTrailView() {
  const { authToken, authHeaders, openAuthModal, invalidateSession } = useOperatorAuth();
  const { hasPermission } = useAuth();
  const canVerify = hasPermission('audit.verify');
  const [events, setEvents] = useState<AuditEventRow[]>([]);
  const [summary, setSummary] = useState<AuditSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [integrity, setIntegrity] = useState<AuditIntegrityCheck | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [outcomeFilter, setOutcomeFilter] = useState<string>('All');
  const [actionFilter, setActionFilter] = useState<string>('');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [page, setPage] = useState(1);

  const loadAuditEvents = useCallback(async () => {
    if (!authHeaders) {
      setEvents([]);
      setSummary(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ limit: '200' });
      if (outcomeFilter !== 'All') params.set('outcome', outcomeFilter);
      if (actionFilter.trim()) params.set('action', actionFilter.trim());
      const resp = await fetch(`/api/audit-events?${params.toString()}`, {
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data?.error || `Failed to load audit trail (HTTP ${resp.status}).`);
      }
      setEvents(Array.isArray(data.events) ? data.events : []);
      setSummary(data.summary ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch audit events.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, outcomeFilter, actionFilter, invalidateSession]);

  useEffect(() => {
    void loadAuditEvents();
  }, [loadAuditEvents]);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return events;
    return events.filter((ev) =>
      [ev.actorId, ev.action, ev.targetResource, ev.outcome, ev.correlationId ?? '']
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }, [events, searchQuery]);

  const totalPages = Math.max(1, Math.ceil(filteredEvents.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const paged = filteredEvents.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  const outcomeTone = (outcome: AuditEventRow['outcome']) => {
    if (outcome === 'success') return 'success' as const;
    if (outcome === 'denied' || outcome === 'failure') return 'danger' as const;
    return 'warning' as const;
  };

  const handleVerifyIntegrity = async () => {
    if (!authHeaders || !canVerify) return;
    setVerifying(true);
    setError(null);
    try {
      const resp = await fetch('/api/audit-events/integrity', { headers: authHeaders });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data?.error || `Integrity verification failed (HTTP ${resp.status}).`);
      }
      setIntegrity(data.integrity as AuditIntegrityCheck);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to verify audit hash chain.');
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-6" data-testid="audit-trail-workspace">
      <PageHeader
        title="Audit Trail"
        description="Append-only, tamper-evident, secret-redacted governance audit log persisted in SQLite with SHA-256 hash chaining."
        breadcrumbs={[{ label: 'Governance' }, { label: 'Audit Trail' }]}
        actions={
          authToken && (
            <div className="flex flex-wrap items-center gap-2">
              {canVerify && (
                <Button
                  variant="primary"
                  size="sm"
                  loading={verifying}
                  icon={<ShieldCheck className="h-3.5 w-3.5" />}
                  data-testid="audit-trail-verify-btn"
                  onClick={() => void handleVerifyIntegrity()}
                >
                  Verify Hash Chain
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                loading={loading}
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                onClick={() => void loadAuditEvents()}
              >
                Refresh Events
              </Button>
            </div>
          )
        }
      />

      {integrity && (
        <div
          data-testid="audit-trail-integrity-banner"
          className={`rounded-lg border px-4 py-3 text-xs ${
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
                : `Hash Chain Anomaly Detected (${integrity.criticalAnomalyCount} critical)`}
            </span>
            <span className="font-mono text-[11px] font-normal">
              Head #{integrity.lastSequence ?? 0}
            </span>
          </div>
          <p className="mt-1.5 text-[11px] opacity-85">{integrity.limitations}</p>
        </div>
      )}

      {!authToken ? (
        <PermissionDeniedState
          data-testid="audit-auth-required"
          title="Operator Authentication Required for Audit Trail"
          description="Audit events are protected behind operator authentication (GET /api/audit-events). Sign in to inspect persisted security events."
          onAuthenticate={openAuthModal}
        />
      ) : (
        <>
          {summary && (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <StatMetric label="Total Recorded Events" value={summary.total ?? 0} />
              <StatMetric
                label="Successful Operations"
                value={summary.byOutcome?.success ?? 0}
                tone="success"
              />
              <StatMetric
                label="Failed Operations"
                value={summary.byOutcome?.failure ?? 0}
                tone={(summary.byOutcome?.failure ?? 0) > 0 ? 'danger' : 'neutral'}
              />
              <StatMetric
                label="Denied / Blocked"
                value={summary.byOutcome?.denied ?? 0}
                tone={(summary.byOutcome?.denied ?? 0) > 0 ? 'warning' : 'neutral'}
              />
            </div>
          )}

          <div className="grid gap-3 rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827] md:grid-cols-3">
            <SearchInput
              value={searchQuery}
              onChange={(v) => {
                setSearchQuery(v);
                setPage(1);
              }}
              placeholder="Filter actor, resource, action, correlation ID..."
              ariaLabel="Search audit events"
            />
            <Select
              aria-label="Filter by outcome"
              value={outcomeFilter}
              onChange={(e) => {
                setOutcomeFilter(e.target.value);
                setPage(1);
              }}
            >
              <option value="All">All Outcomes</option>
              <option value="success">Success</option>
              <option value="failure">Failure</option>
              <option value="denied">Denied</option>
              <option value="cancelled">Cancelled</option>
              <option value="timed_out">Timed Out</option>
            </Select>
            <input
              type="text"
              value={actionFilter}
              onChange={(e) => {
                setActionFilter(e.target.value);
                setPage(1);
              }}
              aria-label="Filter by exact action prefix"
              placeholder="Exact action (e.g. simulation.completed)"
              className="min-h-[40px] w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-[#0D1424] dark:text-slate-100 dark:placeholder:text-slate-500"
            />
          </div>

          {error && <ErrorState message={error} onRetry={() => void loadAuditEvents()} />}

          {loading ? (
            <LoadingSkeleton rows={6} />
          ) : paged.length === 0 ? (
            <EmptyState
              title="No audit events matched"
              description="No recorded operational events match the current filter selection."
            />
          ) : (
            <DataTableContainer>
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3 font-medium">Seq</th>
                    <th className="px-4 py-3 font-medium">Timestamp</th>
                    <th className="px-4 py-3 font-medium">Actor</th>
                    <th className="px-4 py-3 font-medium">Action</th>
                    <th className="px-4 py-3 font-medium">Resource</th>
                    <th className="px-4 py-3 font-medium">Outcome</th>
                    <th className="px-4 py-3 font-medium">Redacted Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {paged.map((ev, idx) => (
                    <tr
                      key={ev.eventId || `${ev.timestampUtc}-${ev.action}-${idx}`}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40"
                    >
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-500 tabular-nums">
                        #{ev.sequenceNumber ?? '—'}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                        {ev.timestampUtc ? new Date(ev.timestampUtc).toLocaleString() : '—'}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-800 dark:text-slate-200">
                        {ev.actorId}
                      </td>
                      <td className="px-4 py-3 font-mono font-medium text-slate-900 dark:text-slate-100">
                        {ev.action}
                      </td>
                      <td className="max-w-[220px] truncate px-4 py-3 font-mono text-slate-600 dark:text-slate-300">
                        {ev.targetResource}
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator label={ev.outcome} tone={outcomeTone(ev.outcome)} />
                      </td>
                      <td className="max-w-xs truncate px-4 py-3 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {ev.metadata && Object.keys(ev.metadata).length > 0
                          ? JSON.stringify(ev.metadata)
                          : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <Pagination
                page={safePage}
                totalPages={totalPages}
                totalItems={filteredEvents.length}
                pageSize={PAGE_SIZE}
                onPageChange={setPage}
              />
            </DataTableContainer>
          )}
        </>
      )}
    </div>
  );
}
