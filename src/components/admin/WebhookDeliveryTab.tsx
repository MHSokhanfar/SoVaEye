import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Eye,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { useOperatorAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  DataTableContainer,
  Drawer,
  EmptyState,
  ErrorState,
  Input,
  LoadingSkeleton,
  Modal,
  Pagination,
  Panel,
  PanelHeader,
  PermissionDeniedState,
  Select,
  StatMetric,
  StatusIndicator,
  type StatusTone,
} from '../ui';
import type {
  DeliveryConfigDto,
  DeliveryHealthDto,
  DeliveryLifecycleStatusDto,
  DeliveryRecordDetailDto,
  DeliveryRecordDto,
  DeliveryStatsDto,
} from './adminTypes';

const PAGE_SIZE = 15;

function statusBadgeTone(status: DeliveryLifecycleStatusDto): StatusTone {
  switch (status) {
    case 'delivered':
      return 'success';
    case 'queued':
    case 'processing':
      return 'info';
    case 'retry_scheduled':
      return 'warning';
    case 'dead_letter':
    case 'permanently_failed':
      return 'danger';
    case 'cancelled':
    default:
      return 'neutral';
  }
}

function formatStatusLabel(status: DeliveryLifecycleStatusDto): string {
  switch (status) {
    case 'queued':
      return 'Queued';
    case 'processing':
      return 'Processing';
    case 'delivered':
      return 'Delivered';
    case 'retry_scheduled':
      return 'Retry Scheduled';
    case 'dead_letter':
      return 'Dead-Letter';
    case 'cancelled':
      return 'Cancelled';
    case 'permanently_failed':
      return 'Permanently Failed';
    default:
      return status;
  }
}

function isRetryEligible(status: DeliveryLifecycleStatusDto): boolean {
  return (
    status === 'dead_letter' ||
    status === 'permanently_failed' ||
    status === 'cancelled'
  );
}

function isCancelEligible(status: DeliveryLifecycleStatusDto): boolean {
  return (
    status === 'queued' ||
    status === 'retry_scheduled' ||
    status === 'processing'
  );
}

export function WebhookDeliveryTab() {
  const { authToken, authHeaders, openAuthModal, invalidateSession } =
    useOperatorAuth();

  const [health, setHealth] = useState<DeliveryHealthDto | null>(null);
  const [config, setConfig] = useState<DeliveryConfigDto | null>(null);
  const [stats, setStats] = useState<DeliveryStatsDto | null>(null);
  const [deliveries, setDeliveries] = useState<DeliveryRecordDto[]>([]);
  const [total, setTotal] = useState<number>(0);

  const [statusFilter, setStatusFilter] = useState<string>('');
  const [eventTypeFilter, setEventTypeFilter] = useState<string>('');
  const [page, setPage] = useState<number>(1);

  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<{
    tone: 'success' | 'danger';
    message: string;
  } | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Detail drawer state
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<DeliveryRecordDetailDto | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  // Enqueue modal state (Generic HTTPS Webhook only)
  const [enqueueOpen, setEnqueueOpen] = useState<boolean>(false);
  const [destinationUrl, setDestinationUrl] = useState<string>('');
  const [eventType, setEventType] = useState<string>('assessment.completed');
  const [severity, setSeverity] = useState<string>('info');
  const [idempotencyKey, setIdempotencyKey] = useState<string>('');
  const [payloadJsonText, setPayloadJsonText] = useState<string>(
    JSON.stringify(
      {
        summary: 'Authorized SoVaEye webhook connectivity verification event',
        target: 'pilot-verification',
      },
      null,
      2
    )
  );
  const [enqueueSubmitting, setEnqueueSubmitting] = useState<boolean>(false);
  const [enqueueError, setEnqueueError] = useState<string | null>(null);

  const fetchAll = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const listParams = new URLSearchParams();
      listParams.set('limit', String(PAGE_SIZE));
      listParams.set('offset', String((page - 1) * PAGE_SIZE));
      if (statusFilter) listParams.set('status', statusFilter);
      if (eventTypeFilter.trim()) {
        listParams.set('eventType', eventTypeFilter.trim());
      }

      const [healthResp, statsResp, listResp] = await Promise.all([
        fetch('/api/integrations/delivery-health', { headers: authHeaders }),
        fetch('/api/integrations/delivery-stats', { headers: authHeaders }),
        fetch(`/api/integrations/deliveries?${listParams.toString()}`, {
          headers: authHeaders,
        }),
      ]);

      if (
        healthResp.status === 401 ||
        statsResp.status === 401 ||
        listResp.status === 401
      ) {
        invalidateSession();
        return;
      }

      const [healthData, statsData, listData] = await Promise.all([
        healthResp.json(),
        statsResp.json(),
        listResp.json(),
      ]);

      if (!healthResp.ok) {
        throw new Error(healthData?.error || 'Failed to load delivery health.');
      }
      if (!statsResp.ok) {
        throw new Error(statsData?.error || 'Failed to load delivery stats.');
      }
      if (!listResp.ok) {
        throw new Error(listData?.error || 'Failed to load deliveries.');
      }

      setHealth(healthData.health ?? null);
      setConfig(healthData.config ?? null);
      setStats(statsData.stats ?? null);
      setDeliveries(
        Array.isArray(listData.deliveries)
          ? (listData.deliveries as DeliveryRecordDto[])
          : []
      );
      setTotal(Number(listData.total ?? 0));
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to load webhook delivery telemetry.'
      );
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession, page, statusFilter, eventTypeFilter]);

  useEffect(() => {
    if (authToken) {
      void fetchAll();
    }
  }, [authToken, fetchAll]);

  const fetchDetail = useCallback(
    async (deliveryId: string) => {
      if (!authHeaders) return;
      setSelectedId(deliveryId);
      setDetail(null);
      setDetailError(null);
      setDetailLoading(true);
      try {
        const resp = await fetch(
          `/api/integrations/deliveries/${encodeURIComponent(deliveryId)}`,
          { headers: authHeaders }
        );
        if (resp.status === 401) {
          invalidateSession();
          return;
        }
        const data = await resp.json();
        if (!resp.ok) {
          throw new Error(data?.error || 'Failed to load delivery details.');
        }
        setDetail((data.delivery as DeliveryRecordDetailDto) ?? null);
      } catch (err) {
        setDetailError(
          err instanceof Error ? err.message : 'Unable to fetch delivery detail.'
        );
      } finally {
        setDetailLoading(false);
      }
    },
    [authHeaders, invalidateSession]
  );

  const handleManualRetry = async (deliveryId: string) => {
    if (!authHeaders) return;
    setBusyId(deliveryId);
    setActionFeedback(null);
    try {
      const resp = await fetch(
        `/api/integrations/deliveries/${encodeURIComponent(deliveryId)}/retry`,
        {
          method: 'POST',
          headers: authHeaders,
        }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Unable to re-queue delivery.');
      }
      setActionFeedback({
        tone: 'success',
        message: `Delivery ${deliveryId} re-queued for manual retry.`,
      });
      await fetchAll();
      if (selectedId === deliveryId) {
        await fetchDetail(deliveryId);
      }
    } catch (err) {
      setActionFeedback({
        tone: 'danger',
        message:
          err instanceof Error ? err.message : 'Manual retry request failed.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleCancel = async (deliveryId: string) => {
    if (!authHeaders) return;
    setBusyId(deliveryId);
    setActionFeedback(null);
    try {
      const resp = await fetch(
        `/api/integrations/deliveries/${encodeURIComponent(deliveryId)}/cancel`,
        {
          method: 'POST',
          headers: {
            ...authHeaders,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ reason: 'Cancelled by operator in UI.' }),
        }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Unable to cancel delivery.');
      }
      setActionFeedback({
        tone: 'success',
        message: `Delivery ${deliveryId} has been cancelled.`,
      });
      await fetchAll();
      if (selectedId === deliveryId) {
        await fetchDetail(deliveryId);
      }
    } catch (err) {
      setActionFeedback({
        tone: 'danger',
        message: err instanceof Error ? err.message : 'Cancel request failed.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleEnqueueSubmit = async () => {
    if (!authHeaders) return;
    setEnqueueError(null);

    let parsedData: Record<string, unknown>;
    try {
      const raw = JSON.parse(payloadJsonText);
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        setEnqueueError('Event data JSON must be a plain JSON object.');
        return;
      }
      parsedData = raw as Record<string, unknown>;
    } catch {
      setEnqueueError('Event data must be valid JSON syntax.');
      return;
    }

    setEnqueueSubmitting(true);
    try {
      const resp = await fetch('/api/integrations/deliveries', {
        method: 'POST',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          providerType: 'generic_https_webhook',
          destinationUrl: destinationUrl.trim(),
          eventType: eventType.trim(),
          severity: severity || null,
          idempotencyKey: idempotencyKey.trim() || undefined,
          data: parsedData,
        }),
      });

      if (resp.status === 401) {
        invalidateSession();
        return;
      }

      const data = await resp.json();
      if (!resp.ok) {
        setEnqueueError(
          data?.error || 'Webhook delivery request was rejected by policy.'
        );
        return;
      }

      setEnqueueOpen(false);
      setDestinationUrl('');
      setIdempotencyKey('');
      setActionFeedback({
        tone: 'success',
        message: data?.deduplicated
          ? `Idempotent duplicate detected — returned existing delivery ${data.delivery?.id ?? ''}.`
          : `Queued delivery ${data.delivery?.id ?? ''} for background HTTPS dispatch.`,
      });
      setPage(1);
      await fetchAll();
    } catch (err) {
      setEnqueueError(
        err instanceof Error ? err.message : 'Failed to enqueue delivery.'
      );
    } finally {
      setEnqueueSubmitting(false);
    }
  };

  if (!authToken) {
    return (
      <PermissionDeniedState
        data-testid="delivery-auth-gate"
        title="Operator Authentication Required for Webhook Delivery Engine"
        description="Sign in with your SoVaEye operator passcode to inspect persistent webhook delivery queues, retry dead-lettered events, and view delivery worker health."
        onAuthenticate={openAuthModal}
      />
    );
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const queuedAndRetrying =
    (stats?.countsByStatus.queued ?? 0) +
    (stats?.countsByStatus.processing ?? 0) +
    (stats?.countsByStatus.retry_scheduled ?? 0);
  const deadLetterAndFailed =
    (stats?.countsByStatus.dead_letter ?? 0) +
    (stats?.countsByStatus.permanently_failed ?? 0);

  return (
    <div className="space-y-5" data-testid="webhook-delivery-workspace">
      {/* Health & Security Policy Overview */}
      <Panel>
        <PanelHeader
          title="Generic HTTPS Webhook Delivery Engine"
          description="Persistent SQLite outbound event queue with IP-pinned HTTPS dispatch, strict TLS verification, fail-closed host allowlisting, and bounded exponential retries. Shared by Generic HTTPS Webhooks, Slack Incoming Webhooks, and Splunk HEC."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                onClick={() => void fetchAll()}
                data-testid="delivery-refresh-btn"
              >
                Refresh
              </Button>
              <Button
                variant="primary"
                size="sm"
                icon={<Plus className="h-3.5 w-3.5" />}
                onClick={() => {
                  setEnqueueError(null);
                  setEnqueueOpen(true);
                }}
                data-testid="delivery-enqueue-open-btn"
              >
                Enqueue HTTPS Event
              </Button>
            </div>
          }
        />

        {health && (
          <div className="mt-4 flex flex-wrap items-center gap-3 rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-xs dark:border-slate-800 dark:bg-[#0D1424]">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                Worker Health:
              </span>
              <StatusIndicator
                label={
                  health.status === 'healthy'
                    ? 'Healthy (Running)'
                    : health.status === 'disabled'
                      ? 'Disabled by Env'
                      : 'Degraded (Stopped)'
                }
                tone={
                  health.status === 'healthy'
                    ? 'success'
                    : health.status === 'disabled'
                      ? 'neutral'
                      : 'danger'
                }
              />
            </div>

            <Badge tone="neutral">
              Concurrency: {health.inFlightCount}/{health.maxConcurrency}
            </Badge>
            <Badge tone="neutral">Poll: {health.pollIntervalMs}ms</Badge>
            <Badge
              tone={health.allowedHostsConfiguredCount > 0 ? 'success' : 'warning'}
            >
              Allowlisted Hosts: {health.allowedHostsConfiguredCount}
            </Badge>
            <Badge tone="neutral">
              Recovered on Boot: {health.recoveredOrphansOnBoot}
            </Badge>
            <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400">
              <ShieldCheck className="h-3.5 w-3.5" /> HTTPS + TLS Verified · Redirects Disabled
            </span>
          </div>
        )}

        {health && health.allowedHostsConfiguredCount === 0 && (
          <div
            className="mt-3 flex items-start gap-2.5 rounded-md border border-amber-300/70 bg-amber-50/70 px-4 py-3 text-xs text-amber-900 dark:border-amber-500/30 dark:bg-amber-950/30 dark:text-amber-200"
            data-testid="delivery-fail-closed-notice"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <div>
              <span className="font-semibold">Fail-Closed Allowlist Active:</span>{' '}
              No destination hosts are configured in{' '}
              <span className="font-mono">SOVAEYE_DELIVERY_ALLOWED_HOSTS</span>.
              Outbound webhook enqueueing rejects all destinations until explicit
              HTTPS hosts are authorized in the server environment.
            </div>
          </div>
        )}

        {config && (
          <div className="mt-3 text-[11px] text-slate-500 dark:text-slate-400">
            Semantics:{' '}
            <span className="font-medium text-slate-700 dark:text-slate-300">
              At-least-once delivery with idempotency keys
            </span>{' '}
            (<span className="font-mono">X-SoVaEye-Idempotency-Key</span>). Max
            attempts: <span className="font-mono">{config.maxAttempts}</span> ·
            Timeout: <span className="font-mono">{config.requestTimeoutMs}ms</span>{' '}
            · Max payload:{' '}
            <span className="font-mono">
              {Math.round(config.maxPayloadBytes / 1024)} KB
            </span>{' '}
            · Retention: <span className="font-mono">{config.retentionDays}d</span>.
          </div>
        )}
      </Panel>

      {/* Live Queue Metrics */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Total Deliveries"
          value={stats?.total ?? 0}
          subtext="Persisted in SQLite"
          tone="neutral"
        />
        <StatMetric
          label="Delivered"
          value={stats?.countsByStatus.delivered ?? 0}
          subtext={`${stats?.last24HoursDelivered ?? 0} in last 24h`}
          tone="success"
        />
        <StatMetric
          label="Active / Scheduled"
          value={queuedAndRetrying}
          subtext={`${stats?.activeInFlight ?? 0} currently in-flight`}
          tone="accent"
        />
        <StatMetric
          label="Dead-Letter / Failed"
          value={deadLetterAndFailed}
          subtext={`${stats?.deadLetterCount ?? 0} in dead-letter queue`}
          tone={deadLetterAndFailed > 0 ? 'danger' : 'neutral'}
        />
      </div>

      {actionFeedback && (
        <div
          role="status"
          className={`rounded-md border px-4 py-2.5 text-xs ${
            actionFeedback.tone === 'success'
              ? 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/30 dark:text-emerald-300'
              : 'border-red-300 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950/30 dark:text-red-300'
          }`}
        >
          {actionFeedback.message}
        </div>
      )}

      {/* Filters & Delivery Queue Table */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 p-5 dark:border-slate-800">
          <PanelHeader
            title="Delivery Queue & History"
            description="Inspect outbound event delivery lifecycle, failure classifications, attempt timelines, and perform manual retry or cancellation."
            actions={
              <Button
                variant={statusFilter === 'dead_letter' ? 'danger' : 'secondary'}
                size="sm"
                data-testid="delivery-dead-letter-toggle"
                onClick={() => {
                  setStatusFilter((prev) =>
                    prev === 'dead_letter' ? '' : 'dead_letter'
                  );
                  setPage(1);
                }}
              >
                {statusFilter === 'dead_letter'
                  ? 'Showing Dead-Letter Only'
                  : `Dead-Letter Queue (${stats?.deadLetterCount ?? 0})`}
              </Button>
            }
          />

          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <Select
              id="delivery-filter-status"
              label="Lifecycle Status"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(1);
              }}
            >
              <option value="">All Statuses</option>
              <option value="queued">Queued</option>
              <option value="processing">Processing</option>
              <option value="delivered">Delivered</option>
              <option value="retry_scheduled">Retry Scheduled</option>
              <option value="dead_letter">Dead-Letter</option>
              <option value="permanently_failed">Permanently Failed</option>
              <option value="cancelled">Cancelled</option>
            </Select>

            <Input
              id="delivery-filter-event-type"
              label="Event Type Filter"
              value={eventTypeFilter}
              onChange={(e) => {
                setEventTypeFilter(e.target.value);
                setPage(1);
              }}
              placeholder="e.g. assessment.completed"
            />
          </div>
        </div>

        {loading && deliveries.length === 0 ? (
          <div className="p-5">
            <LoadingSkeleton rows={4} />
          </div>
        ) : error ? (
          <div className="p-5">
            <ErrorState message={error} onRetry={() => void fetchAll()} />
          </div>
        ) : deliveries.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title={
                statusFilter === 'dead_letter'
                  ? 'No dead-lettered deliveries'
                  : 'No webhook deliveries recorded'
              }
              description={
                statusFilter || eventTypeFilter
                  ? 'No deliveries match the active status or event type filters.'
                  : 'Once an allowlisted HTTPS destination is configured via SOVAEYE_DELIVERY_ALLOWED_HOSTS and events are enqueued, full lifecycle state and attempt history will appear here.'
              }
            />
          </div>
        ) : (
          <>
            <DataTableContainer className="rounded-none border-0">
              <table className="w-full min-w-[820px] text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Delivery / Event</th>
                    <th className="px-4 py-2.5">Destination</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Attempts</th>
                    <th className="px-4 py-2.5">HTTP / Error Classification</th>
                    <th className="px-4 py-2.5">Updated</th>
                    <th className="px-4 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {deliveries.map((d) => (
                    <tr key={d.id} className="align-top">
                      <td className="px-4 py-3">
                        <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {d.eventType}
                        </div>
                        <div className="mt-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                          {d.id}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                        <div className="max-w-[240px] truncate" title={d.destinationRef}>
                          {d.destinationRef}
                        </div>
                        <div className="mt-0.5 text-[10px] text-slate-500">
                          {d.providerType}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator
                          label={formatStatusLabel(d.status)}
                          tone={statusBadgeTone(d.status)}
                        />
                        {d.nextRetryAt && d.status === 'retry_scheduled' && (
                          <div className="mt-1 font-mono text-[10px] text-amber-600 dark:text-amber-400">
                            Next: {new Date(d.nextRetryAt).toLocaleTimeString()}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-700 dark:text-slate-300">
                        {d.attemptCount} / {d.maxAttempts}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {d.lastHttpStatus !== null && (
                            <Badge
                              tone={
                                d.lastHttpStatus >= 200 && d.lastHttpStatus < 300
                                  ? 'success'
                                  : 'danger'
                              }
                            >
                              HTTP {d.lastHttpStatus}
                            </Badge>
                          )}
                          {d.failureCategory && (
                            <Badge tone="danger">{d.failureCategory}</Badge>
                          )}
                          {d.lastHttpStatus === null && !d.failureCategory && (
                            <span className="text-slate-400">—</span>
                          )}
                        </div>
                        {d.lastErrorMessage && (
                          <p
                            className="mt-1 max-w-[260px] truncate text-[11px] text-slate-500 dark:text-slate-400"
                            title={d.lastErrorMessage}
                          >
                            {d.lastErrorMessage}
                          </p>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {new Date(d.updatedAt).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex flex-wrap justify-end gap-1.5">
                          <Button
                            variant="ghost"
                            size="sm"
                            icon={<Eye className="h-3.5 w-3.5" />}
                            onClick={() => void fetchDetail(d.id)}
                          >
                            Inspect
                          </Button>
                          {isRetryEligible(d.status) && (
                            <Button
                              variant="secondary"
                              size="sm"
                              loading={busyId === d.id}
                              icon={<RotateCcw className="h-3.5 w-3.5" />}
                              onClick={() => void handleManualRetry(d.id)}
                            >
                              Retry
                            </Button>
                          )}
                          {isCancelEligible(d.status) && (
                            <Button
                              variant="danger"
                              size="sm"
                              loading={busyId === d.id}
                              icon={<XCircle className="h-3.5 w-3.5" />}
                              onClick={() => void handleCancel(d.id)}
                            >
                              Cancel
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </DataTableContainer>

            <Pagination
              page={page}
              totalPages={totalPages}
              totalItems={total}
              pageSize={PAGE_SIZE}
              onPageChange={setPage}
            />
          </>
        )}
      </Panel>

      {/* Delivery Details & Attempt History Drawer */}
      <Drawer
        open={selectedId !== null}
        onClose={() => {
          setSelectedId(null);
          setDetail(null);
        }}
        title="Webhook Delivery Details"
        subtitle={selectedId ?? undefined}
      >
        {detailLoading ? (
          <LoadingSkeleton rows={5} />
        ) : detailError ? (
          <ErrorState
            message={detailError}
            onRetry={() => selectedId && void fetchDetail(selectedId)}
          />
        ) : detail ? (
          <div className="space-y-5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <StatusIndicator
                  label={formatStatusLabel(detail.status)}
                  tone={statusBadgeTone(detail.status)}
                />
                {detail.failureCategory && (
                  <Badge tone="danger">{detail.failureCategory}</Badge>
                )}
                {detail.lastHttpStatus !== null && (
                  <Badge tone="neutral">HTTP {detail.lastHttpStatus}</Badge>
                )}
              </div>
              <div className="flex items-center gap-2">
                {isRetryEligible(detail.status) && (
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={busyId === detail.id}
                    icon={<RotateCcw className="h-3.5 w-3.5" />}
                    onClick={() => void handleManualRetry(detail.id)}
                  >
                    Manual Retry
                  </Button>
                )}
                {isCancelEligible(detail.status) && (
                  <Button
                    variant="danger"
                    size="sm"
                    loading={busyId === detail.id}
                    icon={<XCircle className="h-3.5 w-3.5" />}
                    onClick={() => void handleCancel(detail.id)}
                  >
                    Cancel Delivery
                  </Button>
                )}
              </div>
            </div>

            <div className="grid gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-[#0D1424] sm:grid-cols-2">
              <div>
                <div className="text-[11px] text-slate-500">Event Type</div>
                <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {detail.eventType}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">Event ID</div>
                <div className="mt-0.5 font-mono text-slate-700 dark:text-slate-300">
                  {detail.eventId}
                </div>
              </div>
              <div className="sm:col-span-2">
                <div className="text-[11px] text-slate-500">
                  Sanitized Destination Reference
                </div>
                <div className="mt-0.5 break-all font-mono text-slate-700 dark:text-slate-300">
                  {detail.destinationRef}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">Idempotency Key</div>
                <div className="mt-0.5 font-mono text-slate-700 dark:text-slate-300">
                  {detail.idempotencyKey ?? 'None'}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">
                  Payload Size / SHA-256
                </div>
                <div className="mt-0.5 truncate font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  {detail.payloadBytes}B · {detail.payloadSha256.slice(0, 16)}…
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">Attempts</div>
                <div className="mt-0.5 font-mono text-slate-700 dark:text-slate-300">
                  {detail.attemptCount} / {detail.maxAttempts}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">Next Retry</div>
                <div className="mt-0.5 font-mono text-slate-700 dark:text-slate-300">
                  {detail.nextRetryAt
                    ? new Date(detail.nextRetryAt).toLocaleString()
                    : '—'}
                </div>
              </div>
            </div>

            {detail.lastErrorMessage && (
              <div className="rounded-md border border-red-300/70 bg-red-50/70 p-3 text-red-800 dark:border-red-900/50 dark:bg-red-950/30 dark:text-red-300">
                <div className="font-semibold">Latest Failure Detail</div>
                <p className="mt-1">{detail.lastErrorMessage}</p>
              </div>
            )}

            <div>
              <h3 className="mb-2 font-semibold text-slate-900 dark:text-slate-100">
                Attempt History ({detail.attempts.length})
              </h3>
              {detail.attempts.length === 0 ? (
                <p className="rounded border border-slate-200 p-3 text-slate-500 dark:border-slate-800">
                  No delivery attempts executed yet.
                </p>
              ) : (
                <div className="space-y-2">
                  {detail.attempts.map((att) => (
                    <div
                      key={att.id}
                      className="rounded-md border border-slate-200 p-3 dark:border-slate-800"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          Attempt #{att.attemptNumber}
                        </span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge
                            tone={
                              att.outcome === 'delivered'
                                ? 'success'
                                : att.outcome === 'retry_scheduled'
                                  ? 'warning'
                                  : 'danger'
                            }
                          >
                            {att.outcome}
                          </Badge>
                          {att.httpStatus !== null && (
                            <Badge tone="neutral">HTTP {att.httpStatus}</Badge>
                          )}
                          <Badge tone="neutral">{att.durationMs}ms</Badge>
                        </div>
                      </div>
                      <div className="mt-1.5 font-mono text-[10px] text-slate-500">
                        {new Date(att.startedAt).toLocaleString()} · Worker{' '}
                        {att.workerId}
                        {att.failureCategory ? ` · ${att.failureCategory}` : ''}
                        {att.retryAfterSeconds !== null
                          ? ` · Retry-After: ${att.retryAfterSeconds}s`
                          : ''}
                      </div>
                      {att.errorMessage && (
                        <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-400">
                          {att.errorMessage}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <h3 className="mb-2 font-semibold text-slate-900 dark:text-slate-100">
                Redacted Event Envelope (Schema v{detail.schemaVersion})
              </h3>
              <pre className="max-h-72 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-700 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-300">
                {JSON.stringify(detail.payloadPreview, null, 2)}
              </pre>
            </div>
          </div>
        ) : null}
      </Drawer>

      {/* Enqueue Generic HTTPS Event Modal */}
      <Modal
        open={enqueueOpen}
        onClose={() => setEnqueueOpen(false)}
        title="Enqueue Generic HTTPS Webhook Event"
        description="Submit a normalized SoVaEye event to the persistent outbound delivery queue. Only HTTPS destinations matching SOVAEYE_DELIVERY_ALLOWED_HOSTS are accepted."
        maxWidth="max-w-xl"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setEnqueueOpen(false)}
              disabled={enqueueSubmitting}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              loading={enqueueSubmitting}
              onClick={() => void handleEnqueueSubmit()}
              data-testid="delivery-enqueue-submit-btn"
            >
              Enqueue Event
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {enqueueError && (
            <div
              role="alert"
              data-testid="delivery-enqueue-error"
              className="rounded-md border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
            >
              {enqueueError}
            </div>
          )}

          <Input
            id="delivery-destination-url"
            label="HTTPS Destination URL"
            value={destinationUrl}
            onChange={(e) => setDestinationUrl(e.target.value)}
            placeholder="https://hooks.example.com/sovaeye/events"
          />

          <div className="grid gap-3 sm:grid-cols-2">
            <Input
              id="delivery-event-type"
              label="Event Type"
              value={eventType}
              onChange={(e) => setEventType(e.target.value)}
              placeholder="assessment.completed"
            />

            <Select
              id="delivery-severity"
              label="Severity (Optional)"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
            >
              <option value="">None</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </Select>
          </div>

          <Input
            id="delivery-idempotency-key"
            label="Idempotency Key (Optional)"
            value={idempotencyKey}
            onChange={(e) => setIdempotencyKey(e.target.value)}
            placeholder="e.g. assessment-run-2026-001"
          />

          <div>
            <label
              htmlFor="delivery-payload-json"
              className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Event Data (JSON Object — secrets are redacted automatically)
            </label>
            <textarea
              id="delivery-payload-json"
              rows={5}
              value={payloadJsonText}
              onChange={(e) => setPayloadJsonText(e.target.value)}
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20 dark:border-slate-700 dark:bg-[#0D1424] dark:text-slate-100"
            />
          </div>
        </div>
      </Modal>
    </div>
  );
}
