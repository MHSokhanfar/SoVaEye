import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Eye,
  KeyRound,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  RotateCcw,
  Send,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import { useOperatorAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  ConfirmDialog,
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
  DeliveryLifecycleStatusDto,
  DeliveryRecordDetailDto,
  DeliveryRecordDto,
  SecretVaultStatusDto,
  SlackConnectionTestStatusDto,
  SlackEventCatalogEntryDto,
  SlackIntegrationDto,
  SlackIntegrationsOverviewDto,
} from '../admin/adminTypes';

const DELIVERY_PAGE_SIZE = 10;

const DEFAULT_SUBSCRIPTIONS = [
  'finding.created',
  'assessment.completed',
  'assessment.failed',
];

function testStatusTone(status: SlackConnectionTestStatusDto): StatusTone {
  switch (status) {
    case 'test_successful':
      return 'success';
    case 'untested':
      return 'neutral';
    case 'rate_limited':
    case 'timeout':
      return 'warning';
    default:
      return 'danger';
  }
}

function testStatusLabel(status: SlackConnectionTestStatusDto): string {
  switch (status) {
    case 'test_successful':
      return 'Test Verified';
    case 'untested':
      return 'Untested';
    case 'invalid_webhook':
      return 'Invalid Webhook';
    case 'rate_limited':
      return 'Rate Limited';
    case 'server_error':
      return 'Slack 5xx Error';
    case 'tls_error':
      return 'TLS Error';
    case 'timeout':
      return 'Timed Out';
    case 'redirect_rejected':
      return 'Redirect Blocked';
    case 'ssrf_blocked':
      return 'SSRF Blocked';
    case 'network_error':
    default:
      return 'Network Error';
  }
}

function deliveryStatusTone(status: DeliveryLifecycleStatusDto): StatusTone {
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

function deliveryStatusLabel(status: DeliveryLifecycleStatusDto): string {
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

function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

export function SlackIntegrationTab() {
  const { authToken, authHeaders, openAuthModal, invalidateSession } =
    useOperatorAuth();

  const [integrations, setIntegrations] = useState<SlackIntegrationDto[]>([]);
  const [vault, setVault] = useState<SecretVaultStatusDto | null>(null);
  const [eventCatalog, setEventCatalog] = useState<SlackEventCatalogEntryDto[]>(
    []
  );
  const [semanticsNote, setSemanticsNote] = useState<string>('');

  const [deliveries, setDeliveries] = useState<DeliveryRecordDto[]>([]);
  const [deliveriesTotal, setDeliveriesTotal] = useState<number>(0);
  const [deliveryStatusFilter, setDeliveryStatusFilter] = useState<string>('');
  const [deliveryPage, setDeliveryPage] = useState<number>(1);

  const [loading, setLoading] = useState<boolean>(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    tone: 'success' | 'danger';
    message: string;
  } | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Add / Edit modal state
  const [formOpen, setFormOpen] = useState<boolean>(false);
  const [editingIntegration, setEditingIntegration] =
    useState<SlackIntegrationDto | null>(null);
  const [formName, setFormName] = useState<string>('');
  const [formChannelLabel, setFormChannelLabel] = useState<string>('');
  const [formWebhookUrl, setFormWebhookUrl] = useState<string>('');
  const [formMinSeverity, setFormMinSeverity] = useState<string>('low');
  const [formAppBaseUrl, setFormAppBaseUrl] = useState<string>('');
  const [formEnabled, setFormEnabled] = useState<boolean>(true);
  const [formSubscriptions, setFormSubscriptions] = useState<string[]>(
    DEFAULT_SUBSCRIPTIONS
  );
  const [formError, setFormError] = useState<string | null>(null);
  const [formSubmitting, setFormSubmitting] = useState<boolean>(false);

  // Subscriptions modal state
  const [subsTarget, setSubsTarget] = useState<SlackIntegrationDto | null>(null);
  const [subsSelected, setSubsSelected] = useState<string[]>([]);
  const [subsMinSeverity, setSubsMinSeverity] = useState<string>('low');
  const [subsError, setSubsError] = useState<string | null>(null);
  const [subsSaving, setSubsSaving] = useState<boolean>(false);

  // Delete dialog state
  const [deleteTarget, setDeleteTarget] = useState<SlackIntegrationDto | null>(
    null
  );
  const [deleteLoading, setDeleteLoading] = useState<boolean>(false);

  // Delivery detail drawer state
  const [selectedDeliveryId, setSelectedDeliveryId] = useState<string | null>(
    null
  );
  const [deliveryDetail, setDeliveryDetail] =
    useState<DeliveryRecordDetailDto | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    if (!authToken) {
      setLoading(false);
      setHasLoadedOnce(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const deliveryParams = new URLSearchParams();
      deliveryParams.set('limit', String(DELIVERY_PAGE_SIZE));
      deliveryParams.set(
        'offset',
        String((deliveryPage - 1) * DELIVERY_PAGE_SIZE)
      );
      if (deliveryStatusFilter) {
        deliveryParams.set('status', deliveryStatusFilter);
      }

      const [overviewRes, deliveriesRes] = await Promise.all([
        fetch('/api/integrations/slack', { headers: authHeaders ?? {} }),
        fetch(`/api/integrations/slack/deliveries?${deliveryParams.toString()}`, {
          headers: authHeaders ?? {},
        }),
      ]);

      if (overviewRes.status === 401 || deliveriesRes.status === 401) {
        invalidateSession();
        return;
      }

      if (!overviewRes.ok) {
        const body = await overviewRes.json().catch(() => ({}));
        throw new Error(
          body.error ||
            `Failed to load Slack integrations (HTTP ${overviewRes.status}).`
        );
      }
      if (!deliveriesRes.ok) {
        const body = await deliveriesRes.json().catch(() => ({}));
        throw new Error(
          body.error ||
            `Failed to load Slack delivery history (HTTP ${deliveriesRes.status}).`
        );
      }

      const overview = (await overviewRes.json()) as SlackIntegrationsOverviewDto;
      const deliveriesPayload = (await deliveriesRes.json()) as {
        deliveries: DeliveryRecordDto[];
        total: number;
      };

      setIntegrations(overview.integrations ?? []);
      setVault(overview.vault ?? null);
      setEventCatalog(overview.eventCatalog ?? []);
      setSemanticsNote(overview.deliverySemanticsNote ?? '');
      setDeliveries(deliveriesPayload.deliveries ?? []);
      setDeliveriesTotal(deliveriesPayload.total ?? 0);
      setHasLoadedOnce(true);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to load Enterprise Slack Integration state.'
      );
    } finally {
      setLoading(false);
    }
  }, [
    authToken,
    authHeaders,
    invalidateSession,
    deliveryPage,
    deliveryStatusFilter,
  ]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const openDeliveryDetail = useCallback(
    async (deliveryId: string) => {
      setSelectedDeliveryId(deliveryId);
      setDetailLoading(true);
      setDetailError(null);
      try {
        const res = await fetch(
          `/api/integrations/deliveries/${encodeURIComponent(deliveryId)}`,
          { headers: authHeaders ?? {} }
        );
        if (res.status === 401) {
          invalidateSession();
          return;
        }
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(
            data.error || `Failed to load delivery detail (HTTP ${res.status}).`
          );
        }
        setDeliveryDetail(data.delivery ?? null);
      } catch (err) {
        setDetailError(
          err instanceof Error ? err.message : 'Unable to load delivery details.'
        );
      } finally {
        setDetailLoading(false);
      }
    },
    [authHeaders, invalidateSession]
  );

  const openCreateModal = () => {
    setEditingIntegration(null);
    setFormName('');
    setFormChannelLabel('');
    setFormWebhookUrl('');
    setFormMinSeverity('low');
    setFormAppBaseUrl('');
    setFormEnabled(true);
    setFormSubscriptions([...DEFAULT_SUBSCRIPTIONS]);
    setFormError(null);
    setFormOpen(true);
  };

  const openEditModal = (item: SlackIntegrationDto) => {
    setEditingIntegration(item);
    setFormName(item.name);
    setFormChannelLabel(item.channelLabel ?? '');
    setFormWebhookUrl('');
    setFormMinSeverity(item.minSeverity);
    setFormAppBaseUrl(item.appBaseUrl ?? '');
    setFormEnabled(item.enabled);
    setFormSubscriptions([...item.subscriptions]);
    setFormError(null);
    setFormOpen(true);
  };

  const closeFormModal = () => {
    setFormOpen(false);
    setEditingIntegration(null);
    setFormWebhookUrl('');
    setFormError(null);
  };

  const toggleFormSubscription = (eventType: string) => {
    setFormSubscriptions((prev) =>
      prev.includes(eventType)
        ? prev.filter((e) => e !== eventType)
        : [...prev, eventType]
    );
  };

  const handleFormSubmit = async () => {
    setFormError(null);
    if (!formName.trim()) {
      setFormError('Integration name is required.');
      return;
    }
    if (!editingIntegration && !formWebhookUrl.trim()) {
      setFormError('Slack Incoming Webhook URL is required.');
      return;
    }

    setFormSubmitting(true);
    try {
      const payload: Record<string, unknown> = {
        name: formName.trim(),
        channelLabel: formChannelLabel.trim() || null,
        enabled: formEnabled,
        subscriptions: formSubscriptions,
        minSeverity: formMinSeverity,
        appBaseUrl: formAppBaseUrl.trim() || null,
      };
      if (formWebhookUrl.trim()) {
        payload.webhookUrl = formWebhookUrl.trim();
      }

      const url = editingIntegration
        ? `/api/integrations/slack/${encodeURIComponent(editingIntegration.id)}`
        : '/api/integrations/slack';
      const method = editingIntegration ? 'PUT' : 'POST';

      const res = await fetch(url, {
        method,
        headers: { ...(authHeaders ?? {}), 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (res.status === 401) {
        invalidateSession();
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          data.error || `Failed to save Slack integration (HTTP ${res.status}).`
        );
      }

      setFormWebhookUrl('');
      closeFormModal();
      setFeedback({
        tone: 'success',
        message: editingIntegration
          ? `Slack integration "${data.integration?.name ?? formName.trim()}" updated.`
          : `Slack integration "${data.integration?.name ?? formName.trim()}" created and encrypted via AES-256-GCM.`,
      });
      await loadAll();
    } catch (err) {
      setFormError(
        err instanceof Error ? err.message : 'Unable to save Slack integration.'
      );
    } finally {
      setFormSubmitting(false);
    }
  };

  const handleTestConnection = async (item: SlackIntegrationDto) => {
    setBusyId(item.id);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/integrations/slack/${encodeURIComponent(item.id)}/test`,
        {
          method: 'POST',
          headers: authHeaders ?? {},
        }
      );
      if (res.status === 401) {
        invalidateSession();
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          data.error || `Connectivity test failed (HTTP ${res.status}).`
        );
      }
      const testResult = data.testResult;
      setFeedback({
        tone: testResult?.success ? 'success' : 'danger',
        message: testResult?.success
          ? `${item.name}: ${testResult.message} (${testResult.latencyMs}ms)`
          : `${item.name}: ${testResult?.message || 'Slack webhook test failed.'}`,
      });
      await loadAll();
    } catch (err) {
      setFeedback({
        tone: 'danger',
        message:
          err instanceof Error ? err.message : 'Slack connectivity test failed.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleEnabled = async (item: SlackIntegrationDto) => {
    setBusyId(item.id);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/integrations/slack/${encodeURIComponent(item.id)}/enabled`,
        {
          method: 'PATCH',
          headers: { ...(authHeaders ?? {}), 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: !item.enabled }),
        }
      );
      if (res.status === 401) {
        invalidateSession();
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          data.error ||
            `Failed to toggle Slack integration (HTTP ${res.status}).`
        );
      }
      setFeedback({
        tone: 'success',
        message: `Slack integration "${item.name}" ${!item.enabled ? 'enabled' : 'disabled'}.`,
      });
      await loadAll();
    } catch (err) {
      setFeedback({
        tone: 'danger',
        message:
          err instanceof Error
            ? err.message
            : 'Unable to update integration state.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const openSubscriptionsModal = (item: SlackIntegrationDto) => {
    setSubsTarget(item);
    setSubsSelected([...item.subscriptions]);
    setSubsMinSeverity(item.minSeverity);
    setSubsError(null);
  };

  const handleSaveSubscriptions = async () => {
    if (!subsTarget) return;
    setSubsSaving(true);
    setSubsError(null);
    try {
      const res = await fetch(
        `/api/integrations/slack/${encodeURIComponent(subsTarget.id)}/subscriptions`,
        {
          method: 'PUT',
          headers: { ...(authHeaders ?? {}), 'Content-Type': 'application/json' },
          body: JSON.stringify({
            subscriptions: subsSelected,
            minSeverity: subsMinSeverity,
          }),
        }
      );
      if (res.status === 401) {
        invalidateSession();
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          data.error ||
            `Failed to update event subscriptions (HTTP ${res.status}).`
        );
      }
      setFeedback({
        tone: 'success',
        message: `Updated event subscriptions for "${subsTarget.name}" (${subsSelected.length} active).`,
      });
      setSubsTarget(null);
      await loadAll();
    } catch (err) {
      setSubsError(
        err instanceof Error
          ? err.message
          : 'Unable to save event subscriptions.'
      );
    } finally {
      setSubsSaving(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleteLoading(true);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/integrations/slack/${encodeURIComponent(deleteTarget.id)}`,
        {
          method: 'DELETE',
          headers: authHeaders ?? {},
        }
      );
      if (res.status === 401) {
        invalidateSession();
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          data.error || `Failed to delete integration (HTTP ${res.status}).`
        );
      }
      setFeedback({
        tone: 'success',
        message: `Slack integration "${deleteTarget.name}" and its encrypted webhook credential were permanently deleted.`,
      });
      setDeleteTarget(null);
      await loadAll();
    } catch (err) {
      setFeedback({
        tone: 'danger',
        message:
          err instanceof Error
            ? err.message
            : 'Unable to delete Slack integration.',
      });
      setDeleteTarget(null);
    } finally {
      setDeleteLoading(false);
    }
  };

  const handleDeliveryRetry = async (deliveryId: string) => {
    setBusyId(deliveryId);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/integrations/deliveries/${encodeURIComponent(deliveryId)}/retry`,
        { method: 'POST', headers: authHeaders ?? {} }
      );
      if (res.status === 401) {
        invalidateSession();
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `Retry failed (HTTP ${res.status}).`);
      }
      setFeedback({
        tone: 'success',
        message: `Slack delivery ${deliveryId} re-queued for dispatch.`,
      });
      await loadAll();
      if (selectedDeliveryId === deliveryId) {
        void openDeliveryDetail(deliveryId);
      }
    } catch (err) {
      setFeedback({
        tone: 'danger',
        message: err instanceof Error ? err.message : 'Retry failed.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleDeliveryCancel = async (deliveryId: string) => {
    setBusyId(deliveryId);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/integrations/deliveries/${encodeURIComponent(deliveryId)}/cancel`,
        {
          method: 'POST',
          headers: { ...(authHeaders ?? {}), 'Content-Type': 'application/json' },
          body: JSON.stringify({ reason: 'Cancelled from Slack Integration workspace.' }),
        }
      );
      if (res.status === 401) {
        invalidateSession();
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `Cancel failed (HTTP ${res.status}).`);
      }
      setFeedback({
        tone: 'success',
        message: `Slack delivery ${deliveryId} cancelled.`,
      });
      await loadAll();
      if (selectedDeliveryId === deliveryId) {
        void openDeliveryDetail(deliveryId);
      }
    } catch (err) {
      setFeedback({
        tone: 'danger',
        message: err instanceof Error ? err.message : 'Cancel failed.',
      });
    } finally {
      setBusyId(null);
    }
  };

  if (!authToken) {
    return (
      <div data-testid="slack-auth-gate">
        <PermissionDeniedState
          title="Operator Authentication Required"
          description="Sign in as an authorized SoVaEye operator to configure encrypted Slack Incoming Webhooks, manage event subscriptions, run connectivity tests, or inspect Slack delivery history."
          onAuthenticate={openAuthModal}
        />
      </div>
    );
  }

  if (!hasLoadedOnce && !error) {
    return <LoadingSkeleton rows={8} />;
  }

  if (error) {
    return <ErrorState message={error} onRetry={() => void loadAll()} />;
  }

  const enabledCount = integrations.filter((i) => i.enabled).length;
  const verifiedCount = integrations.filter(
    (i) => i.lastTestStatus === 'test_successful'
  ).length;
  const deliveryTotalPages = Math.max(
    1,
    Math.ceil(deliveriesTotal / DELIVERY_PAGE_SIZE)
  );

  return (
    <div className="space-y-6" data-testid="slack-integration-tab">
      {/* SecretVault Encryption Posture Banner */}
      {vault && !vault.valid ? (
        <div
          data-testid="slack-vault-warning"
          className="flex flex-wrap items-start gap-3 rounded-lg border border-amber-300 bg-amber-50/90 px-4 py-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/35 dark:text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="font-semibold">
              Server SecretVault Encryption Key Unavailable (Fail-Closed)
            </div>
            <p className="leading-relaxed">
              {vault.configurationError ||
                'Configure SOVAEYE_PROVIDER_SECRET_KEY (32-byte key) in the server environment to store encrypted Slack Incoming Webhook URLs. Plaintext storage is prohibited.'}
            </p>
          </div>
        </div>
      ) : vault?.valid ? (
        <div
          data-testid="slack-vault-ready"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-200 bg-emerald-50/70 px-4 py-2.5 text-xs text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/25 dark:text-emerald-200"
        >
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            <span>
              <strong className="font-semibold">AES-256-GCM SecretVault Active:</strong>{' '}
              Slack webhook URLs are encrypted at rest via{' '}
              <span className="font-mono">SOVAEYE_PROVIDER_SECRET_KEY</span> (fingerprint{' '}
              <span className="font-mono">{vault.keyFingerprint}</span>) and dispatched strictly over HTTPS to{' '}
              <span className="font-mono">hooks.slack.com</span>.
            </span>
          </div>
          <Badge tone="success">Incoming Webhooks Only</Badge>
        </div>
      ) : null}

      {/* Feedback Banner */}
      {feedback && (
        <div
          data-testid="slack-action-feedback"
          className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-2.5 text-xs ${
            feedback.tone === 'success'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
              : 'border-red-200 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200'
          }`}
        >
          <div className="flex items-center gap-2">
            {feedback.tone === 'success' ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <XCircle className="h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
            )}
            <span>{feedback.message}</span>
          </div>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-xs font-medium opacity-70 hover:opacity-100"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Live KPI Metrics */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Configured Webhooks"
          value={integrations.length}
          subtext="Encrypted in SQLite (AES-256-GCM)"
        />
        <StatMetric
          label="Enabled Channels"
          value={enabledCount}
          subtext="Receiving subscribed SoVaEye events"
        />
        <StatMetric
          label="Test Verified"
          value={verifiedCount}
          subtext='Acknowledged HTTP 200 "ok"'
        />
        <StatMetric
          label="Slack Deliveries"
          value={deliveriesTotal}
          subtext="Persisted in durable delivery queue"
        />
      </div>

      {/* Configured Slack Integrations Panel */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Slack Incoming Webhook Integrations"
            description="Route verified SoVaEye findings, assessment outcomes, infrastructure summaries, and dead-letter alerts to Slack channels using durable webhook delivery."
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  loading={loading}
                  icon={<RefreshCw className="h-3.5 w-3.5" />}
                  onClick={() => void loadAll()}
                >
                  Refresh
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  data-testid="slack-add-btn"
                  icon={<Plus className="h-3.5 w-3.5" />}
                  onClick={openCreateModal}
                >
                  Add Slack Webhook
                </Button>
              </div>
            }
          />
        </div>

        {integrations.length === 0 ? (
          <div className="p-6" data-testid="slack-empty-state">
            <EmptyState
              title="No Slack Incoming Webhooks Configured"
              description="Add a Slack Incoming Webhook URL (https://hooks.slack.com/services/...) to receive structured Block Kit security notifications without granting workspace OAuth or Bot Token scopes."
              action={
                <Button
                  variant="primary"
                  size="sm"
                  icon={<Plus className="h-3.5 w-3.5" />}
                  onClick={openCreateModal}
                >
                  Configure Slack Webhook
                </Button>
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {integrations.map((item) => {
              const isBusy = busyId === item.id;
              return (
                <div
                  key={item.id}
                  data-testid={`slack-integration-row-${item.id}`}
                  className="flex flex-col gap-4 px-5 py-4 lg:flex-row lg:items-start lg:justify-between"
                >
                  <div className="min-w-0 flex-1 space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {item.name}
                      </span>
                      {item.channelLabel && (
                        <Badge tone="neutral">{item.channelLabel}</Badge>
                      )}
                      <StatusIndicator
                        label={item.enabled ? 'Enabled' : 'Disabled'}
                        tone={item.enabled ? 'success' : 'neutral'}
                      />
                      <StatusIndicator
                        label={testStatusLabel(item.lastTestStatus)}
                        tone={testStatusTone(item.lastTestStatus)}
                      />
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-400">
                      <span className="inline-flex items-center gap-1.5 font-mono">
                        <KeyRound className="h-3.5 w-3.5 text-slate-400" />
                        <span data-testid={`slack-masked-url-${item.id}`}>
                          {item.webhookUrlMaskedHint}
                        </span>
                      </span>
                      <span>
                        Min finding severity:{' '}
                        <strong className="uppercase text-slate-800 dark:text-slate-200">
                          {item.minSeverity}
                        </strong>
                      </span>
                      {item.lastTestedAt && (
                        <span>
                          Last test: {formatDateTime(item.lastTestedAt)}
                          {item.lastTestHttpStatus !== null
                            ? ` (HTTP ${item.lastTestHttpStatus}`
                            : ''}
                          {item.lastTestLatencyMs !== null
                            ? `${item.lastTestHttpStatus !== null ? ', ' : ' ('}${item.lastTestLatencyMs}ms)`
                            : item.lastTestHttpStatus !== null
                              ? ')'
                              : ''}
                        </span>
                      )}
                      {item.lastDeliveryAt && (
                        <span>
                          Last delivered: {formatDateTime(item.lastDeliveryAt)}
                        </span>
                      )}
                    </div>

                    {item.lastTestError && (
                      <div className="rounded border border-red-200 bg-red-50/70 px-3 py-1.5 text-xs text-red-700 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300">
                        Last test error: {item.lastTestError}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                      <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                        Subscriptions ({item.subscriptions.length}):
                      </span>
                      {item.subscriptions.length === 0 ? (
                        <span className="text-[11px] italic text-slate-400">
                          None selected
                        </span>
                      ) : (
                        item.subscriptions.map((evt) => (
                          <Badge key={evt} tone="info">
                            {evt}
                          </Badge>
                        ))
                      )}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 lg:shrink-0">
                    <Button
                      variant="secondary"
                      size="sm"
                      data-testid={`slack-test-btn-${item.id}`}
                      loading={isBusy}
                      icon={<Send className="h-3.5 w-3.5" />}
                      onClick={() => void handleTestConnection(item)}
                    >
                      Test
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      data-testid={`slack-subs-btn-${item.id}`}
                      disabled={isBusy}
                      icon={<Bell className="h-3.5 w-3.5" />}
                      onClick={() => openSubscriptionsModal(item)}
                    >
                      Events
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      data-testid={`slack-toggle-btn-${item.id}`}
                      disabled={isBusy}
                      icon={<Power className="h-3.5 w-3.5" />}
                      onClick={() => void handleToggleEnabled(item)}
                    >
                      {item.enabled ? 'Disable' : 'Enable'}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      data-testid={`slack-edit-btn-${item.id}`}
                      disabled={isBusy}
                      icon={<Pencil className="h-3.5 w-3.5" />}
                      onClick={() => openEditModal(item)}
                    >
                      Edit
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      data-testid={`slack-delete-btn-${item.id}`}
                      disabled={isBusy}
                      icon={<Trash2 className="h-3.5 w-3.5" />}
                      onClick={() => setDeleteTarget(item)}
                    >
                      Delete
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Panel>

      {/* Recent Slack Delivery History (Stage 8O-A Shared Queue) */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Recent Slack Delivery History"
            description="Backed directly by the persistent SQLite webhook delivery engine (`providerType = slack_incoming_webhook`)."
            actions={
              <div className="w-44">
                <Select
                  id="slack-delivery-status-filter"
                  aria-label="Filter Slack deliveries by status"
                  value={deliveryStatusFilter}
                  onChange={(e) => {
                    setDeliveryStatusFilter(e.target.value);
                    setDeliveryPage(1);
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
              </div>
            }
          />
        </div>

        {deliveries.length === 0 ? (
          <div className="p-6" data-testid="slack-deliveries-empty">
            <EmptyState
              title="No Slack Deliveries Recorded Yet"
              description="When subscribed SoVaEye events occur (findings, assessments, infrastructure runs, or dead-letter alerts), outbound Slack deliveries and retry attempts appear here."
            />
          </div>
        ) : (
          <>
            <DataTableContainer>
              <table className="w-full min-w-[680px] text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Event</th>
                    <th className="px-4 py-3">Masked Destination</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Attempts / HTTP</th>
                    <th className="px-4 py-3">Created</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {deliveries.map((d) => (
                    <tr
                      key={d.id}
                      data-testid={`slack-delivery-row-${d.id}`}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-900/40"
                    >
                      <td className="px-4 py-3">
                        <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {d.eventType}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {d.id}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                        {d.destinationRef}
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator
                          label={deliveryStatusLabel(d.status)}
                          tone={deliveryStatusTone(d.status)}
                        />
                        {d.failureCategory && (
                          <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                            {d.failureCategory}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-700 dark:text-slate-300">
                        {d.attemptCount}/{d.maxAttempts}
                        {d.lastHttpStatus !== null
                          ? ` · HTTP ${d.lastHttpStatus}`
                          : ''}
                      </td>
                      <td className="px-4 py-3 text-slate-500 dark:text-slate-400">
                        {formatDateTime(d.createdAt)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            icon={<Eye className="h-3.5 w-3.5" />}
                            onClick={() => void openDeliveryDetail(d.id)}
                          >
                            Inspect
                          </Button>
                          {isRetryEligible(d.status) && (
                            <Button
                              variant="secondary"
                              size="sm"
                              loading={busyId === d.id}
                              icon={<RotateCcw className="h-3.5 w-3.5" />}
                              onClick={() => void handleDeliveryRetry(d.id)}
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
                              onClick={() => void handleDeliveryCancel(d.id)}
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

            {deliveryTotalPages > 1 && (
              <div className="border-t border-slate-200 px-5 py-3 dark:border-slate-800">
                <Pagination
                  page={deliveryPage}
                  totalPages={deliveryTotalPages}
                  totalItems={deliveriesTotal}
                  pageSize={DELIVERY_PAGE_SIZE}
                  onPageChange={setDeliveryPage}
                />
              </div>
            )}
          </>
        )}

        {semanticsNote && (
          <div className="border-t border-slate-200 bg-slate-50/70 px-5 py-3 text-[11px] text-slate-500 dark:border-slate-800 dark:bg-slate-900/40 dark:text-slate-400">
            <strong className="font-semibold text-slate-700 dark:text-slate-300">
              Delivery Semantics:
            </strong>{' '}
            {semanticsNote}
          </div>
        )}
      </Panel>

      {/* Add / Edit Slack Integration Modal */}
      <Modal
        open={formOpen}
        onClose={closeFormModal}
        title={
          editingIntegration
            ? `Edit Slack Integration — ${editingIntegration.name}`
            : 'Add Slack Incoming Webhook Integration'
        }
        description="Webhook URLs are strictly restricted to https://hooks.slack.com/services/... and encrypted via AES-256-GCM before SQLite persistence."
        maxWidth="max-w-xl"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={closeFormModal}
              disabled={formSubmitting}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              data-testid="slack-form-submit-btn"
              loading={formSubmitting}
              onClick={() => void handleFormSubmit()}
            >
              {editingIntegration ? 'Save Changes' : 'Create & Encrypt Webhook'}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {formError && (
            <div
              data-testid="slack-form-error"
              className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-900/60 dark:bg-red-950/35 dark:text-red-300"
            >
              {formError}
            </div>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            <Input
              id="slack-form-name"
              label="Integration Name"
              value={formName}
              onChange={(e) => setFormName(e.target.value)}
              placeholder="e.g. Security Operations Alerts"
            />
            <Input
              id="slack-form-channel"
              label="Channel Label (Display Only)"
              value={formChannelLabel}
              onChange={(e) => setFormChannelLabel(e.target.value)}
              placeholder="e.g. #secops-alerts"
            />
          </div>

          <Input
            id="slack-form-webhook-url"
            label={
              editingIntegration
                ? 'Replace Slack Incoming Webhook URL (Leave Blank to Keep Current)'
                : 'Slack Incoming Webhook URL (Secret)'
            }
            type="password"
            autoComplete="off"
            value={formWebhookUrl}
            onChange={(e) => setFormWebhookUrl(e.target.value)}
            placeholder={
              editingIntegration
                ? `Current: ${editingIntegration.webhookUrlMaskedHint}`
                : 'https://hooks.slack.example/services/REDACTED/REDACTED/REDACTED'
            }
            hint="Only https://hooks.slack.com/services/... endpoints are accepted. Never displayed again in plaintext after saving."
          />

          <div className="grid gap-4 sm:grid-cols-2">
            <Select
              id="slack-form-min-severity"
              label="Minimum Finding Severity"
              value={formMinSeverity}
              onChange={(e) => setFormMinSeverity(e.target.value)}
            >
              <option value="critical">Critical only</option>
              <option value="high">High &amp; above</option>
              <option value="medium">Medium &amp; above</option>
              <option value="low">Low &amp; above</option>
              <option value="info">All severities (including Info)</option>
            </Select>
            <Input
              id="slack-form-app-url"
              label="Optional SoVaEye App Base URL"
              value={formAppBaseUrl}
              onChange={(e) => setFormAppBaseUrl(e.target.value)}
              placeholder="https://sovaeye.internal.example.com"
              hint="Optional https:// link added to Slack alerts."
            />
          </div>

          <div>
            <div className="mb-2 text-xs font-medium text-slate-700 dark:text-slate-300">
              Verified SoVaEye Event Subscriptions
            </div>
            <div className="space-y-2 rounded-md border border-slate-200 p-3 dark:border-slate-800">
              {eventCatalog.map((ev) => {
                const checked = formSubscriptions.includes(ev.eventType);
                return (
                  <label
                    key={ev.eventType}
                    className="flex cursor-pointer items-start gap-2.5 text-xs"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleFormSubscription(ev.eventType)}
                      className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-800"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-medium text-slate-900 dark:text-slate-100">
                          {ev.label}
                        </span>
                        <span className="font-mono text-[10px] text-slate-500">
                          ({ev.eventType})
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">
                        {ev.description}
                      </p>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={formEnabled}
              onChange={(e) => setFormEnabled(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-800"
            />
            <span>Enable delivery immediately for subscribed events</span>
          </label>
        </div>
      </Modal>

      {/* Event Subscriptions Modal */}
      <Modal
        open={Boolean(subsTarget)}
        onClose={() => setSubsTarget(null)}
        title={
          subsTarget
            ? `Event Subscriptions — ${subsTarget.name}`
            : 'Event Subscriptions'
        }
        description="Select which verified SoVaEye runtime events enqueue outbound Slack Block Kit notifications."
        maxWidth="max-w-lg"
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setSubsTarget(null)}
              disabled={subsSaving}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              data-testid="slack-subs-save-btn"
              loading={subsSaving}
              onClick={() => void handleSaveSubscriptions()}
            >
              Save Subscriptions
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {subsError && (
            <div className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-900/60 dark:bg-red-950/35 dark:text-red-300">
              {subsError}
            </div>
          )}

          <Select
            id="slack-subs-min-severity"
            label="Minimum Finding Severity"
            value={subsMinSeverity}
            onChange={(e) => setSubsMinSeverity(e.target.value)}
          >
            <option value="critical">Critical only</option>
            <option value="high">High &amp; above</option>
            <option value="medium">Medium &amp; above</option>
            <option value="low">Low &amp; above</option>
            <option value="info">All severities (including Info)</option>
          </Select>

          <div className="space-y-2 rounded-md border border-slate-200 p-3 dark:border-slate-800">
            {eventCatalog.map((ev) => {
              const checked = subsSelected.includes(ev.eventType);
              return (
                <label
                  key={ev.eventType}
                  className="flex cursor-pointer items-start gap-2.5 text-xs"
                >
                  <input
                    type="checkbox"
                    data-testid={`slack-sub-checkbox-${ev.eventType}`}
                    checked={checked}
                    onChange={() =>
                      setSubsSelected((prev) =>
                        prev.includes(ev.eventType)
                          ? prev.filter((x) => x !== ev.eventType)
                          : [...prev, ev.eventType]
                      )
                    }
                    className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-800"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      {ev.label}{' '}
                      <span className="font-mono text-[10px] font-normal text-slate-500">
                        ({ev.eventType})
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      {ev.description}
                    </p>
                  </div>
                </label>
              );
            })}
          </div>
        </div>
      </Modal>

      {/* Delete Confirmation Dialog */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => void handleConfirmDelete()}
        title="Delete Slack Webhook Integration"
        description={
          deleteTarget
            ? `Permanently delete "${deleteTarget.name}" (${deleteTarget.webhookUrlMaskedHint}) and purge its encrypted AES-256-GCM webhook secret from SQLite? Pending queued deliveries for this integration will be cancelled.`
            : ''
        }
        confirmLabel="Delete Integration"
        destructive
        loading={deleteLoading}
      />

      {/* Delivery Detail Drawer */}
      <Drawer
        open={Boolean(selectedDeliveryId)}
        onClose={() => {
          setSelectedDeliveryId(null);
          setDeliveryDetail(null);
          setDetailError(null);
        }}
        title="Slack Delivery Inspection"
        subtitle={selectedDeliveryId ?? undefined}
      >
        {detailLoading ? (
          <LoadingSkeleton rows={6} />
        ) : detailError ? (
          <ErrorState message={detailError} />
        ) : deliveryDetail ? (
          <div className="space-y-5 text-xs">
            <div className="grid grid-cols-2 gap-3 rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div>
                <div className="text-[11px] text-slate-500">Status</div>
                <div className="mt-1">
                  <StatusIndicator
                    label={deliveryStatusLabel(deliveryDetail.status)}
                    tone={deliveryStatusTone(deliveryDetail.status)}
                  />
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">Event Type</div>
                <div className="mt-1 font-mono font-medium text-slate-900 dark:text-slate-100">
                  {deliveryDetail.eventType}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">
                  Masked Destination
                </div>
                <div className="mt-1 font-mono text-slate-700 dark:text-slate-300">
                  {deliveryDetail.destinationRef}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">
                  Attempts / Last HTTP
                </div>
                <div className="mt-1 font-mono text-slate-700 dark:text-slate-300">
                  {deliveryDetail.attemptCount}/{deliveryDetail.maxAttempts}
                  {deliveryDetail.lastHttpStatus !== null
                    ? ` · HTTP ${deliveryDetail.lastHttpStatus}`
                    : ''}
                </div>
              </div>
              {deliveryDetail.lastErrorMessage && (
                <div className="col-span-2 rounded border border-red-200 bg-red-50/70 p-2.5 text-red-700 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300">
                  {deliveryDetail.lastErrorMessage}
                </div>
              )}
            </div>

            <div>
              <h3 className="mb-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                Attempt History ({deliveryDetail.attempts.length})
              </h3>
              {deliveryDetail.attempts.length === 0 ? (
                <p className="text-slate-500">No attempts recorded yet.</p>
              ) : (
                <div className="space-y-2">
                  {deliveryDetail.attempts.map((a) => (
                    <div
                      key={a.id}
                      className="rounded-md border border-slate-200 p-3 dark:border-slate-800"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          Attempt #{a.attemptNumber}
                        </span>
                        <span className="font-mono text-[11px] text-slate-500">
                          {a.httpStatus !== null
                            ? `HTTP ${a.httpStatus} · `
                            : ''}
                          {a.durationMs}ms · {a.outcome}
                        </span>
                      </div>
                      {a.errorMessage && (
                        <p className="mt-1 text-red-600 dark:text-red-400">
                          {a.errorMessage}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <h3 className="mb-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                Sanitized Normalized Event Payload
              </h3>
              <pre className="max-h-72 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
                {JSON.stringify(deliveryDetail.payloadPreview, null, 2)}
              </pre>
            </div>
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
