import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Eye,
  Globe,
  History,
  KeyRound,
  Layers,
  Lock,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  Send,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import { useOperatorAuth } from '../../context/OperatorAuthContext';
import {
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
  SplunkCimCompatibilitySummaryDto,
  SplunkCimMappingProfileDto,
  SplunkConnectionTestResultDto,
  SplunkConnectionTestStatusDto,
  SplunkIntegrationDto,
  SplunkIntegrationsOverviewDto,
  SplunkNetworkPolicySummaryDto,
} from '../admin/adminTypes';

const DELIVERY_PAGE_SIZE = 10;

function splunkTestStatusTone(status: SplunkConnectionTestStatusDto): StatusTone {
  switch (status) {
    case 'test_successful':
      return 'success';
    case 'untested':
      return 'neutral';
    case 'rate_limited':
    case 'server_busy':
    case 'timeout':
      return 'warning';
    default:
      return 'danger';
  }
}

function splunkTestStatusLabel(status: SplunkConnectionTestStatusDto): string {
  switch (status) {
    case 'test_successful':
      return 'HEC Accepted (Code 0)';
    case 'untested':
      return 'Untested';
    case 'invalid_token':
      return 'Invalid Token';
    case 'token_disabled':
      return 'Token Disabled';
    case 'invalid_configuration':
      return 'Invalid Config';
    case 'invalid_endpoint':
      return 'Invalid Endpoint';
    case 'payload_too_large':
      return 'Payload Too Large';
    case 'rate_limited':
      return 'Rate Limited';
    case 'server_busy':
      return 'Splunk Busy';
    case 'server_error':
      return 'Splunk 5xx Error';
    case 'tls_error':
      return 'TLS Verification Failed';
    case 'timeout':
      return 'Timed Out';
    case 'redirect_rejected':
      return 'Redirect Rejected';
    case 'ssrf_blocked':
      return 'Policy Blocked';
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

function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

function cimProfileLabel(profile: SplunkCimMappingProfileDto): string {
  return profile === 'cim_5x_v1' ? 'CIM 5.x v1 (Alerts)' : 'Canonical Only';
}

export function SplunkIntegrationTab() {
  const { authToken, authHeaders, openAuthModal, invalidateSession } =
    useOperatorAuth();

  const [integrations, setIntegrations] = useState<SplunkIntegrationDto[]>([]);
  const [vault, setVault] = useState<SecretVaultStatusDto | null>(null);
  const [networkPolicy, setNetworkPolicy] =
    useState<SplunkNetworkPolicySummaryDto | null>(null);
  const [cimMetadata, setCimMetadata] =
    useState<SplunkCimCompatibilitySummaryDto | null>(null);
  const [semanticsNote, setSemanticsNote] = useState<string>('');

  // Selected integration for per-integration CIM profile management and isolated delivery history
  const [selectedIntegrationId, setSelectedIntegrationId] = useState<string>('');
  const [deliveries, setDeliveries] = useState<DeliveryRecordDto[]>([]);
  const [deliveriesTotal, setDeliveriesTotal] = useState<number>(0);
  const [deliveriesLoading, setDeliveriesLoading] = useState<boolean>(false);
  const [deliveriesError, setDeliveriesError] = useState<string | null>(null);
  const [deliveryStatusFilter, setDeliveryStatusFilter] = useState<string>('');
  const [deliveryFromDate, setDeliveryFromDate] = useState<string>('');
  const [deliveryToDate, setDeliveryToDate] = useState<string>('');
  const [deliveryPage, setDeliveryPage] = useState<number>(1);

  const [loading, setLoading] = useState<boolean>(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    tone: 'success' | 'danger';
    message: string;
  } | null>(null);
  const [lastTestPanel, setLastTestPanel] = useState<{
    integrationName: string;
    result: SplunkConnectionTestResultDto;
  } | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Create / Edit & Token Rotation modal state (token kept strictly in component state; never persisted to browser storage)
  const [formOpen, setFormOpen] = useState<boolean>(false);
  const [editingIntegration, setEditingIntegration] =
    useState<SplunkIntegrationDto | null>(null);
  const [formName, setFormName] = useState<string>('');
  const [formDescription, setFormDescription] = useState<string>('');
  const [formEndpointUrl, setFormEndpointUrl] = useState<string>('');
  const [formHecToken, setFormHecToken] = useState<string>('');
  const [formTargetIndex, setFormTargetIndex] = useState<string>('');
  const [formDefaultSource, setFormDefaultSource] = useState<string>('sovaeye');
  const [formHostOverride, setFormHostOverride] = useState<string>('');
  const [formEnabled, setFormEnabled] = useState<boolean>(true);
  const [formError, setFormError] = useState<string | null>(null);
  const [formSubmitting, setFormSubmitting] = useState<boolean>(false);

  // Explicit confirmation dialog for delete
  const [deleteTarget, setDeleteTarget] = useState<SplunkIntegrationDto | null>(
    null
  );
  const [deleteLoading, setDeleteLoading] = useState<boolean>(false);

  // Per-integration CIM mapping profile state (strictly scoped to selectedIntegration)
  const [draftCimProfile, setDraftCimProfile] =
    useState<SplunkCimMappingProfileDto>('canonical_only');
  const [cimConfirmOpen, setCimConfirmOpen] = useState<boolean>(false);
  const [cimSubmitting, setCimSubmitting] = useState<boolean>(false);
  const [cimFeedback, setCimFeedback] = useState<{
    tone: 'success' | 'danger';
    message: string;
  } | null>(null);

  // Read-only delivery inspection drawer
  const [selectedDeliveryId, setSelectedDeliveryId] = useState<string | null>(
    null
  );
  const [deliveryDetail, setDeliveryDetail] =
    useState<DeliveryRecordDetailDto | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    if (!authToken) {
      setLoading(false);
      setHasLoadedOnce(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/integrations/splunk', {
        headers: authHeaders ?? {},
      });
      if (res.status === 401) {
        invalidateSession();
        return;
      }
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(
          body.error ||
            `Failed to load Splunk HEC integrations (HTTP ${res.status}).`
        );
      }
      const overview = (await res.json()) as SplunkIntegrationsOverviewDto;
      const list = Array.isArray(overview.integrations)
        ? overview.integrations
        : [];
      setIntegrations(list);
      setVault(overview.vault ?? null);
      setNetworkPolicy(overview.networkPolicy ?? null);
      setCimMetadata(overview.cimMetadata ?? null);
      setSemanticsNote(overview.deliverySemanticsNote ?? '');
      setSelectedIntegrationId((prev) => {
        if (prev && list.some((i) => i.id === prev)) return prev;
        return list[0]?.id ?? '';
      });
      setHasLoadedOnce(true);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to load Enterprise Splunk HEC Integration state.'
      );
    } finally {
      setLoading(false);
    }
  }, [authToken, authHeaders, invalidateSession]);

  const loadDeliveries = useCallback(async () => {
    if (!authToken || !selectedIntegrationId) {
      setDeliveries([]);
      setDeliveriesTotal(0);
      setDeliveriesError(null);
      return;
    }
    setDeliveriesLoading(true);
    setDeliveriesError(null);
    try {
      const params = new URLSearchParams();
      params.set('limit', String(DELIVERY_PAGE_SIZE));
      params.set('offset', String((deliveryPage - 1) * DELIVERY_PAGE_SIZE));
      if (deliveryStatusFilter) {
        params.set('status', deliveryStatusFilter);
      }
      if (deliveryFromDate) {
        params.set(
          'from',
          new Date(`${deliveryFromDate}T00:00:00.000Z`).toISOString()
        );
      }
      if (deliveryToDate) {
        params.set(
          'to',
          new Date(`${deliveryToDate}T23:59:59.999Z`).toISOString()
        );
      }

      const res = await fetch(
        `/api/integrations/splunk/${encodeURIComponent(selectedIntegrationId)}/deliveries?${params.toString()}`,
        { headers: authHeaders ?? {} }
      );
      if (res.status === 401) {
        invalidateSession();
        return;
      }
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          body.error ||
            `Failed to load Splunk delivery history (HTTP ${res.status}).`
        );
      }
      setDeliveries(Array.isArray(body.deliveries) ? body.deliveries : []);
      setDeliveriesTotal(typeof body.total === 'number' ? body.total : 0);
    } catch (err) {
      setDeliveriesError(
        err instanceof Error
          ? err.message
          : 'Unable to load Splunk delivery history.'
      );
    } finally {
      setDeliveriesLoading(false);
    }
  }, [
    authToken,
    authHeaders,
    invalidateSession,
    selectedIntegrationId,
    deliveryPage,
    deliveryStatusFilter,
    deliveryFromDate,
    deliveryToDate,
  ]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  useEffect(() => {
    void loadDeliveries();
  }, [loadDeliveries]);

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
    setFormDescription('');
    setFormEndpointUrl('');
    setFormHecToken('');
    setFormTargetIndex('');
    setFormDefaultSource('sovaeye');
    setFormHostOverride('');
    setFormEnabled(true);
    setFormError(null);
    setFormOpen(true);
  };

  const openEditModal = (item: SplunkIntegrationDto) => {
    setEditingIntegration(item);
    setFormName(item.name);
    setFormDescription(item.description ?? '');
    setFormEndpointUrl(item.hecEndpointUrl);
    // Token is NEVER prefilled; operator enters a value ONLY when rotating credentials.
    setFormHecToken('');
    setFormTargetIndex(item.targetIndex ?? '');
    setFormDefaultSource(item.defaultSource || 'sovaeye');
    setFormHostOverride(item.hostOverride ?? '');
    setFormEnabled(item.enabled);
    setFormError(null);
    setFormOpen(true);
  };

  const closeFormModal = () => {
    setFormOpen(false);
    setEditingIntegration(null);
    setFormHecToken('');
    setFormError(null);
  };

  const handleFormSubmit = async () => {
    setFormError(null);
    if (!formName.trim()) {
      setFormError('Integration name is required.');
      return;
    }
    if (!formEndpointUrl.trim()) {
      setFormError('Splunk HEC HTTPS endpoint URL is required.');
      return;
    }
    if (!editingIntegration && !formHecToken.trim()) {
      setFormError('Splunk HEC token is required when creating an integration.');
      return;
    }

    setFormSubmitting(true);
    try {
      const payload: Record<string, unknown> = {
        name: formName.trim(),
        description: formDescription.trim() || null,
        hecEndpointUrl: formEndpointUrl.trim(),
        targetIndex: formTargetIndex.trim() || null,
        defaultSource: formDefaultSource.trim() || 'sovaeye',
        hostOverride: formHostOverride.trim() || null,
        enabled: formEnabled,
        indexerAckEnabled: false,
      };
      if (formHecToken.trim()) {
        payload.hecToken = formHecToken.trim();
      }

      const url = editingIntegration
        ? `/api/integrations/splunk/${encodeURIComponent(editingIntegration.id)}`
        : '/api/integrations/splunk';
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
          data.error ||
            `Failed to save Splunk integration (HTTP ${res.status}).`
        );
      }

      const savedIntegration = data.integration as SplunkIntegrationDto | undefined;
      const savedName = savedIntegration?.name ?? formName.trim();
      const rotated = Boolean(editingIntegration && formHecToken.trim());
      if (savedIntegration) {
        setIntegrations((prev) => {
          const exists = prev.some((item) => item.id === savedIntegration.id);
          return exists
            ? prev.map((item) =>
                item.id === savedIntegration.id ? savedIntegration : item
              )
            : [savedIntegration, ...prev];
        });
        setSelectedIntegrationId(savedIntegration.id);
      }
      setFormHecToken('');
      closeFormModal();
      setFeedback({
        tone: 'success',
        message: editingIntegration
          ? rotated
            ? `Splunk integration "${savedName}" updated and HEC token rotated via AES-256-GCM. Run Test Connection to verify the new credential.`
            : `Splunk integration "${savedName}" updated.`
          : `Splunk integration "${savedName}" created and HEC token encrypted via AES-256-GCM (untested).`,
      });
      await loadOverview();
    } catch (err) {
      setFormError(
        err instanceof Error
          ? err.message
          : 'Unable to save Splunk HEC integration.'
      );
    } finally {
      setFormSubmitting(false);
    }
  };

  const handleTestConnection = async (item: SplunkIntegrationDto) => {
    setBusyId(item.id);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/integrations/splunk/${encodeURIComponent(item.id)}/test`,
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
          data.error ||
            `Splunk HEC connectivity test failed (HTTP ${res.status}).`
        );
      }
      const testResult = data.testResult as SplunkConnectionTestResultDto;
      setLastTestPanel({
        integrationName: item.name,
        result: testResult,
      });
      if (data.integration) {
        const updated = data.integration as SplunkIntegrationDto;
        setIntegrations((prev) =>
          prev.map((row) => (row.id === updated.id ? updated : row))
        );
      }
      await loadOverview();
    } catch (err) {
      setFeedback({
        tone: 'danger',
        message:
          err instanceof Error
            ? err.message
            : 'Splunk HEC connectivity test failed.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleEnabled = async (item: SplunkIntegrationDto) => {
    setBusyId(item.id);
    setFeedback(null);
    try {
      const actionPath = item.enabled ? 'disable' : 'enable';
      const res = await fetch(
        `/api/integrations/splunk/${encodeURIComponent(item.id)}/${actionPath}`,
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
          data.error ||
            `Failed to ${actionPath} Splunk integration (HTTP ${res.status}).`
        );
      }
      setFeedback({
        tone: 'success',
        message: `Splunk integration "${item.name}" ${item.enabled ? 'disabled' : 'enabled'}.`,
      });
      await loadOverview();
    } catch (err) {
      setFeedback({
        tone: 'danger',
        message:
          err instanceof Error
            ? err.message
            : 'Unable to update Splunk integration state.',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleteLoading(true);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/integrations/splunk/${encodeURIComponent(deleteTarget.id)}`,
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
          data.error ||
            `Failed to delete Splunk integration (HTTP ${res.status}).`
        );
      }
      const deletedName = deleteTarget.name;
      if (lastTestPanel?.result.integrationId === deleteTarget.id) {
        setLastTestPanel(null);
      }
      setFeedback({
        tone: 'success',
        message: `Splunk integration "${deletedName}" and its encrypted HEC token were permanently deleted.`,
      });
      setDeleteTarget(null);
      await loadOverview();
    } catch (err) {
      setFeedback({
        tone: 'danger',
        message:
          err instanceof Error
            ? err.message
            : 'Unable to delete Splunk integration.',
      });
      setDeleteTarget(null);
    } finally {
      setDeleteLoading(false);
    }
  };

  // Clear CIM feedback and modal state only when the operator switches target integration.
  useEffect(() => {
    setCimConfirmOpen(false);
    setCimFeedback(null);
  }, [selectedIntegrationId]);

  // Keep per-integration draft CIM selector synchronized with authoritative server state.
  const activePersistedCimProfile = integrations.find(
    (i) => i.id === selectedIntegrationId
  )?.cimMappingProfile;

  useEffect(() => {
    setDraftCimProfile(activePersistedCimProfile ?? 'canonical_only');
  }, [selectedIntegrationId, activePersistedCimProfile]);

  const handleConfirmCimProfileUpdate = async () => {
    const target = integrations.find((i) => i.id === selectedIntegrationId);
    if (!target || cimSubmitting) return;

    setCimSubmitting(true);
    setCimFeedback(null);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/integrations/splunk/${encodeURIComponent(target.id)}/cim-profile`,
        {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json',
            ...(authHeaders ?? {}),
          },
          body: JSON.stringify({ profile: draftCimProfile }),
        }
      );
      if (res.status === 401) {
        setCimConfirmOpen(false);
        invalidateSession();
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          data.error ||
            `Failed to update CIM mapping profile (HTTP ${res.status}).`
        );
      }
      const updatedProfile: SplunkCimMappingProfileDto =
        data.profile === 'cim_5x_v1' ? 'cim_5x_v1' : 'canonical_only';
      const msg =
        updatedProfile === 'cim_5x_v1'
          ? `CIM mapping profile for "${target.name}" switched to CIM 5.x v1 (Alerts). New Finding events will include verified CIM Alerts fields; already-queued deliveries keep their enqueue-time profile.`
          : `CIM mapping profile for "${target.name}" switched to Canonical Only. New events will be delivered without CIM enrichment.`;
      setCimConfirmOpen(false);
      await loadOverview();
      setCimFeedback({ tone: 'success', message: msg });
      setFeedback({ tone: 'success', message: msg });
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : 'Unable to update Splunk CIM mapping profile.';
      setCimConfirmOpen(false);
      setCimFeedback({ tone: 'danger', message });
      setFeedback({ tone: 'danger', message });
    } finally {
      setCimSubmitting(false);
    }
  };

  if (!authToken) {
    return (
      <div data-testid="splunk-auth-gate">
        <PermissionDeniedState
          title="Operator Authentication Required"
          description="Sign in as an authorized SoVaEye operator to configure encrypted Splunk HEC integrations, rotate HEC tokens, run controlled HEC connectivity tests, or inspect Splunk delivery history."
          onAuthenticate={openAuthModal}
        />
      </div>
    );
  }

  if (!hasLoadedOnce && !error) {
    return <LoadingSkeleton rows={8} />;
  }

  if (error) {
    return <ErrorState message={error} onRetry={() => void loadOverview()} />;
  }

  const enabledCount = integrations.filter((i) => i.enabled).length;
  const verifiedCount = integrations.filter(
    (i) => i.lastTestStatus === 'test_successful'
  ).length;
  const failedCount = integrations.filter(
    (i) =>
      i.lastTestStatus !== 'untested' && i.lastTestStatus !== 'test_successful'
  ).length;
  const deliveryTotalPages = Math.max(
    1,
    Math.ceil(deliveriesTotal / DELIVERY_PAGE_SIZE)
  );
  const selectedIntegration =
    integrations.find((i) => i.id === selectedIntegrationId) ?? null;

  const noAllowlistConfigured =
    networkPolicy !== null &&
    networkPolicy.allowedPublicHosts.length === 0 &&
    networkPolicy.allowedInternalHosts.length === 0;

  return (
    <div className="space-y-6" data-testid="splunk-integration-tab">
      {/* Server SecretVault Posture */}
      {vault && !vault.valid ? (
        <div
          data-testid="splunk-vault-warning"
          className="flex flex-wrap items-start gap-3 rounded-lg border border-amber-300 bg-amber-50/90 px-4 py-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/35 dark:text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="font-semibold">
              Server SecretVault Encryption Key Unavailable (Fail-Closed)
            </div>
            <p className="leading-relaxed">
              {vault.configurationError ||
                'Configure SOVAEYE_PROVIDER_SECRET_KEY (32-byte key) in the server environment to store encrypted Splunk HEC tokens. Plaintext credential storage is prohibited.'}
            </p>
          </div>
        </div>
      ) : vault?.valid ? (
        <div
          data-testid="splunk-vault-ready"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50/80 px-4 py-2.5 text-xs text-slate-700 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-300"
        >
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            <span>
              <strong className="font-semibold text-slate-900 dark:text-slate-100">
                AES-256-GCM SecretVault Active:
              </strong>{' '}
              HEC tokens are encrypted at rest via{' '}
              <span className="font-mono">SOVAEYE_PROVIDER_SECRET_KEY</span>{' '}
              (fingerprint{' '}
              <span className="font-mono tabular-nums">
                {vault.keyFingerprint}
              </span>
              ), bound with per-integration AAD, and transmitted exclusively via{' '}
              <span className="font-mono">Authorization: Splunk</span> over
              strict TLS.
            </span>
          </div>
          <span className="font-mono text-[11px] font-medium text-slate-500 dark:text-slate-400">
            useACK=0 Only
          </span>
        </div>
      ) : null}

      {/* Server-Managed Outbound Network Policy (Read-Only — Never Editable in UI) */}
      {networkPolicy && (
        <Panel>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                <Lock className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                <span>
                  Server-Managed Splunk Outbound Network Policy (Read-Only)
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Splunk destinations are classified strictly by server environment
                policy into{' '}
                <strong className="font-medium text-slate-700 dark:text-slate-200">
                  Public HTTPS
                </strong>{' '}
                (public routable IPs only) or{' '}
                <strong className="font-medium text-slate-700 dark:text-slate-200">
                  Approved Internal HTTPS
                </strong>{' '}
                (hostname + RFC1918 IPv4 CIDR allowlisted). Loopback, link-local,
                cloud metadata, raw IP literals, HTTP redirects, and untrusted
                TLS certificates are always blocked. Private allowlists cannot be
                modified from the browser.
              </p>
            </div>
            {noAllowlistConfigured && (
              <StatusIndicator label="Fail-Closed (No Hosts)" tone="warning" />
            )}
          </div>

          <div className="mt-3 grid gap-3 border-t border-slate-200 pt-3 text-xs sm:grid-cols-3 dark:border-slate-800">
            <div>
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Public HTTPS Hosts (
                <span className="font-mono">SOVAEYE_SPLUNK_ALLOWED_HOSTS</span>)
              </div>
              <div
                data-testid="splunk-policy-public-hosts"
                className="mt-1 font-mono text-[11px] text-slate-800 dark:text-slate-200"
              >
                {networkPolicy.allowedPublicHosts.length > 0
                  ? networkPolicy.allowedPublicHosts.join(', ')
                  : 'None configured'}
              </div>
            </div>
            <div>
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Approved Internal Hosts (
                <span className="font-mono">
                  SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS
                </span>
                )
              </div>
              <div
                data-testid="splunk-policy-internal-hosts"
                className="mt-1 font-mono text-[11px] text-slate-800 dark:text-slate-200"
              >
                {networkPolicy.allowedInternalHosts.length > 0
                  ? networkPolicy.allowedInternalHosts.join(', ')
                  : 'None configured'}
              </div>
            </div>
            <div>
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Approved RFC1918 CIDRs (
                <span className="font-mono">
                  SOVAEYE_SPLUNK_ALLOWED_PRIVATE_CIDRS
                </span>
                )
              </div>
              <div
                data-testid="splunk-policy-private-cidrs"
                className="mt-1 font-mono text-[11px] text-slate-800 dark:text-slate-200"
              >
                {networkPolicy.allowedPrivateIpv4Cidrs.length > 0
                  ? networkPolicy.allowedPrivateIpv4Cidrs.join(', ')
                  : 'Disabled (Public HTTPS only)'}
              </div>
            </div>
          </div>
        </Panel>
      )}

      {/* Action Feedback Banner */}
      {feedback && (
        <div
          data-testid="splunk-action-feedback"
          role="status"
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

      {/* Detailed Controlled HEC Connection Test Result Panel */}
      {lastTestPanel && (
        <div
          data-testid="splunk-test-result-panel"
          className={`rounded-lg border px-4 py-3 text-xs ${
            lastTestPanel.result.success
              ? 'border-emerald-200 bg-emerald-50/70 text-emerald-950 dark:border-emerald-900/60 dark:bg-emerald-950/25 dark:text-emerald-100'
              : 'border-red-200 bg-red-50/70 text-red-950 dark:border-red-900/60 dark:bg-red-950/25 dark:text-red-100'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold">
              {lastTestPanel.result.success ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <XCircle className="h-4 w-4 text-red-600 dark:text-red-400" />
              )}
              <span>
                Connection Test Result — {lastTestPanel.integrationName}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setLastTestPanel(null)}
              className="text-xs font-medium opacity-70 hover:opacity-100"
            >
              Close
            </button>
          </div>

          <p className="mt-1.5 leading-relaxed">
            {lastTestPanel.result.message}
          </p>

          <div className="mt-2.5 grid gap-2 border-t border-current/15 pt-2.5 font-mono text-[11px] tabular-nums sm:grid-cols-5">
            <div>
              <span className="opacity-70">Status: </span>
              {splunkTestStatusLabel(lastTestPanel.result.status)}
            </div>
            <div>
              <span className="opacity-70">HTTP: </span>
              {lastTestPanel.result.httpStatus ?? '—'}
            </div>
            <div>
              <span className="opacity-70">HEC Code: </span>
              {lastTestPanel.result.hecCode ?? '—'}
            </div>
            <div>
              <span className="opacity-70">Latency: </span>
              {lastTestPanel.result.latencyMs}ms
            </div>
            <div>
              <span className="opacity-70">Scope: </span>
              {lastTestPanel.result.destinationScope ?? 'rejected'}
            </div>
          </div>

          <p className="mt-2 text-[11px] opacity-80">
            <strong>Delivery Semantics (useACK=0):</strong>{' '}
            {lastTestPanel.result.acknowledgmentNote}
          </p>
        </div>
      )}

      {/* Honest Live KPI Strip (Never Green Merely for Enabled) */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Configured Splunk HEC"
          value={integrations.length}
          subtext="Encrypted in SQLite (AES-256-GCM)"
        />
        <StatMetric
          label="Enabled Integrations"
          value={enabledCount}
          subtext="Admin-enabled (does not imply tested)"
          tone="accent"
        />
        <StatMetric
          label="HEC Test Verified"
          value={verifiedCount}
          subtext="Passed HTTP 200 + HEC code 0"
          tone={verifiedCount > 0 ? 'success' : 'neutral'}
        />
        <StatMetric
          label="Failed Connection Tests"
          value={failedCount}
          subtext="Inspect endpoint, TLS, or token status"
          tone={failedCount > 0 ? 'danger' : 'neutral'}
        />
      </div>

      {/* Configured Splunk HEC Integrations List */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Splunk HTTP Event Collector (HEC) Integrations"
            description="Manage encrypted Splunk Enterprise / ES HEC destinations (useACK=0). Operational event fan-out forwards subscribed events via the persistent Webhook Delivery Engine."
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="splunk-refresh-btn"
                  loading={loading}
                  icon={<RefreshCw className="h-3.5 w-3.5" />}
                  onClick={() => {
                    void loadOverview();
                    void loadDeliveries();
                  }}
                >
                  Refresh
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  data-testid="splunk-add-btn"
                  icon={<Plus className="h-3.5 w-3.5" />}
                  onClick={openCreateModal}
                >
                  Add Splunk HEC
                </Button>
              </div>
            }
          />
        </div>

        {integrations.length === 0 ? (
          <div className="p-6" data-testid="splunk-empty-state">
            <EmptyState
              title="No Splunk HEC Integrations Configured"
              description="Configure a Splunk HTTP Event Collector HTTPS endpoint (/services/collector/event) and encrypted HEC token to prepare SIEM delivery and run controlled connectivity verification."
              action={
                <Button
                  variant="primary"
                  size="sm"
                  icon={<Plus className="h-3.5 w-3.5" />}
                  onClick={openCreateModal}
                >
                  Configure Splunk HEC
                </Button>
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {integrations.map((item) => {
              const isBusy = busyId === item.id;
              const isSelected = selectedIntegrationId === item.id;
              return (
                <div
                  key={item.id}
                  data-testid={`splunk-integration-row-${item.id}`}
                  className={`flex flex-col gap-4 px-5 py-4 transition-colors lg:flex-row lg:items-start lg:justify-between ${
                    isSelected
                      ? 'bg-slate-50/70 dark:bg-slate-900/35'
                      : 'bg-transparent'
                  }`}
                >
                  <div className="min-w-0 flex-1 space-y-2">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                      <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {item.name}
                      </span>
                      {/* Lifecycle state uses info/neutral — NEVER green solely for being enabled */}
                      <StatusIndicator
                        label={item.enabled ? 'Enabled' : 'Disabled'}
                        tone={item.enabled ? 'info' : 'neutral'}
                      />
                      <StatusIndicator
                        label={splunkTestStatusLabel(item.lastTestStatus)}
                        tone={splunkTestStatusTone(item.lastTestStatus)}
                      />
                      <StatusIndicator
                        label={`CIM: ${cimProfileLabel(item.cimMappingProfile ?? 'canonical_only')}`}
                        tone={
                          item.cimMappingProfile === 'cim_5x_v1'
                            ? 'info'
                            : 'neutral'
                        }
                      />
                      <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        <Globe className="h-3 w-3 shrink-0" />
                        {item.destinationScope === 'approved_internal_https'
                          ? 'Approved Internal HTTPS'
                          : 'Public HTTPS'}
                      </span>
                    </div>

                    {item.description && (
                      <p className="text-xs text-slate-600 dark:text-slate-400">
                        {item.description}
                      </p>
                    )}

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-400">
                      <span
                        data-testid={`splunk-endpoint-${item.id}`}
                        className="break-all font-mono text-[11px] text-slate-800 dark:text-slate-200"
                      >
                        {item.hecEndpointUrl}
                      </span>
                      <span className="inline-flex items-center gap-1.5 font-mono text-[11px]">
                        <KeyRound className="h-3.5 w-3.5 text-slate-400" />
                        <span data-testid={`splunk-masked-token-${item.id}`}>
                          Token {item.hecTokenMaskedHint}
                        </span>
                      </span>
                      <span className="inline-flex items-center gap-1 font-mono text-[11px]">
                        <Database className="h-3 w-3 text-slate-400" />
                        index: {item.targetIndex || '(HEC default)'}
                      </span>
                      <span className="font-mono text-[11px]">
                        source: {item.defaultSource}
                      </span>
                      {item.hostOverride && (
                        <span className="font-mono text-[11px]">
                          host: {item.hostOverride}
                        </span>
                      )}
                      <span className="font-mono text-[11px]">useACK=0</span>
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                      <span>
                        Last test:{' '}
                        {item.lastTestedAt
                          ? `${formatDateTime(item.lastTestedAt)}${
                              item.lastTestHttpStatus !== null
                                ? ` · HTTP ${item.lastTestHttpStatus}`
                                : ''
                            }${
                              item.lastTestHecCode !== null
                                ? ` · HEC ${item.lastTestHecCode}`
                                : ''
                            }${
                              item.lastTestLatencyMs !== null
                                ? ` · ${item.lastTestLatencyMs}ms`
                                : ''
                            }`
                          : 'Never tested'}
                      </span>
                      {item.lastDeliveryAt && (
                        <span>
                          Last delivered: {formatDateTime(item.lastDeliveryAt)}
                        </span>
                      )}
                    </div>

                    {item.lastTestError && (
                      <div
                        data-testid={`splunk-last-error-${item.id}`}
                        className="rounded border border-red-200 bg-red-50/70 px-3 py-1.5 text-xs text-red-700 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300"
                      >
                        Last test diagnostic: {item.lastTestError}
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2 lg:shrink-0">
                    <Button
                      variant="secondary"
                      size="sm"
                      data-testid={`splunk-test-btn-${item.id}`}
                      loading={isBusy}
                      icon={<Send className="h-3.5 w-3.5" />}
                      onClick={() => void handleTestConnection(item)}
                    >
                      Test Connection
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      data-testid={`splunk-toggle-btn-${item.id}`}
                      disabled={isBusy}
                      icon={<Power className="h-3.5 w-3.5" />}
                      onClick={() => void handleToggleEnabled(item)}
                    >
                      {item.enabled ? 'Disable' : 'Enable'}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      data-testid={`splunk-edit-btn-${item.id}`}
                      disabled={isBusy}
                      icon={<Pencil className="h-3.5 w-3.5" />}
                      onClick={() => openEditModal(item)}
                    >
                      Edit
                    </Button>
                    <Button
                      variant={isSelected ? 'primary' : 'secondary'}
                      size="sm"
                      data-testid={`splunk-history-btn-${item.id}`}
                      disabled={isBusy}
                      icon={<History className="h-3.5 w-3.5" />}
                      onClick={() => {
                        setSelectedIntegrationId(item.id);
                        setDeliveryPage(1);
                      }}
                    >
                      Deliveries
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      data-testid={`splunk-delete-btn-${item.id}`}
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

      {/* Per-Integration CIM Mapping Profile & Compatibility Panel (No Global Selector) */}
      <Panel padded={false} data-testid="splunk-cim-profile-panel">
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Per-Integration CIM Mapping Profile"
            description={
              selectedIntegration
                ? `Independently configure Splunk CIM event mapping for "${selectedIntegration.name}" (splunk-hec://${selectedIntegration.id}). Changes apply only to this integration.`
                : 'Select a configured Splunk HEC integration to manage its independent CIM mapping profile and review compatibility status.'
            }
          />

          {integrations.length > 0 && (
            <div className="mt-4 max-w-md">
              <Select
                id="splunk-cim-integration-select"
                label="Target Splunk Integration"
                value={selectedIntegrationId}
                onChange={(e) => {
                  setSelectedIntegrationId(e.target.value);
                  setDeliveryPage(1);
                }}
              >
                {integrations.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name} — {cimProfileLabel(item.cimMappingProfile ?? 'canonical_only')}
                  </option>
                ))}
              </Select>
            </div>
          )}
        </div>

        {!selectedIntegration ? (
          <div className="p-6" data-testid="splunk-cim-empty">
            <EmptyState
              title="No Splunk Integration Selected"
              description="Add a Splunk HEC integration above to configure its independent CIM mapping profile."
            />
          </div>
        ) : (
          <div className="space-y-5 p-5">
            {cimFeedback && (
              <div
                data-testid="splunk-cim-feedback"
                role="status"
                className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-2.5 text-xs ${
                  cimFeedback.tone === 'success'
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
                    : 'border-red-200 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200'
                }`}
              >
                <div className="flex items-center gap-2">
                  {cimFeedback.tone === 'success' ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <XCircle className="h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
                  )}
                  <span>{cimFeedback.message}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setCimFeedback(null)}
                  className="text-xs font-medium opacity-70 hover:opacity-100"
                >
                  Dismiss
                </button>
              </div>
            )}

            {/* Honest Status & Compatibility Visibility Strip */}
            <div
              data-testid="splunk-cim-compatibility-grid"
              className="grid gap-3 rounded-lg border border-slate-200 bg-slate-50/70 p-4 text-xs sm:grid-cols-2 lg:grid-cols-5 dark:border-slate-800 dark:bg-slate-900/40"
            >
              <div>
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Integration Status
                </div>
                <div className="mt-1.5">
                  <StatusIndicator
                    label={selectedIntegration.enabled ? 'Configured (Enabled)' : 'Configured (Disabled)'}
                    tone={selectedIntegration.enabled ? 'info' : 'neutral'}
                  />
                </div>
              </div>
              <div>
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  CIM Mapping Profile
                </div>
                <div
                  data-testid="splunk-cim-active-profile"
                  className="mt-1.5"
                >
                  <StatusIndicator
                    label={
                      selectedIntegration.cimMappingProfile === 'cim_5x_v1'
                        ? 'Enabled (cim_5x_v1)'
                        : 'Disabled (canonical_only)'
                    }
                    tone={
                      selectedIntegration.cimMappingProfile === 'cim_5x_v1'
                        ? 'info'
                        : 'neutral'
                    }
                  />
                </div>
              </div>
              <div>
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Local TA Package ({cimMetadata?.taPackageId ?? 'TA_SoVaEye_CIM'})
                </div>
                <div className="mt-1.5">
                  <StatusIndicator
                    label={
                      cimMetadata?.taLocalPackageAvailable !== false
                        ? `Available (v${cimMetadata?.taVersion ?? '1.0.0'})`
                        : 'Not found locally'
                    }
                    tone={
                      cimMetadata?.taLocalPackageAvailable !== false
                        ? 'info'
                        : 'warning'
                    }
                  />
                </div>
              </div>
              <div>
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  TA Installed in Splunk
                </div>
                <div
                  data-testid="splunk-cim-ta-remote-status"
                  className="mt-1.5"
                >
                  <StatusIndicator label="Not verified" tone="neutral" />
                </div>
              </div>
              <div>
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Live Splunk CIM Validation
                </div>
                <div
                  data-testid="splunk-cim-live-validation-status"
                  className="mt-1.5"
                >
                  <StatusIndicator label="Not verified" tone="neutral" />
                </div>
              </div>
            </div>

            {/* Profile Selector Radio Cards */}
            <fieldset className="space-y-3" disabled={cimSubmitting}>
              <legend className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                <Layers className="h-3.5 w-3.5 text-slate-500" />
                <span>
                  Select CIM Mapping Profile for &ldquo;{selectedIntegration.name}&rdquo;
                </span>
              </legend>

              <div className="grid gap-3 md:grid-cols-2">
                <label
                  data-testid="splunk-cim-option-canonical_only"
                  className={`flex cursor-pointer items-start gap-3 rounded-lg border p-4 transition-colors ${
                    draftCimProfile === 'canonical_only'
                      ? 'border-blue-500 bg-blue-50/50 dark:border-blue-500/70 dark:bg-blue-950/25'
                      : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/40 dark:hover:border-slate-700'
                  }`}
                >
                  <input
                    type="radio"
                    name={`cim-profile-${selectedIntegration.id}`}
                    value="canonical_only"
                    checked={draftCimProfile === 'canonical_only'}
                    onChange={() => setDraftCimProfile('canonical_only')}
                    className="mt-0.5 h-4 w-4 border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-800"
                  />
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        Canonical Only
                      </span>
                      <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                        canonical_only · Default
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                      Recommended default for maximum backward compatibility. Delivers canonical
                      SoVaEye JSON events with zero CIM enrichment block.
                    </p>
                  </div>
                </label>

                <label
                  data-testid="splunk-cim-option-cim_5x_v1"
                  className={`flex cursor-pointer items-start gap-3 rounded-lg border p-4 transition-colors ${
                    draftCimProfile === 'cim_5x_v1'
                      ? 'border-blue-500 bg-blue-50/50 dark:border-blue-500/70 dark:bg-blue-950/25'
                      : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/40 dark:hover:border-slate-700'
                  }`}
                >
                  <input
                    type="radio"
                    name={`cim-profile-${selectedIntegration.id}`}
                    value="cim_5x_v1"
                    checked={draftCimProfile === 'cim_5x_v1'}
                    onChange={() => setDraftCimProfile('cim_5x_v1')}
                    className="mt-0.5 h-4 w-4 border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-800"
                  />
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        CIM 5.x v1
                      </span>
                      <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                        cim_5x_v1 · Alerts Dataset
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                      Enriches <span className="font-mono">finding.created</span> and{' '}
                      <span className="font-mono">finding.severity_changed</span> with verified
                      Splunk CIM 5.x Alerts fields under <span className="font-mono">event.cim</span>.
                      Operational events remain{' '}
                      <span className="font-mono">CUSTOM_ONLY</span>. Requires{' '}
                      <span className="font-mono">TA_SoVaEye_CIM</span> installed on Splunk.
                    </p>
                  </div>
                </label>
              </div>
            </fieldset>

            {/* Explicit TA Requirement & Non-Verification Warning when cim_5x_v1 is selected */}
            {draftCimProfile === 'cim_5x_v1' && (
              <div
                data-testid="splunk-cim-ta-warning"
                role="alert"
                className="flex items-start gap-3 rounded-lg border border-amber-300/80 bg-amber-50/90 px-4 py-3 text-xs text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/35 dark:text-amber-100"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <div className="space-y-1">
                  <div className="font-semibold">
                    Splunk Technology Add-on Required ({cimMetadata?.taPackageId ?? 'TA_SoVaEye_CIM'} v{cimMetadata?.taVersion ?? '1.0.0'})
                  </div>
                  <p className="leading-relaxed text-amber-900/90 dark:text-amber-200/90">
                    The <span className="font-mono">cim_5x_v1</span> profile requires{' '}
                    <span className="font-mono">TA_SoVaEye_CIM</span> to be installed and configured
                    on your Splunk Search Head so extracted fields and tags align with the Splunk
                    CIM 5.x <span className="font-mono">Alerts</span> Data Model. Enabling this
                    profile in SoVaEye does <strong>not</strong> remotely install the TA or verify
                    live Splunk CIM Data Model ingestion or acceleration.
                  </p>
                </div>
              </div>
            )}

            {/* Compatibility Metadata & Apply Action Row */}
            <div className="flex flex-col gap-3 border-t border-slate-200 pt-4 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800">
              <div className="space-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono">
                  <span>
                    Engine: v{cimMetadata?.mappingEngineVersion ?? '1.0.0'}
                  </span>
                  <span>
                    CIM Spec: {cimMetadata?.cimSpecVersion ?? '5.x'}
                  </span>
                  <span>
                    Datasets: {(cimMetadata?.supportedDatasets ?? ['Alerts']).join(', ')}
                  </span>
                  <span>
                    Supported Events:{' '}
                    {(cimMetadata?.supportedEventTypes ?? ['finding.created', 'finding.severity_changed']).join(', ')}
                  </span>
                </div>
                <div className="font-mono">
                  Last Profile Change:{' '}
                  <span data-testid="splunk-cim-last-updated">
                    {selectedIntegration.cimProfileUpdatedAt
                      ? formatDateTime(selectedIntegration.cimProfileUpdatedAt)
                      : 'Never changed (default)'}
                  </span>
                  {' · '}
                  Already-queued deliveries keep their enqueue-time profile on retry.
                </div>
              </div>

              <div className="flex shrink-0 items-center gap-2">
                {draftCimProfile !==
                  (selectedIntegration.cimMappingProfile ?? 'canonical_only') && (
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={cimSubmitting}
                    onClick={() =>
                      setDraftCimProfile(
                        selectedIntegration.cimMappingProfile ?? 'canonical_only'
                      )
                    }
                  >
                    Reset
                  </Button>
                )}
                <Button
                  variant="primary"
                  size="sm"
                  data-testid="splunk-cim-apply-btn"
                  loading={cimSubmitting}
                  disabled={
                    cimSubmitting ||
                    draftCimProfile ===
                      (selectedIntegration.cimMappingProfile ?? 'canonical_only')
                  }
                  onClick={() => setCimConfirmOpen(true)}
                >
                  Apply CIM Profile
                </Button>
              </div>
            </div>
          </div>
        )}
      </Panel>

      {/* Strictly Integration-Scoped Read-Only Delivery History */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Integration Delivery History (Read-Only)"
            description={
              selectedIntegration
                ? `Scoped strictly to "${selectedIntegration.name}" (splunk-hec://${selectedIntegration.id}) on the persistent delivery queue.`
                : 'Select a configured Splunk integration to inspect its isolated delivery records.'
            }
          />

          {integrations.length > 0 && (
            <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Select
                id="splunk-history-integration-select"
                label="Splunk Integration"
                value={selectedIntegrationId}
                onChange={(e) => {
                  setSelectedIntegrationId(e.target.value);
                  setDeliveryPage(1);
                }}
              >
                {integrations.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name} ({item.hecEndpointHost})
                  </option>
                ))}
              </Select>

              <Select
                id="splunk-delivery-status-filter"
                label="Delivery Status"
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

              <Input
                id="splunk-delivery-from-date"
                label="From Date (UTC)"
                type="date"
                value={deliveryFromDate}
                onChange={(e) => {
                  setDeliveryFromDate(e.target.value);
                  setDeliveryPage(1);
                }}
              />

              <Input
                id="splunk-delivery-to-date"
                label="To Date (UTC)"
                type="date"
                value={deliveryToDate}
                onChange={(e) => {
                  setDeliveryToDate(e.target.value);
                  setDeliveryPage(1);
                }}
              />
            </div>
          )}
        </div>

        {!selectedIntegration ? (
          <div className="p-6" data-testid="splunk-deliveries-empty">
            <EmptyState
              title="No Splunk Integration Selected"
              description="Add a Splunk HEC integration above to view its isolated delivery history."
            />
          </div>
        ) : deliveriesLoading && deliveries.length === 0 ? (
          <div className="p-6">
            <LoadingSkeleton rows={4} />
          </div>
        ) : deliveriesError ? (
          <div className="p-6">
            <ErrorState
              message={deliveriesError}
              onRetry={() => void loadDeliveries()}
            />
          </div>
        ) : deliveries.length === 0 ? (
          <div className="p-6" data-testid="splunk-deliveries-empty">
            <EmptyState
              title="No Deliveries Recorded for This Integration"
              description="No queued or completed deliveries exist for this Splunk HEC integration under the current filters. Controlled connection tests do not enqueue operational events."
            />
          </div>
        ) : (
          <>
            <DataTableContainer className="rounded-none border-0">
              <table className="w-full min-w-[720px] text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Event / Delivery ID</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Attempts / HTTP</th>
                    <th className="px-4 py-3">Last Error / Category</th>
                    <th className="px-4 py-3">Created</th>
                    <th className="px-4 py-3 text-right">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {deliveries.map((d) => (
                    <tr
                      key={d.id}
                      data-testid={`splunk-delivery-row-${d.id}`}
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
                      <td className="px-4 py-3">
                        <StatusIndicator
                          label={deliveryStatusLabel(d.status)}
                          tone={deliveryStatusTone(d.status)}
                        />
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {d.attemptCount}/{d.maxAttempts}
                        {d.lastHttpStatus !== null
                          ? ` · HTTP ${d.lastHttpStatus}`
                          : ''}
                      </td>
                      <td className="max-w-xs px-4 py-3 text-slate-600 dark:text-slate-400">
                        {d.failureCategory && (
                          <div className="font-mono text-[10px] text-slate-500">
                            {d.failureCategory}
                          </div>
                        )}
                        <div className="truncate">
                          {d.lastErrorMessage || '—'}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                        {formatDateTime(d.createdAt)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Button
                          variant="secondary"
                          size="sm"
                          icon={<Eye className="h-3.5 w-3.5" />}
                          onClick={() => void openDeliveryDetail(d.id)}
                        >
                          Inspect
                        </Button>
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

      {/* Add / Edit & Token Rotation Modal */}
      <Modal
        open={formOpen}
        onClose={closeFormModal}
        title={
          editingIntegration
            ? `Edit Splunk HEC Integration — ${editingIntegration.name}`
            : 'Add Splunk HEC Integration'
        }
        description="HEC endpoints must use HTTPS and match the server-managed host allowlist. HEC tokens are encrypted with AES-256-GCM before persistence and never returned again in plaintext."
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
              data-testid="splunk-form-submit-btn"
              loading={formSubmitting}
              onClick={() => void handleFormSubmit()}
            >
              {editingIntegration
                ? 'Save Changes'
                : 'Create & Encrypt HEC Token'}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {formError && (
            <div
              data-testid="splunk-form-error"
              role="alert"
              className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-900/60 dark:bg-red-950/35 dark:text-red-300"
            >
              {formError}
            </div>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            <Input
              id="splunk-form-name"
              label="Integration Name"
              value={formName}
              onChange={(e) => setFormName(e.target.value)}
              placeholder="e.g. Enterprise SOC Splunk HEC"
            />
            <Input
              id="splunk-form-description"
              label="Description (Optional)"
              value={formDescription}
              onChange={(e) => setFormDescription(e.target.value)}
              placeholder="e.g. Primary SIEM collector for security findings"
            />
          </div>

          <Input
            id="splunk-form-endpoint-url"
            label="Splunk HEC HTTPS Endpoint URL"
            value={formEndpointUrl}
            onChange={(e) => setFormEndpointUrl(e.target.value)}
            placeholder="https://splunk-hec.example.com:8088/services/collector/event"
            hint="HTTPS only. Path must be / or /services/collector/event. Hostname must be permitted by server allowlist."
          />

          <Input
            id="splunk-form-hec-token"
            label={
              editingIntegration
                ? 'Rotate Splunk HEC Token (Optional — Leave Blank to Keep Current)'
                : 'Splunk HEC Token (Secret)'
            }
            type="password"
            autoComplete="new-password"
            value={formHecToken}
            onChange={(e) => setFormHecToken(e.target.value)}
            placeholder={
              editingIntegration
                ? `Current token configured (${editingIntegration.hecTokenMaskedHint})`
                : 'Paste raw HEC token value (without "Splunk " prefix)'
            }
            hint="Stored encrypted with AES-256-GCM. Never persisted in browser storage or returned in API responses."
          />

          <div className="grid gap-4 sm:grid-cols-3">
            <Input
              id="splunk-form-target-index"
              label="Target Index (Optional)"
              value={formTargetIndex}
              onChange={(e) => setFormTargetIndex(e.target.value)}
              placeholder="e.g. security_events"
            />
            <Input
              id="splunk-form-default-source"
              label="Default Source"
              value={formDefaultSource}
              onChange={(e) => setFormDefaultSource(e.target.value)}
              placeholder="sovaeye"
            />
            <Input
              id="splunk-form-host-override"
              label="Host Override (Optional)"
              value={formHostOverride}
              onChange={(e) => setFormHostOverride(e.target.value)}
              placeholder="e.g. sovaeye-prod-01"
            />
          </div>

          <div className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
            <strong className="font-semibold text-slate-800 dark:text-slate-200">
              Transport &amp; Delivery Constraints:
            </strong>{' '}
            Indexer acknowledgment is strictly fixed to{' '}
            <span className="font-mono">useACK=0</span> (TLS verified, redirects
            disabled). Operational events fan out only to enabled integrations
            with matching event subscriptions. CIM mapping profiles default to{' '}
            <span className="font-mono">canonical_only</span> and are managed
            independently per integration.
          </div>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
            <input
              id="splunk-form-enabled"
              type="checkbox"
              checked={formEnabled}
              onChange={(e) => setFormEnabled(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-800"
            />
            <span>Enable integration after saving</span>
          </label>
        </div>
      </Modal>

      {/* Explicit CIM Profile Change Confirmation Dialog */}
      <ConfirmDialog
        open={cimConfirmOpen && Boolean(selectedIntegration)}
        title="Confirm CIM Mapping Profile Change"
        description={
          selectedIntegration
            ? draftCimProfile === 'cim_5x_v1'
              ? `Switch "${selectedIntegration.name}" from "${selectedIntegration.cimMappingProfile}" to "cim_5x_v1"? Future finding.created and finding.severity_changed events for this integration will include verified Splunk CIM 5.x Alerts fields under event.cim (requiring TA_SoVaEye_CIM v1.0.0 installed on Splunk). Already-queued deliveries and retries will retain their enqueue-time profile, and other Splunk integrations will not be affected.`
              : `Switch "${selectedIntegration.name}" from "${selectedIntegration.cimMappingProfile}" back to "canonical_only"? Future events for this integration will omit CIM enrichment and deliver canonical SoVaEye JSON only. Already-queued deliveries and retries will retain their enqueue-time profile, and other Splunk integrations will not be affected.`
            : ''
        }
        confirmLabel={
          draftCimProfile === 'cim_5x_v1'
            ? 'Enable CIM 5.x v1'
            : 'Switch to Canonical Only'
        }
        loading={cimSubmitting}
        onClose={() => {
          if (!cimSubmitting) setCimConfirmOpen(false);
        }}
        onConfirm={() => void handleConfirmCimProfileUpdate()}
      />

      {/* Explicit Delete Confirmation Dialog */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete Splunk HEC Integration"
        description={
          deleteTarget
            ? `Permanently delete "${deleteTarget.name}" (${deleteTarget.hecEndpointHost}) and its AES-256-GCM encrypted HEC token? Any queued deliveries targeting this integration will be cancelled. This action cannot be undone.`
            : ''
        }
        confirmLabel="Delete Integration"
        destructive
        loading={deleteLoading}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => void handleConfirmDelete()}
      />

      {/* Read-Only Delivery Inspection Drawer */}
      <Drawer
        open={Boolean(selectedDeliveryId)}
        onClose={() => {
          setSelectedDeliveryId(null);
          setDeliveryDetail(null);
          setDetailError(null);
        }}
        title="Splunk Delivery Inspection"
        subtitle={selectedDeliveryId ?? undefined}
      >
        {detailLoading ? (
          <LoadingSkeleton rows={6} />
        ) : detailError ? (
          <ErrorState
            message={detailError}
            onRetry={() => {
              if (selectedDeliveryId) {
                void openDeliveryDetail(selectedDeliveryId);
              }
            }}
          />
        ) : deliveryDetail ? (
          <div className="space-y-4 text-xs">
            <div className="grid gap-3 rounded-lg border border-slate-200 p-3 dark:border-slate-800 sm:grid-cols-2">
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
                <div className="text-[11px] text-slate-500">Destination</div>
                <div className="mt-1 break-all font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  {deliveryDetail.destinationRef}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">Attempts</div>
                <div className="mt-1 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                  {deliveryDetail.attemptCount}/{deliveryDetail.maxAttempts}
                  {deliveryDetail.lastHttpStatus !== null
                    ? ` · HTTP ${deliveryDetail.lastHttpStatus}`
                    : ''}
                </div>
              </div>
            </div>

            {deliveryDetail.lastErrorMessage && (
              <div className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-red-700 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300">
                <div className="font-semibold">Last Error</div>
                <p className="mt-0.5">{deliveryDetail.lastErrorMessage}</p>
              </div>
            )}

            <div>
              <h4 className="mb-2 font-semibold text-slate-900 dark:text-slate-100">
                Attempt Timeline ({deliveryDetail.attempts.length})
              </h4>
              {deliveryDetail.attempts.length === 0 ? (
                <p className="text-slate-500">No attempts recorded yet.</p>
              ) : (
                <div className="space-y-2">
                  {deliveryDetail.attempts.map((att) => (
                    <div
                      key={att.id}
                      className="rounded border border-slate-200 px-3 py-2 dark:border-slate-800"
                    >
                      <div className="flex items-center justify-between gap-2 font-mono text-[11px] tabular-nums">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">
                          Attempt #{att.attemptNumber} · {att.outcome}
                        </span>
                        <span className="text-slate-500">
                          {att.httpStatus !== null
                            ? `HTTP ${att.httpStatus} · `
                            : ''}
                          {att.durationMs}ms
                        </span>
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                        {formatDateTime(att.completedAt)}
                        {att.failureCategory ? ` · ${att.failureCategory}` : ''}
                      </div>
                      {att.errorMessage && (
                        <p className="mt-1 text-red-600 dark:text-red-400">
                          {att.errorMessage}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <h4 className="mb-2 font-semibold text-slate-900 dark:text-slate-100">
                Redacted Queued Event Payload
              </h4>
              <pre className="max-h-64 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-200">
                {JSON.stringify(deliveryDetail.payloadPreview, null, 2)}
              </pre>
            </div>
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
