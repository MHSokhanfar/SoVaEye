import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  CloudUpload,
  FileCheck2,
  Lock,
  PlugZap,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  Input,
  Panel,
  PanelHeader,
  StatusIndicator,
} from '../ui';
import type {
  RemoteBackupEntryDto,
  RemoteBackupVerificationDto,
  RemoteCapabilityTriStateDto,
  RemoteRetentionEvaluationDto,
  RemoteRetentionPolicyDto,
  RemoteStorageStatusDto,
  ReplicationRecordDto,
} from './adminTypes';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function capabilityTone(
  state: RemoteCapabilityTriStateDto
): 'success' | 'warning' | 'neutral' {
  if (state === 'enabled') return 'success';
  if (state === 'suspended' || state === 'disabled') return 'warning';
  return 'neutral';
}

interface BackupRemoteStoragePanelProps {
  remoteStatus: RemoteStorageStatusDto | null;
  remoteInventory: RemoteBackupEntryDto[];
  remoteInventoryError: string | null;
  replicationHistory: ReplicationRecordDto[];
  replicationInProgress: boolean;
  activeReplicationBackupId: string | null;
  remoteRetentionPolicy: RemoteRetentionPolicyDto | null;
  canCreate: boolean;
  canRestore: boolean;
  canManageRemote: boolean;
  authHeaders: Record<string, string> | null;
  onInvalidateSession: () => void;
  onFeedback: (feedback: { tone: 'success' | 'error'; text: string }) => void;
  onRefreshAll: () => Promise<void>;
  onSelectRemoteRestore: (entry: RemoteBackupEntryDto) => void;
}

export function BackupRemoteStoragePanel({
  remoteStatus,
  remoteInventory,
  remoteInventoryError,
  replicationHistory,
  replicationInProgress,
  activeReplicationBackupId,
  remoteRetentionPolicy,
  canCreate,
  canRestore,
  canManageRemote,
  authHeaders,
  onInvalidateSession,
  onFeedback,
  onRefreshAll,
  onSelectRemoteRestore,
}: BackupRemoteStoragePanelProps) {
  // Remote storage config form (credentials are write-only, never pre-populated)
  const [enabled, setEnabled] = useState<boolean>(remoteStatus?.enabled ?? false);
  const [endpointUrl, setEndpointUrl] = useState<string>(remoteStatus?.endpointUrl ?? '');
  const [region, setRegion] = useState<string>(remoteStatus?.region ?? 'us-east-1');
  const [bucket, setBucket] = useState<string>(remoteStatus?.bucket ?? '');
  const [prefix, setPrefix] = useState<string>(remoteStatus?.prefix ?? 'sovaeye-backups');
  const [forcePathStyle, setForcePathStyle] = useState<boolean>(
    remoteStatus?.forcePathStyle ?? true
  );
  const [allowPrivateNetwork, setAllowPrivateNetwork] = useState<boolean>(
    remoteStatus?.allowPrivateNetwork ?? false
  );
  const [allowedInternalHosts, setAllowedInternalHosts] = useState<string>(
    (remoteStatus?.allowedInternalHosts ?? []).join(', ')
  );
  const [allowedPrivateCidrs, setAllowedPrivateCidrs] = useState<string>(
    (remoteStatus?.allowedPrivateIpv4Cidrs ?? []).join(', ')
  );
  const [maxRetryAttempts, setMaxRetryAttempts] = useState<string>(
    String(remoteStatus?.maxRetryAttempts ?? 3)
  );

  // Write-only credentials (always blank on load, cleared after submit)
  const [accessKeyId, setAccessKeyId] = useState<string>('');
  const [secretAccessKey, setSecretAccessKey] = useState<string>('');
  const [sessionToken, setSessionToken] = useState<string>('');

  const [savingConfig, setSavingConfig] = useState<boolean>(false);
  const [testingConn, setTestingConn] = useState<boolean>(false);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [retryingId, setRetryingId] = useState<string | null>(null);
  const [remoteVerifications, setRemoteVerifications] = useState<
    Record<string, RemoteBackupVerificationDto>
  >({});

  // Independent remote retention policy form
  const [retEnabled, setRetEnabled] = useState<boolean>(
    remoteRetentionPolicy?.enabled ?? false
  );
  const [retMaxCount, setRetMaxCount] = useState<string>(
    String(remoteRetentionPolicy?.maxBackupCount ?? 30)
  );
  const [retMaxAgeDays, setRetMaxAgeDays] = useState<string>(
    String(remoteRetentionPolicy?.maxBackupAgeDays ?? 90)
  );
  const [retMaxStorageMb, setRetMaxStorageMb] = useState<string>(
    String(
      Math.max(
        1,
        Math.round((remoteRetentionPolicy?.maxTotalBytes ?? 2 * 1024 * 1024 * 1024) / (1024 * 1024))
      )
    )
  );
  const [savingRet, setSavingRet] = useState<boolean>(false);
  const [applyingRet, setApplyingRet] = useState<boolean>(false);
  const [lastRetEval, setLastRetEval] = useState<RemoteRetentionEvaluationDto | null>(null);

  useEffect(() => {
    if (!remoteStatus) return;
    setEnabled(remoteStatus.enabled);
    setEndpointUrl(remoteStatus.endpointUrl);
    setRegion(remoteStatus.region);
    setBucket(remoteStatus.bucket);
    setPrefix(remoteStatus.prefix);
    setForcePathStyle(remoteStatus.forcePathStyle);
    setAllowPrivateNetwork(remoteStatus.allowPrivateNetwork);
    setAllowedInternalHosts(remoteStatus.allowedInternalHosts.join(', '));
    setAllowedPrivateCidrs(remoteStatus.allowedPrivateIpv4Cidrs.join(', '));
    setMaxRetryAttempts(String(remoteStatus.maxRetryAttempts));
  }, [remoteStatus]);

  useEffect(() => {
    if (!remoteRetentionPolicy) return;
    setRetEnabled(remoteRetentionPolicy.enabled);
    setRetMaxCount(String(remoteRetentionPolicy.maxBackupCount));
    setRetMaxAgeDays(String(remoteRetentionPolicy.maxBackupAgeDays));
    setRetMaxStorageMb(
      String(Math.max(1, Math.round(remoteRetentionPolicy.maxTotalBytes / (1024 * 1024))))
    );
  }, [remoteRetentionPolicy]);

  const handleSaveRemoteConfig = async () => {
    if (!authHeaders || !canManageRemote) return;
    const retries = Number.parseInt(maxRetryAttempts, 10);
    if (!Number.isInteger(retries) || retries < 1 || retries > 10) {
      onFeedback({ tone: 'error', text: 'Max retry attempts must be between 1 and 10.' });
      return;
    }

    setSavingConfig(true);
    try {
      const payload: Record<string, unknown> = {
        enabled,
        endpointUrl: endpointUrl.trim(),
        region: region.trim(),
        bucket: bucket.trim(),
        prefix: prefix.trim(),
        forcePathStyle,
        allowPrivateNetwork,
        allowedInternalHosts: allowedInternalHosts
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        allowedPrivateIpv4Cidrs: allowedPrivateCidrs
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        maxRetryAttempts: retries,
      };
      if (accessKeyId.trim() || secretAccessKey.trim()) {
        payload.accessKeyId = accessKeyId.trim();
        payload.secretAccessKey = secretAccessKey.trim();
        if (sessionToken.trim()) {
          payload.sessionToken = sessionToken.trim();
        }
      }

      const resp = await fetch('/api/ops/backups/remote/config', {
        method: 'PUT',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        onFeedback({
          tone: 'error',
          text: data?.error || 'Failed to save off-site S3 storage configuration.',
        });
        return;
      }
      // Clear write-only credential fields immediately after save
      setAccessKeyId('');
      setSecretAccessKey('');
      setSessionToken('');
      onFeedback({
        tone: 'success',
        text: `Off-site storage configuration saved (${enabled ? 'enabled' : 'disabled'}). Credentials are never echoed back.`,
      });
      await onRefreshAll();
    } finally {
      setSavingConfig(false);
    }
  };

  const handleTestConnection = async () => {
    if (!authHeaders || !canManageRemote) return;
    setTestingConn(true);
    try {
      const resp = await fetch('/api/ops/backups/remote/test', {
        method: 'POST',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        onFeedback({
          tone: 'error',
          text: data?.error || 'Off-site storage connectivity test failed.',
        });
        await onRefreshAll();
        return;
      }
      const cap = data.capabilities;
      onFeedback({
        tone: cap?.reachable && cap?.bucketAccessible ? 'success' : 'error',
        text:
          cap?.reachable && cap?.bucketAccessible
            ? `S3-compatible endpoint verified over TLS. Versioning: ${cap.versioningStatus}, Object Lock: ${cap.objectLockStatus}.`
            : cap?.errorMessage || 'Remote endpoint reachable check failed.',
      });
      await onRefreshAll();
    } finally {
      setTestingConn(false);
    }
  };

  const handleVerifyRemoteBackup = async (entry: RemoteBackupEntryDto) => {
    if (!authHeaders) return;
    setVerifyingId(entry.backupId);
    try {
      const resp = await fetch(
        `/api/ops/backups/remote/${encodeURIComponent(entry.backupId)}/verify`,
        {
          method: 'POST',
          headers: {
            ...authHeaders,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ fileName: entry.fileName }),
        }
      );
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        onFeedback({
          tone: 'error',
          text: data?.error || 'Remote integrity verification failed.',
        });
        return;
      }
      const ver = data.verification as RemoteBackupVerificationDto;
      setRemoteVerifications((prev) => ({ ...prev, [entry.backupId]: ver }));
      onFeedback({
        tone: ver.valid ? 'success' : 'error',
        text: ver.valid
          ? `Remote backup "${entry.fileName}" passed remote SHA-256 content verification (${ver.downloadedSha256?.slice(0, 16)}…).`
          : `Remote backup "${entry.fileName}" failed verification: ${ver.errorMessage ?? 'checksum mismatch'}.`,
      });
      await onRefreshAll();
    } finally {
      setVerifyingId(null);
    }
  };

  const handleRetryReplication = async (record: ReplicationRecordDto) => {
    if (!authHeaders || !canCreate) return;
    setRetryingId(record.replicationId);
    try {
      const resp = await fetch(
        `/api/ops/backups/${encodeURIComponent(record.fileName)}/replicate`,
        {
          method: 'POST',
          headers: {
            ...authHeaders,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ replicationId: record.replicationId }),
        }
      );
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        onFeedback({
          tone: 'error',
          text: data?.error || 'Replication retry failed.',
        });
        await onRefreshAll();
        return;
      }
      onFeedback({
        tone: 'success',
        text: `Replication retry succeeded and verified remote SHA-256 for "${record.fileName}".`,
      });
      await onRefreshAll();
    } finally {
      setRetryingId(null);
    }
  };

  const handleSaveRemoteRetention = async () => {
    if (!authHeaders || !canManageRemote) return;
    const countNum = Number.parseInt(retMaxCount, 10);
    const ageNum = Number.parseInt(retMaxAgeDays, 10);
    const mbNum = Number.parseInt(retMaxStorageMb, 10);
    if (
      !Number.isInteger(countNum) ||
      countNum < 1 ||
      !Number.isInteger(ageNum) ||
      ageNum < 1 ||
      !Number.isInteger(mbNum) ||
      mbNum < 1
    ) {
      onFeedback({
        tone: 'error',
        text: 'Remote retention limits must be positive whole numbers.',
      });
      return;
    }

    setSavingRet(true);
    try {
      const resp = await fetch('/api/ops/backups/remote/retention', {
        method: 'PUT',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          enabled: retEnabled,
          maxBackupCount: countNum,
          maxBackupAgeDays: ageNum,
          maxTotalBytes: mbNum * 1024 * 1024,
        }),
      });
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        onFeedback({
          tone: 'error',
          text: data?.error || 'Failed to save remote retention policy.',
        });
        return;
      }
      onFeedback({
        tone: 'success',
        text: `Remote retention policy saved (${retEnabled ? `max ${countNum} backups, ${ageNum} days, ${mbNum} MB` : 'disabled'}).`,
      });
      await onRefreshAll();
    } finally {
      setSavingRet(false);
    }
  };

  const handleApplyRemoteRetention = async (dryRun: boolean) => {
    if (!authHeaders || (!dryRun && !canRestore)) return;
    setApplyingRet(true);
    try {
      const resp = await fetch('/api/ops/backups/remote/retention/apply', {
        method: 'POST',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ dryRun }),
      });
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        onFeedback({
          tone: 'error',
          text: data?.error || 'Remote retention evaluation failed.',
        });
        return;
      }
      const evaluation = data.evaluation as RemoteRetentionEvaluationDto;
      setLastRetEval(evaluation);
      onFeedback({
        tone: 'success',
        text: dryRun
          ? `Remote retention preview: ${evaluation.deletedBackups.length} backup(s) eligible (${formatBytes(evaluation.freedBytes)}), ${evaluation.lockedSkippedBackups.length} protected by Object Lock, ${evaluation.retainedCount} retained.`
          : `Remote retention enforced: removed ${evaluation.deletedBackups.length} backup(s), freed ${formatBytes(evaluation.freedBytes)}, ${evaluation.retainedCount} retained.`,
      });
      if (!dryRun) {
        await onRefreshAll();
      }
    } finally {
      setApplyingRet(false);
    }
  };

  const cap = remoteStatus?.capabilities;

  return (
    <div className="space-y-5" data-testid="backup-remote-section">
      {/* Remote Storage Connection & Capabilities Strip */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <Cloud className="h-3.5 w-3.5" />
            Remote Storage Target
          </div>
          <div className="mt-1.5">
            <StatusIndicator
              label={
                remoteStatus?.enabled && remoteStatus?.configured
                  ? 'Enabled & Configured'
                  : remoteStatus?.configured
                    ? 'Configured (Disabled)'
                    : 'Not Configured'
              }
              tone={
                remoteStatus?.enabled && remoteStatus?.configured
                  ? 'success'
                  : remoteStatus?.configured
                    ? 'warning'
                    : 'neutral'
              }
            />
          </div>
          <div className="mt-1 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
            {remoteStatus?.bucket
              ? `s3://${remoteStatus.bucket}/${remoteStatus.prefix}`
              : 'S3-compatible (SigV4 over HTTPS)'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <Lock className="h-3.5 w-3.5" />
            Credentials &amp; Transport
          </div>
          <div className="mt-1 text-xs font-semibold text-slate-900 dark:text-slate-100">
            {remoteStatus?.credentialsConfigured
              ? remoteStatus.credentialSource === 'environment_variable'
                ? 'Host Env Vars'
                : 'SecretVault Encrypted'
              : remoteStatus?.accessKeyHint
                ? 'Stored (Vault Key Required)'
                : 'No Credentials Stored'}
          </div>
          <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
            {remoteStatus?.accessKeyHint
              ? `Key: ${remoteStatus.accessKeyHint} · TLS ≥1.2`
              : 'HTTPS + TLS verify enforced'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Detected Bucket Capabilities
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
            <Badge tone={cap ? capabilityTone(cap.versioningStatus) : 'neutral'}>
              Versioning: {cap ? cap.versioningStatus : 'untested'}
            </Badge>
            <Badge tone={cap ? capabilityTone(cap.objectLockStatus) : 'neutral'}>
              Object Lock: {cap ? cap.objectLockStatus : 'untested'}
            </Badge>
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {cap?.checkedAt
              ? `Checked ${new Date(cap.checkedAt).toLocaleString()}`
              : 'Run Test Connection to probe capabilities'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Replication Activity
          </div>
          <div className="mt-1.5">
            <StatusIndicator
              label={
                replicationInProgress
                  ? `Uploading ${activeReplicationBackupId ?? ''}`
                  : `${remoteInventory.filter((r) => r.verified).length} Verified Off-Site`
              }
              tone={
                replicationInProgress
                  ? 'info'
                  : remoteInventory.some((r) => r.verified)
                    ? 'success'
                    : 'neutral'
              }
            />
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {remoteInventory.length} remote artifact(s) · Local backups always preserved
          </div>
        </div>
      </div>

      {/* S3-Compatible Off-Site Storage Configuration */}
      <Panel data-testid="remote-storage-config-panel">
        <PanelHeader
          title="Off-Site S3-Compatible Storage Configuration"
          description="HTTPS-only AWS Signature Version 4 transport with strict TLS certificate verification, SSRF & DNS-rebinding defense, redirect blocking, and immutable unique object keys (no silent overwrites)."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                onClick={() => void onRefreshAll()}
              >
                Refresh
              </Button>
              {canManageRemote && (
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="test-remote-connection-btn"
                  loading={testingConn}
                  disabled={!remoteStatus?.configured}
                  icon={<PlugZap className="h-3.5 w-3.5" />}
                  onClick={() => void handleTestConnection()}
                >
                  Test Connection &amp; Capabilities
                </Button>
              )}
            </div>
          }
        />

        {remoteStatus?.configurationError && (
          <div className="mt-3 flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{remoteStatus.configurationError}</span>
          </div>
        )}

        <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <div className="flex flex-col justify-end">
            <label className="flex min-h-[40px] cursor-pointer items-center gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs font-medium text-slate-800 dark:border-slate-700 dark:text-slate-200">
              <input
                type="checkbox"
                id="remote-enabled-checkbox"
                checked={enabled}
                disabled={!canManageRemote}
                onChange={(e) => setEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>Enable Off-Site Replication</span>
            </label>
          </div>

          <Input
            id="remote-endpoint-input"
            label="HTTPS Endpoint URL"
            value={endpointUrl}
            disabled={!canManageRemote}
            onChange={(e) => setEndpointUrl(e.target.value)}
            placeholder="https://s3.us-east-1.amazonaws.com"
          />

          <Input
            id="remote-region-input"
            label="Signing Region"
            value={region}
            disabled={!canManageRemote}
            onChange={(e) => setRegion(e.target.value)}
            placeholder="us-east-1"
          />

          <Input
            id="remote-bucket-input"
            label="Bucket Name"
            value={bucket}
            disabled={!canManageRemote}
            onChange={(e) => setBucket(e.target.value)}
            placeholder="sovaeye-dr-backups"
          />

          <Input
            id="remote-prefix-input"
            label="Object Key Prefix"
            value={prefix}
            disabled={!canManageRemote}
            onChange={(e) => setPrefix(e.target.value)}
            placeholder="sovaeye-backups"
          />

          <Input
            id="remote-retries-input"
            label="Bounded Retry Attempts"
            type="number"
            min={1}
            max={10}
            value={maxRetryAttempts}
            disabled={!canManageRemote}
            onChange={(e) => setMaxRetryAttempts(e.target.value)}
          />
        </div>

        <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="flex cursor-pointer items-center gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs text-slate-700 dark:border-slate-800 dark:text-slate-300">
            <input
              type="checkbox"
              id="remote-path-style-checkbox"
              checked={forcePathStyle}
              disabled={!canManageRemote}
              onChange={(e) => setForcePathStyle(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
            />
            <span>Force Path-Style Addressing (recommended for MinIO / self-hosted S3)</span>
          </label>

          <label className="flex cursor-pointer items-center gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs text-slate-700 dark:border-slate-800 dark:text-slate-300">
            <input
              type="checkbox"
              id="remote-private-net-checkbox"
              checked={allowPrivateNetwork}
              disabled={!canManageRemote}
              onChange={(e) => setAllowPrivateNetwork(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
            />
            <span>Allow Approved Private Network Endpoint (requires explicit host/CIDR allowlist)</span>
          </label>
        </div>

        {allowPrivateNetwork && (
          <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Input
              id="remote-internal-hosts-input"
              label="Allowed Internal Hostnames (comma-separated)"
              value={allowedInternalHosts}
              disabled={!canManageRemote}
              onChange={(e) => setAllowedInternalHosts(e.target.value)}
              placeholder="minio.internal.corp"
            />
            <Input
              id="remote-private-cidrs-input"
              label="Allowed Private IPv4 CIDRs (comma-separated)"
              value={allowedPrivateCidrs}
              disabled={!canManageRemote}
              onChange={(e) => setAllowedPrivateCidrs(e.target.value)}
              placeholder="10.20.30.40/32"
            />
          </div>
        )}

        {/* Write-only credentials section */}
        <div className="mt-4 rounded-md border border-slate-200 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-slate-900/40">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-slate-800 dark:text-slate-200">
              S3 Credentials (Write-Only — Encrypted via SecretVault or Supplied via Host Env)
            </span>
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
              {remoteStatus?.credentialSource === 'environment_variable'
                ? 'Active source: SOVAEYE_BACKUP_S3_* host env vars'
                : remoteStatus?.credentialsConfigured
                  ? `Stored encrypted (${remoteStatus.accessKeyHint ?? 'masked'})`
                  : 'Leave blank to keep existing or use host env vars'}
            </span>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Input
              id="remote-access-key-input"
              label="Access Key ID (write-only)"
              type="password"
              autoComplete="off"
              value={accessKeyId}
              disabled={!canManageRemote}
              onChange={(e) => setAccessKeyId(e.target.value)}
              placeholder="Enter new Access Key ID to update"
            />
            <Input
              id="remote-secret-key-input"
              label="Secret Access Key (write-only)"
              type="password"
              autoComplete="off"
              value={secretAccessKey}
              disabled={!canManageRemote}
              onChange={(e) => setSecretAccessKey(e.target.value)}
              placeholder="Enter new Secret Access Key"
            />
            <Input
              id="remote-session-token-input"
              label="Session Token (optional)"
              type="password"
              autoComplete="off"
              value={sessionToken}
              disabled={!canManageRemote}
              onChange={(e) => setSessionToken(e.target.value)}
              placeholder="Optional STS session token"
            />
          </div>
        </div>

        {cap && cap.unsupportedNotes.length > 0 && (
          <div className="mt-3 rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
            <span className="font-semibold text-slate-800 dark:text-slate-200">
              Provider capability notes:
            </span>{' '}
            {cap.unsupportedNotes.join(' ')}
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
          {canManageRemote ? (
            <Button
              variant="primary"
              size="sm"
              data-testid="save-remote-config-btn"
              loading={savingConfig}
              icon={<Save className="h-3.5 w-3.5" />}
              onClick={() => void handleSaveRemoteConfig()}
            >
              Save Off-Site Configuration
            </Button>
          ) : (
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Editing remote storage requires backups.create and system.operations.manage permissions.
            </span>
          )}
          <span className="text-[11px] text-slate-500 dark:text-slate-400">
            CA bundle:{' '}
            <span className="font-mono">
              {remoteStatus?.tlsCaBundleConfigured ? 'Custom server-managed CA' : 'System trust store'}
            </span>
          </span>
        </div>
      </Panel>

      {/* Remote Off-Site Backup Inventory */}
      <Panel padded={false} data-testid="remote-inventory-panel">
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title={`Off-Site Remote Backup Inventory (${remoteInventory.length})`}
            description="Shows remote artifacts with local-vs-remote integrity status. Remote backups are never marked Verified until remote metadata and SHA-256 checksum verification succeeds."
          />
        </div>

        {remoteInventoryError && (
          <div className="m-4 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{remoteInventoryError}</span>
          </div>
        )}

        {remoteInventory.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No off-site backups listed"
              description={
                remoteStatus?.configured
                  ? 'Replicate a verified local snapshot or run a scheduled backup with off-site replication enabled.'
                  : 'Configure and enable S3-compatible off-site storage above to replicate and verify remote recovery points.'
              }
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[880px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Remote Backup Artifact</th>
                  <th className="px-4 py-3">Local vs Remote</th>
                  <th className="px-4 py-3">SHA-256 &amp; Protection</th>
                  <th className="px-4 py-3">Remote Integrity</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {remoteInventory.map((r) => {
                  const liveVer = remoteVerifications[r.backupId];
                  const isVerified = liveVer ? liveVer.valid : r.verified;
                  return (
                    <tr key={r.backupId} data-testid={`remote-backup-row-${r.backupId}`}>
                      <td className="px-4 py-3">
                        <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {r.fileName}
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                          {r.isLatestKnownGood && (
                            <Badge tone="success">Latest Verified Remote</Badge>
                          )}
                          <span className="font-mono">{formatBytes(r.sizeBytes)}</span>
                          <span>· {new Date(r.createdAt).toLocaleString()}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge tone={r.localPresent ? 'info' : 'neutral'}>
                            {r.localPresent ? 'Local + Remote' : 'Remote Only'}
                          </Badge>
                          {!r.hasManifestObject && (
                            <Badge tone="warning">Manifest Missing</Badge>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
                          {r.remoteSha256 ? `${r.remoteSha256.slice(0, 16)}…` : 'Unverified'}
                        </div>
                        {(r.objectLockMode || r.objectLockLegalHoldStatus === 'ON') && (
                          <div className="mt-0.5 flex items-center gap-1 text-[11px] text-amber-700 dark:text-amber-400">
                            <Lock className="h-3 w-3 shrink-0" />
                            <span>
                              {r.objectLockMode ?? 'Locked'}
                              {r.objectLockLegalHoldStatus === 'ON' ? ' · Legal Hold' : ''}
                            </span>
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        {isVerified ? (
                          <StatusIndicator label="Verified Remote" tone="success" />
                        ) : liveVer && !liveVer.valid ? (
                          <StatusIndicator label="Integrity Mismatch" tone="danger" />
                        ) : (
                          <StatusIndicator label="Unverified" tone="warning" />
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={verifyingId === r.backupId}
                            data-testid={`verify-remote-${r.backupId}`}
                            icon={<FileCheck2 className="h-3.5 w-3.5" />}
                            onClick={() => void handleVerifyRemoteBackup(r)}
                          >
                            Verify Remote
                          </Button>
                          {canRestore && (
                            <Button
                              variant="danger"
                              size="sm"
                              disabled={!r.hasManifestObject}
                              data-testid={`restore-remote-${r.backupId}`}
                              icon={<RotateCcw className="h-3.5 w-3.5" />}
                              onClick={() => onSelectRemoteRestore(r)}
                            >
                              Restore from Remote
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
        )}
      </Panel>

      {/* Independent Remote Retention Policy */}
      <Panel data-testid="remote-retention-panel">
        <PanelHeader
          title="Independent Remote Retention Policy"
          description="Evaluates off-site backups independently from local disk retention. Always protects the latest verified remote backup, active recovery targets, and Object Lock / Legal Hold protected artifacts."
        />

        <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="flex flex-col justify-end">
            <label className="flex min-h-[40px] cursor-pointer items-center gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs font-medium text-slate-800 dark:border-slate-700 dark:text-slate-200">
              <input
                type="checkbox"
                id="remote-retention-enabled-checkbox"
                checked={retEnabled}
                disabled={!canManageRemote}
                onChange={(e) => setRetEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>Remote Retention Enabled</span>
            </label>
          </div>
          <Input
            id="remote-retention-max-count-input"
            label="Max Remote Count"
            type="number"
            min={1}
            max={1000}
            value={retMaxCount}
            disabled={!canManageRemote}
            onChange={(e) => setRetMaxCount(e.target.value)}
          />
          <Input
            id="remote-retention-max-age-input"
            label="Max Remote Age (Days)"
            type="number"
            min={1}
            max={3650}
            value={retMaxAgeDays}
            disabled={!canManageRemote}
            onChange={(e) => setRetMaxAgeDays(e.target.value)}
          />
          <Input
            id="remote-retention-max-mb-input"
            label="Max Remote Cap (MB)"
            type="number"
            min={1}
            max={1048576}
            value={retMaxStorageMb}
            disabled={!canManageRemote}
            onChange={(e) => setRetMaxStorageMb(e.target.value)}
          />
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          {canManageRemote && (
            <Button
              variant="primary"
              size="sm"
              data-testid="save-remote-retention-btn"
              loading={savingRet}
              icon={<Save className="h-3.5 w-3.5" />}
              onClick={() => void handleSaveRemoteRetention()}
            >
              Save Remote Policy
            </Button>
          )}
          <Button
            variant="secondary"
            size="sm"
            data-testid="preview-remote-retention-btn"
            loading={applyingRet}
            disabled={!remoteStatus?.configured}
            icon={<ShieldCheck className="h-3.5 w-3.5" />}
            onClick={() => void handleApplyRemoteRetention(true)}
          >
            Preview Remote Cleanup
          </Button>
          {canRestore && (
            <Button
              variant="danger"
              size="sm"
              data-testid="apply-remote-retention-btn"
              loading={applyingRet}
              disabled={!remoteStatus?.configured}
              icon={<Trash2 className="h-3.5 w-3.5" />}
              onClick={() => void handleApplyRemoteRetention(false)}
            >
              Apply Remote Cleanup
            </Button>
          )}
        </div>

        {lastRetEval && (
          <div
            data-testid="remote-retention-eval-summary"
            className="mt-3 space-y-1 rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-[11px] text-slate-700 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-300"
          >
            <div>
              <span className="font-semibold">
                {lastRetEval.dryRun ? 'Remote Dry-Run Preview' : 'Last Remote Enforcement'}:
              </span>{' '}
              {lastRetEval.deletedBackups.length} backup(s){' '}
              {lastRetEval.dryRun ? 'eligible' : 'deleted'} ({formatBytes(lastRetEval.freedBytes)}),{' '}
              {lastRetEval.retainedCount} retained, {lastRetEval.protectedBackupIds.length}{' '}
              protected, {lastRetEval.lockedSkippedBackups.length} skipped due to Object Lock.
            </div>
            <div className="text-slate-500 dark:text-slate-400">
              {lastRetEval.versioningNotice}
            </div>
          </div>
        )}
      </Panel>

      {/* Durable Replication History */}
      <Panel padded={false} data-testid="replication-history-panel">
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title={`Off-Site Replication History (${replicationHistory.length})`}
            description="Persisted atomically in the backup directory. Interrupted uploads are detected on startup and can be retried within bounded attempt limits without overwriting verified objects."
          />
        </div>

        {replicationHistory.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No off-site replication attempts recorded yet"
              description="Replicate any verified local snapshot from the Local Backups tab or via automated scheduling."
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[840px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Updated</th>
                  <th className="px-4 py-3">Snapshot</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Attempts / Verification</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {replicationHistory.map((rec) => {
                  const canRetry =
                    canCreate &&
                    (rec.status === 'failed' || rec.status === 'interrupted') &&
                    rec.attempts < rec.maxAttempts;
                  return (
                    <tr key={rec.replicationId} data-testid={`replication-row-${rec.replicationId}`}>
                      <td className="px-4 py-3 tabular-nums text-slate-600 dark:text-slate-400">
                        {new Date(rec.updatedAt).toLocaleString()}
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {rec.fileName}
                        </div>
                        <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {rec.artifactKey}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator
                          label={
                            rec.status === 'verified'
                              ? 'Verified'
                              : rec.status === 'uploading'
                                ? 'Uploading'
                                : rec.status === 'verifying'
                                  ? 'Verifying'
                                  : rec.status === 'interrupted'
                                    ? 'Interrupted'
                                    : rec.status === 'failed'
                                      ? 'Failed'
                                      : 'Eligible'
                          }
                          tone={
                            rec.status === 'verified'
                              ? 'success'
                              : rec.status === 'uploading' || rec.status === 'verifying'
                                ? 'info'
                                : rec.status === 'interrupted'
                                  ? 'warning'
                                  : 'danger'
                          }
                        />
                      </td>
                      <td className="px-4 py-3 text-[11px] text-slate-600 dark:text-slate-400">
                        <div className="font-mono">
                          Attempt {rec.attempts}/{rec.maxAttempts}
                          {rec.remoteSha256 ? ` · SHA-256 ${rec.remoteSha256.slice(0, 12)}…` : ''}
                        </div>
                        {rec.errorMessage ? (
                          <div className="mt-0.5 text-red-700 dark:text-red-400">
                            {rec.errorMessage}
                          </div>
                        ) : rec.verifiedAt ? (
                          <div className="mt-0.5 flex items-center gap-1 text-emerald-700 dark:text-emerald-400">
                            <CheckCircle2 className="h-3 w-3 shrink-0" />
                            <span>Verified {new Date(rec.verifiedAt).toLocaleString()}</span>
                          </div>
                        ) : null}
                      </td>
                      <td className="px-4 py-3 text-right">
                        {canRetry ? (
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={retryingId === rec.replicationId}
                            icon={<CloudUpload className="h-3.5 w-3.5" />}
                            onClick={() => void handleRetryReplication(rec)}
                          >
                            Retry
                          </Button>
                        ) : (
                          <span className="text-[11px] text-slate-400">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>
    </div>
  );
}
