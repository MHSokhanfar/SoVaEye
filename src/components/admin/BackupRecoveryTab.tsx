import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CalendarClock,
  CheckCircle2,
  Cloud,
  CloudUpload,
  DatabaseBackup,
  Download,
  FileCheck2,
  History,
  KeyRound,
  Lock,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { useAuth, useOperatorAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  ErrorState,
  Input,
  LoadingSkeleton,
  Modal,
  Panel,
  PanelHeader,
  StatusIndicator,
  Tabs,
} from '../ui';
import { BackupRestoreModal } from './BackupRestoreModal';
import { BackupSchedulePanel } from './BackupSchedulePanel';
import { BackupRemoteStoragePanel } from './BackupRemoteStoragePanel';
import { RemoteRestoreModal } from './RemoteRestoreModal';
import type {
  BackupEntryDto,
  BackupRetentionEvaluationDto,
  BackupRetentionPolicyDto,
  BackupSchedulerStatusDto,
  BackupSecretVaultCompatibilityDto,
  BackupSecretVaultStatusDto,
  BackupStorageSummaryDto,
  RemoteBackupEntryDto,
  RemoteRetentionPolicyDto,
  RemoteStorageStatusDto,
  ReplicationRecordDto,
  RestoreHistoryEntryDto,
  ScheduledBackupRunDto,
} from './adminTypes';

interface VerificationState {
  valid: boolean;
  sha256: string;
  schemaVersion: number | null;
  formatVersion: string | null;
  missingTables: string[];
  integrityDetails: string[];
  secretVaultCompatibility?: BackupSecretVaultCompatibilityDto;
  error?: string;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function BackupRecoveryTab() {
  const { authHeaders, invalidateSession } = useOperatorAuth();
  const { hasPermission } = useAuth();

  const canCreate = hasPermission('backups.create');
  const canRestore = hasPermission('backups.restore');
  const canManageRetention =
    hasPermission('backups.create') && hasPermission('system.operations.manage');

  const [backups, setBackups] = useState<BackupEntryDto[]>([]);
  const [summary, setSummary] = useState<BackupStorageSummaryDto | null>(null);
  const [vaultStatus, setVaultStatus] = useState<BackupSecretVaultStatusDto | null>(null);
  const [restoreHistory, setRestoreHistory] = useState<RestoreHistoryEntryDto[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Create backup state
  const [creating, setCreating] = useState<boolean>(false);
  const [label, setLabel] = useState<string>('admin-snapshot');

  // Row action state
  const [busyFile, setBusyFile] = useState<string | null>(null);
  const [downloadingFile, setDownloadingFile] = useState<string | null>(null);
  const [verifications, setVerifications] = useState<Record<string, VerificationState>>({});
  const [feedback, setFeedback] = useState<{
    tone: 'success' | 'error';
    text: string;
  } | null>(null);

  // Retention policy state
  const [retentionEnabled, setRetentionEnabled] = useState<boolean>(true);
  const [maxBackupCount, setMaxBackupCount] = useState<string>('20');
  const [maxBackupAgeDays, setMaxBackupAgeDays] = useState<string>('30');
  const [maxStorageMb, setMaxStorageMb] = useState<string>('512');
  const [retentionUpdatedAt, setRetentionUpdatedAt] = useState<string | null>(null);
  const [savingRetention, setSavingRetention] = useState<boolean>(false);
  const [applyingRetention, setApplyingRetention] = useState<boolean>(false);
  const [lastRetentionEval, setLastRetentionEval] =
    useState<BackupRetentionEvaluationDto | null>(null);

  // Stage 9B state
  const [activeSection, setActiveSection] = useState<'local' | 'schedule' | 'remote'>('local');
  const [schedulerStatus, setSchedulerStatus] = useState<BackupSchedulerStatusDto | null>(null);
  const [scheduleHistory, setScheduleHistory] = useState<ScheduledBackupRunDto[]>([]);
  const [remoteStatus, setRemoteStatus] = useState<RemoteStorageStatusDto | null>(null);
  const [remoteInventory, setRemoteInventory] = useState<RemoteBackupEntryDto[]>([]);
  const [remoteInventoryError, setRemoteInventoryError] = useState<string | null>(null);
  const [replicationHistory, setReplicationHistory] = useState<ReplicationRecordDto[]>([]);
  const [replicationInProgress, setReplicationInProgress] = useState<boolean>(false);
  const [activeReplicationBackupId, setActiveReplicationBackupId] = useState<string | null>(null);
  const [remoteRetentionPolicy, setRemoteRetentionPolicy] =
    useState<RemoteRetentionPolicyDto | null>(null);
  const [replicatingFile, setReplicatingFile] = useState<string | null>(null);

  // Modals
  const [restoreTarget, setRestoreTarget] = useState<BackupEntryDto | null>(null);
  const [remoteRestoreTarget, setRemoteRestoreTarget] = useState<RemoteBackupEntryDto | null>(
    null
  );
  const [deleteTarget, setDeleteTarget] = useState<BackupEntryDto | null>(null);
  const [deleting, setDeleting] = useState<boolean>(false);

  const syncRetentionForm = useCallback((policy: BackupRetentionPolicyDto | null) => {
    if (!policy) return;
    setRetentionEnabled(policy.enabled);
    setMaxBackupCount(String(policy.maxBackupCount));
    setMaxBackupAgeDays(String(policy.maxBackupAgeDays));
    setMaxStorageMb(String(Math.max(1, Math.round(policy.maxTotalBytes / (1024 * 1024)))));
    setRetentionUpdatedAt(policy.updatedAt);
  }, []);

  const fetchAll = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const [
        backupsResp,
        historyResp,
        scheduleResp,
        remoteCfgResp,
        remoteHistResp,
        remoteRetResp,
        remoteInvResp,
      ] = await Promise.all([
        fetch('/api/ops/backups', { headers: authHeaders }),
        fetch('/api/ops/backups/restore-history?limit=25', { headers: authHeaders }),
        fetch('/api/ops/backups/schedule?limit=25', { headers: authHeaders }),
        fetch('/api/ops/backups/remote/config', { headers: authHeaders }),
        fetch('/api/ops/backups/remote/history?limit=50', { headers: authHeaders }),
        fetch('/api/ops/backups/remote/retention', { headers: authHeaders }),
        fetch('/api/ops/backups/remote/inventory', { headers: authHeaders }),
      ]);
      if (
        backupsResp.status === 401 ||
        historyResp.status === 401 ||
        scheduleResp.status === 401 ||
        remoteCfgResp.status === 401
      ) {
        invalidateSession();
        return;
      }
      const backupsData = await backupsResp.json();
      if (!backupsResp.ok) {
        throw new Error(backupsData?.error || 'Failed to load backup inventory.');
      }
      setBackups(
        Array.isArray(backupsData.backups)
          ? (backupsData.backups as BackupEntryDto[])
          : []
      );
      setSummary((backupsData.summary as BackupStorageSummaryDto) ?? null);
      setVaultStatus((backupsData.secretVaultStatus as BackupSecretVaultStatusDto) ?? null);
      if (backupsData.retentionPolicy) {
        syncRetentionForm(backupsData.retentionPolicy as BackupRetentionPolicyDto);
      }

      if (historyResp.ok) {
        const historyData = await historyResp.json();
        setRestoreHistory(
          Array.isArray(historyData.history)
            ? (historyData.history as RestoreHistoryEntryDto[])
            : []
        );
      }

      if (scheduleResp.ok) {
        const scheduleData = await scheduleResp.json();
        setSchedulerStatus((scheduleData.status as BackupSchedulerStatusDto) ?? null);
        setScheduleHistory(
          Array.isArray(scheduleData.history)
            ? (scheduleData.history as ScheduledBackupRunDto[])
            : []
        );
      }

      if (remoteCfgResp.ok) {
        const remoteCfgData = await remoteCfgResp.json();
        setRemoteStatus((remoteCfgData.remoteStatus as RemoteStorageStatusDto) ?? null);
        setReplicationInProgress(Boolean(remoteCfgData.replicationInProgress));
        setActiveReplicationBackupId(
          typeof remoteCfgData.activeReplicationBackupId === 'string'
            ? remoteCfgData.activeReplicationBackupId
            : null
        );
      }

      if (remoteHistResp.ok) {
        const remoteHistData = await remoteHistResp.json();
        setReplicationHistory(
          Array.isArray(remoteHistData.history)
            ? (remoteHistData.history as ReplicationRecordDto[])
            : []
        );
      }

      if (remoteRetResp.ok) {
        const remoteRetData = await remoteRetResp.json();
        setRemoteRetentionPolicy(
          (remoteRetData.policy as RemoteRetentionPolicyDto) ?? null
        );
      }

      if (remoteInvResp.ok) {
        const remoteInvData = await remoteInvResp.json();
        setRemoteInventory(
          Array.isArray(remoteInvData.backups)
            ? (remoteInvData.backups as RemoteBackupEntryDto[])
            : []
        );
        setRemoteInventoryError(null);
      } else {
        const remoteInvErr = await remoteInvResp.json().catch(() => ({}));
        setRemoteInventory([]);
        setRemoteInventoryError(
          typeof remoteInvErr?.error === 'string' ? remoteInvErr.error : null
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch backup inventory.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession, syncRetentionForm]);

  useEffect(() => {
    void fetchAll();
  }, [fetchAll]);

  const handleCreateBackup = async () => {
    if (!authHeaders || !canCreate) return;
    setCreating(true);
    setFeedback(null);
    try {
      const resp = await fetch('/api/ops/backup', {
        method: 'POST',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ label: label.trim() || 'operator' }),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback({ tone: 'error', text: data?.error || 'Backup creation failed.' });
        return;
      }
      setLastRetentionEval(null);
      setFeedback({
        tone: 'success',
        text: `Created verified SQLite backup "${data.manifest?.fileName}" (Format v${data.manifest?.formatVersion ?? '2.0'}, SHA-256: ${String(data.manifest?.sha256 ?? '').slice(0, 16)}…).`,
      });
      await fetchAll();
    } finally {
      setCreating(false);
    }
  };

  const handleVerifyBackup = async (entry: BackupEntryDto) => {
    if (!authHeaders) return;
    setBusyFile(entry.fileName);
    setFeedback(null);
    try {
      const resp = await fetch(
        `/api/ops/backups/${encodeURIComponent(entry.fileName)}/verify`,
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
        setFeedback({ tone: 'error', text: data?.error || 'Backup verification failed.' });
        return;
      }
      const ver = data.verification as VerificationState;
      setVerifications((prev) => ({ ...prev, [entry.fileName]: ver }));
      const vaultNote = ver.secretVaultCompatibility
        ? ` · SecretVault: ${ver.secretVaultCompatibility.compatible ? 'Compatible' : 'Key mismatch/missing'}`
        : '';
      setFeedback({
        tone: ver.valid ? 'success' : 'error',
        text: ver.valid
          ? `Backup "${entry.fileName}" passed SHA-256 checksum, schema v${ver.schemaVersion}, and SQLite PRAGMA integrity_check${vaultNote}.`
          : `Backup "${entry.fileName}" failed integrity verification: ${ver.error ?? ver.integrityDetails.join('; ')}`,
      });
    } finally {
      setBusyFile(null);
    }
  };

  const handleReplicateBackup = async (entry: BackupEntryDto) => {
    if (!authHeaders || !canCreate) return;
    setReplicatingFile(entry.fileName);
    setFeedback(null);
    try {
      const resp = await fetch(
        `/api/ops/backups/${encodeURIComponent(entry.fileName)}/replicate`,
        {
          method: 'POST',
          headers: {
            ...authHeaders,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({}),
        }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback({
          tone: 'error',
          text: data?.error || 'Off-site replication failed. Local backup was preserved.',
        });
        await fetchAll();
        return;
      }
      setFeedback({
        tone: 'success',
        text: `Replicated and verified "${entry.fileName}" in off-site storage (SHA-256: ${String(data.replication?.remoteSha256 ?? '').slice(0, 16)}…).`,
      });
      await fetchAll();
    } finally {
      setReplicatingFile(null);
    }
  };

  const handleDownloadBackup = async (entry: BackupEntryDto) => {
    if (!authHeaders || !canRestore) return;
    setDownloadingFile(entry.fileName);
    setFeedback(null);
    try {
      const resp = await fetch(
        `/api/ops/backups/${encodeURIComponent(entry.fileName)}/download`,
        { headers: authHeaders }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      if (!resp.ok) {
        const data = await resp.json().catch(() => ({}));
        setFeedback({
          tone: 'error',
          text: data?.error || 'Unable to download backup artifact.',
        });
        return;
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = entry.fileName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setFeedback({
        tone: 'success',
        text: `Downloaded verified backup "${entry.fileName}" (${formatBytes(entry.sizeBytes)}). Store in access-controlled encrypted off-host storage.`,
      });
    } finally {
      setDownloadingFile(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!authHeaders || !deleteTarget || !canRestore) return;
    setDeleting(true);
    setFeedback(null);
    try {
      const resp = await fetch(
        `/api/ops/backups/${encodeURIComponent(deleteTarget.fileName)}`,
        {
          method: 'DELETE',
          headers: authHeaders,
        }
      );
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback({
          tone: 'error',
          text: data?.error || 'Unable to delete backup artifact.',
        });
        setDeleteTarget(null);
        return;
      }
      setLastRetentionEval(null);
      setFeedback({
        tone: 'success',
        text: `Deleted backup "${deleteTarget.fileName}" and freed ${formatBytes(Number(data.freedBytes ?? 0))}.`,
      });
      setDeleteTarget(null);
      await fetchAll();
    } finally {
      setDeleting(false);
    }
  };

  const handleSaveRetention = async () => {
    if (!authHeaders || !canManageRetention) return;
    const countNum = Number.parseInt(maxBackupCount, 10);
    const ageNum = Number.parseInt(maxBackupAgeDays, 10);
    const mbNum = Number.parseInt(maxStorageMb, 10);
    if (
      !Number.isInteger(countNum) ||
      countNum < 1 ||
      !Number.isInteger(ageNum) ||
      ageNum < 1 ||
      !Number.isInteger(mbNum) ||
      mbNum < 1
    ) {
      setFeedback({
        tone: 'error',
        text: 'Retention thresholds must be positive whole numbers.',
      });
      return;
    }

    setSavingRetention(true);
    setFeedback(null);
    try {
      const resp = await fetch('/api/ops/backups/retention', {
        method: 'PUT',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          enabled: retentionEnabled,
          maxBackupCount: countNum,
          maxBackupAgeDays: ageNum,
          maxTotalBytes: mbNum * 1024 * 1024,
        }),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback({
          tone: 'error',
          text: data?.error || 'Failed to update retention policy.',
        });
        return;
      }
      syncRetentionForm(data.policy as BackupRetentionPolicyDto);
      setFeedback({
        tone: 'success',
        text: `Retention policy saved (max ${countNum} backups, ${ageNum} days, ${mbNum} MB cap).`,
      });
    } finally {
      setSavingRetention(false);
    }
  };

  const handleApplyRetention = async (dryRun: boolean) => {
    if (!authHeaders || (!dryRun && !canRestore)) return;
    setApplyingRetention(true);
    setFeedback(null);
    try {
      const resp = await fetch('/api/ops/backups/retention/apply', {
        method: 'POST',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ dryRun }),
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback({
          tone: 'error',
          text: data?.error || 'Retention evaluation failed.',
        });
        return;
      }
      const evaluation = data.evaluation as BackupRetentionEvaluationDto;
      setLastRetentionEval(evaluation);
      setFeedback({
        tone: 'success',
        text: dryRun
          ? `Retention preview: ${evaluation.deletedFiles.length} backup(s) eligible for removal (${formatBytes(evaluation.freedBytes)}), ${evaluation.retainedCount} retained (latest known-good protected).`
          : `Retention applied: removed ${evaluation.deletedFiles.length} backup(s), freed ${formatBytes(evaluation.freedBytes)}, ${evaluation.retainedCount} retained.`,
      });
      if (!dryRun) {
        await fetchAll();
      }
    } finally {
      setApplyingRetention(false);
    }
  };

  if (loading && backups.length === 0) {
    return <LoadingSkeleton rows={4} />;
  }

  if (error) {
    return <ErrorState message={error} onRetry={() => void fetchAll()} />;
  }

  const maxCapBytes = Math.max(1, Number.parseInt(maxStorageMb, 10) || 512) * 1024 * 1024;
  const totalStoredBytes = summary?.totalBytes ?? backups.reduce((s, b) => s + b.sizeBytes, 0);

  return (
    <div className="space-y-5" data-testid="admin-backup-recovery-tab">
      {feedback && (
        <div
          role={feedback.tone === 'error' ? 'alert' : 'status'}
          data-testid="backup-feedback-banner"
          className={`flex items-start gap-2.5 rounded-lg border px-4 py-3 text-xs ${
            feedback.tone === 'success'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
              : 'border-red-200 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200'
          }`}
        >
          {feedback.tone === 'success' ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
          ) : (
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          )}
          <span>{feedback.text}</span>
        </div>
      )}

      {/* Enterprise Recovery Posture Strip */}
      <div
        className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4"
        data-testid="backup-summary-strip"
      >
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            Latest Known-Good Snapshot
          </div>
          <div className="mt-1 truncate font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
            {summary?.latestKnownGoodFileName ?? 'None yet'}
          </div>
          <div className="mt-0.5 text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
            {summary?.latestKnownGoodCreatedAt
              ? new Date(summary.latestKnownGoodCreatedAt).toLocaleString()
              : 'Create a verified backup to establish RPO'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <CalendarClock className="h-3.5 w-3.5" />
            Automated Schedule
          </div>
          <div className="mt-1 flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <StatusIndicator
              label={
                schedulerStatus?.config.enabled
                  ? `${schedulerStatus.config.frequency === 'weekly' ? 'Weekly' : 'Daily'} Active`
                  : 'Manual Only'
              }
              tone={schedulerStatus?.config.enabled ? 'success' : 'neutral'}
            />
          </div>
          <div className="mt-0.5 truncate text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
            {schedulerStatus?.nextScheduledRunAt
              ? `Next: ${new Date(schedulerStatus.nextScheduledRunAt).toLocaleString()}`
              : 'Configure daily or weekly schedule'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <Cloud className="h-3.5 w-3.5" />
            Off-Site Replication &amp; Storage
          </div>
          <div className="mt-1 flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <StatusIndicator
              label={
                remoteStatus?.enabled && remoteStatus?.configured
                  ? `${remoteInventory.filter((r) => r.verified).length} Verified Off-Site`
                  : remoteStatus?.configured
                    ? 'Configured (Disabled)'
                    : 'Local Disk Only'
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
          <div className="mt-0.5 text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
            Local: {formatBytes(totalStoredBytes)} / {formatBytes(maxCapBytes)} ({summary?.completeBackups ?? backups.length} complete)
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-[#111827]">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <KeyRound className="h-3.5 w-3.5" />
            SecretVault Key Dependency
          </div>
          <div className="mt-1 flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <StatusIndicator
              label={vaultStatus?.valid ? 'Key Active' : 'Key Not Configured'}
              tone={vaultStatus?.valid ? 'success' : 'warning'}
            />
          </div>
          <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
            {vaultStatus?.valid
              ? `fp: ${vaultStatus.keyFingerprint}${vaultStatus.previousKeyConfigured ? ' (+prev)' : ''}`
              : 'Backups never include master key'}
          </div>
        </div>
      </div>

      {/* In-Page Backup & DR Section Switcher (no duplicate top-level nav) */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs
          ariaLabel="Backup and Disaster Recovery views"
          activeId={activeSection}
          onChange={setActiveSection}
          options={[
            { id: 'local', label: 'Local Backups & Restore', count: backups.length },
            { id: 'schedule', label: 'Automated Scheduling', count: scheduleHistory.length },
            {
              id: 'remote',
              label: 'Off-Site Storage & Remote DR',
              count: remoteInventory.length,
            },
          ]}
        />
        {replicationInProgress && (
          <Badge tone="info">
            Replicating {activeReplicationBackupId ?? 'snapshot'}…
          </Badge>
        )}
      </div>

      {activeSection === 'schedule' && (
        <BackupSchedulePanel
          schedulerStatus={schedulerStatus}
          scheduleHistory={scheduleHistory}
          remoteEnabledAndConfigured={Boolean(remoteStatus?.enabled && remoteStatus?.configured)}
          canCreate={canCreate}
          canManageSchedule={canManageRetention}
          authHeaders={authHeaders}
          onInvalidateSession={invalidateSession}
          onFeedback={setFeedback}
          onRefreshAll={fetchAll}
        />
      )}

      {activeSection === 'remote' && (
        <BackupRemoteStoragePanel
          remoteStatus={remoteStatus}
          remoteInventory={remoteInventory}
          remoteInventoryError={remoteInventoryError}
          replicationHistory={replicationHistory}
          replicationInProgress={replicationInProgress}
          activeReplicationBackupId={activeReplicationBackupId}
          remoteRetentionPolicy={remoteRetentionPolicy}
          canCreate={canCreate}
          canRestore={canRestore}
          canManageRemote={canManageRetention}
          authHeaders={authHeaders}
          onInvalidateSession={invalidateSession}
          onFeedback={setFeedback}
          onRefreshAll={fetchAll}
          onSelectRemoteRestore={setRemoteRestoreTarget}
        />
      )}

      {activeSection === 'local' && (
        <>
          {/* Create Verified Backup Panel */}
          <Panel>
        <PanelHeader
          title="Create Verified SQLite WAL Snapshot"
          description="Stages atomically via SQLite online backup API, verifies PRAGMA integrity_check, writes SHA-256 v2.0 manifest, and never includes raw encryption master keys or plaintext credentials."
          actions={
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={() => void fetchAll()}
            >
              Refresh
            </Button>
          }
        />

        {canCreate ? (
          <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end">
            <div className="max-w-xs flex-1">
              <Input
                id="backup-label-input"
                label="Snapshot Label"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="e.g. pre-upgrade"
              />
            </div>
            <Button
              variant="primary"
              size="md"
              data-testid="create-backup-btn"
              loading={creating}
              icon={<DatabaseBackup className="h-4 w-4" />}
              onClick={() => void handleCreateBackup()}
            >
              Create Backup Now
            </Button>
          </div>
        ) : (
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            Read-only access: your role can inspect backup inventory and verify checksums, but
            creating or restoring snapshots requires elevated backup permissions.
          </p>
        )}
      </Panel>

      {/* Backup Inventory Table */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title={`Stored Backup Inventory (${backups.length})`}
            description="Confined to the server backup directory. Latest known-good backup is protected against accidental deletion. Replicate verified snapshots to S3-compatible off-site storage from here or via Automated Scheduling."
          />
        </div>

        {backups.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No backups stored yet"
              description="Create your first verified SQLite snapshot above to establish a recovery point."
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[880px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Backup Artifact</th>
                  <th className="px-4 py-3">Created</th>
                  <th className="px-4 py-3">Format / Schema / Size</th>
                  <th className="px-4 py-3">SHA-256 &amp; Encryption</th>
                  <th className="px-4 py-3">Integrity</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {backups.map((b) => {
                  const ver = verifications[b.fileName];
                  const isPartial = b.status === 'partial' || !b.hasManifest;
                  return (
                    <tr key={b.fileName} data-testid={`backup-row-${b.fileName}`}>
                      <td className="px-4 py-3">
                        <div className="flex items-start gap-2">
                          <Archive className="mt-0.5 h-3.5 w-3.5 shrink-0 text-blue-500" />
                          <div className="min-w-0">
                            <div className="break-all font-mono font-medium text-slate-900 dark:text-slate-100">
                              {b.fileName}
                            </div>
                            <div className="mt-1 flex flex-wrap items-center gap-1.5">
                              {b.isLatestKnownGood && (
                                <Badge tone="success">Latest Good</Badge>
                              )}
                              {isPartial && <Badge tone="warning">Partial</Badge>}
                              {b.isRestoreLocked && <Badge tone="info">Restore Locked</Badge>}
                              {b.manifest && (
                                <span className="text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                                  Pages: {b.manifest.pagesTransferred} · Audit:{' '}
                                  {b.manifest.tableCounts?.audit_events ?? 0} · AI:{' '}
                                  {b.manifest.tableCounts?.ai_providers ?? 0} · Splunk ES:{' '}
                                  {b.manifest.tableCounts?.splunk_es_integrations ?? 0}
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="px-4 py-3 tabular-nums text-slate-600 dark:text-slate-400">
                        {new Date(b.createdAt).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        fmt v{b.formatVersion ?? '?'} · db v{b.schemaVersion ?? '?'} ·{' '}
                        {formatBytes(b.sizeBytes)}
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
                          {b.sha256 ? `${b.sha256.slice(0, 16)}…` : 'No manifest'}
                        </div>
                        <div className="mt-0.5 flex items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400">
                          {b.requiresSecretVaultKey ? (
                            <>
                              <Lock className="h-3 w-3 shrink-0 text-amber-500" />
                              <span>
                                SecretVault key req ({b.encryptedRecordCount ?? 0} secret
                                {b.encryptedRecordCount === 1 ? '' : 's'})
                              </span>
                            </>
                          ) : (
                            <span>No encrypted integration secrets</span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        {ver ? (
                          <StatusIndicator
                            label={ver.valid ? 'Verified OK' : 'Corrupt / Mismatch'}
                            tone={ver.valid ? 'success' : 'danger'}
                          />
                        ) : !isPartial ? (
                          <Badge tone="neutral">Manifest Present</Badge>
                        ) : (
                          <Badge tone="warning">Incomplete</Badge>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={busyFile === b.fileName}
                            data-testid={`verify-backup-${b.fileName}`}
                            icon={<FileCheck2 className="h-3.5 w-3.5" />}
                            onClick={() => void handleVerifyBackup(b)}
                          >
                            Verify
                          </Button>
                          {canCreate && remoteStatus?.enabled && remoteStatus?.configured && (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={isPartial}
                              loading={replicatingFile === b.fileName}
                              data-testid={`replicate-backup-${b.fileName}`}
                              icon={<CloudUpload className="h-3.5 w-3.5" />}
                              onClick={() => void handleReplicateBackup(b)}
                            >
                              Replicate
                            </Button>
                          )}
                          {canRestore && (
                            <Button
                              variant="secondary"
                              size="sm"
                              loading={downloadingFile === b.fileName}
                              data-testid={`download-backup-${b.fileName}`}
                              icon={<Download className="h-3.5 w-3.5" />}
                              onClick={() => void handleDownloadBackup(b)}
                            >
                              Download
                            </Button>
                          )}
                          {canRestore && (
                            <Button
                              variant="danger"
                              size="sm"
                              disabled={isPartial || Boolean(b.isRestoreLocked)}
                              data-testid={`restore-backup-${b.fileName}`}
                              icon={<RotateCcw className="h-3.5 w-3.5" />}
                              onClick={() => setRestoreTarget(b)}
                            >
                              Restore
                            </Button>
                          )}
                          {canRestore && (
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={
                                Boolean(b.isLatestKnownGood) || Boolean(b.isRestoreLocked)
                              }
                              aria-label={`Delete backup ${b.fileName}`}
                              title={
                                b.isLatestKnownGood
                                  ? 'Protected: latest known-good verified backup cannot be deleted'
                                  : b.isRestoreLocked
                                    ? 'Locked by active restore'
                                    : `Delete ${b.fileName}`
                              }
                              data-testid={`delete-backup-${b.fileName}`}
                              icon={<Trash2 className="h-3.5 w-3.5" />}
                              onClick={() => setDeleteTarget(b)}
                            >
                              Delete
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

      {/* Retention & Storage Policy Panel */}
      <Panel data-testid="backup-retention-panel">
        <PanelHeader
          title="Retention & Storage Policy"
          description="Controls local backup count, age, and storage limits. Retention always preserves the latest known-good verified backup and any backup locked by an active restore."
          actions={
            retentionUpdatedAt ? (
              <span className="text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                Updated {new Date(retentionUpdatedAt).toLocaleString()}
              </span>
            ) : undefined
          }
        />

        <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="flex flex-col justify-end">
            <label className="flex cursor-pointer items-center gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs font-medium text-slate-800 dark:border-slate-700 dark:text-slate-200">
              <input
                type="checkbox"
                id="retention-enabled-checkbox"
                checked={retentionEnabled}
                disabled={!canManageRetention}
                onChange={(e) => setRetentionEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>Retention Policy Enabled</span>
            </label>
          </div>
          <Input
            id="retention-max-count-input"
            label="Max Backup Count"
            type="number"
            min={1}
            max={500}
            value={maxBackupCount}
            disabled={!canManageRetention}
            onChange={(e) => setMaxBackupCount(e.target.value)}
          />
          <Input
            id="retention-max-age-input"
            label="Max Backup Age (Days)"
            type="number"
            min={1}
            max={3650}
            value={maxBackupAgeDays}
            disabled={!canManageRetention}
            onChange={(e) => setMaxBackupAgeDays(e.target.value)}
          />
          <Input
            id="retention-max-mb-input"
            label="Max Storage Cap (MB)"
            type="number"
            min={1}
            max={102400}
            value={maxStorageMb}
            disabled={!canManageRetention}
            onChange={(e) => setMaxStorageMb(e.target.value)}
          />
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          {canManageRetention && (
            <Button
              variant="primary"
              size="sm"
              data-testid="save-retention-btn"
              loading={savingRetention}
              icon={<Save className="h-3.5 w-3.5" />}
              onClick={() => void handleSaveRetention()}
            >
              Save Policy
            </Button>
          )}
          <Button
            variant="secondary"
            size="sm"
            data-testid="preview-retention-btn"
            loading={applyingRetention}
            icon={<ShieldCheck className="h-3.5 w-3.5" />}
            onClick={() => void handleApplyRetention(true)}
          >
            Preview Cleanup
          </Button>
          {canRestore && (
            <Button
              variant="danger"
              size="sm"
              data-testid="apply-retention-btn"
              loading={applyingRetention}
              icon={<Trash2 className="h-3.5 w-3.5" />}
              onClick={() => void handleApplyRetention(false)}
            >
              Apply Retention Cleanup
            </Button>
          )}
        </div>

        {lastRetentionEval && (
          <div
            data-testid="retention-eval-summary"
            className="mt-3 rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-[11px] text-slate-700 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-300"
          >
            <span className="font-semibold">
              {lastRetentionEval.dryRun ? 'Dry-Run Preview' : 'Last Enforcement'}:
            </span>{' '}
            {lastRetentionEval.deletedFiles.length} file(s){' '}
            {lastRetentionEval.dryRun ? 'eligible' : 'deleted'} (
            {formatBytes(lastRetentionEval.freedBytes)}), {lastRetentionEval.retainedCount}{' '}
            retained, {lastRetentionEval.protectedBackupIds.length} protected.
          </div>
        )}
      </Panel>

      {/* Durable Recovery & Restore History */}
      <Panel padded={false} data-testid="restore-history-panel">
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title={`Recovery & Restore History (${restoreHistory.length})`}
            description="Persisted in an atomic ledger inside the backup directory so restore audit history survives database rollbacks and restarts."
          />
        </div>

        {restoreHistory.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No restore operations recorded yet"
              description="Every restore attempt—including preflight blocks, rollbacks, and verified completions—appears here."
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[780px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Target Backup</th>
                  <th className="px-4 py-3">Actor</th>
                  <th className="px-4 py-3">Outcome</th>
                  <th className="px-4 py-3">Pre-Restore Snapshot / Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {restoreHistory.map((h) => (
                  <tr key={h.restoreId} data-testid={`restore-history-row-${h.restoreId}`}>
                    <td className="px-4 py-3 tabular-nums text-slate-600 dark:text-slate-400">
                      <div className="flex items-center gap-1.5">
                        <History className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                        <span>{new Date(h.startedAt).toLocaleString()}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-900 dark:text-slate-100">
                      {h.fileName}
                    </td>
                    <td className="px-4 py-3 text-slate-700 dark:text-slate-300">
                      {h.actorId}
                    </td>
                    <td className="px-4 py-3">
                      <StatusIndicator
                        label={
                          h.status === 'succeeded'
                            ? 'Verified Succeeded'
                            : h.status === 'rolled_back'
                              ? 'Rolled Back'
                              : h.status === 'blocked'
                                ? 'Blocked'
                                : h.status === 'in_progress'
                                  ? 'In Progress'
                                  : 'Failed'
                        }
                        tone={
                          h.status === 'succeeded'
                            ? 'success'
                            : h.status === 'rolled_back' || h.status === 'blocked'
                              ? 'warning'
                              : h.status === 'in_progress'
                                ? 'info'
                                : 'danger'
                        }
                      />
                    </td>
                    <td className="px-4 py-3 text-[11px] text-slate-600 dark:text-slate-400">
                      {h.preRestoreFileName ? (
                        <div className="font-mono text-slate-700 dark:text-slate-300">
                          Safety point: {h.preRestoreFileName}
                        </div>
                      ) : null}
                      {h.errorMessage ? (
                        <div className="text-red-700 dark:text-red-400">{h.errorMessage}</div>
                      ) : h.restoredSchemaVersion ? (
                        <div>
                          Schema v{h.restoredSchemaVersion} · SecretVault{' '}
                          {h.secretVaultCompatible ? 'Compatible' : 'N/A'}
                        </div>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>
        </>
      )}

      {/* Preflight-Backed Controlled Restore Modal */}
      <BackupRestoreModal
        target={restoreTarget}
        authHeaders={authHeaders}
        onInvalidateSession={invalidateSession}
        onClose={() => setRestoreTarget(null)}
        onRestored={(res) => {
          setLastRetentionEval(null);
          setFeedback({
            tone: 'success',
            text: res.note,
          });
          void fetchAll();
        }}
      />

      {/* Stage 9B Verified Remote Disaster Recovery Modal */}
      <RemoteRestoreModal
        target={remoteRestoreTarget}
        authHeaders={authHeaders}
        onInvalidateSession={invalidateSession}
        onClose={() => setRemoteRestoreTarget(null)}
        onRestored={(res) => {
          setLastRetentionEval(null);
          setFeedback({
            tone: 'success',
            text: res.note,
          });
          void fetchAll();
        }}
      />

      {/* Delete Backup Confirmation Modal */}
      {deleteTarget && (
        <Modal
          open={Boolean(deleteTarget)}
          onClose={() => {
            if (!deleting) setDeleteTarget(null);
          }}
          title="Delete Stored Backup Artifact"
          description="Permanently removes this backup file and its companion manifest from the local backup directory."
          maxWidth="max-w-md"
          footer={
            <>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setDeleteTarget(null)}
                disabled={deleting}
              >
                Cancel
              </Button>
              <Button
                variant="danger"
                size="sm"
                data-testid="confirm-delete-backup-btn"
                loading={deleting}
                onClick={() => void handleConfirmDelete()}
              >
                Delete Backup
              </Button>
            </>
          }
        >
          <div className="space-y-3 text-xs text-slate-700 dark:text-slate-300">
            <p>
              Are you sure you want to permanently delete{' '}
              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {deleteTarget.fileName}
              </span>{' '}
              ({formatBytes(deleteTarget.sizeBytes)})?
            </p>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              This action is recorded in the audit log and cannot be undone unless an off-host copy
              was archived separately.
            </p>
          </div>
        </Modal>
      )}
    </div>
  );
}
