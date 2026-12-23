import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  CloudDownload,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { Button, Input, Modal } from '../ui';
import type { RemoteBackupEntryDto, RemoteRestorePreflightDto } from './adminTypes';

interface RemoteRestoreSuccessPayload {
  restored: true;
  source?: 'remote';
  restoreId: string;
  fileName: string;
  schemaVersion: number;
  sha256: string;
  preRestoreFileName: string | null;
  note: string;
  postRestoreSummary?: {
    integrityOk: boolean;
    schemaVersion: number;
    externalConnectionsInitiated: false;
  };
}

interface RemoteRestoreModalProps {
  target: RemoteBackupEntryDto | null;
  authHeaders: Record<string, string> | null;
  onInvalidateSession: () => void;
  onClose: () => void;
  onRestored: (result: RemoteRestoreSuccessPayload) => void;
}

export function RemoteRestoreModal({
  target,
  authHeaders,
  onInvalidateSession,
  onClose,
  onRestored,
}: RemoteRestoreModalProps) {
  const [loading, setLoading] = useState<boolean>(false);
  const [preflight, setPreflight] = useState<RemoteRestorePreflightDto | null>(null);
  const [preflightError, setPreflightError] = useState<string | null>(null);
  const [confirmPhrase, setConfirmPhrase] = useState<string>('');
  const [restoring, setRestoring] = useState<boolean>(false);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [verifiedResult, setVerifiedResult] = useState<RemoteRestoreSuccessPayload | null>(null);

  const runRemotePreflight = useCallback(async () => {
    if (!target || !authHeaders) return;
    setLoading(true);
    setPreflightError(null);
    setPreflight(null);
    setRestoreError(null);
    setVerifiedResult(null);
    setConfirmPhrase('');
    try {
      const resp = await fetch(
        `/api/ops/backups/remote/${encodeURIComponent(target.backupId)}/preflight`,
        {
          method: 'POST',
          headers: {
            ...authHeaders,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ fileName: target.fileName }),
        }
      );
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Remote restore preflight validation failed.');
      }
      setPreflight(data.preflight as RemoteRestorePreflightDto);
    } catch (err) {
      setPreflightError(
        err instanceof Error ? err.message : 'Unable to stage and validate remote backup.'
      );
    } finally {
      setLoading(false);
    }
  }, [target, authHeaders, onInvalidateSession]);

  useEffect(() => {
    if (target) {
      void runRemotePreflight();
    }
  }, [target, runRemotePreflight]);

  if (!target) return null;

  const canSubmit =
    Boolean(preflight?.ready) &&
    !loading &&
    !restoring &&
    !verifiedResult &&
    confirmPhrase.trim() === 'CONFIRM_RESTORE';

  const handleConfirmRestore = async () => {
    if (!authHeaders || !target || !canSubmit) return;
    setRestoring(true);
    setRestoreError(null);
    try {
      const resp = await fetch(
        `/api/ops/backups/remote/${encodeURIComponent(target.backupId)}/restore`,
        {
          method: 'POST',
          headers: {
            ...authHeaders,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            fileName: target.fileName,
            confirmPhrase: confirmPhrase.trim(),
          }),
        }
      );
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setRestoreError(
          data?.error || 'Remote disaster recovery restore failed and was rolled back.'
        );
        return;
      }
      const payload = data as RemoteRestoreSuccessPayload;
      setVerifiedResult(payload);
      onRestored(payload);
    } catch (err) {
      setRestoreError(
        err instanceof Error ? err.message : 'Network error during remote restore.'
      );
    } finally {
      setRestoring(false);
    }
  };

  const checks = preflight?.stage9aPreflight?.checks ?? [];

  return (
    <Modal
      open={Boolean(target)}
      onClose={() => {
        if (!restoring) onClose();
      }}
      title={
        verifiedResult
          ? 'Remote Disaster Recovery Completed & Verified'
          : 'Remote Disaster Recovery Restore Preflight'
      }
      description={
        verifiedResult
          ? 'Remote artifact was verified, restored atomically through the transactional restore coordinator, and verified offline with zero automatic external reconnections.'
          : 'Downloads the remote snapshot into a restricted 0700 staging directory, verifies remote and local SHA-256 checksums, SQLite integrity, schema v12, IAM consistency, and SecretVault key compatibility before touching the live database.'
      }
      maxWidth="max-w-2xl"
      footer={
        verifiedResult ? (
          <Button
            variant="primary"
            size="sm"
            data-testid="remote-restore-done-btn"
            onClick={onClose}
          >
            Done
          </Button>
        ) : (
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={onClose}
              disabled={restoring}
            >
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              data-testid="confirm-remote-restore-btn"
              loading={restoring}
              disabled={!canSubmit}
              onClick={() => void handleConfirmRestore()}
            >
              Execute Verified Remote Restore
            </Button>
          </>
        )
      }
    >
      <div className="space-y-3.5 text-xs">
        <div className="rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 dark:border-slate-800 dark:bg-slate-900/60">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 break-all font-mono font-medium text-slate-900 dark:text-slate-100">
              <CloudDownload className="h-3.5 w-3.5 shrink-0 text-blue-500" />
              {target.fileName}
            </span>
            <span className="shrink-0 font-mono text-[11px] text-slate-500 dark:text-slate-400">
              Source: Remote S3 · Backup ID {target.backupId}
            </span>
          </div>
          <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-400">
            Delegates atomically to the transactional restore coordinator after staging verification.
            Automatic pre-restore safety snapshot is created locally, and zero external integrations
            are automatically reconnected post-restore.
          </p>
        </div>

        {loading && (
          <div className="flex items-center gap-2 rounded-md border border-slate-200 bg-slate-50 px-3.5 py-3 text-slate-700 dark:border-slate-800 dark:bg-slate-900/40 dark:text-slate-300">
            <Loader2 className="h-4 w-4 animate-spin text-blue-500" />
            <span>
              Downloading remote artifact into restricted staging directory and running SHA-256,
              SQLite, IAM, and SecretVault verification…
            </span>
          </div>
        )}

        {preflightError && (
          <div
            role="alert"
            className="rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200"
          >
            {preflightError}
          </div>
        )}

        {preflight && !verifiedResult && (
          <div className="space-y-2" data-testid="remote-restore-preflight-checks">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                Remote Staging &amp; Restore Preflight Checks
              </span>
              <span
                className={`inline-flex items-center gap-1 font-medium ${
                  preflight.ready
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-red-700 dark:text-red-400'
                }`}
              >
                {preflight.ready ? (
                  <>
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Eligible for Remote Restore
                  </>
                ) : (
                  <>
                    <ShieldAlert className="h-3.5 w-3.5" />
                    Blocked ({preflight.blockers.length} issue
                    {preflight.blockers.length === 1 ? '' : 's'})
                  </>
                )}
              </span>
            </div>

            {preflight.downloadedSha256 && (
              <div className="rounded-md border border-slate-200 bg-slate-50/70 px-3 py-2 font-mono text-[11px] text-slate-700 dark:border-slate-800 dark:bg-slate-900/40 dark:text-slate-300">
                Verified Remote SHA-256: {preflight.downloadedSha256}
              </div>
            )}

            {preflight.blockers.length > 0 && checks.length === 0 && (
              <div className="space-y-1 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
                {preflight.blockers.map((b, i) => (
                  <div key={i} className="flex items-start gap-1.5">
                    <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>{b}</span>
                  </div>
                ))}
              </div>
            )}

            {checks.length > 0 && (
              <div className="grid max-h-[300px] grid-cols-1 gap-2 overflow-y-auto pr-0.5 sm:grid-cols-2">
                {checks.map((check) => (
                  <div
                    key={check.id}
                    className="flex items-start gap-2 rounded-md border border-slate-200 bg-slate-50/70 px-2.5 py-2 dark:border-slate-800 dark:bg-slate-900/40"
                  >
                    {check.status === 'pass' ? (
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                    ) : check.status === 'warn' ? (
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                    ) : (
                      <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-600 dark:text-red-400" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="font-medium text-slate-900 dark:text-slate-100">
                        {check.label}
                      </div>
                      <div className="mt-0.5 text-[11px] leading-snug text-slate-600 dark:text-slate-400">
                        {check.message}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {restoring && (
          <div className="flex items-center gap-2 rounded-md border border-blue-200 bg-blue-50 px-3.5 py-3 text-blue-900 dark:border-blue-900/60 dark:bg-blue-950/30 dark:text-blue-200">
            <Loader2 className="h-4 w-4 shrink-0 animate-spin" />
            <span>
              Downloading verified remote backup, creating local pre-restore snapshot, swapping
              SQLite atomically, and cleaning temporary staging files…
            </span>
          </div>
        )}

        {restoreError && (
          <div
            role="alert"
            className="rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200"
          >
            {restoreError}
          </div>
        )}

        {verifiedResult && (
          <div
            role="status"
            data-testid="remote-restore-verified-summary"
            className="space-y-2 rounded-md border border-emerald-200 bg-emerald-50 p-3.5 text-emerald-950 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200"
          >
            <div className="flex items-center gap-2 font-semibold">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span>Remote Disaster Recovery Verified (0 External Connections Initiated)</span>
            </div>
            <p className="leading-relaxed">{verifiedResult.note}</p>
            <div className="grid grid-cols-2 gap-2 pt-1 font-mono text-[11px]">
              <div>Restore ID: {verifiedResult.restoreId}</div>
              <div>Schema: v{verifiedResult.schemaVersion}</div>
              {verifiedResult.preRestoreFileName && (
                <div className="col-span-2">
                  Pre-restore safety point: {verifiedResult.preRestoreFileName}
                </div>
              )}
            </div>
          </div>
        )}

        {preflight?.ready && !verifiedResult && (
          <Input
            id="confirm-remote-restore-phrase-input"
            label='Type "CONFIRM_RESTORE" to execute atomic remote disaster recovery'
            value={confirmPhrase}
            onChange={(e) => setConfirmPhrase(e.target.value)}
            placeholder="CONFIRM_RESTORE"
            autoComplete="off"
          />
        )}
      </div>
    </Modal>
  );
}
