import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { Button, Input, Modal } from '../ui';
import type { BackupEntryDto, RestorePreflightDto } from './adminTypes';

interface RestoreSuccessPayload {
  restored: true;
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
    integrationCounts?: {
      aiProviders: number;
      slackIntegrations: number;
      splunkHecIntegrations: number;
      splunkEsIntegrations: number;
      connectionProfiles: number;
      pendingWebhookDeliveries: number;
    };
  };
}

interface BackupRestoreModalProps {
  target: BackupEntryDto | null;
  authHeaders: Record<string, string> | null;
  onInvalidateSession: () => void;
  onClose: () => void;
  onRestored: (result: RestoreSuccessPayload) => void;
}

export function BackupRestoreModal({
  target,
  authHeaders,
  onInvalidateSession,
  onClose,
  onRestored,
}: BackupRestoreModalProps) {
  const [preflightLoading, setPreflightLoading] = useState<boolean>(false);
  const [preflight, setPreflight] = useState<RestorePreflightDto | null>(null);
  const [preflightError, setPreflightError] = useState<string | null>(null);
  const [confirmPhrase, setConfirmPhrase] = useState<string>('');
  const [restoring, setRestoring] = useState<boolean>(false);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [verifiedResult, setVerifiedResult] = useState<RestoreSuccessPayload | null>(null);

  const runPreflight = useCallback(async () => {
    if (!target || !authHeaders) return;
    setPreflightLoading(true);
    setPreflightError(null);
    setPreflight(null);
    setRestoreError(null);
    setVerifiedResult(null);
    setConfirmPhrase('');
    try {
      const resp = await fetch(
        `/api/ops/backups/${encodeURIComponent(target.fileName)}/preflight`,
        {
          method: 'POST',
          headers: authHeaders,
        }
      );
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data?.error || 'Unable to run restore preflight checks.');
      }
      setPreflight(data.preflight as RestorePreflightDto);
    } catch (err) {
      setPreflightError(
        err instanceof Error ? err.message : 'Restore preflight validation failed.'
      );
    } finally {
      setPreflightLoading(false);
    }
  }, [target, authHeaders, onInvalidateSession]);

  useEffect(() => {
    if (target) {
      void runPreflight();
    }
  }, [target, runPreflight]);

  if (!target) return null;

  const canSubmit =
    Boolean(preflight?.ready) &&
    !preflightLoading &&
    !restoring &&
    !verifiedResult &&
    confirmPhrase.trim() === 'CONFIRM_RESTORE';

  const handleConfirmRestore = async () => {
    if (!authHeaders || !target || !canSubmit) return;
    setRestoring(true);
    setRestoreError(null);
    try {
      const resp = await fetch(
        `/api/ops/backups/${encodeURIComponent(target.fileName)}/restore`,
        {
          method: 'POST',
          headers: {
            ...authHeaders,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ confirmPhrase: confirmPhrase.trim() }),
        }
      );
      if (resp.status === 401) {
        onInvalidateSession();
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        setRestoreError(
          data?.error || 'Database restore failed and was automatically rolled back.'
        );
        return;
      }
      const payload = data as RestoreSuccessPayload;
      setVerifiedResult(payload);
      onRestored(payload);
    } catch (err) {
      setRestoreError(
        err instanceof Error ? err.message : 'Network error during database restore.'
      );
    } finally {
      setRestoring(false);
    }
  };

  return (
    <Modal
      open={Boolean(target)}
      onClose={() => {
        if (!restoring) onClose();
      }}
      title={
        verifiedResult
          ? 'Restore Completed & Verified'
          : 'Controlled Database Restore Preflight'
      }
      description={
        verifiedResult
          ? 'The live SQLite database has been atomically swapped, reopened, and verified.'
          : 'SoVaEye validates manifest integrity, SHA-256 checksum, schema compatibility, IAM consistency, and SecretVault key decryption before modifying the live database.'
      }
      maxWidth="max-w-2xl"
      footer={
        verifiedResult ? (
          <Button
            variant="primary"
            size="sm"
            data-testid="restore-verified-done-btn"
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
              data-testid="confirm-restore-submit-btn"
              loading={restoring}
              disabled={!canSubmit}
              onClick={() => void handleConfirmRestore()}
            >
              Execute Verified Restore
            </Button>
          </>
        )
      }
    >
      <div className="space-y-3.5 text-xs">
        <div className="rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 dark:border-slate-800 dark:bg-slate-900/60">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="break-all font-mono font-medium text-slate-900 dark:text-slate-100">
              {target.fileName}
            </span>
            <span className="shrink-0 font-mono text-[11px] text-slate-500 dark:text-slate-400">
              Format v{target.formatVersion ?? '1.0'} · Schema v{target.schemaVersion ?? '?'}
            </span>
          </div>
          <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-400">
            An automatic pre-restore recovery point is created before swapping the live database.
            Background webhook delivery is paused during swap, and zero external connections are
            initiated during post-restore verification.
          </p>
        </div>

        {preflightLoading && (
          <div
            className="flex items-center gap-2 rounded-md border border-slate-200 bg-slate-50 px-3.5 py-3 text-slate-700 dark:border-slate-800 dark:bg-slate-900/40 dark:text-slate-300"
            data-testid="restore-preflight-loading"
          >
            <Loader2 className="h-4 w-4 animate-spin text-blue-500" />
            <span>Running pre-restore integrity, schema, IAM, and SecretVault checks…</span>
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
          <div className="space-y-2" data-testid="restore-preflight-checks">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                Pre-Restore Verification Checklist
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
                    Eligible for Restore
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

            <div className="grid max-h-[340px] grid-cols-1 gap-2 overflow-y-auto pr-0.5 sm:grid-cols-2">
              {preflight.checks.map((check) => (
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
          </div>
        )}

        {restoring && (
          <div
            className="flex items-center gap-2 rounded-md border border-blue-200 bg-blue-50 px-3.5 py-3 text-blue-900 dark:border-blue-900/60 dark:bg-blue-950/30 dark:text-blue-200"
            data-testid="restore-in-progress-banner"
          >
            <Loader2 className="h-4 w-4 animate-spin shrink-0" />
            <span>
              Creating pre-restore recovery point, freezing writes, swapping SQLite atomically,
              and running post-restore verification…
            </span>
          </div>
        )}

        {restoreError && (
          <div
            role="alert"
            data-testid="restore-error-banner"
            className="rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200"
          >
            {restoreError}
          </div>
        )}

        {verifiedResult && (
          <div
            role="status"
            data-testid="restore-verified-summary"
            className="space-y-2 rounded-md border border-emerald-200 bg-emerald-50 p-3.5 text-emerald-950 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200"
          >
            <div className="flex items-center gap-2 font-semibold">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span>Database Restore Verified</span>
            </div>
            <p className="leading-relaxed">{verifiedResult.note}</p>
            <div className="grid grid-cols-2 gap-2 pt-1 font-mono text-[11px]">
              <div>Restore ID: {verifiedResult.restoreId}</div>
              <div>Schema: v{verifiedResult.schemaVersion}</div>
              {verifiedResult.preRestoreFileName && (
                <div className="col-span-2">
                  Pre-restore snapshot: {verifiedResult.preRestoreFileName}
                </div>
              )}
              {verifiedResult.postRestoreSummary?.integrationCounts && (
                <div className="col-span-2 text-emerald-800 dark:text-emerald-300">
                  Integrations verified offline (0 external connections): AI{' '}
                  {verifiedResult.postRestoreSummary.integrationCounts.aiProviders} · Slack{' '}
                  {verifiedResult.postRestoreSummary.integrationCounts.slackIntegrations} ·
                  Splunk HEC{' '}
                  {verifiedResult.postRestoreSummary.integrationCounts.splunkHecIntegrations} ·
                  Splunk ES{' '}
                  {verifiedResult.postRestoreSummary.integrationCounts.splunkEsIntegrations}
                </div>
              )}
            </div>
          </div>
        )}

        {preflight?.ready && !verifiedResult && (
          <Input
            id="confirm-restore-phrase-input"
            label='Type "CONFIRM_RESTORE" to execute atomic restore'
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
