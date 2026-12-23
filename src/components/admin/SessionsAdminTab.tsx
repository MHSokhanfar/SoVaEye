import { useCallback, useEffect, useState } from 'react';
import { Info, LogOut, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  ConfirmDialog,
  DataTableContainer,
  EmptyState,
  ErrorState,
  LoadingSkeleton,
  Panel,
  PanelHeader,
  StatMetric,
  StatusIndicator,
} from '../ui';
import type { IamAuthDiagnosticsDto, IamSessionSummaryDto } from './adminTypes';

function formatRemaining(expiresAt: string): string {
  const diffSec = Math.floor((new Date(expiresAt).getTime() - Date.now()) / 1000);
  if (diffSec <= 0) return 'Expired';
  const hrs = Math.floor(diffSec / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  if (hrs > 0) return `${hrs}h ${mins}m`;
  return `${mins}m`;
}

export function SessionsAdminTab() {
  const { authHeaders, invalidateSession, user } = useAuth();
  const [sessions, setSessions] = useState<IamSessionSummaryDto[]>([]);
  const [diagnostics, setDiagnostics] = useState<IamAuthDiagnosticsDto | null>(null);
  const [includeRevoked, setIncludeRevoked] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmRevokeOthers, setConfirmRevokeOthers] = useState<boolean>(false);
  const [revokingOthers, setRevokingOthers] = useState<boolean>(false);

  const fetchSessions = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const qs = includeRevoked ? '?includeRevoked=true' : '';
      const resp = await fetch(`/api/admin/sessions${qs}`, {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data?.error || 'Unable to load active IAM sessions.');
      }
      setSessions(Array.isArray(data.sessions) ? (data.sessions as IamSessionSummaryDto[]) : []);
      setDiagnostics((data.diagnostics as IamAuthDiagnosticsDto) ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load session diagnostics.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, includeRevoked, invalidateSession]);

  useEffect(() => {
    void fetchSessions();
  }, [fetchSessions]);

  const handleRevokeSession = async (session: IamSessionSummaryDto) => {
    if (!authHeaders) return;
    setBusyId(session.id);
    setFeedback(null);
    try {
      const resp = await fetch(`/api/admin/sessions/${encodeURIComponent(session.id)}`, {
        method: 'DELETE',
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setFeedback(data?.error || 'Failed to revoke session.');
        return;
      }
      if (data.revokedCurrent) {
        invalidateSession();
        return;
      }
      setFeedback(`Revoked session ${session.id.slice(0, 12)}… for @${session.username}.`);
      await fetchSessions();
    } finally {
      setBusyId(null);
    }
  };

  const handleRevokeMyOtherSessions = async () => {
    if (!authHeaders) return;
    setRevokingOthers(true);
    setFeedback(null);
    try {
      const resp = await fetch('/api/admin/sessions/revoke-others', {
        method: 'POST',
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.status === 401) {
        invalidateSession();
        return;
      }
      const data = await resp.json().catch(() => ({}));
      setConfirmRevokeOthers(false);
      setFeedback(
        `Revoked ${data.revokedCount ?? 0} other active session(s) for your account.`
      );
      await fetchSessions();
    } finally {
      setRevokingOthers(false);
    }
  };

  if (loading && !diagnostics) {
    return <LoadingSkeleton rows={4} />;
  }

  if (error) {
    return <ErrorState message={error} onRetry={() => void fetchSessions()} />;
  }

  const activeSessions = sessions.filter((s) => s.isActive);
  const ownOtherActiveCount = activeSessions.filter(
    (s) => s.userId === user?.userId && !s.isCurrent
  ).length;

  return (
    <div className="space-y-5" data-testid="admin-sessions-tab">
      {/* Honest Enterprise IAM Architecture & Scope Notice */}
      <div className="rounded-lg border border-blue-200 bg-blue-50/70 p-4 text-xs text-blue-950 dark:border-blue-900/60 dark:bg-blue-950/25 dark:text-blue-200">
        <div className="flex items-start gap-2.5">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
          <div>
            <div className="font-semibold">
              Enterprise Multi-User IAM &amp; RBAC Session Architecture
            </div>
            <p className="mt-1 leading-relaxed opacity-90">
              Credentials are protected with salted memory-hard{' '}
              <span className="font-mono">scrypt-v1</span> (<span className="font-mono">N=32768</span>
              ). Browser sessions use <span className="font-mono">HttpOnly</span> cookies (
              <span className="font-mono">SameSite=Lax</span> on local HTTP;{' '}
              <span className="font-mono">Secure; SameSite=None; Partitioned</span> over HTTPS) with
              server-stored SHA-256 token digests and in-memory{' '}
              <span className="font-mono">X-CSRF-Token</span> protection. Multi-factor authentication
              (MFA), SAML/OIDC SSO, LDAP/AD, and SCIM are not implemented in this release.
            </p>
          </div>
        </div>
      </div>

      {feedback && (
        <div
          role="status"
          className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200"
        >
          {feedback}
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric
          label="Active Sessions"
          value={diagnostics?.activeSessionCount ?? activeSessions.length}
          subtext={`Session TTL: ${diagnostics?.sessionTtlMinutes ?? 480} min`}
          tone="success"
        />
        <StatMetric
          label="Active Users"
          value={`${diagnostics?.activeUsers ?? 0} / ${diagnostics?.totalUsers ?? 0}`}
          subtext="Multi-user RBAC enabled"
          tone="accent"
        />
        <StatMetric
          label="Roles & Permissions"
          value={`${diagnostics?.totalRoles ?? 7} roles`}
          subtext={`${diagnostics?.totalPermissions ?? 55} granular permissions`}
        />
        <StatMetric
          label="Password Hashing"
          value={diagnostics?.passwordHashAlgorithm ?? 'scrypt-v1'}
          subtext="SHA-256 session digests"
        />
      </div>

      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Multi-User Enterprise Sessions"
            description="Inspect and revoke active sessions across all users. Only opaque session identifiers are shown; raw session cookies and bearer tokens are never persisted."
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <label className="flex cursor-pointer items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400">
                  <input
                    type="checkbox"
                    checked={includeRevoked}
                    onChange={(e) => setIncludeRevoked(e.target.checked)}
                    className="h-3.5 w-3.5 rounded border-slate-300"
                  />
                  <span>Show revoked/expired</span>
                </label>
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<RefreshCw className="h-3.5 w-3.5" />}
                  onClick={() => void fetchSessions()}
                >
                  Refresh
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  disabled={ownOtherActiveCount === 0}
                  icon={<LogOut className="h-3.5 w-3.5" />}
                  onClick={() => setConfirmRevokeOthers(true)}
                >
                  Revoke My Other Sessions ({ownOtherActiveCount})
                </Button>
              </div>
            }
          />
        </div>

        {sessions.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No sessions recorded"
              description="Authenticated user sessions appear here."
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[780px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">User</th>
                  <th className="px-4 py-3">Session ID</th>
                  <th className="px-4 py-3">Source / Method</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Issued / Remaining</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {sessions.map((s) => (
                  <tr key={s.id}>
                    <td className="px-4 py-3">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {s.displayName}
                      </div>
                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        @{s.username}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-800 dark:text-slate-200">
                      <span>{s.id.slice(0, 12)}…</span>
                      {s.isCurrent && (
                        <span className="ml-2">
                          <Badge tone="info">Current</Badge>
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-400">
                      <div className="font-mono text-[11px]">{s.ipAddress || 'local'}</div>
                      <div className="text-[11px]">{s.authMethod}</div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusIndicator
                        label={
                          s.isActive ? 'Active' : s.revokedAt ? 'Revoked' : 'Expired'
                        }
                        tone={s.isActive ? 'success' : s.revokedAt ? 'danger' : 'neutral'}
                      />
                    </td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-400">
                      <div>{new Date(s.issuedAt).toLocaleString()}</div>
                      <div className="font-mono text-[11px] tabular-nums">
                        {s.isActive ? `Expires in ${formatRemaining(s.expiresAt)}` : '—'}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right">
                      {s.isActive ? (
                        <Button
                          variant="ghost"
                          size="sm"
                          loading={busyId === s.id}
                          icon={<Trash2 className="h-3.5 w-3.5" />}
                          onClick={() => void handleRevokeSession(s)}
                          className="text-red-600 hover:text-red-700 dark:text-red-400"
                        >
                          {s.isCurrent ? 'Sign Out' : 'Revoke'}
                        </Button>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>

      <Panel>
        <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
          <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
          <span>
            Per-account brute-force lockout (5 consecutive failures → 15 min lock) and per-IP login
            rate limiting are enforced automatically on <span className="font-mono">/api/auth/login</span>.
          </span>
        </div>
      </Panel>

      <ConfirmDialog
        open={confirmRevokeOthers}
        onClose={() => setConfirmRevokeOthers(false)}
        onConfirm={() => void handleRevokeMyOtherSessions()}
        title="Revoke Your Other Active Sessions"
        description={`This will immediately terminate ${ownOtherActiveCount} other active session(s) for your account while keeping your current session active.`}
        confirmLabel="Revoke Other Sessions"
        destructive
        loading={revokingOthers}
      />
    </div>
  );
}
