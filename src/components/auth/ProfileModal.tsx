import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  KeyRound,
  LogOut,
  Monitor,
  ShieldCheck,
  Trash2,
  User,
} from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import type { IamSessionSummaryDto } from '../admin/adminTypes';
import { Badge, Button, Input, Modal, StatusIndicator } from '../ui';

type ProfileSection = 'profile' | 'password' | 'sessions';

export function ProfileModal() {
  const {
    user,
    authHeaders,
    profileModalOpen,
    closeProfileModal,
    updateProfile,
    changePassword,
    signOut,
    submitting,
  } = useAuth();

  const [section, setSection] = useState<ProfileSection>('profile');
  const [displayName, setDisplayName] = useState(user?.displayName ?? '');
  const [email, setEmail] = useState(user?.email ?? '');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [sessions, setSessions] = useState<IamSessionSummaryDto[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (profileModalOpen && user) {
      setDisplayName(user.displayName);
      setEmail(user.email ?? '');
      setFeedback(null);
      setError(null);
    }
  }, [profileModalOpen, user]);

  const fetchOwnSessions = useCallback(async () => {
    if (!authHeaders || !user) return;
    setLoadingSessions(true);
    try {
      const resp = await fetch('/api/auth/me/sessions', {
        credentials: 'include',
        headers: authHeaders,
      });
      if (resp.ok) {
        const data = await resp.json();
        setSessions(Array.isArray(data.sessions) ? data.sessions : []);
      }
    } catch {
      // Ignore transient error
    } finally {
      setLoadingSessions(false);
    }
  }, [authHeaders, user]);

  useEffect(() => {
    if (profileModalOpen && section === 'sessions') {
      void fetchOwnSessions();
    }
  }, [profileModalOpen, section, fetchOwnSessions]);

  if (!user) return null;

  const handleProfileSave = async (e: FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setError(null);
    const res = await updateProfile({
      displayName: displayName.trim(),
      email: email.trim() ? email.trim() : null,
    });
    if (res.ok) {
      setFeedback('Profile details updated.');
    } else {
      setError(res.error || 'Unable to update profile.');
    }
  };

  const handlePasswordChange = async (e: FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setError(null);
    if (newPassword !== confirmPassword) {
      setError('New password and confirmation do not match.');
      return;
    }
    const res = await changePassword(currentPassword, newPassword);
    if (res.ok) {
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setFeedback('Password changed and active session rotated.');
    } else {
      setError(res.error || 'Unable to update password.');
    }
  };

  const handleRevokeOwnSession = async (sessionId: string) => {
    if (!authHeaders) return;
    setRevokingId(sessionId);
    setFeedback(null);
    setError(null);
    try {
      const resp = await fetch(`/api/auth/me/sessions/${encodeURIComponent(sessionId)}`, {
        method: 'DELETE',
        credentials: 'include',
        headers: authHeaders,
      });
      if (!resp.ok) {
        const data = await resp.json().catch(() => ({}));
        setError(data?.error || 'Failed to revoke session.');
        return;
      }
      if (sessionId === user.sessionId) {
        await signOut();
        return;
      }
      setFeedback('Session revoked.');
      await fetchOwnSessions();
    } finally {
      setRevokingId(null);
    }
  };

  return (
    <Modal
      open={profileModalOpen}
      onClose={closeProfileModal}
      maxWidth="max-w-2xl"
      title="Account & Security Settings"
      description={`Signed in as ${user.displayName} (@${user.username})`}
    >
      <div className="space-y-5" data-testid="profile-modal">
        {/* Section Switcher */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div className="flex flex-wrap gap-1.5">
            {(
              [
                ['profile', 'Profile & Roles', User],
                ['password', 'Change Password', KeyRound],
                ['sessions', 'Active Sessions', Monitor],
              ] as const
            ).map(([id, label, Icon]) => (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setSection(id);
                  setFeedback(null);
                  setError(null);
                }}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  section === id
                    ? 'bg-blue-600/10 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300'
                    : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{label}</span>
              </button>
            ))}
          </div>
          <Button
            variant="danger"
            size="sm"
            icon={<LogOut className="h-3.5 w-3.5" />}
            data-testid="profile-signout-btn"
            onClick={() => void signOut()}
          >
            Sign Out
          </Button>
        </div>

        {feedback && (
          <div
            role="status"
            className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900 dark:border-emerald-800/60 dark:bg-emerald-950/30 dark:text-emerald-200"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            <span>{feedback}</span>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
          >
            {error}
          </div>
        )}

        {section === 'profile' && (
          <div className="space-y-5">
            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 text-xs dark:border-slate-800 dark:bg-[#0D1424]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                  <ShieldCheck className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                  <span>Assigned Roles &amp; Effective Permissions</span>
                </div>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  {user.permissions.length} permission{user.permissions.length === 1 ? '' : 's'}
                </span>
              </div>
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {user.roles.map((role) => (
                  <Badge key={role.id} tone={role.slug === 'super_admin' ? 'info' : 'neutral'}>
                    {role.name}
                  </Badge>
                ))}
              </div>
              <details className="mt-3">
                <summary className="cursor-pointer font-medium text-blue-600 hover:underline dark:text-blue-400">
                  Inspect effective permission keys
                </summary>
                <div className="mt-2 flex max-h-36 flex-wrap gap-1 overflow-y-auto rounded border border-slate-200 bg-white p-2 dark:border-slate-800 dark:bg-[#111827]">
                  {user.permissions.map((perm) => (
                    <span
                      key={perm}
                      className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                    >
                      {perm}
                    </span>
                  ))}
                </div>
              </details>
            </div>

            <form onSubmit={handleProfileSave} className="space-y-3.5">
              <div className="grid gap-3.5 sm:grid-cols-2">
                <Input
                  id="profile-username"
                  label="Username"
                  value={user.username}
                  disabled
                />
                <Input
                  id="profile-display-name"
                  label="Display Name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  required
                />
              </div>
              <Input
                id="profile-email"
                label="Email Address"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@organization.local"
              />
              <div className="flex justify-end gap-2 pt-1">
                <Button variant="secondary" size="sm" onClick={closeProfileModal}>
                  Close
                </Button>
                <Button type="submit" variant="primary" size="sm" loading={submitting}>
                  Save Profile
                </Button>
              </div>
            </form>
          </div>
        )}

        {section === 'password' && (
          <form onSubmit={handlePasswordChange} className="space-y-3.5">
            <Input
              id="profile-current-password"
              label="Current Password"
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              required
              autoComplete="current-password"
            />
            <div className="grid gap-3.5 sm:grid-cols-2">
              <Input
                id="profile-new-password"
                label="New Strong Password"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
                autoComplete="new-password"
              />
              <Input
                id="profile-confirm-password"
                label="Confirm New Password"
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
                autoComplete="new-password"
              />
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Minimum 12 characters with uppercase, lowercase, number, and special symbol. Changing
              your password revokes all other active sessions and rotates your current session.
            </p>
            <div className="flex justify-end gap-2 pt-1">
              <Button variant="secondary" size="sm" onClick={closeProfileModal}>
                Close
              </Button>
              <Button type="submit" variant="primary" size="sm" loading={submitting}>
                Update Password
              </Button>
            </div>
          </form>
        )}

        {section === 'sessions' && (
          <div className="space-y-3">
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Active sessions for <span className="font-mono">{user.username}</span>. Raw session
              tokens are never persisted or displayed.
            </div>
            {loadingSessions ? (
              <div className="py-6 text-center text-xs text-slate-500">Loading sessions…</div>
            ) : sessions.length === 0 ? (
              <div className="py-6 text-center text-xs text-slate-500">No active sessions.</div>
            ) : (
              <div className="divide-y divide-slate-200 rounded-lg border border-slate-200 text-xs dark:divide-slate-800 dark:border-slate-800">
                {sessions.map((s) => (
                  <div
                    key={s.id}
                    className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5"
                  >
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2 font-mono text-slate-900 dark:text-slate-100">
                        <span>{s.id.slice(0, 12)}…</span>
                        {s.isCurrent && <Badge tone="info">Current</Badge>}
                        <StatusIndicator
                          label={s.isActive ? 'Active' : 'Revoked'}
                          tone={s.isActive ? 'success' : 'neutral'}
                        />
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        IP: {s.ipAddress || 'local'} · Issued:{' '}
                        {new Date(s.issuedAt).toLocaleString()} · Expires:{' '}
                        {new Date(s.expiresAt).toLocaleString()}
                      </div>
                    </div>
                    {s.isActive && (
                      <Button
                        variant="ghost"
                        size="sm"
                        loading={revokingId === s.id}
                        icon={<Trash2 className="h-3.5 w-3.5" />}
                        onClick={() => void handleRevokeOwnSession(s.id)}
                        className="text-red-600 hover:text-red-700 dark:text-red-400"
                      >
                        {s.isCurrent ? 'Sign Out' : 'Revoke'}
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}
