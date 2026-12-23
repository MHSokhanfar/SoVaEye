import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  Copy,
  KeyRound,
  LogOut,
  Pencil,
  RefreshCw,
  Shield,
  Trash2,
  UserCheck,
  UserPlus,
  UserX,
} from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  ConfirmDialog,
  DataTableContainer,
  EmptyState,
  ErrorState,
  Input,
  LoadingSkeleton,
  Modal,
  Panel,
  PanelHeader,
  SearchInput,
  Select,
  StatMetric,
  StatusIndicator,
} from '../ui';
import type {
  AdminPasswordResetResultDto,
  IamRoleSummaryDto,
  IamUserSummaryDto,
} from './adminTypes';

export function UsersAdminTab() {
  const { authHeaders, user: currentUser, hasPermission, invalidateSession } = useAuth();
  const [users, setUsers] = useState<IamUserSummaryDto[]>([]);
  const [roles, setRoles] = useState<IamRoleSummaryDto[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [roleFilter, setRoleFilter] = useState('');

  // Create user modal
  const [createOpen, setCreateOpen] = useState(false);
  const [createUsername, setCreateUsername] = useState('');
  const [createDisplayName, setCreateDisplayName] = useState('');
  const [createEmail, setCreateEmail] = useState('');
  const [createPassword, setCreatePassword] = useState('');
  const [createRoleIds, setCreateRoleIds] = useState<string[]>([]);
  const [createMustChange, setCreateMustChange] = useState(true);
  const [submittingCreate, setSubmittingCreate] = useState(false);

  // Edit user modal
  const [editTarget, setEditTarget] = useState<IamUserSummaryDto | null>(null);
  const [editDisplayName, setEditDisplayName] = useState('');
  const [editEmail, setEditEmail] = useState('');
  const [editMustChange, setEditMustChange] = useState(false);
  const [submittingEdit, setSubmittingEdit] = useState(false);

  // Assign roles modal
  const [rolesTarget, setRolesTarget] = useState<IamUserSummaryDto | null>(null);
  const [selectedRoleIds, setSelectedRoleIds] = useState<string[]>([]);
  const [submittingRoles, setSubmittingRoles] = useState(false);

  // Password reset result modal
  const [resetResult, setResetResult] = useState<AdminPasswordResetResultDto | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);

  // Confirm delete / status / revoke dialogs
  const [deleteTarget, setDeleteTarget] = useState<IamUserSummaryDto | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [busyUserId, setBusyUserId] = useState<string | null>(null);

  const canCreate = hasPermission('users.create');
  const canUpdate = hasPermission('users.update');
  const canDisable = hasPermission('users.disable');
  const canDelete = hasPermission('users.delete');
  const canAssignRoles = hasPermission('users.assign_roles');
  const canResetPassword = hasPermission('users.reset_password');
  const canManageSessions = hasPermission('users.sessions.manage');
  const canViewRoles = hasPermission('roles.view');

  const fetchData = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (search.trim()) params.set('search', search.trim());
      if (statusFilter) params.set('status', statusFilter);
      if (roleFilter) params.set('roleId', roleFilter);

      const requests: Promise<Response>[] = [
        fetch(`/api/iam/users?${params.toString()}`, {
          credentials: 'include',
          headers: authHeaders,
        }),
      ];
      if (canViewRoles) {
        requests.push(
          fetch('/api/iam/roles', {
            credentials: 'include',
            headers: authHeaders,
          })
        );
      }

      const [usersResp, rolesResp] = await Promise.all(requests);
      if (usersResp.status === 401 || rolesResp?.status === 401) {
        invalidateSession();
        return;
      }
      const usersData = await usersResp.json().catch(() => ({}));
      if (!usersResp.ok) {
        throw new Error(usersData?.error || 'Unable to load users.');
      }
      setUsers(Array.isArray(usersData.users) ? usersData.users : []);

      if (rolesResp && rolesResp.ok) {
        const rolesData = await rolesResp.json().catch(() => ({}));
        setRoles(Array.isArray(rolesData.roles) ? rolesData.roles : []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load IAM users.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, search, statusFilter, roleFilter, canViewRoles, invalidateSession]);

  useEffect(() => {
    void fetchData();
  }, [fetchData]);

  const toggleInList = (list: string[], id: string): string[] =>
    list.includes(id) ? list.filter((item) => item !== id) : [...list, id];

  const handleOpenCreate = () => {
    setActionError(null);
    setFeedback(null);
    setCreateUsername('');
    setCreateDisplayName('');
    setCreateEmail('');
    setCreatePassword('');
    const viewerRole = roles.find((r) => r.slug === 'viewer');
    setCreateRoleIds(viewerRole ? [viewerRole.id] : []);
    setCreateMustChange(true);
    setCreateOpen(true);
  };

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    if (!authHeaders) return;
    setSubmittingCreate(true);
    setActionError(null);
    try {
      const resp = await fetch('/api/iam/users', {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: createUsername.trim(),
          displayName: createDisplayName.trim(),
          email: createEmail.trim() || null,
          password: createPassword,
          roleIds: createRoleIds,
          mustChangePassword: createMustChange,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setActionError(data?.error || `Failed to create user (HTTP ${resp.status}).`);
        return;
      }
      setCreateOpen(false);
      setCreatePassword('');
      setFeedback(`Created user @${data.user.username}.`);
      await fetchData();
    } finally {
      setSubmittingCreate(false);
    }
  };

  const handleOpenEdit = (u: IamUserSummaryDto) => {
    setActionError(null);
    setFeedback(null);
    setEditTarget(u);
    setEditDisplayName(u.displayName);
    setEditEmail(u.email ?? '');
    setEditMustChange(u.mustChangePassword);
  };

  const handleSaveEdit = async (e: FormEvent) => {
    e.preventDefault();
    if (!authHeaders || !editTarget) return;
    setSubmittingEdit(true);
    setActionError(null);
    try {
      const resp = await fetch(`/api/iam/users/${encodeURIComponent(editTarget.id)}`, {
        method: 'PATCH',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          displayName: editDisplayName.trim(),
          email: editEmail.trim() ? editEmail.trim() : null,
          mustChangePassword: editMustChange,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setActionError(data?.error || 'Failed to update user.');
        return;
      }
      setEditTarget(null);
      setFeedback(`Updated profile for @${data.user.username}.`);
      await fetchData();
    } finally {
      setSubmittingEdit(false);
    }
  };

  const handleOpenAssignRoles = (u: IamUserSummaryDto) => {
    setActionError(null);
    setFeedback(null);
    setRolesTarget(u);
    setSelectedRoleIds(u.roles.map((r) => r.id));
  };

  const handleSaveRoles = async (e: FormEvent) => {
    e.preventDefault();
    if (!authHeaders || !rolesTarget) return;
    setSubmittingRoles(true);
    setActionError(null);
    try {
      const resp = await fetch(`/api/iam/users/${encodeURIComponent(rolesTarget.id)}/roles`, {
        method: 'PUT',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ roleIds: selectedRoleIds }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setActionError(data?.error || 'Failed to update user roles.');
        return;
      }
      setRolesTarget(null);
      setFeedback(`Updated roles for @${data.user.username}.`);
      await fetchData();
    } finally {
      setSubmittingRoles(false);
    }
  };

  const handleToggleStatus = async (u: IamUserSummaryDto) => {
    if (!authHeaders) return;
    setBusyUserId(u.id);
    setActionError(null);
    setFeedback(null);
    const nextStatus = u.status === 'active' ? 'disabled' : 'active';
    try {
      const resp = await fetch(`/api/iam/users/${encodeURIComponent(u.id)}/status`, {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: nextStatus }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setActionError(data?.error || 'Failed to update user status.');
        return;
      }
      setFeedback(
        nextStatus === 'active'
          ? `Enabled account @${u.username} (lockout cleared).`
          : `Disabled account @${u.username} and revoked active sessions.`
      );
      await fetchData();
    } finally {
      setBusyUserId(null);
    }
  };

  const handleAdminResetPassword = async (u: IamUserSummaryDto) => {
    if (!authHeaders) return;
    setBusyUserId(u.id);
    setActionError(null);
    setFeedback(null);
    try {
      const resp = await fetch(`/api/iam/users/${encodeURIComponent(u.id)}/reset-password`, {
        method: 'POST',
        credentials: 'include',
        headers: authHeaders,
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || !data?.reset) {
        setActionError(data?.error || 'Failed to initiate password reset.');
        return;
      }
      setCopiedToken(false);
      setResetResult(data.reset as AdminPasswordResetResultDto);
      await fetchData();
    } finally {
      setBusyUserId(null);
    }
  };

  const handleRevokeAllSessions = async (u: IamUserSummaryDto) => {
    if (!authHeaders) return;
    setBusyUserId(u.id);
    setActionError(null);
    setFeedback(null);
    try {
      const resp = await fetch(
        `/api/iam/users/${encodeURIComponent(u.id)}/sessions/revoke-all`,
        {
          method: 'POST',
          credentials: 'include',
          headers: { ...authHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({ excludeCurrent: u.id === currentUser?.userId }),
        }
      );
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setActionError(data?.error || 'Failed to revoke user sessions.');
        return;
      }
      setFeedback(`Revoked ${data.revokedCount ?? 0} session(s) for @${u.username}.`);
      await fetchData();
    } finally {
      setBusyUserId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!authHeaders || !deleteTarget) return;
    setDeleting(true);
    setActionError(null);
    try {
      const resp = await fetch(`/api/iam/users/${encodeURIComponent(deleteTarget.id)}`, {
        method: 'DELETE',
        credentials: 'include',
        headers: authHeaders,
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setActionError(data?.error || 'Failed to delete user.');
        setDeleteTarget(null);
        return;
      }
      const deletedUsername = deleteTarget.username;
      setDeleteTarget(null);
      setFeedback(`Deleted user @${deletedUsername}.`);
      await fetchData();
    } finally {
      setDeleting(false);
    }
  };

  const handleCopyResetToken = async () => {
    if (!resetResult) return;
    try {
      await navigator.clipboard.writeText(resetResult.resetToken);
      setCopiedToken(true);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  if (loading && users.length === 0) {
    return <LoadingSkeleton rows={5} />;
  }

  if (error) {
    return <ErrorState message={error} onRetry={() => void fetchData()} />;
  }

  const activeCount = users.filter((u) => u.status === 'active').length;
  const lockedOrDisabled = users.filter((u) => u.status !== 'active').length;
  const superAdminCount = users.filter((u) => u.isSuperAdmin && u.status === 'active').length;

  return (
    <div className="space-y-5" data-testid="admin-users-tab">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric label="Total Accounts" value={users.length} tone="accent" />
        <StatMetric label="Active Accounts" value={activeCount} tone="success" />
        <StatMetric
          label="Active Super Admins"
          value={superAdminCount}
          subtext="Last-Super-Admin protected"
        />
        <StatMetric
          label="Disabled / Locked"
          value={lockedOrDisabled}
          tone={lockedOrDisabled > 0 ? 'warning' : 'neutral'}
        />
      </div>

      {feedback && (
        <div
          role="status"
          className="flex items-center gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
          <span>{feedback}</span>
        </div>
      )}

      {actionError && !createOpen && !editTarget && !rolesTarget && (
        <div
          role="alert"
          className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
        >
          {actionError}
        </div>
      )}

      <Panel padded={false}>
        <div className="space-y-4 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Enterprise Users"
            description="Create accounts, assign granular RBAC roles, manage lockouts, rotate credentials via one-time reset tokens, and revoke sessions."
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<RefreshCw className="h-3.5 w-3.5" />}
                  onClick={() => void fetchData()}
                >
                  Refresh
                </Button>
                {canCreate && (
                  <Button
                    variant="primary"
                    size="sm"
                    icon={<UserPlus className="h-3.5 w-3.5" />}
                    data-testid="create-user-open-btn"
                    onClick={handleOpenCreate}
                  >
                    Create User
                  </Button>
                )}
              </div>
            }
          />

          <div className="grid gap-3 sm:grid-cols-3">
            <SearchInput
              value={search}
              onChange={setSearch}
              placeholder="Search username, display name, email..."
              ariaLabel="Search users"
            />
            <Select
              id="users-filter-status"
              aria-label="Filter by account status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="">All Statuses</option>
              <option value="active">Active</option>
              <option value="disabled">Disabled</option>
              <option value="locked">Locked</option>
            </Select>
            <Select
              id="users-filter-role"
              aria-label="Filter by role"
              value={roleFilter}
              onChange={(e) => setRoleFilter(e.target.value)}
            >
              <option value="">All Roles</option>
              {roles.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </Select>
          </div>
        </div>

        {users.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No matching users"
              description="Adjust your search or role filters, or create a new enterprise account."
            />
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[880px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">User</th>
                  <th className="px-4 py-3">Roles</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Sessions</th>
                  <th className="px-4 py-3">Last Login</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {users.map((u) => {
                  const isSelf = u.id === currentUser?.userId;
                  const isBusy = busyUserId === u.id;
                  return (
                    <tr key={u.id} data-testid={`user-row-${u.username}`}>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                          <span>{u.displayName}</span>
                          {isSelf && <Badge tone="info">You</Badge>}
                          {u.mustChangePassword && (
                            <Badge tone="warning">Rotate Password</Badge>
                          )}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          @{u.username}
                          {u.email ? ` · ${u.email}` : ''}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1">
                          {u.roles.length === 0 ? (
                            <span className="text-slate-400">No roles</span>
                          ) : (
                            u.roles.map((r) => (
                              <Badge
                                key={r.id}
                                tone={r.slug === 'super_admin' ? 'info' : 'neutral'}
                              >
                                {r.name}
                              </Badge>
                            ))
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <StatusIndicator
                          label={
                            u.status === 'active'
                              ? 'Active'
                              : u.status === 'locked'
                                ? 'Locked'
                                : 'Disabled'
                          }
                          tone={
                            u.status === 'active'
                              ? 'success'
                              : u.status === 'locked'
                                ? 'warning'
                                : 'danger'
                          }
                        />
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {u.activeSessionCount}
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-400">
                        {u.lastLoginAt ? new Date(u.lastLoginAt).toLocaleString() : 'Never'}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center justify-end gap-1">
                          {canUpdate && (
                            <Button
                              variant="ghost"
                              size="sm"
                              title="Edit profile"
                              onClick={() => handleOpenEdit(u)}
                              icon={<Pencil className="h-3.5 w-3.5" />}
                            >
                              Edit
                            </Button>
                          )}
                          {canAssignRoles && (
                            <Button
                              variant="ghost"
                              size="sm"
                              title="Assign roles"
                              data-testid={`assign-roles-btn-${u.username}`}
                              onClick={() => handleOpenAssignRoles(u)}
                              icon={<Shield className="h-3.5 w-3.5" />}
                            >
                              Roles
                            </Button>
                          )}
                          {canResetPassword && (
                            <Button
                              variant="ghost"
                              size="sm"
                              loading={isBusy}
                              title="Issue one-time password reset token"
                              data-testid={`reset-pw-btn-${u.username}`}
                              onClick={() => void handleAdminResetPassword(u)}
                              icon={<KeyRound className="h-3.5 w-3.5" />}
                            >
                              Reset
                            </Button>
                          )}
                          {canDisable && !isSelf && (
                            <Button
                              variant="ghost"
                              size="sm"
                              loading={isBusy}
                              onClick={() => void handleToggleStatus(u)}
                              icon={
                                u.status === 'active' ? (
                                  <UserX className="h-3.5 w-3.5" />
                                ) : (
                                  <UserCheck className="h-3.5 w-3.5" />
                                )
                              }
                            >
                              {u.status === 'active' ? 'Disable' : 'Enable'}
                            </Button>
                          )}
                          {canManageSessions && u.activeSessionCount > 0 && (
                            <Button
                              variant="ghost"
                              size="sm"
                              loading={isBusy}
                              title="Revoke sessions"
                              onClick={() => void handleRevokeAllSessions(u)}
                              icon={<LogOut className="h-3.5 w-3.5" />}
                            >
                              Revoke
                            </Button>
                          )}
                          {canDelete && !isSelf && (
                            <Button
                              variant="ghost"
                              size="sm"
                              title="Delete user"
                              onClick={() => setDeleteTarget(u)}
                              icon={<Trash2 className="h-3.5 w-3.5" />}
                              className="text-red-600 hover:text-red-700 dark:text-red-400"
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

      {/* Create User Modal */}
      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        maxWidth="max-w-2xl"
        title="Create Enterprise User"
        description="Provision a new account with salted scrypt-v1 credentials and explicit role assignments."
      >
        <form onSubmit={handleCreateUser} className="space-y-4" data-testid="create-user-form">
          <div className="grid gap-3.5 sm:grid-cols-2">
            <Input
              id="create-user-username"
              label="Username"
              value={createUsername}
              onChange={(e) => setCreateUsername(e.target.value)}
              required
              placeholder="e.g. jane.analyst"
              data-testid="create-user-username"
            />
            <Input
              id="create-user-display-name"
              label="Display Name"
              value={createDisplayName}
              onChange={(e) => setCreateDisplayName(e.target.value)}
              required
              placeholder="e.g. Jane Analyst"
              data-testid="create-user-display-name"
            />
          </div>

          <div className="grid gap-3.5 sm:grid-cols-2">
            <Input
              id="create-user-email"
              label="Email Address (Optional)"
              type="email"
              value={createEmail}
              onChange={(e) => setCreateEmail(e.target.value)}
              placeholder="jane@organization.local"
              data-testid="create-user-email"
            />
            <Input
              id="create-user-password"
              label="Initial Strong Password"
              type="password"
              value={createPassword}
              onChange={(e) => setCreatePassword(e.target.value)}
              required
              placeholder="12+ chars, upper, lower, digit, symbol"
              data-testid="create-user-password"
            />
          </div>

          <div>
            <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Assigned Roles
            </div>
            <div className="mt-2 grid gap-2 sm:grid-cols-2">
              {roles.map((r) => {
                const checked = createRoleIds.includes(r.id);
                return (
                  <label
                    key={r.id}
                    className={`flex cursor-pointer items-start gap-2 rounded-md border p-2.5 text-xs transition-colors ${
                      checked
                        ? 'border-blue-500 bg-blue-50/50 dark:border-blue-500/70 dark:bg-blue-950/30'
                        : 'border-slate-200 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => setCreateRoleIds((prev) => toggleInList(prev, r.id))}
                      data-testid={`create-user-role-${r.slug}`}
                      className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300"
                    />
                    <div className="min-w-0">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {r.name}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {r.permissionCount} permissions
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={createMustChange}
              onChange={(e) => setCreateMustChange(e.target.checked)}
              data-testid="create-user-must-change"
              className="h-3.5 w-3.5 rounded border-slate-300"
            />
            <span>Require password change on first sign-in</span>
          </label>

          {actionError && (
            <div
              role="alert"
              className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
            >
              {actionError}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" size="sm" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              loading={submittingCreate}
              data-testid="create-user-submit-btn"
            >
              Create User
            </Button>
          </div>
        </form>
      </Modal>

      {/* Edit User Modal */}
      <Modal
        open={Boolean(editTarget)}
        onClose={() => setEditTarget(null)}
        maxWidth="max-w-lg"
        title={editTarget ? `Edit @${editTarget.username}` : 'Edit User'}
      >
        <form onSubmit={handleSaveEdit} className="space-y-4">
          <Input
            id="edit-user-display-name"
            label="Display Name"
            value={editDisplayName}
            onChange={(e) => setEditDisplayName(e.target.value)}
            required
          />
          <Input
            id="edit-user-email"
            label="Email Address"
            type="email"
            value={editEmail}
            onChange={(e) => setEditEmail(e.target.value)}
          />
          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
            <input
              type="checkbox"
              checked={editMustChange}
              onChange={(e) => setEditMustChange(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-300"
            />
            <span>Force password change on next request</span>
          </label>
          {actionError && (
            <div
              role="alert"
              className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
            >
              {actionError}
            </div>
          )}
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" size="sm" onClick={() => setEditTarget(null)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" loading={submittingEdit}>
              Save Changes
            </Button>
          </div>
        </form>
      </Modal>

      {/* Assign Roles Modal */}
      <Modal
        open={Boolean(rolesTarget)}
        onClose={() => setRolesTarget(null)}
        maxWidth="max-w-2xl"
        title={rolesTarget ? `Assign Roles — @${rolesTarget.username}` : 'Assign Roles'}
        description="Privilege escalation is blocked server-side: non-Super-Admin accounts cannot grant permissions they do not hold."
      >
        <form onSubmit={handleSaveRoles} className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-2">
            {roles.map((r) => {
              const checked = selectedRoleIds.includes(r.id);
              return (
                <label
                  key={r.id}
                  className={`flex cursor-pointer items-start gap-2 rounded-md border p-2.5 text-xs ${
                    checked
                      ? 'border-blue-500 bg-blue-50/50 dark:border-blue-500/70 dark:bg-blue-950/30'
                      : 'border-slate-200 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => setSelectedRoleIds((prev) => toggleInList(prev, r.id))}
                    className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300"
                  />
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      {r.name}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      {r.permissionCount} permissions · {r.isSystem ? 'System' : 'Custom'}
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
          {actionError && (
            <div
              role="alert"
              className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
            >
              {actionError}
            </div>
          )}
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" size="sm" onClick={() => setRolesTarget(null)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" loading={submittingRoles}>
              Update Roles
            </Button>
          </div>
        </form>
      </Modal>

      {/* One-Time Password Reset Result Modal */}
      <Modal
        open={Boolean(resetResult)}
        onClose={() => setResetResult(null)}
        maxWidth="max-w-lg"
        title="One-Time Password Reset Token Issued"
        description="This token is displayed once and stored only as a SHA-256 hash on the server. Deliver it to the user via an out-of-band secure channel."
      >
        {resetResult && (
          <div className="space-y-4 text-xs" data-testid="password-reset-result-modal">
            <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 text-amber-950 dark:border-amber-800/60 dark:bg-amber-950/30 dark:text-amber-200">
              <div className="font-semibold">Account: @{resetResult.username}</div>
              <p className="mt-1">
                Revoked {resetResult.revokedSessions} active session(s). Expires at{' '}
                <span className="font-mono">
                  {new Date(resetResult.expiresAt).toLocaleString()}
                </span>
                .
              </p>
            </div>

            <div>
              <div className="mb-1 font-medium text-slate-700 dark:text-slate-300">
                Single-Use Reset Token
              </div>
              <div className="flex items-center gap-2">
                <code
                  data-testid="issued-reset-token-value"
                  className="flex-1 overflow-x-auto rounded-md border border-slate-200 bg-slate-950 px-3 py-2 font-mono text-[11px] text-emerald-300 dark:border-slate-700"
                >
                  {resetResult.resetToken}
                </code>
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<Copy className="h-3.5 w-3.5" />}
                  onClick={() => void handleCopyResetToken()}
                >
                  {copiedToken ? 'Copied' : 'Copy'}
                </Button>
              </div>
            </div>

            <div className="flex justify-end">
              <Button variant="primary" size="sm" onClick={() => setResetResult(null)}>
                Done
              </Button>
            </div>
          </div>
        )}
      </Modal>

      {/* Delete Confirmation */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => void handleConfirmDelete()}
        title="Delete Enterprise User"
        description={
          deleteTarget
            ? `This will permanently delete @${deleteTarget.username} (${deleteTarget.displayName}), revoke all active sessions, and record an audit event. The last active Super Admin cannot be deleted.`
            : ''
        }
        confirmLabel="Delete User"
        destructive
        loading={deleting}
      />
    </div>
  );
}
