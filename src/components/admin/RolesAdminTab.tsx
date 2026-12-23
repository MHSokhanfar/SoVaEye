import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  Copy,
  Lock,
  Plus,
  RefreshCw,
  Save,
  Shield,
  Trash2,
} from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import {
  Badge,
  Button,
  ConfirmDialog,
  ErrorState,
  Input,
  LoadingSkeleton,
  Modal,
  Panel,
  PanelHeader,
  StatMetric,
} from '../ui';
import type { IamPermissionDto, IamRoleDetailDto, IamRoleSummaryDto } from './adminTypes';

const DOMAIN_LABELS: Record<string, string> = {
  users: 'Users & Sessions',
  roles: 'Roles & Permissions',
  assessments: 'Security Assessments',
  findings: 'Findings',
  modules: 'Security Modules',
  infrastructure: 'Infrastructure',
  simulation: 'Simulation Lab',
  integrations: 'Integrations',
  splunk: 'Splunk HEC & CIM',
  slack: 'Slack Integration',
  webhooks: 'Webhooks & Deliveries',
  reports: 'Reports',
  audit: 'Audit & Compliance',
  system: 'Settings, AI, Backups & Ops',
};

export function RolesAdminTab() {
  const { authHeaders, hasPermission, invalidateSession } = useAuth();
  const [roles, setRoles] = useState<IamRoleSummaryDto[]>([]);
  const [permissions, setPermissions] = useState<IamPermissionDto[]>([]);
  const [selectedRoleId, setSelectedRoleId] = useState<string | null>(null);
  const [selectedRoleDetail, setSelectedRoleDetail] = useState<IamRoleDetailDto | null>(null);
  const [draftPermissions, setDraftPermissions] = useState<string[]>([]);
  const [draftName, setDraftName] = useState('');
  const [draftDescription, setDraftDescription] = useState('');

  const [loading, setLoading] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  // Create custom role modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newRoleName, setNewRoleName] = useState('');
  const [newRoleDesc, setNewRoleDesc] = useState('');
  const [newRolePerms, setNewRolePerms] = useState<string[]>([
    'assessments.view',
    'findings.view',
    'reports.view',
  ]);
  const [creating, setCreating] = useState(false);

  // Duplicate role modal
  const [duplicateOpen, setDuplicateOpen] = useState(false);
  const [dupName, setDupName] = useState('');
  const [dupDesc, setDupDesc] = useState('');
  const [duplicating, setDuplicating] = useState(false);

  // Delete role confirm
  const [deleteTarget, setDeleteTarget] = useState<IamRoleDetailDto | null>(null);
  const [deleting, setDeleting] = useState(false);

  const canCreate = hasPermission('roles.create');
  const canUpdate = hasPermission('roles.update');
  const canAssignPerms = hasPermission('roles.assign_permissions');
  const canDelete = hasPermission('roles.delete');

  const fetchRolesAndPerms = useCallback(async () => {
    if (!authHeaders) return;
    setLoading(true);
    setError(null);
    try {
      const [rolesResp, permsResp] = await Promise.all([
        fetch('/api/iam/roles', { credentials: 'include', headers: authHeaders }),
        fetch('/api/iam/permissions', { credentials: 'include', headers: authHeaders }),
      ]);
      if (rolesResp.status === 401 || permsResp.status === 401) {
        invalidateSession();
        return;
      }
      const rolesData = await rolesResp.json().catch(() => ({}));
      const permsData = await permsResp.json().catch(() => ({}));
      if (!rolesResp.ok) {
        throw new Error(rolesData?.error || 'Unable to load roles.');
      }
      const list = Array.isArray(rolesData.roles)
        ? (rolesData.roles as IamRoleSummaryDto[])
        : [];
      setRoles(list);
      setPermissions(Array.isArray(permsData.permissions) ? permsData.permissions : []);
      setSelectedRoleId((prev) =>
        prev && list.some((r) => r.id === prev) ? prev : (list[0]?.id ?? null)
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load roles and permissions.');
    } finally {
      setLoading(false);
    }
  }, [authHeaders, invalidateSession]);

  const fetchRoleDetail = useCallback(
    async (roleId: string) => {
      if (!authHeaders) return;
      setLoadingDetail(true);
      try {
        const resp = await fetch(`/api/iam/roles/${encodeURIComponent(roleId)}`, {
          credentials: 'include',
          headers: authHeaders,
        });
        if (resp.status === 401) {
          invalidateSession();
          return;
        }
        if (resp.ok) {
          const data = await resp.json();
          const detail = data.role as IamRoleDetailDto;
          setSelectedRoleDetail(detail);
          setDraftPermissions(detail.permissions);
          setDraftName(detail.name);
          setDraftDescription(detail.description);
        }
      } finally {
        setLoadingDetail(false);
      }
    },
    [authHeaders, invalidateSession]
  );

  useEffect(() => {
    void fetchRolesAndPerms();
  }, [fetchRolesAndPerms]);

  useEffect(() => {
    if (selectedRoleId) {
      void fetchRoleDetail(selectedRoleId);
    }
  }, [selectedRoleId, fetchRoleDetail]);

  const permissionsByDomain = useMemo(() => {
    const map = new Map<string, IamPermissionDto[]>();
    for (const perm of permissions) {
      const bucket = map.get(perm.domain) ?? [];
      bucket.push(perm);
      map.set(perm.domain, bucket);
    }
    return Array.from(map.entries());
  }, [permissions]);

  const toggleDraftPermission = (key: string) => {
    setDraftPermissions((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const handleSaveCustomRole = async () => {
    if (!authHeaders || !selectedRoleDetail || selectedRoleDetail.isProtected) return;
    setSaving(true);
    setActionError(null);
    setFeedback(null);
    try {
      if (canUpdate) {
        const patchResp = await fetch(
          `/api/iam/roles/${encodeURIComponent(selectedRoleDetail.id)}`,
          {
            method: 'PATCH',
            credentials: 'include',
            headers: { ...authHeaders, 'Content-Type': 'application/json' },
            body: JSON.stringify({
              name: draftName.trim(),
              description: draftDescription.trim(),
            }),
          }
        );
        const patchData = await patchResp.json().catch(() => ({}));
        if (!patchResp.ok) {
          setActionError(patchData?.error || 'Failed to update role details.');
          return;
        }
      }

      if (canAssignPerms) {
        const permResp = await fetch(
          `/api/iam/roles/${encodeURIComponent(selectedRoleDetail.id)}/permissions`,
          {
            method: 'PUT',
            credentials: 'include',
            headers: { ...authHeaders, 'Content-Type': 'application/json' },
            body: JSON.stringify({ permissions: draftPermissions }),
          }
        );
        const permData = await permResp.json().catch(() => ({}));
        if (!permResp.ok) {
          setActionError(permData?.error || 'Failed to save role permissions.');
          return;
        }
      }

      setFeedback(`Saved changes for custom role "${draftName.trim()}".`);
      await fetchRolesAndPerms();
      await fetchRoleDetail(selectedRoleDetail.id);
    } finally {
      setSaving(false);
    }
  };

  const handleCreateCustomRole = async (e: FormEvent) => {
    e.preventDefault();
    if (!authHeaders) return;
    setCreating(true);
    setActionError(null);
    try {
      const resp = await fetch('/api/iam/roles', {
        method: 'POST',
        credentials: 'include',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newRoleName.trim(),
          description: newRoleDesc.trim(),
          permissions: newRolePerms,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setActionError(data?.error || 'Failed to create custom role.');
        return;
      }
      setCreateOpen(false);
      setNewRoleName('');
      setNewRoleDesc('');
      setFeedback(`Created custom role "${data.role.name}".`);
      await fetchRolesAndPerms();
      setSelectedRoleId(data.role.id);
    } finally {
      setCreating(false);
    }
  };

  const handleDuplicateRole = async (e: FormEvent) => {
    e.preventDefault();
    if (!authHeaders || !selectedRoleDetail) return;
    setDuplicating(true);
    setActionError(null);
    try {
      const resp = await fetch(
        `/api/iam/roles/${encodeURIComponent(selectedRoleDetail.id)}/duplicate`,
        {
          method: 'POST',
          credentials: 'include',
          headers: { ...authHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: dupName.trim(),
            description: dupDesc.trim() || undefined,
          }),
        }
      );
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setActionError(data?.error || 'Failed to duplicate role.');
        return;
      }
      setDuplicateOpen(false);
      setFeedback(`Duplicated role as "${data.role.name}".`);
      await fetchRolesAndPerms();
      setSelectedRoleId(data.role.id);
    } finally {
      setDuplicating(false);
    }
  };

  const handleDeleteRole = async () => {
    if (!authHeaders || !deleteTarget) return;
    setDeleting(true);
    setActionError(null);
    try {
      const resp = await fetch(`/api/iam/roles/${encodeURIComponent(deleteTarget.id)}`, {
        method: 'DELETE',
        credentials: 'include',
        headers: authHeaders,
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setActionError(data?.error || 'Failed to delete role.');
        setDeleteTarget(null);
        return;
      }
      const deletedName = deleteTarget.name;
      setDeleteTarget(null);
      setFeedback(`Deleted custom role "${deletedName}".`);
      await fetchRolesAndPerms();
    } finally {
      setDeleting(false);
    }
  };

  if (loading && roles.length === 0) {
    return <LoadingSkeleton rows={5} />;
  }

  if (error) {
    return <ErrorState message={error} onRetry={() => void fetchRolesAndPerms()} />;
  }

  const systemCount = roles.filter((r) => r.isSystem).length;
  const customCount = roles.filter((r) => !r.isSystem).length;

  return (
    <div className="space-y-5" data-testid="admin-roles-tab">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatMetric label="Total Roles" value={roles.length} tone="accent" />
        <StatMetric
          label="Protected System Roles"
          value={systemCount}
          subtext="Immutable built-in roles"
        />
        <StatMetric label="Custom Roles" value={customCount} tone="success" />
        <StatMetric
          label="Granular Permissions"
          value={permissions.length}
          subtext={`${permissionsByDomain.length} functional domains`}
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

      {actionError && !createOpen && !duplicateOpen && (
        <div
          role="alert"
          className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
        >
          {actionError}
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-12">
        {/* Roles List */}
        <Panel padded={false} className="lg:col-span-4">
          <div className="border-b border-slate-200 px-4 py-3.5 dark:border-slate-800">
            <PanelHeader
              title="Roles Catalog"
              actions={
                <div className="flex items-center gap-1.5">
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => void fetchRolesAndPerms()}
                    icon={<RefreshCw className="h-3.5 w-3.5" />}
                    aria-label="Refresh roles"
                  />
                  {canCreate && (
                    <Button
                      variant="primary"
                      size="sm"
                      icon={<Plus className="h-3.5 w-3.5" />}
                      data-testid="create-role-open-btn"
                      onClick={() => {
                        setActionError(null);
                        setFeedback(null);
                        setCreateOpen(true);
                      }}
                    >
                      New Role
                    </Button>
                  )}
                </div>
              }
            />
          </div>
          <ul className="divide-y divide-slate-200 text-xs dark:divide-slate-800">
            {roles.map((r) => {
              const active = r.id === selectedRoleId;
              return (
                <li key={r.id}>
                  <button
                    type="button"
                    data-testid={`role-item-${r.slug}`}
                    onClick={() => {
                      setActionError(null);
                      setFeedback(null);
                      setSelectedRoleId(r.id);
                    }}
                    className={`flex w-full items-start justify-between gap-2 px-4 py-3 text-left transition-colors ${
                      active
                        ? 'bg-blue-600/10 text-blue-800 dark:bg-blue-500/15 dark:text-blue-200'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-slate-100">
                        <Shield className="h-3.5 w-3.5 shrink-0 text-blue-600 dark:text-blue-400" />
                        <span className="truncate">{r.name}</span>
                      </div>
                      <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                        {r.permissionCount} perms · {r.userCount} user
                        {r.userCount === 1 ? '' : 's'}
                      </div>
                    </div>
                    <Badge tone={r.isSystem ? 'info' : 'neutral'}>
                      {r.isSystem ? 'System' : 'Custom'}
                    </Badge>
                  </button>
                </li>
              );
            })}
          </ul>
        </Panel>

        {/* Role Permission Matrix Detail */}
        <Panel className="lg:col-span-8">
          {loadingDetail || !selectedRoleDetail ? (
            <LoadingSkeleton rows={6} />
          ) : (
            <div className="space-y-5" data-testid="role-detail-panel">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                      {selectedRoleDetail.name}
                    </h3>
                    {selectedRoleDetail.isProtected ? (
                      <Badge tone="info">Protected System Role</Badge>
                    ) : (
                      <Badge tone="neutral">Custom Role</Badge>
                    )}
                    <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {draftPermissions.length} / {permissions.length} permissions
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    {selectedRoleDetail.description}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {canCreate && (
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={<Copy className="h-3.5 w-3.5" />}
                      data-testid="duplicate-role-btn"
                      onClick={() => {
                        setActionError(null);
                        setDupName(`${selectedRoleDetail.name} Custom`);
                        setDupDesc(selectedRoleDetail.description);
                        setDuplicateOpen(true);
                      }}
                    >
                      Duplicate
                    </Button>
                  )}
                  {!selectedRoleDetail.isProtected && (canUpdate || canAssignPerms) && (
                    <Button
                      variant="primary"
                      size="sm"
                      loading={saving}
                      icon={<Save className="h-3.5 w-3.5" />}
                      data-testid="save-role-btn"
                      onClick={() => void handleSaveCustomRole()}
                    >
                      Save Role
                    </Button>
                  )}
                  {!selectedRoleDetail.isProtected && canDelete && (
                    <Button
                      variant="danger"
                      size="sm"
                      icon={<Trash2 className="h-3.5 w-3.5" />}
                      data-testid="delete-role-btn"
                      onClick={() => setDeleteTarget(selectedRoleDetail)}
                    >
                      Delete
                    </Button>
                  )}
                </div>
              </div>

              {selectedRoleDetail.isProtected ? (
                <div className="flex items-start gap-2.5 rounded-lg border border-blue-200 bg-blue-50/70 p-3 text-xs text-blue-950 dark:border-blue-900/60 dark:bg-blue-950/25 dark:text-blue-200">
                  <Lock className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
                  <span>
                    System roles are immutable to guarantee baseline least-privilege integrity.
                    Click <strong>Duplicate</strong> to clone this role into an editable custom
                    role.
                  </span>
                </div>
              ) : (
                <div className="grid gap-3.5 sm:grid-cols-2">
                  <Input
                    id="edit-role-name"
                    label="Role Name"
                    value={draftName}
                    onChange={(e) => setDraftName(e.target.value)}
                    disabled={!canUpdate}
                  />
                  <Input
                    id="edit-role-desc"
                    label="Description"
                    value={draftDescription}
                    onChange={(e) => setDraftDescription(e.target.value)}
                    disabled={!canUpdate}
                  />
                </div>
              )}

              {/* Grouped Permissions Matrix */}
              <div className="space-y-4">
                {permissionsByDomain.map(([domain, domainPerms]) => (
                  <div
                    key={domain}
                    className="rounded-lg border border-slate-200 p-3.5 dark:border-slate-800"
                  >
                    <div className="mb-2.5 flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {DOMAIN_LABELS[domain] ?? domain}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {domainPerms.filter((p) => draftPermissions.includes(p.key)).length}/
                        {domainPerms.length}
                      </span>
                    </div>
                    <div className="grid gap-2 sm:grid-cols-2">
                      {domainPerms.map((perm) => {
                        const checked = draftPermissions.includes(perm.key);
                        const editable = !selectedRoleDetail.isProtected && canAssignPerms;
                        return (
                          <label
                            key={perm.key}
                            className={`flex items-start gap-2 rounded border px-2.5 py-2 text-xs ${
                              editable ? 'cursor-pointer' : 'cursor-default opacity-90'
                            } ${
                              checked
                                ? 'border-blue-500/50 bg-blue-50/40 dark:border-blue-500/40 dark:bg-blue-950/20'
                                : 'border-slate-200 dark:border-slate-800'
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              disabled={!editable}
                              onChange={() => toggleDraftPermission(perm.key)}
                              className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300"
                            />
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-mono text-[11px] font-medium text-slate-900 dark:text-slate-100">
                                  {perm.key}
                                </span>
                                {perm.isSensitive && <Badge tone="warning">Sensitive</Badge>}
                              </div>
                              <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                                {perm.description}
                              </div>
                            </div>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Panel>
      </div>

      {/* Create Custom Role Modal */}
      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        maxWidth="max-w-2xl"
        title="Create Custom Role"
        description="Define a least-privilege custom role scoped to permissions you hold."
      >
        <form onSubmit={handleCreateCustomRole} className="space-y-4" data-testid="create-role-form">
          <Input
            id="new-role-name"
            label="Role Name"
            value={newRoleName}
            onChange={(e) => setNewRoleName(e.target.value)}
            required
            placeholder="e.g. Splunk SIEM Specialist"
            data-testid="new-role-name"
          />
          <Input
            id="new-role-desc"
            label="Description"
            value={newRoleDesc}
            onChange={(e) => setNewRoleDesc(e.target.value)}
            placeholder="Describe responsibilities for this custom role"
            data-testid="new-role-desc"
          />
          <div>
            <div className="mb-2 text-xs font-medium text-slate-700 dark:text-slate-300">
              Initial Permissions ({newRolePerms.length} selected)
            </div>
            <div className="max-h-56 space-y-2 overflow-y-auto rounded-md border border-slate-200 p-3 dark:border-slate-800">
              {permissions.map((perm) => (
                <label
                  key={perm.key}
                  className="flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-300"
                >
                  <input
                    type="checkbox"
                    checked={newRolePerms.includes(perm.key)}
                    onChange={() =>
                      setNewRolePerms((prev) =>
                        prev.includes(perm.key)
                          ? prev.filter((k) => k !== perm.key)
                          : [...prev, perm.key]
                      )
                    }
                    className="h-3.5 w-3.5 rounded border-slate-300"
                  />
                  <span className="font-mono text-[11px]">{perm.key}</span>
                  <span className="truncate text-[11px] text-slate-500">— {perm.name}</span>
                </label>
              ))}
            </div>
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
            <Button variant="secondary" size="sm" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              loading={creating}
              data-testid="create-role-submit-btn"
            >
              Create Custom Role
            </Button>
          </div>
        </form>
      </Modal>

      {/* Duplicate Role Modal */}
      <Modal
        open={duplicateOpen}
        onClose={() => setDuplicateOpen(false)}
        maxWidth="max-w-lg"
        title={selectedRoleDetail ? `Duplicate "${selectedRoleDetail.name}"` : 'Duplicate Role'}
        description="Creates an editable custom role copying all permissions from the source role."
      >
        <form onSubmit={handleDuplicateRole} className="space-y-4">
          <Input
            id="dup-role-name"
            label="New Custom Role Name"
            value={dupName}
            onChange={(e) => setDupName(e.target.value)}
            required
          />
          <Input
            id="dup-role-desc"
            label="Description"
            value={dupDesc}
            onChange={(e) => setDupDesc(e.target.value)}
          />
          {actionError && (
            <div
              role="alert"
              className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
            >
              {actionError}
            </div>
          )}
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" size="sm" onClick={() => setDuplicateOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" loading={duplicating}>
              Duplicate Role
            </Button>
          </div>
        </form>
      </Modal>

      {/* Delete Role Confirm */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => void handleDeleteRole()}
        title="Delete Custom Role"
        description={
          deleteTarget
            ? `Permanently delete custom role "${deleteTarget.name}"? Roles currently assigned to users cannot be deleted until unassigned.`
            : ''
        }
        confirmLabel="Delete Role"
        destructive
        loading={deleting}
      />
    </div>
  );
}
