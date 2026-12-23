import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  buildVmwareSectionEvidence,
  parseAndValidateVmwareOfflineBundle,
  type ValidatedVmwareBundleEnvelope,
  type VmwareBundleScopeMetadata,
  type VmwareEnvironmentSupportResult,
  type VmwareEvidenceConflict,
  type VmwareVcenterMetadata,
} from './bundleSchema.ts';

export const VMWARE_VCENTER_RBAC_MODULE_ID = 'vmware_vcenter_rbac_sso';
export const VMWARE_VCENTER_RBAC_EVIDENCE_ID = 'vmware_vcenter_sso_rbac';

export interface NormalizedVmwareSsoPasswordPolicy {
  readonly minLength: number | null;
  readonly minSpecialChars: number | null;
  readonly minNumericChars: number | null;
  readonly minUppercaseChars: number | null;
  readonly minLowercaseChars: number | null;
  readonly passwordReuseCount: number | null;
  readonly maxLifetimeDays: number | null;
}

export interface NormalizedVmwareSsoLockoutPolicy {
  readonly maxFailedAttempts: number | null;
  readonly failedAttemptIntervalSeconds: number | null;
  readonly autoUnlockIntervalSeconds: number | null;
}

export interface NormalizedVmwareIdentitySource {
  readonly name: string;
  readonly type: 'local_vsphere' | 'ad_integrated' | 'ad_over_ldap' | 'ad_over_ldaps' | 'oidc_federated' | 'adfs' | 'unknown';
  readonly isDefault: boolean;
  readonly tlsEnabled: boolean | null;
}

export interface NormalizedVmwareVamiAccess {
  readonly sshEnabled: boolean | null;
  readonly bashShellEnabled: boolean | null;
  readonly bashShellTimeoutMinutes: number | null;
  readonly webClientSessionTimeoutMinutes: number | null;
}

export interface NormalizedVmwareRoleDefinition {
  readonly roleId: string;
  readonly name: string;
  readonly isSystem: boolean | null;
  readonly privileges: readonly string[] | null;
  readonly privilegeCount: number | null;
}

export interface NormalizedVmwarePermissionAssignment {
  readonly principal: string;
  readonly isGroup: boolean | null;
  readonly roleId: string | null;
  readonly roleName: string;
  readonly entityId: string;
  readonly entityName: string;
  readonly entityType: 'Global' | 'RootFolder' | 'Datacenter' | 'Cluster' | 'Host' | 'Folder' | 'VM' | 'Datastore' | 'Network' | 'Unknown';
  readonly propagate: boolean | null;
  readonly principalDisabled: boolean | null;
  readonly principalOrphaned: boolean | null;
  readonly lastActivityDaysAgo: number | null;
}

export interface NormalizedVmwareVcenterRbacSsoEvidence {
  readonly status: string;
  readonly ssoDomain: string | null;
  readonly passwordPolicy: NormalizedVmwareSsoPasswordPolicy | null;
  readonly lockoutPolicy: NormalizedVmwareSsoLockoutPolicy | null;
  readonly identitySources: readonly NormalizedVmwareIdentitySource[] | null;
  readonly vamiAccess: NormalizedVmwareVamiAccess | null;
  readonly roles: readonly NormalizedVmwareRoleDefinition[] | null;
  readonly permissions: readonly NormalizedVmwarePermissionAssignment[] | null;
  readonly rolesTruncated: boolean;
  readonly permissionsTruncated: boolean;
}

export const BUILTIN_VMWARE_SYSTEM_ROLE_NAMES = new Set([
  'admin',
  'administrator',
  'readonly',
  'noaccess',
  'anonymous',
  'view',
  'virtualmachineuser',
  'virtualmachinepoweruser',
  'virtualmachineconsoleuser',
  'resourcepooladministrator',
  'vmwareconsolidatedbackupuser',
  'datastoreconsumer',
  'networkconsumer',
  'contentlibraryadministrator',
  'tagadmin',
]);

const HIGH_RISK_ADMIN_PRIVILEGES = new Set([
  'authorization.modifypermissions',
  'authorization.modifyroles',
  'authorization.reassignrolepermissions',
  'global.settings',
  'global.licenses',
  'global.scriptaction',
  'host.config.authenticationstore',
  'host.config.settings',
  'host.config.systemmanagement',
  'host.config.netservice',
  'host.local.manageusergroups',
  'sessions.terminatesession',
  'cryptographer.managekeys',
  'cryptographer.managekms',
  'system.anonymous',
]);

const BROAD_UNTRUSTED_PRINCIPALS = new Set([
  'everyone',
  'authenticated users',
  'domain users',
  'vsphere.local\\everyone',
  'vsphere.local\\users',
  'anonymous',
]);

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  return t ? t.slice(0, maxLen) : null;
}

function normalizeEntityType(
  v: unknown
): NormalizedVmwarePermissionAssignment['entityType'] {
  if (typeof v !== 'string') return 'Unknown';
  const n = v.trim().toLowerCase();
  if (n === 'global' || n === 'globalroot') return 'Global';
  if (n === 'rootfolder' || n === 'folder-group-d1' || n === 'root') return 'RootFolder';
  if (n === 'datacenter') return 'Datacenter';
  if (n === 'cluster' || n === 'clustercomputeresource') return 'Cluster';
  if (n === 'host' || n === 'hostsystem') return 'Host';
  if (n === 'folder') return 'Folder';
  if (n === 'vm' || n === 'virtualmachine') return 'VM';
  if (n === 'datastore') return 'Datastore';
  if (n === 'network' || n === 'distributedvirtualportgroup') return 'Network';
  return 'Unknown';
}

function normalizeIdentitySourceType(
  v: unknown
): NormalizedVmwareIdentitySource['type'] {
  if (typeof v !== 'string') return 'unknown';
  const n = v.trim().toLowerCase();
  if (n === 'local_vsphere' || n === 'localos' || n === 'vsphere.local') return 'local_vsphere';
  if (n === 'ad_integrated' || n === 'iwa') return 'ad_integrated';
  if (n === 'ad_over_ldaps' || n === 'ldaps') return 'ad_over_ldaps';
  if (n === 'ad_over_ldap' || n === 'ldap') return 'ad_over_ldap';
  if (n === 'oidc_federated' || n === 'oidc' || n === 'okta' || n === 'entra_id') return 'oidc_federated';
  if (n === 'adfs') return 'adfs';
  return 'unknown';
}

export function normalizeVmwareVcenterRbacSsoEvidence(
  rawSection: Record<string, unknown>
): NormalizedVmwareVcenterRbacSsoEvidence {
  const rawPwd =
    rawSection.passwordPolicy && typeof rawSection.passwordPolicy === 'object' && !Array.isArray(rawSection.passwordPolicy)
      ? (rawSection.passwordPolicy as Record<string, unknown>)
      : null;

  const rawLock =
    rawSection.lockoutPolicy && typeof rawSection.lockoutPolicy === 'object' && !Array.isArray(rawSection.lockoutPolicy)
      ? (rawSection.lockoutPolicy as Record<string, unknown>)
      : null;

  const rawVami =
    rawSection.vamiAccess && typeof rawSection.vamiAccess === 'object' && !Array.isArray(rawSection.vamiAccess)
      ? (rawSection.vamiAccess as Record<string, unknown>)
      : null;

  const identitySources: NormalizedVmwareIdentitySource[] | null = Array.isArray(rawSection.identitySources)
    ? rawSection.identitySources
        .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object' && !Array.isArray(s)))
        .slice(0, 30)
        .map((sr) => ({
          name: asNullableStr(sr.name, 128) ?? 'unnamed-source',
          type: normalizeIdentitySourceType(sr.type),
          isDefault: Boolean(sr.isDefault),
          tlsEnabled: asNullableBool(sr.tlsEnabled),
        }))
    : null;

  const roles: NormalizedVmwareRoleDefinition[] | null = Array.isArray(rawSection.roles)
    ? rawSection.roles
        .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object' && !Array.isArray(r)))
        .slice(0, 250)
        .map((rr, idx) => {
          const privileges = Array.isArray(rr.privileges)
            ? rr.privileges
                .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
                .slice(0, 400)
                .map((p) => p.trim().slice(0, 96))
            : null;
          return {
            roleId: asNullableStr(rr.roleId, 64) ?? `role-${idx + 1}`,
            name: asNullableStr(rr.name, 128) ?? `UnnamedRole-${idx + 1}`,
            isSystem: asNullableBool(rr.isSystem),
            privileges,
            privilegeCount: asNullableInt(rr.privilegeCount) ?? (privileges ? privileges.length : null),
          };
        })
    : null;

  const permissions: NormalizedVmwarePermissionAssignment[] | null = Array.isArray(rawSection.permissions)
    ? rawSection.permissions
        .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === 'object' && !Array.isArray(p)))
        .slice(0, 500)
        .map((pr, idx) => ({
          principal: asNullableStr(pr.principal, 160) ?? `unknown-principal-${idx + 1}`,
          isGroup: asNullableBool(pr.isGroup),
          roleId: asNullableStr(pr.roleId, 64),
          roleName: asNullableStr(pr.roleName, 128) ?? 'UnknownRole',
          entityId: asNullableStr(pr.entityId, 96) ?? `entity-${idx + 1}`,
          entityName: asNullableStr(pr.entityName, 128) ?? 'UnknownEntity',
          entityType: normalizeEntityType(pr.entityType),
          propagate: asNullableBool(pr.propagate),
          principalDisabled: asNullableBool(pr.principalDisabled),
          principalOrphaned: asNullableBool(pr.principalOrphaned),
          lastActivityDaysAgo: asNullableInt(pr.lastActivityDaysAgo),
        }))
    : null;

  return {
    status: (asNullableStr(rawSection.status, 32) ?? 'ok').toLowerCase(),
    ssoDomain: asNullableStr(rawSection.ssoDomain, 128),
    passwordPolicy: rawPwd
      ? {
          minLength: asNullableInt(rawPwd.minLength),
          minSpecialChars: asNullableInt(rawPwd.minSpecialChars),
          minNumericChars: asNullableInt(rawPwd.minNumericChars),
          minUppercaseChars: asNullableInt(rawPwd.minUppercaseChars),
          minLowercaseChars: asNullableInt(rawPwd.minLowercaseChars),
          passwordReuseCount: asNullableInt(rawPwd.passwordReuseCount),
          maxLifetimeDays: asNullableInt(rawPwd.maxLifetimeDays),
        }
      : null,
    lockoutPolicy: rawLock
      ? {
          maxFailedAttempts: asNullableInt(rawLock.maxFailedAttempts),
          failedAttemptIntervalSeconds: asNullableInt(rawLock.failedAttemptIntervalSeconds),
          autoUnlockIntervalSeconds: asNullableInt(rawLock.autoUnlockIntervalSeconds),
        }
      : null,
    identitySources,
    vamiAccess: rawVami
      ? {
          sshEnabled: asNullableBool(rawVami.sshEnabled),
          bashShellEnabled: asNullableBool(rawVami.bashShellEnabled),
          bashShellTimeoutMinutes: asNullableInt(rawVami.bashShellTimeoutMinutes),
          webClientSessionTimeoutMinutes: asNullableInt(rawVami.webClientSessionTimeoutMinutes),
        }
      : null,
    roles,
    permissions,
    rolesTruncated: Boolean(rawSection.rolesTruncated),
    permissionsTruncated: Boolean(rawSection.permissionsTruncated),
  };
}

function isBuiltInAdminRole(role: NormalizedVmwareRoleDefinition): boolean {
  const n = role.name.trim().toLowerCase();
  return (role.isSystem === true || role.roleId === '-1') && (n === 'admin' || n === 'administrator');
}

function isCustomAdminEquivalentRole(role: NormalizedVmwareRoleDefinition): boolean {
  if (role.isSystem === true) return false;
  if (!role.privileges || role.privileges.length === 0) return false;
  const lowered = role.privileges.map((p) => p.toLowerCase());
  const riskMatches = lowered.filter((p) => HIGH_RISK_ADMIN_PRIVILEGES.has(p));
  return riskMatches.length >= 2 || lowered.includes('authorization.modifypermissions') || lowered.includes('authorization.modifyroles');
}

function isNoAccessRole(role: NormalizedVmwareRoleDefinition | undefined, roleName: string): boolean {
  const n = (role?.name ?? roleName).trim().toLowerCase();
  return n === 'noaccess' || role?.roleId === '-5';
}

export function evaluateVmwareVcenterRbacSsoChecks(params: {
  readonly evidenceId: string;
  readonly evidenceTimestamp: string;
  readonly evidenceSource: string;
  readonly data: NormalizedVmwareVcenterRbacSsoEvidence;
  readonly scope: VmwareBundleScopeMetadata;
  readonly vcenter: VmwareVcenterMetadata;
  readonly environmentSupport: VmwareEnvironmentSupportResult;
  readonly crossLayerConflicts: readonly VmwareEvidenceConflict[];
  readonly stale: boolean;
  readonly ageHours: number;
  readonly maxRootAdminPrincipals: number;
  readonly minSsoPasswordLength: number;
  readonly staleAssignmentDays: number;
}): AssessmentControlFindingDraft[] {
  const findings: AssessmentControlFindingDraft[] = [];
  const {
    evidenceId,
    evidenceTimestamp,
    evidenceSource,
    data,
    scope,
    vcenter,
    environmentSupport,
    crossLayerConflicts,
    stale,
    ageHours,
    maxRootAdminPrincipals,
    minSsoPasswordLength,
    staleAssignmentDays,
  } = params;

  const baseRef = {
    moduleId: VMWARE_VCENTER_RBAC_MODULE_ID,
    evidenceReferences: [evidenceId],
    evidenceSource,
    evidenceTimestamp,
  };

  // Single ESXi host snapshot cannot claim vCenter RBAC / SSO coverage
  if (!vcenter.present || scope.singleHostSnapshot || scope.coverageLevel === 'single_esxi_host') {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-000-NOVC',
      controlId: 'VMW-RBAC-000',
      title: 'Insufficient Evidence: vCenter Server Inventory Required for SSO & RBAC Assessment',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        'The imported bundle represents a single ESXi host or omits vCenter Server metadata (vcenter.present=false). Single-host ESXi snapshots cannot represent vCenter SSO policies, global permissions, or enterprise RBAC inheritance.',
      riskAndImpact:
        'vCenter SSO lockout, VAMI exposure, and centralized RBAC privilege assignments remain unverified.',
      remediationGuidance:
        'Run collectors/vmware/sovaeye-vmware-collector.ps1 against vCenter Server using a Read-Only role and re-import the vCenter inventory bundle.',
      confidence: 'High',
      evidenceQuality: 'missing',
    });
    return findings;
  }

  // VMW-RBAC-000: Scope, SSO domain consistency, truncation & cross-layer conflicts
  const ssoDomainConflict =
    vcenter.ssoDomain &&
    data.ssoDomain &&
    vcenter.ssoDomain.toLowerCase() !== data.ssoDomain.toLowerCase();

  if (crossLayerConflicts.length > 0 || ssoDomainConflict) {
    const conflicts = [
      ...crossLayerConflicts.map((c) => `[${c.code}] ${c.detail}`),
      ...(ssoDomainConflict
        ? [
            `[SSO_DOMAIN_CONFLICT] vCenter metadata declares ssoDomain='${vcenter.ssoDomain}' while modules.vcenterRbacSso declares '${data.ssoDomain}'.`,
          ]
        : []),
    ];
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-000-CONFLICT',
      controlId: 'VMW-RBAC-000',
      title: 'Conflicting vCenter Server and Host/SSO Metadata Detected',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Contradictory vCenter evidence detected: ${conflicts.join(' ')}`,
      riskAndImpact:
        'Conflicting vCenter identity or host membership records indicate stale exports, split environments, or inconsistent inventory views.',
      remediationGuidance:
        'Re-export a single consistent read-only vCenter inventory bundle and confirm all ESXi hosts belong to the targeted vCenter Server.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else if (
    stale ||
    data.rolesTruncated ||
    data.permissionsTruncated ||
    scope.truncatedSections.includes('vcenterRbacSso')
  ) {
    const notes: string[] = [];
    if (stale) notes.push(`Bundle is stale (${ageHours} hours old).`);
    if (data.rolesTruncated) notes.push('Role definitions list was truncated by collector limits.');
    if (data.permissionsTruncated) notes.push('Permission assignments list was truncated by collector limits.');
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-000-BOUNDARY',
      controlId: 'VMW-RBAC-000',
      title: 'vCenter RBAC Assessment Freshness or Truncation Boundary',
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `${notes.join(' ')} Additional uncollected roles or permissions may exist beyond bounded export limits.`,
      riskAndImpact:
        'Truncated role or permission sets prevent exhaustive verification of all privileged assignments.',
      remediationGuidance:
        'Review collector bounds (-MaxRecordsPerCategory) or audit high-privilege folders individually.',
      confidence: 'High',
      evidenceQuality: 'partial',
    });
  }

  // VMW-RBAC-001: vCenter Version/Lifecycle, VAMI SSH/Bash Shell, Services & Logging/Audit
  const vcFailures: string[] = [];
  const vcWarnings: string[] = [];
  const vcMissing: string[] = [];

  if (environmentSupport.vcenterSupport?.lifecycle === 'eol') {
    vcFailures.push(
      `vCenter runs End-of-Support release ${environmentSupport.vcenterSupport.displayName} (lifecycle status only; does not claim specific CVEs solely from version string)`
    );
  } else if (!environmentSupport.vcenterSupport || environmentSupport.vcenterSupport.lifecycle === 'unknown') {
    vcWarnings.push(
      `vCenter version lifecycle could not be deterministically verified (${environmentSupport.vcenterSupport?.displayName ?? 'missing version'})`
    );
  }

  if (!data.vamiAccess) {
    vcMissing.push('VAMI SSH/Bash shell & session timeout configuration');
  } else {
    if (data.vamiAccess.sshEnabled === true) {
      vcFailures.push('vCenter VAMI SSH access is enabled');
    } else if (data.vamiAccess.sshEnabled === null) {
      vcMissing.push('vamiAccess.sshEnabled');
    }
    if (data.vamiAccess.bashShellEnabled === true) {
      vcFailures.push('vCenter appliance Bash shell is enabled');
    } else if (data.vamiAccess.bashShellEnabled === null) {
      vcMissing.push('vamiAccess.bashShellEnabled');
    }
    if (
      data.vamiAccess.webClientSessionTimeoutMinutes !== null &&
      (data.vamiAccess.webClientSessionTimeoutMinutes <= 0 ||
        data.vamiAccess.webClientSessionTimeoutMinutes > 120)
    ) {
      vcWarnings.push(
        `vSphere Client session timeout is ${data.vamiAccess.webClientSessionTimeoutMinutes} min (recommended <= 120 min)`
      );
    }
  }

  if (vcenter.loggingAudit) {
    if (vcenter.loggingAudit.remoteSyslogConfigured === false) {
      vcFailures.push('vCenter remote Syslog forwarding is not configured');
    }
    if (vcenter.loggingAudit.auditLoggingEnabled === false) {
      vcFailures.push('vCenter audit logging is disabled');
    }
  } else {
    vcMissing.push('vcenter.loggingAudit summary');
  }

  const exposedRiskyVcServices = vcenter.services.filter(
    (s) =>
      s.state === 'started' &&
      (s.exposedExternally === true || ['sshd', 'vsphere-auto-deploy', 'rbd'].includes(s.name.toLowerCase()))
  );
  if (exposedRiskyVcServices.length > 0) {
    vcWarnings.push(
      `Exposed/high-risk vCenter services running: ${exposedRiskyVcServices.map((s) => s.name).join(', ')}`
    );
  }

  if (vcFailures.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-001-FAIL',
      controlId: 'VMW-RBAC-001',
      title: 'vCenter Appliance Hardening, VAMI Shell, Lifecycle, or Audit Deficiencies',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `vCenter control-plane issues identified: ${vcFailures.join('; ')}.${vcWarnings.length > 0 ? ` Additional observations: ${vcWarnings.join('; ')}.` : ''}`,
      riskAndImpact:
        'Enabled VAMI SSH/Bash shells, EOL vCenter builds, or missing remote audit logging expand control-plane compromise risk and impair forensic detection.',
      remediationGuidance:
        'Disable VAMI SSH and Bash shell except during approved maintenance windows, configure remote TLS Syslog and audit logging, and run a supported vSphere release.',
      confidence: 'High',
      evidenceQuality: vcMissing.length > 0 ? 'partial' : 'verified',
      benchmarkMapping: ['VMware vSphere Security Configuration Guide — vCenter Server', 'CIS VMware vCenter Benchmark'],
    });
  } else if (vcMissing.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-001-MISSING',
      controlId: 'VMW-RBAC-001',
      title: 'Insufficient Evidence: vCenter Appliance VAMI / Audit Metadata Incomplete',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Missing vCenter appliance metadata: ${vcMissing.join(', ')}.${vcWarnings.length > 0 ? ` Observations: ${vcWarnings.join('; ')}.` : ''}`,
      riskAndImpact: 'vCenter VAMI shell exposure and audit forwarding posture cannot be confirmed as compliant.',
      remediationGuidance: 'Include vamiAccess and vcenter.loggingAudit metadata from read-only Appliance Monitor inspection.',
      confidence: 'Low',
      evidenceQuality: 'partial',
    });
  } else if (vcWarnings.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-001-WARN',
      controlId: 'VMW-RBAC-001',
      title: 'vCenter Appliance Configuration Review Items',
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: vcWarnings.join('; '),
      riskAndImpact: 'Extended session timeouts, unrecognized version metadata, or extra services broaden administrative exposure.',
      remediationGuidance: 'Review vSphere Client session timeout, verify version support status, and disable unneeded vCenter services.',
      confidence: 'Medium',
      evidenceQuality: 'verified',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-001-PASS',
      controlId: 'VMW-RBAC-001',
      title: 'vCenter Server Appliance VAMI, Lifecycle & Audit Posture Verified',
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `vCenter ${vcenter.hostname ?? ''} (${environmentSupport.vcenterSupport?.displayName ?? 'supported'}) has VAMI SSH & Bash shell disabled, bounded session timeout, and remote Syslog/audit logging enabled.`,
      riskAndImpact: 'vCenter appliance management surface and audit telemetry are hardened.',
      remediationGuidance: 'Maintain VAMI SSH/Bash disabled and monitor appliance audit forwarding health.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  }

  // VMW-RBAC-002: vCenter SSO Password Policy, Lockout Policy & Identity Sources
  const ssoFailures: string[] = [];
  const ssoWarnings: string[] = [];
  const ssoMissing: string[] = [];

  if (!data.passwordPolicy) {
    ssoMissing.push('passwordPolicy');
  } else {
    const p = data.passwordPolicy;
    if (p.minLength === null) ssoMissing.push('passwordPolicy.minLength');
    else if (p.minLength < minSsoPasswordLength) {
      ssoFailures.push(`SSO minimum password length is ${p.minLength} (expected >= ${minSsoPasswordLength})`);
    }
    if (
      p.minSpecialChars !== null &&
      p.minNumericChars !== null &&
      p.minUppercaseChars !== null &&
      p.minLowercaseChars !== null
    ) {
      if (
        p.minSpecialChars < 1 ||
        p.minNumericChars < 1 ||
        p.minUppercaseChars < 1 ||
        p.minLowercaseChars < 1
      ) {
        ssoFailures.push('SSO password complexity does not require uppercase, lowercase, numeric, and special characters');
      }
    } else {
      ssoMissing.push('passwordPolicy character class minimums');
    }
    if (p.passwordReuseCount === null) ssoMissing.push('passwordPolicy.passwordReuseCount');
    else if (p.passwordReuseCount < 5) {
      ssoFailures.push(`SSO password reuse history is ${p.passwordReuseCount} (expected >= 5)`);
    }
  }

  if (!data.lockoutPolicy) {
    ssoMissing.push('lockoutPolicy');
  } else {
    const l = data.lockoutPolicy;
    if (l.maxFailedAttempts === null) ssoMissing.push('lockoutPolicy.maxFailedAttempts');
    else if (l.maxFailedAttempts <= 0 || l.maxFailedAttempts > 5) {
      ssoFailures.push(
        `SSO lockout maxFailedAttempts is ${l.maxFailedAttempts} (expected 1..5; 0 disables lockout)`
      );
    }
    if (l.failedAttemptIntervalSeconds === null) {
      ssoMissing.push('lockoutPolicy.failedAttemptIntervalSeconds');
    } else if (l.failedAttemptIntervalSeconds < 180) {
      ssoWarnings.push(
        `SSO lockout failure window is ${l.failedAttemptIntervalSeconds}s (recommended >= 180s)`
      );
    }
    if (l.autoUnlockIntervalSeconds !== null && l.autoUnlockIntervalSeconds > 0 && l.autoUnlockIntervalSeconds < 300) {
      ssoWarnings.push(
        `SSO auto-unlock interval is ${l.autoUnlockIntervalSeconds}s (recommended 0 for manual unlock or >= 300s)`
      );
    }
  }

  if (!data.identitySources) {
    ssoMissing.push('identitySources');
  } else {
    const cleartextLdapSources = data.identitySources.filter(
      (s) => s.type === 'ad_over_ldap' || (s.type === 'ad_over_ldaps' && s.tlsEnabled === false)
    );
    if (cleartextLdapSources.length > 0) {
      ssoFailures.push(
        `Unencrypted LDAP identity source(s) detected: ${cleartextLdapSources.map((s) => s.name).join(', ')}`
      );
    }
    const hasFederatedOrExternal = data.identitySources.some(
      (s) => s.type === 'oidc_federated' || s.type === 'adfs' || s.type === 'ad_over_ldaps' || s.type === 'ad_integrated'
    );
    if (!hasFederatedOrExternal) {
      ssoWarnings.push('No external federated IdP (OIDC/ADFS) or LDAPS identity source configured; relies solely on local vsphere.local accounts');
    }
  }

  if (ssoFailures.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-002-FAIL',
      controlId: 'VMW-RBAC-002',
      title: 'vCenter SSO Password, Account Lockout, or Identity Source Weaknesses',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `vCenter SSO authentication weaknesses found: ${ssoFailures.join('; ')}.${ssoWarnings.length > 0 ? ` Notes: ${ssoWarnings.join('; ')}.` : ''}`,
      riskAndImpact:
        'Weak SSO password complexity, disabled account lockout, or cleartext LDAP binds enable brute-force or credential interception against the virtualization control plane.',
      remediationGuidance:
        `Configure vCenter SSO minimum password length >= ${minSsoPasswordLength}, require all 4 character classes, enforce history >= 5, lock out after <= 5 failed attempts, migrate AD-over-LDAP sources to LDAPS or OIDC/MFA federation.`,
      confidence: 'High',
      evidenceQuality: ssoMissing.length > 0 ? 'partial' : 'verified',
      benchmarkMapping: ['VMware vSphere Security Configuration Guide — SSO', 'CIS VMware vCenter Benchmark'],
    });
  } else if (ssoMissing.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-002-MISSING',
      controlId: 'VMW-RBAC-002',
      title: 'Insufficient Evidence: vCenter SSO Authentication Policy Incomplete',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Missing SSO policy evidence: ${ssoMissing.join(', ')}. Missing authentication policy data is never treated as PASS.`,
      riskAndImpact: 'SSO lockout and password complexity defenses could not be fully verified.',
      remediationGuidance: 'Collect Get-SsoPasswordPolicy, Get-SsoLockoutPolicy, and SSO identity source configuration metadata.',
      confidence: 'Low',
      evidenceQuality: 'partial',
    });
  } else if (ssoWarnings.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-002-WARN',
      controlId: 'VMW-RBAC-002',
      title: 'vCenter SSO Federation & Lockout Tuning Recommendations',
      severity: 'Low',
      resultStatus: 'warning',
      technicalExplanation: ssoWarnings.join('; '),
      riskAndImpact: 'Lack of federated MFA identity sources increases reliance on password-only local SSO logins.',
      remediationGuidance: 'Integrate vCenter Identity Federation (OIDC/ADFS with phishing-resistant MFA) and harden lockout unlock timers.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-002-PASS',
      controlId: 'VMW-RBAC-002',
      title: 'vCenter SSO Password Policy, Lockout Policy & Identity Sources Hardened',
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified vCenter SSO minimum password length (${data.passwordPolicy!.minLength}), complexity, history (${data.passwordPolicy!.passwordReuseCount}), lockout threshold (${data.lockoutPolicy!.maxFailedAttempts}), and encrypted/federated identity sources.`,
      riskAndImpact: 'Control-plane authentication enforces strong credentials, brute-force lockouts, and encrypted/federated identity integration.',
      remediationGuidance: 'Ensure MFA is enforced on the federated IdP for all vSphere administrative logins.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  }

  // VMW-RBAC-003: Built-In vs Custom VMware Role Definitions & Privileges
  const rolesById = new Map<string, NormalizedVmwareRoleDefinition>();
  const rolesByName = new Map<string, NormalizedVmwareRoleDefinition>();

  if (!data.roles || data.roles.length === 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-003-MISSING',
      controlId: 'VMW-RBAC-003',
      title: 'Insufficient Evidence: VMware Role Definitions Missing',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        'modules.vcenterRbacSso.roles was missing or empty. Built-in vs custom role boundaries and effective privilege levels cannot be inferred without explicit role definitions.',
      riskAndImpact:
        'Without role privilege lists, custom roles granting administrative escalation cannot be distinguished from least-privilege roles.',
      remediationGuidance:
        'Collect read-only Get-VIRole definitions including System flag and PrivilegeList, then re-import.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    const builtInRoles: NormalizedVmwareRoleDefinition[] = [];
    const customRoles: NormalizedVmwareRoleDefinition[] = [];
    const customAdminEquivalent: string[] = [];
    const unverifiedCustomRoles: string[] = [];
    const roleMetadataConflicts: string[] = [];

    for (const r of data.roles) {
      rolesById.set(r.roleId, r);
      rolesByName.set(r.name.toLowerCase(), r);

      const looksBuiltInByName = BUILTIN_VMWARE_SYSTEM_ROLE_NAMES.has(r.name.toLowerCase());
      if (r.isSystem === true) {
        builtInRoles.push(r);
      } else if (r.isSystem === false) {
        customRoles.push(r);
        if (looksBuiltInByName && (r.name.toLowerCase() === 'admin' || r.name.toLowerCase() === 'administrator')) {
          roleMetadataConflicts.push(`Role '${r.name}' (${r.roleId}) mimics a built-in system role name but is marked isSystem=false`);
        }
        if (r.privileges === null) {
          unverifiedCustomRoles.push(r.name);
        } else if (isCustomAdminEquivalentRole(r)) {
          const matchedPrivs = r.privileges.filter((p) => HIGH_RISK_ADMIN_PRIVILEGES.has(p.toLowerCase()));
          customAdminEquivalent.push(`${r.name} [${matchedPrivs.slice(0, 4).join(', ')}]`);
        }
      } else {
        unverifiedCustomRoles.push(`${r.name} (isSystem flag missing)`);
      }
    }

    if (roleMetadataConflicts.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-RBAC-003-CONFLICT',
        controlId: 'VMW-RBAC-003',
        title: 'Role Definition Metadata Conflict (Built-In vs Custom Role)',
        severity: 'High',
        resultStatus: 'fail',
        technicalExplanation: `Role definition inconsistency detected: ${roleMetadataConflicts.join('; ')}.`,
        riskAndImpact: 'Ambiguous or spoofed built-in role definitions impede accurate RBAC privilege governance.',
        remediationGuidance: 'Verify role IDs and IsSystem flags directly from vCenter AuthorizationManager.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (customAdminEquivalent.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-RBAC-003-CUSTOM-PRIV',
        controlId: 'VMW-RBAC-003',
        title: `Custom VMware Role(s) Granting Admin-Equivalent Privileges (${customAdminEquivalent.length})`,
        severity: 'High',
        resultStatus: 'fail',
        technicalExplanation: `Distinguished ${builtInRoles.length} built-in system role(s) and ${customRoles.length} custom role(s). The following custom role(s) include administrative/privilege-escalation permissions: ${customAdminEquivalent.join('; ')}.${unverifiedCustomRoles.length > 0 ? ` Unverified custom roles lacking privilege lists: ${unverifiedCustomRoles.join(', ')}.` : ''}`,
        riskAndImpact:
          'Custom roles containing Authorization.ModifyPermissions, Authorization.ModifyRoles, or host/global config privileges can escalate to full vCenter Administrator control.',
        remediationGuidance:
          'Remove administrative and permission-modification privileges from custom operational roles and enforce least-privilege separation of duties.',
        confidence: 'High',
        evidenceQuality: unverifiedCustomRoles.length > 0 ? 'partial' : 'verified',
        benchmarkMapping: ['VMware vSphere Security Configuration Guide — RBAC'],
      });
    } else if (unverifiedCustomRoles.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-RBAC-003-UNVERIFIED',
        controlId: 'VMW-RBAC-003',
        title: 'Insufficient Evidence: Custom Role Privileges or Built-In Classification Missing',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        technicalExplanation: `Cannot infer effective privilege for role(s) lacking explicit privilege lists or isSystem metadata: ${unverifiedCustomRoles.join(', ')}.`,
        riskAndImpact: 'Effective privileges of uninspected custom roles cannot be assumed to be least-privilege.',
        remediationGuidance: 'Export full PrivilegeList and IsSystem flags for every VMware role.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else {
      findings.push({
        ...baseRef,
        findingId: 'VMW-RBAC-003-PASS',
        controlId: 'VMW-RBAC-003',
        title: `VMware Roles Verified (${builtInRoles.length} Built-In, ${customRoles.length} Scoped Custom Role(s))`,
        severity: 'Informational',
        resultStatus: 'pass',
        technicalExplanation: `Verified ${builtInRoles.length} built-in VMware role(s) and ${customRoles.length} custom role(s); zero custom roles grant shadow administrative or permission-modification privileges.`,
        riskAndImpact: 'Built-in and custom roles maintain clear privilege separation.',
        remediationGuidance: 'Periodically review custom role PrivilegeList changes against change-management tickets.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }
  }

  // VMW-RBAC-004, 005, 006: Permission Assignments, Propagation, Conflicts & Stale Privileges
  if (!data.permissions || data.permissions.length === 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-004-MISSING',
      controlId: 'VMW-RBAC-004',
      title: 'Insufficient Evidence: vCenter Permission Assignments Missing',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        'modules.vcenterRbacSso.permissions was missing or empty. Effective administrative scope, propagation, and conflicting assignments cannot be evaluated.',
      riskAndImpact: 'Broadly scoped vCenter Administrator permissions could go undetected.',
      remediationGuidance: 'Collect read-only Get-VIPermission output (principal, role, entity, propagate) and re-import.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
    return findings;
  }

  const unverifiedInheritance: string[] = [];
  const rootPropagatedAdmins: NormalizedVmwarePermissionAssignment[] = [];
  const broadUntrustedAssignments: string[] = [];
  const directUserAdmins: string[] = [];
  const nonPropagatedScopedAdmins: string[] = [];
  const assignmentsByPrincipal = new Map<string, NormalizedVmwarePermissionAssignment[]>();

  const resolveRole = (p: NormalizedVmwarePermissionAssignment): NormalizedVmwareRoleDefinition | undefined => {
    if (p.roleId && rolesById.has(p.roleId)) return rolesById.get(p.roleId);
    return rolesByName.get(p.roleName.toLowerCase());
  };

  for (const perm of data.permissions) {
    const key = perm.principal.toLowerCase();
    const list = assignmentsByPrincipal.get(key) ?? [];
    list.push(perm);
    assignmentsByPrincipal.set(key, list);

    const roleDef = resolveRole(perm);
    if (!roleDef || perm.propagate === null) {
      unverifiedInheritance.push(
        `${perm.principal} -> ${perm.roleName} on ${perm.entityName} (${!roleDef ? 'missing role definition' : 'missing propagate flag'})`
      );
      continue;
    }

    const isAdminLevel = isBuiltInAdminRole(roleDef) || isCustomAdminEquivalentRole(roleDef);
    const isTopLevelEntity = perm.entityType === 'Global' || perm.entityType === 'RootFolder';

    if (BROAD_UNTRUSTED_PRINCIPALS.has(key) && !isNoAccessRole(roleDef, perm.roleName)) {
      broadUntrustedAssignments.push(
        `${perm.principal} assigned '${roleDef.name}' on ${perm.entityType}:${perm.entityName} (propagate=${perm.propagate})`
      );
    }

    if (isAdminLevel) {
      if (isTopLevelEntity && perm.propagate === true) {
        rootPropagatedAdmins.push(perm);
      } else if (perm.propagate === false) {
        nonPropagatedScopedAdmins.push(`${perm.principal} (${roleDef.name} on ${perm.entityType}:${perm.entityName}, propagate=false)`);
      }

      if (
        perm.isGroup === false &&
        !key.startsWith('administrator@') &&
        !key.includes('breakglass') &&
        !key.includes('break-glass')
      ) {
        directUserAdmins.push(`${perm.principal} (${roleDef.name} on ${perm.entityType}:${perm.entityName}, propagate=${perm.propagate})`);
      }
    }
  }

  // VMW-RBAC-004: Broadly Scoped Administrative Access & Propagation / Inheritance Verification
  if (broadUntrustedAssignments.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-004-BROAD',
      controlId: 'VMW-RBAC-004',
      title: 'Overly Broad Group (Everyone / Domain Users) Granted vCenter Permissions',
      severity: 'Critical',
      resultStatus: 'fail',
      technicalExplanation: `Broad unsegmented group(s) hold vCenter RBAC assignments: ${broadUntrustedAssignments.join('; ')}.`,
      riskAndImpact:
        'Granting vCenter roles to Everyone, Authenticated Users, or Domain Users exposes inventory data or administrative actions to all directory accounts.',
      remediationGuidance:
        'Immediately remove vCenter permissions granted to broad default groups and assign roles exclusively to dedicated, audited virtualization security groups.',
      confidence: 'High',
      evidenceQuality: unverifiedInheritance.length > 0 ? 'partial' : 'verified',
      benchmarkMapping: ['VMware vSphere Security Configuration Guide — RBAC', 'CIS VMware vCenter Benchmark'],
    });
  } else if (rootPropagatedAdmins.length > maxRootAdminPrincipals || directUserAdmins.length > 0) {
    const reasons: string[] = [];
    if (rootPropagatedAdmins.length > maxRootAdminPrincipals) {
      reasons.push(
        `${rootPropagatedAdmins.length} principals hold propagated Global/RootFolder administrative access (threshold <= ${maxRootAdminPrincipals}): ${rootPropagatedAdmins.map((p) => `${p.principal} [${p.roleName}]`).join(', ')}`
      );
    }
    if (directUserAdmins.length > 0) {
      reasons.push(
        `Direct non-group administrative user assignment(s) detected: ${directUserAdmins.join(', ')}`
      );
    }
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-004-ADMIN-SPRAWL',
      controlId: 'VMW-RBAC-004',
      title: 'Excessive Propagated Root Administrative Access or Direct User Admin Assignments',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `${reasons.join('. ')}.${unverifiedInheritance.length > 0 ? ` Unverified inheritance entries: ${unverifiedInheritance.slice(0, 4).join('; ')}.` : ''}`,
      riskAndImpact:
        'Propagated Administrator permissions at Global or RootFolder cascade full control across every Datacenter, Cluster, ESXi host, and VM.',
      remediationGuidance:
        `Limit Global/RootFolder propagated Administrator assignments to <= ${maxRootAdminPrincipals} dedicated privileged groups + break-glass account, replace direct user assignments with group-based RBAC, and scope operational teams to specific Datacenter/Cluster folders.`,
      confidence: 'High',
      evidenceQuality: unverifiedInheritance.length > 0 ? 'partial' : 'verified',
      benchmarkMapping: ['VMware vSphere Security Configuration Guide — RBAC'],
    });
  } else if (unverifiedInheritance.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-004-INHERITANCE-UNKNOWN',
      controlId: 'VMW-RBAC-004',
      title: 'Insufficient Evidence: Role Inheritance or Effective Privilege Could Not Be Verified',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Effective privilege and propagation could not be deterministically resolved for ${unverifiedInheritance.length} permission assignment(s) due to missing role definition or missing propagate flag: ${unverifiedInheritance.slice(0, 5).join('; ')}. SoVaEye never infers effective privilege without explicit role and inheritance evidence.`,
      riskAndImpact:
        'Unresolved role IDs or unknown propagation flags could conceal cascading administrative privileges across the inventory hierarchy.',
      remediationGuidance:
        'Export complete role definitions alongside every permission assignment including explicit Propagate boolean flags.',
      confidence: 'Low',
      evidenceQuality: 'partial',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-004-PASS',
      controlId: 'VMW-RBAC-004',
      title: 'vCenter Administrative Scope & Permission Propagation Properly Bounded',
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified ${rootPropagatedAdmins.length} propagated Global/RootFolder admin assignment(s) (<= ${maxRootAdminPrincipals}), zero broad Everyone/Domain Users permissions, and zero non-break-glass direct user admin assignments.${nonPropagatedScopedAdmins.length > 0 ? ` Non-propagated scoped entries reviewed: ${nonPropagatedScopedAdmins.join(', ')}.` : ''}`,
      riskAndImpact: 'Cascading root administrative privileges are tightly bounded.',
      remediationGuidance: 'Continue reviewing Global/RootFolder propagated permissions quarterly.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  }

  // VMW-RBAC-005: Excessive / Conflicting Permissions Across Hierarchy
  const conflictsFound: string[] = [];
  for (const [principalKey, perms] of assignmentsByPrincipal.entries()) {
    if (perms.length < 2) continue;
    const roleNames = new Set(perms.map((p) => p.roleName.toLowerCase()));
    const hasNoAccess = perms.some((p) => isNoAccessRole(resolveRole(p), p.roleName));
    const hasAdmin = perms.some((p) => {
      const r = resolveRole(p);
      return r ? isBuiltInAdminRole(r) || isCustomAdminEquivalentRole(r) : false;
    });
    const hasRootPropagated = perms.some(
      (p) => (p.entityType === 'Global' || p.entityType === 'RootFolder') && p.propagate === true
    );
    const hasChildAssignment = perms.some(
      (p) => p.entityType !== 'Global' && p.entityType !== 'RootFolder'
    );

    if (hasNoAccess && hasAdmin) {
      conflictsFound.push(
        `${perms[0].principal} holds both Admin and NoAccess assignments across entities (${Array.from(roleNames).join(', ')})`
      );
    } else if (hasRootPropagated && hasChildAssignment && roleNames.size > 1) {
      conflictsFound.push(
        `${perms[0].principal} holds overlapping propagated root permission plus child-level role(s) (${perms.map((p) => `${p.roleName}@${p.entityType}`).join(', ')})`
      );
    } else {
      // Duplicate conflicting roles on the exact same entity
      const byEntity = new Map<string, Set<string>>();
      for (const p of perms) {
        const s = byEntity.get(p.entityId) ?? new Set<string>();
        s.add(p.roleName);
        byEntity.set(p.entityId, s);
      }
      for (const [eid, rolesOnEntity] of byEntity.entries()) {
        if (rolesOnEntity.size > 1) {
          conflictsFound.push(
            `${perms[0].principal} has multiple conflicting roles on entity '${eid}': ${Array.from(rolesOnEntity).join(', ')}`
          );
        }
      }
    }
    void principalKey;
  }

  if (conflictsFound.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-005-CONFLICT',
      controlId: 'VMW-RBAC-005',
      title: `Conflicting or Overlapping VMware RBAC Permissions Detected (${conflictsFound.length})`,
      severity: 'Medium',
      resultStatus: 'fail',
      technicalExplanation: `Overlapping or contradictory permission assignments were detected: ${conflictsFound.slice(0, 8).join('; ')}.`,
      riskAndImpact:
        'Conflicting Admin/NoAccess or overlapping propagated root + child assignments create unpredictable effective access and complicate least-privilege audits.',
      remediationGuidance:
        'Consolidate permissions per principal using clean group-to-role mappings and remove redundant or contradictory child overrides.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-005-PASS',
      controlId: 'VMW-RBAC-005',
      title: 'No Conflicting or Contradictory RBAC Permission Assignments Detected',
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Evaluated ${data.permissions.length} permission assignment(s) across ${assignmentsByPrincipal.size} principal(s) with zero conflicting role overlaps.`,
      riskAndImpact: 'RBAC hierarchy assignments are internally consistent.',
      remediationGuidance: 'Maintain clean single-role group assignments per inventory scope.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  }

  // VMW-RBAC-006: Stale, Disabled, or Orphaned Privileged Assignments (strictly metadata-driven)
  const privilegedPerms = data.permissions.filter((p) => {
    const r = resolveRole(p);
    return r ? isBuiltInAdminRole(r) || isCustomAdminEquivalentRole(r) : false;
  });

  const staleOrDisabledPriv: string[] = [];
  let privWithLifecycleMeta = 0;
  for (const p of privilegedPerms) {
    const hasMeta =
      p.principalDisabled !== null ||
      p.principalOrphaned !== null ||
      p.lastActivityDaysAgo !== null;
    if (hasMeta) privWithLifecycleMeta++;
    if (p.principalDisabled === true) {
      staleOrDisabledPriv.push(`${p.principal} (disabled principal still assigned ${p.roleName})`);
    } else if (p.principalOrphaned === true) {
      staleOrDisabledPriv.push(`${p.principal} (orphaned/deleted principal still assigned ${p.roleName})`);
    } else if (p.lastActivityDaysAgo !== null && p.lastActivityDaysAgo >= staleAssignmentDays) {
      staleOrDisabledPriv.push(
        `${p.principal} (inactive ${p.lastActivityDaysAgo} days >= ${staleAssignmentDays}d threshold on ${p.roleName})`
      );
    }
  }

  if (staleOrDisabledPriv.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-006-STALE',
      controlId: 'VMW-RBAC-006',
      title: `Stale, Disabled, or Orphaned Privileged vCenter Assignment(s) (${staleOrDisabledPriv.length})`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Privileged RBAC assignments linked to disabled, orphaned, or inactive principals: ${staleOrDisabledPriv.join('; ')}.`,
      riskAndImpact:
        'Retained permissions for disabled, orphaned, or long-inactive accounts expand privileged attack surface if accounts are reactivated or SIDs/names reused.',
      remediationGuidance:
        `Remove vCenter permissions for disabled, orphaned, and inactive (>= ${staleAssignmentDays} days) principals, and establish periodic access recertification.`,
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else if (privilegedPerms.length > 0 && privWithLifecycleMeta < privilegedPerms.length) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-006-MISSING',
      controlId: 'VMW-RBAC-006',
      title: 'Insufficient Evidence: Principal Activity / Account Status Metadata Absent for Privileged Assignments',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Only ${privWithLifecycleMeta} of ${privilegedPerms.length} privileged permission assignment(s) included principalDisabled, principalOrphaned, or lastActivityDaysAgo metadata. Stale privileged assignment hygiene cannot be verified as PASS without account lifecycle metadata.`,
      riskAndImpact:
        'vCenter permissions referencing external AD/IdP groups do not expose user activity locally without pairing AD/IdP telemetry.',
      remediationGuidance:
        'Pair vCenter RBAC exports with SoVaEye Active Directory / IdP account hygiene modules (ad_stale_accounts_krbtgt, ad_privileged_group_hygiene) to recertify privileged group members.',
      confidence: 'Low',
      evidenceQuality: privWithLifecycleMeta > 0 ? 'partial' : 'missing',
    });
  } else if (privilegedPerms.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-006-PASS',
      controlId: 'VMW-RBAC-006',
      title: 'Privileged vCenter Assignments Active and Non-Orphaned',
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `All ${privilegedPerms.length} privileged permission assignment(s) include active, non-disabled, non-orphaned principal metadata within the ${staleAssignmentDays}-day recertification window.`,
      riskAndImpact: 'Privileged virtualization assignments reflect active authorized operators.',
      remediationGuidance: 'Continue quarterly privileged RBAC access reviews.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else if (unverifiedInheritance.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-RBAC-006-UNVERIFIED',
      controlId: 'VMW-RBAC-006',
      title: 'Insufficient Evidence: Privileged Assignment Hygiene Unverifiable Without Resolved Roles',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Unable to determine privileged assignments or evaluate account recertification because ${unverifiedInheritance.length} permission assignment(s) reference missing role definitions or propagation metadata.`,
      riskAndImpact:
        'Unresolved role mappings prevent verifying whether stale, disabled, or orphaned principals hold privileged vCenter access.',
      remediationGuidance:
        'Export complete role definitions alongside principal lifecycle metadata (disabled/orphaned/last activity) and re-run.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  }

  return findings;
}

export const vmwareVcenterRbacSsoModule: ExecutableAssessmentModule = {
  id: VMWARE_VCENTER_RBAC_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateVmwareOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: VMWARE_VCENTER_RBAC_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedVmwareBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.vcenterRbacSso;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_VMWARE_SECTION',
            stage: 'evidence_collection',
            message:
              'VMware offline bundle does not contain the required modules.vcenterRbacSso section.',
            evidenceId: VMWARE_VCENTER_RBAC_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildVmwareSectionEvidence({
      context,
      bundle,
      evidenceType: VMWARE_VCENTER_RBAC_EVIDENCE_ID,
      sectionName: 'vcenterRbacSso',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [VMWARE_VCENTER_RBAC_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch,
    _context: AssessmentModuleExecutionContext
  ): Promise<ValidatedEvidenceBatch> {
    const ev = batch.evidence.find((e) => e.evidenceType === VMWARE_VCENTER_RBAC_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [VMWARE_VCENTER_RBAC_EVIDENCE_ID],
        errors: [],
      };
    }
    const content = asRecord(ev.content);
    const rawSection = asRecord(content.section);
    const normalized = normalizeVmwareVcenterRbacSsoEvidence(rawSection);

    const normalizedEvidence = {
      ...ev,
      content: {
        ...content,
        normalized,
      },
    };

    return {
      valid: true,
      normalizedEvidence: [normalizedEvidence],
      missingRequiredEvidenceIds: [],
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const ev = validated.normalizedEvidence.find(
      (e) => e.evidenceType === VMWARE_VCENTER_RBAC_EVIDENCE_ID
    );
    if (!ev) return [];
    const content = asRecord(ev.content);
    const data = content.normalized as NormalizedVmwareVcenterRbacSsoEvidence;
    const scope = content.scope as VmwareBundleScopeMetadata;
    const vcenter = content.vcenter as VmwareVcenterMetadata;
    const environmentSupport = content.environmentSupport as VmwareEnvironmentSupportResult;
    const crossLayerConflicts = (content.crossLayerConflicts as readonly VmwareEvidenceConflict[]) ?? [];

    const maxRootAdminPrincipals =
      typeof context.moduleSettings.maxRootAdminPrincipals === 'number' &&
      Number.isFinite(context.moduleSettings.maxRootAdminPrincipals)
        ? Math.max(1, Math.min(25, Math.trunc(context.moduleSettings.maxRootAdminPrincipals)))
        : 3;
    const minSsoPasswordLength =
      typeof context.moduleSettings.minSsoPasswordLength === 'number' &&
      Number.isFinite(context.moduleSettings.minSsoPasswordLength)
        ? Math.max(8, Math.min(32, Math.trunc(context.moduleSettings.minSsoPasswordLength)))
        : 12;
    const staleAssignmentDays =
      typeof context.moduleSettings.staleAssignmentDays === 'number' &&
      Number.isFinite(context.moduleSettings.staleAssignmentDays)
        ? Math.max(14, Math.min(365, Math.trunc(context.moduleSettings.staleAssignmentDays)))
        : 90;

    return evaluateVmwareVcenterRbacSsoChecks({
      evidenceId: ev.evidenceId,
      evidenceTimestamp: ev.collectedAt,
      evidenceSource: `offline_bundle:${String(content.schemaId ?? '')}@${String(content.schemaVersion ?? '')}`,
      data,
      scope,
      vcenter,
      environmentSupport,
      crossLayerConflicts,
      stale: Boolean(content.stale),
      ageHours: typeof content.ageHours === 'number' ? content.ageHours : 0,
      maxRootAdminPrincipals,
      minSsoPasswordLength,
      staleAssignmentDays,
    });
  },
};
