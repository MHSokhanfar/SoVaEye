import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  buildAdSectionEvidence,
  parseAndValidateAdOfflineBundle,
  type AdBundleDomainMetadata,
  type AdBundleExecutionContextMetadata,
  type AdBundleScopeMetadata,
  type AdEnvironmentSupportResult,
  type ValidatedAdBundleEnvelope,
} from './bundleSchema.ts';

export const AD_PRIV_GROUPS_MODULE_ID = 'ad_privileged_group_hygiene';
export const AD_PRIV_GROUPS_EVIDENCE_ID = 'ad_privileged_groups';

export interface NormalizedPrivilegedMember {
  readonly samAccountName: string;
  readonly objectClass: string;
  readonly enabled: boolean | null;
  readonly isNested: boolean;
  readonly inProtectedUsers: boolean;
  readonly isServiceLike: boolean;
  readonly passwordNeverExpires: boolean | null;
  readonly adminCount: number | null;
  readonly accountNotDelegated: boolean | null;
}

export interface NormalizedPrivilegedGroup {
  readonly name: string;
  readonly present: boolean;
  readonly directMemberCount: number;
  readonly effectiveMemberCount: number;
  readonly nestedGroups: readonly string[];
  readonly members: readonly NormalizedPrivilegedMember[];
}

export interface NormalizedOrphanedAdminCountUser {
  readonly samAccountName: string;
  readonly enabled: boolean | null;
  readonly adminCount: number | null;
}

export interface NormalizedAdPrivilegedGroupsEvidence {
  readonly status: string;
  readonly groups: readonly NormalizedPrivilegedGroup[];
  readonly protectedUsersGroup: {
    readonly exists: boolean;
    readonly memberCount: number | null;
  };
  readonly orphanedAdminCountUsers: readonly NormalizedOrphanedAdminCountUser[];
  readonly orphanedAdminCountTruncated: boolean;
  readonly totalMembersCollected: number;
  readonly membersTruncated: boolean;
}

const CORE_TIER0_GROUP_NAMES = new Set([
  'domain admins',
  'enterprise admins',
  'schema admins',
]);

const BUILTIN_PRIVILEGED_GROUP_NAMES = new Set([
  'administrators',
  'account operators',
  'server operators',
  'backup operators',
  'print operators',
  'dnsadmins',
  'group policy creator owners',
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

function asStr(v: unknown, fallback = 'Unknown', maxLen = 128): string {
  if (typeof v !== 'string') return fallback;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : fallback;
}

export function normalizeAdPrivilegedGroupsEvidence(
  rawSection: Record<string, unknown>
): NormalizedAdPrivilegedGroupsEvidence {
  const rawGroups = Array.isArray(rawSection.groups) ? rawSection.groups : [];
  const groups: NormalizedPrivilegedGroup[] = rawGroups
    .filter((g) => g && typeof g === 'object' && !Array.isArray(g))
    .slice(0, 40)
    .map((g) => {
      const r = g as Record<string, unknown>;
      const rawMembers = Array.isArray(r.members) ? r.members : [];
      const members: NormalizedPrivilegedMember[] = rawMembers
        .filter((m) => m && typeof m === 'object' && !Array.isArray(m))
        .slice(0, 500)
        .map((m) => {
          const mr = m as Record<string, unknown>;
          return {
            samAccountName: asStr(mr.samAccountName, 'unknown', 128),
            objectClass: asStr(mr.objectClass, 'user', 32).toLowerCase(),
            enabled: asNullableBool(mr.enabled),
            isNested: Boolean(mr.isNested),
            inProtectedUsers: Boolean(mr.inProtectedUsers),
            isServiceLike: Boolean(mr.isServiceLike),
            passwordNeverExpires: asNullableBool(mr.passwordNeverExpires),
            adminCount: asNullableInt(mr.adminCount),
            accountNotDelegated: asNullableBool(mr.accountNotDelegated),
          };
        });
      const nestedGroups = Array.isArray(r.nestedGroups)
        ? r.nestedGroups
            .filter((n): n is string => typeof n === 'string' && n.trim().length > 0)
            .slice(0, 60)
            .map((n) => n.trim().slice(0, 128))
        : [];
      return {
        name: asStr(r.name, 'UnnamedGroup', 128),
        present: Boolean(r.present),
        directMemberCount: asNullableInt(r.directMemberCount) ?? members.filter((m) => !m.isNested).length,
        effectiveMemberCount: asNullableInt(r.effectiveMemberCount) ?? members.length,
        nestedGroups,
        members,
      };
    });

  const rawProt = asRecord(rawSection.protectedUsersGroup);
  const rawOrphans = Array.isArray(rawSection.orphanedAdminCountUsers)
    ? rawSection.orphanedAdminCountUsers
    : [];
  const orphanedAdminCountUsers: NormalizedOrphanedAdminCountUser[] = rawOrphans
    .filter((o) => o && typeof o === 'object' && !Array.isArray(o))
    .slice(0, 500)
    .map((o) => {
      const or = o as Record<string, unknown>;
      return {
        samAccountName: asStr(or.samAccountName, 'unknown', 128),
        enabled: asNullableBool(or.enabled),
        adminCount: asNullableInt(or.adminCount),
      };
    });

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    groups,
    protectedUsersGroup: {
      exists: Boolean(rawProt.exists),
      memberCount: asNullableInt(rawProt.memberCount),
    },
    orphanedAdminCountUsers,
    orphanedAdminCountTruncated: Boolean(rawSection.orphanedAdminCountTruncated),
    totalMembersCollected:
      asNullableInt(rawSection.totalMembersCollected) ??
      groups.reduce((acc, g) => acc + g.members.length, 0),
    membersTruncated: Boolean(rawSection.membersTruncated),
  };
}

export const adPrivilegedGroupHygieneModule: ExecutableAssessmentModule = {
  id: AD_PRIV_GROUPS_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateAdOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: AD_PRIV_GROUPS_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedAdBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.privilegedGroups;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AD_PRIVILEGED_GROUPS_SECTION',
            stage: 'evidence_collection',
            message:
              'Active Directory offline evidence bundle does not contain a modules.privilegedGroups section.',
            evidenceId: AD_PRIV_GROUPS_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildAdSectionEvidence({
      context,
      bundle,
      evidenceType: AD_PRIV_GROUPS_EVIDENCE_ID,
      sectionName: 'privilegedGroups',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [AD_PRIV_GROUPS_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === AD_PRIV_GROUPS_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [AD_PRIV_GROUPS_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeAdPrivilegedGroupsEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedPrivilegedGroups: normalized,
          },
        },
      ],
      missingRequiredEvidenceIds: [],
      errors: collected.errors,
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const ev = validated.normalizedEvidence.find(
      (e) => e.evidenceType === AD_PRIV_GROUPS_EVIDENCE_ID
    );
    if (!ev) return [];

    const content = asRecord(ev.content);
    const data = content.normalizedPrivilegedGroups as NormalizedAdPrivilegedGroupsEvidence;
    const scope = content.scope as AdBundleScopeMetadata | undefined;
    const execCtx = content.executionContext as AdBundleExecutionContextMetadata | undefined;
    const domain = content.domain as AdBundleDomainMetadata | undefined;
    const envSupport = content.environmentSupport as AdEnvironmentSupportResult | undefined;
    const filename = String(ev.sourceMetadata?.filename || 'ad-bundle.json');
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours || 0);
    const collectedAtIso = String(ev.collectedAt);
    const sectionErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as Array<{ code?: string; message?: string; item?: string }>)
      : [];

    const findings: AssessmentControlFindingDraft[] = [];
    const push = (draft: {
      controlId: string;
      title: string;
      severity: AssessmentControlFindingDraft['severity'];
      resultStatus: AssessmentControlFindingDraft['resultStatus'];
      confidence: AssessmentControlFindingDraft['confidence'];
      evidenceQuality: AssessmentControlFindingDraft['evidenceQuality'];
      evidenceSource: string;
      technicalExplanation: string;
      riskAndImpact: string;
      remediationGuidance: string;
    }) => {
      findings.push({
        moduleId: AD_PRIV_GROUPS_MODULE_ID,
        controlId: draft.controlId,
        title: draft.title,
        severity: draft.severity,
        resultStatus: draft.resultStatus,
        evidenceReferences: [ev.evidenceId],
        evidenceSource: draft.evidenceSource,
        evidenceTimestamp: collectedAtIso,
        technicalExplanation: draft.technicalExplanation,
        riskAndImpact: draft.riskAndImpact,
        remediationGuidance: draft.remediationGuidance,
        confidence: draft.confidence,
        evidenceQuality: draft.evidenceQuality,
        benchmarkMapping: [
          'Microsoft Securing Privileged Access (Tier-0) Reference Model',
          'CIS Active Directory Benchmark — Privileged Group Hygiene',
        ],
      });
    };

    const scopeNote = `Scope boundary: Directory group snapshot queried from ${scope?.queriedDomainController || 'unknown DC'} for domain ${domain?.dnsRoot || 'unknown'} (${scope?.coverageLevel || 'single_domain_controller'}); custom delegated Tier-0 groups outside built-in groups are not automatically enumerated and forest-wide posture is not asserted.`;

    const presentGroups = data.groups.filter((g) => g.present);
    if (presentGroups.length === 0 || data.status === 'unavailable') {
      push({
        controlId: 'AD-PRIV-000',
        title: 'AD Privileged Group Membership Evidence Unavailable',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'missing',
        evidenceSource: `${filename} :: modules.privilegedGroups`,
        technicalExplanation:
          execCtx && !execCtx.adPowerShellModuleAvailable
            ? `ActiveDirectory PowerShell module was unavailable during collection. Missing privileged group evidence never evaluates as PASS. ${scopeNote}`
            : `No privileged group membership records were collected (status='${data.status}', errors=${sectionErrors.length}). Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact:
          'Without Tier-0 group inventory, excessive administrative sprawl, nested group chains, and orphaned adminCount accounts cannot be detected.',
        remediationGuidance:
          'Run collectors/ad/sovaeye-ad-collector.ps1 with RSAT ActiveDirectory module installed and read access to AD groups.',
      });
      return findings;
    }

    const truncated =
      data.membersTruncated ||
      data.orphanedAdminCountTruncated ||
      Boolean(scope?.truncatedSections.includes('privilegedGroups'));

    if (data.status === 'error' || sectionErrors.length > 0 || truncated) {
      push({
        controlId: 'AD-PRIV-000',
        title: truncated
          ? 'Privileged Group Evidence Was Truncated at Collector Record Limit'
          : 'Privileged Group Collection Encountered Partial Errors',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.privilegedGroups`,
        technicalExplanation: `Section status='${data.status}', errors=${sectionErrors.length}, membersTruncated=${String(data.membersTruncated)}, orphanedAdminCountTruncated=${String(data.orphanedAdminCountTruncated)}. Truncated results represent a lower bound on exposure. ${scopeNote}`,
        riskAndImpact:
          'Truncated privileged group snapshots can miss additional nested accounts or orphaned adminCount=1 principals.',
        remediationGuidance:
          'Reduce Tier-0 group sprawl or re-run the collector with a higher -MaxRecordsPerCategory bound (up to 500) to capture complete membership.',
      });
    } else if (stale) {
      push({
        controlId: 'AD-PRIV-000',
        title: 'AD Privileged Group Evidence Exceeds 7-Day Freshness Window',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: collectedAt`,
        technicalExplanation: `Offline AD bundle is ${ageHours} hours old (collectedAt=${collectedAtIso}). ${scopeNote}`,
        riskAndImpact: 'Privileged group membership changes frequently and may have drifted.',
        remediationGuidance: 'Collect a fresh read-only AD evidence bundle.',
      });
    }

    const coreGroups = presentGroups.filter((g) => CORE_TIER0_GROUP_NAMES.has(g.name.toLowerCase()));
    const builtinPrivGroups = presentGroups.filter((g) =>
      BUILTIN_PRIVILEGED_GROUP_NAMES.has(g.name.toLowerCase())
    );

    // AD-PRIV-001: Core Tier-0 Groups (Domain Admins, Enterprise Admins, Schema Admins)
    const domainAdmins = coreGroups.find((g) => g.name.toLowerCase() === 'domain admins');
    const enterpriseAdmins = coreGroups.find((g) => g.name.toLowerCase() === 'enterprise admins');
    const schemaAdmins = coreGroups.find((g) => g.name.toLowerCase() === 'schema admins');

    const enabledDa = domainAdmins
      ? domainAdmins.members.filter((m) => m.objectClass === 'user' && m.enabled !== false)
      : [];
    const disabledCoreMembers = coreGroups.flatMap((g) =>
      g.members
        .filter((m) => m.enabled === false)
        .map((m) => `${g.name}:${m.samAccountName}`)
    );
    const enabledEa = enterpriseAdmins
      ? enterpriseAdmins.members.filter((m) => m.objectClass === 'user' && m.enabled !== false)
      : [];
    const enabledSa = schemaAdmins
      ? schemaAdmins.members.filter((m) => m.objectClass === 'user' && m.enabled !== false)
      : [];

    if (!domainAdmins) {
      push({
        controlId: 'AD-PRIV-001',
        title: 'Domain Admins Group Membership Missing from Evidence',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `The 'Domain Admins' group was not present in collected privileged group evidence. Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact: 'Core Tier-0 administrative membership cannot be evaluated.',
        remediationGuidance: 'Verify collector query access to Domain Admins and re-run.',
      });
    } else if (enabledDa.length > 5 || enabledEa.length > 2 || enabledSa.length > 0) {
      const reasons: string[] = [];
      if (enabledDa.length > 5) reasons.push(`Domain Admins has ${enabledDa.length} enabled accounts (recommended <= 5)`);
      if (enabledEa.length > 2) reasons.push(`Enterprise Admins has ${enabledEa.length} enabled accounts (recommended <= 2 / empty outside changes)`);
      if (enabledSa.length > 0) reasons.push(`Schema Admins has ${enabledSa.length} standing enabled account(s) (should be empty except during schema updates)`);
      push({
        controlId: 'AD-PRIV-001',
        title: 'Excessive Standing Membership in Core Tier-0 Groups (DA / EA / SA)',
        severity: enabledDa.length > 10 || enabledEa.length > 3 ? 'High' : 'Medium',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `${reasons.join('; ')}. Disabled accounts lingering in Tier-0 groups: ${disabledCoreMembers.length}. ${scopeNote}`,
        riskAndImpact:
          'Standing membership in Domain Admins, Enterprise Admins, and Schema Admins maximizes blast radius if any single administrative credential or endpoint is compromised.',
        remediationGuidance:
          'Empty Schema Admins and Enterprise Admins during steady-state operations, restrict Domain Admins to a small set of break-glass / dedicated Tier-0 accounts, and adopt Just-in-Time (JIT) elevation.',
      });
    } else if (disabledCoreMembers.length > 0) {
      push({
        controlId: 'AD-PRIV-001',
        title: `Disabled Accounts Still Present in Core Tier-0 Groups (${disabledCoreMembers.length})`,
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `Enabled core Tier-0 counts are tightly bounded (DA=${enabledDa.length}, EA=${enabledEa.length}, SA=${enabledSa.length}), but ${disabledCoreMembers.length} disabled account(s) retain Tier-0 group membership (${disabledCoreMembers.slice(0, 6).join(', ')}). Disabled accounts are separated from active exposure because they cannot authenticate while disabled, but re-enabling them restores Tier-0 rights immediately. ${scopeNote}`,
        riskAndImpact:
          'Disabled accounts left in Tier-0 groups create latent privilege escalation risk if re-enabled by helpdesk or account operators.',
        remediationGuidance:
          'Remove disabled accounts from Domain Admins, Enterprise Admins, and Schema Admins before archiving or deleting them.',
      });
    } else {
      push({
        controlId: 'AD-PRIV-001',
        title: 'Core Tier-0 Standing Membership Tightly Bounded',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `Standing enabled membership is tightly constrained: Domain Admins=${enabledDa.length}, Enterprise Admins=${enabledEa.length}, Schema Admins=${enabledSa.length}, disabled Tier-0 members=0. ${scopeNote}`,
        riskAndImpact: 'Minimizing standing Tier-0 principals reduces domain compromise surface.',
        remediationGuidance: 'No action required; continue periodic Tier-0 access reviews.',
      });
    }

    // AD-PRIV-002: Built-in high-privilege operator groups
    const populatedOperators = builtinPrivGroups.filter((g) => {
      const n = g.name.toLowerCase();
      if (n === 'administrators') return false; // Evaluated alongside DA/EA
      const enabledCount = g.members.filter((m) => m.enabled !== false).length;
      return enabledCount > 0;
    });
    if (populatedOperators.length > 0) {
      push({
        controlId: 'AD-PRIV-002',
        title: `Delegated Built-In Privileged Operator Groups Populated (${populatedOperators.length} Group(s))`,
        severity: populatedOperators.some((g) =>
          ['backup operators', 'account operators', 'dnsadmins'].includes(g.name.toLowerCase())
        )
          ? 'High'
          : 'Medium',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `Enabled principals were found in high-impact built-in groups: ${populatedOperators
          .map((g) => `${g.name} (${g.members.filter((m) => m.enabled !== false).length} enabled)`)
          .join(', ')}. Groups such as Backup Operators, Account Operators, Server Operators, and DnsAdmins provide paths to Domain Controller compromise or Tier-0 privilege escalation. ${scopeNote}`,
        riskAndImpact:
          'Built-in AD operator groups carry broad implicit rights on Domain Controllers or sensitive directory objects and are frequently overlooked during privilege audits.',
        remediationGuidance:
          'Review every member of Backup Operators, Account Operators, Server Operators, Print Operators, and DnsAdmins; replace built-in operator group membership with scoped OU delegations.',
      });
    } else {
      push({
        controlId: 'AD-PRIV-002',
        title: 'Built-In Privileged Operator Groups Have No Enabled Standing Members',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `Zero enabled standing members were found across collected built-in operator groups (Account/Server/Backup/Print Operators, DnsAdmins, Group Policy Creator Owners). ${scopeNote}`,
        riskAndImpact: 'Keeping legacy operator groups empty prevents indirect Tier-0 escalation paths.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-PRIV-003: Nested group membership in privileged groups (explicitly Warning / Review, never claiming every nesting is exploitable)
    const groupsWithNesting = presentGroups.filter((g) => g.nestedGroups.length > 0);
    if (groupsWithNesting.length > 0) {
      const summary = groupsWithNesting
        .map(
          (g) =>
            `${g.name} -> [${g.nestedGroups.slice(0, 5).join(', ')}] (direct=${g.directMemberCount}, effective=${g.effectiveMemberCount})`
        )
        .join('; ');
      push({
        controlId: 'AD-PRIV-003',
        title: `Nested Group Membership Detected in ${groupsWithNesting.length} Privileged Group(s) — Authorization Review Required`,
        severity: 'Medium',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `Nested security groups were observed inside privileged AD groups: ${summary}. Note: Nested group membership is flagged for governance and ACL review rather than assumed automatically exploitable; however, if lower-tier administrators can modify a nested group, they can indirectly grant themselves Tier-0 privileges. ${scopeNote}`,
        riskAndImpact:
          'Nested groups obscure effective Tier-0 membership and can create unintended shadow-admin escalation paths if nested group ACLs are not protected by AdminSDHolder or Tier-0 ownership.',
        remediationGuidance:
          'Verify whether each nested group is intentionally authorized for Tier-0 governance, confirm only Tier-0 principals hold write permissions on nested groups, or flatten membership to explicit audited Tier-0 accounts.',
      });
    } else {
      push({
        controlId: 'AD-PRIV-003',
        title: 'No Nested Groups Detected Inside Audited Privileged Groups',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `Zero nested security groups were observed inside the ${presentGroups.length} audited privileged group(s). ${scopeNote}`,
        riskAndImpact: 'Flat Tier-0 membership simplifies access reviews and reduces indirect escalation paths.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-PRIV-004: Service-like accounts & PasswordNeverExpires inside privileged groups
    const enabledPrivServiceAccounts: string[] = [];
    const disabledPrivServiceAccounts: string[] = [];
    const enabledPrivNonExpiring: string[] = [];
    const seenSvc = new Set<string>();
    const seenNonExp = new Set<string>();

    for (const g of presentGroups) {
      for (const m of g.members) {
        if (m.isServiceLike) {
          const key = m.samAccountName.toLowerCase();
          if (!seenSvc.has(key)) {
            seenSvc.add(key);
            if (m.enabled === false) {
              disabledPrivServiceAccounts.push(`${m.samAccountName} (${g.name})`);
            } else {
              enabledPrivServiceAccounts.push(`${m.samAccountName} (${g.name})`);
            }
          }
        }
        if (m.enabled !== false && m.passwordNeverExpires === true) {
          const key = m.samAccountName.toLowerCase();
          if (!seenNonExp.has(key)) {
            seenNonExp.add(key);
            enabledPrivNonExpiring.push(`${m.samAccountName} (${g.name})`);
          }
        }
      }
    }

    if (enabledPrivServiceAccounts.length > 0) {
      push({
        controlId: 'AD-PRIV-004',
        title: `Enabled Service-Like Account(s) Found in Privileged Groups (${enabledPrivServiceAccounts.length})`,
        severity: 'High',
        resultStatus: 'fail',
        confidence: 'Medium',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `Detected ${enabledPrivServiceAccounts.length} enabled service-named account(s) in privileged groups: ${enabledPrivServiceAccounts.slice(0, 8).join(', ')}. Enabled privileged accounts with PasswordNeverExpires: ${enabledPrivNonExpiring.length}. Disabled service accounts in privileged groups: ${disabledPrivServiceAccounts.length}. ${scopeNote}`,
        riskAndImpact:
          'Running application or scheduled services under Domain Admin or Tier-0 accounts exposes Tier-0 credentials on member servers and widens lateral movement impact.',
        remediationGuidance:
          'Remove service accounts from Tier-0 privileged groups, grant least-privilege scoped permissions, and migrate eligible services to Group Managed Service Accounts (gMSA).',
      });
    } else if (enabledPrivNonExpiring.length > 0 || disabledPrivServiceAccounts.length > 0) {
      push({
        controlId: 'AD-PRIV-004',
        title: 'Privileged Accounts with Non-Expiring Credentials or Disabled Service Accounts Require Review',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `Zero enabled service-like accounts were detected in Tier-0 groups; however, ${enabledPrivNonExpiring.length} enabled privileged account(s) have PasswordNeverExpires=true (${enabledPrivNonExpiring.slice(0, 6).join(', ') || 'none'}) and ${disabledPrivServiceAccounts.length} disabled service account(s) remain listed. ${scopeNote}`,
        riskAndImpact:
          'Non-expiring Tier-0 credentials (outside carefully monitored break-glass vaults) increase exposure if credentials are not rotated via PAM/LAPS.',
        remediationGuidance:
          'Confirm non-expiring flags apply only to PAM-managed break-glass accounts and remove any disabled service accounts from privileged groups.',
      });
    } else {
      push({
        controlId: 'AD-PRIV-004',
        title: 'No Service-Like or Non-Expiring Accounts Detected in Audited Privileged Groups',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.groups`,
        technicalExplanation: `Zero service-like accounts and zero PasswordNeverExpires accounts were observed among ${data.totalMembersCollected} collected privileged member record(s). ${scopeNote}`,
        riskAndImpact: 'Separating service workloads from Tier-0 groups limits credential exposure on lower-tier hosts.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-PRIV-005: Protected Users group adoption
    if (envSupport && !envSupport.dflSupportsProtectedUsers) {
      push({
        controlId: 'AD-PRIV-005',
        title: 'Protected Users Group Enforcement Unsupported at Current Domain Functional Level',
        severity: 'Medium',
        resultStatus: 'not_applicable',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: domain.domainMode`,
        technicalExplanation: `Domain Functional Level '${domain?.domainMode || 'unknown'}' does not support full Protected Users group domain-controller protections (requires Windows Server 2012 R2 DFL or higher). ${scopeNote}`,
        riskAndImpact:
          'Without DFL >= 2012 R2, Domain Controllers cannot enforce Protected Users NTLM/RC4/delegation blocks.',
        remediationGuidance:
          'Upgrade Domain Functional Level to Windows Server 2016+ and enroll interactive Tier-0 administrative accounts into the Protected Users group.',
      });
    } else if (!data.protectedUsersGroup.exists) {
      push({
        controlId: 'AD-PRIV-005',
        title: 'Protected Users Security Group Not Found or Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.privilegedGroups.protectedUsersGroup`,
        technicalExplanation: `The built-in Protected Users security group could not be verified in this domain snapshot. Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact:
          'Cannot confirm whether Tier-0 credentials are protected against NTLM downgrade, credential caching, and Kerberos delegation.',
        remediationGuidance: 'Verify domain schema/DFL >= 2012 R2 and confirm read access to the Protected Users group.',
      });
    } else {
      const uniqueEnabledCoreUsers = new Map<string, NormalizedPrivilegedMember>();
      for (const g of coreGroups) {
        for (const m of g.members) {
          if (m.objectClass === 'user' && m.enabled !== false) {
            uniqueEnabledCoreUsers.set(m.samAccountName.toLowerCase(), m);
          }
        }
      }
      const unprotected = Array.from(uniqueEnabledCoreUsers.values()).filter(
        (m) => !m.inProtectedUsers
      );

      if (unprotected.length > 0) {
        push({
          controlId: 'AD-PRIV-005',
          title: `${unprotected.length} Enabled Core Tier-0 Account(s) Not Enrolled in Protected Users`,
          severity: 'Medium',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.privilegedGroups.protectedUsersGroup`,
          technicalExplanation: `Protected Users group exists (total members=${data.protectedUsersGroup.memberCount ?? 0}), but ${unprotected.length} of ${uniqueEnabledCoreUsers.size} enabled core Tier-0 account(s) are not enrolled: ${unprotected
            .slice(0, 8)
            .map((m) => m.samAccountName)
            .join(', ')}. Note: Break-glass accounts or legacy applications relying on NTLM may require staged testing before enrollment. ${scopeNote}`,
          riskAndImpact:
            'Privileged accounts outside Protected Users may permit NTLM authentication, RC4/DES Kerberos keys, cached verifiers, and TGT delegation unless individually restricted.',
          remediationGuidance:
            'Enroll interactive Tier-0 human administrative accounts in the Protected Users security group (excluding tested emergency break-glass accounts where documented).',
        });
      } else {
        push({
          controlId: 'AD-PRIV-005',
          title: 'Core Tier-0 Enabled Accounts Enrolled in Protected Users',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.privilegedGroups.protectedUsersGroup`,
          technicalExplanation: `All ${uniqueEnabledCoreUsers.size} evaluated enabled core Tier-0 account(s) are members of the Protected Users group (total members=${data.protectedUsersGroup.memberCount ?? 0}). ${scopeNote}`,
          riskAndImpact:
            'Protected Users blocks NTLM, WDigest/CredSSP caching, RC4/DES Kerberos encryption, and Kerberos delegation for enrolled Tier-0 accounts.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-PRIV-006: Orphaned adminCount=1 accounts (AdminSDHolder ACL inheritance drift)
    const enabledOrphans = data.orphanedAdminCountUsers.filter((u) => u.enabled !== false);
    const disabledOrphans = data.orphanedAdminCountUsers.filter((u) => u.enabled === false);

    if (enabledOrphans.length > 0) {
      push({
        controlId: 'AD-PRIV-006',
        title: `Orphaned adminCount=1 Detected on ${enabledOrphans.length} Enabled Non-Privileged Account(s)`,
        severity: 'Medium',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: data.orphanedAdminCountTruncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.orphanedAdminCountUsers`,
        technicalExplanation: `Detected ${enabledOrphans.length} enabled account(s) (${enabledOrphans
          .slice(0, 8)
          .map((u) => u.samAccountName)
          .join(', ')}) and ${disabledOrphans.length} disabled account(s) carrying adminCount=1 despite not appearing in the audited privileged groups. These accounts typically retain AdminSDHolder-stamped ACLs with inheritance disabled even after privilege removal. ${scopeNote}`,
        riskAndImpact:
          'Orphaned adminCount=1 accounts break standard OU delegation, hinder password resets by delegated helpdesk teams, and often indicate incomplete offboarding from privileged groups.',
        remediationGuidance:
          'Verify whether each account belongs to another protected group (e.g., krbtgt or custom AdminSDHolder-covered group), then clear adminCount and re-enable ACL inheritance for former privileged users.',
      });
    } else if (disabledOrphans.length > 0) {
      push({
        controlId: 'AD-PRIV-006',
        title: `Orphaned adminCount=1 Detected on ${disabledOrphans.length} Disabled Account(s)`,
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: data.orphanedAdminCountTruncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.orphanedAdminCountUsers`,
        technicalExplanation: `Zero enabled orphaned adminCount=1 accounts were found, but ${disabledOrphans.length} disabled account(s) still carry adminCount=1. ${scopeNote}`,
        riskAndImpact:
          'Residual adminCount=1 flags on disabled accounts indicate stale offboarding hygiene.',
        remediationGuidance:
          'Clear adminCount and restore ACL inheritance (or decommission disabled accounts) per identity lifecycle policy.',
      });
    } else {
      push({
        controlId: 'AD-PRIV-006',
        title: 'No Orphaned adminCount=1 Accounts Detected',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.privilegedGroups.orphanedAdminCountUsers`,
        technicalExplanation: `Zero orphaned adminCount=1 accounts were observed outside audited privileged groups. ${scopeNote}`,
        riskAndImpact: 'Absence of orphaned adminCount=1 accounts indicates clean privileged offboarding hygiene.',
        remediationGuidance: 'No action required.',
      });
    }

    return findings;
  },
};
