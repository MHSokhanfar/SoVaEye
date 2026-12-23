import type {
  AssessmentCollectionError,
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  buildWindowsSectionEvidence,
  parseAndValidateWindowsOfflineBundle,
  type ValidatedWindowsBundleEnvelope,
  type WindowsHostIdentity,
} from './bundleSchema.ts';

export const WIN_ACCOUNTS_MODULE_ID = 'win_account_lockout_password_policy';
export const WIN_SECPOL_EVIDENCE_ID = 'win_secpol_account_policy';
export const WIN_LOCAL_ACCOUNTS_EVIDENCE_ID = 'win_local_accounts_metadata';

interface LocalUserRecord {
  readonly name: string;
  readonly rid: number | null;
  readonly enabled: boolean;
  readonly passwordRequired: boolean;
  readonly passwordNeverExpires: boolean;
  readonly userMayChangePassword: boolean;
  readonly lastLogon: string | null;
  readonly passwordLastSet: string | null;
}

interface PrivilegedGroupRecord {
  readonly groupName: string;
  readonly collected: boolean;
  readonly memberCount: number | null;
  readonly truncated: boolean;
  readonly members: readonly string[];
}

interface AccountsSectionNormalized {
  readonly status: string;
  readonly policySource: string;
  readonly accountPolicyCollected: boolean;
  readonly accountPolicy: {
    readonly minimumPasswordLength: number | null;
    readonly passwordHistorySize: number | null;
    readonly maxPasswordAgeDays: number | null;
    readonly minPasswordAgeDays: number | null;
    readonly passwordComplexity: boolean | null;
    readonly clearTextPassword: boolean | null;
    readonly lockoutThreshold: number | null;
    readonly lockoutDurationMinutes: number | null;
    readonly lockoutWindowMinutes: number | null;
  };
  readonly localUsersCollected: boolean;
  readonly localUsersTruncated: boolean;
  readonly localUsers: readonly LocalUserRecord[];
  readonly privilegedGroups: readonly PrivilegedGroupRecord[];
}

function asNullableInt(val: unknown): number | null {
  return typeof val === 'number' && Number.isFinite(val) ? Math.trunc(val) : null;
}

function asNullableBool(val: unknown): boolean | null {
  return typeof val === 'boolean' ? val : null;
}

function normalizeAccountsSection(raw: Record<string, unknown>): AccountsSectionNormalized {
  const pol =
    raw.accountPolicy && typeof raw.accountPolicy === 'object' && !Array.isArray(raw.accountPolicy)
      ? (raw.accountPolicy as Record<string, unknown>)
      : {};

  const rawUsers = Array.isArray(raw.localUsers) ? raw.localUsers : [];
  const localUsers: LocalUserRecord[] = rawUsers
    .slice(0, 150)
    .filter((u): u is Record<string, unknown> => Boolean(u && typeof u === 'object'))
    .map((u) => ({
      name: typeof u.name === 'string' ? u.name.trim().slice(0, 64) : '',
      rid: asNullableInt(u.rid),
      enabled: Boolean(u.enabled),
      passwordRequired: Boolean(u.passwordRequired),
      passwordNeverExpires: Boolean(u.passwordNeverExpires),
      userMayChangePassword: Boolean(u.userMayChangePassword),
      lastLogon: typeof u.lastLogon === 'string' && u.lastLogon.trim() ? u.lastLogon.trim() : null,
      passwordLastSet:
        typeof u.passwordLastSet === 'string' && u.passwordLastSet.trim()
          ? u.passwordLastSet.trim()
          : null,
    }))
    .filter((u) => u.name.length > 0);

  const rawGroups = Array.isArray(raw.privilegedGroups) ? raw.privilegedGroups : [];
  const privilegedGroups: PrivilegedGroupRecord[] = rawGroups
    .slice(0, 20)
    .filter((g): g is Record<string, unknown> => Boolean(g && typeof g === 'object'))
    .map((g) => ({
      groupName: typeof g.groupName === 'string' ? g.groupName.trim().slice(0, 64) : '',
      collected: Boolean(g.collected),
      memberCount: asNullableInt(g.memberCount),
      truncated: Boolean(g.truncated),
      members: Array.isArray(g.members)
        ? g.members
            .slice(0, 80)
            .filter((m): m is string => typeof m === 'string' && m.trim().length > 0)
            .map((m) => m.trim().slice(0, 128))
        : [],
    }))
    .filter((g) => g.groupName.length > 0);

  return {
    status: typeof raw.status === 'string' ? raw.status.trim() : 'ok',
    policySource: typeof raw.policySource === 'string' ? raw.policySource.trim() : 'local_policy',
    accountPolicyCollected: Boolean(raw.accountPolicyCollected),
    accountPolicy: {
      minimumPasswordLength: asNullableInt(pol.minimumPasswordLength),
      passwordHistorySize: asNullableInt(pol.passwordHistorySize),
      maxPasswordAgeDays: asNullableInt(pol.maxPasswordAgeDays),
      minPasswordAgeDays: asNullableInt(pol.minPasswordAgeDays),
      passwordComplexity: asNullableBool(pol.passwordComplexity),
      clearTextPassword: asNullableBool(pol.clearTextPassword),
      lockoutThreshold: asNullableInt(pol.lockoutThreshold),
      lockoutDurationMinutes: asNullableInt(pol.lockoutDurationMinutes),
      lockoutWindowMinutes: asNullableInt(pol.lockoutWindowMinutes),
    },
    localUsersCollected: Boolean(raw.localUsersCollected),
    localUsersTruncated: Boolean(raw.localUsersTruncated),
    localUsers,
    privilegedGroups,
  };
}

const BROAD_UNSAFE_ADMIN_PRINCIPALS = /\b(everyone|authenticated users|domain users|users|guests|anonymous logon)\b/i;

export const windowsAccountLockoutPasswordModule: ExecutableAssessmentModule = {
  id: WIN_ACCOUNTS_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateWindowsOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: WIN_SECPOL_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawAccounts = bundle.modules.accounts;
    if (!rawAccounts || typeof rawAccounts !== 'object' || Array.isArray(rawAccounts)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_ACCOUNTS_SECTION',
            stage: 'evidence_collection',
            message: 'Windows offline evidence bundle does not contain a modules.accounts section.',
            evidenceId: WIN_SECPOL_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const acctObj = rawAccounts as Record<string, unknown>;
    const evidence = [];
    const providedIds: string[] = [];
    const allErrors: AssessmentCollectionError[] = [];

    // Emit win_secpol_account_policy when policy sub-object exists
    if (acctObj.accountPolicy && typeof acctObj.accountPolicy === 'object') {
      const built = buildWindowsSectionEvidence({
        context,
        bundle,
        evidenceType: WIN_SECPOL_EVIDENCE_ID,
        sectionName: 'accounts',
        sectionData: acctObj,
      });
      evidence.push(built.evidence);
      providedIds.push(WIN_SECPOL_EVIDENCE_ID);
      allErrors.push(...built.collectionErrors);
    }

    // Emit win_local_accounts_metadata when localUsers/privilegedGroups metadata is present
    if (Array.isArray(acctObj.localUsers) || Array.isArray(acctObj.privilegedGroups)) {
      const built = buildWindowsSectionEvidence({
        context,
        bundle,
        evidenceType: WIN_LOCAL_ACCOUNTS_EVIDENCE_ID,
        sectionName: 'accounts',
        sectionData: acctObj,
      });
      evidence.push(built.evidence);
      providedIds.push(WIN_LOCAL_ACCOUNTS_EVIDENCE_ID);
      if (allErrors.length === 0) {
        allErrors.push(...built.collectionErrors);
      }
    }

    return {
      evidence,
      providedEvidenceSpecIds: providedIds,
      errors: allErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const missing: string[] = [];
    const normalized = [];

    const polEv = batch.evidence.find((e) => e.evidenceType === WIN_SECPOL_EVIDENCE_ID);
    if (polEv) normalized.push(polEv);
    else missing.push(WIN_SECPOL_EVIDENCE_ID);

    const acctEv = batch.evidence.find((e) => e.evidenceType === WIN_LOCAL_ACCOUNTS_EVIDENCE_ID);
    if (acctEv) normalized.push(acctEv);
    else missing.push(WIN_LOCAL_ACCOUNTS_EVIDENCE_ID);

    return {
      valid: missing.length === 0,
      normalizedEvidence: normalized,
      missingRequiredEvidenceIds: missing,
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<AssessmentControlFindingDraft[]> {
    const polEv = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_SECPOL_EVIDENCE_ID);
    const acctEv = validated.normalizedEvidence.find(
      (e) => e.evidenceType === WIN_LOCAL_ACCOUNTS_EVIDENCE_ID
    );
    const primaryEv = polEv ?? acctEv;
    if (!primaryEv) return [];

    const content = primaryEv.content as Record<string, unknown>;
    const host = content.host as WindowsHostIdentity;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const section = normalizeAccountsSection(content.section as Record<string, unknown>);

    const minLenBaseline =
      typeof context.moduleSettings?.minimumPasswordLength === 'number' &&
      context.moduleSettings.minimumPasswordLength >= 8 &&
      context.moduleSettings.minimumPasswordLength <= 32
        ? Math.floor(context.moduleSettings.minimumPasswordLength)
        : 14;
    const maxLockoutBaseline =
      typeof context.moduleSettings?.maxLockoutThreshold === 'number' &&
      context.moduleSettings.maxLockoutThreshold >= 1 &&
      context.moduleSettings.maxLockoutThreshold <= 20
        ? Math.floor(context.moduleSettings.maxLockoutThreshold)
        : 5;

    const evSource = `${String(primaryEv.sourceMetadata?.filename ?? 'windows-bundle.json')} :: modules.accounts`;
    const findings: AssessmentControlFindingDraft[] = [];

    if (stale) {
      findings.push({
        moduleId: WIN_ACCOUNTS_MODULE_ID,
        controlId: 'WIN-ACCT-000',
        title: `Offline Evidence Bundle Is Stale (${ageHours}h Old)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [primaryEv.evidenceId],
        evidenceSource: `${evSource} :: collectedAt`,
        technicalExplanation: `Evidence was collected at ${primaryEv.collectedAt} (${ageHours} hours prior to evaluation).`,
        riskAndImpact: 'Local account membership and policy settings may have drifted since collection.',
        remediationGuidance: 'Collect a fresh offline Windows evidence bundle before remediation sign-off.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    }

    if (host.partOfDomain) {
      findings.push({
        moduleId: WIN_ACCOUNTS_MODULE_ID,
        controlId: 'WIN-ACCT-DOMAIN',
        title: `Domain-Joined Host Context (${host.domainRole})`,
        severity: 'Informational',
        resultStatus: 'not_assessed',
        evidenceReferences: [primaryEv.evidenceId],
        evidenceSource: `${evSource} :: host.partOfDomain`,
        technicalExplanation: `Host is domain-joined (${host.domainRole}). Effective password and lockout policy on domain accounts is governed by Active Directory Default Domain Policy / Fine-Grained Password Policies (GPO), which may differ from local SAM defaults.`,
        riskAndImpact:
          'Local account findings remain valid for local SAM accounts, while domain password policy requires dedicated Active Directory assessment.',
        remediationGuidance:
          'Review both local SAM hygiene (including LAPS) and domain Group Policy password baselines.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // --- Account Policy Checks (requires win_secpol_account_policy) ---
    if (polEv) {
      const pol = section.accountPolicy;
      if (!section.accountPolicyCollected) {
        findings.push({
          moduleId: WIN_ACCOUNTS_MODULE_ID,
          controlId: 'WIN-ACCT-001',
          title: 'Local Password & Lockout Policy Could Not Be Collected',
          severity: 'Informational',
          resultStatus: 'collection_error',
          evidenceReferences: [polEv.evidenceId],
          evidenceSource: `${evSource} :: accountPolicy`,
          technicalExplanation:
            'Collector could not read Local Security Policy via secedit /export or net accounts.',
          riskAndImpact: 'Password length, complexity, history, and lockout controls remain unverified.',
          remediationGuidance:
            'Run sovaeye-windows-collector.ps1 from an elevated read-only administrator session.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        // WIN-ACCT-001: Password Policy (Length, Complexity, History, Reversible Encryption)
        const issues: string[] = [];
        let maxSeverity: 'Critical' | 'High' | 'Medium' = 'Medium';

        if (pol.clearTextPassword === true) {
          issues.push('Store passwords using reversible encryption (ClearTextPassword=1) is ENABLED');
          maxSeverity = 'Critical';
        }
        if (pol.minimumPasswordLength === null) {
          issues.push('MinimumPasswordLength not reported');
        } else if (pol.minimumPasswordLength < minLenBaseline) {
          issues.push(
            `MinimumPasswordLength is ${pol.minimumPasswordLength} (below baseline ${minLenBaseline})`
          );
          if (pol.minimumPasswordLength < 8 && maxSeverity !== 'Critical') maxSeverity = 'High';
        }
        if (pol.passwordComplexity === false) {
          issues.push('PasswordComplexity is DISABLED');
          if (maxSeverity !== 'Critical') maxSeverity = 'High';
        }
        if (pol.passwordHistorySize !== null && pol.passwordHistorySize < 12) {
          issues.push(`PasswordHistorySize is ${pol.passwordHistorySize} (recommended >= 24)`);
        }

        // Contradictory aging policy: minPasswordAgeDays >= maxPasswordAgeDays (when max > 0)
        if (
          pol.minPasswordAgeDays !== null &&
          pol.maxPasswordAgeDays !== null &&
          pol.maxPasswordAgeDays > 0 &&
          pol.minPasswordAgeDays >= pol.maxPasswordAgeDays
        ) {
          issues.push(
            `Contradictory password aging: MinimumPasswordAge (${pol.minPasswordAgeDays}d) >= MaximumPasswordAge (${pol.maxPasswordAgeDays}d)`
          );
        }

        if (issues.length > 0) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-001',
            title: `Weak Local Password Policy Configuration (${issues.length} Issue${issues.length > 1 ? 's' : ''})`,
            severity: maxSeverity,
            resultStatus: 'fail',
            evidenceReferences: [polEv.evidenceId],
            evidenceSource: `${evSource} :: accountPolicy`,
            technicalExplanation: `Observed password policy gaps: ${issues.join('; ')}.${pol.passwordComplexity === null ? ' (PasswordComplexity requires elevated secedit export.)' : ''}`,
            riskAndImpact:
              'Weak password length, missing complexity, or reversible encryption accelerates offline cracking and password guessing against local accounts.',
            remediationGuidance: `Enforce MinimumPasswordLength >= ${minLenBaseline}, PasswordComplexity = Enabled, PasswordHistorySize >= 24, and ClearTextPassword = Disabled via Group Policy or Local Security Policy.`,
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (pol.passwordComplexity === null || pol.clearTextPassword === null) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-001',
            title: 'Password Complexity & Reversible Encryption Flags Require Elevated Collection',
            severity: 'Informational',
            resultStatus: 'insufficient_evidence',
            evidenceReferences: [polEv.evidenceId],
            evidenceSource: `${evSource} :: accountPolicy`,
            technicalExplanation: `MinimumPasswordLength=${pol.minimumPasswordLength} meets baseline (${minLenBaseline}), but PasswordComplexity and/or ClearTextPassword were unavailable (likely non-elevated net accounts fallback).`,
            riskAndImpact: 'Cannot verify full password policy compliance without secedit security policy export.',
            remediationGuidance:
              'Re-collect with elevated read-only Administrator privileges to export full security policy.',
            confidence: 'Medium',
            evidenceQuality: 'partial',
          });
        } else {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-001',
            title: 'Local Password Policy Meets Baseline Requirements',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [polEv.evidenceId],
            evidenceSource: `${evSource} :: accountPolicy`,
            technicalExplanation: `MinimumPasswordLength=${pol.minimumPasswordLength}, PasswordComplexity=Enabled, PasswordHistorySize=${pol.passwordHistorySize ?? 'unknown'}, ClearTextPassword=Disabled.`,
            riskAndImpact: 'Local password policy enforces strong baseline credential requirements.',
            remediationGuidance: 'Continue enforcing baseline via Group Policy / MDM.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }

        // WIN-ACCT-002: Account Lockout Policy
        if (pol.lockoutThreshold === null) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-002',
            title: 'Account Lockout Threshold Unavailable',
            severity: 'Informational',
            resultStatus: 'insufficient_evidence',
            evidenceReferences: [polEv.evidenceId],
            evidenceSource: `${evSource} :: accountPolicy.lockoutThreshold`,
            technicalExplanation: 'LockoutBadCount / lockoutThreshold was not present in the collected policy.',
            riskAndImpact: 'Brute-force lockout protection could not be verified.',
            remediationGuidance: 'Verify Account Lockout Policy via secedit /export or secpol.msc.',
            confidence: 'Low',
            evidenceQuality: 'partial',
          });
        } else if (pol.lockoutThreshold === 0) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-002',
            title: 'Account Lockout Threshold Is Disabled (0 — Unlimited Failed Logons)',
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [polEv.evidenceId],
            evidenceSource: `${evSource} :: accountPolicy.lockoutThreshold`,
            technicalExplanation: 'Account lockout threshold is set to 0 (never lock out on invalid logon attempts).',
            riskAndImpact:
              'Attackers can perform continuous online password brute-force or spraying attempts against local accounts without lockout throttling.',
            remediationGuidance: `Set Account Lockout Threshold to <= ${maxLockoutBaseline} invalid logon attempts with a lockout duration and reset window of at least 15 minutes.`,
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (
          pol.lockoutDurationMinutes !== null &&
          pol.lockoutWindowMinutes !== null &&
          pol.lockoutDurationMinutes >= 0 &&
          pol.lockoutDurationMinutes < pol.lockoutWindowMinutes
        ) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-002',
            title: 'Conflicting Lockout Duration and Reset Window Configuration',
            severity: 'Medium',
            resultStatus: 'warning',
            evidenceReferences: [polEv.evidenceId],
            evidenceSource: `${evSource} :: accountPolicy`,
            technicalExplanation: `LockoutThreshold=${pol.lockoutThreshold}, but LockoutDuration (${pol.lockoutDurationMinutes}m) is shorter than ResetLockoutCount window (${pol.lockoutWindowMinutes}m).`,
            riskAndImpact: 'Misaligned lockout timers deviate from standard Windows lockout enforcement rules.',
            remediationGuidance: 'Set LockoutDuration >= ResetLockoutCount (both >= 15 minutes).',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (pol.lockoutThreshold > maxLockoutBaseline) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-002',
            title: `Account Lockout Threshold (${pol.lockoutThreshold}) Exceeds Baseline (${maxLockoutBaseline})`,
            severity: 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [polEv.evidenceId],
            evidenceSource: `${evSource} :: accountPolicy.lockoutThreshold`,
            technicalExplanation: `Account lockout threshold is configured to ${pol.lockoutThreshold} attempts (policy ceiling: ${maxLockoutBaseline}; duration: ${pol.lockoutDurationMinutes ?? 'unknown'}m).`,
            riskAndImpact: 'Permissive lockout thresholds allow more password guesses per lockout window.',
            remediationGuidance: `Lower Account Lockout Threshold to <= ${maxLockoutBaseline} invalid attempts with >= 15 minute lockout duration.`,
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-002',
            title: `Account Lockout Policy Enforced (Threshold=${pol.lockoutThreshold})`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [polEv.evidenceId],
            evidenceSource: `${evSource} :: accountPolicy.lockoutThreshold`,
            technicalExplanation: `Lockout threshold is ${pol.lockoutThreshold} (<= ${maxLockoutBaseline}), duration=${pol.lockoutDurationMinutes ?? 'default'}m, observation window=${pol.lockoutWindowMinutes ?? 'default'}m.`,
            riskAndImpact: 'Brute-force logon attempts trigger account lockout.',
            remediationGuidance: 'Maintain lockout policy via Group Policy / MDM.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // --- Local Account & Privileged Group Checks (requires win_local_accounts_metadata) ---
    if (acctEv) {
      if (!section.localUsersCollected) {
        findings.push({
          moduleId: WIN_ACCOUNTS_MODULE_ID,
          controlId: 'WIN-ACCT-003',
          title: 'Local User Account Inventory Could Not Be Collected',
          severity: 'Informational',
          resultStatus: 'collection_error',
          evidenceReferences: [acctEv.evidenceId],
          evidenceSource: `${evSource} :: localUsers`,
          technicalExplanation:
            'Collector could not enumerate local user accounts (e.g., Get-LocalUser unavailable or host is a Domain Controller without local SAM).',
          riskAndImpact: 'Built-in Guest and local account hygiene could not be verified.',
          remediationGuidance:
            'On non-DC Windows hosts, verify Microsoft.PowerShell.LocalAccounts availability and re-collect.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        // WIN-ACCT-003: Built-in Guest Account Status (RID 501 or name Guest)
        const guest = section.localUsers.find(
          (u) => u.rid === 501 || u.name.toLowerCase() === 'guest'
        );
        if (!guest) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-003',
            title: 'Built-In Guest Account (RID 501) Not Present in Collected Inventory',
            severity: 'Informational',
            resultStatus: 'insufficient_evidence',
            evidenceReferences: [acctEv.evidenceId],
            evidenceSource: `${evSource} :: localUsers`,
            technicalExplanation: `Could not locate RID 501 / Guest account among ${section.localUsers.length} collected local user record(s)${section.localUsersTruncated ? ' (list truncated)' : ''}.`,
            riskAndImpact: 'Guest account status could not be confirmed.',
            remediationGuidance: 'Inspect local accounts directly to confirm RID 501 Guest is disabled.',
            confidence: 'Low',
            evidenceQuality: 'partial',
          });
        } else if (guest.enabled) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-003',
            title: `Built-In Guest Account '${guest.name}' Is Enabled`,
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [acctEv.evidenceId],
            evidenceSource: `${evSource} :: localUsers[${guest.name}]`,
            technicalExplanation: `Built-in Guest account '${guest.name}' (RID=${guest.rid ?? 'unknown'}) is currently enabled.`,
            riskAndImpact:
              'An enabled Guest account allows unauthenticated or unattributed local/network access without individual accountability.',
            remediationGuidance: `Disable the built-in Guest account via Group Policy ('Accounts: Guest account status = Disabled') or Disable-LocalUser.`,
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-003',
            title: `Built-In Guest Account '${guest.name}' Is Disabled`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [acctEv.evidenceId],
            evidenceSource: `${evSource} :: localUsers[${guest.name}]`,
            technicalExplanation: `Built-in Guest account '${guest.name}' (RID=${guest.rid ?? '501'}) is disabled.`,
            riskAndImpact: 'Guest logon attack surface is disabled.',
            remediationGuidance: 'Keep built-in Guest account disabled.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }

        // WIN-ACCT-004: Local Account Password Flags Hygiene (never infers unused without activity proof)
        const enabledNoPwdRequired = section.localUsers.filter(
          (u) => u.enabled && !u.passwordRequired
        );
        const enabledNeverExpires = section.localUsers.filter(
          (u) => u.enabled && u.passwordNeverExpires && u.rid !== 500
        );
        const builtInAdmin = section.localUsers.find((u) => u.rid === 500);

        if (enabledNoPwdRequired.length > 0) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-004',
            title: `Enabled Local Account(s) With PasswordRequired=False (${enabledNoPwdRequired.length})`,
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [acctEv.evidenceId],
            evidenceSource: `${evSource} :: localUsers`,
            technicalExplanation: `Enabled local accounts permit blank/bypassed password requirements: ${enabledNoPwdRequired.map((u) => u.name).join(', ')}.`,
            riskAndImpact:
              'Accounts with PasswordRequired=False bypass minimum password length enforcement and may be assigned empty passwords.',
            remediationGuidance:
              'Require strong passwords on all enabled local accounts and disable unnecessary local accounts.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (enabledNeverExpires.length > 0 || (builtInAdmin?.enabled && builtInAdmin.name.toLowerCase() === 'administrator')) {
          const notes: string[] = [];
          if (enabledNeverExpires.length > 0) {
            notes.push(
              `non-RID-500 enabled local account(s) with PasswordNeverExpires: ${enabledNeverExpires.map((u) => u.name).join(', ')}`
            );
          }
          if (builtInAdmin?.enabled && builtInAdmin.name.toLowerCase() === 'administrator') {
            notes.push("built-in RID 500 'Administrator' account is enabled with default name");
          }
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-004',
            title: 'Local Account Hygiene Recommendations Identified',
            severity: 'Medium',
            resultStatus: 'warning',
            evidenceReferences: [acctEv.evidenceId],
            evidenceSource: `${evSource} :: localUsers`,
            technicalExplanation: `Observed local account hardening opportunities: ${notes.join('; ')}. Note: Account usage/inactivity is not inferred without authoritative logon audit history.`,
            riskAndImpact:
              'Default-named enabled Administrator accounts and non-expiring local accounts increase credential reuse and lateral movement risk if not managed by Windows LAPS.',
            remediationGuidance:
              'Manage local administrator credentials with Windows LAPS, disable or rename the built-in Administrator account where operationally feasible, and review PasswordNeverExpires exceptions.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-004',
            title: 'Local Account Password Flags Meet Baseline Hygiene',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [acctEv.evidenceId],
            evidenceSource: `${evSource} :: localUsers`,
            technicalExplanation: `Reviewed ${section.localUsers.length} local user account(s); zero enabled accounts have PasswordRequired=False and no unexpected non-expiring local accounts were flagged.`,
            riskAndImpact: 'Local account flags align with least-privilege hygiene.',
            remediationGuidance: 'Continue managing local accounts via LAPS and periodic access reviews.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }

      // WIN-ACCT-005: Local Administrators & Privileged Group Membership
      const adminsGroup = section.privilegedGroups.find(
        (g) => g.groupName.toLowerCase() === 'administrators'
      );
      if (!adminsGroup || !adminsGroup.collected) {
        findings.push({
          moduleId: WIN_ACCOUNTS_MODULE_ID,
          controlId: 'WIN-ACCT-005',
          title: 'Local Administrators Group Membership Could Not Be Verified',
          severity: 'Informational',
          resultStatus: adminsGroup ? 'collection_error' : 'insufficient_evidence',
          evidenceReferences: [acctEv.evidenceId],
          evidenceSource: `${evSource} :: privilegedGroups[Administrators]`,
          technicalExplanation:
            'Membership of the local Administrators group was unavailable in the collected snapshot.',
          riskAndImpact: 'Unauthorized or overly broad local privilege grants cannot be detected.',
          remediationGuidance:
            'Re-run collector with read access to local group membership (Get-LocalGroupMember).',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        const unsafeBroad = adminsGroup.members.filter((m) => BROAD_UNSAFE_ADMIN_PRINCIPALS.test(m));
        const memberCount = adminsGroup.memberCount ?? adminsGroup.members.length;
        if (unsafeBroad.length > 0) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-005',
            title: 'Broad Non-Privileged Principal Found in Local Administrators Group',
            severity: 'Critical',
            resultStatus: 'fail',
            evidenceReferences: [acctEv.evidenceId],
            evidenceSource: `${evSource} :: privilegedGroups[Administrators]`,
            technicalExplanation: `Local Administrators group includes overly broad principal(s): ${unsafeBroad.join(', ')} (total members: ${memberCount}).`,
            riskAndImpact:
              'Granting broad groups such as Domain Users, Authenticated Users, or Everyone local administrator rights allows trivial privilege escalation by any standard user.',
            remediationGuidance:
              'Immediately remove non-privileged broad groups from local Administrators and enforce Restricted Groups / Group Policy Preferences.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (memberCount > 3) {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-005',
            title: `Elevated Local Administrators Group Membership Count (${memberCount} Members)`,
            severity: 'Medium',
            resultStatus: 'warning',
            evidenceReferences: [acctEv.evidenceId],
            evidenceSource: `${evSource} :: privilegedGroups[Administrators]`,
            technicalExplanation: `Local Administrators group contains ${memberCount} member(s)${adminsGroup.truncated ? ' (truncated)' : ''}: ${adminsGroup.members.slice(0, 8).join(', ')}.`,
            riskAndImpact:
              'Excessive membership in local Administrators expands lateral movement blast radius.',
            remediationGuidance:
              'Audit local Administrators membership and restrict it to minimal tier-appropriate administrative principals.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: WIN_ACCOUNTS_MODULE_ID,
            controlId: 'WIN-ACCT-005',
            title: `Local Administrators Membership Is Minimal (${memberCount} Member${memberCount === 1 ? '' : 's'})`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [acctEv.evidenceId],
            evidenceSource: `${evSource} :: privilegedGroups[Administrators]`,
            technicalExplanation: `Local Administrators contains ${memberCount} member(s) with no broad unsafe groups detected: ${adminsGroup.members.join(', ') || 'none'}.`,
            riskAndImpact: 'Local administrative membership adheres to least-privilege sizing.',
            remediationGuidance: 'Enforce membership baseline via Group Policy Restricted Groups.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    return findings;
  },
};
