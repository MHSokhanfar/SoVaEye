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
  type ValidatedAdBundleEnvelope,
} from './bundleSchema.ts';

export const AD_STALE_KRBTGT_MODULE_ID = 'ad_stale_accounts_krbtgt';
export const AD_STALE_KRBTGT_EVIDENCE_ID = 'ad_account_hygiene_summary';

export interface NormalizedKrbtgtAccountMetadata {
  readonly found: boolean;
  readonly samAccountName: string;
  readonly enabled: boolean | null;
  readonly passwordLastSet: string | null;
  readonly passwordAgeDays: number | null;
  readonly supportedEncryptionTypes: number | null;
}

export interface NormalizedStaleAccountSample {
  readonly samAccountName: string;
  readonly enabled: boolean;
  readonly isPrivileged: boolean;
  readonly passwordNeverExpires: boolean | null;
  readonly lastLogonTimestampAgeDays: number | null;
  readonly passwordAgeDays: number | null;
}

export interface NormalizedAccountHygieneSummary {
  readonly status: string;
  readonly querySucceeded: boolean;
  readonly krbtgt: NormalizedKrbtgtAccountMetadata;
  readonly totalEnabledUsers: number | null;
  readonly staleEnabledUsersCount: number | null;
  readonly missingLastLogonTimestampUsersCount: number | null;
  readonly passwordNeverExpiresUsersCount: number | null;
  readonly stalePrivilegedAccountsCount: number | null;
  readonly privilegedPasswordNeverExpiresCount: number | null;
  readonly stalePrivilegedSamples: readonly NormalizedStaleAccountSample[];
  readonly totalEnabledComputers: number | null;
  readonly staleEnabledComputersCount: number | null;
  readonly missingLastLogonTimestampComputersCount: number | null;
  readonly nonGmsaServiceAccountsCount: number | null;
  readonly nonGmsaPasswordNeverExpiresCount: number | null;
  readonly gmsaAccountCount: number | null;
  readonly collectorStaleThresholdDays: number | null;
  readonly replicationLagNotice: string | null;
  readonly truncated: boolean;
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableNum(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.round(v * 10) / 10 : null;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asStr(v: unknown, fallback = 'Unknown', maxLen = 128): string {
  if (typeof v !== 'string') return fallback;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : fallback;
}

function clampSetting(
  raw: unknown,
  defaultVal: number,
  minVal: number,
  maxVal: number
): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) return defaultVal;
  return Math.min(maxVal, Math.max(minVal, Math.floor(raw)));
}

export function normalizeAdAccountHygieneEvidence(
  rawSection: Record<string, unknown>
): NormalizedAccountHygieneSummary {
  const rawKrb = asRecord(rawSection.krbtgt);
  const rawSamples = Array.isArray(rawSection.stalePrivilegedSamples)
    ? rawSection.stalePrivilegedSamples
    : [];
  const stalePrivilegedSamples: NormalizedStaleAccountSample[] = rawSamples
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 100)
    .map((item) => {
      const r = item as Record<string, unknown>;
      return {
        samAccountName: asStr(r.samAccountName, 'unknown', 128),
        enabled: r.enabled !== false,
        isPrivileged: Boolean(r.isPrivileged),
        passwordNeverExpires: asNullableBool(r.passwordNeverExpires),
        lastLogonTimestampAgeDays: asNullableNum(r.lastLogonTimestampAgeDays),
        passwordAgeDays: asNullableNum(r.passwordAgeDays),
      };
    });

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    querySucceeded: rawSection.querySucceeded !== false && rawSection.status !== 'unavailable',
    krbtgt: {
      found: rawKrb.found === true || typeof rawKrb.passwordAgeDays === 'number',
      samAccountName: asStr(rawKrb.samAccountName, 'krbtgt', 64),
      enabled: asNullableBool(rawKrb.enabled),
      passwordLastSet: typeof rawKrb.passwordLastSet === 'string' ? rawKrb.passwordLastSet.trim().slice(0, 64) : null,
      passwordAgeDays: asNullableNum(rawKrb.passwordAgeDays),
      supportedEncryptionTypes: asNullableInt(rawKrb.supportedEncryptionTypes),
    },
    totalEnabledUsers: asNullableInt(rawSection.totalEnabledUsers),
    staleEnabledUsersCount: asNullableInt(rawSection.staleEnabledUsersCount),
    missingLastLogonTimestampUsersCount: asNullableInt(rawSection.missingLastLogonTimestampUsersCount),
    passwordNeverExpiresUsersCount: asNullableInt(rawSection.passwordNeverExpiresUsersCount),
    stalePrivilegedAccountsCount: asNullableInt(rawSection.stalePrivilegedAccountsCount),
    privilegedPasswordNeverExpiresCount: asNullableInt(rawSection.privilegedPasswordNeverExpiresCount),
    stalePrivilegedSamples,
    totalEnabledComputers: asNullableInt(rawSection.totalEnabledComputers),
    staleEnabledComputersCount: asNullableInt(rawSection.staleEnabledComputersCount),
    missingLastLogonTimestampComputersCount: asNullableInt(rawSection.missingLastLogonTimestampComputersCount),
    nonGmsaServiceAccountsCount: asNullableInt(rawSection.nonGmsaServiceAccountsCount),
    nonGmsaPasswordNeverExpiresCount: asNullableInt(rawSection.nonGmsaPasswordNeverExpiresCount),
    gmsaAccountCount: asNullableInt(rawSection.gmsaAccountCount),
    collectorStaleThresholdDays: asNullableInt(rawSection.collectorStaleThresholdDays),
    replicationLagNotice:
      typeof rawSection.replicationLagNotice === 'string'
        ? rawSection.replicationLagNotice.trim().slice(0, 300)
        : null,
    truncated: Boolean(rawSection.truncated),
  };
}

export const adStaleAccountsKrbtgtModule: ExecutableAssessmentModule = {
  id: AD_STALE_KRBTGT_MODULE_ID,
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
            evidenceId: AD_STALE_KRBTGT_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedAdBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.staleAccountsKrbtgt;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AD_STALE_KRBTGT_SECTION',
            stage: 'evidence_collection',
            message:
              'Active Directory offline evidence bundle does not contain a modules.staleAccountsKrbtgt section (collect with sovaeye-ad-collector.ps1 v1.1.0+).',
            evidenceId: AD_STALE_KRBTGT_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildAdSectionEvidence({
      context,
      bundle,
      evidenceType: AD_STALE_KRBTGT_EVIDENCE_ID,
      sectionName: 'staleAccountsKrbtgt',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [AD_STALE_KRBTGT_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === AD_STALE_KRBTGT_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [AD_STALE_KRBTGT_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeAdAccountHygieneEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedAccountHygiene: normalized,
          },
        },
      ],
      missingRequiredEvidenceIds: [],
      errors: collected.errors,
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const ev = validated.normalizedEvidence.find(
      (e) => e.evidenceType === AD_STALE_KRBTGT_EVIDENCE_ID
    );
    if (!ev) return [];

    const maxKrbtgtAgeDays = clampSetting(context.moduleSettings?.maxKrbtgtAgeDays, 180, 30, 730);
    const staleAccountDays = clampSetting(context.moduleSettings?.staleAccountDays, 90, 14, 365);

    const content = asRecord(ev.content);
    const data = content.normalizedAccountHygiene as NormalizedAccountHygieneSummary;
    const scope = content.scope as AdBundleScopeMetadata | undefined;
    const execCtx = content.executionContext as AdBundleExecutionContextMetadata | undefined;
    const domain = content.domain as AdBundleDomainMetadata | undefined;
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
        moduleId: AD_STALE_KRBTGT_MODULE_ID,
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
          'Microsoft Best Practices for Securing Active Directory (KRBTGT & Account Lifecycle)',
          'CIS Microsoft Windows Server / Active Directory Benchmark',
        ],
      });
    };

    const scopeNote = `Scope boundary: Timestamp & account hygiene metadata queried for ${domain?.dnsRoot || 'unknown'} via ${scope?.queriedDomainController || 'unknown DC'} (maxKrbtgtAgeDays=${maxKrbtgtAgeDays}, staleAccountDays=${staleAccountDays}). Read-only metadata inspection only; never extracts passwords/hashes/tickets or modifies accounts/KRBTGT.`;

    // AD-LIFE-000: Completeness, truncation, staleness
    if (!data.querySucceeded || data.status === 'unavailable' || data.status === 'uncollected') {
      push({
        controlId: 'AD-LIFE-000',
        title: 'AD Lifecycle & KRBTGT Hygiene Evidence Unavailable or Uncollected',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'missing',
        evidenceSource: `${filename} :: modules.staleAccountsKrbtgt`,
        technicalExplanation:
          execCtx && !execCtx.adPowerShellModuleAvailable
            ? `ActiveDirectory PowerShell module was unavailable during collection. Missing evidence never defaults to PASS. ${scopeNote}`
            : `KRBTGT and account hygiene metadata was unavailable (status='${data.status}', errors=${sectionErrors.length}). Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact: 'Aged KRBTGT keys and inactive privileged accounts cannot be verified without directory metadata.',
        remediationGuidance: 'Run collectors/ad/sovaeye-ad-collector.ps1 with RSAT ActiveDirectory module installed.',
      });
      return findings;
    }

    if (data.status === 'error' || sectionErrors.length > 0 || data.truncated) {
      push({
        controlId: 'AD-LIFE-000',
        title: data.truncated
          ? 'AD Lifecycle Query Reached Bounded Record Limit'
          : 'AD Lifecycle Collection Recorded Partial Errors',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.staleAccountsKrbtgt`,
        technicalExplanation: `Section status='${data.status}', truncated=${String(data.truncated)}, errors=${sectionErrors.length}. ${scopeNote}`,
        riskAndImpact: 'Bounded/partial queries may undercount inactive accounts in large directories.',
        remediationGuidance: 'Increase -MaxRecordsPerCategory (within 512 KB ceiling) or inspect AD query logs.',
      });
    } else if (stale) {
      push({
        controlId: 'AD-LIFE-000',
        title: 'AD Lifecycle Offline Bundle Exceeds 7-Day Freshness Window',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: collectedAt`,
        technicalExplanation: `Offline bundle is ${ageHours} hours old (collectedAt=${collectedAtIso}). ${scopeNote}`,
        riskAndImpact: 'KRBTGT rotation timestamps and account inactivity durations shift over time.',
        remediationGuidance: 'Collect a fresh read-only bundle via sovaeye-ad-collector.ps1.',
      });
    }

    // AD-LIFE-001: KRBTGT Key Rotation Age
    if (!data.krbtgt.found || data.krbtgt.passwordAgeDays === null) {
      push({
        controlId: 'AD-LIFE-001',
        title: 'KRBTGT Password Rotation Timestamp Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.staleAccountsKrbtgt.krbtgt`,
        technicalExplanation: `krbtgt PasswordLastSet / passwordAgeDays attribute was not present. Missing KRBTGT age never defaults to PASS. ${scopeNote}`,
        riskAndImpact: 'Unrotated KRBTGT keys allow Golden Ticket persistence across indefinite periods following any historical Tier-0 compromise.',
        remediationGuidance: 'Verify read access to CN=krbtgt,CN=Users and re-collect bundle.',
      });
    } else {
      const krbAge = data.krbtgt.passwordAgeDays;
      if (krbAge > maxKrbtgtAgeDays) {
        const isCriticalAge = krbAge >= Math.max(365, maxKrbtgtAgeDays * 2);
        push({
          controlId: 'AD-LIFE-001',
          title: `KRBTGT Password Age Exceeds Policy (${krbAge} Days > ${maxKrbtgtAgeDays} Days)`,
          severity: isCriticalAge ? 'Critical' : 'High',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt.krbtgt.passwordAgeDays`,
          technicalExplanation: `KRBTGT password was last rotated ${krbAge} days ago (passwordLastSet=${data.krbtgt.passwordLastSet || 'n/a'}), exceeding configured policy maximum of ${maxKrbtgtAgeDays} days. Note: AD retains both current and previous KRBTGT keys, so planned KRBTGT rotation requires two spaced rotations across full replication intervals. ${scopeNote}`,
          riskAndImpact:
            'Long-lived KRBTGT keys extend the blast window of any stolen KRBTGT hash (Golden Ticket persistence) indefinitely until two rotation cycles complete.',
          remediationGuidance:
            `Schedule a controlled two-stage KRBTGT password rotation (>= 10-24 hours between rotations to cover TGT lifetime and AD replication across all DCs, including RODCs if present) to enforce <= ${maxKrbtgtAgeDays}-day key hygiene.`,
        });
      } else if (krbAge >= Math.floor(maxKrbtgtAgeDays * 0.8)) {
        push({
          controlId: 'AD-LIFE-001',
          title: `KRBTGT Password Age Approaching Rotation Threshold (${krbAge} / ${maxKrbtgtAgeDays} Days)`,
          severity: 'Low',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt.krbtgt.passwordAgeDays`,
          technicalExplanation: `KRBTGT password age is ${krbAge} days against threshold ${maxKrbtgtAgeDays} days (>= 80% of lifecycle window). ${scopeNote}`,
          riskAndImpact: 'Approaching the maximum rotation window requires scheduling upcoming dual-stage rotation.',
          remediationGuidance: `Plan the next two-stage KRBTGT key rotation before reaching ${maxKrbtgtAgeDays} days.`,
        });
      } else {
        push({
          controlId: 'AD-LIFE-001',
          title: `KRBTGT Password Age Within Policy (${krbAge} <= ${maxKrbtgtAgeDays} Days)`,
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt.krbtgt.passwordAgeDays`,
          technicalExplanation: `KRBTGT password age is ${krbAge} days (last set ${data.krbtgt.passwordLastSet || 'recorded'}), within configured policy <= ${maxKrbtgtAgeDays} days. ${scopeNote}`,
          riskAndImpact: 'Regular KRBTGT rotation bounds long-term Golden Ticket persistence windows.',
          remediationGuidance: 'Continue scheduled KRBTGT rotation cadence.',
        });
      }
    }

    // AD-LIFE-002: Privileged Account Inactivity & Privileged PasswordNeverExpires
    if (
      data.stalePrivilegedAccountsCount === null &&
      data.privilegedPasswordNeverExpiresCount === null
    ) {
      push({
        controlId: 'AD-LIFE-002',
        title: 'Privileged Account Staleness & PasswordNeverExpires Metadata Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.staleAccountsKrbtgt`,
        technicalExplanation: `Privileged account inactivity and PasswordNeverExpires counts were not collected. Missing privileged hygiene telemetry never evaluates as PASS. ${scopeNote}`,
        riskAndImpact: 'Inactive or non-expiring administrative accounts create dormant Tier-0 takeover exposure.',
        remediationGuidance: 'Ensure collector inspects adminCount=1 / Tier-0 users for lastLogonTimestamp and PasswordNeverExpires.',
      });
    } else {
      const stalePriv = data.stalePrivilegedAccountsCount ?? 0;
      const pnePriv = data.privilegedPasswordNeverExpiresCount ?? 0;
      if (stalePriv > 0 || pnePriv > 0) {
        push({
          controlId: 'AD-LIFE-002',
          title: `Privileged Account Hygiene Issues: ${stalePriv} Stale / ${pnePriv} PasswordNeverExpires`,
          severity: stalePriv > 0 ? 'High' : 'Medium',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt`,
          technicalExplanation: `Found ${stalePriv} enabled privileged account(s) inactive beyond ${staleAccountDays} days (collector threshold=${data.collectorStaleThresholdDays ?? staleAccountDays}d) and ${pnePriv} enabled privileged account(s) with PasswordNeverExpires=True. Samples: ${
            data.stalePrivilegedSamples
              .slice(0, 5)
              .map(
                (s) =>
                  `${s.samAccountName}(staleDays=${s.lastLogonTimestampAgeDays ?? 'none'}, pwdAge=${s.passwordAgeDays ?? '?'}, pne=${String(s.passwordNeverExpires)})`
              )
              .join('; ') || 'summary counts only'
          }. ${scopeNote}`,
          riskAndImpact:
            'Dormant administrative accounts and non-expiring privileged credentials retain full Tier-0 privileges without active custodian monitoring.',
          remediationGuidance:
            'Disable or deprovision inactive privileged accounts, remove PasswordNeverExpires from privileged interactive accounts, and govern break-glass accounts with documented exception monitoring.',
        });
      } else {
        push({
          controlId: 'AD-LIFE-002',
          title: 'Zero Stale or PasswordNeverExpires Privileged Accounts Detected',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt`,
          technicalExplanation: `All evaluated enabled privileged accounts showed activity within ${data.collectorStaleThresholdDays ?? staleAccountDays} days and PasswordNeverExpires=False. ${scopeNote}`,
          riskAndImpact: 'Minimizes dormant privileged attack surface.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-LIFE-003: Stale Enabled User Accounts & Explicit Separation of Missing lastLogonTimestamp
    if (data.staleEnabledUsersCount === null) {
      push({
        controlId: 'AD-LIFE-003',
        title: 'Enabled User Inactivity Telemetry Uncollected',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.staleAccountsKrbtgt.staleEnabledUsersCount`,
        technicalExplanation: `staleEnabledUsersCount was not collected. Missing user lifecycle metrics never default to PASS. ${scopeNote}`,
        riskAndImpact: 'Dormant user accounts may remain enabled after offboarding.',
        remediationGuidance: 'Re-run AD collector to export enabled user inactivity summary.',
      });
    } else {
      const missingTsUsers = data.missingLastLogonTimestampUsersCount ?? 0;
      const thresholdUsed = data.collectorStaleThresholdDays ?? staleAccountDays;
      if (data.staleEnabledUsersCount > 0) {
        push({
          controlId: 'AD-LIFE-003',
          title: `Stale Enabled User Accounts Exceeding ${thresholdUsed} Days (${data.staleEnabledUsersCount})`,
          severity: data.staleEnabledUsersCount >= 25 ? 'High' : 'Medium',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt.staleEnabledUsersCount`,
          technicalExplanation: `Identified ${data.staleEnabledUsersCount} enabled user account(s) (of ${data.totalEnabledUsers ?? 'unknown'} enabled users) with lastLogonTimestamp older than ${thresholdUsed} days.${missingTsUsers > 0 ? ` Separately, ${missingTsUsers} enabled user account(s) had null/missing lastLogonTimestamp; missing timestamps are NOT equated with confirmed inactivity because newly provisioned, service, or non-interactive accounts may have null lastLogonTimestamp.` : ''} ${scopeNote}`,
          riskAndImpact: 'Dormant enabled accounts expand password-spraying targets and risk orphaned access if HR offboarding missed AD deprovisioning.',
          remediationGuidance: 'Review stale enabled accounts against HR records, disable accounts inactive beyond policy, and verify provisioning workflows for accounts missing lastLogonTimestamp.',
        });
      } else if (missingTsUsers > 0) {
        push({
          controlId: 'AD-LIFE-003',
          title: `Zero Confirmed Stale Users; ${missingTsUsers} Enabled User(s) Lack lastLogonTimestamp`,
          severity: 'Low',
          resultStatus: 'warning',
          confidence: 'Medium',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt.missingLastLogonTimestampUsersCount`,
          technicalExplanation: `0 enabled users had confirmed lastLogonTimestamp > ${thresholdUsed} days. Separately, ${missingTsUsers} enabled user account(s) had a null lastLogonTimestamp. Because missing lastLogonTimestamp may represent never-logged-on accounts, newly created users, or non-interactive service identities, SoVaEye never conflates null timestamps with confirmed inactivity. ${scopeNote}`,
          riskAndImpact: 'Unverified enabled accounts that have never authenticated could represent unused pre-provisioned identities.',
          remediationGuidance: 'Audit enabled user accounts with null lastLogonTimestamp against creation date (whenCreated) and service inventory.',
        });
      } else {
        push({
          controlId: 'AD-LIFE-003',
          title: `Zero Stale Enabled User Accounts (> ${thresholdUsed} Days)`,
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt.staleEnabledUsersCount`,
          technicalExplanation: `All ${data.totalEnabledUsers ?? 0} enabled user accounts have lastLogonTimestamp within ${thresholdUsed} days (0 null timestamps). ${scopeNote}`,
          riskAndImpact: 'Healthy user account lifecycle hygiene.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-LIFE-004: Stale Enabled Computer Accounts
    if (data.staleEnabledComputersCount !== null) {
      const missingCompTs = data.missingLastLogonTimestampComputersCount ?? 0;
      const thresholdUsed = data.collectorStaleThresholdDays ?? staleAccountDays;
      if (data.staleEnabledComputersCount > 0) {
        push({
          controlId: 'AD-LIFE-004',
          title: `Stale Enabled Computer Accounts Detected (${data.staleEnabledComputersCount})`,
          severity: 'Medium',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt.staleEnabledComputersCount`,
          technicalExplanation: `Detected ${data.staleEnabledComputersCount} enabled computer object(s) (of ${data.totalEnabledComputers ?? 'unknown'}) with lastLogonTimestamp > ${thresholdUsed} days.${missingCompTs > 0 ? ` ${missingCompTs} enabled computer(s) lacked lastLogonTimestamp (reported separately).` : ''} ${scopeNote}`,
          riskAndImpact: 'Abandoned enabled computer accounts retain machine account credentials and SPN registrations.',
          remediationGuidance: 'Verify decommissioned servers/workstations are disabled and moved to a quarantined OU or deleted.',
        });
      } else {
        push({
          controlId: 'AD-LIFE-004',
          title: `Zero Confirmed Stale Enabled Computer Accounts (> ${thresholdUsed} Days)`,
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt.staleEnabledComputersCount`,
          technicalExplanation: `0 enabled computer objects showed lastLogonTimestamp > ${thresholdUsed} days (missingTimestamp=${missingCompTs}). ${scopeNote}`,
          riskAndImpact: 'Limits orphaned machine account exposure.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-LIFE-005: Non-gMSA Service Accounts & Workforce PasswordNeverExpires Hygiene
    const nonGmsaPne = data.nonGmsaPasswordNeverExpiresCount ?? 0;
    const totalPne = data.passwordNeverExpiresUsersCount ?? 0;
    if (data.passwordNeverExpiresUsersCount !== null || data.nonGmsaPasswordNeverExpiresCount !== null) {
      if (nonGmsaPne > 0 || totalPne > 0) {
        push({
          controlId: 'AD-LIFE-005',
          title: `Accounts with PasswordNeverExpires Enabled (${totalPne} Users / ${nonGmsaPne} Non-gMSA Services)`,
          severity: nonGmsaPne > 0 ? 'Medium' : 'Low',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt`,
          technicalExplanation: `Found ${totalPne} enabled user account(s) and ${nonGmsaPne} non-gMSA service-like account(s) configured with PasswordNeverExpires=True (domain gMSAs=${data.gmsaAccountCount ?? 0}). ${scopeNote}`,
          riskAndImpact: 'Static non-expiring credentials on standard service user accounts increase long-term credential compromise and Kerberoasting risk compared to automatic 30-day gMSA key rotation.',
          remediationGuidance: 'Migrate eligible static service accounts to Group Managed Service Accounts (gMSA) and review exceptions requiring PasswordNeverExpires.',
        });
      } else {
        push({
          controlId: 'AD-LIFE-005',
          title: 'Zero Enabled User or Non-gMSA Service Accounts with PasswordNeverExpires',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.staleAccountsKrbtgt`,
          technicalExplanation: `0 enabled users or non-gMSA service accounts carry PasswordNeverExpires=True (gMSA count=${data.gmsaAccountCount ?? 0}). ${scopeNote}`,
          riskAndImpact: 'Prevents forgotten static non-rotating service passwords.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-LIFE-006: Mandatory AD lastLogonTimestamp 14-day Replication Lag & Single-DC Transparency Notice
    push({
      controlId: 'AD-LIFE-006',
      title: 'AD Timestamp Replication Lag (14-Day Window) & Single-DC Coverage Notice',
      severity: 'Informational',
      resultStatus: 'pass',
      confidence: 'High',
      evidenceQuality: 'verified',
      evidenceSource: `${filename} :: scope`,
      technicalExplanation:
        data.replicationLagNotice ||
        `Active Directory's replicated lastLogonTimestamp attribute has an intentional 9-to-14-day update/replication lag (msDS-LogonTimeSyncInterval), and non-replicated lastLogon attributes vary per Domain Controller. Because this offline bundle reflects a ${scope?.collectionScopeType || scope?.coverageLevel || 'single_dc'} snapshot (${scope?.queriedDomainController || 'unknown DC'}), accounts active only within the past 14 days may not yet reflect updated lastLogonTimestamp values; inactivity thresholds should incorporate this margin.`,
      riskAndImpact: 'Misinterpreting the 14-day lastLogonTimestamp replication window as real-time inactivity can trigger premature account lockouts or false positives.',
      remediationGuidance: 'Maintain inactivity disable thresholds >= 30-90 days and correlate with non-replicated lastLogon across all DCs or SIEM logon telemetry before disabling borderline accounts.',
    });

    return findings;
  },
};
