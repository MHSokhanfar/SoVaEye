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

export const AD_PASSWORD_FGPP_MODULE_ID = 'ad_domain_password_fgpp';
export const AD_PASSWORD_FGPP_EVIDENCE_ID = 'ad_password_policies';

export interface NormalizedDefaultDomainPolicy {
  readonly minPasswordLength: number | null;
  readonly passwordHistoryCount: number | null;
  readonly complexityEnabled: boolean | null;
  readonly reversibleEncryptionEnabled: boolean | null;
  readonly maxPasswordAgeDays: number | null;
  readonly minPasswordAgeDays: number | null;
  readonly lockoutThreshold: number | null;
  readonly lockoutDurationMinutes: number | null;
  readonly lockoutObservationMinutes: number | null;
}

export interface NormalizedFineGrainedPso {
  readonly name: string;
  readonly precedence: number | null;
  readonly minPasswordLength: number | null;
  readonly passwordHistoryCount: number | null;
  readonly complexityEnabled: boolean | null;
  readonly reversibleEncryptionEnabled: boolean | null;
  readonly maxPasswordAgeDays: number | null;
  readonly minPasswordAgeDays: number | null;
  readonly lockoutThreshold: number | null;
  readonly lockoutDurationMinutes: number | null;
  readonly lockoutObservationMinutes: number | null;
  readonly appliesToCount: number;
  readonly appliesToPrincipals: readonly string[];
}

export interface NormalizedGpoDefaultDomainPolicy {
  readonly collected: boolean;
  readonly minPasswordLength: number | null;
  readonly complexityEnabled: boolean | null;
  readonly passwordHistoryCount: number | null;
  readonly reversibleEncryptionEnabled: boolean | null;
  readonly lockoutThreshold: number | null;
}

export interface NormalizedAdPasswordPolicyEvidence {
  readonly status: string;
  readonly defaultDomainPolicy: NormalizedDefaultDomainPolicy | null;
  readonly fineGrainedPolicies: readonly NormalizedFineGrainedPso[];
  readonly psoQuerySucceeded: boolean;
  readonly psoTruncated: boolean;
  readonly gpoDefaultDomainPolicy: NormalizedGpoDefaultDomainPolicy;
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

export function normalizeAdPasswordPolicyEvidence(
  rawSection: Record<string, unknown>
): NormalizedAdPasswordPolicyEvidence {
  const rawDef = rawSection.defaultDomainPolicy;
  const defaultDomainPolicy: NormalizedDefaultDomainPolicy | null =
    rawDef && typeof rawDef === 'object' && !Array.isArray(rawDef)
      ? (() => {
          const r = rawDef as Record<string, unknown>;
          return {
            minPasswordLength: asNullableInt(r.minPasswordLength),
            passwordHistoryCount: asNullableInt(r.passwordHistoryCount),
            complexityEnabled: asNullableBool(r.complexityEnabled),
            reversibleEncryptionEnabled: asNullableBool(r.reversibleEncryptionEnabled),
            maxPasswordAgeDays: asNullableNum(r.maxPasswordAgeDays),
            minPasswordAgeDays: asNullableNum(r.minPasswordAgeDays),
            lockoutThreshold: asNullableInt(r.lockoutThreshold),
            lockoutDurationMinutes: asNullableNum(r.lockoutDurationMinutes),
            lockoutObservationMinutes: asNullableNum(r.lockoutObservationMinutes),
          };
        })()
      : null;

  const rawPsos = Array.isArray(rawSection.fineGrainedPolicies)
    ? rawSection.fineGrainedPolicies
    : [];
  const fineGrainedPolicies: NormalizedFineGrainedPso[] = rawPsos
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 250)
    .map((item) => {
      const r = item as Record<string, unknown>;
      const principals = Array.isArray(r.appliesToPrincipals)
        ? r.appliesToPrincipals
            .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
            .slice(0, 50)
            .map((p) => p.trim().slice(0, 128))
        : [];
      return {
        name: asStr(r.name, 'UnnamedPSO', 128),
        precedence: asNullableInt(r.precedence),
        minPasswordLength: asNullableInt(r.minPasswordLength),
        passwordHistoryCount: asNullableInt(r.passwordHistoryCount),
        complexityEnabled: asNullableBool(r.complexityEnabled),
        reversibleEncryptionEnabled: asNullableBool(r.reversibleEncryptionEnabled),
        maxPasswordAgeDays: asNullableNum(r.maxPasswordAgeDays),
        minPasswordAgeDays: asNullableNum(r.minPasswordAgeDays),
        lockoutThreshold: asNullableInt(r.lockoutThreshold),
        lockoutDurationMinutes: asNullableNum(r.lockoutDurationMinutes),
        lockoutObservationMinutes: asNullableNum(r.lockoutObservationMinutes),
        appliesToCount: asNullableInt(r.appliesToCount) ?? principals.length,
        appliesToPrincipals: principals,
      };
    });

  const rawGpo = asRecord(rawSection.gpoDefaultDomainPolicy);

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    defaultDomainPolicy,
    fineGrainedPolicies,
    psoQuerySucceeded: Boolean(rawSection.psoQuerySucceeded),
    psoTruncated: Boolean(rawSection.psoTruncated),
    gpoDefaultDomainPolicy: {
      collected: Boolean(rawGpo.collected),
      minPasswordLength: asNullableInt(rawGpo.minPasswordLength),
      complexityEnabled: asNullableBool(rawGpo.complexityEnabled),
      passwordHistoryCount: asNullableInt(rawGpo.passwordHistoryCount),
      reversibleEncryptionEnabled: asNullableBool(rawGpo.reversibleEncryptionEnabled),
      lockoutThreshold: asNullableInt(rawGpo.lockoutThreshold),
    },
  };
}

export const adDomainPasswordFgppModule: ExecutableAssessmentModule = {
  id: AD_PASSWORD_FGPP_MODULE_ID,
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
            evidenceId: AD_PASSWORD_FGPP_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedAdBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.passwordPolicy;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AD_PASSWORD_POLICY_SECTION',
            stage: 'evidence_collection',
            message:
              'Active Directory offline evidence bundle does not contain a modules.passwordPolicy section.',
            evidenceId: AD_PASSWORD_FGPP_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildAdSectionEvidence({
      context,
      bundle,
      evidenceType: AD_PASSWORD_FGPP_EVIDENCE_ID,
      sectionName: 'passwordPolicy',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [AD_PASSWORD_FGPP_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === AD_PASSWORD_FGPP_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [AD_PASSWORD_FGPP_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeAdPasswordPolicyEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedPasswordPolicy: normalized,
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
      (e) => e.evidenceType === AD_PASSWORD_FGPP_EVIDENCE_ID
    );
    if (!ev) return [];

    const content = asRecord(ev.content);
    const data = content.normalizedPasswordPolicy as NormalizedAdPasswordPolicyEvidence;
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
        moduleId: AD_PASSWORD_FGPP_MODULE_ID,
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
          'CIS Microsoft Windows Server / Active Directory Benchmark — Password & Lockout Policy',
          'NIST SP 800-63B Digital Identity Guidelines',
        ],
      });
    };

    const scopeNote = `Scope boundary: Domain-level policy snapshot queried from ${scope?.queriedDomainController || 'unknown DC'} for domain ${domain?.dnsRoot || 'unknown'} (${scope?.coverageLevel || 'single_domain_controller'}); does not assert posture for other domains in the forest.`;

    // AD-PWD-000: Evidence completeness, permissions, truncation, staleness
    if (!data.defaultDomainPolicy || data.status === 'unavailable') {
      push({
        controlId: 'AD-PWD-000',
        title: 'AD Domain Password Policy Evidence Unavailable or Uncollected',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'missing',
        evidenceSource: `${filename} :: modules.passwordPolicy`,
        technicalExplanation:
          execCtx && !execCtx.adPowerShellModuleAvailable
            ? `ActiveDirectory PowerShell module (RSAT-AD-PowerShell) was unavailable during collection (${execCtx.unavailableDependencies.join(', ') || 'missing ActiveDirectory'}). Missing directory evidence is never evaluated as PASS. ${scopeNote}`
            : sectionErrors.length > 0
              ? `Collector recorded ${sectionErrors.length} error(s): ${sectionErrors
                  .slice(0, 3)
                  .map((e) => `${e.code || 'ERROR'}: ${e.message || e.item || 'query failed'}`)
                  .join('; ')}. Missing evidence never evaluates as PASS. ${scopeNote}`
              : `modules.passwordPolicy did not include Default Domain Policy attributes. Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact:
          'Without verified AD DS domain policy metadata, minimum credential length, reversible encryption, and lockout enforcement cannot be confirmed.',
        remediationGuidance:
          'Run collectors/ad/sovaeye-ad-collector.ps1 on a Domain Controller or management host with RSAT ActiveDirectory and GroupPolicy PowerShell modules installed.',
      });
      return findings;
    }

    if (data.status === 'error' || sectionErrors.length > 0 || data.psoTruncated) {
      push({
        controlId: 'AD-PWD-000',
        title: data.psoTruncated
          ? 'AD Fine-Grained Password Policy Collection Reached Record Limit'
          : 'AD Password Policy Evidence Collection Had Partial Errors',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.passwordPolicy`,
        technicalExplanation: `Section status='${data.status}', errors=${sectionErrors.length}, psoTruncated=${String(data.psoTruncated)}. ${
          sectionErrors.length > 0
            ? `Recorded errors: ${sectionErrors
                .slice(0, 3)
                .map((e) => `${e.code || 'ERROR'}: ${e.message || e.item || 'failed'}`)
                .join('; ')}. `
            : ''
        }Uncollected controls are never marked PASS. ${scopeNote}`,
        riskAndImpact:
          'Partial or truncated PSO collection may omit weaker or misconfigured Fine-Grained Password Policies.',
        remediationGuidance:
          'Run the collector with Domain User / Read-Only AD Auditor permissions covering the Password Settings Container (CN=Password Settings Container,CN=System) and adjust -MaxRecordsPerCategory if needed.',
      });
    } else if (stale) {
      push({
        controlId: 'AD-PWD-000',
        title: 'AD Evidence Bundle Exceeds Recommended 7-Day Freshness Window',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: collectedAt`,
        technicalExplanation: `Offline AD bundle is ${ageHours} hours old (collectedAt=${collectedAtIso}), exceeding the 168-hour freshness threshold. ${scopeNote}`,
        riskAndImpact:
          'Domain password policies and Fine-Grained PSO assignments may have changed since the bundle was collected.',
        remediationGuidance:
          'Collect a fresh read-only Active Directory offline bundle using collectors/ad/sovaeye-ad-collector.ps1.',
      });
    }

    const def = data.defaultDomainPolicy;
    const psoCaveat =
      data.fineGrainedPolicies.length > 0
        ? ` Note: ${data.fineGrainedPolicies.length} Fine-Grained Password Policy object(s) (PSOs) exist in this domain, so the Default Domain Policy does not apply to every account.`
        : '';

    // AD-PWD-001: Reversible encryption prohibition (Default Domain + all PSOs)
    const psosWithReversible = data.fineGrainedPolicies.filter(
      (p) => p.reversibleEncryptionEnabled === true
    );
    if (def.reversibleEncryptionEnabled === null && psosWithReversible.length === 0) {
      push({
        controlId: 'AD-PWD-001',
        title: 'AD Reversible Encryption Setting Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy.reversibleEncryptionEnabled`,
        technicalExplanation: `ReversibleEncryptionEnabled attribute was not collected from the Default Domain Policy. Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact:
          'If reversible encryption is enabled, directory credentials are stored in a recoverable form equivalent to plaintext.',
        remediationGuidance:
          'Verify Get-ADDefaultDomainPasswordPolicy returns ReversibleEncryptionEnabled=False and enforce it via Default Domain Policy.',
      });
    } else if (def.reversibleEncryptionEnabled === true || psosWithReversible.length > 0) {
      const affected = [
        def.reversibleEncryptionEnabled === true ? 'Default Domain Policy' : null,
        ...psosWithReversible.map((p) => `PSO '${p.name}' (precedence ${p.precedence ?? 'unknown'})`),
      ].filter(Boolean);
      push({
        controlId: 'AD-PWD-001',
        title: 'Active Directory Permits Reversible Password Encryption',
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.passwordPolicy`,
        technicalExplanation: `Reversible encryption is explicitly enabled in: ${affected.join(', ')}. ${scopeNote}`,
        riskAndImpact:
          'Storing credentials with reversible encryption allows anyone with NTDS.dit or DC replication access to recover original plaintext user credentials.',
        remediationGuidance:
          'Disable "Store passwords using reversible encryption" in Default Domain Policy and every Fine-Grained PSO, then force affected users to rotate their credentials.',
      });
    } else {
      push({
        controlId: 'AD-PWD-001',
        title: 'Reversible Password Encryption Disabled Across Evaluated Policies',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.passwordPolicy`,
        technicalExplanation: `ReversibleEncryptionEnabled is False in Default Domain Policy and all ${data.fineGrainedPolicies.length} collected PSO(s). ${scopeNote}`,
        riskAndImpact:
          'Disabling reversible encryption prevents recoverable cleartext storage in Active Directory.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-PWD-002: Default Domain minimum length, complexity & history
    if (
      def.minPasswordLength === null &&
      def.complexityEnabled === null &&
      def.passwordHistoryCount === null
    ) {
      push({
        controlId: 'AD-PWD-002',
        title: 'Default Domain Password Strength Attributes Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy`,
        technicalExplanation: `Minimum length, complexity, and history count were missing from Default Domain Policy evidence. ${scopeNote}`,
        riskAndImpact: 'Weak credential policies cannot be ruled out without verified AD policy metadata.',
        remediationGuidance: 'Re-run the collector with read access to the domain root object.',
      });
    } else {
      const len = def.minPasswordLength;
      const hist = def.passwordHistoryCount;
      const cplx = def.complexityEnabled;
      const isWeakLen = len !== null && len < 12;
      const isBorderlineLen = len !== null && len >= 12 && len < 14;
      const isWeakHist = hist !== null && hist < 12;
      const isBorderlineHist = hist !== null && hist >= 12 && hist < 24;
      const cplxDisabled = cplx === false;

      if (isWeakLen || (cplxDisabled && (len === null || len < 16)) || isWeakHist) {
        push({
          controlId: 'AD-PWD-002',
          title: 'Default Domain Password Length, Complexity, or History Below Hardened Baseline',
          severity: isWeakLen && len !== null && len < 8 ? 'Critical' : 'High',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy`,
          technicalExplanation: `Default Domain Policy settings: MinLength=${len ?? 'uncollected'}, ComplexityEnabled=${String(cplx)}, HistoryCount=${hist ?? 'uncollected'}.${psoCaveat} ${scopeNote}`,
          riskAndImpact:
            'Short credential minimums (<12 characters), disabled complexity on short credentials, or low history retention (<12) significantly reduce resistance against online spraying and offline cracking.',
          remediationGuidance:
            'Configure Default Domain Policy to require at least 14 characters minimum length, password history of 24, and complexity enabled (or enterprise banned-password filtering). Enforce stricter PSOs for privileged tiers.',
        });
      } else if (len === null || hist === null || cplx === null) {
        push({
          controlId: 'AD-PWD-002',
          title: 'Default Domain Password Strength Evidence Partially Missing',
          severity: 'Low',
          resultStatus: 'insufficient_evidence',
          confidence: 'Medium',
          evidenceQuality: 'partial',
          evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy`,
          technicalExplanation: `One or more Default Domain Policy fields were null (MinLength=${len ?? 'null'}, ComplexityEnabled=${String(cplx)}, HistoryCount=${hist ?? 'null'}). Missing fields are not assumed compliant.${psoCaveat} ${scopeNote}`,
          riskAndImpact: 'Incomplete policy metadata prevents full verification against CIS/NIST baselines.',
          remediationGuidance: 'Verify all Default Domain Policy attributes are readable by the collector account.',
        });
      } else if (isBorderlineLen || isBorderlineHist) {
        push({
          controlId: 'AD-PWD-002',
          title: 'Default Domain Password Length or History Below Recommended Enterprise Target',
          severity: 'Low',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy`,
          technicalExplanation: `Default Domain Policy enforces MinLength=${len}, ComplexityEnabled=${String(cplx)}, HistoryCount=${hist}, which meets legacy 12-char baselines but falls below the CIS 14-character / 24-history target.${psoCaveat} ${scopeNote}`,
          riskAndImpact:
            '12-13 character minimums and shorter history windows provide reduced entropy margin compared to modern 14+ character passphrase baselines.',
          remediationGuidance:
            'Raise Default Domain Policy minimum length to >= 14 characters and history count to 24.',
        });
      } else {
        push({
          controlId: 'AD-PWD-002',
          title: 'Default Domain Password Length, Complexity, and History Meet Hardened Baseline',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy`,
          technicalExplanation: `Default Domain Policy enforces MinLength=${len}, ComplexityEnabled=${String(cplx)}, HistoryCount=${hist}.${psoCaveat} ${scopeNote}`,
          riskAndImpact:
            'Strong default domain minimums reduce credential guessing and reuse risk for accounts governed by the default policy.',
          remediationGuidance: 'No action required; continue ensuring privileged accounts are governed by equal or stricter PSOs.',
        });
      }
    }

    // AD-PWD-003: Account lockout posture
    const lockThreshold = def.lockoutThreshold;
    const lockDuration = def.lockoutDurationMinutes;
    const lockObs = def.lockoutObservationMinutes;
    if (lockThreshold === null) {
      push({
        controlId: 'AD-PWD-003',
        title: 'Domain Account Lockout Threshold Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy.lockoutThreshold`,
        technicalExplanation: `Account lockout threshold was not collected from Default Domain Policy. Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact:
          'Without lockout verification, unlimited online credential brute-force and spraying attacks cannot be ruled out.',
        remediationGuidance: 'Re-run the collector with read access to the domain root object.',
      });
    } else if (lockThreshold === 0) {
      push({
        controlId: 'AD-PWD-003',
        title: 'Domain Account Lockout Policy Disabled (Threshold = 0)',
        severity: 'High',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy.lockoutThreshold`,
        technicalExplanation: `Default Domain Policy LockoutThreshold is 0 (lockout disabled).${psoCaveat} ${scopeNote}`,
        riskAndImpact:
          'Disabling account lockout allows unrestricted online password spraying and brute-force attempts against domain accounts.',
        remediationGuidance:
          'Configure Account Lockout Threshold to 5-10 invalid logon attempts with >= 15 minutes lockout duration and observation window (CIS recommends 5 attempts / 15 minutes).',
      });
    } else if (
      lockThreshold > 10 ||
      (lockDuration !== null && lockDuration > 0 && lockDuration < 15) ||
      (lockObs !== null && lockObs < 15)
    ) {
      push({
        controlId: 'AD-PWD-003',
        title: 'Domain Account Lockout Threshold or Window Weakly Configured',
        severity: 'Medium',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy`,
        technicalExplanation: `Default Domain Policy lockout parameters: Threshold=${lockThreshold}, DurationMinutes=${lockDuration ?? 'uncollected'}, ObservationWindowMinutes=${lockObs ?? 'uncollected'}.${psoCaveat} ${scopeNote}`,
        riskAndImpact:
          'Thresholds above 10 or short lockout/observation windows (<15 min) allow higher-rate password spraying attempts.',
        remediationGuidance:
          'Tighten Account Lockout Threshold to <= 10 (target 5) and set LockoutDuration and ResetLockoutCounterAfter to >= 15 minutes.',
      });
    } else {
      push({
        controlId: 'AD-PWD-003',
        title: 'Domain Account Lockout Policy Enforced',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy`,
        technicalExplanation: `Default Domain Policy enforces LockoutThreshold=${lockThreshold}, LockoutDurationMinutes=${lockDuration ?? 'admin-unlock'}, ObservationWindowMinutes=${lockObs ?? 'unknown'}.${psoCaveat} ${scopeNote}`,
        riskAndImpact:
          'Bounded lockout thresholds slow online password spraying while preserving operational resilience.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-PWD-004: Fine-Grained Password Policies (PSOs) coverage & strength
    if (envSupport && !envSupport.dflSupportsFgpp) {
      push({
        controlId: 'AD-PWD-004',
        title: 'Fine-Grained Password Policies (PSOs) Unsupported at Current Domain Functional Level',
        severity: 'Medium',
        resultStatus: 'not_applicable',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: domain.domainMode`,
        technicalExplanation: `Domain Functional Level '${domain?.domainMode || 'unknown'}' does not support Fine-Grained Password Policies (PSOs require Windows Server 2008 DFL or higher). ${scopeNote}`,
        riskAndImpact:
          'Legacy DFL prevents applying stricter credential policies to Tier-0 administrators independently from standard users.',
        remediationGuidance:
          'Plan a Domain Functional Level upgrade to Windows Server 2016 or higher so Fine-Grained Password Policies and Protected Users can be enforced.',
      });
    } else if (!data.psoQuerySucceeded) {
      push({
        controlId: 'AD-PWD-004',
        title: 'Fine-Grained Password Policy (PSO) Container Could Not Be Queried',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.passwordPolicy.fineGrainedPolicies`,
        technicalExplanation: `Collector could not enumerate msDS-PasswordSettings objects (psoQuerySucceeded=false). Standard Domain Users lack read rights on CN=Password Settings Container unless delegated. Missing PSO visibility is never treated as PASS. ${scopeNote}`,
        riskAndImpact:
          'Hidden PSOs may grant weaker credential or lockout rules to high-value groups or leave Tier-0 accounts without stricter FGPP coverage.',
        remediationGuidance:
          'Delegate read-only audit permission on CN=Password Settings Container,CN=System (or run the collector as an authorized AD Security Auditor) and re-assess.',
      });
    } else if (data.fineGrainedPolicies.length === 0) {
      push({
        controlId: 'AD-PWD-004',
        title: 'No Fine-Grained Password Policies (PSOs) Configured for Privileged Tiers',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.passwordPolicy.fineGrainedPolicies`,
        technicalExplanation: `PSO query succeeded and returned 0 Fine-Grained Password Policies. All domain accounts currently inherit the single Default Domain Policy. ${scopeNote}`,
        riskAndImpact:
          'Without dedicated Tier-0 PSOs, privileged administrators and service accounts cannot enforce stricter length (e.g., 16-24+ chars) or lockout settings than standard workforce accounts.',
        remediationGuidance:
          'Create dedicated Fine-Grained Password Policies with lower (higher-priority) precedence for Tier-0 / privileged administrative groups requiring >= 16-20 character minimums and strict lockout thresholds.',
      });
    } else {
      const weakPsos = data.fineGrainedPolicies.filter(
        (p) =>
          (p.minPasswordLength !== null && p.minPasswordLength < 12) ||
          p.lockoutThreshold === 0 ||
          p.reversibleEncryptionEnabled === true
      );
      const unassignedPsos = data.fineGrainedPolicies.filter((p) => p.appliesToCount === 0);
      const privCovered = data.fineGrainedPolicies.some(
        (p) =>
          p.appliesToPrincipals.some((pr) =>
            /(domain admins|enterprise admins|tier.?0|privileged|admin)/i.test(pr)
          ) &&
          (p.minPasswordLength ?? 0) >= 14 &&
          p.reversibleEncryptionEnabled !== true
      );

      if (weakPsos.length > 0) {
        push({
          controlId: 'AD-PWD-004',
          title: `Fine-Grained Password Policy Weakens Security Baseline (${weakPsos.length} PSO(s))`,
          severity: 'High',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.passwordPolicy.fineGrainedPolicies`,
          technicalExplanation: `Detected ${weakPsos.length} PSO(s) weaker than baseline (<12 chars, lockout=0, or reversible encryption): ${weakPsos
            .slice(0, 5)
            .map(
              (p) =>
                `${p.name} (precedence=${p.precedence ?? '?'}, minLen=${p.minPasswordLength ?? '?'}, lockout=${p.lockoutThreshold ?? '?'})`
            )
            .join('; ')}. Because PSOs override Default Domain Policy for assigned principals, affected accounts bypass domain defaults. ${scopeNote}`,
          riskAndImpact:
            'Permissive PSOs silently downgrade authentication strength for targeted groups or service accounts.',
          remediationGuidance:
            'Strengthen or retire weak PSOs, migrate non-human workloads to gMSAs, and verify PSO precedence ordering.',
        });
      } else if (!privCovered || unassignedPsos.length > 0) {
        push({
          controlId: 'AD-PWD-004',
          title: `Fine-Grained Password Policies Present (${data.fineGrainedPolicies.length}) — Review Privileged Coverage`,
          severity: 'Low',
          resultStatus: 'warning',
          confidence: 'Medium',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.passwordPolicy.fineGrainedPolicies`,
          technicalExplanation: `Evaluated ${data.fineGrainedPolicies.length} PSO(s). Privileged-group PSO match=${String(privCovered)}, unassigned PSOs=${unassignedPsos.length}. Remember that PSOs override Default Domain Policy only for explicitly linked groups/users based on lowest precedence value. ${scopeNote}`,
          riskAndImpact:
            'Unassigned PSOs provide no protection, and missing Tier-0 PSO coverage leaves privileged accounts at standard user length minimums.',
          remediationGuidance:
            'Verify Tier-0 / privileged administrative groups are directly covered by a high-priority (>= 16 character) PSO and remove orphaned PSOs.',
        });
      } else {
        push({
          controlId: 'AD-PWD-004',
          title: `Fine-Grained Password Policies Configured and Hardened (${data.fineGrainedPolicies.length} PSO(s))`,
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.passwordPolicy.fineGrainedPolicies`,
          technicalExplanation: `All ${data.fineGrainedPolicies.length} evaluated PSO(s) meet baseline minimums with privileged-group coverage verified and zero weak overrides. ${scopeNote}`,
          riskAndImpact:
            'Layered Fine-Grained Password Policies strengthen credential baselines for high-privilege cohorts without breaking standard user workflows.',
          remediationGuidance: 'No action required; review PSO precedence whenever new privileged groups are introduced.',
        });
      }
    }

    // AD-PWD-005: GPO Default Domain Policy vs AD Root Policy conflict check
    const gpo = data.gpoDefaultDomainPolicy;
    if (!gpo.collected) {
      push({
        controlId: 'AD-PWD-005',
        title: 'Default Domain Policy GPO Cross-Check Unavailable',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.passwordPolicy.gpoDefaultDomainPolicy`,
        technicalExplanation: `Default Domain Policy GPO XML report was not collected (GroupPolicy PowerShell module available=${String(execCtx?.groupPolicyModuleAvailable ?? false)}). Unable to cross-check GPO definitions against effective AD domain root attributes. ${scopeNote}`,
        riskAndImpact:
          'Policy conflicts between SYSVOL GPO definitions and replicated AD domain root attributes cannot be ruled out without GPO telemetry.',
        remediationGuidance:
          'Install RSAT GroupPolicy PowerShell module on the collection host to enable GPO-vs-AD policy conflict verification.',
      });
    } else {
      const conflicts: string[] = [];
      if (
        gpo.minPasswordLength !== null &&
        def.minPasswordLength !== null &&
        gpo.minPasswordLength !== def.minPasswordLength
      ) {
        conflicts.push(
          `MinLength (AD=${def.minPasswordLength} vs GPO=${gpo.minPasswordLength})`
        );
      }
      if (
        gpo.lockoutThreshold !== null &&
        def.lockoutThreshold !== null &&
        gpo.lockoutThreshold !== def.lockoutThreshold
      ) {
        conflicts.push(
          `LockoutThreshold (AD=${def.lockoutThreshold} vs GPO=${gpo.lockoutThreshold})`
        );
      }
      if (
        gpo.complexityEnabled !== null &&
        def.complexityEnabled !== null &&
        gpo.complexityEnabled !== def.complexityEnabled
      ) {
        conflicts.push(
          `Complexity (AD=${String(def.complexityEnabled)} vs GPO=${String(gpo.complexityEnabled)})`
        );
      }
      if (
        gpo.reversibleEncryptionEnabled !== null &&
        def.reversibleEncryptionEnabled !== null &&
        gpo.reversibleEncryptionEnabled !== def.reversibleEncryptionEnabled
      ) {
        conflicts.push(
          `ReversibleEncryption (AD=${String(def.reversibleEncryptionEnabled)} vs GPO=${String(gpo.reversibleEncryptionEnabled)})`
        );
      }

      if (conflicts.length > 0) {
        push({
          controlId: 'AD-PWD-005',
          title: 'Conflict Detected Between Default Domain Policy GPO and AD Domain Root Policy',
          severity: 'Medium',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.passwordPolicy.gpoDefaultDomainPolicy`,
          technicalExplanation: `Discrepancy detected between effective AD domain root attributes and Default Domain Policy GPO: ${conflicts.join('; ')}. This may indicate a higher-precedence GPO linked at the domain root, GPO replication lag, or broken policy processing on the PDC Emulator. ${scopeNote}`,
          riskAndImpact:
            'Conflicting domain password GPOs can silently override intended security baselines or cause inconsistent enforcement after policy refresh.',
          remediationGuidance:
            'Audit all GPOs linked at the domain root in Group Policy Management Console, verify PDC Emulator GPO application, and reconcile conflicting password settings.',
        });
      } else {
        push({
          controlId: 'AD-PWD-005',
          title: 'Default Domain Policy GPO Consistent with Effective AD Domain Attributes',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.passwordPolicy.gpoDefaultDomainPolicy`,
          technicalExplanation: `Default Domain Policy GPO settings align with effective AD domain root attributes with zero detected conflicts. ${scopeNote}`,
          riskAndImpact: 'Consistent GPO and AD root state indicates predictable domain policy enforcement.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-PWD-006: Minimum & maximum password age review
    if (def.minPasswordAgeDays === null && def.maxPasswordAgeDays === null) {
      push({
        controlId: 'AD-PWD-006',
        title: 'Domain Password Age Policy Attributes Uncollected',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy`,
        technicalExplanation: `MinPasswordAgeDays and MaxPasswordAgeDays were not present in the bundle. ${scopeNote}`,
        riskAndImpact: 'Unable to evaluate rapid history-cycling protection (minimum age >= 1 day).',
        remediationGuidance: 'Ensure domain password policy export includes min/max age fields.',
      });
    } else if (def.minPasswordAgeDays !== null && def.minPasswordAgeDays < 1) {
      push({
        controlId: 'AD-PWD-006',
        title: 'Minimum Password Age Set to 0 Days (Permits Immediate History Cycling)',
        severity: 'Medium',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy.minPasswordAgeDays`,
        technicalExplanation: `MinPasswordAgeDays is ${def.minPasswordAgeDays} (MaxPasswordAgeDays=${def.maxPasswordAgeDays ?? 'none'}). Setting minimum age to 0 lets users immediately cycle through password history to reuse an old credential. ${scopeNote}`,
        riskAndImpact: 'Zero minimum age undermines password history enforcement.',
        remediationGuidance:
          'Set Minimum Password Age to >= 1 day in Default Domain Policy. Align maximum age with organizational policy (CIS <= 365 days or NIST SP 800-63B non-periodic rotation paired with MFA and compromised-credential screening).',
      });
    } else {
      push({
        controlId: 'AD-PWD-006',
        title: 'Domain Minimum Password Age Enforced Against History Cycling',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.passwordPolicy.defaultDomainPolicy`,
        technicalExplanation: `MinPasswordAgeDays=${def.minPasswordAgeDays ?? 'n/a'}, MaxPasswordAgeDays=${def.maxPasswordAgeDays ?? 'non-expiring'}. Minimum age prevents immediate password history cycling. ${scopeNote}`,
        riskAndImpact: 'Minimum age >= 1 day preserves effectiveness of password history enforcement.',
        remediationGuidance: 'No action required.',
      });
    }

    return findings;
  },
};
