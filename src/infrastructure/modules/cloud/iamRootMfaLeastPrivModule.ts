import type {
  AssessmentControlFindingDraft,
  AssessmentEvidenceQuality,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_CLOUD_ACCESS_KEYS,
  MAX_CLOUD_WILDCARD_POLICIES,
  buildCloudM365SectionEvidence,
  checkCloudTenantScopeMatch,
  parseAndValidateCloudM365OfflineBundle,
  type CloudBundleScopeMetadata,
  type CloudTenantMetadata,
} from './bundleSchema.ts';

export const CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID = 'cloud_iam_root_mfa_least_priv';
export const CLOUD_IAM_CREDENTIAL_REPORT_EVIDENCE_ID = 'cloud_iam_credential_report';

export interface NormalizedStaticAccessKeyRecord {
  readonly keyLabel: string;
  readonly principalType: 'root' | 'user' | 'service_principal' | 'service_account' | 'unknown';
  readonly active: boolean;
  readonly ageDays: number | null;
  readonly lastUsedDays: number | null;
  readonly neverUsed: boolean;
}

export interface NormalizedWildcardPolicyRecord {
  readonly policyName: string;
  readonly principalRef: string;
  readonly principalType: 'user' | 'group' | 'role' | 'service_principal' | 'unknown';
  readonly directUserAssignment: boolean;
  readonly hasFullWildcard: boolean;
  readonly scope: string;
}

export interface NormalizedCloudIamEvidence {
  readonly status: string;
  readonly inventoryComplete: boolean | null;
  readonly rootAccountApplicable: boolean | null;
  readonly rootHardwareMfaEnabled: boolean | null;
  readonly rootMfaEnabled: boolean | null;
  readonly rootAccessKeysActiveCount: number | null;
  readonly breakGlassMfaExcludedCount: number | null;
  readonly staticAccessKeys: readonly NormalizedStaticAccessKeyRecord[] | null;
  readonly wildcardPolicies: readonly NormalizedWildcardPolicyRecord[] | null;
  readonly workloadIdentityFederationEnabled: boolean | null;
  readonly longLivedServiceAccountKeyCount: number | null;
  readonly privilegedServicePrincipalsWithoutExpiryCount: number | null;
  readonly runtimeEffectiveAccessVerified: boolean | null;
  readonly entriesTruncated: boolean;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asNullableNonNegInt(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return null;
  return Math.floor(v);
}

function normalizePrincipalType(
  raw: unknown
): 'root' | 'user' | 'service_principal' | 'service_account' | 'unknown' {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (v === 'root' || v === 'owner') return 'root';
  if (v === 'user' || v === 'iam_user') return 'user';
  if (v === 'service_principal' || v === 'spn' || v === 'app') return 'service_principal';
  if (v === 'service_account' || v === 'sa') return 'service_account';
  return 'unknown';
}

function normalizePolicyPrincipalType(
  raw: unknown
): 'user' | 'group' | 'role' | 'service_principal' | 'unknown' {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (v === 'user' || v === 'iam_user') return 'user';
  if (v === 'group') return 'group';
  if (v === 'role') return 'role';
  if (v === 'service_principal' || v === 'service_account' || v === 'app') return 'service_principal';
  return 'unknown';
}

function normalizeIamSection(raw: Record<string, unknown>): NormalizedCloudIamEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';
  const inventoryComplete = asNullableBool(raw.inventoryComplete);

  let staticAccessKeys: NormalizedStaticAccessKeyRecord[] | null = null;
  if (Array.isArray(raw.staticAccessKeys)) {
    staticAccessKeys = raw.staticAccessKeys
      .slice(0, MAX_CLOUD_ACCESS_KEYS)
      .filter((k): k is Record<string, unknown> => Boolean(k && typeof k === 'object'))
      .map((k, idx) => ({
        keyLabel: asNullableStr(k.keyLabel, 96) ?? `key-${idx + 1}`,
        principalType: normalizePrincipalType(k.principalType),
        active: k.active !== false,
        ageDays: asNullableNonNegInt(k.ageDays ?? k.accessKeyAgeDays),
        lastUsedDays: asNullableNonNegInt(k.lastUsedDays ?? k.accessKeyLastUsedDays),
        neverUsed: k.neverUsed === true,
      }));
  }

  let wildcardPolicies: NormalizedWildcardPolicyRecord[] | null = null;
  if (Array.isArray(raw.wildcardPolicies)) {
    wildcardPolicies = raw.wildcardPolicies
      .slice(0, MAX_CLOUD_WILDCARD_POLICIES)
      .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === 'object'))
      .map((p, idx) => ({
        policyName: asNullableStr(p.policyName, 128) ?? `policy-${idx + 1}`,
        principalRef: asNullableStr(p.principalRef, 128) ?? 'unspecified-principal',
        principalType: normalizePolicyPrincipalType(p.principalType),
        directUserAssignment: p.directUserAssignment === true,
        hasFullWildcard: p.hasFullWildcard === true,
        scope: asNullableStr(p.scope, 128) ?? 'account_or_subscription',
      }));
  }

  return {
    status,
    inventoryComplete,
    rootAccountApplicable: asNullableBool(raw.rootAccountApplicable),
    rootHardwareMfaEnabled: asNullableBool(raw.rootHardwareMfaEnabled),
    rootMfaEnabled: asNullableBool(raw.rootMfaEnabled),
    rootAccessKeysActiveCount: asNullableNonNegInt(raw.rootAccessKeysActiveCount),
    breakGlassMfaExcludedCount: asNullableNonNegInt(raw.breakGlassMfaExcludedCount),
    staticAccessKeys,
    wildcardPolicies,
    workloadIdentityFederationEnabled: asNullableBool(raw.workloadIdentityFederationEnabled),
    longLivedServiceAccountKeyCount: asNullableNonNegInt(raw.longLivedServiceAccountKeyCount),
    privilegedServicePrincipalsWithoutExpiryCount: asNullableNonNegInt(
      raw.privilegedServicePrincipalsWithoutExpiryCount
    ),
    runtimeEffectiveAccessVerified: asNullableBool(raw.runtimeEffectiveAccessVerified),
    entriesTruncated: raw.entriesTruncated === true,
  };
}

function resolveMaxAccessKeyAgeDays(settings: Readonly<Record<string, unknown>>): number {
  const raw = settings.maxAccessKeyAgeDays;
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 30 && raw <= 365) {
    return Math.floor(raw);
  }
  return 90;
}

export const cloudIamRootMfaLeastPrivModule: ExecutableAssessmentModule = {
  id: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateCloudM365OfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_validation',
            message: parsed.message,
            evidenceId: CLOUD_IAM_CREDENTIAL_REPORT_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const scopeMatch = checkCloudTenantScopeMatch(parsed.bundle, context.profile.targetHost);
    if (!scopeMatch.matches) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'TENANT_SCOPE_MISMATCH',
            stage: 'evidence_validation',
            message:
              scopeMatch.reason ||
              'Cloud offline evidence bundle tenant/account does not match authorized scope.',
            evidenceId: CLOUD_IAM_CREDENTIAL_REPORT_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = parsed.bundle.modules.iamPosture;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_CLOUD_IAM_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Cloud & Microsoft 365 bundle does not contain a modules.iamPosture section required for cloud_iam_root_mfa_least_priv.',
            evidenceId: CLOUD_IAM_CREDENTIAL_REPORT_EVIDENCE_ID,
            recoverable: false,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const normalized = normalizeIamSection(rawSection as Record<string, unknown>);
    const built = buildCloudM365SectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: CLOUD_IAM_CREDENTIAL_REPORT_EVIDENCE_ID,
      sectionName: 'iamPosture',
      sectionData: normalized as unknown as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [CLOUD_IAM_CREDENTIAL_REPORT_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    if (batch.evidence.length === 0) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [CLOUD_IAM_CREDENTIAL_REPORT_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_REQUIRED_EVIDENCE',
                  stage: 'evidence_validation',
                  message:
                    'Required Cloud IAM account & policy metadata evidence (modules.iamPosture) is missing or invalid.',
                  evidenceId: CLOUD_IAM_CREDENTIAL_REPORT_EVIDENCE_ID,
                  recoverable: false,
                  timestamp: new Date().toISOString(),
                },
              ],
      };
    }

    return {
      valid: true,
      normalizedEvidence: batch.evidence,
      missingRequiredEvidenceIds: [],
      errors: batch.errors,
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const primary = validated.normalizedEvidence[0];
    if (!primary || !primary.content || typeof primary.content !== 'object') {
      return [];
    }

    const content = primary.content as {
      schemaId?: string;
      schemaVersion?: string;
      stale?: boolean;
      tenant?: CloudTenantMetadata;
      scope?: CloudBundleScopeMetadata;
      section?: NormalizedCloudIamEvidence;
    };

    const iam = content.section;
    const tenant = content.tenant;
    const scope = content.scope;
    const evidenceId = primary.evidenceId;
    const schemaRef = `offline_bundle:${String(content.schemaId ?? 'sovaeye.cloud_m365.offline_bundle')}@${String(content.schemaVersion ?? '1.0.0')}`;
    const stale = content.stale === true;
    const maxKeyAgeDays = resolveMaxAccessKeyAgeDays(context.moduleSettings);

    if (!iam || !tenant || !evidenceId) {
      return [];
    }

    const targetLabel = `${tenant.displayName} (${tenant.providerDisplayName})`;
    const evidenceRefs = [evidenceId];
    const quality: AssessmentEvidenceQuality = stale ? 'partial' : 'verified';
    const findings: AssessmentControlFindingDraft[] = [];

    if (iam.status === 'not_applicable') {
      findings.push({
        moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
        controlId: 'CLOUD-IAM-001',
        title: 'Cloud IAM Posture Export Marked Not Applicable for Target Scope',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'not_applicable',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `The offline bundle explicitly marked modules.iamPosture as not_applicable for ${targetLabel}. No cloud IAM compliance was inferred.`,
        riskAndImpact:
          'Cloud IAM controls were not applicable to the declared scope; ensure this aligns with the tenant/account inventory.',
        remediationGuidance:
          'Verify whether this target scope contains AWS IAM, Azure RBAC, or GCP IAM resources; if so, supply a complete modules.iamPosture export.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks', 'AWS IAM Security Best Practices'],
      });
      return findings;
    }

    if (iam.status === 'unavailable' || iam.status === 'error') {
      findings.push({
        moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
        controlId: 'CLOUD-IAM-001',
        title: 'Cloud IAM Posture Metadata Unavailable in Offline Bundle',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'missing',
        technicalExplanation: `modules.iamPosture reported status '${iam.status}' for ${targetLabel}. Because required read-only IAM credential and policy metadata could not be collected, no IAM checks can pass.`,
        riskAndImpact:
          'Without read-only IAM metadata, exposed root accounts, stale static keys, or wildcard admin policies cannot be ruled out.',
        remediationGuidance:
          'Run the read-only offline Cloud collector with SecurityAudit / Reader permissions (never collecting secret keys or passwords) and re-import the bundle.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
      return findings;
    }

    // 1. CLOUD-IAM-001: Root / Owner Hardware MFA & Zero Active Root Access Keys
    if (iam.rootAccountApplicable === false) {
      findings.push({
        moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
        controlId: 'CLOUD-IAM-001',
        title: 'Root Account Check Not Applicable for Scoped Cloud Provider/Account',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'not_applicable',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Export metadata indicates root-account-specific credentials are not applicable for ${targetLabel} (e.g., Azure subscription or federated GCP project without a standalone root user).`,
        riskAndImpact:
          'No standalone cloud root user exists in this target scope; emergency owner/break-glass accounts should still be governed under identity MFA policies.',
        remediationGuidance:
          'Ensure break-glass owner/organization administrators enforce phishing-resistant MFA under identity governance controls.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else if (
      iam.rootHardwareMfaEnabled === null &&
      iam.rootMfaEnabled === null &&
      iam.rootAccessKeysActiveCount === null
    ) {
      findings.push({
        moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
        controlId: 'CLOUD-IAM-001',
        title: 'Insufficient Evidence for Root/Owner Hardware MFA and Root Access Keys',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.iamPosture for ${targetLabel} omitted rootHardwareMfaEnabled, rootMfaEnabled, and rootAccessKeysActiveCount. Missing root credential metadata cannot be treated as compliant.`,
        riskAndImpact:
          'Unverified root account protection leaves full account takeover risks undetected.',
        remediationGuidance:
          'Export read-only IAM account summary and credential report metadata (booleans/counts only, never secret access keys) and re-run assessment.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 1.4–1.6'],
      });
    } else {
      const rootKeys = iam.rootAccessKeysActiveCount ?? 0;
      const rootMfa = iam.rootMfaEnabled ?? iam.rootHardwareMfaEnabled;
      const rootHwMfa = iam.rootHardwareMfaEnabled;

      if (rootKeys > 0 || rootMfa === false) {
        const issues: string[] = [];
        if (rootKeys > 0) issues.push(`${rootKeys} active root access key(s) present`);
        if (rootMfa === false) issues.push('root/owner MFA disabled');
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-001',
          title: 'Critical Root/Owner Credential Exposure Detected',
          severity: 'Critical',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Sanitized IAM metadata for ${targetLabel} reports: ${issues.join('; ')}. Active root access keys or un-protected root accounts allow unrestricted control-plane takeover.`,
          riskAndImpact:
            'Compromise of an unprotected root account or static root access key grants unrestricted administrative control over billing, IAM, KMS, and data workloads.',
          remediationGuidance:
            'Delete all root account access keys immediately, enable FIDO2/hardware MFA on root/break-glass accounts, and restrict routine operations to least-privilege federated roles.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 1.4–1.6', 'AWS IAM Security Best Practices'],
        });
      } else if (rootHwMfa === false || rootHwMfa === null || iam.rootAccessKeysActiveCount === null) {
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-001',
          title:
            rootHwMfa === false
              ? 'Root Account Uses Non-Hardware MFA Instead of Phishing-Resistant Hardware MFA'
              : 'Partial Root MFA / Root Key Verification Metadata',
          severity: 'High',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `IAM metadata for ${targetLabel} shows rootMfaEnabled=${String(rootMfa)}, rootHardwareMfaEnabled=${String(rootHwMfa)}, rootAccessKeysActiveCount=${String(iam.rootAccessKeysActiveCount)}. Hardware/FIDO2 MFA and verified zero root access keys are required for root protection.`,
          riskAndImpact:
            'Software MFA or unverified root access-key counts leave the highest-privilege account more susceptible to phishing or credential compromise.',
          remediationGuidance:
            'Upgrade root/owner MFA to a phishing-resistant hardware token (FIDO2/WebAuthn or hardware TOTP) and confirm zero active root access keys.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 1.6'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-001',
          title: 'Root Hardware MFA Enabled with Zero Active Root Access Keys (Metadata)',
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Sanitized IAM metadata for ${targetLabel} confirms rootHardwareMfaEnabled=true and rootAccessKeysActiveCount=0.`,
          riskAndImpact:
            'Hardware MFA and absence of root access keys substantially reduce the likelihood of root credential compromise.',
          remediationGuidance:
            'Continue monitoring root sign-in alerts and store hardware MFA tokens in dual-control physical custody.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 1.4–1.6'],
        });
      }
    }

    // 2. CLOUD-IAM-002: Static Access Key Age, Rotation & Unused Keys
    if (iam.staticAccessKeys === null) {
      findings.push({
        moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
        controlId: 'CLOUD-IAM-002',
        title: 'Insufficient Evidence for Static Access Key Age and Unused Keys',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.iamPosture.staticAccessKeys was omitted for ${targetLabel}. Without key age and last-used metadata, static credential hygiene cannot be evaluated.`,
        riskAndImpact:
          'Long-lived or dormant static keys may remain active undetected, increasing exposure to accidental leaks.',
        remediationGuidance:
          'Include sanitized staticAccessKeys metadata (key labels, ages, last-used days — never secret key values) in the offline bundle.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else {
      const activeKeys = iam.staticAccessKeys.filter((k) => k.active);
      const staleKeys = activeKeys.filter(
        (k) => k.ageDays !== null && k.ageDays > maxKeyAgeDays
      );
      const unusedKeys = activeKeys.filter(
        (k) =>
          k.neverUsed ||
          (k.lastUsedDays !== null && k.lastUsedDays > maxKeyAgeDays)
      );
      const unknownAgeKeys = activeKeys.filter((k) => k.ageDays === null);

      if (staleKeys.length > 0 || unusedKeys.length > 0) {
        const examples = [...staleKeys, ...unusedKeys]
          .slice(0, 5)
          .map(
            (k) =>
              `${k.keyLabel} (${k.principalType}, age=${k.ageDays ?? 'unknown'}d, ${k.neverUsed ? 'never_used' : `lastUsed=${k.lastUsedDays ?? 'unknown'}d`})`
          );
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-002',
          title: `Stale or Unused Static Cloud Access Keys Detected (${staleKeys.length} Stale, ${unusedKeys.length} Unused)`,
          severity: staleKeys.some((k) => (k.ageDays ?? 0) > maxKeyAgeDays * 2) ? 'High' : 'Medium',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Evaluated ${activeKeys.length} active static access key(s) on ${targetLabel} against maxAccessKeyAgeDays=${maxKeyAgeDays}: ${staleKeys.length} exceed the age threshold and ${unusedKeys.length} are unused/dormant. Examples: ${examples.join('; ')}.`,
          riskAndImpact:
            'Unrotated or unused static keys expand the blast radius and persistence window if credentials are leaked into repositories, CI logs, or developer workstations.',
          remediationGuidance: `Deactivate and remove unused static keys, rotate active keys within ${maxKeyAgeDays} days, and migrate workloads to short-lived OIDC/managed-identity federation.`,
          benchmarkMapping: ['CIS AWS Foundations Benchmark 1.12–1.14'],
        });
      } else if (unknownAgeKeys.length > 0 || iam.inventoryComplete === false || iam.entriesTruncated) {
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-002',
          title: 'Static Access Key Inventory Incomplete or Truncated',
          severity: 'Low',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `No stale static keys were detected among ${activeKeys.length} inspected key(s) on ${targetLabel}, but ${unknownAgeKeys.length} key(s) lacked age metadata or inventory completeness was partial (inventoryComplete=${String(iam.inventoryComplete)}, truncated=${String(iam.entriesTruncated)}).`,
          riskAndImpact:
            'Truncated or partial key inventories may conceal unrotated static credentials outside the collected slice.',
          remediationGuidance:
            'Re-run collection with full read-only IAM credential report access and verify key ages across all non-truncated accounts.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 1.14'],
        });
      } else if (activeKeys.length === 0 && iam.inventoryComplete !== true) {
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-002',
          title: 'Empty Static Access Key List Cannot Prove Absence Without Complete Inventory',
          severity: 'Low',
          confidence: 'Low',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `modules.iamPosture.staticAccessKeys is empty for ${targetLabel}, but inventoryComplete is '${String(iam.inventoryComplete)}'. SoVaEye does not treat an empty list as proof of zero static keys unless collection completeness is explicitly confirmed.`,
          riskAndImpact:
            'An empty list from an incomplete collection run could mask active static keys.',
          remediationGuidance:
            'Confirm read-only IAM list permissions and explicitly record inventoryComplete=true from the collector.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-002',
          title: `Static Access Keys Compliant With ${maxKeyAgeDays}-Day Rotation Policy`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Verified ${activeKeys.length} active static access key(s) on ${targetLabel} with complete inventory: zero keys exceed ${maxKeyAgeDays} days and zero dormant/unused keys were found.`,
          riskAndImpact:
            'Bounded static access-key lifetimes limit credential exposure windows.',
          remediationGuidance:
            'Maintain automated rotation reminders and continue replacing remaining static keys with federated short-lived tokens.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 1.14'],
        });
      }
    }

    // 3. CLOUD-IAM-003: Wildcard (*:*) & Direct Privileged User/Service-Principal Policies
    if (iam.wildcardPolicies === null) {
      findings.push({
        moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
        controlId: 'CLOUD-IAM-003',
        title: 'Insufficient Evidence for Wildcard IAM Policy & Direct Privilege Assignments',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.iamPosture.wildcardPolicies was not supplied for ${targetLabel}. Least-privilege policy posture cannot be assessed without policy summary metadata.`,
        riskAndImpact:
          'Unassessed IAM policies may contain broad wildcard administrative entitlements or direct user attachments.',
        remediationGuidance:
          'Export read-only IAM policy and role-assignment summaries highlighting wildcard (*:*) and direct user/SPN privileges.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 1.16', 'CIS Azure Foundations Benchmark 1.23'],
      });
    } else {
      const fullWildcards = iam.wildcardPolicies.filter((p) => p.hasFullWildcard);
      const directAssignments = iam.wildcardPolicies.filter((p) => p.directUserAssignment);

      if (fullWildcards.length > 0 || directAssignments.length > 0) {
        const examples = iam.wildcardPolicies
          .slice(0, 5)
          .map(
            (p) =>
              `${p.policyName} -> ${p.principalRef} (${p.principalType}, wildcard=${String(p.hasFullWildcard)}, directUser=${String(p.directUserAssignment)})`
          );
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-003',
          title: `Overly Permissive Wildcard or Direct User IAM Policies Detected (${iam.wildcardPolicies.length})`,
          severity: fullWildcards.length > 0 ? 'High' : 'Medium',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Detected ${fullWildcards.length} full-wildcard (*:* / Owner) policy assignment(s) and ${directAssignments.length} direct-to-user privileged attachment(s) on ${targetLabel}. Examples: ${examples.join('; ')}.`,
          riskAndImpact:
            'Full-wildcard policies and direct user privilege attachments violate least privilege and enable rapid lateral movement or privilege escalation upon account compromise.',
          remediationGuidance:
            'Replace wildcard (*:*) policies with scoped least-privilege roles, attach permissions via groups/roles rather than individual users, and enforce just-in-time elevation (PIM/STS) for admin actions.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 1.15–1.16', 'CIS Azure Foundations Benchmark 1.23'],
        });
      } else if (iam.inventoryComplete !== true || iam.entriesTruncated) {
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-003',
          title: 'Cannot Confirm Zero Wildcard Policies Without Complete IAM Policy Inventory',
          severity: 'Low',
          confidence: 'Low',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `modules.iamPosture.wildcardPolicies contained 0 entries for ${targetLabel}, but inventoryComplete=${String(iam.inventoryComplete)} and entriesTruncated=${String(iam.entriesTruncated)}. Absence of entries in a partial export does not prove least-privilege compliance.`,
          riskAndImpact:
            'Truncated or partial IAM policy exports may miss wildcard admin attachments in unscanned accounts or scopes.',
          remediationGuidance:
            'Re-export complete IAM policy attachment summaries (untruncated) to verify zero wildcard admin policies.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-003',
          title: 'No Wildcard (*:*) or Direct-User Privileged Policies Found (Metadata)',
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Complete IAM policy summary export for ${targetLabel} reported zero full-wildcard (*:*) assignments and zero direct-user privileged policy attachments.`,
          riskAndImpact:
            'Scoped role-based assignments reduce blast radius and simplify periodic access reviews.',
          remediationGuidance:
            'Periodically review IAM Access Analyzer / Entra PIM role assignments to prevent privilege creep.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 1.15–1.16'],
        });
      }
    }

    // 4. CLOUD-IAM-004: Workload Identity Federation vs. Long-Lived Service Credentials
    if (
      iam.workloadIdentityFederationEnabled === null &&
      iam.longLivedServiceAccountKeyCount === null &&
      iam.privilegedServicePrincipalsWithoutExpiryCount === null
    ) {
      findings.push({
        moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
        controlId: 'CLOUD-IAM-004',
        title: 'Insufficient Evidence for Workload Identity Federation & Service Principal Hygiene',
        severity: 'Low',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.iamPosture for ${targetLabel} omitted workloadIdentityFederationEnabled, longLivedServiceAccountKeyCount, and privilegedServicePrincipalsWithoutExpiryCount.`,
        riskAndImpact:
          'Unassessed machine-identity hygiene may allow non-expiring service credentials to accumulate in pipelines.',
        remediationGuidance:
          'Export non-secret workload identity federation and service principal credential-expiry counts to assess machine identity hygiene.',
        benchmarkMapping: ['AWS IAM Security Best Practices', 'Azure Workload Identity Best Practices'],
      });
    } else {
      const longLivedKeys = iam.longLivedServiceAccountKeyCount ?? 0;
      const nonExpiringSpns = iam.privilegedServicePrincipalsWithoutExpiryCount ?? 0;
      if (longLivedKeys > 0 || nonExpiringSpns > 0) {
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-004',
          title: `Long-Lived Service Credentials Detected (${longLivedKeys} Keys, ${nonExpiringSpns} Non-Expiring SPNs)`,
          severity: nonExpiringSpns > 0 || longLivedKeys >= 3 ? 'High' : 'Medium',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `IAM metadata for ${targetLabel} reports ${longLivedKeys} long-lived static service-account key(s) and ${nonExpiringSpns} privileged service principal(s) without bounded credential expiry (workloadIdentityFederationEnabled=${String(iam.workloadIdentityFederationEnabled)}).`,
          riskAndImpact:
            'Non-expiring service principal credentials and static JSON/API keys frequently bypass MFA and provide durable unattended access if exfiltrated.',
          remediationGuidance:
            'Migrate CI/CD and workload identities to OIDC Workload Identity Federation / Managed Identities and enforce strict expiry windows on any unavoidable service principal credentials.',
          benchmarkMapping: ['Azure Workload Identity Best Practices', 'CIS GCP Benchmark 1.4'],
        });
      } else if (iam.workloadIdentityFederationEnabled === false) {
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-004',
          title: 'Workload Identity Federation Not Configured',
          severity: 'Low',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `No long-lived static service keys were reported on ${targetLabel}, but workloadIdentityFederationEnabled=false. Without federation, future automation risks introducing static secrets.`,
          riskAndImpact:
            'Absence of workload federation encourages teams to provision static credentials for CI/CD and external workloads.',
          remediationGuidance:
            'Enable OIDC / Managed Identity workload federation for external pipelines and workloads.',
          benchmarkMapping: ['AWS IAM Security Best Practices'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
          controlId: 'CLOUD-IAM-004',
          title: 'Workload Identity Federation Enabled with Zero Long-Lived Service Keys',
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Sanitized IAM metadata for ${targetLabel} confirms workloadIdentityFederationEnabled=true with zero long-lived static service keys and zero privileged non-expiring service principals.`,
          riskAndImpact:
            'Short-lived federated workload credentials eliminate static secret sprawl across pipelines.',
          remediationGuidance:
            'Maintain policy guardrails blocking creation of new long-lived service account keys.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      }
    }

    // 5. CLOUD-IAM-005: Configuration Metadata vs. Verified Runtime Effective Access Boundary
    const runtimeVerified =
      iam.runtimeEffectiveAccessVerified === true && scope?.runtimeEnforcementVerified === true;
    findings.push({
      moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
      controlId: 'CLOUD-IAM-005',
      title: runtimeVerified
        ? 'Effective IAM Access Path Verification Recorded'
        : 'Offline IAM Metadata Boundary — Effective Runtime Privilege Paths Not Verified',
      severity: runtimeVerified ? 'Informational' : 'Low',
      confidence: runtimeVerified ? 'Medium' : 'High',
      resultStatus: runtimeVerified ? 'pass' : 'warning',
      evidenceReferences: evidenceRefs,
      evidenceSource: schemaRef,
      evidenceQuality: quality,
      technicalExplanation: runtimeVerified
        ? `Bundle scope and modules.iamPosture report independently verified effective IAM access analysis for ${targetLabel}.`
        : `This assessment evaluated sanitized offline IAM policy metadata for ${targetLabel} (inventoryComplete=${String(iam.inventoryComplete)}, truncated=${String(iam.entriesTruncated)}). Offline policy exports do not simulate cross-account assume-role chains, SCP/boundary evaluation, or live token issuance.`,
      riskAndImpact:
        'Effective runtime privilege paths (transitive role assumptions, resource policies, permission boundaries) may differ from static policy summaries.',
      remediationGuidance:
        'Complement offline configuration checks with periodic provider-native IAM Access Analyzer / Entra Privileged Identity Management access reviews.',
      benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
    });

    return findings;
  },
};
