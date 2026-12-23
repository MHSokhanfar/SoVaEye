import type {
  AssessmentControlFindingDraft,
  AssessmentEvidenceQuality,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_CLOUD_STORAGE_BUCKETS,
  buildCloudM365SectionEvidence,
  checkCloudTenantScopeMatch,
  parseAndValidateCloudM365OfflineBundle,
  type CloudBundleScopeMetadata,
  type CloudTenantMetadata,
} from './bundleSchema.ts';

export const CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID = 'cloud_object_storage_exposure';
export const CLOUD_STORAGE_BUCKET_METADATA_EVIDENCE_ID = 'cloud_storage_bucket_metadata';

export interface NormalizedStorageBucketRecord {
  readonly name: string;
  readonly provider: string;
  readonly region: string | null;
  readonly publicRead: boolean | null;
  readonly publicWrite: boolean | null;
  readonly publicList: boolean | null;
  readonly allowBlobPublicAccess: boolean | null;
  readonly blockPublicAccessEnabled: boolean | null;
  readonly httpsOnlyEnforced: boolean | null;
  readonly minTlsVersion: string | null;
  readonly encryptionAtRestEnabled: boolean | null;
  readonly encryptionType: 'kms_cmek' | 'provider_managed' | 'none' | 'unknown';
  readonly versioningEnabled: boolean | null;
  readonly softDeleteEnabled: boolean | null;
  readonly immutabilityPolicyConfigured: boolean | null;
  readonly allowSharedKeyAccess: boolean | null;
}

export interface NormalizedCloudObjectStorageEvidence {
  readonly status: string;
  readonly inventoryComplete: boolean | null;
  readonly accountBlockPublicAccessEnabled: boolean | null;
  readonly buckets: readonly NormalizedStorageBucketRecord[] | null;
  readonly encryptionEffectivenessVerified: boolean | null;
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

function normalizeEncryptionType(
  raw: unknown
): 'kms_cmek' | 'provider_managed' | 'none' | 'unknown' {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (
    v === 'kms_cmek' ||
    v === 'sse_kms' ||
    v === 'cmek' ||
    v === 'cmk' ||
    v === 'customer_managed'
  ) {
    return 'kms_cmek';
  }
  if (
    v === 'provider_managed' ||
    v === 'sse_s3' ||
    v === 'aes256' ||
    v === 'microsoft_managed' ||
    v === 'google_managed' ||
    v === 'platform_managed'
  ) {
    return 'provider_managed';
  }
  if (v === 'none' || v === 'unencrypted') return 'none';
  return 'unknown';
}

function isWeakTlsVersion(raw: string | null): boolean {
  if (!raw) return false;
  const v = raw.trim().toLowerCase().replace(/[\s_-]+/g, '');
  return (
    v.includes('tls10') ||
    v.includes('tls1.0') ||
    v.includes('tls11') ||
    v.includes('tls1.1') ||
    v === '1.0' ||
    v === '1.1' ||
    v.includes('ssl')
  );
}

function normalizeObjectStorageSection(
  raw: Record<string, unknown>
): NormalizedCloudObjectStorageEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';
  const inventoryComplete = asNullableBool(raw.inventoryComplete);
  const accountBlockPublicAccessEnabled = asNullableBool(raw.accountBlockPublicAccessEnabled);

  let buckets: NormalizedStorageBucketRecord[] | null = null;
  if (Array.isArray(raw.buckets)) {
    buckets = raw.buckets
      .slice(0, MAX_CLOUD_STORAGE_BUCKETS)
      .filter((b): b is Record<string, unknown> => Boolean(b && typeof b === 'object'))
      .map((b, idx) => ({
        name: asNullableStr(b.name, 128) ?? `bucket-${idx + 1}`,
        provider: asNullableStr(b.provider, 32)?.toLowerCase() ?? 'cloud_storage',
        region: asNullableStr(b.region, 64),
        publicRead: asNullableBool(b.publicRead),
        publicWrite: asNullableBool(b.publicWrite),
        publicList: asNullableBool(b.publicList),
        allowBlobPublicAccess: asNullableBool(b.allowBlobPublicAccess),
        blockPublicAccessEnabled: asNullableBool(
          b.blockPublicAccessEnabled ?? b.publicAccessPreventionEnforced
        ),
        httpsOnlyEnforced: asNullableBool(b.httpsOnlyEnforced),
        minTlsVersion: asNullableStr(b.minTlsVersion, 32),
        encryptionAtRestEnabled: asNullableBool(b.encryptionAtRestEnabled),
        encryptionType: normalizeEncryptionType(b.encryptionType),
        versioningEnabled: asNullableBool(b.versioningEnabled),
        softDeleteEnabled: asNullableBool(b.softDeleteEnabled),
        immutabilityPolicyConfigured: asNullableBool(b.immutabilityPolicyConfigured),
        allowSharedKeyAccess: asNullableBool(b.allowSharedKeyAccess),
      }));
  }

  return {
    status,
    inventoryComplete,
    accountBlockPublicAccessEnabled,
    buckets,
    encryptionEffectivenessVerified: asNullableBool(raw.encryptionEffectivenessVerified),
    entriesTruncated: raw.entriesTruncated === true,
  };
}

export const cloudObjectStorageExposureModule: ExecutableAssessmentModule = {
  id: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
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
            evidenceId: CLOUD_STORAGE_BUCKET_METADATA_EVIDENCE_ID,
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
            evidenceId: CLOUD_STORAGE_BUCKET_METADATA_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = parsed.bundle.modules.objectStorage;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_CLOUD_STORAGE_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Cloud & Microsoft 365 bundle does not contain a modules.objectStorage section required for cloud_object_storage_exposure.',
            evidenceId: CLOUD_STORAGE_BUCKET_METADATA_EVIDENCE_ID,
            recoverable: false,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const normalized = normalizeObjectStorageSection(rawSection as Record<string, unknown>);
    const built = buildCloudM365SectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: CLOUD_STORAGE_BUCKET_METADATA_EVIDENCE_ID,
      sectionName: 'objectStorage',
      sectionData: normalized as unknown as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [CLOUD_STORAGE_BUCKET_METADATA_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [CLOUD_STORAGE_BUCKET_METADATA_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_REQUIRED_EVIDENCE',
                  stage: 'evidence_validation',
                  message:
                    'Required Cloud object storage metadata evidence (modules.objectStorage) is missing or invalid.',
                  evidenceId: CLOUD_STORAGE_BUCKET_METADATA_EVIDENCE_ID,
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
      section?: NormalizedCloudObjectStorageEvidence;
    };

    const storage = content.section;
    const tenant = content.tenant;
    const scope = content.scope;
    const evidenceId = primary.evidenceId;
    const schemaRef = `offline_bundle:${String(content.schemaId ?? 'sovaeye.cloud_m365.offline_bundle')}@${String(content.schemaVersion ?? '1.0.0')}`;
    const stale = content.stale === true;
    const requireCmek = context.moduleSettings.requireCustomerManagedKeys === true;

    if (!storage || !tenant || !evidenceId) {
      return [];
    }

    const targetLabel = `${tenant.displayName} (${tenant.providerDisplayName})`;
    const evidenceRefs = [evidenceId];
    const quality: AssessmentEvidenceQuality = stale ? 'partial' : 'verified';
    const findings: AssessmentControlFindingDraft[] = [];

    if (storage.status === 'not_applicable') {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-001',
        title: 'Cloud Object Storage Audit Not Applicable for Target Scope',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'not_applicable',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `modules.objectStorage was explicitly marked not_applicable for ${targetLabel}. No object storage compliance was inferred.`,
        riskAndImpact:
          'Object storage checks were marked not applicable for the declared tenant/account scope.',
        remediationGuidance:
          'Confirm no S3 buckets, Azure Storage accounts, or GCS buckets exist in this scope.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
      return findings;
    }

    if (storage.status === 'unavailable' || storage.status === 'error' || storage.buckets === null) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-001',
        title: 'Cloud Object Storage Metadata Missing or Unavailable',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'missing',
        technicalExplanation: `modules.objectStorage for ${targetLabel} reported status '${storage.status}' or omitted the buckets inventory array. Missing bucket metadata cannot produce a PASS verdict.`,
        riskAndImpact:
          'Without read-only bucket configuration metadata, public buckets, unencrypted storage, or weak TLS settings cannot be ruled out.',
        remediationGuidance:
          'Run the read-only Cloud collector with Storage Metadata Reader permissions (never downloading object payloads) and re-upload the bundle.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
      return findings;
    }

    const buckets = storage.buckets;
    if (buckets.length === 0) {
      if (storage.inventoryComplete === true) {
        findings.push({
          moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
          controlId: 'CLOUD-STOR-001',
          title: 'Zero Object Storage Buckets/Containers Present in Scoped Account',
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'not_applicable',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Complete object storage inventory for ${targetLabel} reported 0 buckets or storage accounts.`,
          riskAndImpact:
            'No object storage resources were present in the scoped account at collection time.',
          remediationGuidance:
            'Ensure account-level Block Public Access / Public Access Prevention defaults remain enforced before provisioning new buckets.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
          controlId: 'CLOUD-STOR-001',
          title: 'Empty Object Storage Inventory Cannot Prove Absence of Exposed Buckets',
          severity: 'Medium',
          confidence: 'Low',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `modules.objectStorage.buckets is empty for ${targetLabel}, and inventoryComplete is '${String(storage.inventoryComplete)}'. Partial or empty exports never imply absence of public buckets.`,
          riskAndImpact:
            'Incomplete storage exports may conceal publicly exposed buckets or storage accounts.',
          remediationGuidance:
            'Re-run read-only storage inventory collection across all in-scope subscriptions/accounts and record inventoryComplete=true.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      }
      return findings;
    }

    // 1. CLOUD-STOR-001: Publicly Accessible Buckets/Containers
    const publicWriteBuckets = buckets.filter((b) => b.publicWrite === true);
    const publicReadOrListBuckets = buckets.filter(
      (b) => b.publicRead === true || b.publicList === true || b.allowBlobPublicAccess === true
    );
    const unknownPublicState = buckets.filter(
      (b) =>
        b.publicRead === null &&
        b.publicWrite === null &&
        b.publicList === null &&
        b.allowBlobPublicAccess === null
    );

    if (publicWriteBuckets.length > 0 || publicReadOrListBuckets.length > 0) {
      const impacted = Array.from(new Set([...publicWriteBuckets, ...publicReadOrListBuckets]));
      const examples = impacted
        .slice(0, 5)
        .map(
          (b) =>
            `${b.name} (read=${String(b.publicRead)}, write=${String(b.publicWrite)}, list=${String(b.publicList)}, blobPublic=${String(b.allowBlobPublicAccess)})`
        );
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-001',
        title: `Publicly Accessible Cloud Object Storage Detected (${impacted.length}/${buckets.length} Bucket(s))`,
        severity: publicWriteBuckets.length > 0 ? 'Critical' : 'High',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Evaluated ${buckets.length} object storage bucket(s)/account(s) on ${targetLabel}: ${publicWriteBuckets.length} permit public write and ${publicReadOrListBuckets.length} permit public read/list or anonymous blob access. Examples: ${examples.join('; ')}. Metadata-only inspection; object payloads are never accessed.`,
        riskAndImpact:
          'Publicly readable or writable cloud storage buckets expose sensitive data to unauthorized internet download, tampering, or malicious payload hosting.',
        remediationGuidance:
          'Disable anonymous/public ACLs and public container access immediately; serve intentional public web assets exclusively through hardened CDN origins (CloudFront/Front Door/Cloud CDN) with private storage origins.',
        benchmarkMapping: ['Amazon S3 Security Best Practices', 'CIS Cloud Foundations Benchmarks'],
      });
    } else if (unknownPublicState.length > 0) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-001',
        title: `Public Access Metadata Missing for ${unknownPublicState.length}/${buckets.length} Bucket(s)`,
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `${unknownPublicState.length} of ${buckets.length} bucket(s) on ${targetLabel} omitted publicRead/publicWrite/allowBlobPublicAccess metadata.`,
        riskAndImpact:
          'Missing public-access flags leave bucket exposure unverified for affected storage resources.',
        remediationGuidance:
          'Export complete bucket ACL and public-access flags for every storage resource in scope.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-001',
        title: `No Public Read/Write/List Object Storage Buckets Detected (${buckets.length} Evaluated)`,
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `All ${buckets.length} evaluated bucket(s)/storage account(s) on ${targetLabel} report private ACLs and disabled anonymous blob access in offline metadata.`,
        riskAndImpact:
          'Private bucket ACL settings prevent anonymous internet read/write access.',
        remediationGuidance:
          'Maintain automated drift alerting on bucket policy and public-access modifications.',
        benchmarkMapping: ['Amazon S3 Security Best Practices'],
      });
    }

    // 2. CLOUD-STOR-002: Account & Bucket Block Public Access / Public Access Prevention
    const missingBlockPublic = buckets.filter((b) => b.blockPublicAccessEnabled === false);
    const unknownBlockPublic = buckets.filter((b) => b.blockPublicAccessEnabled === null);

    if (storage.accountBlockPublicAccessEnabled === false || missingBlockPublic.length > 0) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-002',
        title: `Block Public Access / Public Access Prevention Missing (${missingBlockPublic.length} Bucket(s))`,
        severity: 'High',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Storage metadata for ${targetLabel} indicates accountBlockPublicAccessEnabled=${String(storage.accountBlockPublicAccessEnabled)} and ${missingBlockPublic.length} bucket(s) without Block Public Access / Public Access Prevention: ${missingBlockPublic.slice(0, 5).map((b) => b.name).join(', ') || 'account-level setting disabled'}.`,
        riskAndImpact:
          'Without account- and resource-level public access prevention guardrails, a single policy or ACL misconfiguration can expose private buckets publicly.',
        remediationGuidance:
          'Enable account/organization-level S3 Block Public Access, Azure Storage allowBlobPublicAccess=false, or GCP Public Access Prevention (enforced) across all storage accounts.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 2.1.4', 'CIS Azure Foundations Benchmark 3.15'],
      });
    } else if (
      storage.accountBlockPublicAccessEnabled === null &&
      unknownBlockPublic.length === buckets.length
    ) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-002',
        title: 'Insufficient Evidence for Block Public Access Controls',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `Neither accountBlockPublicAccessEnabled nor per-bucket blockPublicAccessEnabled metadata was supplied for ${targetLabel}.`,
        riskAndImpact:
          'Unverified public-access guardrails leave storage resources vulnerable to future accidental exposure.',
        remediationGuidance:
          'Export account-level and bucket-level Block Public Access / Public Access Prevention flags.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else if (unknownBlockPublic.length > 0 || storage.accountBlockPublicAccessEnabled === null) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-002',
        title: 'Partial Block Public Access Verification Metadata',
        severity: 'Low',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Account or per-bucket Block Public Access metadata is partially omitted on ${targetLabel} (accountBlockPublicAccessEnabled=${String(storage.accountBlockPublicAccessEnabled)}, ${unknownBlockPublic.length} bucket(s) missing explicit flag).`,
        riskAndImpact:
          'Missing guardrail flags prevent full verification that public access cannot be re-enabled.',
        remediationGuidance:
          'Confirm both account-level and resource-level Block Public Access guardrails are enabled.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-002',
        title: 'Account and Resource Block Public Access Enforced (Metadata)',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Account-level and all ${buckets.length} bucket/storage account record(s) on ${targetLabel} report Block Public Access / Public Access Prevention enabled.`,
        riskAndImpact:
          'Defense-in-depth public access prevention blocks accidental ACL or bucket policy exposure.',
        remediationGuidance:
          'Enforce an organization SCP / Azure Policy / Org Policy preventing public-access guardrail removal.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 2.1.4'],
      });
    }

    // 3. CLOUD-STOR-003: HTTPS-Only Transport & Minimum TLS Version
    const nonHttpsBuckets = buckets.filter((b) => b.httpsOnlyEnforced === false);
    const weakTlsBuckets = buckets.filter((b) => isWeakTlsVersion(b.minTlsVersion));
    const sharedKeyAllowed = buckets.filter((b) => b.allowSharedKeyAccess === true);
    const unknownHttps = buckets.filter((b) => b.httpsOnlyEnforced === null);

    if (nonHttpsBuckets.length > 0 || weakTlsBuckets.length > 0) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-003',
        title: `Insecure Storage Transport Configuration (${nonHttpsBuckets.length} Non-HTTPS, ${weakTlsBuckets.length} Weak TLS)`,
        severity: 'High',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `On ${targetLabel}, ${nonHttpsBuckets.length} bucket(s) lack HTTPS-only enforcement [${nonHttpsBuckets.slice(0, 4).map((b) => b.name).join(', ')}] and ${weakTlsBuckets.length} allow deprecated TLS (< 1.2) [${weakTlsBuckets.slice(0, 4).map((b) => `${b.name}:${b.minTlsVersion}`).join(', ')}].`,
        riskAndImpact:
          'Plaintext HTTP or deprecated TLS (< 1.2) storage endpoints expose object transfers and bearer tokens to interception or downgrade attacks.',
        remediationGuidance:
          'Enforce aws:SecureTransport bucket policies / Azure supportsHttpsTrafficOnly=true and set minimum TLS version to TLS 1.2 or higher on all storage resources.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 2.1.1', 'CIS Azure Foundations Benchmark 3.1 & 3.12'],
      });
    } else if (unknownHttps.length === buckets.length) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-003',
        title: 'Insufficient Evidence for Storage HTTPS-Only & TLS Minimum Version',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `httpsOnlyEnforced metadata was omitted for all ${buckets.length} storage resource(s) on ${targetLabel}.`,
        riskAndImpact:
          'Unverified transport encryption policies may permit unencrypted HTTP access to cloud storage.',
        remediationGuidance:
          'Export bucket SecureTransport policies / supportsHttpsTrafficOnly and minimumTlsVersion settings.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else if (sharedKeyAllowed.length > 0 || unknownHttps.length > 0) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-003',
        title:
          sharedKeyAllowed.length > 0
            ? `Storage Shared Key Access Enabled on ${sharedKeyAllowed.length} Account(s)`
            : `HTTPS-Only Metadata Missing on ${unknownHttps.length} Bucket(s)`,
        severity: 'Medium',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `HTTPS-only transport is configured where reported on ${targetLabel}, but ${sharedKeyAllowed.length} account(s) still allow static Shared Key authorization [${sharedKeyAllowed.slice(0, 4).map((b) => b.name).join(', ')}] and ${unknownHttps.length} lacked explicit httpsOnlyEnforced metadata.`,
        riskAndImpact:
          'Static storage account Shared Keys grant broad administrative access without per-identity RBAC attribution or short-lived token expiration.',
        remediationGuidance:
          'Disable static Shared Key access where Entra ID / IAM role-based access is supported and confirm HTTPS-only enforcement on all storage accounts.',
        benchmarkMapping: ['CIS Azure Foundations Benchmark 3.10'],
      });
    } else {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-003',
        title: 'HTTPS-Only Transport and Modern TLS Enforced Across Evaluated Storage',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `All ${buckets.length} evaluated storage bucket(s)/account(s) on ${targetLabel} report httpsOnlyEnforced=true with no deprecated TLS (< 1.2) versions.`,
        riskAndImpact:
          'Enforced TLS 1.2+ transport protects object data and authentication headers in transit.',
        remediationGuidance:
          'Continue enforcing TLS 1.2+ and IAM/Entra-authenticated access across storage resources.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    }

    // 4. CLOUD-STOR-004: Default Encryption-at-Rest (KMS/CMEK) & Config-vs-Runtime Boundary
    const unencrypted = buckets.filter(
      (b) => b.encryptionAtRestEnabled === false || b.encryptionType === 'none'
    );
    const providerOnly = buckets.filter((b) => b.encryptionType === 'provider_managed');
    const unknownEnc = buckets.filter(
      (b) => b.encryptionAtRestEnabled === null && b.encryptionType === 'unknown'
    );
    const encVerified =
      storage.encryptionEffectivenessVerified === true && scope?.runtimeEnforcementVerified === true;

    if (unencrypted.length > 0) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-004',
        title: `Default Encryption-at-Rest Disabled on ${unencrypted.length}/${buckets.length} Storage Resource(s)`,
        severity: 'High',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `${unencrypted.length} storage resource(s) on ${targetLabel} report default encryption-at-rest disabled: ${unencrypted.slice(0, 5).map((b) => b.name).join(', ')}.`,
        riskAndImpact:
          'Unencrypted object storage violates baseline data-at-rest compliance and weakens defense against media or control-plane exposure.',
        remediationGuidance:
          'Enable default SSE-KMS / CMEK encryption on all object storage buckets and storage accounts.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else if (unknownEnc.length > 0) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-004',
        title: `Encryption-at-Rest Metadata Missing for ${unknownEnc.length}/${buckets.length} Storage Resource(s)`,
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `Default encryption metadata was omitted for ${unknownEnc.length} storage resource(s) on ${targetLabel}.`,
        riskAndImpact:
          'Missing encryption metadata prevents confirmation that objects are encrypted at rest.',
        remediationGuidance:
          'Export default bucket/storage-account encryption configuration metadata (never exporting key material).',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else if (requireCmek && providerOnly.length > 0) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-004',
        title: `Customer-Managed KMS/CMEK Keys Not Configured on ${providerOnly.length} Storage Resource(s)`,
        severity: 'Medium',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Module setting requireCustomerManagedKeys=true is active, and ${providerOnly.length} bucket(s) on ${targetLabel} use provider-managed keys instead of SSE-KMS/CMEK: ${providerOnly.slice(0, 5).map((b) => b.name).join(', ')}.`,
        riskAndImpact:
          'Provider-managed keys do not provide customer-controlled key lifecycle, cryptographic revocation, or KMS audit trails required by strict regulatory scopes.',
        remediationGuidance:
          'Configure Customer-Managed Keys (AWS KMS, Azure Key Vault CMK, or GCP CMEK) with key rotation and purge protection enabled.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else if (!encVerified || providerOnly.length > 0) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-004',
        title: 'Default Storage Encryption Configured (Metadata Only — Legacy Object State Unverified)',
        severity: 'Low',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Default encryption-at-rest is enabled across all ${buckets.length} storage resource(s) on ${targetLabel} (${providerOnly.length} using provider-managed keys, ${buckets.length - providerOnly.length} using KMS/CMEK). However, offline bucket metadata alone does not inspect individual historical objects or verify KMS key policy boundaries.`,
        riskAndImpact:
          'Objects uploaded prior to default-encryption enablement or governed by overly permissive KMS policies may not meet encryption expectations.',
        remediationGuidance:
          'Adopt KMS/CMEK for sensitive buckets and verify historical object encryption compliance via provider inventory reports.',
        benchmarkMapping: ['Amazon S3 Security Best Practices', 'CIS Cloud Foundations Benchmarks'],
      });
    } else {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-004',
        title: 'Customer-Managed KMS/CMEK Encryption Enabled Across Evaluated Storage',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `All ${buckets.length} evaluated storage resource(s) on ${targetLabel} report KMS/CMEK default encryption with verified encryption posture.`,
        riskAndImpact:
          'Customer-managed encryption keys strengthen data-at-rest governance and access auditability.',
        remediationGuidance:
          'Maintain annual KMS key rotation and restrict key administration permissions.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    }

    // 5. CLOUD-STOR-005: Versioning, Soft-Delete & Retention/Immutability Protection
    const noRecoveryProtection = buckets.filter(
      (b) => b.versioningEnabled === false && b.softDeleteEnabled !== true
    );
    const noImmutability = buckets.filter((b) => b.immutabilityPolicyConfigured !== true);
    const unknownRecovery = buckets.filter(
      (b) => b.versioningEnabled === null && b.softDeleteEnabled === null
    );

    if (noRecoveryProtection.length > 0) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-005',
        title: `Object Versioning & Soft-Delete Disabled on ${noRecoveryProtection.length}/${buckets.length} Storage Resource(s)`,
        severity: 'Medium',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `${noRecoveryProtection.length} storage resource(s) on ${targetLabel} have neither object versioning nor soft-delete enabled: ${noRecoveryProtection.slice(0, 5).map((b) => b.name).join(', ')}. This increases accidental-deletion and ransomware impact.`,
        riskAndImpact:
          'Without versioning or soft-delete recovery windows, accidental deletion or malicious object overwrite results in permanent data loss.',
        remediationGuidance:
          'Enable object versioning and/or soft-delete retention windows, and configure Object Lock / immutability policies for audit and backup buckets.',
        benchmarkMapping: ['Amazon S3 Security Best Practices', 'CIS Azure Foundations Benchmark 3.8'],
      });
    } else if (unknownRecovery.length === buckets.length) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-005',
        title: 'Insufficient Evidence for Storage Versioning, Soft-Delete & Retention Protection',
        severity: 'Low',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `Versioning and soft-delete metadata were omitted for all ${buckets.length} storage resource(s) on ${targetLabel}.`,
        riskAndImpact:
          'Unverified recovery and immutability posture leaves ransomware and deletion resilience unknown.',
        remediationGuidance:
          'Include versioningEnabled, softDeleteEnabled, and immutabilityPolicyConfigured metadata in the offline storage export.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else if (noImmutability.length > 0 || unknownRecovery.length > 0) {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-005',
        title: `Versioning/Soft-Delete Present, but Immutability Lock Missing on ${noImmutability.length}/${buckets.length} Storage Resource(s)`,
        severity: 'Low',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Evaluated storage resources on ${targetLabel} have versioning or soft-delete enabled where reported, but ${noImmutability.length} lack Object Lock / immutable retention policies (and ${unknownRecovery.length} had partial recovery metadata).`,
        riskAndImpact:
          'Privileged attackers can still purge versioned or soft-deleted objects unless WORM/immutability locks protect critical buckets.',
        remediationGuidance:
          'Apply WORM Object Lock or immutable blob retention policies on compliance, audit-log, and backup storage containers.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else {
      findings.push({
        moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
        controlId: 'CLOUD-STOR-005',
        title: 'Versioning/Soft-Delete and Immutability Policies Configured Across Evaluated Storage',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `All ${buckets.length} evaluated storage resource(s) on ${targetLabel} report versioning/soft-delete and immutability retention policies configured.`,
        riskAndImpact:
          'Recovery and immutability guardrails protect stored data against destructive tampering and ransomware.',
        remediationGuidance:
          'Periodically verify retention lock duration and test object recovery procedures.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    }

    return findings;
  },
};
