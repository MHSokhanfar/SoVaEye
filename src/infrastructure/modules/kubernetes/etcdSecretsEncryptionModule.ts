import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_K8S_ENCRYPTION_RESOURCES,
  MAX_K8S_PROVIDER_ORDER,
  buildKubernetesSectionEvidence,
  checkKubernetesClusterScopeMatch,
  parseAndValidateKubernetesOfflineBundle,
  type KubernetesBundleScopeMetadata,
  type KubernetesClusterMetadata,
} from './bundleSchema.ts';

export const K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID = 'k8s_etcd_secrets_encryption';
export const K8S_ETCD_AND_IMAGES_EVIDENCE_ID = 'k8s_etcd_and_images';

export type NormalizedEncryptionProviderKind =
  | 'kms_v2'
  | 'kms_v1'
  | 'aesgcm'
  | 'aescbc'
  | 'secretbox'
  | 'identity'
  | 'provider_managed_kms'
  | 'unknown';

export interface NormalizedEtcdEncryptionEvidence {
  readonly status: string;
  readonly sourceKind: string;
  readonly encryptionConfigFlagPresent: boolean | null;
  readonly encryptionResources: readonly string[] | null;
  readonly providerOrder: readonly NormalizedEncryptionProviderKind[] | null;
  readonly primaryProvider: NormalizedEncryptionProviderKind | null;
  readonly identityFallbackPresent: boolean | null;
  readonly kmsVersion: 'v2' | 'v1' | 'provider_managed' | 'none' | 'unknown' | null;
  readonly encryptionAtRestEffectivenessVerified: boolean | null;
  readonly secretsRewrittenAfterConfigChange: boolean | null;
  readonly lastKeyRotationAt: string | null;
  readonly keyRotationAgeDays: number | null;
  readonly keyRotationPolicyDocumented: boolean | null;
  readonly etcdClientCertAuthEnabled: boolean | null;
  readonly etcdPeerClientCertAuthEnabled: boolean | null;
  readonly etcdAutoTlsDisabled: boolean | null;
  readonly etcdPeerAutoTlsDisabled: boolean | null;
  readonly entriesTruncated: boolean;
}

const STRONG_PROVIDERS = new Set<NormalizedEncryptionProviderKind>([
  'kms_v2',
  'aesgcm',
  'provider_managed_kms',
]);

const LEGACY_OR_WEAKER_PROVIDERS = new Set<NormalizedEncryptionProviderKind>([
  'kms_v1',
  'aescbc',
  'secretbox',
]);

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

function normalizeProviderKind(raw: unknown): NormalizedEncryptionProviderKind | null {
  if (typeof raw !== 'string') return null;
  const v = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (!v) return null;
  if (v === 'kms_v2' || v === 'kmsv2' || v === 'kms:v2') return 'kms_v2';
  if (v === 'kms_v1' || v === 'kmsv1' || v === 'kms:v1' || v === 'kms') return 'kms_v1';
  if (v === 'aesgcm' || v === 'aes_gcm') return 'aesgcm';
  if (v === 'aescbc' || v === 'aes_cbc') return 'aescbc';
  if (v === 'secretbox') return 'secretbox';
  if (v === 'identity' || v === 'identity_only' || v === 'plaintext') return 'identity';
  if (
    v === 'provider_managed_kms' ||
    v === 'eks_kms' ||
    v === 'gke_kms' ||
    v === 'aks_kms' ||
    v === 'cloud_kms'
  ) {
    return 'provider_managed_kms';
  }
  return 'unknown';
}

function normalizeKmsVersion(
  raw: unknown,
  primary: NormalizedEncryptionProviderKind | null
): 'v2' | 'v1' | 'provider_managed' | 'none' | 'unknown' | null {
  if (typeof raw === 'string') {
    const v = raw.trim().toLowerCase();
    if (v === 'v2' || v === '2') return 'v2';
    if (v === 'v1' || v === '1') return 'v1';
    if (v === 'provider_managed') return 'provider_managed';
    if (v === 'none') return 'none';
    if (v === 'unknown') return 'unknown';
  }
  if (primary === 'kms_v2') return 'v2';
  if (primary === 'kms_v1') return 'v1';
  if (primary === 'provider_managed_kms') return 'provider_managed';
  return null;
}

function normalizeEtcdEncryptionSection(
  raw: Record<string, unknown>,
  collectedAtIso: string
): NormalizedEtcdEncryptionEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';
  const sourceKind = asNullableStr(raw.sourceKind, 64) ?? 'control_plane_manifest_metadata';

  let encryptionResources: string[] | null = null;
  if (Array.isArray(raw.encryptionResources)) {
    encryptionResources = raw.encryptionResources
      .filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
      .slice(0, MAX_K8S_ENCRYPTION_RESOURCES)
      .map((x) => x.trim().toLowerCase().slice(0, 64));
  }

  let providerOrder: NormalizedEncryptionProviderKind[] | null = null;
  if (Array.isArray(raw.providerOrder)) {
    providerOrder = raw.providerOrder
      .slice(0, MAX_K8S_PROVIDER_ORDER)
      .map((x) => normalizeProviderKind(x))
      .filter((x): x is NormalizedEncryptionProviderKind => x !== null);
  }

  const explicitPrimary = normalizeProviderKind(raw.primaryProvider);
  const primaryProvider = explicitPrimary ?? (providerOrder && providerOrder[0] ? providerOrder[0] : null);

  const identityFallbackPresent =
    typeof raw.identityFallbackPresent === 'boolean'
      ? raw.identityFallbackPresent
      : providerOrder
        ? providerOrder.includes('identity')
        : null;

  const lastKeyRotationAtRaw = asNullableStr(raw.lastKeyRotationAt, 64);
  let lastKeyRotationAt: string | null = null;
  let derivedAgeDays: number | null = null;
  if (lastKeyRotationAtRaw) {
    const parsedRot = new Date(lastKeyRotationAtRaw);
    const refDate = new Date(collectedAtIso);
    if (!Number.isNaN(parsedRot.getTime())) {
      lastKeyRotationAt = parsedRot.toISOString();
      if (!Number.isNaN(refDate.getTime())) {
        const diffDays = (refDate.getTime() - parsedRot.getTime()) / (1000 * 60 * 60 * 24);
        if (diffDays >= 0) {
          derivedAgeDays = Math.floor(diffDays);
        }
      }
    }
  }

  const keyRotationAgeDays = asNullableNonNegInt(raw.keyRotationAgeDays) ?? derivedAgeDays;

  return {
    status,
    sourceKind,
    encryptionConfigFlagPresent: asNullableBool(raw.encryptionConfigFlagPresent),
    encryptionResources,
    providerOrder,
    primaryProvider,
    identityFallbackPresent,
    kmsVersion: normalizeKmsVersion(raw.kmsVersion, primaryProvider),
    encryptionAtRestEffectivenessVerified: asNullableBool(
      raw.encryptionAtRestEffectivenessVerified
    ),
    secretsRewrittenAfterConfigChange: asNullableBool(raw.secretsRewrittenAfterConfigChange),
    lastKeyRotationAt,
    keyRotationAgeDays,
    keyRotationPolicyDocumented: asNullableBool(raw.keyRotationPolicyDocumented),
    etcdClientCertAuthEnabled: asNullableBool(raw.etcdClientCertAuthEnabled),
    etcdPeerClientCertAuthEnabled: asNullableBool(raw.etcdPeerClientCertAuthEnabled),
    etcdAutoTlsDisabled: asNullableBool(raw.etcdAutoTlsDisabled),
    etcdPeerAutoTlsDisabled: asNullableBool(raw.etcdPeerAutoTlsDisabled),
    entriesTruncated: raw.entriesTruncated === true,
  };
}

export const k8sEtcdSecretsEncryptionModule: ExecutableAssessmentModule = {
  id: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateKubernetesOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_validation',
            message: parsed.message,
            evidenceId: K8S_ETCD_AND_IMAGES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle = parsed.bundle;
    const scopeCheck = checkKubernetesClusterScopeMatch(bundle, context.profile.targetHost);
    if (!scopeCheck.matches) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'CLUSTER_SCOPE_MISMATCH',
            stage: 'evidence_validation',
            message:
              scopeCheck.reason ??
              'Offline Kubernetes bundle cluster identity does not match authorized target scope.',
            evidenceId: K8S_ETCD_AND_IMAGES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = bundle.modules.etcdAndImages;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_ETCD_ENCRYPTION_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Kubernetes bundle does not contain modules.etcdAndImages evidence. Missing etcd encryption metadata cannot be evaluated as PASS.',
            evidenceId: K8S_ETCD_AND_IMAGES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const normalized = normalizeEtcdEncryptionSection(
      rawSection as Record<string, unknown>,
      bundle.collectedAt
    );
    const { evidence, collectionErrors } = buildKubernetesSectionEvidence({
      context,
      bundle,
      evidenceType: K8S_ETCD_AND_IMAGES_EVIDENCE_ID,
      sectionName: 'etcdAndImages',
      sectionData: normalized as unknown as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [K8S_ETCD_AND_IMAGES_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    if (batch.evidence.length === 0) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [K8S_ETCD_AND_IMAGES_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_ETCD_ENCRYPTION_EVIDENCE',
                  stage: 'evidence_validation',
                  message: 'Required Kubernetes etcd encryption metadata snapshot is missing.',
                  evidenceId: K8S_ETCD_AND_IMAGES_EVIDENCE_ID,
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
    const ev = validated.normalizedEvidence[0];
    if (!ev) return [];

    const content = ev.content as {
      schemaId: string;
      schemaVersion: string;
      cluster: KubernetesClusterMetadata;
      scope: KubernetesBundleScopeMetadata;
      section: NormalizedEtcdEncryptionEvidence;
    };

    const sec = content.section;
    const cluster = content.cluster;
    const scope = content.scope;
    const sourceLabel = `offline_bundle:${content.schemaId}@${content.schemaVersion}`;
    const clusterLabel = `${cluster.clusterName} (${cluster.distributionDisplayName})`;

    const rawMaxRotationDays = context.moduleSettings?.maxKeyRotationAgeDays;
    const maxKeyRotationAgeDays =
      typeof rawMaxRotationDays === 'number' &&
      Number.isFinite(rawMaxRotationDays) &&
      rawMaxRotationDays >= 7
        ? Math.min(365, Math.floor(rawMaxRotationDays))
        : 90;

    const honestyNote =
      'Evaluated strictly from sanitized control-plane configuration metadata; SoVaEye never collects Kubernetes Secret values, etcd database contents, encryption key material, or KMS credentials, and never attempts decryption.';

    const findings: AssessmentControlFindingDraft[] = [];

    if (sec.status === 'unavailable') {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-001',
        title: 'Control-Plane etcd Encryption Metadata Unavailable',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `The modules.etcdAndImages section for ${clusterLabel} reported status=unavailable (sourceKind=${sec.sourceKind}). Encryption-at-rest configuration, provider ordering, key rotation metadata, and etcd TLS posture could not be assessed. ${honestyNote}`,
        riskAndImpact:
          'Without sanitized control-plane encryption metadata, unencrypted Secrets in etcd or weak provider configurations cannot be ruled out.',
        remediationGuidance:
          'Export non-secret control-plane EncryptionConfiguration metadata (provider types/ordering and rotation timestamps only — never key material) or cloud provider KMS encryption status metadata.',
        confidence: 'Low',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.29', 'CIS Kubernetes Benchmark 1.2.30'],
      });
      return findings;
    }

    const coversSecrets =
      sec.encryptionResources === null
        ? null
        : sec.encryptionResources.some(
            (r) => r === 'secrets' || r === 'secret' || r === '*.*' || r === '*'
          );

    // -------------------------------------------------------------------------
    // K8S-ETCD-001: Encryption Provider Configuration Metadata & Cipher Strength
    // -------------------------------------------------------------------------
    if (sec.encryptionConfigFlagPresent === null && sec.primaryProvider === null) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-001',
        title: 'etcd Secrets Encryption Provider Configuration Evidence Missing',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Neither encryptionConfigFlagPresent nor primaryProvider was reported for ${clusterLabel}. Missing control-plane encryption configuration evidence cannot be evaluated as PASS. ${honestyNote}`,
        riskAndImpact:
          'Kubernetes stores Secrets base64-encoded in plaintext inside etcd by default unless an active encryption provider is configured.',
        remediationGuidance:
          'Supply sanitized control-plane metadata indicating whether --encryption-provider-config (or cloud provider KMS envelope encryption) is enabled and which provider type is primary (never export raw keys).',
        confidence: 'Low',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.29', 'CIS Kubernetes Benchmark 1.2.30'],
      });
    } else if (
      sec.encryptionConfigFlagPresent === false ||
      sec.primaryProvider === 'identity' ||
      coversSecrets === false
    ) {
      const reasons: string[] = [];
      if (sec.encryptionConfigFlagPresent === false) {
        reasons.push('--encryption-provider-config is not configured');
      }
      if (sec.primaryProvider === 'identity') {
        reasons.push('primary encryption provider is identity (plaintext writes)');
      }
      if (coversSecrets === false) {
        reasons.push(
          `encryptionResources [${sec.encryptionResources?.join(', ') || 'none'}] does not include secrets`
        );
      }
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-001',
        title: 'Kubernetes Secrets Encryption-at-Rest Not Configured or Plaintext Primary Provider',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Control-plane metadata for ${clusterLabel} indicates insecure Secrets encryption-at-rest configuration: ${reasons.join('; ')}. ${honestyNote}`,
        riskAndImpact:
          'Any attacker or backup operator who obtains an etcd snapshot or disk image can read all Kubernetes Secrets in plaintext.',
        remediationGuidance:
          'Configure EncryptionConfiguration covering secrets with KMS v2 (preferred) or aesgcm as the primary provider, enable --encryption-provider-config on kube-apiserver, and rewrite existing Secrets during an authorized maintenance window.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.29', 'CIS Kubernetes Benchmark 1.2.30'],
      });
    } else if (sec.primaryProvider && LEGACY_OR_WEAKER_PROVIDERS.has(sec.primaryProvider)) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-001',
        title: `Encryption-at-Rest Uses Legacy or Weaker Primary Provider (${sec.primaryProvider})`,
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Control-plane metadata for ${clusterLabel} reports primary provider '${sec.primaryProvider}' (kmsVersion=${sec.kmsVersion ?? 'unknown'}). While encryption is configured, KMS v1 is deprecated and aescbc/secretbox lack modern envelope KMS/AEAD properties. ${honestyNote}`,
        riskAndImpact:
          'Static local keys (aescbc/secretbox) increase key-management risk and deprecated KMS v1 lacks KMS v2 key rotation and health-check semantics.',
        remediationGuidance:
          'Plan migration to KMS v2 envelope encryption (preferred) or aesgcm with documented automated key rotation.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.30'],
      });
    } else if (sec.primaryProvider && STRONG_PROVIDERS.has(sec.primaryProvider)) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-001',
        title: `Strong Encryption-at-Rest Provider Configured (${sec.primaryProvider}) — Configuration Metadata Only`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Control-plane metadata for ${clusterLabel} indicates encryptionConfigFlagPresent=${String(sec.encryptionConfigFlagPresent)} with strong primary provider '${sec.primaryProvider}' covering secrets. This confirms configuration metadata only; see K8S-ETCD-004 for runtime ciphertext effectiveness verification status. ${honestyNote}`,
        riskAndImpact:
          'Strong KMS v2 or AES-GCM configuration establishes the prerequisite for protecting etcd Secrets at rest once existing records are rewritten and independently verified.',
        remediationGuidance:
          'Keep KMS v2 / AES-GCM as the primary provider and independently confirm runtime ciphertext encryption (K8S-ETCD-004).',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.29', 'CIS Kubernetes Benchmark 1.2.30'],
      });
    } else {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-001',
        title: 'Encryption-at-Rest Provider Flag Present Without Identifiable Provider Type',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Control-plane metadata for ${clusterLabel} reports encryptionConfigFlagPresent=true, but primaryProvider is '${sec.primaryProvider ?? 'unknown'}'. Provider strength cannot be confirmed without non-secret provider type metadata. ${honestyNote}`,
        riskAndImpact:
          'An uninspected EncryptionConfiguration file may list identity first or rely on weak/deprecated ciphers.',
        remediationGuidance:
          'Supply sanitized provider type names (e.g., kms_v2, aesgcm) without exporting key material.',
        confidence: 'Medium',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.29', 'CIS Kubernetes Benchmark 1.2.30'],
      });
    }

    // -------------------------------------------------------------------------
    // K8S-ETCD-002: Encryption Provider Ordering & Identity Fallback Hygiene
    // -------------------------------------------------------------------------
    if (!sec.providerOrder || sec.providerOrder.length === 0) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-002',
        title: 'Encryption Provider Ordering Metadata Missing',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `No ordered providerOrder array was supplied for ${clusterLabel}; Kubernetes encrypts new writes using the first listed provider, so ordering must be verified explicitly. ${honestyNote}`,
        riskAndImpact:
          'If identity appears before encrypting providers in EncryptionConfiguration, all newly written Secrets are stored unencrypted.',
        remediationGuidance:
          'Provide sanitized providerOrder type names (e.g., ["kms_v2", "identity"]) with zero key material.',
        confidence: 'Low',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.30'],
      });
    } else {
      const first = sec.providerOrder[0];
      const identityIdx = sec.providerOrder.indexOf('identity');
      if (first === 'identity') {
        findings.push({
          moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
          controlId: 'K8S-ETCD-002',
          title: 'Plaintext identity Provider Listed First in Encryption Provider Order',
          severity: 'Critical',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Provider order on ${clusterLabel} is [${sec.providerOrder.join(' -> ')}], placing 'identity' first. Kubernetes uses the first provider for all new writes, so newly created or updated Secrets are written unencrypted in plaintext. ${honestyNote}`,
          riskAndImpact:
            'Active encryption providers listed after identity are used only for reading legacy ciphertext, leaving all new Secrets unencrypted in etcd.',
          remediationGuidance:
            'Move kms_v2 or aesgcm to position 0 in EncryptionConfiguration.resources[].providers, reload kube-apiserver, and rewrite all Secrets.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.30'],
        });
      } else if (identityIdx > 0 && sec.secretsRewrittenAfterConfigChange !== true) {
        findings.push({
          moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
          controlId: 'K8S-ETCD-002',
          title: 'Legacy identity Fallback Present Without Verified Secret Rewrite Completion',
          severity: 'Low',
          resultStatus: 'warning',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Provider order on ${clusterLabel} is [${sec.providerOrder.join(' -> ')}]. While '${first}' is listed first for new writes, 'identity' remains as a fallback reader and secretsRewrittenAfterConfigChange is ${String(sec.secretsRewrittenAfterConfigChange)}, meaning older Secrets may still reside in plaintext inside etcd. ${honestyNote}`,
          riskAndImpact:
            'Pre-existing Secrets created prior to enabling encryption remain unencrypted until explicitly rewritten.',
          remediationGuidance:
            'Execute an authorized rolling Secret rewrite across all namespaces and verify zero plaintext Secret records remain before retiring the identity fallback where operationally safe.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.30'],
        });
      } else {
        findings.push({
          moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
          controlId: 'K8S-ETCD-002',
          title: `Encryption Provider Ordering Places Active Cipher First (${sec.providerOrder.join(' -> ')})`,
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Provider ordering on ${clusterLabel} is [${sec.providerOrder.join(' -> ')}], placing active encryption provider '${first}' ahead of any fallback reader. ${honestyNote}`,
          riskAndImpact:
            'Correct provider ordering ensures kube-apiserver encrypts newly written Secret objects with the intended primary cipher.',
          remediationGuidance:
            'Preserve primary cipher precedence during future key-rotation edits.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.30'],
        });
      }
    }

    // -------------------------------------------------------------------------
    // K8S-ETCD-003: Key Rotation Metadata & Stale Encryption Configuration
    // -------------------------------------------------------------------------
    if (
      sec.keyRotationAgeDays === null &&
      sec.lastKeyRotationAt === null &&
      sec.keyRotationPolicyDocumented === null
    ) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-003',
        title: 'Encryption Key Rotation Metadata Missing',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `No keyRotationAgeDays, lastKeyRotationAt, or keyRotationPolicyDocumented metadata was provided for ${clusterLabel}. Key rotation freshness cannot be verified as PASS without safe rotation metadata. ${honestyNote}`,
        riskAndImpact:
          'Long-lived unrotated encryption keys widen the blast radius if key material or KMS access is compromised.',
        remediationGuidance:
          'Record non-secret key rotation timestamps (ISO-8601) and rotation policy status in your sanitized control-plane export (never export key values).',
        confidence: 'Low',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.30', 'NIST SP 800-57'],
      });
    } else if (
      sec.keyRotationAgeDays !== null &&
      sec.keyRotationAgeDays > maxKeyRotationAgeDays
    ) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-003',
        title: `Stale Encryption Key Configuration (${sec.keyRotationAgeDays}d Exceeds ${maxKeyRotationAgeDays}d Policy)`,
        severity: sec.keyRotationAgeDays > maxKeyRotationAgeDays * 2 ? 'High' : 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Sanitized rotation metadata for ${clusterLabel} indicates encryption key age of ${sec.keyRotationAgeDays} day(s)${sec.lastKeyRotationAt ? ` (last rotated ${sec.lastKeyRotationAt})` : ''}, exceeding the configured ${maxKeyRotationAgeDays}-day rotation threshold. ${honestyNote}`,
        riskAndImpact:
          'Stale encryption keys and overdue rotation leave historical ciphertext exposed for extended cryptographic lifetimes.',
        remediationGuidance:
          `Rotate the KEK/DEK according to Kubernetes encryption key rotation procedures (every <= ${maxKeyRotationAgeDays} days) and rewrite existing Secrets with the new primary key.`,
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.30', 'NIST SP 800-57'],
      });
    } else if (sec.keyRotationAgeDays === null && sec.keyRotationPolicyDocumented === false) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-003',
        title: 'Encryption Key Rotation Policy Not Documented or Incomplete Metadata',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Control-plane metadata for ${clusterLabel} indicates keyRotationPolicyDocumented=false and no lastKeyRotationAt timestamp. ${honestyNote}`,
        riskAndImpact:
          'Without a scheduled key rotation policy and audit timestamps, encryption keys drift indefinitely without rotation.',
        remediationGuidance:
          `Establish an automated KMS v2 or scheduled <= ${maxKeyRotationAgeDays}-day key rotation policy and track non-secret rotation timestamps.`,
        confidence: 'Medium',
        benchmarkMapping: ['NIST SP 800-57'],
      });
    } else if (sec.keyRotationAgeDays === null) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-003',
        title: 'Key Rotation Policy Documented, But Last Rotation Timestamp Unreported',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Key rotation policy is documented on ${clusterLabel}, but lastKeyRotationAt / keyRotationAgeDays was not included in the sanitized export, so recency against the ${maxKeyRotationAgeDays}-day threshold could not be confirmed. ${honestyNote}`,
        riskAndImpact:
          'Policy documentation alone does not confirm that scheduled rotations have actually occurred.',
        remediationGuidance:
          'Include non-secret lastKeyRotationAt metadata from KMS/control-plane audit records in future exports.',
        confidence: 'Medium',
        benchmarkMapping: ['NIST SP 800-57'],
      });
    } else {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-003',
        title: `Encryption Key Rotation Metadata Within Policy (${sec.keyRotationAgeDays}d <= ${maxKeyRotationAgeDays}d)`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Sanitized rotation metadata for ${clusterLabel} reports key age of ${sec.keyRotationAgeDays} day(s)${sec.lastKeyRotationAt ? ` (last rotated ${sec.lastKeyRotationAt})` : ''}, within the configured ${maxKeyRotationAgeDays}-day threshold. ${honestyNote}`,
        riskAndImpact:
          'Regular key rotation limits ciphertext exposure window per key generation.',
        remediationGuidance:
          'Maintain scheduled key rotation and track non-secret rotation audit records.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.30', 'NIST SP 800-57'],
      });
    }

    // -------------------------------------------------------------------------
    // K8S-ETCD-004: Configured Encryption vs. Verified Runtime Ciphertext Effectiveness
    // CRITICAL SECURITY REQUIREMENT: A config flag alone MUST NEVER produce PASS!
    // -------------------------------------------------------------------------
    if (sec.encryptionConfigFlagPresent === false || sec.primaryProvider === 'identity') {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-004',
        title: 'etcd Encryption-at-Rest Disabled or Plaintext-First (Ineffective)',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Encryption-at-rest is disabled or configured with 'identity' first on ${clusterLabel}; ciphertext protection in etcd is not in effect. ${honestyNote}`,
        riskAndImpact: 'Secrets are written unencrypted to etcd storage.',
        remediationGuidance:
          'Enable KMS v2 or AES-GCM encryption-at-rest, rewrite existing Secrets, and record independent ciphertext verification.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.29', 'CIS Kubernetes Benchmark 1.2.30'],
      });
    } else if (
      sec.encryptionAtRestEffectivenessVerified === true &&
      sec.secretsRewrittenAfterConfigChange === true &&
      scope.runtimeEnforcementVerified === true &&
      sec.primaryProvider !== null &&
      sec.primaryProvider !== 'unknown'
    ) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-004',
        title: 'Independent etcd Ciphertext Encryption Effectiveness Verification Recorded',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Sanitized attestation metadata for ${clusterLabel} records independent verification of runtime ciphertext prefixes (encryptionAtRestEffectivenessVerified=true, secretsRewrittenAfterConfigChange=true, runtimeEnforcementVerified=true) using primary provider '${sec.primaryProvider}'. ${honestyNote}`,
        riskAndImpact:
          'Independent verification distinguishes active ciphertext storage from unverified configuration flags.',
        remediationGuidance:
          'Re-attest ciphertext prefix verification after control-plane upgrades or KMS provider migrations.',
        confidence: 'Medium',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.29', 'CIS Kubernetes Benchmark 1.2.30'],
      });
    } else {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-004',
        title: 'Encryption-at-Rest Effectiveness Unverified Offline (Configuration Metadata Only)',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Although encryption metadata on ${clusterLabel} indicates provider '${sec.primaryProvider ?? 'unreported'}' (flagPresent=${String(sec.encryptionConfigFlagPresent)}), a configuration flag alone does NOT prove that existing Secrets in etcd are encrypted as ciphertext (encryptionAtRestEffectivenessVerified=${String(sec.encryptionAtRestEffectivenessVerified)}, secretsRewrittenAfterConfigChange=${String(sec.secretsRewrittenAfterConfigChange)}, runtimeEnforcementVerified=${String(scope.runtimeEnforcementVerified)}). ${honestyNote}`,
        riskAndImpact:
          'Relying solely on kube-apiserver flags can mask unrewritten legacy plaintext Secrets or broken KMS plugin configurations.',
        remediationGuidance:
          'Perform an authorized out-of-band verification confirming ciphertext envelope prefixes (e.g., k8s:enc:kms:v2: or k8s:enc:aesgcm:v1:) on a non-sensitive canary Secret without exporting Secret payloads into SoVaEye.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.29', 'CIS Kubernetes Benchmark 1.2.30'],
      });
    }

    // -------------------------------------------------------------------------
    // K8S-ETCD-005: etcd Client & Peer mTLS Transport Hardening Metadata
    // -------------------------------------------------------------------------
    const tlsFields = [
      sec.etcdClientCertAuthEnabled,
      sec.etcdPeerClientCertAuthEnabled,
      sec.etcdAutoTlsDisabled,
      sec.etcdPeerAutoTlsDisabled,
    ];
    const allTlsMissing = tlsFields.every((v) => v === null);

    if (allTlsMissing && cluster.controlPlaneManaged === true) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-005',
        title: 'etcd Transport mTLS Flags Managed by Cloud Control Plane',
        severity: 'Informational',
        resultStatus: 'not_applicable',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Cluster ${clusterLabel} is marked as provider-managed (controlPlaneManaged=true) and etcd static pod TLS flags are not exposed for offline inspection. ${honestyNote}`,
        riskAndImpact:
          'Cloud providers manage etcd client/peer TLS flags internally on managed control planes.',
        remediationGuidance:
          'Review your cloud provider shared-responsibility documentation and control-plane encryption settings.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 2.2', 'CIS Kubernetes Benchmark 2.5'],
      });
    } else if (allTlsMissing) {
      findings.push({
        moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
        controlId: 'K8S-ETCD-005',
        title: 'etcd Client & Peer mTLS Metadata Missing',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `No etcd client-cert-auth, peer-client-cert-auth, or auto-tls flags were provided for self-managed cluster ${clusterLabel}. Missing etcd TLS flags cannot be evaluated as PASS. ${honestyNote}`,
        riskAndImpact:
          'Without verified etcd mTLS settings, unauthenticated client or rogue peer access to the etcd key-value store cannot be ruled out.',
        remediationGuidance:
          'Collect sanitized boolean etcd manifest flags (--client-cert-auth, --peer-client-cert-auth, --auto-tls, --peer-auto-tls) without exporting TLS private keys.',
        confidence: 'Low',
        benchmarkMapping: ['CIS Kubernetes Benchmark 2.2', 'CIS Kubernetes Benchmark 2.5'],
      });
    } else {
      const tlsViolations: string[] = [];
      if (sec.etcdClientCertAuthEnabled === false) tlsViolations.push('--client-cert-auth=false');
      if (sec.etcdPeerClientCertAuthEnabled === false) {
        tlsViolations.push('--peer-client-cert-auth=false');
      }
      if (sec.etcdAutoTlsDisabled === false) tlsViolations.push('--auto-tls=true');
      if (sec.etcdPeerAutoTlsDisabled === false) tlsViolations.push('--peer-auto-tls=true');

      if (tlsViolations.length > 0) {
        findings.push({
          moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
          controlId: 'K8S-ETCD-005',
          title: `Insecure etcd Transport mTLS Configuration Detected (${tlsViolations.length} Issue(s))`,
          severity: 'Critical',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Control-plane metadata for ${clusterLabel} reported insecure etcd TLS settings: ${tlsViolations.join(', ')}. ${honestyNote}`,
          riskAndImpact:
            'Disabling client/peer certificate authentication or permitting self-signed auto-TLS allows unauthorized etcd API access and full cluster takeover.',
          remediationGuidance:
            'Enforce --client-cert-auth=true, --peer-client-cert-auth=true, --auto-tls=false, and --peer-auto-tls=false with CA-signed certificates on etcd.',
          confidence: 'High',
          benchmarkMapping: [
            'CIS Kubernetes Benchmark 2.2',
            'CIS Kubernetes Benchmark 2.3',
            'CIS Kubernetes Benchmark 2.5',
            'CIS Kubernetes Benchmark 2.6',
          ],
        });
      } else if (tlsFields.some((v) => v === null)) {
        findings.push({
          moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
          controlId: 'K8S-ETCD-005',
          title: 'etcd Transport mTLS Metadata Partially Reported',
          severity: 'Low',
          resultStatus: 'warning',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Some etcd mTLS flags were verified hardened on ${clusterLabel}, but one or more fields (client-cert-auth, peer-client-cert-auth, auto-tls, peer-auto-tls) were omitted from the offline export. ${honestyNote}`,
          riskAndImpact: 'Omitted etcd TLS flags cannot be assumed hardened.',
          remediationGuidance:
            'Include all four boolean etcd TLS flags in future sanitized control-plane exports.',
          confidence: 'Medium',
          benchmarkMapping: ['CIS Kubernetes Benchmark 2.2', 'CIS Kubernetes Benchmark 2.5'],
        });
      } else {
        findings.push({
          moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
          controlId: 'K8S-ETCD-005',
          title: 'etcd Client & Peer mTLS Hardening Flags Enabled',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Control-plane metadata for ${clusterLabel} reports --client-cert-auth=true, --peer-client-cert-auth=true, --auto-tls=false, and --peer-auto-tls=false. ${honestyNote}`,
          riskAndImpact:
            'Mutual TLS enforcement prevents unauthenticated clients and unauthorized peers from accessing etcd.',
          remediationGuidance:
            'Maintain CA-signed mTLS certificates for etcd client and peer listeners.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 2.2', 'CIS Kubernetes Benchmark 2.5'],
        });
      }
    }

    return findings;
  },
};
