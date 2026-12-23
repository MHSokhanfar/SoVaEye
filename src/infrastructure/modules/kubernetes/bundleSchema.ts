import type {
  AssessmentCollectionError,
  AssessmentModuleExecutionContext,
  DetectedPlatformMetadata,
} from '../types.ts';
import type { InfrastructureEvidence, OfflineSnapshotInput } from '../../types.ts';
import { createInfrastructureEvidence } from '../../evidence.ts';
import {
  OfflineSnapshotValidationError,
  validateAndParseOfflineSnapshot,
  type ParsedOfflineSnapshot,
} from '../../transports/offlineSnapshotTransport.ts';

export const KUBERNETES_BUNDLE_SCHEMA_ID = 'sovaeye.containers_kubernetes.offline_bundle';
export const KUBERNETES_BUNDLE_SCHEMA_VERSION = '1.0.0';
export const SUPPORTED_KUBERNETES_BUNDLE_SCHEMA_VERSIONS: ReadonlySet<string> = new Set([
  '1.0.0',
  '1.1.0',
]);
export const DEFAULT_MAX_K8S_BUNDLE_AGE_HOURS = 168; // 7 days
export const MAX_K8S_COLLECTION_ERRORS = 200;
export const MAX_K8S_ADMISSION_PLUGINS = 64;
export const MAX_K8S_RBAC_ROLES = 250;
export const MAX_K8S_RBAC_BINDINGS = 250;
export const MAX_K8S_SERVICE_ACCOUNTS = 250;
export const MAX_K8S_NAMESPACES = 200;
export const MAX_K8S_WORKLOADS = 250;
export const MAX_K8S_CONTAINERS_PER_WORKLOAD = 32;
export const MAX_K8S_NETWORK_POLICIES = 250;
export const MAX_K8S_SERVICES = 200;
export const MAX_K8S_ENCRYPTION_RESOURCES = 24;
export const MAX_K8S_PROVIDER_ORDER = 16;

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schemaId',
  'schemaVersion',
  'collector',
  'collectedAt',
  'scope',
  'cluster',
  'collectionErrors',
  'modules',
]);

const ALLOWED_MODULE_SECTION_KEYS = new Set([
  // Stage 8H.1 implemented sections
  'apiServer',
  'rbac',
  'podSecurity',
  // Reserved for Stage 8H.2 backward-compatible schema evolution
  'networkPolicies',
  'etcdAndImages',
]);

const ALLOWED_SCOPE_KEYS = new Set([
  'coverageLevel',
  'collectionMethod',
  'collectionSource',
  'includedNamespaces',
  'excludedSystemNamespaces',
  'runtimeEnforcementVerified',
  'unsupportedAreas',
  'limitsApplied',
  'truncatedSections',
]);

const ALLOWED_CLUSTER_KEYS = new Set([
  'clusterId',
  'clusterName',
  'apiServerEndpoint',
  'distribution',
  'kubernetesVersion',
  'controlPlaneManaged',
  'environment',
  'region',
  'nodeCount',
]);

export type KubernetesCoverageLevel =
  | 'cluster_metadata_export'
  | 'namespace_scoped_export'
  | 'control_plane_manifest_export';

export type KubernetesDistributionId =
  | 'vanilla_kubeadm'
  | 'eks'
  | 'aks'
  | 'gke'
  | 'openshift'
  | 'rke2'
  | 'k3s'
  | 'generic_kubernetes'
  | 'unknown';

export interface KubernetesBundleCollectionErrorRecord {
  readonly section: string;
  readonly item: string;
  readonly code: string;
  readonly message: string;
}

export interface KubernetesBundleScopeMetadata {
  readonly coverageLevel: KubernetesCoverageLevel;
  readonly collectionMethod: string;
  readonly collectionSource: string;
  readonly includedNamespaces: readonly string[];
  readonly excludedSystemNamespaces: readonly string[];
  readonly runtimeEnforcementVerified: boolean;
  readonly unsupportedAreas: readonly string[];
  readonly limitsApplied: {
    readonly maxNamespaces: number;
    readonly maxWorkloads: number;
    readonly maxRbacObjects: number;
    readonly maxOutputBytes: number;
    readonly maxRuntimeSeconds: number;
  };
  readonly truncatedSections: readonly string[];
}

export interface KubernetesClusterMetadata {
  readonly clusterId: string;
  readonly clusterName: string;
  readonly apiServerEndpoint: string | null;
  readonly distribution: KubernetesDistributionId;
  readonly distributionDisplayName: string;
  readonly kubernetesVersion: string | null;
  readonly controlPlaneManaged: boolean | null;
  readonly environment: string | null;
  readonly region: string | null;
  readonly nodeCount: number | null;
}

export interface KubernetesPlatformSupportEvaluation {
  readonly supported: boolean;
  readonly distributionDisplayName: string;
  readonly note: string;
}

export interface ValidatedKubernetesBundleEnvelope {
  readonly parsedSnapshot: ParsedOfflineSnapshot;
  readonly schemaId: string;
  readonly schemaVersion: string;
  readonly collectorName: string;
  readonly collectorVersion: string;
  readonly collectedAt: string;
  readonly stale: boolean;
  readonly ageHours: number;
  readonly scope: KubernetesBundleScopeMetadata;
  readonly cluster: KubernetesClusterMetadata;
  readonly platformSupport: KubernetesPlatformSupportEvaluation;
  readonly platformMetadata: DetectedPlatformMetadata;
  readonly bundleCollectionErrors: readonly KubernetesBundleCollectionErrorRecord[];
  readonly modules: Record<string, unknown>;
  readonly secretLeakDetected: boolean;
}

export interface KubernetesBundleValidationSummary {
  readonly valid: boolean;
  readonly code: string;
  readonly message: string;
  readonly errors: readonly string[];
  readonly schemaId?: string;
  readonly schemaVersion?: string;
  readonly sanitizedFilename?: string;
  readonly byteLength?: number;
  readonly sha256?: string;
  readonly collectedAt?: string;
  readonly stale?: boolean;
  readonly platformMetadata?: DetectedPlatformMetadata;
  readonly scope?: KubernetesBundleScopeMetadata;
  readonly cluster?: {
    readonly clusterId: string;
    readonly clusterName: string;
    readonly apiServerEndpoint: string | null;
    readonly distribution: KubernetesDistributionId;
    readonly distributionDisplayName: string;
    readonly kubernetesVersion: string | null;
    readonly controlPlaneManaged: boolean | null;
    readonly nodeCount: number | null;
  };
  readonly availableSections?: readonly string[];
  readonly collectionErrorCount?: number;
  readonly secretLeakRedacted?: boolean;
}

const KNOWN_DISTRIBUTION_DISPLAY: ReadonlyMap<
  KubernetesDistributionId,
  { name: string; supported: boolean; managedDefault: boolean }
> = new Map([
  ['vanilla_kubeadm', { name: 'Kubernetes (kubeadm / Self-Managed)', supported: true, managedDefault: false }],
  ['eks', { name: 'Amazon EKS', supported: true, managedDefault: true }],
  ['aks', { name: 'Azure AKS', supported: true, managedDefault: true }],
  ['gke', { name: 'Google GKE', supported: true, managedDefault: true }],
  ['openshift', { name: 'Red Hat OpenShift', supported: true, managedDefault: false }],
  ['rke2', { name: 'Rancher RKE2', supported: true, managedDefault: false }],
  ['k3s', { name: 'Rancher K3s', supported: true, managedDefault: false }],
  ['generic_kubernetes', { name: 'Normalized Kubernetes Cluster', supported: true, managedDefault: false }],
  ['unknown', { name: 'Unrecognized Container Orchestrator', supported: false, managedDefault: false }],
]);

const VALID_COVERAGE_LEVELS = new Set<KubernetesCoverageLevel>([
  'cluster_metadata_export',
  'namespace_scoped_export',
  'control_plane_manifest_export',
]);

// Patterns that must NEVER be retained from untrusted Kubernetes / container bundles
const K8S_SECRET_LEAK_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, // JWT / SA tokens
  /\bBearer\s+[A-Za-z0-9\-._~+/=]{12,}/gi,
  /\bBasic\s+(?!(?:authentication|credentials?|settings?|configuration|hardening|posture|disabled|enabled|digest)\b)[A-Za-z0-9+/=]{12,}/gi,
  /\b(?:https?|ssh|ftp|sftp|ldaps?):\/\/[^/\s:@]+:[^/\s@]+@/gi,
  /\bAKIA[0-9A-Z]{16}\b/g, // AWS access key IDs
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, // GitHub tokens
  /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g, // Slack tokens
  /\bAIza[0-9A-Za-z\-_]{35}\b/g, // GCP API keys
  /"auths"\s*:\s*\{[\s\S]{0,400}?"auth"\s*:\s*"[A-Za-z0-9+/=]{12,}"/gi, // .dockerconfigjson auth
  /"secret"\s*:\s*"[A-Za-z0-9+/=]{16,}"/gi, // EncryptionConfiguration inline base64 key
  /\bsecret\s*:\s*[A-Za-z0-9+/=]{24,}/gi, // YAML EncryptionConfiguration key material
  /\b(?:client-key-data|token|password)\s*[:=]\s*(?!\[REDACTED)[^\s"',;]{8,}/gi,
];

// Legitimate boolean/configuration metadata keys that must NOT be falsely redacted
const SAFE_K8S_METADATA_KEYS = new Set([
  'secretsAccessScope',
  'grantsSecretRead',
  'grantsClusterWideSecretRead',
  'secretsReadGrantCount',
  'encryptionProviderConfigured',
  'encryptionProviderType',
  'encryptionAtRestEffectivenessVerified',
  'encryptionConfigFlagPresent',
  'encryptionResources',
  'providerOrder',
  'primaryProvider',
  'identityFallbackPresent',
  'kmsVersion',
  'lastKeyRotationAt',
  'keyRotationAgeDays',
  'keyRotationPolicyDocumented',
  'secretsRewrittenAfterConfigChange',
  'etcdClientCertAuthEnabled',
  'etcdPeerClientCertAuthEnabled',
  'etcdAutoTlsDisabled',
  'etcdPeerAutoTlsDisabled',
  'cniEnforcementVerified',
  'automountServiceAccountToken',
  'defaultServiceAccountAutomountEnabled',
  'tokenRequestProjectionEnabled',
  'serviceAccountTokenMounted',
  'clientCaConfigured',
  'serviceAccountKeyFileConfigured',
  'tokenAuthFileEnabled',
  'basicAuthFileEnabled',
  'etcdCertAndKeyConfigured',
  'secretEnvRefCount',
]);

const K8S_FORBIDDEN_SECRET_KEY_PATTERN =
  /(^secret$|^secrets$|secret[_-]?data|secret[_-]?val|stringData|password|passwd|passphrase|pwd|private[_-]?key|client[_-]?key[_-]?data|dockerconfigjson|docker[_-]?auth|registry[_-]?pass|sa[_-]?token|service[_-]?account[_-]?token|bearer[_-]?token|id[_-]?token|access[_-]?token|refresh[_-]?token|api[_-]?key|cloud[_-]?cred|aws[_-]?secret|kubeconfig|encryption[_-]?key|key[_-]?material|base64[_-]?key|aes[_-]?key|kms[_-]?(?:cred|token|secret|key)|etcd[_-]?(?:data|value|dump|key)|^dek$|^kek$|raw[_-]?token|credential|cookie)/i;

export function scrubKubernetesSensitiveContent(text: string): {
  scrubbed: string;
  leaked: boolean;
} {
  let leaked = false;
  let result = text;
  for (const pattern of K8S_SECRET_LEAK_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(result)) {
      leaked = true;
      pattern.lastIndex = 0;
      result = result.replace(pattern, '[REDACTED_SENSITIVE_MATERIAL]');
    }
  }
  return { scrubbed: result, leaked };
}

export function scrubObjectForKubernetesSecrets(
  value: unknown,
  depth = 0
): { value: unknown; leaked: boolean } {
  if (depth > 16 || value === null || value === undefined) {
    return { value, leaked: false };
  }
  if (typeof value === 'string') {
    const res = scrubKubernetesSensitiveContent(value);
    return { value: res.scrubbed, leaked: res.leaked };
  }
  if (Array.isArray(value)) {
    let leaked = false;
    const out = value.map((item) => {
      const r = scrubObjectForKubernetesSecrets(item, depth + 1);
      if (r.leaked) leaked = true;
      return r.value;
    });
    return { value: out, leaked };
  }
  if (typeof value === 'object') {
    let leaked = false;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      if (!SAFE_K8S_METADATA_KEYS.has(k) && K8S_FORBIDDEN_SECRET_KEY_PATTERN.test(k)) {
        leaked = true;
        out[k] = '[REDACTED_SENSITIVE_MATERIAL]';
        continue;
      }
      const r = scrubObjectForKubernetesSecrets(v, depth + 1);
      if (r.leaked) leaked = true;
      out[k] = r.value;
    }
    return { value: out, leaked };
  }
  return { value, leaked: false };
}

function asNullableString(v: unknown, maxLen = 160): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asNullableNonNegInt(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return null;
  return Math.floor(v);
}

export function normalizeKubernetesDistribution(raw: unknown): KubernetesDistributionId {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (v === 'vanilla_kubeadm' || v === 'kubeadm' || v === 'vanilla' || v === 'self_managed') {
    return 'vanilla_kubeadm';
  }
  if (v === 'eks' || v === 'amazon_eks' || v === 'aws_eks') return 'eks';
  if (v === 'aks' || v === 'azure_aks') return 'aks';
  if (v === 'gke' || v === 'google_gke' || v === 'gcp_gke') return 'gke';
  if (v === 'openshift' || v === 'ocp' || v === 'redhat_openshift') return 'openshift';
  if (v === 'rke2' || v === 'rancher_rke2') return 'rke2';
  if (v === 'k3s' || v === 'rancher_k3s') return 'k3s';
  if (v === 'generic_kubernetes' || v === 'kubernetes' || v === 'k8s') {
    return 'generic_kubernetes';
  }
  return 'unknown';
}

export function evaluateKubernetesPlatformSupport(
  cluster: KubernetesClusterMetadata
): KubernetesPlatformSupportEvaluation {
  const entry = KNOWN_DISTRIBUTION_DISPLAY.get(cluster.distribution);
  if (!entry || !entry.supported) {
    return {
      supported: false,
      distributionDisplayName: cluster.distributionDisplayName || 'Unrecognized Container Orchestrator',
      note: `Container/Kubernetes distribution '${cluster.distribution}' is not in the supported Kubernetes distribution catalog; checks will evaluate only explicitly provided normalized fields without fabricating compliance.`,
    };
  }
  const managedNote = cluster.controlPlaneManaged
    ? 'Managed control plane (some kube-apiserver flags may be provider-managed and reported as not_applicable or insufficient_evidence unless provider metadata is supplied).'
    : 'Self-managed control plane.';
  return {
    supported: true,
    distributionDisplayName: entry.name,
    note: `Normalized offline Kubernetes configuration bundle for ${entry.name}${cluster.kubernetesVersion ? ` (${cluster.kubernetesVersion})` : ''}. ${managedNote} Offline bundles never verify live admission enforcement or runtime etcd encryption effectiveness.`,
  };
}

function extractHostFromEndpoint(endpoint: string | null): string | null {
  if (!endpoint) return null;
  const trimmed = endpoint.trim();
  if (!trimmed) return null;
  try {
    const withScheme = trimmed.includes('://') ? trimmed : `https://${trimmed}`;
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return trimmed.replace(/^https?:\/\//i, '').split(/[/:]/)[0]?.toLowerCase() || null;
  }
}

/**
 * Enforces explicit cluster identity binding so an operator cannot accidentally evaluate
 * cluster A's offline bundle under an authorization scoped exclusively to cluster B.
 */
export function checkKubernetesClusterScopeMatch(
  bundle: ValidatedKubernetesBundleEnvelope,
  targetHost: string
): { readonly matches: boolean; readonly reason?: string } {
  const normalizedTarget = targetHost.trim().toLowerCase();
  if (!normalizedTarget) {
    return { matches: false, reason: 'Target Kubernetes cluster scope is empty.' };
  }

  const candidates = new Set<string>();
  const addCandidate = (value: string | null | undefined) => {
    if (!value) return;
    const lower = value.trim().toLowerCase();
    if (!lower) return;
    candidates.add(lower);
    const shortName = lower.split('.')[0];
    if (shortName && shortName.length >= 2) candidates.add(shortName);
  };

  addCandidate(bundle.cluster.clusterName);
  addCandidate(bundle.cluster.clusterId);
  addCandidate(bundle.cluster.apiServerEndpoint);
  addCandidate(extractHostFromEndpoint(bundle.cluster.apiServerEndpoint));

  const targetHostExtracted = extractHostFromEndpoint(normalizedTarget);
  const targetShort = (targetHostExtracted ?? normalizedTarget).split('.')[0];

  if (
    candidates.has(normalizedTarget) ||
    (targetHostExtracted && candidates.has(targetHostExtracted)) ||
    (targetShort && candidates.has(targetShort))
  ) {
    return { matches: true };
  }

  return {
    matches: false,
    reason: `Offline bundle cluster '${bundle.cluster.clusterName}' (id: ${bundle.cluster.clusterId}${bundle.cluster.apiServerEndpoint ? `, endpoint: ${bundle.cluster.apiServerEndpoint}` : ''}) does not match authorized target scope '${targetHost}'.`,
  };
}

export type KubernetesBundleParseResult =
  | { readonly ok: true; readonly bundle: ValidatedKubernetesBundleEnvelope }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
      readonly errors: readonly string[];
    };

export function parseAndValidateKubernetesOfflineBundle(
  snapshot: OfflineSnapshotInput | undefined,
  options: { readonly now?: Date; readonly maxBundleAgeHours?: number } = {}
): KubernetesBundleParseResult {
  if (!snapshot || typeof snapshot.rawContent !== 'string' || !snapshot.rawContent.trim()) {
    return {
      ok: false,
      code: 'MISSING_OFFLINE_BUNDLE',
      message: 'A Containers & Kubernetes offline evidence bundle JSON payload is required.',
      errors: ['No offline snapshot payload was provided.'],
    };
  }

  let parsedSnapshot: ParsedOfflineSnapshot;
  try {
    parsedSnapshot = validateAndParseOfflineSnapshot(snapshot);
  } catch (err) {
    if (err instanceof OfflineSnapshotValidationError) {
      return {
        ok: false,
        code: err.code,
        message: err.message,
        errors: [err.message],
      };
    }
    return {
      ok: false,
      code: 'INVALID_OFFLINE_SNAPSHOT',
      message: 'Failed to validate Containers & Kubernetes offline snapshot payload.',
      errors: ['Malformed or unreadable offline snapshot payload.'],
    };
  }

  if (parsedSnapshot.format !== 'json') {
    return {
      ok: false,
      code: 'UNSUPPORTED_KUBERNETES_BUNDLE_FORMAT',
      message: `Containers & Kubernetes offline assessment requires JSON format (received '${parsedSnapshot.format}').`,
      errors: [
        `Provide a sanitized JSON bundle conforming to ${KUBERNETES_BUNDLE_SCHEMA_ID} v${KUBERNETES_BUNDLE_SCHEMA_VERSION}. Never submit raw executable scripts or unnormalized YAML manifests.`,
      ],
    };
  }

  const rawData = parsedSnapshot.structuredData;
  if (!rawData || typeof rawData !== 'object' || Array.isArray(rawData)) {
    return {
      ok: false,
      code: 'INVALID_KUBERNETES_BUNDLE_STRUCTURE',
      message: 'Containers & Kubernetes offline bundle root must be a JSON object.',
      errors: ['Bundle root is not a JSON object.'],
    };
  }

  const scrubbed = scrubObjectForKubernetesSecrets(rawData);
  const data = scrubbed.value as Record<string, unknown>;
  const errors: string[] = [];

  // Cross-domain / cross-platform bundle rejection
  const schemaId = typeof data.schemaId === 'string' ? data.schemaId.trim() : '';
  if (schemaId && schemaId !== KUBERNETES_BUNDLE_SCHEMA_ID) {
    return {
      ok: false,
      code: 'CROSS_PLATFORM_BUNDLE_REJECTED',
      message: `Bundle schemaId '${schemaId}' is not a Containers & Kubernetes bundle. Expected '${KUBERNETES_BUNDLE_SCHEMA_ID}'.`,
      errors: [
        `Unsupported bundle schemaId '${schemaId}'. Expected '${KUBERNETES_BUNDLE_SCHEMA_ID}'.`,
      ],
    };
  }

  const unknownTopKeys = Object.keys(data).filter((k) => !ALLOWED_TOP_LEVEL_KEYS.has(k));
  if (unknownTopKeys.length > 0) {
    errors.push(
      `Unexpected top-level property(ies) in Containers & Kubernetes bundle: ${unknownTopKeys.join(', ')}.`
    );
  }

  if (schemaId !== KUBERNETES_BUNDLE_SCHEMA_ID) {
    errors.push(
      `Unsupported bundle schemaId '${schemaId || '(missing)'}'. Expected '${KUBERNETES_BUNDLE_SCHEMA_ID}'.`
    );
  }

  const schemaVersion = typeof data.schemaVersion === 'string' ? data.schemaVersion.trim() : '';
  if (!SUPPORTED_KUBERNETES_BUNDLE_SCHEMA_VERSIONS.has(schemaVersion)) {
    errors.push(
      `Unsupported Containers & Kubernetes bundle schemaVersion '${schemaVersion || '(missing)'}'. Supported version(s): ${Array.from(SUPPORTED_KUBERNETES_BUNDLE_SCHEMA_VERSIONS).join(', ')}.`
    );
  }

  const rawCollector = data.collector as Record<string, unknown> | undefined;
  if (!rawCollector || typeof rawCollector !== 'object' || Array.isArray(rawCollector)) {
    errors.push('collector metadata object is required.');
  } else {
    if (typeof rawCollector.name !== 'string' || !rawCollector.name.trim()) {
      errors.push('collector.name must be a non-empty string.');
    }
    if (typeof rawCollector.version !== 'string' || !rawCollector.version.trim()) {
      errors.push('collector.version must be a non-empty string.');
    }
    if (rawCollector.readOnly !== true) {
      errors.push('collector.readOnly must explicitly be true.');
    }
  }

  const collectedAtRaw = typeof data.collectedAt === 'string' ? data.collectedAt.trim() : '';
  const collectedDate = collectedAtRaw ? new Date(collectedAtRaw) : new Date(NaN);
  const now = options.now ?? new Date();
  if (!collectedAtRaw || Number.isNaN(collectedDate.getTime())) {
    errors.push('collectedAt must be a valid ISO-8601 timestamp.');
  } else if (collectedDate.getTime() - now.getTime() > 5 * 60 * 1000) {
    errors.push('collectedAt timestamp cannot be in the future.');
  }

  const rawScope = data.scope as Record<string, unknown> | undefined;
  if (!rawScope || typeof rawScope !== 'object' || Array.isArray(rawScope)) {
    errors.push('scope metadata object is required to declare cluster or namespace collection boundaries.');
  } else {
    const badScopeKeys = Object.keys(rawScope).filter((k) => !ALLOWED_SCOPE_KEYS.has(k));
    if (badScopeKeys.length > 0) {
      errors.push(`Unexpected scope property(ies): ${badScopeKeys.join(', ')}.`);
    }
    const cov = typeof rawScope.coverageLevel === 'string' ? rawScope.coverageLevel.trim() : '';
    if (!VALID_COVERAGE_LEVELS.has(cov as KubernetesCoverageLevel)) {
      errors.push(
        `scope.coverageLevel must be one of: ${Array.from(VALID_COVERAGE_LEVELS).join(', ')}.`
      );
    }
  }

  const rawCluster = data.cluster as Record<string, unknown> | undefined;
  if (!rawCluster || typeof rawCluster !== 'object' || Array.isArray(rawCluster)) {
    errors.push('cluster metadata object is required.');
  } else {
    const badClusterKeys = Object.keys(rawCluster).filter((k) => !ALLOWED_CLUSTER_KEYS.has(k));
    if (badClusterKeys.length > 0) {
      errors.push(`Unexpected cluster property(ies): ${badClusterKeys.join(', ')}.`);
    }
    if (typeof rawCluster.clusterName !== 'string' || !rawCluster.clusterName.trim()) {
      errors.push('cluster.clusterName must be a non-empty string.');
    }
    if (typeof rawCluster.distribution !== 'string' || !rawCluster.distribution.trim()) {
      errors.push('cluster.distribution must be a non-empty string.');
    }
  }

  const rawModules = data.modules as Record<string, unknown> | undefined;
  if (!rawModules || typeof rawModules !== 'object' || Array.isArray(rawModules)) {
    errors.push('modules object containing Containers & Kubernetes evidence sections is required.');
  } else {
    const unknownSections = Object.keys(rawModules).filter(
      (k) => !ALLOWED_MODULE_SECTION_KEYS.has(k)
    );
    if (unknownSections.length > 0) {
      errors.push(
        `Unexpected Containers & Kubernetes module section(s): ${unknownSections.join(', ')}.`
      );
    }
  }

  if (errors.length > 0) {
    return {
      ok: false,
      code: 'INVALID_KUBERNETES_BUNDLE_SCHEMA',
      message: `Containers & Kubernetes offline evidence bundle failed schema validation (${errors.length} issue(s)).`,
      errors,
    };
  }

  const scopeRec = rawScope as Record<string, unknown>;
  const clusterRec = rawCluster as Record<string, unknown>;
  const rawLimits =
    scopeRec.limitsApplied && typeof scopeRec.limitsApplied === 'object'
      ? (scopeRec.limitsApplied as Record<string, unknown>)
      : {};

  const distribution = normalizeKubernetesDistribution(clusterRec.distribution);
  const distEntry = KNOWN_DISTRIBUTION_DISPLAY.get(distribution);
  const clusterName = String(clusterRec.clusterName).trim().slice(0, 128);

  const cluster: KubernetesClusterMetadata = {
    clusterId: asNullableString(clusterRec.clusterId, 96) ?? `k8s-${clusterName.toLowerCase()}`,
    clusterName,
    apiServerEndpoint: asNullableString(clusterRec.apiServerEndpoint, 200),
    distribution,
    distributionDisplayName: distEntry?.name ?? 'Unrecognized Container Orchestrator',
    kubernetesVersion: asNullableString(clusterRec.kubernetesVersion, 48),
    controlPlaneManaged:
      typeof clusterRec.controlPlaneManaged === 'boolean'
        ? clusterRec.controlPlaneManaged
        : distEntry
          ? distEntry.managedDefault
          : null,
    environment: asNullableString(clusterRec.environment, 48),
    region: asNullableString(clusterRec.region, 64),
    nodeCount: asNullableNonNegInt(clusterRec.nodeCount),
  };

  const coverageLevel = String(scopeRec.coverageLevel).trim() as KubernetesCoverageLevel;
  const scope: KubernetesBundleScopeMetadata = {
    coverageLevel,
    collectionMethod:
      asNullableString(scopeRec.collectionMethod, 96) ?? 'offline_kubectl_readonly_export',
    collectionSource: asNullableString(scopeRec.collectionSource, 128) ?? 'offline_bundle',
    includedNamespaces: Array.isArray(scopeRec.includedNamespaces)
      ? scopeRec.includedNamespaces
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, MAX_K8S_NAMESPACES)
          .map((s) => s.trim().slice(0, 64))
      : [],
    excludedSystemNamespaces: Array.isArray(scopeRec.excludedSystemNamespaces)
      ? scopeRec.excludedSystemNamespaces
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 32)
          .map((s) => s.trim().slice(0, 64))
      : [],
    runtimeEnforcementVerified: scopeRec.runtimeEnforcementVerified === true,
    unsupportedAreas: Array.isArray(scopeRec.unsupportedAreas)
      ? scopeRec.unsupportedAreas
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 40)
          .map((s) => s.trim().slice(0, 96))
      : [],
    limitsApplied: {
      maxNamespaces: asNullableNonNegInt(rawLimits.maxNamespaces) ?? MAX_K8S_NAMESPACES,
      maxWorkloads: asNullableNonNegInt(rawLimits.maxWorkloads) ?? MAX_K8S_WORKLOADS,
      maxRbacObjects: asNullableNonNegInt(rawLimits.maxRbacObjects) ?? MAX_K8S_RBAC_ROLES,
      maxOutputBytes: asNullableNonNegInt(rawLimits.maxOutputBytes) ?? 491520,
      maxRuntimeSeconds: asNullableNonNegInt(rawLimits.maxRuntimeSeconds) ?? 60,
    },
    truncatedSections: Array.isArray(scopeRec.truncatedSections)
      ? scopeRec.truncatedSections
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 30)
          .map((s) => s.trim().slice(0, 64))
      : [],
  };

  const platformSupport = evaluateKubernetesPlatformSupport(cluster);
  const ageHours = Math.max(0, (now.getTime() - collectedDate.getTime()) / (1000 * 60 * 60));
  const maxAge = options.maxBundleAgeHours ?? DEFAULT_MAX_K8S_BUNDLE_AGE_HOURS;
  const stale = ageHours > maxAge;

  const bundleCollectionErrors: KubernetesBundleCollectionErrorRecord[] = Array.isArray(
    data.collectionErrors
  )
    ? data.collectionErrors
        .slice(0, MAX_K8S_COLLECTION_ERRORS)
        .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
        .map((e) => ({
          section: String(e.section ?? 'general').trim().slice(0, 64),
          item: String(e.item ?? 'unknown').trim().slice(0, 128),
          code: String(e.code ?? 'COLLECTION_ERROR').trim().slice(0, 64),
          message: String(e.message ?? 'Collection error recorded by offline collector.')
            .trim()
            .slice(0, 300),
        }))
    : [];

  const platformMetadata: DetectedPlatformMetadata = {
    distribution: `${cluster.distributionDisplayName}${cluster.kubernetesVersion ? ` ${cluster.kubernetesVersion}` : ''}`,
    distributionId: cluster.distribution,
    distributionVersion: cluster.kubernetesVersion ?? 'Unknown',
    kernelVersion: cluster.controlPlaneManaged ? 'Managed Control Plane' : 'Self-Managed Control Plane',
    architecture: 'kubernetes_cluster',
    hostIdentifier: cluster.clusterName,
    supportedDistribution: platformSupport.supported,
    supportNote: platformSupport.note,
  };

  return {
    ok: true,
    bundle: {
      parsedSnapshot,
      schemaId,
      schemaVersion,
      collectorName: String((rawCollector as Record<string, unknown>).name).trim(),
      collectorVersion: String((rawCollector as Record<string, unknown>).version).trim(),
      collectedAt: collectedDate.toISOString(),
      stale,
      ageHours: Math.round(ageHours * 10) / 10,
      scope,
      cluster,
      platformSupport,
      platformMetadata,
      bundleCollectionErrors,
      modules: rawModules as Record<string, unknown>,
      secretLeakDetected: scrubbed.leaked,
    },
  };
}

export function summarizeKubernetesOfflineBundleValidation(
  snapshot: OfflineSnapshotInput | undefined
): KubernetesBundleValidationSummary {
  const res = parseAndValidateKubernetesOfflineBundle(snapshot);
  if (!res.ok) {
    return {
      valid: false,
      code: res.code,
      message: res.message,
      errors: res.errors,
    };
  }
  const b = res.bundle;
  const availableSections = Object.keys(b.modules).filter(
    (k) => b.modules[k] && typeof b.modules[k] === 'object'
  );
  return {
    valid: true,
    code: 'KUBERNETES_BUNDLE_VALIDATED',
    message: `Validated ${b.schemaId}@${b.schemaVersion} (${b.cluster.distributionDisplayName} · ${b.cluster.clusterName}, ${availableSections.length} section(s)).`,
    errors: [],
    schemaId: b.schemaId,
    schemaVersion: b.schemaVersion,
    sanitizedFilename: b.parsedSnapshot.sanitizedFilename,
    byteLength: b.parsedSnapshot.byteLength,
    sha256: b.parsedSnapshot.sha256,
    collectedAt: b.collectedAt,
    stale: b.stale,
    platformMetadata: b.platformMetadata,
    scope: b.scope,
    cluster: {
      clusterId: b.cluster.clusterId,
      clusterName: b.cluster.clusterName,
      apiServerEndpoint: b.cluster.apiServerEndpoint,
      distribution: b.cluster.distribution,
      distributionDisplayName: b.cluster.distributionDisplayName,
      kubernetesVersion: b.cluster.kubernetesVersion,
      controlPlaneManaged: b.cluster.controlPlaneManaged,
      nodeCount: b.cluster.nodeCount,
    },
    availableSections,
    collectionErrorCount: b.bundleCollectionErrors.length,
    secretLeakRedacted: b.secretLeakDetected,
  };
}

export function buildKubernetesSectionEvidence(params: {
  readonly context: AssessmentModuleExecutionContext;
  readonly bundle: ValidatedKubernetesBundleEnvelope;
  readonly evidenceType: string;
  readonly sectionName: string;
  readonly sectionData: Record<string, unknown>;
}): {
  readonly evidence: InfrastructureEvidence;
  readonly collectionErrors: AssessmentCollectionError[];
} {
  const knownSecrets = params.context.credentialSecret?.secretValue
    ? [params.context.credentialSecret.secretValue]
    : [];

  const relevantErrors: AssessmentCollectionError[] = params.bundle.bundleCollectionErrors
    .filter(
      (e) =>
        e.section === params.sectionName ||
        e.section === 'cluster' ||
        e.section === 'general'
    )
    .map((e) => ({
      code: e.code,
      stage: 'evidence_collection',
      message: `[${e.item}] ${e.message}`,
      evidenceId: params.evidenceType,
      recoverable: true,
      timestamp: params.bundle.collectedAt,
    }));

  if (params.bundle.secretLeakDetected) {
    relevantErrors.push({
      code: 'SENSITIVE_MATERIAL_REDACTED',
      stage: 'evidence_validation',
      message:
        'Potential secret or prohibited Kubernetes credential material (Secret payload, ServiceAccount JWT, kubeconfig key, private key, registry password, or cloud credential) was detected in the imported bundle and automatically redacted before evaluation.',
      evidenceId: params.evidenceType,
      recoverable: true,
      timestamp: new Date().toISOString(),
    });
  }

  const evidence = createInfrastructureEvidence({
    assetId: params.context.asset.id,
    adapterId: params.context.profile.adapterId || 'offline_evidence_bundle',
    collectionMethod: 'offline_snapshot',
    sourceType: 'offline_snapshot',
    evidenceType: params.evidenceType,
    collectedAt: params.bundle.collectedAt,
    content: {
      schemaId: params.bundle.schemaId,
      schemaVersion: params.bundle.schemaVersion,
      collectorName: params.bundle.collectorName,
      collectorVersion: params.bundle.collectorVersion,
      stale: params.bundle.stale,
      ageHours: params.bundle.ageHours,
      scope: params.bundle.scope,
      cluster: params.bundle.cluster,
      platformSupport: params.bundle.platformSupport,
      platformMetadata: params.bundle.platformMetadata,
      section: params.sectionData,
      bundleErrors: params.bundle.bundleCollectionErrors.filter(
        (e) =>
          e.section === params.sectionName ||
          e.section === 'cluster' ||
          e.section === 'general'
      ),
    },
    sourceMetadata: {
      filename: params.bundle.parsedSnapshot.sanitizedFilename,
      rawSha256: params.bundle.parsedSnapshot.sha256,
      rawByteLength: params.bundle.parsedSnapshot.byteLength,
      sourceLabel: params.bundle.parsedSnapshot.sourceLabel,
    },
    knownSecretsToScrub: knownSecrets,
  });

  return { evidence, collectionErrors: relevantErrors };
}
