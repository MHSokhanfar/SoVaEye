import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_K8S_RBAC_BINDINGS,
  MAX_K8S_RBAC_ROLES,
  MAX_K8S_SERVICE_ACCOUNTS,
  buildKubernetesSectionEvidence,
  checkKubernetesClusterScopeMatch,
  parseAndValidateKubernetesOfflineBundle,
  type KubernetesBundleScopeMetadata,
  type KubernetesClusterMetadata,
} from './bundleSchema.ts';

export const K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID = 'k8s_rbac_least_privilege';
export const K8S_RBAC_OBJECTS_EVIDENCE_ID = 'k8s_rbac_objects';

export interface NormalizedRbacRuleSummary {
  readonly apiGroups: readonly string[];
  readonly resources: readonly string[];
  readonly verbs: readonly string[];
}

export interface NormalizedRbacRoleRecord {
  readonly kind: 'ClusterRole' | 'Role';
  readonly name: string;
  readonly namespace: string | null;
  readonly isSystemRole: boolean;
  readonly hasWildcardVerb: boolean;
  readonly hasWildcardResource: boolean;
  readonly grantsSecretRead: boolean;
  readonly grantsClusterWideSecretRead: boolean;
  readonly grantsPodsExecOrAttach: boolean;
  readonly grantsImpersonateOrEscalate: boolean;
  readonly rules: readonly NormalizedRbacRuleSummary[];
}

export interface NormalizedRbacBindingSubject {
  readonly kind: 'User' | 'Group' | 'ServiceAccount' | 'Unknown';
  readonly name: string;
  readonly namespace: string | null;
  readonly isSystemSubject: boolean;
}

export interface NormalizedRbacBindingRecord {
  readonly kind: 'ClusterRoleBinding' | 'RoleBinding';
  readonly name: string;
  readonly namespace: string | null;
  readonly roleKind: 'ClusterRole' | 'Role';
  readonly roleName: string;
  readonly isSystemBinding: boolean;
  readonly subjects: readonly NormalizedRbacBindingSubject[];
}

export interface NormalizedServiceAccountRecord {
  readonly name: string;
  readonly namespace: string;
  readonly isDefaultServiceAccount: boolean;
  readonly automountServiceAccountToken: boolean | null; // null = unset (defaults to true in Kubernetes!)
  readonly boundToElevatedRole: boolean;
}

export interface NormalizedRbacEvidence {
  readonly status: string;
  readonly inventoryComplete: boolean | null;
  readonly clusterRoles: readonly NormalizedRbacRoleRecord[] | null;
  readonly roles: readonly NormalizedRbacRoleRecord[] | null;
  readonly clusterRoleBindings: readonly NormalizedRbacBindingRecord[] | null;
  readonly roleBindings: readonly NormalizedRbacBindingRecord[] | null;
  readonly serviceAccounts: readonly NormalizedServiceAccountRecord[] | null;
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

function asStrList(v: unknown, maxItems = 40, maxLen = 64): string[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, maxItems)
    .map((item) => item.trim().slice(0, maxLen));
}

function isSystemNamespace(ns: string | null): boolean {
  if (!ns) return false;
  const n = ns.toLowerCase();
  return (
    n === 'kube-system' ||
    n === 'kube-public' ||
    n === 'kube-node-lease' ||
    n.startsWith('openshift-')
  );
}

function isSystemName(name: string): boolean {
  const n = name.toLowerCase();
  return (
    n.startsWith('system:') ||
    n.startsWith('kubeadm:') ||
    n.startsWith('eks:') ||
    n.startsWith('gke:') ||
    n.startsWith('aks:')
  );
}

function normalizeRoleList(
  rawList: unknown,
  defaultKind: 'ClusterRole' | 'Role'
): NormalizedRbacRoleRecord[] | null {
  if (!Array.isArray(rawList)) return null;
  return rawList
    .slice(0, MAX_K8S_RBAC_ROLES)
    .filter((item): item is Record<string, unknown> =>
      Boolean(item && typeof item === 'object' && !Array.isArray(item))
    )
    .map((item, idx) => {
      const kind: 'ClusterRole' | 'Role' =
        item.kind === 'ClusterRole' || item.kind === 'Role' ? item.kind : defaultKind;
      const name = asNullableStr(item.name, 128) ?? `unnamed-${kind.toLowerCase()}-${idx + 1}`;
      const namespace = kind === 'Role' ? asNullableStr(item.namespace, 64) : null;
      const isSystemRole =
        typeof item.isSystemRole === 'boolean'
          ? item.isSystemRole
          : isSystemName(name) || isSystemNamespace(namespace);

      const rules: NormalizedRbacRuleSummary[] = Array.isArray(item.rules)
        ? item.rules
            .slice(0, 40)
            .filter((r): r is Record<string, unknown> =>
              Boolean(r && typeof r === 'object' && !Array.isArray(r))
            )
            .map((r) => ({
              apiGroups: asStrList(r.apiGroups, 20, 64),
              resources: asStrList(r.resources, 30, 64),
              verbs: asStrList(r.verbs, 20, 32),
            }))
        : [];

      const computedWildcardVerb = rules.some((r) => r.verbs.includes('*'));
      const computedWildcardRes = rules.some((r) => r.resources.includes('*'));
      const computedSecretRead = rules.some(
        (r) =>
          (r.resources.includes('secrets') || r.resources.includes('*')) &&
          r.verbs.some((v) => v === 'get' || v === 'list' || v === 'watch' || v === '*')
      );
      const computedPodsExec = rules.some(
        (r) =>
          (r.resources.includes('pods/exec') ||
            r.resources.includes('pods/attach') ||
            r.resources.includes('*')) &&
          r.verbs.some((v) => v === 'create' || v === 'get' || v === '*')
      );
      const computedEscalate = rules.some((r) =>
        r.verbs.some((v) => v === 'impersonate' || v === 'escalate' || v === 'bind')
      );

      const grantsSecretRead =
        typeof item.grantsSecretRead === 'boolean' ? item.grantsSecretRead : computedSecretRead;

      return {
        kind,
        name,
        namespace,
        isSystemRole,
        hasWildcardVerb:
          typeof item.hasWildcardVerb === 'boolean' ? item.hasWildcardVerb : computedWildcardVerb,
        hasWildcardResource:
          typeof item.hasWildcardResource === 'boolean'
            ? item.hasWildcardResource
            : computedWildcardRes,
        grantsSecretRead,
        grantsClusterWideSecretRead:
          typeof item.grantsClusterWideSecretRead === 'boolean'
            ? item.grantsClusterWideSecretRead
            : kind === 'ClusterRole' && grantsSecretRead,
        grantsPodsExecOrAttach:
          typeof item.grantsPodsExecOrAttach === 'boolean'
            ? item.grantsPodsExecOrAttach
            : computedPodsExec,
        grantsImpersonateOrEscalate:
          typeof item.grantsImpersonateOrEscalate === 'boolean'
            ? item.grantsImpersonateOrEscalate
            : computedEscalate,
        rules,
      };
    });
}

function normalizeBindingList(
  rawList: unknown,
  defaultKind: 'ClusterRoleBinding' | 'RoleBinding'
): NormalizedRbacBindingRecord[] | null {
  if (!Array.isArray(rawList)) return null;
  return rawList
    .slice(0, MAX_K8S_RBAC_BINDINGS)
    .filter((item): item is Record<string, unknown> =>
      Boolean(item && typeof item === 'object' && !Array.isArray(item))
    )
    .map((item, idx) => {
      const kind: 'ClusterRoleBinding' | 'RoleBinding' =
        item.kind === 'ClusterRoleBinding' || item.kind === 'RoleBinding'
          ? item.kind
          : defaultKind;
      const name = asNullableStr(item.name, 128) ?? `unnamed-binding-${idx + 1}`;
      const namespace = kind === 'RoleBinding' ? asNullableStr(item.namespace, 64) : null;
      const roleKind: 'ClusterRole' | 'Role' =
        item.roleKind === 'Role' ? 'Role' : 'ClusterRole';
      const roleName = asNullableStr(item.roleName, 128) ?? 'unknown-role';
      const isSystemBinding =
        typeof item.isSystemBinding === 'boolean'
          ? item.isSystemBinding
          : isSystemName(name) || isSystemNamespace(namespace);

      const subjects: NormalizedRbacBindingSubject[] = Array.isArray(item.subjects)
        ? item.subjects
            .slice(0, 40)
            .filter((s): s is Record<string, unknown> =>
              Boolean(s && typeof s === 'object' && !Array.isArray(s))
            )
            .map((s) => {
              const sKindRaw = asNullableStr(s.kind, 32);
              const sKind: NormalizedRbacBindingSubject['kind'] =
                sKindRaw === 'User' || sKindRaw === 'Group' || sKindRaw === 'ServiceAccount'
                  ? sKindRaw
                  : 'Unknown';
              const sName = asNullableStr(s.name, 128) ?? 'unknown-subject';
              const sNs = asNullableStr(s.namespace, 64);
              const isSys =
                typeof s.isSystemSubject === 'boolean'
                  ? s.isSystemSubject
                  : isSystemName(sName) ||
                    sName === 'system:masters' ||
                    (sKind === 'ServiceAccount' && isSystemNamespace(sNs));
              return {
                kind: sKind,
                name: sName,
                namespace: sNs,
                isSystemSubject: isSys,
              };
            })
        : [];

      return {
        kind,
        name,
        namespace,
        roleKind,
        roleName,
        isSystemBinding,
        subjects,
      };
    });
}

function normalizeServiceAccounts(rawList: unknown): NormalizedServiceAccountRecord[] | null {
  if (!Array.isArray(rawList)) return null;
  return rawList
    .slice(0, MAX_K8S_SERVICE_ACCOUNTS)
    .filter((item): item is Record<string, unknown> =>
      Boolean(item && typeof item === 'object' && !Array.isArray(item))
    )
    .map((item, idx) => {
      const name = asNullableStr(item.name, 128) ?? `sa-${idx + 1}`;
      const namespace = asNullableStr(item.namespace, 64) ?? 'default';
      return {
        name,
        namespace,
        isDefaultServiceAccount:
          typeof item.isDefaultServiceAccount === 'boolean'
            ? item.isDefaultServiceAccount
            : name === 'default',
        automountServiceAccountToken: asNullableBool(item.automountServiceAccountToken),
        boundToElevatedRole: item.boundToElevatedRole === true,
      };
    });
}

export function normalizeRbacSection(raw: Record<string, unknown>): NormalizedRbacEvidence {
  const rawClusterRoles = Array.isArray(raw.clusterRoles) ? raw.clusterRoles : null;
  const rawRoles = Array.isArray(raw.roles) ? raw.roles : null;
  const rawClusterBindings = Array.isArray(raw.clusterRoleBindings)
    ? raw.clusterRoleBindings
    : null;
  const rawRoleBindings = Array.isArray(raw.roleBindings) ? raw.roleBindings : null;
  const rawSAs = Array.isArray(raw.serviceAccounts) ? raw.serviceAccounts : null;

  const entriesTruncated =
    raw.entriesTruncated === true ||
    (rawClusterRoles !== null && rawClusterRoles.length > MAX_K8S_RBAC_ROLES) ||
    (rawRoles !== null && rawRoles.length > MAX_K8S_RBAC_ROLES) ||
    (rawClusterBindings !== null && rawClusterBindings.length > MAX_K8S_RBAC_BINDINGS) ||
    (rawRoleBindings !== null && rawRoleBindings.length > MAX_K8S_RBAC_BINDINGS) ||
    (rawSAs !== null && rawSAs.length > MAX_K8S_SERVICE_ACCOUNTS);

  return {
    status: asNullableStr(raw.status, 32) ?? 'ok',
    inventoryComplete: asNullableBool(raw.inventoryComplete),
    clusterRoles: normalizeRoleList(rawClusterRoles, 'ClusterRole'),
    roles: normalizeRoleList(rawRoles, 'Role'),
    clusterRoleBindings: normalizeBindingList(rawClusterBindings, 'ClusterRoleBinding'),
    roleBindings: normalizeBindingList(rawRoleBindings, 'RoleBinding'),
    serviceAccounts: normalizeServiceAccounts(rawSAs),
    entriesTruncated,
  };
}

export const k8sRbacLeastPrivilegeModule: ExecutableAssessmentModule = {
  id: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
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
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: K8S_RBAC_OBJECTS_EVIDENCE_ID,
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
            evidenceId: K8S_RBAC_OBJECTS_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = bundle.modules.rbac;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_RBAC_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Kubernetes bundle does not contain modules.rbac evidence. Missing RBAC inventory cannot be evaluated as PASS.',
            evidenceId: K8S_RBAC_OBJECTS_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const normalized = normalizeRbacSection(rawSection as Record<string, unknown>);
    const { evidence, collectionErrors } = buildKubernetesSectionEvidence({
      context,
      bundle,
      evidenceType: K8S_RBAC_OBJECTS_EVIDENCE_ID,
      sectionName: 'rbac',
      sectionData: normalized as unknown as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [K8S_RBAC_OBJECTS_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [K8S_RBAC_OBJECTS_EVIDENCE_ID],
        errors: batch.errors,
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
    const content = ev.content as Record<string, unknown>;
    const cluster = content.cluster as KubernetesClusterMetadata;
    const scope = content.scope as KubernetesBundleScopeMetadata;
    const data = content.section as unknown as NormalizedRbacEvidence;

    const maxClusterAdminRaw = Number(context.moduleSettings?.maxNonSystemClusterAdminBindings ?? 1);
    const maxNonSystemClusterAdminBindings =
      Number.isFinite(maxClusterAdminRaw) && maxClusterAdminRaw >= 0
        ? Math.min(20, Math.floor(maxClusterAdminRaw))
        : 1;

    const sourceLabel = `offline_bundle:${String(content.schemaId)}@${String(content.schemaVersion)}`;
    const clusterLabel = `${cluster.clusterName} (${cluster.distributionDisplayName})`;
    const isTruncated = data.entriesTruncated || scope.truncatedSections.includes('rbac');
    const honestyNote =
      'Evaluated strictly from sanitized offline RBAC metadata (Roles, ClusterRoles, Bindings, and ServiceAccount flags); Kubernetes Secret values and ServiceAccount tokens are never collected.';
    const truncationNote = isTruncated
      ? ' RBAC inventory was truncated at collection limits; absence of findings in uncollected records cannot be guaranteed.'
      : '';

    const findings: AssessmentControlFindingDraft[] = [];

    const allRoles = [...(data.clusterRoles ?? []), ...(data.roles ?? [])];
    const allBindings = [...(data.clusterRoleBindings ?? []), ...(data.roleBindings ?? [])];
    const customRoles = allRoles.filter((r) => !r.isSystemRole);

    // ------------------------------------------------------------------
    // K8S-RBAC-001: Excessive Non-System cluster-admin Bindings
    // ------------------------------------------------------------------
    if (data.clusterRoleBindings === null) {
      findings.push({
        moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
        controlId: 'K8S-RBAC-001',
        title: 'ClusterRoleBinding Inventory Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Offline RBAC export for ${clusterLabel} did not include clusterRoleBindings. Excessive cluster-admin grants cannot be excluded. ${honestyNote}`,
        riskAndImpact: 'Unmonitored cluster-admin bindings provide full unrestricted control over every namespace and Secret.',
        remediationGuidance: 'Include sanitized ClusterRoleBinding metadata in the offline RBAC export.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.1'],
      });
    } else {
      const nonSystemClusterAdminBindings = data.clusterRoleBindings.filter(
        (b) =>
          b.roleName === 'cluster-admin' &&
          !b.isSystemBinding &&
          b.subjects.some((s) => !s.isSystemSubject)
      );
      const anonymousOrUnauthBindings = allBindings.filter((b) =>
        b.subjects.some(
          (s) =>
            s.name === 'system:anonymous' ||
            s.name === 'system:unauthenticated'
        ) && !b.isSystemBinding
      );

      if (anonymousOrUnauthBindings.length > 0 || nonSystemClusterAdminBindings.length > maxNonSystemClusterAdminBindings) {
        const names = nonSystemClusterAdminBindings.map((b) => b.name).slice(0, 6);
        const anonNames = anonymousOrUnauthBindings.map((b) => b.name).slice(0, 4);
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-001',
          title: 'Excessive Non-System cluster-admin or Anonymous RBAC Bindings Detected',
          severity: 'Critical',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `RBAC audit on ${clusterLabel} found ${nonSystemClusterAdminBindings.length} non-system cluster-admin ClusterRoleBinding(s) (policy threshold: ${maxNonSystemClusterAdminBindings})${names.length ? ` [${names.join(', ')}]` : ''}${anonNames.length ? ` and ${anonNames.length} non-system binding(s) referencing system:anonymous/system:unauthenticated [${anonNames.join(', ')}]` : ''}.${truncationNote} ${honestyNote}`,
          riskAndImpact:
            'Compromise of any subject bound to cluster-admin grants immediate full cluster takeover, including reading all Secrets and deploying privileged pods.',
          remediationGuidance:
            'Replace broad cluster-admin bindings with namespace-scoped RoleBindings or least-privilege ClusterRoles, and remove any non-system bindings to system:anonymous or system:unauthenticated.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.1'],
        });
      } else if (isTruncated || data.inventoryComplete === false) {
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-001',
          title: 'cluster-admin Audit Incomplete Due to Partial/Truncated RBAC Inventory',
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `No excessive cluster-admin bindings appeared in collected records on ${clusterLabel} (${nonSystemClusterAdminBindings.length} observed), but RBAC inventory was marked partial or truncated.${truncationNote} ${honestyNote}`,
          riskAndImpact: 'Uncollected ClusterRoleBindings could still contain broad cluster-admin grants.',
          remediationGuidance: 'Collect complete ClusterRoleBinding metadata (narrowing non-essential fields) to verify cluster-wide least privilege.',
          confidence: 'Medium',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.1'],
        });
      } else {
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-001',
          title: `cluster-admin Assignments Within Policy Threshold (${nonSystemClusterAdminBindings.length}/${maxNonSystemClusterAdminBindings})`,
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Collected ClusterRoleBindings on ${clusterLabel} show ${nonSystemClusterAdminBindings.length} non-system cluster-admin binding(s) (threshold ${maxNonSystemClusterAdminBindings}) and zero non-system anonymous bindings. ${honestyNote}`,
          riskAndImpact: 'Administrative cluster-admin exposure is constrained within configured policy bounds.',
          remediationGuidance: 'Continue reviewing break-glass cluster-admin memberships quarterly.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.1'],
        });
      }
    }

    // ------------------------------------------------------------------
    // K8S-RBAC-002: Wildcard (*/*) Verbs and Resources in Custom Roles
    // ------------------------------------------------------------------
    if (data.clusterRoles === null && data.roles === null) {
      findings.push({
        moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
        controlId: 'K8S-RBAC-002',
        title: 'Role & ClusterRole Inventory Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Offline bundle for ${clusterLabel} omitted both clusterRoles and roles inventories. Wildcard (*/*) RBAC rules cannot be verified. ${honestyNote}`,
        riskAndImpact: 'Wildcard permissions automatically inherit future API groups and sensitive resources.',
        remediationGuidance: 'Export sanitized ClusterRole and Role rule summaries in modules.rbac.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.3'],
      });
    } else {
      const wildcardRoles = customRoles.filter(
        (r) => (r.hasWildcardVerb || r.hasWildcardResource) && r.name !== 'cluster-admin'
      );
      if (wildcardRoles.length > 0) {
        const samples = wildcardRoles
          .slice(0, 6)
          .map((r) => `${r.kind}/${r.namespace ? `${r.namespace}/` : ''}${r.name}`);
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-002',
          title: `Wildcard Verbs or Resources Detected in ${wildcardRoles.length} Custom RBAC Role(s)`,
          severity: wildcardRoles.some((r) => r.kind === 'ClusterRole') ? 'High' : 'Medium',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Found ${wildcardRoles.length} non-system RBAC role(s) on ${clusterLabel} using wildcard '*' verbs or resources: ${samples.join(', ')}.${truncationNote} ${honestyNote}`,
          riskAndImpact:
            'Wildcard RBAC rules violate least privilege and implicitly grant access to Secrets, pods/exec, and newly registered CRDs.',
          remediationGuidance:
            'Replace wildcard verbs and resources with explicit allowlisted API groups, resource names, and minimal verbs (get, list, watch).',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.3'],
        });
      } else if (isTruncated || data.inventoryComplete === false) {
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-002',
          title: 'Wildcard Role Check Incomplete Due to Partial/Truncated Inventory',
          severity: 'Low',
          resultStatus: 'warning',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Zero custom wildcard roles appeared in the collected slice on ${clusterLabel}, but RBAC collection was truncated or partial.${truncationNote} ${honestyNote}`,
          riskAndImpact: 'Uncollected Roles/ClusterRoles may contain wildcard verbs or resources.',
          remediationGuidance: 'Re-collect complete non-system RBAC role metadata within bounded namespace scopes.',
          confidence: 'Medium',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.3'],
        });
      } else {
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-002',
          title: 'No Wildcard Verbs or Resources in Audited Custom RBAC Roles',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Audited ${customRoles.length} custom Role/ClusterRole definition(s) on ${clusterLabel} with zero wildcard '*' verbs or resources. ${honestyNote}`,
          riskAndImpact: 'Custom RBAC policies explicitly enumerate permitted resources and verbs.',
          remediationGuidance: 'Maintain explicit verb/resource allowlists in CI/CD admission checks for RBAC manifests.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.3'],
        });
      }
    }

    // ------------------------------------------------------------------
    // K8S-RBAC-003: Broad Cluster-Wide Secrets Read/List/Watch Access
    // ------------------------------------------------------------------
    if (data.clusterRoles === null) {
      findings.push({
        moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
        controlId: 'K8S-RBAC-003',
        title: 'ClusterRole Secret Access Metadata Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `ClusterRole inventory was not provided for ${clusterLabel}; broad Secret read/list/watch privileges cannot be evaluated. ${honestyNote}`,
        riskAndImpact: 'Cluster-wide Secret access enables credential harvesting across all namespaces.',
        remediationGuidance: 'Include sanitized ClusterRole rule summaries (never Secret values) in modules.rbac.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.2'],
      });
    } else {
      const secretReaders = data.clusterRoles.filter(
        (r) => !r.isSystemRole && r.name !== 'cluster-admin' && r.grantsClusterWideSecretRead
      );
      if (secretReaders.length > 0) {
        const names = secretReaders.slice(0, 6).map((r) => r.name);
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-003',
          title: `${secretReaders.length} Non-System ClusterRole(s) Grant Cluster-Wide Secrets Read Access`,
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Detected ${secretReaders.length} non-system ClusterRole(s) on ${clusterLabel} granting cluster-wide get/list/watch on secrets: ${names.join(', ')}.${truncationNote} ${honestyNote}`,
          riskAndImpact:
            'Any compromised pod or user bound to these ClusterRoles can read credentials, TLS private keys, and API tokens across every namespace.',
          remediationGuidance:
            'Scope Secret access to namespace-level Roles with explicit resourceNames allowlists or migrate sensitive credentials to external secret managers with short-lived workload identity.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.2'],
        });
      } else {
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-003',
          title: 'No Non-System ClusterRoles Grant Broad Cluster-Wide Secrets Read Access',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Audited non-system ClusterRoles on ${clusterLabel} contain zero broad cluster-wide Secret read/list/watch grants.${truncationNote} ${honestyNote}`,
          riskAndImpact: 'Cross-namespace Secret harvesting via custom ClusterRoles is restricted.',
          remediationGuidance: 'Continue restricting Secret read permissions to namespace-scoped Roles and explicit resourceNames.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.2'],
        });
      }
    }

    // ------------------------------------------------------------------
    // K8S-RBAC-004: Privilege-Escalation Grants (pods/exec, impersonate, escalate, bind)
    // ------------------------------------------------------------------
    if (data.clusterRoles === null && data.roles === null) {
      findings.push({
        moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
        controlId: 'K8S-RBAC-004',
        title: 'Privilege-Escalation RBAC Rule Metadata Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Roles and ClusterRoles were not supplied for ${clusterLabel}; pods/exec, impersonate, escalate, and bind permissions could not be evaluated. ${honestyNote}`,
        riskAndImpact: 'Privilege escalation verbs allow low-privilege identities to assume cluster-admin or execute commands inside privileged pods.',
        remediationGuidance: 'Collect sanitized Role and ClusterRole verb/resource summaries.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.8', 'NSA/CISA Kubernetes Hardening Guide'],
      });
    } else {
      const escalationRoles = customRoles.filter(
        (r) =>
          r.name !== 'cluster-admin' &&
          (r.grantsImpersonateOrEscalate || r.grantsPodsExecOrAttach)
      );
      if (escalationRoles.length > 0) {
        const hasImpersonateOrEscalate = escalationRoles.some((r) => r.grantsImpersonateOrEscalate);
        const samples = escalationRoles
          .slice(0, 6)
          .map(
            (r) =>
              `${r.kind}/${r.name} (${[
                r.grantsImpersonateOrEscalate ? 'impersonate/escalate/bind' : null,
                r.grantsPodsExecOrAttach ? 'pods/exec' : null,
              ]
                .filter(Boolean)
                .join('+')})`
          );
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-004',
          title: `Privilege-Escalation RBAC Permissions Found in ${escalationRoles.length} Custom Role(s)`,
          severity: hasImpersonateOrEscalate ? 'Critical' : 'High',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Found ${escalationRoles.length} non-system role(s) on ${clusterLabel} granting pods/exec, impersonate, escalate, or bind capabilities: ${samples.join(', ')}.${truncationNote} ${honestyNote}`,
          riskAndImpact:
            'impersonate/escalate/bind allow direct RBAC privilege escalation; pods/exec enables interactive code execution inside running containers to steal mounted tokens and secrets.',
          remediationGuidance:
            'Remove impersonate, escalate, and bind verbs from non-system roles and restrict pods/exec strictly to audited break-glass debugging workflows.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.8'],
        });
      } else {
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-004',
          title: 'No Unscoped pods/exec or Impersonate/Escalate Grants in Custom Roles',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Audited custom roles on ${clusterLabel} contain zero pods/exec, impersonate, escalate, or bind privilege-escalation rules.${truncationNote} ${honestyNote}`,
          riskAndImpact: 'RBAC privilege escalation vectors through custom roles are minimized.',
          remediationGuidance: 'Continue blocking impersonate/escalate/bind and pods/exec in standard workload roles.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.8'],
        });
      }
    }

    // ------------------------------------------------------------------
    // K8S-RBAC-005: Default ServiceAccount Usage & Token Automount Hygiene
    // ------------------------------------------------------------------
    if (data.serviceAccounts === null) {
      findings.push({
        moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
        controlId: 'K8S-RBAC-005',
        title: 'ServiceAccount Metadata Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Offline RBAC export for ${clusterLabel} did not include serviceAccounts metadata (automountServiceAccountToken and default SA bindings). ${honestyNote}`,
        riskAndImpact:
          'Default ServiceAccounts with automountServiceAccountToken enabled (or bound to elevated roles) automatically expose bearer tokens to every pod in the namespace.',
        remediationGuidance:
          'Collect sanitized ServiceAccount metadata (name, namespace, automountServiceAccountToken — never token values).',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.5, 5.1.6'],
      });
    } else {
      const nonSystemDefaultSAs = data.serviceAccounts.filter(
        (sa) => sa.isDefaultServiceAccount && !isSystemNamespace(sa.namespace)
      );
      const defaultSaBoundToRoles = allBindings.filter((b) =>
        b.subjects.some(
          (s) =>
            s.kind === 'ServiceAccount' &&
            s.name === 'default' &&
            !isSystemNamespace(s.namespace ?? b.namespace)
        )
      );
      const automountingDefaultSAs = nonSystemDefaultSAs.filter(
        (sa) => sa.automountServiceAccountToken !== false
      );
      const elevatedDefaultSAs = nonSystemDefaultSAs.filter((sa) => sa.boundToElevatedRole);

      if (defaultSaBoundToRoles.length > 0 || elevatedDefaultSAs.length > 0) {
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-005',
          title: 'Default ServiceAccount Bound to Elevated RBAC Role(s)',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Default ServiceAccount in non-system namespace(s) on ${clusterLabel} has explicit role bindings (${defaultSaBoundToRoles.length} binding(s), ${elevatedDefaultSAs.length} flagged elevated SA(s)) and ${automountingDefaultSAs.length} default SA(s) allow token automount.${truncationNote} ${honestyNote}`,
          riskAndImpact:
            'Every pod launched without an explicit serviceAccountName inherits permissions granted to the namespace default ServiceAccount.',
          remediationGuidance:
            'Remove all RBAC bindings from default ServiceAccounts, set automountServiceAccountToken: false on default ServiceAccounts, and provision dedicated least-privilege ServiceAccounts per workload.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.5, 5.1.6'],
        });
      } else if (automountingDefaultSAs.length > 0) {
        const nsList = automountingDefaultSAs.slice(0, 6).map((sa) => sa.namespace);
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-005',
          title: `Default ServiceAccount Token Automount Enabled in ${automountingDefaultSAs.length} Namespace(s)`,
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Default ServiceAccount in ${automountingDefaultSAs.length} non-system namespace(s) on ${clusterLabel} [${nsList.join(', ')}] does not set automountServiceAccountToken: false (Kubernetes defaults unset values to true). ${honestyNote}`,
          riskAndImpact:
            'Unnecessary ServiceAccount tokens mounted inside pods increase blast radius if a container is compromised.',
          remediationGuidance:
            'Patch each workload namespace default ServiceAccount with automountServiceAccountToken: false and only opt-in dedicated ServiceAccounts that require API access.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.5, 5.1.6'],
        });
      } else {
        findings.push({
          moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
          controlId: 'K8S-RBAC-005',
          title: 'Default ServiceAccounts Have No Elevated Bindings & Disable Token Automount',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `All ${nonSystemDefaultSAs.length} audited non-system default ServiceAccount(s) on ${clusterLabel} disable automountServiceAccountToken and have zero elevated role bindings.${truncationNote} ${honestyNote}`,
          riskAndImpact: 'Default ServiceAccounts do not expose unintended API credentials to workloads.',
          remediationGuidance: 'Enforce automountServiceAccountToken: false on new namespaces via admission policy.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.1.5, 5.1.6'],
        });
      }
    }

    return findings;
  },
};
