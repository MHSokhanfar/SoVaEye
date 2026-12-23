import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_K8S_NAMESPACES,
  MAX_K8S_NETWORK_POLICIES,
  MAX_K8S_SERVICES,
  buildKubernetesSectionEvidence,
  checkKubernetesClusterScopeMatch,
  parseAndValidateKubernetesOfflineBundle,
  type KubernetesBundleScopeMetadata,
  type KubernetesClusterMetadata,
} from './bundleSchema.ts';

export const K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID = 'k8s_network_policy_segmentation';
export const K8S_NETPOL_SERVICES_EVIDENCE_ID = 'k8s_netpol_services';

export interface NormalizedNetworkNamespaceRecord {
  readonly name: string;
  readonly isSystemNamespace: boolean;
}

export interface NormalizedNetworkPolicyRecord {
  readonly name: string;
  readonly namespace: string;
  readonly isSystemNamespace: boolean;
  readonly podSelectorMatchAll: boolean;
  readonly podSelectorLabels: Readonly<Record<string, string>>;
  readonly policyTypes: readonly ('Ingress' | 'Egress')[];
  readonly ingressRuleCount: number;
  readonly egressRuleCount: number;
  readonly isDefaultDenyIngress: boolean;
  readonly isDefaultDenyEgress: boolean;
  readonly hasBroadIngressAllowAll: boolean;
  readonly hasBroadEgressAllowAll: boolean;
  readonly unrestrictedIngressCidrs: readonly string[];
  readonly unrestrictedEgressCidrs: readonly string[];
  readonly broadNamespaceSelectorCount: number;
  readonly broadPodSelectorCount: number;
  readonly selectorScopeInconsistency: boolean;
  readonly inconsistencyNotes: readonly string[];
}

export interface NormalizedExposedServiceRecord {
  readonly name: string;
  readonly namespace: string;
  readonly isSystemNamespace: boolean;
  readonly type: 'ClusterIP' | 'NodePort' | 'LoadBalancer' | 'ExternalName' | 'Unknown';
  readonly loadBalancerSourceRanges: readonly string[];
  readonly externalIPs: readonly string[];
}

export interface NormalizedNetworkPolicyEvidence {
  readonly status: string;
  readonly cniPlugin: string | null;
  readonly cniEnforcementVerified: boolean | null;
  readonly namespaces: readonly NormalizedNetworkNamespaceRecord[] | null;
  readonly policies: readonly NormalizedNetworkPolicyRecord[] | null;
  readonly services: readonly NormalizedExposedServiceRecord[] | null;
  readonly entriesTruncated: boolean;
}

const NON_ENFORCING_CNI_PLUGINS = new Set([
  'flannel',
  'kubenet',
  'bridge',
  'kindnet',
  'none',
]);

const POLICY_CAPABLE_CNI_PLUGINS = new Set([
  'calico',
  'cilium',
  'antrea',
  'weave',
  'weave-net',
  'ovn-kubernetes',
  'canal',
  'romana',
  'kube-router',
  'azure-npm',
  'aws-vpc-cni-network-policy',
  'gke-dataplane-v2',
]);

const UNRESTRICTED_CIDR_SET = new Set(['0.0.0.0/0', '::/0']);

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asNonNegInt(v: unknown): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return 0;
  return Math.floor(v);
}

function asBoundedStrArray(v: unknown, maxItems = 32, maxLen = 64): string[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
    .slice(0, maxItems)
    .map((x) => x.trim().slice(0, maxLen));
}

function isSystemNamespaceName(ns: string): boolean {
  const lower = ns.trim().toLowerCase();
  return (
    lower === 'kube-system' ||
    lower === 'kube-public' ||
    lower === 'kube-node-lease' ||
    lower.startsWith('openshift-')
  );
}

function normalizeLabelRecord(raw: unknown): Record<string, string> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>).slice(0, 16)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    if (typeof v === 'string') {
      out[k.trim().slice(0, 64)] = v.trim().slice(0, 64);
    }
  }
  return out;
}

function normalizePolicyTypes(raw: unknown): ('Ingress' | 'Egress')[] {
  if (!Array.isArray(raw)) return [];
  const out: ('Ingress' | 'Egress')[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const lower = item.trim().toLowerCase();
    if (lower === 'ingress' && !out.includes('Ingress')) out.push('Ingress');
    if (lower === 'egress' && !out.includes('Egress')) out.push('Egress');
  }
  return out;
}

function normalizeServiceType(
  raw: unknown
): 'ClusterIP' | 'NodePort' | 'LoadBalancer' | 'ExternalName' | 'Unknown' {
  if (typeof raw !== 'string') return 'Unknown';
  const v = raw.trim().toLowerCase();
  if (v === 'clusterip') return 'ClusterIP';
  if (v === 'nodeport') return 'NodePort';
  if (v === 'loadbalancer') return 'LoadBalancer';
  if (v === 'externalname') return 'ExternalName';
  return 'Unknown';
}

function normalizeNetworkPolicySection(
  raw: Record<string, unknown>
): NormalizedNetworkPolicyEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';
  const cniPlugin = asNullableStr(raw.cniPlugin, 64)?.toLowerCase() ?? null;
  const cniEnforcementVerified = asNullableBool(raw.cniEnforcementVerified);

  let namespaces: NormalizedNetworkNamespaceRecord[] | null = null;
  if (Array.isArray(raw.namespaces)) {
    namespaces = raw.namespaces
      .slice(0, MAX_K8S_NAMESPACES)
      .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
      .map((item) => {
        const name = asNullableStr(item.name, 64) ?? 'unknown';
        const isSys =
          typeof item.isSystemNamespace === 'boolean'
            ? item.isSystemNamespace
            : isSystemNamespaceName(name);
        return { name, isSystemNamespace: isSys };
      });
  }

  let policies: NormalizedNetworkPolicyRecord[] | null = null;
  if (Array.isArray(raw.policies)) {
    policies = raw.policies
      .slice(0, MAX_K8S_NETWORK_POLICIES)
      .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
      .map((item) => {
        const name = asNullableStr(item.name, 96) ?? 'unknown';
        const namespace = asNullableStr(item.namespace, 64) ?? 'default';
        const isSys =
          typeof item.isSystemNamespace === 'boolean'
            ? item.isSystemNamespace
            : isSystemNamespaceName(namespace);
        const podSelectorLabels = normalizeLabelRecord(item.podSelectorLabels);
        const podSelectorMatchAll =
          typeof item.podSelectorMatchAll === 'boolean'
            ? item.podSelectorMatchAll
            : Object.keys(podSelectorLabels).length === 0;
        const policyTypes = normalizePolicyTypes(item.policyTypes);
        const ingressRuleCount = asNonNegInt(item.ingressRuleCount);
        const egressRuleCount = asNonNegInt(item.egressRuleCount);

        const isDefaultDenyIngress =
          typeof item.isDefaultDenyIngress === 'boolean'
            ? item.isDefaultDenyIngress
            : podSelectorMatchAll && policyTypes.includes('Ingress') && ingressRuleCount === 0;
        const isDefaultDenyEgress =
          typeof item.isDefaultDenyEgress === 'boolean'
            ? item.isDefaultDenyEgress
            : podSelectorMatchAll && policyTypes.includes('Egress') && egressRuleCount === 0;

        const unrestrictedIngressCidrs = asBoundedStrArray(
          item.unrestrictedIngressCidrs,
          16,
          48
        ).filter((c) => UNRESTRICTED_CIDR_SET.has(c));
        const unrestrictedEgressCidrs = asBoundedStrArray(
          item.unrestrictedEgressCidrs,
          16,
          48
        ).filter((c) => UNRESTRICTED_CIDR_SET.has(c));

        const inconsistencyNotes: string[] = asBoundedStrArray(item.inconsistencyNotes, 8, 128);
        let selectorScopeInconsistency = item.selectorScopeInconsistency === true;
        if (egressRuleCount > 0 && !policyTypes.includes('Egress')) {
          selectorScopeInconsistency = true;
          inconsistencyNotes.push('defines egress rules without Egress in policyTypes');
        }
        if (ingressRuleCount > 0 && policyTypes.length > 0 && !policyTypes.includes('Ingress')) {
          selectorScopeInconsistency = true;
          inconsistencyNotes.push('defines ingress rules without Ingress in policyTypes');
        }
        if (policyTypes.length === 0 && ingressRuleCount === 0 && egressRuleCount === 0) {
          selectorScopeInconsistency = true;
          inconsistencyNotes.push('empty policyTypes and zero rules (ambiguous enforcement scope)');
        }

        return {
          name,
          namespace,
          isSystemNamespace: isSys,
          podSelectorMatchAll,
          podSelectorLabels,
          policyTypes,
          ingressRuleCount,
          egressRuleCount,
          isDefaultDenyIngress,
          isDefaultDenyEgress,
          hasBroadIngressAllowAll: item.hasBroadIngressAllowAll === true,
          hasBroadEgressAllowAll: item.hasBroadEgressAllowAll === true,
          unrestrictedIngressCidrs,
          unrestrictedEgressCidrs,
          broadNamespaceSelectorCount: asNonNegInt(item.broadNamespaceSelectorCount),
          broadPodSelectorCount: asNonNegInt(item.broadPodSelectorCount),
          selectorScopeInconsistency,
          inconsistencyNotes: Array.from(new Set(inconsistencyNotes)),
        };
      });
  }

  let services: NormalizedExposedServiceRecord[] | null = null;
  if (Array.isArray(raw.services)) {
    services = raw.services
      .slice(0, MAX_K8S_SERVICES)
      .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
      .map((item) => {
        const name = asNullableStr(item.name, 96) ?? 'unknown';
        const namespace = asNullableStr(item.namespace, 64) ?? 'default';
        const isSys =
          typeof item.isSystemNamespace === 'boolean'
            ? item.isSystemNamespace
            : isSystemNamespaceName(namespace);
        return {
          name,
          namespace,
          isSystemNamespace: isSys,
          type: normalizeServiceType(item.type),
          loadBalancerSourceRanges: asBoundedStrArray(item.loadBalancerSourceRanges, 16, 48),
          externalIPs: asBoundedStrArray(item.externalIPs, 16, 64),
        };
      });
  }

  return {
    status,
    cniPlugin,
    cniEnforcementVerified,
    namespaces,
    policies,
    services,
    entriesTruncated: raw.entriesTruncated === true,
  };
}

export const k8sNetworkPolicySegmentationModule: ExecutableAssessmentModule = {
  id: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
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
            evidenceId: K8S_NETPOL_SERVICES_EVIDENCE_ID,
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
            evidenceId: K8S_NETPOL_SERVICES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = bundle.modules.networkPolicies;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_NETWORK_POLICIES_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Kubernetes bundle does not contain modules.networkPolicies evidence. Missing NetworkPolicy metadata cannot be evaluated as PASS.',
            evidenceId: K8S_NETPOL_SERVICES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const normalized = normalizeNetworkPolicySection(rawSection as Record<string, unknown>);
    const { evidence, collectionErrors } = buildKubernetesSectionEvidence({
      context,
      bundle,
      evidenceType: K8S_NETPOL_SERVICES_EVIDENCE_ID,
      sectionName: 'networkPolicies',
      sectionData: normalized as unknown as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [K8S_NETPOL_SERVICES_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [K8S_NETPOL_SERVICES_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_NETWORK_POLICIES_EVIDENCE',
                  stage: 'evidence_validation',
                  message: 'Required Kubernetes NetworkPolicy evidence snapshot is missing.',
                  evidenceId: K8S_NETPOL_SERVICES_EVIDENCE_ID,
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
      section: NormalizedNetworkPolicyEvidence;
    };

    const sec = content.section;
    const cluster = content.cluster;
    const scope = content.scope;
    const sourceLabel = `offline_bundle:${content.schemaId}@${content.schemaVersion}`;
    const clusterLabel = `${cluster.clusterName} (${cluster.distributionDisplayName})`;

    const rawMaxUnprotected = context.moduleSettings?.maxUnprotectedNamespaces;
    const maxUnprotected =
      typeof rawMaxUnprotected === 'number' &&
      Number.isFinite(rawMaxUnprotected) &&
      rawMaxUnprotected >= 0
        ? Math.min(50, Math.floor(rawMaxUnprotected))
        : 0;

    const isTruncated =
      sec.entriesTruncated || scope.truncatedSections.includes('networkPolicies');
    const isPartial = sec.status === 'partial' || isTruncated;
    const partialNote = isPartial
      ? ' Collection was marked partial or truncated; additional uncovered namespaces or rules may exist outside the bounded export.'
      : '';
    const honestyNote =
      'Evaluated strictly from sanitized offline NetworkPolicy configuration metadata; resource existence does not prove CNI packet-level enforcement.';

    const findings: AssessmentControlFindingDraft[] = [];

    if (sec.status === 'unavailable') {
      findings.push({
        moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
        controlId: 'K8S-NET-001',
        title: 'Kubernetes NetworkPolicy Evidence Unavailable',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `The modules.networkPolicies section for ${clusterLabel} reported status=unavailable. NetworkPolicy coverage, default-deny posture, and selector hygiene could not be assessed. ${honestyNote}`,
        riskAndImpact:
          'Without NetworkPolicy metadata, unrestricted pod-to-pod lateral movement paths remain unverified.',
        remediationGuidance:
          'Collect sanitized namespace and NetworkPolicy exports with read-only RBAC (get/list namespaces, networkpolicies) using collectors/kubernetes/sovaeye-k8s-collector.sh.',
        confidence: 'Low',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
      });
      return findings;
    }

    const appNamespaces = sec.namespaces
      ? sec.namespaces.filter((ns) => !ns.isSystemNamespace)
      : null;
    const appPolicies = sec.policies
      ? sec.policies.filter((p) => !p.isSystemNamespace)
      : null;

    // -------------------------------------------------------------------------
    // K8S-NET-001: Namespace NetworkPolicy & Default-Deny Ingress Coverage
    // -------------------------------------------------------------------------
    if (!appNamespaces || !appPolicies) {
      findings.push({
        moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
        controlId: 'K8S-NET-001',
        title: 'Namespace NetworkPolicy & Default-Deny Ingress Evidence Missing',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Required namespaces or policies arrays were missing in modules.networkPolicies for ${clusterLabel}; namespace coverage and default-deny ingress posture cannot be evaluated. ${honestyNote}`,
        riskAndImpact:
          'Unverified namespace segmentation may permit unrestricted east-west pod communication.',
        remediationGuidance:
          'Export both namespaces and networkpolicies arrays in modules.networkPolicies.',
        confidence: 'Low',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
      });
    } else if (appNamespaces.length === 0) {
      findings.push({
        moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
        controlId: 'K8S-NET-001',
        title: 'No Non-System Application Namespaces in Scope for NetworkPolicy Coverage',
        severity: 'Informational',
        resultStatus: 'not_applicable',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Zero non-system namespaces were present in modules.networkPolicies for ${clusterLabel} (system namespaces are excluded from application segmentation checks).${partialNote} ${honestyNote}`,
        riskAndImpact: 'No application workload namespaces were included in the exported scope.',
        remediationGuidance:
          'Include application workload namespaces when auditing production cluster segmentation.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2'],
      });
    } else {
      const policiesByNs = new Map<string, NormalizedNetworkPolicyRecord[]>();
      for (const p of appPolicies) {
        const list = policiesByNs.get(p.namespace) ?? [];
        list.push(p);
        policiesByNs.set(p.namespace, list);
      }

      const zeroPolicyNs: string[] = [];
      const missingDefaultDenyIngressNs: string[] = [];
      for (const ns of appNamespaces) {
        const nsPolicies = policiesByNs.get(ns.name) ?? [];
        if (nsPolicies.length === 0) {
          zeroPolicyNs.push(ns.name);
        }
        if (!nsPolicies.some((p) => p.isDefaultDenyIngress)) {
          missingDefaultDenyIngressNs.push(ns.name);
        }
      }

      if (missingDefaultDenyIngressNs.length > maxUnprotected) {
        findings.push({
          moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
          controlId: 'K8S-NET-001',
          title: `Missing Default-Deny Ingress NetworkPolicy in ${missingDefaultDenyIngressNs.length}/${appNamespaces.length} Application Namespace(s)`,
          severity: zeroPolicyNs.length > 0 ? 'High' : 'Medium',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Evaluated ${appNamespaces.length} non-system namespace(s) on ${clusterLabel}: ${zeroPolicyNs.length} have zero applicable NetworkPolicies [${zeroPolicyNs.slice(0, 8).join(', ') || 'none'}] and ${missingDefaultDenyIngressNs.length} lack a default-deny ingress NetworkPolicy (podSelector: {}, policyTypes: [Ingress], 0 ingress rules) [${missingDefaultDenyIngressNs.slice(0, 8).join(', ')}] (threshold: ${maxUnprotected}).${partialNote} ${honestyNote}`,
          riskAndImpact:
            'Without default-deny ingress NetworkPolicies, Kubernetes defaults to allowing all inbound traffic from every pod and namespace, simplifying lateral movement after a single workload compromise.',
          remediationGuidance:
            'Deploy a baseline default-deny ingress NetworkPolicy selecting all pods (podSelector: {}) in every application namespace, followed by explicit least-privilege ingress allow rules.',
          confidence: isPartial ? 'Medium' : 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
        });
      } else {
        findings.push({
          moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
          controlId: 'K8S-NET-001',
          title: `Default-Deny Ingress NetworkPolicy Configured Across ${appNamespaces.length} Application Namespace(s)`,
          severity: 'Informational',
          resultStatus: isPartial ? 'warning' : 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `All ${appNamespaces.length} inspected non-system namespace(s) on ${clusterLabel} define a default-deny ingress NetworkPolicy (within threshold ${maxUnprotected}).${partialNote} ${honestyNote}`,
          riskAndImpact: isPartial
            ? 'Because collection was truncated or partial, uninspected namespaces may still lack default-deny ingress coverage.'
            : 'Configured default-deny ingress coverage reduces implicit east-west reachability once enforced by a policy-capable CNI.',
          remediationGuidance:
            'Maintain default-deny ingress NetworkPolicies via GitOps/admission templates and independently verify CNI enforcement.',
          confidence: isPartial ? 'Medium' : 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
        });
      }
    }

    // -------------------------------------------------------------------------
    // K8S-NET-002: Default-Deny Egress NetworkPolicy Coverage
    // -------------------------------------------------------------------------
    if (!appNamespaces || !appPolicies) {
      findings.push({
        moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
        controlId: 'K8S-NET-002',
        title: 'Default-Deny Egress NetworkPolicy Evidence Missing',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Namespace or NetworkPolicy arrays were not supplied for ${clusterLabel}; default-deny egress coverage could not be verified. ${honestyNote}`,
        riskAndImpact:
          'Unrestricted egress permits compromised workloads to reach cloud metadata endpoints (169.254.169.254), internal control planes, or external C2 servers.',
        remediationGuidance:
          'Provide complete namespaces and policies arrays in modules.networkPolicies.',
        confidence: 'Low',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
      });
    } else if (appNamespaces.length === 0) {
      findings.push({
        moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
        controlId: 'K8S-NET-002',
        title: 'Default-Deny Egress Check Not Applicable (No Application Namespaces)',
        severity: 'Informational',
        resultStatus: 'not_applicable',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `No non-system namespaces were present in the exported scope for ${clusterLabel}. ${honestyNote}`,
        riskAndImpact: 'No application namespaces were evaluated for egress restriction.',
        remediationGuidance: 'Re-run collection scoped to application namespaces.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2'],
      });
    } else {
      const missingEgressDenyNs = appNamespaces
        .filter((ns) => !appPolicies.some((p) => p.namespace === ns.name && p.isDefaultDenyEgress))
        .map((ns) => ns.name);

      if (missingEgressDenyNs.length > maxUnprotected) {
        findings.push({
          moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
          controlId: 'K8S-NET-002',
          title: `Missing Default-Deny Egress NetworkPolicy in ${missingEgressDenyNs.length}/${appNamespaces.length} Application Namespace(s)`,
          severity: 'Medium',
          resultStatus: missingEgressDenyNs.length === appNamespaces.length ? 'fail' : 'warning',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `${missingEgressDenyNs.length} of ${appNamespaces.length} non-system namespace(s) on ${clusterLabel} lack a default-deny egress NetworkPolicy (podSelector: {}, policyTypes: [Egress], 0 egress rules): [${missingEgressDenyNs.slice(0, 8).join(', ')}].${partialNote} ${honestyNote}`,
          riskAndImpact:
            'Without default-deny egress controls, workloads can initiate unrestricted outbound connections to internal services, IMDS metadata endpoints, or external exfiltration targets.',
          remediationGuidance:
            'Apply default-deny egress NetworkPolicies per application namespace and explicitly permit only required DNS (UDP/TCP 53) and documented upstream endpoints.',
          confidence: isPartial ? 'Medium' : 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
        });
      } else {
        findings.push({
          moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
          controlId: 'K8S-NET-002',
          title: `Default-Deny Egress NetworkPolicy Configured Across ${appNamespaces.length} Application Namespace(s)`,
          severity: 'Informational',
          resultStatus: isPartial ? 'warning' : 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `All ${appNamespaces.length} inspected non-system namespace(s) on ${clusterLabel} define a default-deny egress NetworkPolicy.${partialNote} ${honestyNote}`,
          riskAndImpact: isPartial
            ? 'Partial/truncated export means additional uninspected namespaces could still permit unrestricted egress.'
            : 'Default-deny egress policies constrain outbound exfiltration and SSRF paths once enforced by the CNI.',
          remediationGuidance:
            'Keep default-deny egress baselines enforced across all new namespaces and verify CNI dataplane enforcement.',
          confidence: isPartial ? 'Medium' : 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
        });
      }
    }

    // -------------------------------------------------------------------------
    // K8S-NET-003: Broad Ingress/Egress Rules, Unrestricted CIDRs & Exposed Services
    // -------------------------------------------------------------------------
    if (!appPolicies) {
      findings.push({
        moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
        controlId: 'K8S-NET-003',
        title: 'NetworkPolicy Rule Specificity & CIDR Exposure Evidence Missing',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `The policies array was missing in modules.networkPolicies for ${clusterLabel}; broad ingress/egress rules and unrestricted 0.0.0.0/0 or ::/0 CIDR exposure could not be assessed. ${honestyNote}`,
        riskAndImpact:
          'Permissive wildcard rules can silently nullify default-deny NetworkPolicies.',
        remediationGuidance: 'Include sanitized policies metadata in modules.networkPolicies.',
        confidence: 'Low',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
      });
    } else {
      const broadIngress = appPolicies.filter(
        (p) => p.hasBroadIngressAllowAll || p.unrestrictedIngressCidrs.length > 0
      );
      const broadEgress = appPolicies.filter(
        (p) => p.hasBroadEgressAllowAll || p.unrestrictedEgressCidrs.length > 0
      );
      const exposedServices = (sec.services ?? []).filter(
        (s) =>
          !s.isSystemNamespace &&
          (s.type === 'NodePort' ||
            (s.type === 'LoadBalancer' &&
              (s.loadBalancerSourceRanges.length === 0 ||
                s.loadBalancerSourceRanges.some((r) => UNRESTRICTED_CIDR_SET.has(r)))) ||
            s.externalIPs.length > 0)
      );

      if (broadIngress.length > 0 || exposedServices.length > 0) {
        const samples = [
          ...broadIngress.slice(0, 4).map(
            (p) =>
              `${p.namespace}/${p.name} (${[
                p.hasBroadIngressAllowAll ? 'allow-all ingress' : null,
                p.unrestrictedIngressCidrs.length > 0
                  ? `CIDR ${p.unrestrictedIngressCidrs.join(',')}`
                  : null,
              ]
                .filter(Boolean)
                .join('; ')})`
          ),
          ...exposedServices
            .slice(0, 3)
            .map((s) => `Service ${s.namespace}/${s.name} (${s.type}, unrestricted source ranges)`),
        ];
        findings.push({
          moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
          controlId: 'K8S-NET-003',
          title: `Broad Ingress Allow Rules or Unrestricted External Exposure Detected (${broadIngress.length} Policy, ${exposedServices.length} Service)`,
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Detected overly permissive ingress or external exposure on ${clusterLabel}: ${broadIngress.length} NetworkPolicy(ies) allow unrestricted ingress or 0.0.0.0/0 (::/0), ${broadEgress.length} allow unrestricted egress, and ${exposedServices.length} Service(s) expose NodePort/unrestricted LoadBalancer/externalIPs. Examples: ${samples.join('; ')}.${partialNote} ${honestyNote}`,
          riskAndImpact:
            'Wildcard ingress rules (from: [{}], 0.0.0.0/0, ::/0) and unrestricted NodePort/LoadBalancer Services bypass microsegmentation and expose workloads to broad network reachability.',
          remediationGuidance:
            'Replace allow-all ingress rules and 0.0.0.0/0 CIDRs with explicit podSelector/namespaceSelector peers and narrow CIDR blocks; restrict LoadBalancer Services via loadBalancerSourceRanges or private ingress controllers.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
        });
      } else if (broadEgress.length > 0) {
        const samples = broadEgress
          .slice(0, 5)
          .map(
            (p) =>
              `${p.namespace}/${p.name} (${[
                p.hasBroadEgressAllowAll ? 'allow-all egress' : null,
                p.unrestrictedEgressCidrs.length > 0
                  ? `CIDR ${p.unrestrictedEgressCidrs.join(',')}`
                  : null,
              ]
                .filter(Boolean)
                .join('; ')})`
          );
        findings.push({
          moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
          controlId: 'K8S-NET-003',
          title: `Broad Egress Allow Rules or Unrestricted Egress CIDRs Detected (${broadEgress.length} Policy)`,
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `No wildcard ingress rules were detected, but ${broadEgress.length} NetworkPolicy(ies) on ${clusterLabel} allow unrestricted egress or 0.0.0.0/0 (::/0): ${samples.join('; ')}.${partialNote} ${honestyNote}`,
          riskAndImpact:
            'Broad egress allow-all or 0.0.0.0/0 rules undermine egress containment and allow outbound data exfiltration or cloud metadata access unless explicitly excluded.',
          remediationGuidance:
            'Scope egress rules to specific destination CIDRs/namespaces/ports and explicitly exclude RFC1918 and 169.254.169.254/32 where external internet egress is required.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
        });
      } else {
        findings.push({
          moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
          controlId: 'K8S-NET-003',
          title: 'No Wildcard Allow-All Rules or Unrestricted 0.0.0.0/0 CIDRs Detected',
          severity: 'Informational',
          resultStatus: isPartial ? 'warning' : 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Inspected ${appPolicies.length} application NetworkPolicy(ies) on ${clusterLabel} contain zero allow-all ingress/egress rules and zero unrestricted 0.0.0.0/0 or ::/0 CIDRs.${partialNote} ${honestyNote}`,
          riskAndImpact: isPartial
            ? 'Truncated export prevents confirming rule specificity for policies omitted by collection bounds.'
            : 'Narrow peer and CIDR scoping limits lateral movement paths when enforced by the CNI.',
          remediationGuidance:
            'Continue enforcing peer/CIDR specificity reviews on NetworkPolicy changes in CI/CD.',
          confidence: isPartial ? 'Medium' : 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2'],
        });
      }
    }

    // -------------------------------------------------------------------------
    // K8S-NET-004: Overly Broad Selectors & Policy Scope Consistency
    // -------------------------------------------------------------------------
    if (!appPolicies) {
      findings.push({
        moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
        controlId: 'K8S-NET-004',
        title: 'NetworkPolicy Selector & Scope Consistency Evidence Missing',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `No NetworkPolicy definitions were supplied for ${clusterLabel}; broad namespaceSelector/podSelector rules and policyTypes consistency could not be evaluated. ${honestyNote}`,
        riskAndImpact:
          'Mismatched policyTypes or empty selectors can silently widen or break intended isolation.',
        remediationGuidance:
          'Include sanitized NetworkPolicy selector metadata in modules.networkPolicies.policies.',
        confidence: 'Low',
        benchmarkMapping: ['NSA/CISA Kubernetes Hardening Guide'],
      });
    } else {
      const broadSelectorPolicies = appPolicies.filter(
        (p) => p.broadNamespaceSelectorCount > 0 || p.broadPodSelectorCount > 0
      );
      const inconsistentPolicies = appPolicies.filter((p) => p.selectorScopeInconsistency);

      if (inconsistentPolicies.length > 0 || broadSelectorPolicies.length > 0) {
        const details: string[] = [];
        if (broadSelectorPolicies.length > 0) {
          details.push(
            `${broadSelectorPolicies.length} policy(ies) use empty namespaceSelector/podSelector ({}) in allow rules [${broadSelectorPolicies
              .slice(0, 5)
              .map((p) => `${p.namespace}/${p.name}`)
              .join(', ')}]`
          );
        }
        if (inconsistentPolicies.length > 0) {
          details.push(
            `${inconsistentPolicies.length} policy(ies) exhibit policyTypes/rule scope inconsistency [${inconsistentPolicies
              .slice(0, 5)
              .map(
                (p) =>
                  `${p.namespace}/${p.name}${p.inconsistencyNotes.length ? ` (${p.inconsistencyNotes[0]})` : ''}`
              )
              .join(', ')}]`
          );
        }
        findings.push({
          moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
          controlId: 'K8S-NET-004',
          title: `Overly Broad Selectors or Policy Scope Inconsistencies Detected (${broadSelectorPolicies.length + inconsistentPolicies.length} Issue(s))`,
          severity: 'Medium',
          resultStatus: inconsistentPolicies.length > 0 ? 'fail' : 'warning',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Selector and scope analysis across ${appPolicies.length} NetworkPolicy(ies) on ${clusterLabel} identified: ${details.join('; ')}.${partialNote} ${honestyNote}`,
          riskAndImpact:
            'Empty namespaceSelector: {} or podSelector: {} inside allow rules permits traffic from all namespaces or pods; inconsistent policyTypes can cause Kubernetes to ignore egress rules or mis-scope isolation.',
          remediationGuidance:
            'Require explicit matchLabels on both namespaceSelector and podSelector peers, and explicitly declare matching policyTypes (Ingress and/or Egress) on every NetworkPolicy.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.2', 'NSA/CISA Kubernetes Hardening Guide'],
        });
      } else {
        findings.push({
          moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
          controlId: 'K8S-NET-004',
          title: 'NetworkPolicy Selectors & policyTypes Scope Consistent Across Inspected Policies',
          severity: 'Informational',
          resultStatus: isPartial ? 'warning' : 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Inspected ${appPolicies.length} application NetworkPolicy(ies) on ${clusterLabel} show explicit selector scoping and consistent policyTypes declarations.${partialNote} ${honestyNote}`,
          riskAndImpact: isPartial
            ? 'Truncated export means additional policies were not inspected.'
            : 'Consistent selectors and policyTypes minimize unintended cross-namespace allow paths.',
          remediationGuidance:
            'Keep selector and policyTypes linting enabled in admission policy checks.',
          confidence: isPartial ? 'Medium' : 'High',
          benchmarkMapping: ['NSA/CISA Kubernetes Hardening Guide'],
        });
      }
    }

    // -------------------------------------------------------------------------
    // K8S-NET-005: CNI Support & Packet-Level Enforcement Evidence Boundary
    // NEVER claims CNI enforcement from NetworkPolicy resource existence alone!
    // -------------------------------------------------------------------------
    const cni = sec.cniPlugin;
    if (cni && NON_ENFORCING_CNI_PLUGINS.has(cni)) {
      findings.push({
        moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
        controlId: 'K8S-NET-005',
        title: `CNI Plugin (${cni}) Does Not Enforce Kubernetes NetworkPolicies`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Cluster metadata for ${clusterLabel} reports CNI plugin '${cni}', which does not enforce Kubernetes NetworkPolicy resources natively. Any NetworkPolicy objects defined in the cluster will have no packet-level effect. ${honestyNote}`,
        riskAndImpact:
          'Operators may falsely assume microsegmentation is active while all pod-to-pod traffic remains completely unrestricted at the dataplane.',
        remediationGuidance:
          'Migrate to a NetworkPolicy-enforcing CNI (such as Cilium, Calico, Antrea, or cloud Dataplane V2/VPC-CNI NetworkPolicy controller) and validate enforcement with authorized connectivity tests.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.1', 'NSA/CISA Kubernetes Hardening Guide'],
      });
    } else if (
      sec.cniEnforcementVerified === true &&
      scope.runtimeEnforcementVerified === true &&
      cni &&
      POLICY_CAPABLE_CNI_PLUGINS.has(cni)
    ) {
      findings.push({
        moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
        controlId: 'K8S-NET-005',
        title: `Policy-Capable CNI (${cni}) With Independent Enforcement Verification Recorded`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Bundle metadata for ${clusterLabel} reports policy-capable CNI '${cni}' with independent runtime enforcement verification (cniEnforcementVerified=true, runtimeEnforcementVerified=true).`,
        riskAndImpact:
          'Verified CNI dataplane enforcement confirms NetworkPolicy resources are actively applied to pod traffic.',
        remediationGuidance:
          'Re-verify CNI NetworkPolicy enforcement after cluster upgrades or CNI configuration changes.',
        confidence: 'Medium',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.1'],
      });
    } else {
      const cniDesc = cni
        ? `reported CNI '${cni}'${POLICY_CAPABLE_CNI_PLUGINS.has(cni) ? ' (policy-capable by design, but packet-level enforcement is not verified offline)' : ' (policy enforcement capability unverified)'}`
        : 'CNI plugin not reported';
      findings.push({
        moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
        controlId: 'K8S-NET-005',
        title: 'CNI Packet-Level NetworkPolicy Enforcement Unverified Offline',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Offline evidence for ${clusterLabel} (${cniDesc}) cannot independently prove that the CNI dataplane enforces Kubernetes NetworkPolicy rules at runtime (cniEnforcementVerified=${String(sec.cniEnforcementVerified)}, runtimeEnforcementVerified=${String(scope.runtimeEnforcementVerified)}). Configured NetworkPolicy coverage is distinct from verified packet-level enforcement.`,
        riskAndImpact:
          'A misconfigured or disabled CNI policy controller can leave NetworkPolicy resources inert even when namespace coverage appears complete.',
        remediationGuidance:
          'Confirm a policy-enforcing CNI controller (e.g., Calico, Cilium, Antrea, EKS VPC-CNI NetworkPolicy, GKE Dataplane V2) is active and perform authorized canary deny-path validation.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.3.1', 'NSA/CISA Kubernetes Hardening Guide'],
      });
    }

    return findings;
  },
};
