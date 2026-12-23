import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_K8S_CONTAINERS_PER_WORKLOAD,
  MAX_K8S_NAMESPACES,
  MAX_K8S_WORKLOADS,
  buildKubernetesSectionEvidence,
  checkKubernetesClusterScopeMatch,
  parseAndValidateKubernetesOfflineBundle,
  type KubernetesBundleScopeMetadata,
  type KubernetesClusterMetadata,
} from './bundleSchema.ts';

export const K8S_POD_SECURITY_ADMISSION_MODULE_ID = 'k8s_pod_security_admission';
export const K8S_WORKLOAD_SPECS_EVIDENCE_ID = 'k8s_workload_specs';

export type PodSecurityLevel = 'restricted' | 'baseline' | 'privileged' | 'unset';

export interface NormalizedNamespacePsaRecord {
  readonly name: string;
  readonly isSystemNamespace: boolean;
  readonly enforceLevel: PodSecurityLevel;
  readonly warnLevel: PodSecurityLevel;
  readonly auditLevel: PodSecurityLevel;
}

export interface NormalizedContainerSecurityRecord {
  readonly name: string;
  readonly privileged: boolean | null; // explicit true vs false vs null (missing)
  readonly allowPrivilegeEscalation: boolean | null;
  readonly runAsNonRoot: boolean | null;
  readonly runAsUser: number | null;
  readonly readOnlyRootFilesystem: boolean | null;
  readonly addedCapabilities: readonly string[];
  readonly dropsAllCapabilities: boolean | null;
  readonly seccompProfileType: string | null; // RuntimeDefault | Localhost | Unconfined | null
  readonly hasCpuLimit: boolean | null;
  readonly hasMemoryLimit: boolean | null;
  readonly hasCpuRequest: boolean | null;
  readonly hasMemoryRequest: boolean | null;
}

export interface NormalizedWorkloadSpecRecord {
  readonly kind: string;
  readonly name: string;
  readonly namespace: string;
  readonly isSystemNamespace: boolean;
  readonly hostNetwork: boolean | null;
  readonly hostPID: boolean | null;
  readonly hostIPC: boolean | null;
  readonly hostPathVolumes: readonly string[];
  readonly podRunAsNonRoot: boolean | null;
  readonly podSeccompProfileType: string | null;
  readonly containers: readonly NormalizedContainerSecurityRecord[];
}

export interface NormalizedPodSecurityEvidence {
  readonly status: string;
  readonly namespaces: readonly NormalizedNamespacePsaRecord[] | null;
  readonly workloads: readonly NormalizedWorkloadSpecRecord[] | null;
  readonly entriesTruncated: boolean;
}

const DANGEROUS_LINUX_CAPABILITIES = new Set([
  'ALL',
  'SYS_ADMIN',
  'NET_ADMIN',
  'SYS_PTRACE',
  'SYS_MODULE',
  'DAC_OVERRIDE',
  'DAC_READ_SEARCH',
  'NET_RAW',
  'SYS_RAWIO',
  'BPF',
  'PERFMON',
]);

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asNullableInt(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v)) return null;
  return Math.floor(v);
}

function asStrList(v: unknown, maxItems = 32, maxLen = 64): string[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, maxItems)
    .map((item) => item.trim().slice(0, maxLen));
}

function isSystemNamespaceName(ns: string): boolean {
  const n = ns.trim().toLowerCase();
  return (
    n === 'kube-system' ||
    n === 'kube-public' ||
    n === 'kube-node-lease' ||
    n.startsWith('openshift-')
  );
}

function normalizePsaLevel(raw: unknown): PodSecurityLevel {
  if (typeof raw !== 'string') return 'unset';
  const v = raw.trim().toLowerCase();
  if (v === 'restricted' || v === 'baseline' || v === 'privileged') return v;
  return 'unset';
}

export function normalizePodSecuritySection(
  raw: Record<string, unknown>
): NormalizedPodSecurityEvidence {
  const rawNamespaces = Array.isArray(raw.namespaces) ? raw.namespaces : null;
  const rawWorkloads = Array.isArray(raw.workloads) ? raw.workloads : null;

  const entriesTruncated =
    raw.entriesTruncated === true ||
    (rawNamespaces !== null && rawNamespaces.length > MAX_K8S_NAMESPACES) ||
    (rawWorkloads !== null && rawWorkloads.length > MAX_K8S_WORKLOADS);

  const namespaces: NormalizedNamespacePsaRecord[] | null = rawNamespaces
    ? rawNamespaces
        .slice(0, MAX_K8S_NAMESPACES)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => {
          const name = asNullableStr(item.name, 64) ?? `ns-${idx + 1}`;
          return {
            name,
            isSystemNamespace:
              typeof item.isSystemNamespace === 'boolean'
                ? item.isSystemNamespace
                : isSystemNamespaceName(name),
            enforceLevel: normalizePsaLevel(item.enforceLevel),
            warnLevel: normalizePsaLevel(item.warnLevel),
            auditLevel: normalizePsaLevel(item.auditLevel),
          };
        })
    : null;

  const workloads: NormalizedWorkloadSpecRecord[] | null = rawWorkloads
    ? rawWorkloads
        .slice(0, MAX_K8S_WORKLOADS)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => {
          const namespace = asNullableStr(item.namespace, 64) ?? 'default';
          const containers: NormalizedContainerSecurityRecord[] = Array.isArray(item.containers)
            ? item.containers
                .slice(0, MAX_K8S_CONTAINERS_PER_WORKLOAD)
                .filter((c): c is Record<string, unknown> =>
                  Boolean(c && typeof c === 'object' && !Array.isArray(c))
                )
                .map((c, cIdx) => ({
                  name: asNullableStr(c.name, 64) ?? `container-${cIdx + 1}`,
                  privileged: asNullableBool(c.privileged),
                  allowPrivilegeEscalation: asNullableBool(c.allowPrivilegeEscalation),
                  runAsNonRoot: asNullableBool(c.runAsNonRoot),
                  runAsUser: asNullableInt(c.runAsUser),
                  readOnlyRootFilesystem: asNullableBool(c.readOnlyRootFilesystem),
                  addedCapabilities: asStrList(c.addedCapabilities, 20, 32).map((cap) =>
                    cap.toUpperCase()
                  ),
                  dropsAllCapabilities: asNullableBool(c.dropsAllCapabilities),
                  seccompProfileType: asNullableStr(c.seccompProfileType, 32),
                  hasCpuLimit: asNullableBool(c.hasCpuLimit),
                  hasMemoryLimit: asNullableBool(c.hasMemoryLimit),
                  hasCpuRequest: asNullableBool(c.hasCpuRequest),
                  hasMemoryRequest: asNullableBool(c.hasMemoryRequest),
                }))
            : [];

          return {
            kind: asNullableStr(item.kind, 32) ?? 'Deployment',
            name: asNullableStr(item.name, 128) ?? `workload-${idx + 1}`,
            namespace,
            isSystemNamespace:
              typeof item.isSystemNamespace === 'boolean'
                ? item.isSystemNamespace
                : isSystemNamespaceName(namespace),
            hostNetwork: asNullableBool(item.hostNetwork),
            hostPID: asNullableBool(item.hostPID),
            hostIPC: asNullableBool(item.hostIPC),
            hostPathVolumes: asStrList(item.hostPathVolumes, 20, 128),
            podRunAsNonRoot: asNullableBool(item.podRunAsNonRoot),
            podSeccompProfileType: asNullableStr(item.podSeccompProfileType, 32),
            containers,
          };
        })
    : null;

  return {
    status: asNullableStr(raw.status, 32) ?? 'ok',
    namespaces,
    workloads,
    entriesTruncated,
  };
}

export const k8sPodSecurityAdmissionModule: ExecutableAssessmentModule = {
  id: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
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
            evidenceId: K8S_WORKLOAD_SPECS_EVIDENCE_ID,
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
            evidenceId: K8S_WORKLOAD_SPECS_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = bundle.modules.podSecurity;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_POD_SECURITY_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Kubernetes bundle does not contain modules.podSecurity evidence. Missing workload specs cannot be evaluated as PASS.',
            evidenceId: K8S_WORKLOAD_SPECS_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const normalized = normalizePodSecuritySection(rawSection as Record<string, unknown>);
    const { evidence, collectionErrors } = buildKubernetesSectionEvidence({
      context,
      bundle,
      evidenceType: K8S_WORKLOAD_SPECS_EVIDENCE_ID,
      sectionName: 'podSecurity',
      sectionData: normalized as unknown as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [K8S_WORKLOAD_SPECS_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [K8S_WORKLOAD_SPECS_EVIDENCE_ID],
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
    const data = content.section as unknown as NormalizedPodSecurityEvidence;

    const maxUnrestrictedNsRaw = Number(context.moduleSettings?.maxNamespacesWithoutPsaEnforce ?? 0);
    const maxNamespacesWithoutPsaEnforce =
      Number.isFinite(maxUnrestrictedNsRaw) && maxUnrestrictedNsRaw >= 0
        ? Math.min(50, Math.floor(maxUnrestrictedNsRaw))
        : 0;

    const sourceLabel = `offline_bundle:${String(content.schemaId)}@${String(content.schemaVersion)}`;
    const clusterLabel = `${cluster.clusterName} (${cluster.distributionDisplayName})`;
    const isTruncated = data.entriesTruncated || scope.truncatedSections.includes('podSecurity');
    const honestyNote =
      'Evaluated strictly from sanitized offline namespace Pod Security Admission labels and workload securityContext metadata; live admission controller webhooks and kernel runtime enforcement are not executed.';
    const truncationNote = isTruncated
      ? ' Workload/namespace inventory was truncated at collection limits; uncollected pods cannot be assumed hardened.'
      : '';

    const findings: AssessmentControlFindingDraft[] = [];

    // ------------------------------------------------------------------
    // K8S-PSA-001: Namespace Pod Security Admission (PSA) Labels
    // ------------------------------------------------------------------
    if (data.namespaces === null) {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-001',
        title: 'Namespace Pod Security Admission Labels Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Offline evidence for ${clusterLabel} did not include modules.podSecurity.namespaces. PSA enforce/warn labels cannot be evaluated. ${honestyNote}`,
        riskAndImpact: 'Without namespace PSA enforce labels, privileged pods can be admitted into application namespaces.',
        remediationGuidance: 'Include sanitized namespace Pod Security Admission labels in modules.podSecurity.namespaces.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.1', 'Kubernetes Pod Security Standards'],
      });
    } else {
      const appNamespaces = data.namespaces.filter((ns) => !ns.isSystemNamespace);
      if (appNamespaces.length === 0) {
        findings.push({
          moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
          controlId: 'K8S-PSA-001',
          title: 'No Non-System Application Namespaces Present in Scope',
          severity: 'Informational',
          resultStatus: 'not_applicable',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `All ${data.namespaces.length} collected namespace(s) on ${clusterLabel} are explicitly marked as system namespaces (which require CNI/CSI exemptions). ${honestyNote}`,
          riskAndImpact: 'Application namespace PSA check is not applicable when only system namespaces are in scope.',
          remediationGuidance: 'Include application workload namespaces in collection scope when evaluating tenant PSA labels.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.1'],
        });
      } else {
        const explicitlyPrivileged = appNamespaces.filter((ns) => ns.enforceLevel === 'privileged');
        const missingEnforce = appNamespaces.filter((ns) => ns.enforceLevel === 'unset');
        const nonCompliantCount = explicitlyPrivileged.length + missingEnforce.length;

        if (nonCompliantCount > maxNamespacesWithoutPsaEnforce) {
          const privNames = explicitlyPrivileged.slice(0, 5).map((n) => n.name);
          const unsetNames = missingEnforce.slice(0, 5).map((n) => n.name);
          findings.push({
            moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
            controlId: 'K8S-PSA-001',
            title: `Pod Security Admission Not Enforced on ${nonCompliantCount}/${appNamespaces.length} Application Namespace(s)`,
            severity: explicitlyPrivileged.length > 0 ? 'High' : 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [ev.evidenceId],
            evidenceSource: sourceLabel,
            technicalExplanation: `Application namespace PSA audit on ${clusterLabel} found ${explicitlyPrivileged.length} explicitly set to 'privileged'${privNames.length ? ` [${privNames.join(', ')}]` : ''} and ${missingEnforce.length} with missing pod-security.kubernetes.io/enforce label${unsetNames.length ? ` [${unsetNames.join(', ')}]` : ''} (threshold: ${maxNamespacesWithoutPsaEnforce}).${truncationNote} ${honestyNote}`,
            riskAndImpact:
              'Unlabeled or privileged application namespaces permit container breakout configurations unless blocked by an external admission webhook.',
            remediationGuidance:
              'Apply pod-security.kubernetes.io/enforce=restricted (or baseline where documented) on all non-system application namespaces.',
            confidence: 'High',
            benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.1', 'NSA/CISA Kubernetes Hardening Guide'],
          });
        } else {
          findings.push({
            moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
            controlId: 'K8S-PSA-001',
            title: `Pod Security Admission Enforced Across ${appNamespaces.length} Application Namespace(s)`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [ev.evidenceId],
            evidenceSource: sourceLabel,
            technicalExplanation: `All ${appNamespaces.length} audited non-system namespace(s) on ${clusterLabel} configure pod-security.kubernetes.io/enforce at baseline or restricted.${truncationNote} ${honestyNote}`,
            riskAndImpact: 'Namespace admission labels prevent insecure pod specifications from being scheduled.',
            remediationGuidance: 'Progress baseline namespaces toward restricted where application requirements permit.',
            confidence: 'High',
            benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.1'],
          });
        }
      }
    }

    // Workload checks K8S-PSA-002..005
    if (data.workloads === null) {
      const missingControls: Array<{ id: string; title: string; bm: string }> = [
        {
          id: 'K8S-PSA-002',
          title: 'Privileged Containers & Privilege Escalation Evidence Not Collected',
          bm: 'CIS Kubernetes Benchmark 5.2.2, 5.2.6',
        },
        {
          id: 'K8S-PSA-003',
          title: 'Host Namespace & hostPath Volume Exposure Evidence Not Collected',
          bm: 'CIS Kubernetes Benchmark 5.2.3, 5.2.4, 5.2.5',
        },
        {
          id: 'K8S-PSA-004',
          title: 'Non-Root, Read-Only RootFS, Capabilities & Seccomp Evidence Not Collected',
          bm: 'CIS Kubernetes Benchmark 5.2.7, 5.2.8, 5.7.2',
        },
        {
          id: 'K8S-PSA-005',
          title: 'Container Resource Limits & Requests Evidence Not Collected',
          bm: 'NSA/CISA Kubernetes Hardening Guide',
        },
      ];
      for (const mc of missingControls) {
        findings.push({
          moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
          controlId: mc.id,
          title: mc.title,
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Offline evidence for ${clusterLabel} omitted modules.podSecurity.workloads. Workload securityContext posture cannot be assumed compliant. ${honestyNote}`,
          riskAndImpact: 'Missing workload spec metadata prevents detection of privileged containers and container escape paths.',
          remediationGuidance: 'Export sanitized workload pod securityContext summaries via collectors/kubernetes/sovaeye-k8s-collector.sh.',
          confidence: 'High',
          benchmarkMapping: [mc.bm],
        });
      }
      return findings;
    }

    const appWorkloads = data.workloads.filter((w) => !w.isSystemNamespace);
    if (appWorkloads.length === 0) {
      for (const id of ['K8S-PSA-002', 'K8S-PSA-003', 'K8S-PSA-004', 'K8S-PSA-005']) {
        findings.push({
          moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
          controlId: id,
          title: 'No Non-System Workloads Observed in Collected Scope',
          severity: 'Informational',
          resultStatus: 'not_applicable',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Zero non-system workloads were present in the collected workload inventory on ${clusterLabel} (${data.workloads.length} system workload(s) excluded). ${honestyNote}`,
          riskAndImpact: 'Application workload hardening checks do not apply when no application workloads exist in scope.',
          remediationGuidance: 'Re-run against application namespaces once workloads are deployed.',
          confidence: 'High',
          benchmarkMapping: ['Kubernetes Pod Security Standards'],
        });
      }
      return findings;
    }

    // ------------------------------------------------------------------
    // K8S-PSA-002: Privileged Containers & allowPrivilegeEscalation
    // Explicitly distinguishes explicitly insecure (true) vs unset (null)
    // ------------------------------------------------------------------
    const privilegedContainers: string[] = [];
    const explicitEscalationContainers: string[] = [];
    const unsetEscalationContainers: string[] = [];

    for (const w of appWorkloads) {
      for (const c of w.containers) {
        const ref = `${w.namespace}/${w.name}:${c.name}`;
        if (c.privileged === true) privilegedContainers.push(ref);
        if (c.allowPrivilegeEscalation === true) explicitEscalationContainers.push(ref);
        else if (c.allowPrivilegeEscalation === null) unsetEscalationContainers.push(ref);
      }
    }

    if (privilegedContainers.length > 0 || explicitEscalationContainers.length > 0) {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-002',
        title: `Privileged Containers (${privilegedContainers.length}) or Explicit Privilege Escalation (${explicitEscalationContainers.length}) Detected`,
        severity: privilegedContainers.length > 0 ? 'Critical' : 'High',
        resultStatus: 'fail',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Application workloads on ${clusterLabel} contain explicitly insecure settings: ${privilegedContainers.length} privileged container(s) [${privilegedContainers.slice(0, 5).join(', ')}], ${explicitEscalationContainers.length} container(s) with allowPrivilegeEscalation=true [${explicitEscalationContainers.slice(0, 5).join(', ')}], and ${unsetEscalationContainers.length} container(s) with allowPrivilegeEscalation omitted (Kubernetes defaults to true).${truncationNote} ${honestyNote}`,
        riskAndImpact:
          'Privileged containers have nearly full host kernel/device access, enabling trivial container breakout to the underlying node.',
        remediationGuidance:
          'Set securityContext.privileged: false and securityContext.allowPrivilegeEscalation: false on every application container.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.2, 5.2.6'],
      });
    } else if (unsetEscalationContainers.length > 0) {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-002',
        title: `allowPrivilegeEscalation Missing (Unset) on ${unsetEscalationContainers.length} Container(s)`,
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `No privileged containers or explicit allowPrivilegeEscalation=true flags were observed on ${clusterLabel}, but ${unsetEscalationContainers.length} container(s) [${unsetEscalationContainers.slice(0, 5).join(', ')}] omit allowPrivilegeEscalation (missing configuration defaults to allowing privilege escalation in Kubernetes).${truncationNote} ${honestyNote}`,
        riskAndImpact:
          'Omitting allowPrivilegeEscalation permits setuid/setgid binaries inside the container image to elevate privileges.',
        remediationGuidance:
          'Explicitly set securityContext.allowPrivilegeEscalation: false across all container specs.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.6'],
      });
    } else {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-002',
        title: 'All Audited Application Containers Block Privileged Mode & Privilege Escalation',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `All audited application containers across ${appWorkloads.length} workload(s) on ${clusterLabel} disable privileged mode and explicitly set allowPrivilegeEscalation=false.${truncationNote} ${honestyNote}`,
        riskAndImpact: 'Container breakout and setuid privilege escalation surface is reduced.',
        remediationGuidance: 'Maintain restricted Pod Security Admission enforcement to prevent regressions.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.2, 5.2.6'],
      });
    }

    // ------------------------------------------------------------------
    // K8S-PSA-003: Host Namespaces (hostNetwork/hostPID/hostIPC) & hostPath Volumes
    // ------------------------------------------------------------------
    const hostNsViolations: string[] = [];
    const hostPathViolations: string[] = [];

    for (const w of appWorkloads) {
      const ref = `${w.namespace}/${w.name}`;
      const flags = [
        w.hostNetwork === true ? 'hostNetwork' : null,
        w.hostPID === true ? 'hostPID' : null,
        w.hostIPC === true ? 'hostIPC' : null,
      ].filter(Boolean);
      if (flags.length > 0) hostNsViolations.push(`${ref} (${flags.join('+')})`);
      if (w.hostPathVolumes.length > 0) {
        hostPathViolations.push(`${ref} (${w.hostPathVolumes.slice(0, 3).join(', ')})`);
      }
    }

    if (hostNsViolations.length > 0 || hostPathViolations.length > 0) {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-003',
        title: `Host Namespace Sharing (${hostNsViolations.length}) or hostPath Mounts (${hostPathViolations.length}) Detected`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Detected node isolation bypasses in application workloads on ${clusterLabel}: host namespaces [${hostNsViolations.slice(0, 5).join('; ') || 'none'}], hostPath mounts [${hostPathViolations.slice(0, 5).join('; ') || 'none'}].${truncationNote} ${honestyNote}`,
        riskAndImpact:
          'Sharing hostPID/hostIPC/hostNetwork or mounting node directories via hostPath lets compromised pods inspect host processes, sniff node traffic, or read kubelet credentials.',
        remediationGuidance:
          'Disable hostNetwork, hostPID, and hostIPC on application workloads and replace hostPath volumes with CSI PersistentVolumeClaims or emptyDir.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.3, 5.2.4, 5.2.5'],
      });
    } else {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-003',
        title: 'No Host Namespace Sharing or hostPath Volumes in Audited Application Workloads',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `All ${appWorkloads.length} audited application workload(s) on ${clusterLabel} avoid hostNetwork, hostPID, hostIPC, and hostPath volume mounts.${truncationNote} ${honestyNote}`,
        riskAndImpact: 'Pod network, process, IPC, and filesystem namespaces remain isolated from worker nodes.',
        remediationGuidance: 'Retain baseline/restricted Pod Security Admission to block future host namespace requests.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.3, 5.2.4, 5.2.5'],
      });
    }

    // ------------------------------------------------------------------
    // K8S-PSA-004: Non-Root, Read-Only RootFS, Dangerous Capabilities & Seccomp
    // Explicitly distinguishes explicitly insecure vs missing securityContext fields
    // ------------------------------------------------------------------
    const explicitInsecureHardening: string[] = [];
    const missingHardening: string[] = [];

    for (const w of appWorkloads) {
      for (const c of w.containers) {
        const ref = `${w.namespace}/${w.name}:${c.name}`;
        const effectiveNonRoot = c.runAsNonRoot ?? w.podRunAsNonRoot;
        const effectiveSeccomp = c.seccompProfileType ?? w.podSeccompProfileType;
        const dangerousCaps = c.addedCapabilities.filter((cap) =>
          DANGEROUS_LINUX_CAPABILITIES.has(cap)
        );

        if (c.runAsUser === 0 || effectiveNonRoot === false) {
          explicitInsecureHardening.push(`${ref} (root/runAsNonRoot=false)`);
        } else if (effectiveNonRoot === null) {
          missingHardening.push(`${ref} (runAsNonRoot unset)`);
        }

        if (dangerousCaps.length > 0) {
          explicitInsecureHardening.push(`${ref} (caps: ${dangerousCaps.join(',')})`);
        } else if (c.dropsAllCapabilities === false) {
          explicitInsecureHardening.push(`${ref} (does not drop ALL capabilities)`);
        } else if (c.dropsAllCapabilities === null) {
          missingHardening.push(`${ref} (capabilities.drop unset)`);
        }

        if (effectiveSeccomp && effectiveSeccomp.toLowerCase() === 'unconfined') {
          explicitInsecureHardening.push(`${ref} (seccomp=Unconfined)`);
        } else if (!effectiveSeccomp) {
          missingHardening.push(`${ref} (seccompProfile unset)`);
        }

        if (c.readOnlyRootFilesystem === false) {
          explicitInsecureHardening.push(`${ref} (readOnlyRootFilesystem=false)`);
        } else if (c.readOnlyRootFilesystem === null) {
          missingHardening.push(`${ref} (readOnlyRootFilesystem unset)`);
        }
      }
    }

    if (explicitInsecureHardening.length > 0) {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-004',
        title: `Insecure Container Hardening Settings Detected (${explicitInsecureHardening.length} Explicit Violation(s))`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Application containers on ${clusterLabel} contain explicitly insecure hardening settings: ${explicitInsecureHardening.slice(0, 6).join('; ')}${missingHardening.length ? ` (plus ${missingHardening.length} omitted/unset hardening attribute(s))` : ''}.${truncationNote} ${honestyNote}`,
        riskAndImpact:
          'Running containers as UID 0, retaining dangerous Linux capabilities, disabling seccomp, or permitting writable root filesystems markedly lowers container escape difficulty.',
        remediationGuidance:
          'Set runAsNonRoot: true, readOnlyRootFilesystem: true, seccompProfile.type: RuntimeDefault, and capabilities.drop: ["ALL"] on all application containers.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.7, 5.2.8, 5.2.9, 5.7.2'],
      });
    } else if (missingHardening.length > 0) {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-004',
        title: `Missing Container SecurityContext Hardening Fields (${missingHardening.length} Unset Attribute(s))`,
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `No explicitly insecure root/capability/Unconfined flags were found on ${clusterLabel}, but ${missingHardening.length} container hardening field(s) are omitted (missing configuration): ${missingHardening.slice(0, 6).join('; ')}.${truncationNote} ${honestyNote}`,
        riskAndImpact:
          'Omitted securityContext fields fall back to image defaults (which frequently execute as UID 0 with writable filesystems and default capabilities).',
        remediationGuidance:
          'Explicitly configure runAsNonRoot: true, readOnlyRootFilesystem: true, capabilities.drop: ["ALL"], and seccompProfile.type: RuntimeDefault.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.7, 5.2.8, 5.7.2'],
      });
    } else {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-004',
        title: 'Containers Enforce Non-Root, Read-Only RootFS, Dropped Capabilities & Seccomp',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `All audited application containers on ${clusterLabel} explicitly enforce runAsNonRoot, readOnlyRootFilesystem, capabilities.drop=ALL, and RuntimeDefault/Localhost seccomp profiles.${truncationNote} ${honestyNote}`,
        riskAndImpact: 'Defense-in-depth container runtime constraints adhere to Kubernetes Restricted Pod Security Standards.',
        remediationGuidance: 'Continue validating securityContext fields in CI/CD policy-as-code gates.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 5.2.7, 5.2.8, 5.7.2'],
      });
    }

    // ------------------------------------------------------------------
    // K8S-PSA-005: Container CPU & Memory Limits / Requests
    // ------------------------------------------------------------------
    const missingLimits: string[] = [];
    const unknownLimits: string[] = [];
    for (const w of appWorkloads) {
      for (const c of w.containers) {
        const ref = `${w.namespace}/${w.name}:${c.name}`;
        if (c.hasCpuLimit === false || c.hasMemoryLimit === false) {
          missingLimits.push(ref);
        } else if (c.hasCpuLimit === null || c.hasMemoryLimit === null) {
          unknownLimits.push(ref);
        }
      }
    }

    if (missingLimits.length > 0) {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-005',
        title: `Missing CPU or Memory Resource Limits on ${missingLimits.length} Container(s)`,
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Found ${missingLimits.length} application container(s) on ${clusterLabel} without explicit CPU and/or memory limits: ${missingLimits.slice(0, 6).join(', ')}.${truncationNote} ${honestyNote}`,
        riskAndImpact:
          'Unbounded containers can exhaust node CPU or memory (noisy-neighbor / denial-of-service / OOM-killer eviction of critical security daemons).',
        remediationGuidance:
          'Define explicit resources.requests and resources.limits (CPU and memory) for all containers and enforce namespace LimitRange/ResourceQuota policies.',
        confidence: 'High',
        benchmarkMapping: ['NSA/CISA Kubernetes Hardening Guide'],
      });
    } else if (unknownLimits.length > 0) {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-005',
        title: 'Container Resource Limit Metadata Incomplete',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Resource limit flags (hasCpuLimit/hasMemoryLimit) were not collected for ${unknownLimits.length} container(s) on ${clusterLabel}. ${honestyNote}`,
        riskAndImpact: 'Resource exhaustion risk cannot be assessed without container resource limit metadata.',
        remediationGuidance: 'Include hasCpuLimit and hasMemoryLimit booleans in modules.podSecurity.workloads.',
        confidence: 'Medium',
        benchmarkMapping: ['NSA/CISA Kubernetes Hardening Guide'],
      });
    } else {
      findings.push({
        moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
        controlId: 'K8S-PSA-005',
        title: 'All Audited Application Containers Define CPU & Memory Limits',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `All audited application containers across ${appWorkloads.length} workload(s) on ${clusterLabel} explicitly define CPU and memory limits.${truncationNote} ${honestyNote}`,
        riskAndImpact: 'Resource quotas and limits bound container resource consumption against local DoS.',
        remediationGuidance: 'Pair container limits with namespace ResourceQuota and LimitRange defaults.',
        confidence: 'High',
        benchmarkMapping: ['NSA/CISA Kubernetes Hardening Guide'],
      });
    }

    return findings;
  },
};
