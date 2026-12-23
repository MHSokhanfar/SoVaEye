import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_K8S_ADMISSION_PLUGINS,
  buildKubernetesSectionEvidence,
  checkKubernetesClusterScopeMatch,
  parseAndValidateKubernetesOfflineBundle,
  type KubernetesBundleScopeMetadata,
  type KubernetesClusterMetadata,
} from './bundleSchema.ts';

export const K8S_APISERVER_CONTROL_PLANE_MODULE_ID = 'k8s_apiserver_control_plane';
export const K8S_APISERVER_FLAGS_EVIDENCE_ID = 'k8s_apiserver_flags';

export type EncryptionProviderType =
  | 'kms_v2'
  | 'kms_v1'
  | 'aesgcm'
  | 'aescbc'
  | 'secretbox'
  | 'identity_only'
  | 'provider_managed_kms'
  | 'unknown';

export interface NormalizedApiServerEvidence {
  readonly status: string;
  readonly sourceKind: 'static_pod_manifest' | 'provider_control_plane_metadata' | 'unknown';
  readonly anonymousAuthEnabled: boolean | null;
  readonly authorizationModes: readonly string[] | null;
  readonly tokenAuthFileEnabled: boolean | null;
  readonly basicAuthFileEnabled: boolean | null;
  readonly insecurePortEnabled: boolean | null;
  readonly insecureBindAddress: string | null;
  readonly publicEndpointExposed: boolean | null;
  readonly publicEndpointAuthorizedCidrsRestricted: boolean | null;
  readonly enabledAdmissionPlugins: readonly string[] | null;
  readonly disabledAdmissionPlugins: readonly string[] | null;
  readonly auditPolicyConfigured: boolean | null;
  readonly auditLogPathConfigured: boolean | null;
  readonly auditLogMaxAgeDays: number | null;
  readonly auditLogMaxBackup: number | null;
  readonly tlsMinVersion: string | null;
  readonly tlsStrongCiphersOnly: boolean | null;
  readonly clientCaConfigured: boolean | null;
  readonly kubeletCertificateAuthorityConfigured: boolean | null;
  readonly encryptionProviderConfigured: boolean | null;
  readonly encryptionProviderType: EncryptionProviderType;
  readonly encryptionAtRestEffectivenessVerified: boolean | null;
  readonly flagsTruncated: boolean;
}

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

function asNullableStrList(v: unknown, maxItems = MAX_K8S_ADMISSION_PLUGINS): string[] | null {
  if (!Array.isArray(v)) return null;
  return v
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, maxItems)
    .map((item) => item.trim().slice(0, 64));
}

function normalizeEncryptionProviderType(raw: unknown): EncryptionProviderType {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (v === 'kms_v2' || v === 'kmsv2' || v === 'kms:v2') return 'kms_v2';
  if (v === 'kms_v1' || v === 'kmsv1' || v === 'kms') return 'kms_v1';
  if (v === 'aesgcm' || v === 'aes_gcm') return 'aesgcm';
  if (v === 'aescbc' || v === 'aes_cbc') return 'aescbc';
  if (v === 'secretbox') return 'secretbox';
  if (v === 'identity_only' || v === 'identity' || v === 'none' || v === 'plaintext') {
    return 'identity_only';
  }
  if (v === 'provider_managed_kms' || v === 'managed_kms') return 'provider_managed_kms';
  return 'unknown';
}

export function normalizeApiServerSection(raw: Record<string, unknown>): NormalizedApiServerEvidence {
  const sourceKindRaw = asNullableStr(raw.sourceKind, 48);
  const sourceKind: NormalizedApiServerEvidence['sourceKind'] =
    sourceKindRaw === 'static_pod_manifest' || sourceKindRaw === 'provider_control_plane_metadata'
      ? sourceKindRaw
      : 'unknown';

  const rawEnabledPlugins = Array.isArray(raw.enabledAdmissionPlugins)
    ? raw.enabledAdmissionPlugins
    : null;
  const rawDisabledPlugins = Array.isArray(raw.disabledAdmissionPlugins)
    ? raw.disabledAdmissionPlugins
    : null;

  return {
    status: asNullableStr(raw.status, 32) ?? 'ok',
    sourceKind,
    anonymousAuthEnabled: asNullableBool(raw.anonymousAuthEnabled),
    authorizationModes: asNullableStrList(raw.authorizationModes, 16),
    tokenAuthFileEnabled: asNullableBool(raw.tokenAuthFileEnabled),
    basicAuthFileEnabled: asNullableBool(raw.basicAuthFileEnabled),
    insecurePortEnabled: asNullableBool(raw.insecurePortEnabled),
    insecureBindAddress: asNullableStr(raw.insecureBindAddress, 64),
    publicEndpointExposed: asNullableBool(raw.publicEndpointExposed),
    publicEndpointAuthorizedCidrsRestricted: asNullableBool(
      raw.publicEndpointAuthorizedCidrsRestricted
    ),
    enabledAdmissionPlugins: asNullableStrList(rawEnabledPlugins),
    disabledAdmissionPlugins: asNullableStrList(rawDisabledPlugins),
    auditPolicyConfigured: asNullableBool(raw.auditPolicyConfigured),
    auditLogPathConfigured: asNullableBool(raw.auditLogPathConfigured),
    auditLogMaxAgeDays: asNullableInt(raw.auditLogMaxAgeDays),
    auditLogMaxBackup: asNullableInt(raw.auditLogMaxBackup),
    tlsMinVersion: asNullableStr(raw.tlsMinVersion, 32),
    tlsStrongCiphersOnly: asNullableBool(raw.tlsStrongCiphersOnly),
    clientCaConfigured: asNullableBool(raw.clientCaConfigured),
    kubeletCertificateAuthorityConfigured: asNullableBool(
      raw.kubeletCertificateAuthorityConfigured
    ),
    encryptionProviderConfigured: asNullableBool(raw.encryptionProviderConfigured),
    encryptionProviderType: normalizeEncryptionProviderType(raw.encryptionProviderType),
    encryptionAtRestEffectivenessVerified: asNullableBool(
      raw.encryptionAtRestEffectivenessVerified
    ),
    flagsTruncated:
      raw.flagsTruncated === true ||
      (rawEnabledPlugins !== null && rawEnabledPlugins.length > MAX_K8S_ADMISSION_PLUGINS) ||
      (rawDisabledPlugins !== null && rawDisabledPlugins.length > MAX_K8S_ADMISSION_PLUGINS),
  };
}

function isModernTlsVersion(tlsVersion: string | null): 'strong' | 'weak' | 'unknown' {
  if (!tlsVersion) return 'unknown';
  const v = tlsVersion.trim().toLowerCase().replace(/[\s_-]+/g, '');
  if (v.includes('13') || v.includes('versiontls13') || v.includes('12') || v.includes('versiontls12')) {
    return 'strong';
  }
  if (v.includes('10') || v.includes('11') || v.includes('ssl')) {
    return 'weak';
  }
  return 'unknown';
}

export const k8sApiServerControlPlaneModule: ExecutableAssessmentModule = {
  id: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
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
            evidenceId: K8S_APISERVER_FLAGS_EVIDENCE_ID,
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
            evidenceId: K8S_APISERVER_FLAGS_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = bundle.modules.apiServer;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_APISERVER_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Kubernetes bundle does not contain modules.apiServer evidence. Missing evidence cannot be evaluated as PASS.',
            evidenceId: K8S_APISERVER_FLAGS_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const normalized = normalizeApiServerSection(rawSection as Record<string, unknown>);
    const { evidence, collectionErrors } = buildKubernetesSectionEvidence({
      context,
      bundle,
      evidenceType: K8S_APISERVER_FLAGS_EVIDENCE_ID,
      sectionName: 'apiServer',
      sectionData: normalized as unknown as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [K8S_APISERVER_FLAGS_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [K8S_APISERVER_FLAGS_EVIDENCE_ID],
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
    const data = content.section as unknown as NormalizedApiServerEvidence;

    const minAuditMaxAgeDaysRaw = Number(context.moduleSettings?.minAuditLogMaxAgeDays ?? 30);
    const minAuditMaxAgeDays =
      Number.isFinite(minAuditMaxAgeDaysRaw) && minAuditMaxAgeDaysRaw >= 1
        ? Math.min(3650, Math.floor(minAuditMaxAgeDaysRaw))
        : 30;

    const sourceLabel = `offline_bundle:${String(content.schemaId)}@${String(content.schemaVersion)}`;
    const clusterLabel = `${cluster.clusterName} (${cluster.distributionDisplayName})`;
    const honestyNote =
      'Evaluated from sanitized offline Kubernetes control-plane configuration metadata only; live API server probes and runtime enforcement are not executed.';
    const truncationNote =
      data.flagsTruncated || scope.truncatedSections.includes('apiServer')
        ? ' Collection truncation was reported for modules.apiServer; uncollected flags cannot be assumed compliant.'
        : '';

    const findings: AssessmentControlFindingDraft[] = [];

    // ------------------------------------------------------------------
    // K8S-API-001: Anonymous Authentication & Authorization Mode
    // ------------------------------------------------------------------
    const hasAuthInfo =
      data.anonymousAuthEnabled !== null ||
      data.authorizationModes !== null ||
      data.tokenAuthFileEnabled !== null ||
      data.basicAuthFileEnabled !== null;

    if (!hasAuthInfo) {
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-001',
        title: 'API Server Authentication & Authorization Mode Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Offline evidence for ${clusterLabel} did not include anonymous-auth or authorization-mode metadata.${truncationNote} ${honestyNote}`,
        riskAndImpact:
          'Without API server authentication and authorization mode evidence, anonymous access or AlwaysAllow bypasses cannot be ruled out.',
        remediationGuidance:
          'Collect sanitized kube-apiserver flags or managed control-plane authentication metadata and re-run assessment.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.1, 1.2.6, 1.2.7'],
      });
    } else {
      const modesLower = (data.authorizationModes ?? []).map((m) => m.toLowerCase());
      const hasAlwaysAllow = modesLower.includes('alwaysallow');
      const hasRbac = modesLower.includes('rbac');
      const issues: string[] = [];
      let critical = false;

      if (hasAlwaysAllow) {
        issues.push('authorization-mode includes AlwaysAllow');
        critical = true;
      }
      if (data.authorizationModes !== null && !hasRbac) {
        issues.push(`RBAC missing from authorization-mode (${data.authorizationModes.join(',') || 'empty'})`);
        critical = true;
      }
      if (data.anonymousAuthEnabled === true) {
        issues.push('--anonymous-auth=true is enabled');
      }
      if (data.basicAuthFileEnabled === true) {
        issues.push('deprecated --basic-auth-file is enabled');
        critical = true;
      }
      if (data.tokenAuthFileEnabled === true) {
        issues.push('static --token-auth-file is enabled');
      }

      if (issues.length > 0) {
        findings.push({
          moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
          controlId: 'K8S-API-001',
          title: 'Insecure Kubernetes API Server Authentication or Authorization Mode',
          severity: critical ? 'Critical' : 'High',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `API server configuration on ${clusterLabel} failed authentication/authorization hardening: ${issues.join('; ')}.${truncationNote} ${honestyNote}`,
          riskAndImpact:
            'AlwaysAllow bypasses RBAC entirely; anonymous authentication or static token/basic-auth files expose cluster control plane APIs to unauthorized access.',
          remediationGuidance:
            'Enforce --anonymous-auth=false, set --authorization-mode=Node,RBAC (never AlwaysAllow), and remove --basic-auth-file and --token-auth-file.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.1, 1.2.2, 1.2.6, 1.2.7'],
        });
      } else if (data.anonymousAuthEnabled === null || data.authorizationModes === null) {
        findings.push({
          moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
          controlId: 'K8S-API-001',
          title: 'Partial API Server Authentication / Authorization Metadata',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Only partial authentication/authorization flags were collected on ${clusterLabel} (anonymousAuthEnabled=${String(data.anonymousAuthEnabled)}, authorizationModes=${data.authorizationModes ? data.authorizationModes.join(',') : 'missing'}). ${honestyNote}`,
          riskAndImpact:
            'Missing authentication or authorization mode fields prevent confirming full control-plane access enforcement.',
          remediationGuidance:
            'Include both anonymousAuthEnabled and authorizationModes in the offline control-plane export.',
          confidence: 'Medium',
          benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.1, 1.2.7'],
        });
      } else {
        findings.push({
          moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
          controlId: 'K8S-API-001',
          title: 'API Server Disables Anonymous Auth & Enforces RBAC Authorization',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Control plane metadata for ${clusterLabel} reports --anonymous-auth=false, authorization modes [${data.authorizationModes.join(', ')}] without AlwaysAllow, and no static basic/token auth files.${truncationNote} ${honestyNote}`,
          riskAndImpact: 'All API requests must authenticate and pass RBAC authorization checks.',
          remediationGuidance: 'Retain strict RBAC + Node authorization modes and audit anonymous bindings periodically.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.1, 1.2.6, 1.2.7'],
        });
      }
    }

    // ------------------------------------------------------------------
    // K8S-API-002: Admission Controllers Posture
    // ------------------------------------------------------------------
    if (data.enabledAdmissionPlugins === null && data.disabledAdmissionPlugins === null) {
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-002',
        title: 'API Server Admission Controller Metadata Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Offline bundle for ${clusterLabel} did not provide enabledAdmissionPlugins or disabledAdmissionPlugins.${truncationNote} ${honestyNote}`,
        riskAndImpact:
          'Without admission plugin evidence, PodSecurity, NodeRestriction, and ServiceAccount enforcement cannot be confirmed.',
        remediationGuidance:
          'Export --enable-admission-plugins and --disable-admission-plugins metadata (or provider equivalent).',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.10, 1.2.12, 1.2.14, 1.2.15'],
      });
    } else {
      const enabled = new Set((data.enabledAdmissionPlugins ?? []).map((p) => p.toLowerCase()));
      const disabled = new Set((data.disabledAdmissionPlugins ?? []).map((p) => p.toLowerCase()));
      const findingsIssues: string[] = [];

      if (enabled.has('alwaysadmit')) {
        findingsIssues.push('AlwaysAdmit plugin is enabled (bypasses admission controls)');
      }
      if (disabled.has('noderestriction') || (data.enabledAdmissionPlugins && !enabled.has('noderestriction'))) {
        findingsIssues.push('NodeRestriction admission plugin is not enabled');
      }
      if (disabled.has('podsecurity')) {
        findingsIssues.push('PodSecurity admission plugin is explicitly disabled');
      }
      if (disabled.has('serviceaccount')) {
        findingsIssues.push('ServiceAccount admission plugin is disabled');
      }
      if (disabled.has('namespacelifecycle')) {
        findingsIssues.push('NamespaceLifecycle admission plugin is disabled');
      }

      if (findingsIssues.length > 0) {
        findings.push({
          moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
          controlId: 'K8S-API-002',
          title: 'Weak or Missing Kubernetes Admission Control Plugins',
          severity: enabled.has('alwaysadmit') ? 'Critical' : 'High',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Admission plugin configuration on ${clusterLabel} reports gaps: ${findingsIssues.join('; ')}.${truncationNote} ${honestyNote}`,
          riskAndImpact:
            'Missing NodeRestriction or PodSecurity admission plugins allow compromised kubelets or workloads to escalate privileges or bypass pod security standards.',
          remediationGuidance:
            'Enable NodeRestriction and PodSecurity admission plugins, remove AlwaysAdmit, and ensure ServiceAccount and NamespaceLifecycle remain active.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.10, 1.2.14, 1.2.15'],
        });
      } else {
        findings.push({
          moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
          controlId: 'K8S-API-002',
          title: 'Core Security Admission Plugins Enabled (NodeRestriction & PodSecurity)',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Control plane metadata on ${clusterLabel} enables core security admission plugins [${(data.enabledAdmissionPlugins ?? []).join(', ')}] with AlwaysAdmit absent and no critical plugins disabled.${truncationNote} ${honestyNote}`,
          riskAndImpact: 'Admission plugins enforce baseline node isolation and pod security admission policy checks.',
          remediationGuidance: 'Maintain NodeRestriction and PodSecurity admission plugins across control-plane upgrades.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.10, 1.2.14, 1.2.15'],
        });
      }
    }

    // ------------------------------------------------------------------
    // K8S-API-003: API Server Audit Logging Policy & Retention
    // ------------------------------------------------------------------
    if (data.auditPolicyConfigured === null && data.auditLogPathConfigured === null) {
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-003',
        title: 'API Server Audit Logging Configuration Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Audit policy and audit log path metadata were not supplied for ${clusterLabel}. ${honestyNote}`,
        riskAndImpact:
          'Unverified control-plane audit logging creates blind spots during incident response and unauthorized RBAC/Secret access investigations.',
        remediationGuidance:
          'Export control-plane audit policy configuration (--audit-policy-file / managed audit logging status) in the offline bundle.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.19, 1.2.20, 1.2.21'],
      });
    } else if (data.auditPolicyConfigured === false || data.auditLogPathConfigured === false) {
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-003',
        title: 'Kubernetes API Server Audit Logging Disabled or Incomplete',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Audit logging on ${clusterLabel} is not fully configured (auditPolicyConfigured=${String(data.auditPolicyConfigured)}, auditLogPathConfigured=${String(data.auditLogPathConfigured)}). ${honestyNote}`,
        riskAndImpact:
          'Control-plane actions (RBAC modifications, exec sessions, Secret metadata access) will not be recorded for detection or forensics.',
        remediationGuidance:
          'Configure --audit-policy-file and --audit-log-path (or enable managed control-plane audit log export to SIEM) with retention >= 30 days.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.19, 1.2.20'],
      });
    } else if (data.auditLogMaxAgeDays !== null && data.auditLogMaxAgeDays < minAuditMaxAgeDays) {
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-003',
        title: `API Server Audit Log Retention (${data.auditLogMaxAgeDays}d) Below Policy Minimum (${minAuditMaxAgeDays}d)`,
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Audit logging is enabled on ${clusterLabel}, but --audit-log-maxage=${data.auditLogMaxAgeDays} days is below the configured minimum of ${minAuditMaxAgeDays} days. ${honestyNote}`,
        riskAndImpact: 'Short audit retention windows risk losing forensic trails before intrusion discovery.',
        remediationGuidance: `Increase --audit-log-maxage to at least ${minAuditMaxAgeDays} days and forward audit logs to immutable external SIEM storage.`,
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.20'],
      });
    } else {
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-003',
        title: 'Kubernetes API Server Audit Logging Policy Configured',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Audit policy and log destination are configured on ${clusterLabel}${data.auditLogMaxAgeDays !== null ? ` (maxAge=${data.auditLogMaxAgeDays}d)` : ''}. Live SIEM ingestion delivery is not verified offline. ${honestyNote}`,
        riskAndImpact: 'API server audit events are configured for recording.',
        remediationGuidance: 'Verify out-of-band SIEM delivery and ensure audit policy excludes raw Secret payloads.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.19, 1.2.20'],
      });
    }

    // ------------------------------------------------------------------
    // K8S-API-004: Endpoint Exposure & TLS / Client-CA Hardening
    // ------------------------------------------------------------------
    const hasTlsOrExposureInfo =
      data.insecurePortEnabled !== null ||
      data.publicEndpointExposed !== null ||
      data.tlsMinVersion !== null ||
      data.clientCaConfigured !== null;

    if (!hasTlsOrExposureInfo) {
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-004',
        title: 'API Server Endpoint Exposure & TLS Metadata Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `No endpoint exposure, insecure-port, TLS minimum version, or client-CA flags were supplied for ${clusterLabel}. ${honestyNote}`,
        riskAndImpact:
          'Publicly exposed control planes or weak TLS ciphers cannot be excluded without endpoint and TLS configuration evidence.',
        remediationGuidance:
          'Include endpoint exposure, tlsMinVersion, and clientCaConfigured metadata in the offline bundle.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.17, 1.2.24, 1.2.25'],
      });
    } else {
      const tlsIssues: string[] = [];
      let critical = false;
      if (data.insecurePortEnabled === true) {
        tlsIssues.push('insecure cleartext API port is enabled');
        critical = true;
      }
      if (
        data.insecureBindAddress &&
        data.insecureBindAddress !== '127.0.0.1' &&
        data.insecureBindAddress !== 'localhost'
      ) {
        tlsIssues.push(`insecure-bind-address=${data.insecureBindAddress}`);
        critical = true;
      }
      if (
        data.publicEndpointExposed === true &&
        data.publicEndpointAuthorizedCidrsRestricted !== true
      ) {
        tlsIssues.push('public control-plane endpoint exposed without authorized CIDR allowlists');
      }
      const tlsStatus = isModernTlsVersion(data.tlsMinVersion);
      if (tlsStatus === 'weak') {
        tlsIssues.push(`weak TLS minimum version (${data.tlsMinVersion})`);
      }
      if (data.tlsStrongCiphersOnly === false) {
        tlsIssues.push('weak TLS cipher suites permitted');
      }
      if (data.clientCaConfigured === false) {
        tlsIssues.push('--client-ca-file is not configured');
      }

      if (tlsIssues.length > 0) {
        findings.push({
          moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
          controlId: 'K8S-API-004',
          title: 'Insecure API Server Endpoint Exposure or Weak TLS Posture',
          severity: critical ? 'Critical' : 'High',
          resultStatus: 'fail',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Control-plane exposure/TLS checks on ${clusterLabel} detected: ${tlsIssues.join('; ')}. ${honestyNote}`,
          riskAndImpact:
            'Unrestricted internet API endpoints or weak TLS/insecure ports expose the cluster control plane to brute force, protocol downgrade, and zero-day API exploits.',
          remediationGuidance:
            'Disable any insecure port, restrict API server access to private networks or strict authorized CIDR ranges, enforce TLS 1.2+ with modern AEAD ciphers, and require --client-ca-file.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.17, 1.2.24, 1.2.25, 1.2.30'],
        });
      } else {
        findings.push({
          moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
          controlId: 'K8S-API-004',
          title: 'API Server Endpoint Exposure Restricted & Modern TLS Metadata Configured',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: sourceLabel,
          technicalExplanation: `Control plane metadata for ${clusterLabel} confirms no insecure port, restricted endpoint exposure (publicEndpointExposed=${String(data.publicEndpointExposed)}, cidrRestricted=${String(data.publicEndpointAuthorizedCidrsRestricted)}), TLS minimum version ${data.tlsMinVersion ?? 'managed default'}, and client-CA enabled. Live TLS handshake verification is not performed offline. ${honestyNote}`,
          riskAndImpact: 'Control-plane transport configuration follows TLS and network exposure hardening baselines.',
          remediationGuidance: 'Continue restricting API server CIDRs and rotating control-plane TLS certificates.',
          confidence: 'High',
          benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.24, 1.2.25, 1.2.30'],
        });
      }
    }

    // ------------------------------------------------------------------
    // K8S-API-005: etcd Encryption-at-Rest Provider Metadata
    // Explicitly distinguishes configured flag vs verified encryption effectiveness!
    // ------------------------------------------------------------------
    if (data.encryptionProviderConfigured === null) {
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-005',
        title: 'etcd Encryption-at-Rest Provider Configuration Not Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Offline evidence for ${clusterLabel} did not report --encryption-provider-config or managed KMS envelope encryption metadata. ${honestyNote}`,
        riskAndImpact:
          'Without encryption provider metadata, it is unknown whether Kubernetes Secrets stored in etcd are configured for envelope encryption.',
        remediationGuidance:
          'Export sanitized encryption provider type metadata (without key material) or managed cluster KMS configuration.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.27, 1.2.28'],
      });
    } else if (
      data.encryptionProviderConfigured === false ||
      data.encryptionProviderType === 'identity_only'
    ) {
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-005',
        title: 'Kubernetes Secrets Encryption-at-Rest Provider Not Configured (Plaintext Identity)',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Control plane metadata for ${clusterLabel} indicates encryptionProviderConfigured=${String(data.encryptionProviderConfigured)} (providerType=${data.encryptionProviderType}). Secrets in etcd are stored unencrypted (identity provider). ${honestyNote}`,
        riskAndImpact:
          'Compromise of etcd snapshots, backups, or disk volumes exposes Kubernetes Secrets in plaintext.',
        remediationGuidance:
          'Configure KMS v2 (or AES-GCM / cloud-managed KMS envelope encryption) via --encryption-provider-config, then rewrite existing Secrets and verify encryption effectiveness separately.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.27, 1.2.28'],
      });
    } else if (data.encryptionAtRestEffectivenessVerified === true) {
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-005',
        title: `etcd Encryption-at-Rest Provider Configured (${data.encryptionProviderType}) with Verification Metadata`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Control plane metadata for ${clusterLabel} reports encryption provider '${data.encryptionProviderType}' configured and explicit post-rewrite encryption verification recorded (encryptionAtRestEffectivenessVerified=true). Zero encryption key material was collected. ${honestyNote}`,
        riskAndImpact: 'Secrets encryption-at-rest configuration and verification evidence are present.',
        remediationGuidance: 'Rotate KMS/KEK keys periodically and re-encrypt Secrets after provider changes.',
        confidence: 'Medium',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.27, 1.2.28'],
      });
    } else {
      // Explicit honesty distinction: configured flag != verified encryption effectiveness!
      findings.push({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        controlId: 'K8S-API-005',
        title: `etcd Encryption-at-Rest Configured (${data.encryptionProviderType}) — Runtime Effectiveness Unverified Offline`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: sourceLabel,
        technicalExplanation: `Control plane metadata for ${clusterLabel} indicates encryption provider '${data.encryptionProviderType}' is configured, but encryptionAtRestEffectivenessVerified is ${String(data.encryptionAtRestEffectivenessVerified)}. A configuration flag alone does NOT prove existing etcd records were rewritten or encrypted at rest. ${honestyNote}`,
        riskAndImpact:
          'Secrets created before enabling EncryptionConfiguration remain unencrypted in etcd until explicitly rewritten, and misordered providers can silently fall back to identity.',
        remediationGuidance:
          'Verify provider ordering puts KMS/AES-GCM before identity, rewrite existing Secrets (kubectl get secrets -A -o json | kubectl replace -f - during an authorized maintenance window), and record independent verification evidence.',
        confidence: 'High',
        benchmarkMapping: ['CIS Kubernetes Benchmark 1.2.27, 1.2.28'],
      });
    }

    return findings;
  },
};
