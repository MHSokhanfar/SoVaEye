import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileCheck2,
  FileJson,
  Lock,
  Play,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import type {
  AssessmentControlFinding,
  AssessmentFindingResultStatus,
  AssessmentModuleDescriptor,
  AssessmentModuleExecutionResult,
  DetectedPlatformMetadata,
} from '../../infrastructure/modules/types';
import type { KubernetesBundleScopeMetadata } from '../../infrastructure/modules/kubernetes/bundleSchema';

interface OfflineKubernetesBundleValidationResponse {
  valid: boolean;
  code: string;
  message: string;
  errors: string[];
  schemaId?: string;
  schemaVersion?: string;
  sanitizedFilename?: string;
  byteLength?: number;
  sha256?: string;
  collectedAt?: string;
  stale?: boolean;
  platformMetadata?: DetectedPlatformMetadata;
  scope?: KubernetesBundleScopeMetadata;
  cluster?: {
    clusterId: string;
    clusterName: string;
    apiServerEndpoint: string | null;
    distribution: string;
    distributionDisplayName: string;
    kubernetesVersion: string | null;
    controlPlaneManaged: boolean | null;
    nodeCount: number | null;
  };
  availableSections?: string[];
  collectionErrorCount?: number;
  secretLeakRedacted?: boolean;
}

interface OfflineKubernetesAssessmentPanelProps {
  module: AssessmentModuleDescriptor;
  authToken: string | null;
  operatorId: string | null;
  onRequestAuth: () => void;
}

function buildSyntheticKubernetesSampleBundle(): string {
  const now = new Date().toISOString();
  return JSON.stringify(
    {
      schemaId: 'sovaeye.containers_kubernetes.offline_bundle',
      schemaVersion: '1.0.0',
      collector: {
        name: 'sovaeye-k8s-collector.sh',
        version: '1.1.0',
        readOnly: true,
      },
      collectedAt: now,
      scope: {
        coverageLevel: 'cluster_metadata_export',
        collectionMethod: 'synthetic_sample_reference',
        collectionSource: 'synthetic-kubeadm-v130-prod-sample',
        includedNamespaces: ['payments', 'portal', 'batch-jobs'],
        excludedSystemNamespaces: ['kube-system', 'kube-public', 'kube-node-lease'],
        runtimeEnforcementVerified: false,
        unsupportedAreas: [
          'live_api_probing',
          'secret_payload_inspection',
          'etcd_runtime_decryption',
          'cni_packet_enforcement_probing',
        ],
        limitsApplied: {
          maxNamespaces: 100,
          maxWorkloads: 150,
          maxRbacObjects: 150,
          maxOutputBytes: 491520,
          maxRuntimeSeconds: 60,
        },
        truncatedSections: [],
      },
      cluster: {
        clusterId: 'k8s-prod-eu-01',
        clusterName: 'prod-eu-k8s-01',
        apiServerEndpoint: 'https://k8s-api.prod-eu.corp.example:6443',
        distribution: 'vanilla_kubeadm',
        kubernetesVersion: 'v1.30.4',
        controlPlaneManaged: false,
        environment: 'production',
        region: 'eu-central-1',
        nodeCount: 9,
      },
      collectionErrors: [],
      modules: {
        apiServer: {
          status: 'ok',
          sourceKind: 'static_pod_manifest',
          anonymousAuthEnabled: false,
          authorizationModes: ['Node', 'RBAC'],
          tokenAuthFileEnabled: false,
          basicAuthFileEnabled: false,
          insecurePortEnabled: false,
          insecureBindAddress: null,
          publicEndpointExposed: true,
          publicEndpointAuthorizedCidrsRestricted: false,
          enabledAdmissionPlugins: ['NodeRestriction', 'PodSecurity', 'ServiceAccount'],
          disabledAdmissionPlugins: [],
          auditPolicyConfigured: true,
          auditLogPathConfigured: true,
          auditLogMaxAgeDays: 14,
          auditLogMaxBackup: 5,
          tlsMinVersion: 'VersionTLS12',
          tlsStrongCiphersOnly: true,
          clientCaConfigured: true,
          kubeletCertificateAuthorityConfigured: true,
          encryptionProviderConfigured: true,
          encryptionProviderType: 'kms_v2',
          encryptionAtRestEffectivenessVerified: false,
          flagsTruncated: false,
        },
        rbac: {
          status: 'ok',
          inventoryComplete: true,
          clusterRoles: [
            {
              kind: 'ClusterRole',
              name: 'payments-metrics-reader',
              isSystemRole: false,
              rules: [
                {
                  apiGroups: [''],
                  resources: ['pods', 'services'],
                  verbs: ['get', 'list'],
                },
              ],
            },
            {
              kind: 'ClusterRole',
              name: 'legacy-ci-deployer',
              isSystemRole: false,
              rules: [
                {
                  apiGroups: [''],
                  resources: ['secrets', 'pods/exec'],
                  verbs: ['get', 'list', 'create'],
                },
                {
                  apiGroups: ['apps'],
                  resources: ['deployments'],
                  verbs: ['*'],
                },
              ],
            },
          ],
          roles: [
            {
              kind: 'Role',
              name: 'portal-config-reader',
              namespace: 'portal',
              isSystemRole: false,
              rules: [
                {
                  apiGroups: [''],
                  resources: ['configmaps'],
                  verbs: ['get', 'list'],
                },
              ],
            },
          ],
          clusterRoleBindings: [
            {
              kind: 'ClusterRoleBinding',
              name: 'platform-breakglass-admin',
              roleKind: 'ClusterRole',
              roleName: 'cluster-admin',
              isSystemBinding: false,
              subjects: [
                {
                  kind: 'Group',
                  name: 'k8s-platform-breakglass',
                  namespace: null,
                },
              ],
            },
            {
              kind: 'ClusterRoleBinding',
              name: 'legacy-ops-cluster-admin',
              roleKind: 'ClusterRole',
              roleName: 'cluster-admin',
              isSystemBinding: false,
              subjects: [
                {
                  kind: 'User',
                  name: 'legacy-automation-bot',
                  namespace: null,
                },
              ],
            },
          ],
          roleBindings: [
            {
              kind: 'RoleBinding',
              name: 'portal-reader-binding',
              namespace: 'portal',
              roleKind: 'Role',
              roleName: 'portal-config-reader',
              isSystemBinding: false,
              subjects: [
                {
                  kind: 'ServiceAccount',
                  name: 'portal-web-sa',
                  namespace: 'portal',
                },
              ],
            },
          ],
          serviceAccounts: [
            {
              name: 'default',
              namespace: 'payments',
              isDefaultServiceAccount: true,
              automountServiceAccountToken: false,
              boundToElevatedRole: false,
            },
            {
              name: 'default',
              namespace: 'batch-jobs',
              isDefaultServiceAccount: true,
              automountServiceAccountToken: null,
              boundToElevatedRole: false,
            },
          ],
          entriesTruncated: false,
        },
        podSecurity: {
          status: 'ok',
          namespaces: [
            {
              name: 'kube-system',
              isSystemNamespace: true,
              enforceLevel: 'privileged',
              warnLevel: 'privileged',
              auditLevel: 'privileged',
            },
            {
              name: 'payments',
              isSystemNamespace: false,
              enforceLevel: 'restricted',
              warnLevel: 'restricted',
              auditLevel: 'restricted',
            },
            {
              name: 'portal',
              isSystemNamespace: false,
              enforceLevel: 'baseline',
              warnLevel: 'restricted',
              auditLevel: 'restricted',
            },
            {
              name: 'batch-jobs',
              isSystemNamespace: false,
              enforceLevel: 'unset',
              warnLevel: 'baseline',
              auditLevel: 'baseline',
            },
          ],
          workloads: [
            {
              kind: 'Deployment',
              name: 'payments-api',
              namespace: 'payments',
              isSystemNamespace: false,
              hostNetwork: false,
              hostPID: false,
              hostIPC: false,
              hostPathVolumes: [],
              podRunAsNonRoot: true,
              podSeccompProfileType: 'RuntimeDefault',
              containers: [
                {
                  name: 'api',
                  privileged: false,
                  allowPrivilegeEscalation: false,
                  runAsNonRoot: true,
                  runAsUser: 10001,
                  readOnlyRootFilesystem: true,
                  addedCapabilities: [],
                  dropsAllCapabilities: true,
                  seccompProfileType: 'RuntimeDefault',
                  hasCpuLimit: true,
                  hasMemoryLimit: true,
                  hasCpuRequest: true,
                  hasMemoryRequest: true,
                },
              ],
            },
            {
              kind: 'Deployment',
              name: 'legacy-batch-runner',
              namespace: 'batch-jobs',
              isSystemNamespace: false,
              hostNetwork: false,
              hostPID: true,
              hostIPC: false,
              hostPathVolumes: ['/var/log/host-collector'],
              podRunAsNonRoot: null,
              podSeccompProfileType: null,
              containers: [
                {
                  name: 'worker',
                  privileged: true,
                  allowPrivilegeEscalation: true,
                  runAsNonRoot: false,
                  runAsUser: 0,
                  readOnlyRootFilesystem: false,
                  addedCapabilities: ['SYS_ADMIN'],
                  dropsAllCapabilities: false,
                  seccompProfileType: 'Unconfined',
                  hasCpuLimit: false,
                  hasMemoryLimit: true,
                  hasCpuRequest: true,
                  hasMemoryRequest: true,
                },
              ],
            },
          ],
          entriesTruncated: false,
        },
        networkPolicies: {
          status: 'ok',
          cniPlugin: 'cilium',
          cniEnforcementVerified: false,
          namespaces: [
            { name: 'kube-system', isSystemNamespace: true },
            { name: 'payments', isSystemNamespace: false },
            { name: 'portal', isSystemNamespace: false },
            { name: 'batch-jobs', isSystemNamespace: false },
          ],
          policies: [
            {
              name: 'payments-default-deny',
              namespace: 'payments',
              isSystemNamespace: false,
              podSelectorMatchAll: true,
              podSelectorLabels: {},
              policyTypes: ['Ingress', 'Egress'],
              ingressRuleCount: 0,
              egressRuleCount: 0,
              isDefaultDenyIngress: true,
              isDefaultDenyEgress: true,
              hasBroadIngressAllowAll: false,
              hasBroadEgressAllowAll: false,
              unrestrictedIngressCidrs: [],
              unrestrictedEgressCidrs: [],
              broadNamespaceSelectorCount: 0,
              broadPodSelectorCount: 0,
              selectorScopeInconsistency: false,
              inconsistencyNotes: [],
            },
            {
              name: 'portal-allow-web',
              namespace: 'portal',
              isSystemNamespace: false,
              podSelectorMatchAll: false,
              podSelectorLabels: { app: 'portal-web' },
              policyTypes: ['Ingress'],
              ingressRuleCount: 1,
              egressRuleCount: 0,
              isDefaultDenyIngress: false,
              isDefaultDenyEgress: false,
              hasBroadIngressAllowAll: false,
              hasBroadEgressAllowAll: false,
              unrestrictedIngressCidrs: ['0.0.0.0/0'],
              unrestrictedEgressCidrs: [],
              broadNamespaceSelectorCount: 1,
              broadPodSelectorCount: 0,
              selectorScopeInconsistency: false,
              inconsistencyNotes: [],
            },
          ],
          services: [
            {
              name: 'payments-internal',
              namespace: 'payments',
              isSystemNamespace: false,
              type: 'ClusterIP',
              loadBalancerSourceRanges: [],
              externalIPs: [],
            },
            {
              name: 'portal-public-lb',
              namespace: 'portal',
              isSystemNamespace: false,
              type: 'LoadBalancer',
              loadBalancerSourceRanges: [],
              externalIPs: [],
            },
          ],
          entriesTruncated: false,
        },
        etcdAndImages: {
          status: 'ok',
          sourceKind: 'control_plane_manifest_metadata',
          encryptionConfigFlagPresent: true,
          encryptionResources: ['secrets'],
          providerOrder: ['kms_v2', 'identity'],
          primaryProvider: 'kms_v2',
          identityFallbackPresent: true,
          kmsVersion: 'v2',
          encryptionAtRestEffectivenessVerified: false,
          secretsRewrittenAfterConfigChange: false,
          lastKeyRotationAt: new Date(Date.now() - 125 * 24 * 60 * 60 * 1000).toISOString(),
          keyRotationPolicyDocumented: true,
          etcdClientCertAuthEnabled: true,
          etcdPeerClientCertAuthEnabled: true,
          etcdAutoTlsDisabled: true,
          etcdPeerAutoTlsDisabled: true,
          entriesTruncated: false,
        },
      },
    },
    null,
    2
  );
}

const FINDING_STATUS_META: Record<
  AssessmentFindingResultStatus,
  { label: string; textClass: string; dotClass: string }
> = {
  fail: { label: 'FAIL', textClass: 'text-red-700 dark:text-red-400', dotClass: 'bg-red-600' },
  warning: { label: 'WARNING', textClass: 'text-amber-700 dark:text-amber-400', dotClass: 'bg-amber-500' },
  pass: { label: 'PASS', textClass: 'text-emerald-700 dark:text-emerald-400', dotClass: 'bg-emerald-600' },
  insufficient_evidence: {
    label: 'INSUFFICIENT EVIDENCE',
    textClass: 'text-indigo-700',
    dotClass: 'bg-indigo-600',
  },
  collection_error: {
    label: 'COLLECTION ERROR',
    textClass: 'text-rose-700',
    dotClass: 'bg-rose-600',
  },
  not_applicable: {
    label: 'NOT APPLICABLE',
    textClass: 'text-slate-600 dark:text-slate-400',
    dotClass: 'bg-slate-400',
  },
  not_assessed: {
    label: 'NOT ASSESSED',
    textClass: 'text-slate-600 dark:text-slate-400',
    dotClass: 'bg-slate-400',
  },
  error: { label: 'ERROR', textClass: 'text-red-700 dark:text-red-400', dotClass: 'bg-red-600' },
};

function buildDefaultSettings(module: AssessmentModuleDescriptor): Record<string, number> {
  const settings: Record<string, number> = {};
  for (const [key, field] of Object.entries(module.configurationSchema || {})) {
    if (typeof field.default === 'number') {
      settings[key] = field.default;
    }
  }
  return settings;
}

export function OfflineKubernetesAssessmentPanel({
  module,
  authToken,
  operatorId,
  onRequestAuth,
}: OfflineKubernetesAssessmentPanelProps) {
  const [rawBundleText, setRawBundleText] = useState('');
  const [filename, setFilename] = useState('sovaeye-k8s-bundle.json');
  const [isSyntheticSampleLoaded, setIsSyntheticSampleLoaded] = useState(false);
  const [targetHost, setTargetHost] = useState('prod-eu-k8s-01');
  const [authorizingIdentity, setAuthorizingIdentity] = useState(
    operatorId || 'k8s-secops-lead'
  );
  const [ticketOrReference, setTicketOrReference] = useState('CHG-K8S-8H2');
  const [readOnlyConfirmed, setReadOnlyConfirmed] = useState(true);
  const [moduleSettings, setModuleSettings] = useState<Record<string, number>>(() =>
    buildDefaultSettings(module)
  );
  const [validating, setValidating] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [requestError, setRequestError] = useState<string | null>(null);
  const [validationResult, setValidationResult] =
    useState<OfflineKubernetesBundleValidationResponse | null>(null);
  const [executionResult, setExecutionResult] =
    useState<AssessmentModuleExecutionResult | null>(null);

  useEffect(() => {
    setModuleSettings(buildDefaultSettings(module));
    setExecutionResult(null);
    setRequestError(null);
  }, [module.id]);

  useEffect(() => {
    if (operatorId) {
      setAuthorizingIdentity(operatorId);
    }
  }, [operatorId]);

  const handleLoadSyntheticSample = () => {
    setRawBundleText(buildSyntheticKubernetesSampleBundle());
    setFilename('synthetic-kubeadm-v130-prod-sample.json');
    setTargetHost('prod-eu-k8s-01');
    setIsSyntheticSampleLoaded(true);
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 512 * 1024) {
      setRequestError(
        `Selected file '${file.name}' is ${Math.round(file.size / 1024)} KB, exceeding the 512 KB offline bundle limit.`
      );
      return;
    }
    const text = await file.text();
    setRawBundleText(text);
    setFilename(file.name);
    setIsSyntheticSampleLoaded(false);
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
    try {
      const parsed = JSON.parse(text) as { cluster?: { clusterName?: string } };
      if (parsed?.cluster?.clusterName && typeof parsed.cluster.clusterName === 'string') {
        setTargetHost(parsed.cluster.clusterName);
      }
    } catch {
      // Leave current targetHost for server validator to report malformed JSON
    }
  };

  const handleValidateBundle = async () => {
    if (!authToken) {
      onRequestAuth();
      return;
    }
    setValidating(true);
    setRequestError(null);
    try {
      const response = await fetch('/api/infrastructure/modules/validate-offline-bundle', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          platformFamily: 'containers_orchestration',
          offlineSnapshot: {
            filename,
            format: 'json',
            rawContent: rawBundleText,
          },
        }),
      });
      const data = (await response.json()) as OfflineKubernetesBundleValidationResponse & {
        error?: string;
      };
      if (response.status === 401) {
        setRequestError(data.error || 'Operator authentication is required.');
        onRequestAuth();
        return;
      }
      setValidationResult(data);
    } catch {
      setRequestError('Network error while validating the offline Kubernetes bundle.');
    } finally {
      setValidating(false);
    }
  };

  const handleExecuteAssessment = async () => {
    if (!authToken) {
      onRequestAuth();
      return;
    }
    if (!readOnlyConfirmed) {
      setRequestError(
        'Explicit read-only authorization confirmation is required before execution.'
      );
      return;
    }
    setExecuting(true);
    setRequestError(null);
    setExecutionResult(null);

    const now = new Date();
    const expiresAt = new Date(now.getTime() + 4 * 60 * 60 * 1000).toISOString();

    try {
      const response = await fetch(
        `/api/infrastructure/modules/${encodeURIComponent(module.id)}/execute`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authToken}`,
          },
          body: JSON.stringify({
            executionMethod: 'offline',
            offlineTarget: {
              targetHost: targetHost.trim(),
              displayName: targetHost.trim(),
            },
            authorization: {
              id: `auth_k8s_offline_${Date.now()}`,
              targetScope: targetHost.trim(),
              platformScope: ['containers_orchestration'],
              allowedConnectionMethods: ['offline_snapshot'],
              permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
              expiresAt,
              authorizingIdentity: authorizingIdentity.trim(),
              operationMode: 'read_only',
              ticketOrReference: ticketOrReference.trim() || undefined,
              createdAt: now.toISOString(),
            },
            moduleSettings,
            offlineSnapshot: {
              filename,
              rawContent: rawBundleText,
              sourceLabel: 'operator_offline_upload',
            },
          }),
        }
      );

      const data = (await response.json()) as AssessmentModuleExecutionResult & {
        error?: string;
      };
      if (response.status === 401) {
        setRequestError(data.error || 'Operator authentication is required.');
        onRequestAuth();
        return;
      }
      if (!data.findings && data.error) {
        setRequestError(data.error);
        return;
      }
      setExecutionResult(data);
    } catch {
      setRequestError('Network error while executing offline Kubernetes assessment.');
    } finally {
      setExecuting(false);
    }
  };

  const findingCounts = useMemo(() => {
    const findings: readonly AssessmentControlFinding[] = executionResult?.findings ?? [];
    return {
      fail: findings.filter((f) => f.resultStatus === 'fail').length,
      warning: findings.filter((f) => f.resultStatus === 'warning').length,
      pass: findings.filter((f) => f.resultStatus === 'pass').length,
      insufficient: findings.filter((f) => f.resultStatus === 'insufficient_evidence').length,
      collectionError: findings.filter((f) => f.resultStatus === 'collection_error').length,
      notApplicableOrAssessed: findings.filter(
        (f) => f.resultStatus === 'not_applicable' || f.resultStatus === 'not_assessed'
      ).length,
    };
  }, [executionResult]);

  return (
    <div
      data-testid="offline-kubernetes-assessment-panel"
      className="space-y-3 rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-3.5 dark:border-slate-800"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <FileJson className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            <span>Offline Containers &amp; Kubernetes Evidence Bundle Assessment</span>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">
            Evaluates sanitized offline Kubernetes cluster exports produced by{' '}
            <span className="font-mono">collectors/kubernetes/sovaeye-k8s-collector.sh</span> (
            <span className="font-mono">sovaeye.containers_kubernetes.offline_bundle</span>{' '}
            v1.0.0–v1.1.0, max 512 KB). Never connects to live clusters, inspects Secret payloads,
            or reads etcd keys; Remote HTTPS REST and Agent execution remain strictly planned (HTTP
            501).
          </p>
        </div>
        <button
          type="button"
          onClick={handleLoadSyntheticSample}
          data-testid="load-kubernetes-reference-bundle-btn"
          className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-left text-[11px] font-medium text-slate-700 hover:bg-slate-100 sm:whitespace-nowrap shrink-0 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-300"
        >
          Load Synthetic Sample Bundle (Kubernetes v1.30 Cluster)
        </button>
      </div>

      {isSyntheticSampleLoaded && (
        <div
          data-testid="kubernetes-synthetic-sample-notice"
          className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[11px] text-sky-900"
        >
          <strong>Synthetic Sample Bundle Loaded:</strong> Illustrative sanitized Kubernetes v1.30
          (kubeadm) cluster metadata snapshot covering all 5 Kubernetes modules (not collected from
          a live cluster). To assess a real cluster, run{' '}
          <span className="font-mono">collectors/kubernetes/sovaeye-k8s-collector.sh</span> with a
          read-only ClusterRole (no Secret/key access) and upload the resulting{' '}
          <span className="font-mono">.json</span> bundle.
        </div>
      )}

      {!authToken && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2.5 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
            <span>
              Operator session required to validate Kubernetes bundles and execute assessments.
            </span>
          </div>
          <button
            type="button"
            onClick={onRequestAuth}
            data-testid="open-operator-auth-btn"
            className="rounded-md bg-slate-900 px-3 py-1 text-[11px] font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            Sign In as Operator
          </button>
        </div>
      )}

      {/* Bundle Upload / JSON Editor */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="kubernetes-bundle-json"
            className="text-[11px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400"
          >
            Kubernetes Evidence Bundle JSON ({filename})
          </label>
          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300">
            <Upload className="h-3 w-3" aria-hidden="true" />
            <span>Upload .json</span>
            <input
              type="file"
              accept=".json,application/json"
              onChange={(e) => void handleFileUpload(e)}
              className="sr-only"
            />
          </label>
        </div>

        <textarea
          id="kubernetes-bundle-json"
          data-testid="kubernetes-bundle-textarea"
          rows={5}
          value={rawBundleText}
          onChange={(e) => {
            setRawBundleText(e.target.value);
            setIsSyntheticSampleLoaded(false);
            setValidationResult(null);
          }}
          placeholder="Paste sovaeye.containers_kubernetes.offline_bundle v1.0.0–v1.1.0 JSON or upload a sanitized .json bundle..."
          className="w-full rounded-md border border-slate-300 bg-white p-2.5 font-mono text-[11px] text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
        />
      </div>

      {/* Module-specific Configuration Parameters */}
      {Object.keys(module.configurationSchema || {}).length > 0 && (
        <div className="grid grid-cols-1 gap-2.5 rounded-md border border-slate-200 bg-white p-2.5 sm:grid-cols-2 dark:bg-[#111827] dark:border-slate-800">
          {Object.entries(module.configurationSchema || {}).map(([key, field]) => (
            <div key={key}>
              <label
                htmlFor={`kubernetes-setting-${key}`}
                className="block text-[11px] font-medium text-slate-700 dark:text-slate-300"
              >
                {field.label}
              </label>
              <input
                id={`kubernetes-setting-${key}`}
                type="number"
                min={field.min}
                max={field.max}
                value={
                  moduleSettings[key] ?? (typeof field.default === 'number' ? field.default : 0)
                }
                onChange={(e) => {
                  const parsedNum = Number(e.target.value);
                  setModuleSettings((prev) => ({
                    ...prev,
                    [key]: Number.isFinite(parsedNum) ? parsedNum : 0,
                  }));
                }}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              />
            </div>
          ))}
        </div>
      )}

      {/* Explicit Read-Only Authorization Fields */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div>
          <label
            htmlFor="kubernetes-offline-target-host"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Target Kubernetes Cluster Scope
          </label>
          <input
            id="kubernetes-offline-target-host"
            type="text"
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="kubernetes-offline-auth-identity"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Authorizing Identity
          </label>
          <input
            id="kubernetes-offline-auth-identity"
            type="text"
            value={authorizingIdentity}
            onChange={(e) => setAuthorizingIdentity(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="kubernetes-offline-ticket-ref"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Ticket / Reference
          </label>
          <input
            id="kubernetes-offline-ticket-ref"
            type="text"
            value={ticketOrReference}
            onChange={(e) => setTicketOrReference(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
      </div>

      <label className="flex items-center gap-2 text-[11px] text-slate-700 dark:text-slate-300">
        <input
          type="checkbox"
          checked={readOnlyConfirmed}
          onChange={(e) => setReadOnlyConfirmed(e.target.checked)}
          className="rounded border-slate-300 dark:border-slate-700"
        />
        <span>
          Confirm explicit read-only offline assessment authorization for Kubernetes cluster scope{' '}
          <span className="font-mono font-medium text-slate-900 dark:text-slate-100">{targetHost || '(required)'}</span>
          .
        </span>
      </label>

      {/* Action Buttons */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={validating || !rawBundleText.trim()}
          onClick={() => void handleValidateBundle()}
          data-testid="validate-kubernetes-bundle-btn"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap shrink-0 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-200"
        >
          <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{validating ? 'Validating...' : 'Validate Kubernetes Bundle'}</span>
        </button>

        <button
          type="button"
          disabled={executing || !rawBundleText.trim() || !targetHost.trim()}
          onClick={() => void handleExecuteAssessment()}
          data-testid="execute-kubernetes-module-btn"
          className="inline-flex max-w-full items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-left text-xs font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 sm:whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          <Play className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="break-all sm:break-normal">
            {executing ? 'Assessing...' : `Execute ${module.id}`}
          </span>
        </button>
      </div>

      {requestError && (
        <div
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400"
        >
          {requestError}
        </div>
      )}

      {/* Bundle Validation Result */}
      {validationResult && (
        <div
          data-testid="kubernetes-bundle-validation-summary"
          className={`rounded-md border px-3.5 py-2.5 text-xs ${
            validationResult.valid
              ? 'border-emerald-200 bg-emerald-50/70 text-emerald-950 dark:border-emerald-800/60' : 'border-red-200 bg-red-50 text-red-900 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-200'
          }`}
        >
          <div className="flex items-center gap-1.5 font-semibold">
            {validationResult.valid ? (
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5 text-red-700 dark:text-red-400" aria-hidden="true" />
            )}
            <span>{validationResult.message}</span>
          </div>
          {validationResult.valid && validationResult.cluster && (
            <div className="mt-1.5 grid grid-cols-1 gap-x-4 gap-y-1 text-[11px] text-slate-700 sm:grid-cols-2 dark:text-slate-300">
              <div>
                Cluster:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.cluster.clusterName} ({validationResult.cluster.clusterId})
                </strong>
              </div>
              <div>
                Distribution / Version:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.cluster.distributionDisplayName} ·{' '}
                  {validationResult.cluster.kubernetesVersion || 'unknown'}
                </strong>
              </div>
              <div className="min-w-0">
                Schema:{' '}
                <strong className="break-all font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.schemaId}@{validationResult.schemaVersion}
                </strong>
              </div>
              <div>
                Control Plane:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.cluster.controlPlaneManaged
                    ? 'Provider-Managed'
                    : 'Self-Managed'}{' '}
                  ·{' '}
                  {validationResult.scope?.runtimeEnforcementVerified
                    ? 'Runtime Telemetry'
                    : 'Offline Metadata Only'}
                </strong>
              </div>
              <div>
                Sections:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {(validationResult.availableSections ?? []).join(', ') || 'none'}
                </strong>
              </div>
              <div>
                SHA-256:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.sha256?.slice(0, 16)}…
                </strong>{' '}
                · Errors:{' '}
                <strong className="font-mono tabular-nums">
                  {validationResult.collectionErrorCount ?? 0}
                </strong>
                {validationResult.secretLeakRedacted && (
                  <span className="ml-1.5 font-semibold text-amber-800 dark:text-amber-300">
                    (Secrets auto-redacted)
                  </span>
                )}
              </div>
            </div>
          )}
          {!validationResult.valid && validationResult.errors.length > 0 && (
            <ul className="mt-1 list-disc pl-4 text-[11px]">
              {validationResult.errors.map((err) => (
                <li key={err}>{err}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Assessment Execution Result */}
      {executionResult && (
        <div
          data-testid="kubernetes-module-execution-results"
          className="space-y-3 rounded-md border border-slate-200 bg-white p-2.5 sm:p-3.5 dark:bg-[#111827] dark:border-slate-800"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2.5 dark:border-slate-800">
            <div>
              <div className="text-xs font-bold text-slate-900 dark:text-slate-100">
                Assessment Result ·{' '}
                <span className="font-mono uppercase">{executionResult.status}</span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">{executionResult.message}</p>
            </div>
            {executionResult.platformMetadata?.distribution && (
              <div
                data-testid="detected-kubernetes-cluster"
                className="text-right font-mono text-[11px] text-slate-700 dark:text-slate-300"
              >
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {executionResult.platformMetadata.distribution}
                </div>
                <div className="text-slate-500 dark:text-slate-400">
                  {executionResult.platformMetadata.hostIdentifier} ·{' '}
                  {executionResult.platformMetadata.kernelVersion}
                </div>
              </div>
            )}
          </div>

          <div className="grid grid-cols-3 gap-px overflow-hidden rounded-md border border-slate-200 bg-slate-200 sm:grid-cols-6 dark:bg-slate-800 dark:border-slate-800">
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Fail</div>
              <div className="font-mono text-sm font-bold tabular-nums text-red-700 dark:text-red-400">
                {findingCounts.fail}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Warning</div>
              <div className="font-mono text-sm font-bold tabular-nums text-amber-700 dark:text-amber-400">
                {findingCounts.warning}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Pass</div>
              <div className="font-mono text-sm font-bold tabular-nums text-emerald-700 dark:text-emerald-400">
                {findingCounts.pass}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Insufficient</div>
              <div className="font-mono text-sm font-bold tabular-nums text-indigo-700">
                {findingCounts.insufficient}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Col. Error</div>
              <div className="font-mono text-sm font-bold tabular-nums text-rose-700">
                {findingCounts.collectionError}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">N/A · N/Assessed</div>
              <div className="font-mono text-sm font-bold tabular-nums text-slate-700 dark:text-slate-300">
                {findingCounts.notApplicableOrAssessed}
              </div>
            </div>
          </div>

          {/* Traceable Findings List */}
          {executionResult.findings.length > 0 && (
            <div className="divide-y divide-slate-200 rounded-md border border-slate-200 dark:border-slate-800 dark:divide-slate-800">
              {executionResult.findings.map((finding) => {
                const meta = FINDING_STATUS_META[finding.resultStatus] ?? FINDING_STATUS_META.error;
                return (
                  <div key={finding.findingId} className="space-y-1.5 px-3 py-2.5 text-xs">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <span className="font-mono text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                          {finding.controlId}
                        </span>{' '}
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{finding.title}</span>
                      </div>
                      <div className="flex items-center gap-2 font-mono text-[11px]">
                        <span className="text-slate-600 dark:text-slate-400">{finding.severity}</span>
                        <span aria-hidden="true" className="text-slate-300">
                          ·
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 font-semibold ${meta.textClass}`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`}
                            aria-hidden="true"
                          />
                          {meta.label}
                        </span>
                      </div>
                    </div>

                    <p className="text-[11px] leading-relaxed text-slate-700 dark:text-slate-300">
                      {finding.technicalExplanation}
                    </p>
                    <p className="text-[11px] text-slate-600 dark:text-slate-400">
                      <strong className="font-medium text-slate-800 dark:text-slate-200">Remediation:</strong>{' '}
                      {finding.remediationGuidance}
                    </p>
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                      <span className="break-all">
                        Evidence: {finding.evidenceReferences.join(', ') || 'none'}
                      </span>
                      <span className="break-all">Source: {finding.evidenceSource}</span>
                      <span>Quality: {finding.evidenceQuality}</span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* Separated Collection Errors */}
          {executionResult.collectionErrors.length > 0 && (
            <div
              data-testid="kubernetes-collection-errors-list"
              className="rounded-md border border-rose-200 bg-rose-50/70 p-3 text-xs"
            >
              <div className="flex items-center gap-1.5 font-semibold text-rose-900">
                <ShieldAlert className="h-3.5 w-3.5 text-rose-700" aria-hidden="true" />
                <span>Collection &amp; Validation Errors ({executionResult.collectionErrors.length})</span>
              </div>
              <ul className="mt-1.5 space-y-1 text-[11px] text-rose-800">
                {executionResult.collectionErrors.map((err, idx) => (
                  <li key={`${err.code}-${idx}`} className="font-mono">
                    [{err.code}] {err.message}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
