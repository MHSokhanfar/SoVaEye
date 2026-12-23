import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';
import { defaultScannerRegistry } from '../../../scanners/index.ts';
import type {
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
  OfflineSnapshotInput,
} from '../../types.ts';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  defaultInfrastructureRegistry,
} from '../../index.ts';
import {
  IMPLEMENTED_KUBERNETES_MODULES,
  K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
  K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
  K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
  K8S_POD_SECURITY_ADMISSION_MODULE_ID,
  K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
  KUBERNETES_BUNDLE_SCHEMA_ID,
  parseAndValidateKubernetesOfflineBundle,
  summarizeKubernetesOfflineBundleValidation,
} from './index.ts';

function makeAuth(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = new Date();
  return {
    id: 'auth_k8s_stage8h2_test',
    targetScope: 'prod-eu-k8s-01',
    platformScope: ['containers_orchestration', 'cloud_platforms', 'storage_backup'],
    allowedConnectionMethods: ['offline_snapshot', 'https_rest'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: new Date(now.getTime() + 3_600_000).toISOString(),
    authorizingIdentity: 'k8s-secops-lead',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-K8S-8H2-TEST',
    createdAt: now.toISOString(),
    ...overrides,
  };
}

function makeOfflineProfile(
  targetHost = 'prod-eu-k8s-01',
  platformFamily: InfrastructureConnectionProfile['platformFamily'] = 'containers_orchestration'
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'profile_k8s_stage8h2_01',
    displayName: `Offline Kubernetes Bundle (${targetHost})`,
    platformFamily,
    adapterId: 'offline_evidence_bundle',
    connectionMethod: 'offline_snapshot',
    targetHost,
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: [
      'validate_connection',
      'ingest_offline_snapshot',
      'collect_readonly_config',
    ],
    authorizationScope: targetHost,
    status: 'verified',
    createdAt: now,
    updatedAt: now,
  };
}

function toSnapshot(bundle: unknown, filename = 'sovaeye-k8s-8h2-bundle.json'): OfflineSnapshotInput {
  return {
    filename,
    rawContent: typeof bundle === 'string' ? bundle : JSON.stringify(bundle),
    sourceLabel: 'unit_test_stage8h2',
  };
}

function makeStage8h1LegacyBundle(): Record<string, unknown> {
  return {
    schemaId: KUBERNETES_BUNDLE_SCHEMA_ID,
    schemaVersion: '1.0.0',
    collector: {
      name: 'sovaeye-k8s-collector.sh',
      version: '1.0.0',
      readOnly: true,
    },
    collectedAt: new Date().toISOString(),
    scope: {
      coverageLevel: 'cluster_metadata_export',
      collectionMethod: 'offline_kubectl_readonly_export',
      collectionSource: 'sovaeye-k8s-collector.sh',
      includedNamespaces: ['payments'],
      excludedSystemNamespaces: ['kube-system', 'kube-public', 'kube-node-lease'],
      runtimeEnforcementVerified: false,
      unsupportedAreas: ['live_api_probing', 'secret_payload_inspection', 'etcd_runtime_decryption'],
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
        enabledAdmissionPlugins: ['NodeRestriction', 'PodSecurity', 'ServiceAccount'],
        disabledAdmissionPlugins: [],
        auditPolicyConfigured: true,
        auditLogPathConfigured: true,
        auditLogMaxAgeDays: 30,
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
        clusterRoles: [],
        roles: [],
        clusterRoleBindings: [],
        roleBindings: [],
        serviceAccounts: [],
        entriesTruncated: false,
      },
      podSecurity: {
        status: 'ok',
        namespaces: [
          {
            name: 'payments',
            isSystemNamespace: false,
            enforceLevel: 'restricted',
            warnLevel: 'restricted',
            auditLevel: 'restricted',
          },
        ],
        workloads: [],
        entriesTruncated: false,
      },
    },
  };
}

function makeFullStage8h2Bundle(overrides: {
  schemaVersion?: string;
  runtimeEnforcementVerified?: boolean;
  controlPlaneManaged?: boolean;
  networkPolicies?: Record<string, unknown>;
  etcdAndImages?: Record<string, unknown>;
} = {}): Record<string, unknown> {
  const now = new Date();
  const base = makeStage8h1LegacyBundle();
  return {
    ...base,
    schemaVersion: overrides.schemaVersion ?? '1.0.0',
    collector: {
      name: 'sovaeye-k8s-collector.sh',
      version: '1.1.0',
      readOnly: true,
    },
    collectedAt: now.toISOString(),
    scope: {
      ...(base.scope as Record<string, unknown>),
      includedNamespaces: ['payments', 'portal'],
      runtimeEnforcementVerified: overrides.runtimeEnforcementVerified ?? false,
    },
    cluster: {
      ...(base.cluster as Record<string, unknown>),
      controlPlaneManaged: overrides.controlPlaneManaged ?? false,
    },
    modules: {
      ...(base.modules as Record<string, unknown>),
      networkPolicies: overrides.networkPolicies ?? {
        status: 'ok',
        cniPlugin: 'cilium',
        cniEnforcementVerified: false,
        namespaces: [
          { name: 'kube-system', isSystemNamespace: true },
          { name: 'payments', isSystemNamespace: false },
          { name: 'portal', isSystemNamespace: false },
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
            name: 'portal-default-deny',
            namespace: 'portal',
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
            name: 'portal-lb',
            namespace: 'portal',
            isSystemNamespace: false,
            type: 'LoadBalancer',
            loadBalancerSourceRanges: ['198.51.100.0/24'],
            externalIPs: [],
          },
        ],
        entriesTruncated: false,
      },
      etcdAndImages: overrides.etcdAndImages ?? {
        status: 'ok',
        sourceKind: 'control_plane_manifest_metadata',
        encryptionConfigFlagPresent: true,
        encryptionResources: ['secrets'],
        providerOrder: ['kms_v2'],
        primaryProvider: 'kms_v2',
        identityFallbackPresent: false,
        kmsVersion: 'v2',
        encryptionAtRestEffectivenessVerified: false,
        secretsRewrittenAfterConfigChange: true,
        lastKeyRotationAt: new Date(now.getTime() - 20 * 86_400_000).toISOString(),
        keyRotationPolicyDocumented: true,
        etcdClientCertAuthEnabled: true,
        etcdPeerClientCertAuthEnabled: true,
        etcdAutoTlsDisabled: true,
        etcdPeerAutoTlsDisabled: true,
        entriesTruncated: false,
      },
    },
  };
}

test.describe('Stage 8H.2 — Complete Containers & Kubernetes Security Domain (5/5 K8s · 51/60 Enterprise)', () => {
  const ALL_K8S_IDS = [
    K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
    K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
    K8S_POD_SECURITY_ADMISSION_MODULE_ID,
    K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
    K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
  ] as const;

  test('1. Catalog & registry accounting: 5/5 Containers & Kubernetes implemented (100%), 60/60 Enterprise implemented, 0 planned, Web/API (13/19) & Base Adapters (2/11) preserved', () => {
    assert.equal(IMPLEMENTED_KUBERNETES_MODULES.size, 5);

    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const k8sDomain = metrics.byDomain.find((d) => d.domain === 'containers_kubernetes');
    assert.ok(k8sDomain);
    assert.equal(k8sDomain.total, 5);
    assert.equal(k8sDomain.implemented, 5);
    assert.equal(k8sDomain.planned, 0);

    const cloudDomain = metrics.byDomain.find((d) => d.domain === 'cloud_m365');
    const storageDomain = metrics.byDomain.find((d) => d.domain === 'storage_backup');
    assert.equal(cloudDomain?.implemented, 5);
    assert.equal(cloudDomain?.planned, 0);
    assert.equal(storageDomain?.implemented, 4);
    assert.equal(storageDomain?.planned, 0);

    for (const id of ALL_K8S_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Missing descriptor for ${id}`);
      assert.equal(desc.domain, 'containers_kubernetes');
      assert.equal(desc.platformFamily, 'containers_orchestration');
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.equal(desc.evidenceSchema.schemaId, KUBERNETES_BUNDLE_SCHEMA_ID);
      assert.ok(defaultAssessmentModuleRegistry.getExecutable(id));
      assert.equal(desc.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(desc.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');
    }

    // Preserve Web/API scanners (19/19) and Base Infrastructure Adapters (11/11)
    const webPlugins = defaultScannerRegistry.listPluginApiDescriptors();
    assert.equal(webPlugins.length, 19);
    assert.equal(webPlugins.filter((p) => p.executable).length, 19);
    const adapters = defaultInfrastructureRegistry.listAdapters();
    assert.equal(adapters.length, 11);
    assert.equal(adapters.filter((a) => a.executable).length, 11);
  });

  test('2. Backward compatibility: Stage 8H.1 v1.0.0 bundle works on Stage 8H.1 modules and returns insufficient_evidence (never pass) on Stage 8H.2 modules; v1.1.0 bundles accepted', async () => {
    const legacy = makeStage8h1LegacyBundle();
    const validation = summarizeKubernetesOfflineBundleValidation(toSnapshot(legacy));
    assert.equal(validation.valid, true);
    assert.equal(validation.schemaVersion, '1.0.0');

    const v11Validation = summarizeKubernetesOfflineBundleValidation(
      toSnapshot(makeFullStage8h2Bundle({ schemaVersion: '1.1.0' }))
    );
    assert.equal(v11Validation.valid, true);
    assert.equal(v11Validation.schemaVersion, '1.1.0');
    assert.ok(v11Validation.availableSections?.includes('networkPolicies'));
    assert.ok(v11Validation.availableSections?.includes('etcdAndImages'));

    const profile = makeOfflineProfile();
    const auth = makeAuth();

    // Stage 8H.1 module still passes on Stage 8H.1 bundle
    const apiRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(legacy),
    });
    assert.equal(apiRes.status, 'completed');
    assert.ok(apiRes.findings.length >= 5);

    // Missing Stage 8H.2 sections MUST produce insufficient_evidence (never pass)
    for (const modId of [
      K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
      K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
    ]) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId: modId,
        profile,
        authorization: auth,
        executionMethod: 'offline',
        offlineSnapshot: toSnapshot(legacy),
      });
      assert.equal(res.status, 'insufficient_evidence');
      assert.ok(res.findings.length >= 1);
      assert.ok(res.findings.every((f) => f.resultStatus === 'insufficient_evidence'));
      assert.ok(res.findings.every((f) => f.resultStatus !== 'pass'));
    }
  });

  test('3. k8s_network_policy_segmentation: hardened coverage vs CNI boundary, missing default-deny, broad rules/CIDRs/services, selector inconsistency, non-enforcing CNI, partial/truncated, system-only', async () => {
    const profile = makeOfflineProfile();
    const auth = makeAuth();

    // 3a. Hardened NetworkPolicies with unverified CNI enforcement -> K8S-NET-001..004 pass, K8S-NET-005 warning (NEVER assumes packet enforcement)
    const hardenedUnverified = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeFullStage8h2Bundle()),
    });
    assert.equal(hardenedUnverified.status, 'completed');
    assert.equal(hardenedUnverified.findings.length, 5);
    assert.ok(hardenedUnverified.findings.every((f) => f.controlId.startsWith('K8S-NET-')));
    assert.equal(hardenedUnverified.findings.find((f) => f.controlId === 'K8S-NET-001')?.resultStatus, 'pass');
    assert.equal(hardenedUnverified.findings.find((f) => f.controlId === 'K8S-NET-002')?.resultStatus, 'pass');
    assert.equal(hardenedUnverified.findings.find((f) => f.controlId === 'K8S-NET-003')?.resultStatus, 'pass');
    assert.equal(hardenedUnverified.findings.find((f) => f.controlId === 'K8S-NET-004')?.resultStatus, 'pass');
    assert.equal(hardenedUnverified.findings.find((f) => f.controlId === 'K8S-NET-005')?.resultStatus, 'warning');

    // 3b. Hardened + independently verified CNI enforcement -> K8S-NET-005 pass
    const hardenedVerified = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(
        makeFullStage8h2Bundle({
          runtimeEnforcementVerified: true,
          networkPolicies: {
            ...(makeFullStage8h2Bundle().modules as Record<string, Record<string, unknown>>).networkPolicies,
            cniPlugin: 'cilium',
            cniEnforcementVerified: true,
          },
        })
      ),
    });
    assert.equal(hardenedVerified.findings.find((f) => f.controlId === 'K8S-NET-005')?.resultStatus, 'pass');

    // 3c. Weak NetworkPolicy posture: unprotected namespaces, missing default-deny egress, broad allow-all + 0.0.0.0/0 + NodePort + unrestricted LB, empty selectors + scope inconsistency, flannel CNI
    const weakBundle = makeFullStage8h2Bundle({
      networkPolicies: {
        status: 'ok',
        cniPlugin: 'flannel',
        cniEnforcementVerified: false,
        namespaces: [
          { name: 'payments', isSystemNamespace: false },
          { name: 'legacy-app', isSystemNamespace: false },
        ],
        policies: [
          {
            name: 'overly-broad-policy',
            namespace: 'payments',
            isSystemNamespace: false,
            podSelectorMatchAll: true,
            podSelectorLabels: {},
            policyTypes: ['Ingress'],
            ingressRuleCount: 1,
            egressRuleCount: 1, // inconsistent: egress rule without Egress in policyTypes
            isDefaultDenyIngress: false,
            isDefaultDenyEgress: false,
            hasBroadIngressAllowAll: true,
            hasBroadEgressAllowAll: false,
            unrestrictedIngressCidrs: ['0.0.0.0/0'],
            unrestrictedEgressCidrs: ['::/0'],
            broadNamespaceSelectorCount: 2,
            broadPodSelectorCount: 1,
            selectorScopeInconsistency: true,
            inconsistencyNotes: ['egress rules defined without Egress in policyTypes'],
          },
        ],
        services: [
          {
            name: 'exposed-nodeport',
            namespace: 'legacy-app',
            isSystemNamespace: false,
            type: 'NodePort',
            loadBalancerSourceRanges: [],
            externalIPs: [],
          },
          {
            name: 'open-lb',
            namespace: 'payments',
            isSystemNamespace: false,
            type: 'LoadBalancer',
            loadBalancerSourceRanges: [],
            externalIPs: ['203.0.113.10'],
          },
        ],
        entriesTruncated: false,
      },
    });
    const weakRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(weakBundle),
    });
    assert.equal(weakRes.status, 'completed');
    assert.equal(weakRes.findings.find((f) => f.controlId === 'K8S-NET-001')?.resultStatus, 'fail');
    assert.equal(weakRes.findings.find((f) => f.controlId === 'K8S-NET-002')?.resultStatus, 'fail');
    assert.equal(weakRes.findings.find((f) => f.controlId === 'K8S-NET-003')?.resultStatus, 'fail');
    assert.equal(weakRes.findings.find((f) => f.controlId === 'K8S-NET-004')?.resultStatus, 'fail');
    assert.equal(weakRes.findings.find((f) => f.controlId === 'K8S-NET-005')?.resultStatus, 'fail');

    // 3d. Partial / truncated NetworkPolicy inventory MUST prevent clean pass on K8S-NET-001
    const truncatedBundle = makeFullStage8h2Bundle({
      networkPolicies: {
        ...(makeFullStage8h2Bundle().modules as Record<string, Record<string, unknown>>).networkPolicies,
        entriesTruncated: true,
      },
    });
    const truncRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(truncatedBundle),
    });
    assert.equal(truncRes.findings.find((f) => f.controlId === 'K8S-NET-001')?.resultStatus, 'warning');

    // 3e. System-namespace-only scope -> not_applicable for namespace coverage checks
    const sysOnlyBundle = makeFullStage8h2Bundle({
      networkPolicies: {
        status: 'ok',
        cniPlugin: 'calico',
        cniEnforcementVerified: false,
        namespaces: [{ name: 'kube-system', isSystemNamespace: true }],
        policies: [],
        services: [],
        entriesTruncated: false,
      },
    });
    const sysOnlyRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(sysOnlyBundle),
    });
    assert.equal(sysOnlyRes.findings.find((f) => f.controlId === 'K8S-NET-001')?.resultStatus, 'not_applicable');
    assert.equal(sysOnlyRes.findings.find((f) => f.controlId === 'K8S-NET-002')?.resultStatus, 'not_applicable');
  });

  test('4. k8s_etcd_secrets_encryption: config-vs-effectiveness boundary, strong vs weak/plaintext providers, provider order, stale rotation, missing metadata, etcd mTLS & managed control plane', async () => {
    const profile = makeOfflineProfile();
    const auth = makeAuth();

    // 4a. Strong KMS v2 + fresh rotation + mTLS, but runtime effectiveness NOT verified -> K8S-ETCD-004 MUST be warning (NEVER pass)
    const configOnlyRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeFullStage8h2Bundle()),
    });
    assert.equal(configOnlyRes.status, 'completed');
    assert.equal(configOnlyRes.findings.length, 5);
    assert.ok(configOnlyRes.findings.every((f) => f.controlId.startsWith('K8S-ETCD-')));
    assert.equal(configOnlyRes.findings.find((f) => f.controlId === 'K8S-ETCD-001')?.resultStatus, 'pass');
    assert.equal(configOnlyRes.findings.find((f) => f.controlId === 'K8S-ETCD-002')?.resultStatus, 'pass');
    assert.equal(configOnlyRes.findings.find((f) => f.controlId === 'K8S-ETCD-003')?.resultStatus, 'pass');
    assert.equal(configOnlyRes.findings.find((f) => f.controlId === 'K8S-ETCD-004')?.resultStatus, 'warning');
    assert.equal(configOnlyRes.findings.find((f) => f.controlId === 'K8S-ETCD-005')?.resultStatus, 'pass');

    // 4b. Independently verified ciphertext effectiveness + secrets rewritten + runtimeEnforcementVerified=true -> K8S-ETCD-004 pass
    const verifiedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(
        makeFullStage8h2Bundle({
          runtimeEnforcementVerified: true,
          etcdAndImages: {
            ...(makeFullStage8h2Bundle().modules as Record<string, Record<string, unknown>>).etcdAndImages,
            encryptionAtRestEffectivenessVerified: true,
            secretsRewrittenAfterConfigChange: true,
          },
        })
      ),
    });
    assert.equal(verifiedRes.findings.find((f) => f.controlId === 'K8S-ETCD-004')?.resultStatus, 'pass');

    // 4c. Critical insecure config: identity listed first, stale rotation (180d > 90d), disabled etcd mTLS & auto-tls enabled
    const insecureEtcdBundle = makeFullStage8h2Bundle({
      etcdAndImages: {
        status: 'ok',
        sourceKind: 'control_plane_manifest_metadata',
        encryptionConfigFlagPresent: true,
        encryptionResources: ['secrets'],
        providerOrder: ['identity', 'aescbc'],
        primaryProvider: 'identity',
        identityFallbackPresent: true,
        kmsVersion: 'none',
        encryptionAtRestEffectivenessVerified: false,
        secretsRewrittenAfterConfigChange: false,
        keyRotationAgeDays: 180,
        keyRotationPolicyDocumented: false,
        etcdClientCertAuthEnabled: false,
        etcdPeerClientCertAuthEnabled: false,
        etcdAutoTlsDisabled: false,
        etcdPeerAutoTlsDisabled: true,
        entriesTruncated: false,
      },
    });
    const insecureRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(insecureEtcdBundle),
    });
    assert.equal(insecureRes.findings.find((f) => f.controlId === 'K8S-ETCD-001')?.resultStatus, 'fail');
    assert.equal(insecureRes.findings.find((f) => f.controlId === 'K8S-ETCD-002')?.resultStatus, 'fail');
    assert.equal(insecureRes.findings.find((f) => f.controlId === 'K8S-ETCD-003')?.resultStatus, 'fail');
    assert.equal(insecureRes.findings.find((f) => f.controlId === 'K8S-ETCD-004')?.resultStatus, 'fail');
    assert.equal(insecureRes.findings.find((f) => f.controlId === 'K8S-ETCD-005')?.resultStatus, 'fail');

    // 4d. Legacy cipher (aescbc) + trailing identity fallback without rewrite + missing rotation metadata + managed control plane omitted etcd flags
    const managedLegacyBundle = makeFullStage8h2Bundle({
      controlPlaneManaged: true,
      etcdAndImages: {
        status: 'ok',
        sourceKind: 'cloud_provider_metadata',
        encryptionConfigFlagPresent: true,
        encryptionResources: ['secrets'],
        providerOrder: ['aescbc', 'identity'],
        primaryProvider: 'aescbc',
        identityFallbackPresent: true,
        kmsVersion: 'none',
        encryptionAtRestEffectivenessVerified: false,
        secretsRewrittenAfterConfigChange: false,
        lastKeyRotationAt: null,
        keyRotationAgeDays: null,
        keyRotationPolicyDocumented: null,
        etcdClientCertAuthEnabled: null,
        etcdPeerClientCertAuthEnabled: null,
        etcdAutoTlsDisabled: null,
        etcdPeerAutoTlsDisabled: null,
        entriesTruncated: false,
      },
    });
    const managedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(managedLegacyBundle),
    });
    assert.equal(managedRes.findings.find((f) => f.controlId === 'K8S-ETCD-001')?.resultStatus, 'warning');
    assert.equal(managedRes.findings.find((f) => f.controlId === 'K8S-ETCD-002')?.resultStatus, 'warning');
    assert.equal(managedRes.findings.find((f) => f.controlId === 'K8S-ETCD-003')?.resultStatus, 'insufficient_evidence');
    assert.equal(managedRes.findings.find((f) => f.controlId === 'K8S-ETCD-005')?.resultStatus, 'not_applicable');

    // 4e. Unavailable etcd section -> insufficient_evidence
    const unavailRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(
        makeFullStage8h2Bundle({
          etcdAndImages: { status: 'unavailable' },
        })
      ),
    });
    assert.equal(unavailRes.status, 'insufficient_evidence');
    assert.ok(unavailRes.findings.every((f) => f.resultStatus === 'insufficient_evidence'));
  });

  test('5. Security hardening: encryption key / KMS token redaction, metadata preservation, prototype pollution rejection, size limit, cluster scope mismatch, planned/remote/agent/mutating boundaries & collector v1.1.0 audit', async () => {
    // 5a. Secret/key redaction while preserving secretsRewrittenAfterConfigChange boolean metadata
    const leakedKeyValue = 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=';
    const leakedKmsToken = 'kms_live_secret_token_998877665544332211';
    const taintedBundle = makeFullStage8h2Bundle({
      etcdAndImages: {
        ...(makeFullStage8h2Bundle().modules as Record<string, Record<string, unknown>>).etcdAndImages,
        encryption_key: leakedKeyValue,
        kms_token: leakedKmsToken,
        secretsRewrittenAfterConfigChange: true,
        __proto__: { polluted: true },
      },
    });
    const rawTainted = JSON.stringify(taintedBundle).replace(
      '"etcdAndImages":{',
      '"etcdAndImages":{"__proto__":{"polluted":true},'
    );
    const parsedTainted = parseAndValidateKubernetesOfflineBundle(toSnapshot(rawTainted));
    assert.equal(parsedTainted.ok, true);
    assert.equal(parsedTainted.bundle?.secretLeakDetected, true);
    const serializedModules = JSON.stringify(parsedTainted.bundle?.modules);
    assert.ok(!serializedModules.includes(leakedKeyValue), 'Leaked base64 encryption key must be redacted from modules');
    assert.ok(!serializedModules.includes(leakedKmsToken), 'Leaked KMS token must be redacted from modules');
    assert.equal(
      (parsedTainted.bundle?.modules.etcdAndImages as Record<string, unknown>)
        .secretsRewrittenAfterConfigChange,
      true,
      'Non-secret boolean metadata secretsRewrittenAfterConfigChange must NOT be redacted'
    );
    assert.equal(({} as Record<string, unknown>).polluted, undefined);

    // End-to-end runner execution must also contain ZERO raw leaked key/token and emit SENSITIVE_MATERIAL_REDACTED
    const taintedExec = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
      profile: makeOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(rawTainted),
    });
    const serializedExec = JSON.stringify(taintedExec);
    assert.ok(!serializedExec.includes(leakedKeyValue), 'Leaked encryption key must never appear in execution output');
    assert.ok(!serializedExec.includes(leakedKmsToken), 'Leaked KMS token must never appear in execution output');
    assert.ok(taintedExec.collectionErrors.some((e) => e.code === 'SENSITIVE_MATERIAL_REDACTED'));

    // 5b. Oversized bundle (> 512 KB) rejected
    const oversized = parseAndValidateKubernetesOfflineBundle(
      toSnapshot('{"schemaId":"sovaeye.containers_kubernetes.offline_bundle","pad":"' + 'X'.repeat(530 * 1024) + '"}')
    );
    assert.equal(oversized.ok, false);

    // 5c. Cluster scope mismatch rejected on both Stage 8H.2 modules
    for (const modId of [
      K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
      K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
    ]) {
      const mismatchRes = await defaultAssessmentModuleRunner.execute({
        moduleId: modId,
        profile: makeOfflineProfile('different-cluster-99'),
        authorization: makeAuth({ targetScope: 'different-cluster-99' }),
        executionMethod: 'offline',
        offlineSnapshot: toSnapshot(makeFullStage8h2Bundle()),
      });
      assert.equal(mismatchRes.evidence.length, 0);
      assert.ok(mismatchRes.collectionErrors.some((e) => e.code === 'CLUSTER_SCOPE_MISMATCH'));
    }

    // 5d. Remote and agent execution remain strictly planned (NOT_IMPLEMENTED)
    for (const modId of [
      K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
      K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
    ]) {
      for (const method of ['remote', 'agent'] as const) {
        const blocked = await defaultAssessmentModuleRunner.execute({
          moduleId: modId,
          profile: makeOfflineProfile(),
          authorization: makeAuth(),
          executionMethod: method,
        });
        assert.equal(blocked.status, 'not_implemented');
        assert.equal(blocked.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
      }
    }

    // 5e. Stage 8J Storage modules block planned remote execution and reject K8s bundles
    for (const [storageId, family] of [
      ['storage_backup_immutability', 'storage_backup'],
      ['storage_encryption_at_rest_transit', 'storage_backup'],
    ] as const) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId: storageId,
        profile: makeOfflineProfile('target-01', family),
        authorization: makeAuth({ targetScope: 'target-01', platformScope: ['storage_backup'] }),
        executionMethod: 'remote',
      });
      assert.equal(res.status, 'not_implemented');
      assert.equal(res.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
    }

    // 5f. Mutating authorization rejected with READ_ONLY_VIOLATION
    const mutatingRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
      profile: makeOfflineProfile(),
      authorization: makeAuth({ operationMode: 'remediate' as unknown as 'read_only' }),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeFullStage8h2Bundle()),
    });
    assert.equal(mutatingRes.status, 'failed');
    assert.equal(mutatingRes.code, 'READ_ONLY_VIOLATION');

    // 5g. Static read-only safety audit of collectors/kubernetes/sovaeye-k8s-collector.sh v1.1.0
    const script = readFileSync(resolve('collectors/kubernetes/sovaeye-k8s-collector.sh'), 'utf8');
    const nonCommentLines = script
      .split('\n')
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');
    assert.ok(nonCommentLines.includes('COLLECTOR_VERSION="1.1.0"'));
    assert.ok(nonCommentLines.includes('get networkpolicies -A -o json'));
    assert.ok(nonCommentLines.includes('get services -A -o json'));
    assert.ok(nonCommentLines.includes('cniEnforcementVerified: false'));
    assert.ok(nonCommentLines.includes('encryptionAtRestEffectivenessVerified: false'));
    assert.ok(
      !/\bkubectl\s+(?:-[^\n]*\s+)*(apply|patch|delete|create|replace|edit|exec|run|cp|port-forward)\b/i.test(
        nonCommentLines
      )
    );
    assert.ok(!/\bkubectl\s+(?:-[^\n]*\s+)*get\s+secrets?\b/i.test(nonCommentLines));
    assert.ok(!/\betcdctl\b/i.test(nonCommentLines));
    assert.ok(!/\bcat\s+.*encryption/i.test(nonCommentLines));
  });
});
