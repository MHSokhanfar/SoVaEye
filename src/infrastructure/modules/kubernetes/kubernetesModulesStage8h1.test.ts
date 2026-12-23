import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
} from '../../index.ts';
import type {
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
  OfflineSnapshotInput,
} from '../../types.ts';
import {
  IMPLEMENTED_KUBERNETES_MODULES,
  K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
  K8S_POD_SECURITY_ADMISSION_MODULE_ID,
  K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
  KUBERNETES_BUNDLE_SCHEMA_ID,
  KUBERNETES_BUNDLE_SCHEMA_VERSION,
  parseAndValidateKubernetesOfflineBundle,
  summarizeKubernetesOfflineBundleValidation,
} from './index.ts';

function makeAuth(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = new Date();
  return {
    id: 'auth-k8s-8h1-test',
    targetScope: 'prod-eu-k8s-01',
    platformScope: ['containers_orchestration'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: new Date(now.getTime() + 2 * 60 * 60 * 1000).toISOString(),
    authorizingIdentity: 'k8s-secops-auditor',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-K8S-8H1-TEST',
    createdAt: now.toISOString(),
    ...overrides,
  };
}

function makeOfflineProfile(targetHost = 'prod-eu-k8s-01'): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'profile-k8s-8h1-offline',
    displayName: 'Offline Kubernetes Cluster Bundle',
    platformFamily: 'containers_orchestration',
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

function makeHardenedStage8h1Bundle(
  overrides: Record<string, unknown> = {}
): Record<string, unknown> {
  const now = new Date().toISOString();
  const baseModules = {
    apiServer: {
      status: 'ok',
      sourceKind: 'static_pod_manifest',
      anonymousAuthEnabled: false,
      authorizationModes: ['Node', 'RBAC'],
      tokenAuthFileEnabled: false,
      basicAuthFileEnabled: false,
      insecurePortEnabled: false,
      insecureBindAddress: null,
      publicEndpointExposed: false,
      publicEndpointAuthorizedCidrsRestricted: true,
      enabledAdmissionPlugins: ['NodeRestriction', 'PodSecurity', 'ServiceAccount'],
      disabledAdmissionPlugins: [],
      auditPolicyConfigured: true,
      auditLogPathConfigured: true,
      auditLogMaxAgeDays: 90,
      auditLogMaxBackup: 10,
      tlsMinVersion: 'VersionTLS13',
      tlsStrongCiphersOnly: true,
      clientCaConfigured: true,
      kubeletCertificateAuthorityConfigured: true,
      encryptionProviderConfigured: true,
      encryptionProviderType: 'kms_v2',
      encryptionAtRestEffectivenessVerified: true,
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
          namespace: 'portal',
          isDefaultServiceAccount: true,
          automountServiceAccountToken: false,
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
      ],
      entriesTruncated: false,
    },
  };

  return {
    schemaId: KUBERNETES_BUNDLE_SCHEMA_ID,
    schemaVersion: KUBERNETES_BUNDLE_SCHEMA_VERSION,
    collector: {
      name: 'sovaeye-k8s-collector.sh',
      version: '1.0.0',
      readOnly: true,
    },
    collectedAt: now,
    scope: {
      coverageLevel: 'cluster_metadata_export',
      collectionMethod: 'offline_kubectl_readonly_export',
      collectionSource: 'sovaeye-k8s-collector.sh',
      includedNamespaces: ['payments', 'portal'],
      excludedSystemNamespaces: ['kube-system', 'kube-public', 'kube-node-lease'],
      runtimeEnforcementVerified: false,
      unsupportedAreas: [
        'live_api_probing',
        'secret_payload_inspection',
        'etcd_runtime_decryption',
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
    modules: baseModules,
    ...overrides,
  };
}

function toSnapshot(
  bundle: unknown,
  filename = 'sovaeye-k8s-bundle.json'
): OfflineSnapshotInput {
  return {
    filename,
    rawContent: typeof bundle === 'string' ? bundle : JSON.stringify(bundle),
    sourceLabel: 'unit_test',
  };
}

test.describe('Stage 8H.1 — Containers & Kubernetes Security Assessment (5/5 K8s · 51/60 Enterprise)', () => {
  const IMPLEMENTED_IDS = [
    K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
    K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
    K8S_POD_SECURITY_ADMISSION_MODULE_ID,
  ] as const;

  const COMPLETED_STORAGE_IDS = [
    'storage_backup_immutability',
    'storage_nas_export_acl_exposure',
  ] as const;

  test('1. Catalog & registry accounting: 5/5 Containers & Kubernetes implemented, 0/5 planned, 60/60 Enterprise total', () => {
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

    for (const id of IMPLEMENTED_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Missing descriptor for ${id}`);
      assert.equal(desc.domain, 'containers_kubernetes');
      assert.equal(desc.platformFamily, 'containers_orchestration');
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.ok(defaultAssessmentModuleRegistry.getExecutable(id));
      const offline = desc.executionMethods.find((m) => m.method === 'offline');
      const remote = desc.executionMethods.find((m) => m.method === 'remote');
      const agent = desc.executionMethods.find((m) => m.method === 'agent');
      assert.equal(offline?.status, 'supported');
      assert.equal(remote?.status, 'planned');
      assert.equal(agent?.status, 'planned');
    }

    for (const id of COMPLETED_STORAGE_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Missing descriptor for ${id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.ok(defaultAssessmentModuleRegistry.getExecutable(id));
    }
  });

  test('2. Bundle schema validation: accepts valid bundle, rejects cross-platform/malformed/oversized, strips prototype keys & scrubs secrets', () => {
    const valid = summarizeKubernetesOfflineBundleValidation(
      toSnapshot(makeHardenedStage8h1Bundle())
    );
    assert.equal(valid.valid, true);
    assert.equal(valid.schemaId, KUBERNETES_BUNDLE_SCHEMA_ID);
    assert.equal(valid.cluster?.clusterName, 'prod-eu-k8s-01');
    assert.deepEqual(valid.availableSections, ['apiServer', 'rbac', 'podSecurity']);
    assert.equal(valid.secretLeakRedacted, false);

    // Cross-platform rejection (e.g., network bundle)
    const networkBundle = {
      schemaId: 'sovaeye.network_firewall.offline_bundle',
      schemaVersion: '1.0.0',
      collector: { name: 'net', version: '1.0.0', readOnly: true },
      collectedAt: new Date().toISOString(),
      scope: { coverageLevel: 'single_device_config' },
      device: { hostname: 'fw-01', vendor: 'cisco', platform: 'IOS-XE', deviceRole: 'router' },
      modules: {},
    };
    const cross = parseAndValidateKubernetesOfflineBundle(toSnapshot(networkBundle));
    assert.equal(cross.ok, false);
    assert.equal(cross.code, 'CROSS_PLATFORM_BUNDLE_REJECTED');

    // Malformed JSON
    const malformed = parseAndValidateKubernetesOfflineBundle(toSnapshot('{not-valid-json'));
    assert.equal(malformed.ok, false);

    // Oversized > 512 KB
    const oversized = parseAndValidateKubernetesOfflineBundle(
      toSnapshot('{"schemaId":"x","pad":"' + 'A'.repeat(530 * 1024) + '"}')
    );
    assert.equal(oversized.ok, false);

    // Prototype pollution stripping + secret scrubbing
    const rawWithProtoAndSecrets = JSON.stringify({
      ...makeHardenedStage8h1Bundle(),
      modules: {
        apiServer: {
          status: 'ok',
          anonymousAuthEnabled: false,
          authorizationModes: ['Node', 'RBAC'],
          kubeconfig: 'client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQ==',
          secretData: ["eyJ", "hbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzYSJ9.signature1234567890"].join(''),
          nestedLeak: 'Bearer super-secret-sa-token-999999999',
        },
      },
    }).replace(
      '"status":"ok"',
      '"status":"ok","__proto__":{"polluted":true},"constructor":{"bad":1}'
    );

    const parsed = parseAndValidateKubernetesOfflineBundle(toSnapshot(rawWithProtoAndSecrets));
    assert.equal(parsed.ok, true);
    assert.equal(parsed.bundle.secretLeakDetected, true);
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    const serialized = JSON.stringify(parsed.bundle.modules);
    assert.ok(!serialized.includes('LS0tLS1CRUdJTi'));
    assert.ok(!serialized.includes('eyJhbGciOiJSUzI1Ni'));
    assert.ok(!serialized.includes('super-secret-sa-token-999999999'));
    assert.ok(serialized.includes('[REDACTED_SENSITIVE_MATERIAL]'));
  });

  test('3. k8s_apiserver_control_plane: hardened PASS, unverified encryption WARNING, insecure FAIL, custom threshold, missing -> insufficient_evidence', async () => {
    const profile = makeOfflineProfile();
    const auth = makeAuth();

    // 3a. Hardened baseline (including verified encryptionAtRestEffectivenessVerified: true)
    const passRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeHardenedStage8h1Bundle()),
    });
    assert.equal(passRes.status, 'completed');
    assert.equal(passRes.findings.length, 5);
    assert.ok(passRes.findings.every((f) => f.resultStatus === 'pass'));
    // Confirm CredentialManager did NOT redact authorizationModes or tokenAuthFileEnabled
    const apiEv = passRes.evidence[0]?.content as { section?: { authorizationModes?: unknown; tokenAuthFileEnabled?: unknown } };
    assert.deepEqual(apiEv?.section?.authorizationModes, ['Node', 'RBAC']);
    assert.equal(apiEv?.section?.tokenAuthFileEnabled, false);

    // 3b. Configured encryption provider WITHOUT runtime verification -> WARNING (never PASS)
    const base = makeHardenedStage8h1Bundle();
    const unverifiedEnc = {
      ...base,
      modules: {
        ...(base.modules as Record<string, unknown>),
        apiServer: {
          ...((base.modules as Record<string, Record<string, unknown>>).apiServer),
          encryptionAtRestEffectivenessVerified: false,
          auditLogMaxAgeDays: 14,
        },
      },
    };
    const warnRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      moduleSettings: { minAuditLogMaxAgeDays: 30 },
      offlineSnapshot: toSnapshot(unverifiedEnc),
    });
    assert.equal(warnRes.findings.find((f) => f.controlId === 'K8S-API-005')?.resultStatus, 'warning');
    assert.equal(warnRes.findings.find((f) => f.controlId === 'K8S-API-003')?.resultStatus, 'warning');

    // 3c. Insecure API server configuration -> all 5 FAIL
    const insecure = {
      ...base,
      modules: {
        apiServer: {
          status: 'ok',
          sourceKind: 'static_pod_manifest',
          anonymousAuthEnabled: true,
          authorizationModes: ['AlwaysAllow'],
          tokenAuthFileEnabled: true,
          basicAuthFileEnabled: true,
          insecurePortEnabled: true,
          insecureBindAddress: '0.0.0.0',
          publicEndpointExposed: true,
          publicEndpointAuthorizedCidrsRestricted: false,
          enabledAdmissionPlugins: ['AlwaysAdmit'],
          disabledAdmissionPlugins: ['NodeRestriction', 'PodSecurity'],
          auditPolicyConfigured: false,
          auditLogPathConfigured: false,
          tlsMinVersion: 'VersionTLS10',
          tlsStrongCiphersOnly: false,
          clientCaConfigured: false,
          encryptionProviderConfigured: false,
          encryptionProviderType: 'identity_only',
          encryptionAtRestEffectivenessVerified: false,
        },
      },
    };
    const failRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(insecure),
    });
    assert.equal(failRes.findings.length, 5);
    assert.ok(failRes.findings.every((f) => f.resultStatus === 'fail'));
    assert.equal(failRes.findings.find((f) => f.controlId === 'K8S-API-001')?.severity, 'Critical');

    // 3d. Missing apiServer section -> insufficient_evidence (never PASS)
    const missingSection = { ...base, modules: {} };
    const missingRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(missingSection),
    });
    assert.equal(missingRes.status, 'insufficient_evidence');
    assert.ok(missingRes.findings.every((f) => f.resultStatus === 'insufficient_evidence'));
  });

  test('4. k8s_rbac_least_privilege: hardened PASS, insecure FAIL, default SA automount WARNING, metadata preserved, missing -> insufficient_evidence', async () => {
    const profile = makeOfflineProfile();
    const auth = makeAuth();

    // 4a. Hardened baseline
    const passRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeHardenedStage8h1Bundle()),
    });
    assert.equal(passRes.status, 'completed');
    assert.equal(passRes.findings.length, 5);
    assert.ok(passRes.findings.every((f) => f.resultStatus === 'pass'));

    // 4b. Insecure RBAC (excessive cluster-admin, wildcard role, cluster-wide secret read, impersonate/exec, default SA elevated)
    const base = makeHardenedStage8h1Bundle();
    const insecureRbac = {
      ...base,
      modules: {
        rbac: {
          status: 'ok',
          inventoryComplete: true,
          clusterRoles: [
            {
              kind: 'ClusterRole',
              name: 'overprivileged-deployer',
              isSystemRole: false,
              rules: [
                { apiGroups: ['*'], resources: ['*', 'secrets', 'pods/exec'], verbs: ['*', 'impersonate'] },
              ],
            },
          ],
          roles: [],
          clusterRoleBindings: [
            {
              kind: 'ClusterRoleBinding',
              name: 'dev-cluster-admin-1',
              roleKind: 'ClusterRole',
              roleName: 'cluster-admin',
              isSystemBinding: false,
              subjects: [{ kind: 'User', name: 'dev-a', namespace: null }],
            },
            {
              kind: 'ClusterRoleBinding',
              name: 'dev-cluster-admin-2',
              roleKind: 'ClusterRole',
              roleName: 'cluster-admin',
              isSystemBinding: false,
              subjects: [{ kind: 'Group', name: 'system:anonymous', namespace: null }],
            },
          ],
          roleBindings: [
            {
              kind: 'RoleBinding',
              name: 'default-sa-edit',
              namespace: 'payments',
              roleKind: 'ClusterRole',
              roleName: 'edit',
              isSystemBinding: false,
              subjects: [{ kind: 'ServiceAccount', name: 'default', namespace: 'payments' }],
            },
          ],
          serviceAccounts: [
            {
              name: 'default',
              namespace: 'payments',
              isDefaultServiceAccount: true,
              automountServiceAccountToken: null,
              boundToElevatedRole: true,
            },
          ],
          entriesTruncated: false,
        },
      },
    };
    const failRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(insecureRbac),
    });
    assert.equal(failRes.findings.length, 5);
    assert.ok(failRes.findings.every((f) => f.resultStatus === 'fail'));
    assert.equal(failRes.findings.find((f) => f.controlId === 'K8S-RBAC-001')?.severity, 'Critical');
    assert.equal(failRes.findings.find((f) => f.controlId === 'K8S-RBAC-004')?.severity, 'Critical');

    // 4c. Default SA with unset automountServiceAccountToken (no bindings) -> WARNING
    const automountWarn = {
      ...base,
      modules: {
        rbac: {
          ...((base.modules as Record<string, Record<string, unknown>>).rbac),
          serviceAccounts: [
            {
              name: 'default',
              namespace: 'batch',
              isDefaultServiceAccount: true,
              automountServiceAccountToken: null,
              boundToElevatedRole: false,
            },
          ],
        },
      },
    };
    const warnRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(automountWarn),
    });
    assert.equal(warnRes.findings.find((f) => f.controlId === 'K8S-RBAC-005')?.resultStatus, 'warning');

    // 4d. Missing rbac section -> insufficient_evidence
    const missingRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot({ ...base, modules: {} }),
    });
    assert.equal(missingRes.status, 'insufficient_evidence');
  });

  test('5. k8s_pod_security_admission: hardened PASS, explicit insecure FAIL, omitted fields WARNING, system-only not_applicable, missing -> insufficient_evidence', async () => {
    const profile = makeOfflineProfile();
    const auth = makeAuth();

    // 5a. Hardened baseline
    const passRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeHardenedStage8h1Bundle()),
    });
    assert.equal(passRes.status, 'completed');
    assert.equal(passRes.findings.length, 5);
    assert.ok(passRes.findings.every((f) => f.resultStatus === 'pass'));

    // 5b. Explicitly insecure workload & namespace PSA
    const base = makeHardenedStage8h1Bundle();
    const insecurePsa = {
      ...base,
      modules: {
        podSecurity: {
          status: 'ok',
          namespaces: [
            { name: 'batch', isSystemNamespace: false, enforceLevel: 'privileged', warnLevel: 'unset', auditLevel: 'unset' },
          ],
          workloads: [
            {
              kind: 'Deployment',
              name: 'risky-runner',
              namespace: 'batch',
              isSystemNamespace: false,
              hostNetwork: true,
              hostPID: true,
              hostIPC: false,
              hostPathVolumes: ['/var/run/docker.sock'],
              podRunAsNonRoot: false,
              podSeccompProfileType: 'Unconfined',
              containers: [
                {
                  name: 'runner',
                  privileged: true,
                  allowPrivilegeEscalation: true,
                  runAsNonRoot: false,
                  runAsUser: 0,
                  readOnlyRootFilesystem: false,
                  addedCapabilities: ['SYS_ADMIN'],
                  dropsAllCapabilities: false,
                  seccompProfileType: 'Unconfined',
                  hasCpuLimit: false,
                  hasMemoryLimit: false,
                  hasCpuRequest: false,
                  hasMemoryRequest: false,
                },
              ],
            },
          ],
          entriesTruncated: false,
        },
      },
    };
    const failRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(insecurePsa),
    });
    assert.equal(failRes.findings.length, 5);
    assert.ok(failRes.findings.every((f) => f.resultStatus === 'fail'));
    assert.equal(failRes.findings.find((f) => f.controlId === 'K8S-PSA-002')?.severity, 'Critical');

    // 5c. Missing/unset container securityContext fields -> WARNING (distinct from explicit FAIL)
    const unsetPsa = {
      ...base,
      modules: {
        podSecurity: {
          status: 'ok',
          namespaces: [
            { name: 'payments', isSystemNamespace: false, enforceLevel: 'restricted', warnLevel: 'restricted', auditLevel: 'restricted' },
          ],
          workloads: [
            {
              kind: 'Deployment',
              name: 'unset-ctx-app',
              namespace: 'payments',
              isSystemNamespace: false,
              hostNetwork: false,
              hostPID: false,
              hostIPC: false,
              hostPathVolumes: [],
              podRunAsNonRoot: null,
              podSeccompProfileType: null,
              containers: [
                {
                  name: 'app',
                  privileged: false,
                  allowPrivilegeEscalation: null,
                  runAsNonRoot: null,
                  runAsUser: null,
                  readOnlyRootFilesystem: null,
                  addedCapabilities: [],
                  dropsAllCapabilities: null,
                  seccompProfileType: null,
                  hasCpuLimit: true,
                  hasMemoryLimit: true,
                  hasCpuRequest: true,
                  hasMemoryRequest: true,
                },
              ],
            },
          ],
          entriesTruncated: false,
        },
      },
    };
    const warnRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(unsetPsa),
    });
    assert.equal(warnRes.findings.find((f) => f.controlId === 'K8S-PSA-002')?.resultStatus, 'warning');
    assert.equal(warnRes.findings.find((f) => f.controlId === 'K8S-PSA-004')?.resultStatus, 'warning');

    // 5d. System-namespace-only scope -> not_applicable
    const systemOnly = {
      ...base,
      modules: {
        podSecurity: {
          status: 'ok',
          namespaces: [
            { name: 'kube-system', isSystemNamespace: true, enforceLevel: 'privileged', warnLevel: 'unset', auditLevel: 'unset' },
          ],
          workloads: [],
          entriesTruncated: false,
        },
      },
    };
    const naRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_POD_SECURITY_ADMISSION_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(systemOnly),
    });
    assert.ok(naRes.findings.every((f) => f.resultStatus === 'not_applicable'));
  });

  test('6. Security boundaries: cluster scope mismatch, planned modules (501), remote/agent blocked, mutating auth rejected, collector read-only static audit', async () => {
    const profile = makeOfflineProfile('other-cluster-us-02');
    const auth = makeAuth({ targetScope: 'other-cluster-us-02' });

    // Cluster scope mismatch
    const mismatchRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
      profile,
      authorization: auth,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeHardenedStage8h1Bundle()),
    });
    assert.equal(mismatchRes.evidence.length, 0);
    assert.ok(mismatchRes.collectionErrors.some((e) => e.code === 'CLUSTER_SCOPE_MISMATCH'));

    // Stage 8J Storage & Backup modules reject cross-domain K8s bundles cleanly
    for (const [storageId, family] of [
      ['storage_backup_immutability', 'storage_backup'],
      ['storage_nas_export_acl_exposure', 'storage_backup'],
    ] as const) {
      const crossRes = await defaultAssessmentModuleRunner.execute({
        moduleId: storageId,
        profile: { ...makeOfflineProfile(), platformFamily: family },
        authorization: makeAuth({
          platformScope: ['containers_orchestration', 'cloud_platforms', 'storage_backup'],
        }),
        executionMethod: 'offline',
        offlineSnapshot: toSnapshot(makeHardenedStage8h1Bundle()),
      });
      assert.equal(crossRes.status, 'insufficient_evidence');
      assert.ok(crossRes.collectionErrors.some((e) => e.code === 'CROSS_PLATFORM_BUNDLE_REJECTED'));
    }

    // Remote and agent methods blocked on implemented K8s modules
    for (const method of ['remote', 'agent'] as const) {
      const blockedRes = await defaultAssessmentModuleRunner.execute({
        moduleId: K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
        profile: makeOfflineProfile(),
        authorization: makeAuth(),
        executionMethod: method,
      });
      assert.equal(blockedRes.status, 'not_implemented');
    }

    // Mutating authorization rejected with READ_ONLY_VIOLATION
    const mutatingRes = await defaultAssessmentModuleRunner.execute({
      moduleId: K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
      profile: makeOfflineProfile(),
      authorization: makeAuth({ operationMode: 'remediate' as unknown as 'read_only' }),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeHardenedStage8h1Bundle()),
    });
    assert.equal(mutatingRes.status, 'failed');
    assert.equal(mutatingRes.code, 'READ_ONLY_VIOLATION');

    // Static safety audit of collectors/kubernetes/sovaeye-k8s-collector.sh
    const collectorPath = resolve('collectors/kubernetes/sovaeye-k8s-collector.sh');
    const script = readFileSync(collectorPath, 'utf8');
    const nonCommentLines = script
      .split('\n')
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');
    assert.ok(script.includes('sovaeye.containers_kubernetes.offline_bundle'));
    assert.ok(nonCommentLines.includes('readOnly: true'));
    assert.ok(
      !/\bkubectl\s+(?:-[^\n]*\s+)*(apply|patch|delete|create|replace|edit|exec|run|cp|port-forward)\b/i.test(
        nonCommentLines
      )
    );
    assert.ok(!/\bkubectl\s+(?:-[^\n]*\s+)*get\s+secrets?\b/i.test(nonCommentLines));
  });
});
