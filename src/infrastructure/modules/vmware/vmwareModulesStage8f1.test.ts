import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  parseAndValidateVmwareOfflineBundle,
  summarizeVmwareOfflineBundleValidation,
  summarizeLinuxOfflineBundleValidation,
  summarizeWindowsOfflineBundleValidation,
  summarizeAdOfflineBundleValidation,
  summarizeIdpOfflineBundleValidation,
  VMWARE_BUNDLE_SCHEMA_ID,
  VMWARE_BUNDLE_SCHEMA_VERSION,
  type InfrastructureAuthorization,
  type InfrastructureConnectionProfile,
} from '../../index.ts';

function makeVmwareProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'prof_vmware_test_01',
    displayName: 'Authorized VMware vSphere Offline Target',
    platformFamily: 'vmware',
    adapterId: 'offline_evidence_bundle',
    targetHost: 'vc01.corp.example',
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: {
      verifyCertificates: true,
      allowSelfSigned: false,
    },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'collect_readonly_config', 'ingest_offline_snapshot'],
    authorizationScope: 'Authorized read-only VMware offline audit',
    status: 'unverified',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeVmwareAuth(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = new Date().toISOString();
  const future = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();
  return {
    id: 'auth_vmware_test_01',
    targetScope: 'vc01.corp.example',
    platformScope: ['vmware'],
    allowedConnectionMethods: ['offline_snapshot', 'https_rest', 'ssh'],
    permittedOperations: ['validate_connection', 'collect_readonly_config', 'ingest_offline_snapshot'],
    expiresAt: future,
    authorizingIdentity: 'virt-security-auditor@corp.example',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-2026-8F01',
    createdAt: now,
    ...overrides,
  };
}

function makeHardenedVmwareBundle(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const now = new Date();
  const notBefore = new Date(now.getTime() - 60 * 24 * 60 * 60 * 1000).toISOString();
  const notAfter = new Date(now.getTime() + 250 * 24 * 60 * 60 * 1000).toISOString();

  return {
    schemaId: VMWARE_BUNDLE_SCHEMA_ID,
    schemaVersion: VMWARE_BUNDLE_SCHEMA_VERSION,
    collector: {
      name: 'sovaeye-vmware-collector.ps1',
      version: '1.0.0',
      readOnly: true,
      durationMs: 1420,
    },
    collectedAt: now.toISOString(),
    scope: {
      coverageLevel: 'vcenter_inventory',
      collectionMethod: 'offline_powercli_export',
      collectionSource: 'vc01.corp.example',
      includesVcenter: true,
      singleHostSnapshot: false,
      vcenterWideClaimSupported: true,
      esxiHostCountCollected: 2,
      totalEsxiHostsInInventory: 2,
      unsupportedAreas: [],
      limitsApplied: {
        maxHosts: 25,
        maxRecordsPerCategory: 200,
        maxOutputBytes: 491520,
        maxRuntimeSeconds: 120,
      },
      truncatedSections: [],
    },
    vcenter: {
      present: true,
      instanceId: 'vc-prod-01',
      hostname: 'vc01.corp.example',
      productName: 'VMware vCenter Server',
      version: '8.0.3',
      build: '24022515',
      apiVersion: '8.0.3.0',
      applianceOsVersion: 'Photon OS 4.0',
      ssoDomain: 'vsphere.local',
      vcenterManagedHostCount: 2,
      deploymentType: 'vcsa_embedded_psc',
      services: [
        { name: 'vpxd', state: 'started', startupType: 'automatic', exposedExternally: false },
        { name: 'vami-ssh', state: 'stopped', startupType: 'disabled', exposedExternally: false },
      ],
      loggingAudit: {
        remoteSyslogConfigured: true,
        syslogProtocol: 'tls',
        syslogTargetsCount: 2,
        auditLoggingEnabled: true,
        logForwardingStatus: 'healthy',
      },
    },
    esxiHosts: [
      {
        hostId: 'host-01',
        hostname: 'esxi01.corp.example',
        productName: 'VMware ESXi',
        version: '8.0.3',
        build: '24022510',
        clusterName: 'Cluster-A',
        datacenterName: 'DC1',
        managedByVcenter: true,
        reportedVcenterHostname: 'vc01.corp.example',
        connectionState: 'connected',
        powerState: 'poweredOn',
        inMaintenanceMode: false,
      },
      {
        hostId: 'host-02',
        hostname: 'esxi02.corp.example',
        productName: 'VMware ESXi',
        version: '8.0.3',
        build: '24022510',
        clusterName: 'Cluster-A',
        datacenterName: 'DC1',
        managedByVcenter: true,
        reportedVcenterHostname: 'vc01.corp.example',
        connectionState: 'connected',
        powerState: 'poweredOn',
        inMaintenanceMode: false,
      },
    ],
    collectionErrors: [],
    modules: {
      esxiHostAccess: {
        status: 'ok',
        hosts: [
          {
            hostId: 'host-01',
            hostname: 'esxi01.corp.example',
            managedByVcenter: true,
            lockdownMode: 'normal',
            vcenterReportedLockdownMode: 'normal',
            exceptionUsers: ['vpxuser'],
            sshRunning: false,
            sshPolicy: 'off',
            esxiShellRunning: false,
            esxiShellPolicy: 'off',
            dcuiRunning: true,
            esxiShellTimeOutSeconds: 900,
            esxiShellInteractiveTimeOutSeconds: 900,
            dcuiTimeOutSeconds: 600,
            services: [
              { key: 'TSM-SSH', label: 'SSH', running: false, policy: 'off' },
              { key: 'TSM', label: 'ESXi Shell', running: false, policy: 'off' },
              { key: 'DCUI', label: 'DCUI', running: true, policy: 'on' },
              { key: 'slpd', label: 'SLP', running: false, policy: 'off' },
              { key: 'CIMHttpServer', label: 'CIM', running: false, policy: 'off' },
            ],
            firewallRules: [
              {
                id: 'sshServer',
                label: 'SSH Server',
                enabled: true,
                allowedAllIps: false,
                allowedIpSubnets: ['10.10.0.0/24'],
                direction: 'inbound',
              },
            ],
            hostPostureContext: {
              secureBootEnabled: true,
              tpmPresent: true,
              tpmAttestationStatus: 'passed',
              vibAcceptanceLevel: 'PartnerSupported',
              ntpRunning: true,
              syslogConfigured: true,
            },
          },
          {
            hostId: 'host-02',
            hostname: 'esxi02.corp.example',
            managedByVcenter: true,
            lockdownMode: 'normal',
            vcenterReportedLockdownMode: 'normal',
            exceptionUsers: ['vpxuser'],
            sshRunning: false,
            sshPolicy: 'off',
            esxiShellRunning: false,
            esxiShellPolicy: 'off',
            dcuiRunning: true,
            esxiShellTimeOutSeconds: 900,
            esxiShellInteractiveTimeOutSeconds: 900,
            dcuiTimeOutSeconds: 600,
            services: [
              { key: 'TSM-SSH', label: 'SSH', running: false, policy: 'off' },
              { key: 'TSM', label: 'ESXi Shell', running: false, policy: 'off' },
              { key: 'DCUI', label: 'DCUI', running: true, policy: 'on' },
              { key: 'slpd', label: 'SLP', running: false, policy: 'off' },
              { key: 'CIMHttpServer', label: 'CIM', running: false, policy: 'off' },
            ],
            firewallRules: [
              {
                id: 'sshServer',
                label: 'SSH Server',
                enabled: true,
                allowedAllIps: false,
                allowedIpSubnets: ['10.10.0.0/24'],
                direction: 'inbound',
              },
            ],
            hostPostureContext: {
              secureBootEnabled: true,
              tpmPresent: true,
              tpmAttestationStatus: 'passed',
              vibAcceptanceLevel: 'PartnerSupported',
              ntpRunning: true,
              syslogConfigured: true,
            },
          },
        ],
        hostsTruncated: false,
      },
      vcenterRbacSso: {
        status: 'ok',
        ssoDomain: 'vsphere.local',
        vamiAccess: {
          sshEnabled: false,
          bashShellEnabled: false,
          bashShellTimeoutMinutes: 0,
          webClientSessionTimeoutMinutes: 15,
        },
        passwordPolicy: {
          minLength: 14,
          minNumericChars: 1,
          minSpecialChars: 1,
          minUppercaseChars: 1,
          minLowercaseChars: 1,
          maxLifetimeDays: 90,
          passwordReuseCount: 5,
        },
        lockoutPolicy: {
          maxFailedAttempts: 3,
          failedAttemptIntervalSeconds: 180,
          autoUnlockIntervalSeconds: 300,
        },
        identitySources: [
          {
            name: 'vsphere.local',
            type: 'local_vsphere',
            isDefault: false,
            tlsEnabled: true,
          },
          {
            name: 'corp.example',
            type: 'ad_over_ldaps',
            isDefault: true,
            tlsEnabled: true,
          },
        ],
        roles: [
          {
            roleId: '-1',
            name: 'Admin',
            isSystem: true,
            privileges: ['Authorization.ModifyPermissions', 'Global.Settings'],
            privilegeCount: 312,
          },
          {
            roleId: '-2',
            name: 'ReadOnly',
            isSystem: true,
            privileges: ['System.Read', 'System.View'],
            privilegeCount: 18,
          },
          {
            roleId: '1001',
            name: 'VM-Operator-Scoped',
            isSystem: false,
            privileges: ['VirtualMachine.Interact.PowerOn'],
            privilegeCount: 12,
          },
        ],
        permissions: [
          {
            principal: 'VSPHERE.LOCAL\\Administrators',
            isGroup: true,
            roleId: '-1',
            roleName: 'Admin',
            entityId: 'global-root',
            entityName: 'Global Root',
            entityType: 'Global',
            propagate: true,
            principalDisabled: false,
            principalOrphaned: false,
            lastActivityDaysAgo: 5,
          },
          {
            principal: 'CORP\\Virt-Tier0-Admins',
            isGroup: true,
            roleId: '-1',
            roleName: 'Admin',
            entityId: 'group-d1',
            entityName: 'Datacenters',
            entityType: 'RootFolder',
            propagate: true,
            principalDisabled: false,
            principalOrphaned: false,
            lastActivityDaysAgo: 10,
          },
          {
            principal: 'CORP\\SOC-Auditors',
            isGroup: true,
            roleId: '-2',
            roleName: 'ReadOnly',
            entityId: 'group-d1',
            entityName: 'Datacenters',
            entityType: 'RootFolder',
            propagate: true,
            principalDisabled: false,
            principalOrphaned: false,
            lastActivityDaysAgo: 3,
          },
        ],
        rolesTruncated: false,
        permissionsTruncated: false,
      },
      tlsCertificates: {
        status: 'ok',
        esxiCertificateMode: 'custom',
        tlsVerificationStrict: true,
        tlsEndpoints: [
          {
            endpointId: 'ep-vc01-rhttpproxy',
            targetType: 'vcenter_rhttpproxy',
            targetName: 'vc01.corp.example',
            tls10Enabled: false,
            tls11Enabled: false,
            tls12Enabled: true,
            tls13Enabled: true,
            weakCiphersEnabled: false,
            enabledWeakCipherNames: [],
          },
          {
            endpointId: 'ep-esxi01-hostd',
            targetType: 'esxi_host',
            targetName: 'esxi01.corp.example',
            tls10Enabled: false,
            tls11Enabled: false,
            tls12Enabled: true,
            tls13Enabled: false,
            weakCiphersEnabled: false,
            enabledWeakCipherNames: [],
          },
          {
            endpointId: 'ep-esxi02-hostd',
            targetType: 'esxi_host',
            targetName: 'esxi02.corp.example',
            tls10Enabled: false,
            tls11Enabled: false,
            tls12Enabled: true,
            tls13Enabled: false,
            weakCiphersEnabled: false,
            enabledWeakCipherNames: [],
          },
        ],
        certificates: [
          {
            certId: 'cert-vc01',
            targetType: 'vcenter_machine_ssl',
            targetName: 'vc01.corp.example',
            subjectCn: 'vc01.corp.example',
            sanDnsNames: ['vc01.corp.example'],
            issuer: 'CN=Corp Issuing CA 01, DC=corp, DC=example',
            issuerType: 'enterprise_ca',
            notBefore,
            notAfter,
            keyAlgorithm: 'RSA',
            keySizeBits: 2048,
            signatureAlgorithm: 'sha256WithRSAEncryption',
            chainComplete: true,
            hostnameMatchesTarget: true,
          },
          {
            certId: 'cert-esxi01',
            targetType: 'esxi_host',
            targetName: 'esxi01.corp.example',
            subjectCn: 'esxi01.corp.example',
            sanDnsNames: ['esxi01.corp.example'],
            issuer: 'CN=Corp Issuing CA 01, DC=corp, DC=example',
            issuerType: 'enterprise_ca',
            notBefore,
            notAfter,
            keyAlgorithm: 'ECDSA',
            keySizeBits: 256,
            signatureAlgorithm: 'ecdsa-with-SHA256',
            chainComplete: true,
            hostnameMatchesTarget: true,
          },
          {
            certId: 'cert-esxi02',
            targetType: 'esxi_host',
            targetName: 'esxi02.corp.example',
            subjectCn: 'esxi02.corp.example',
            sanDnsNames: ['esxi02.corp.example'],
            issuer: 'CN=Corp Issuing CA 01, DC=corp, DC=example',
            issuerType: 'enterprise_ca',
            notBefore,
            notAfter,
            keyAlgorithm: 'RSA',
            keySizeBits: 3072,
            signatureAlgorithm: 'sha384WithRSAEncryption',
            chainComplete: true,
            hostnameMatchesTarget: true,
          },
        ],
        certificatesTruncated: false,
      },
    },
    ...overrides,
  };
}

describe('Stage 8F.1 — VMware & Virtualization Security Assessment Modules (3/6 Operational)', () => {
  it('1. Catalog & registry counts: all 6/6 VMware implemented and 60/60 total enterprise modules operational', () => {
    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const vmwareDomain = metrics.byDomain.find((d) => d.domain === 'vmware_virtualization');
    assert.ok(vmwareDomain, 'Expected vmware_virtualization domain');
    assert.equal(vmwareDomain.total, 6);
    assert.equal(vmwareDomain.implemented, 6);
    assert.equal(vmwareDomain.planned, 0);

    const implementedVmwareIds = [
      'vmware_esxi_lockdown_shell',
      'vmware_esxi_vib_secure_boot',
      'vmware_vcenter_rbac_sso',
      'vmware_vswitch_network_isolation',
      'vmware_tls_certificate_posture',
      'vmware_syslog_ntp_patch_baseline',
    ];
    const completedStorageSampleIds = [
      'storage_backup_immutability',
      'storage_nas_export_acl_exposure',
    ];

    for (const id of implementedVmwareIds) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Missing descriptor for ${id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.equal(desc.evidenceSchema.schemaId, VMWARE_BUNDLE_SCHEMA_ID);
      assert.equal(desc.evidenceSchema.version, VMWARE_BUNDLE_SCHEMA_VERSION);
      assert.equal(desc.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(desc.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');
    }

    for (const id of completedStorageSampleIds) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Missing descriptor for ${id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.ok(defaultAssessmentModuleRegistry.getExecutable(id));
    }
  });

  it('2. Schema validator: accepts valid VMware bundle and rejects malformed, oversized, cross-platform, unexpected-key, and overclaiming bundles', () => {
    const validRaw = JSON.stringify(makeHardenedVmwareBundle());
    const okSummary = summarizeVmwareOfflineBundleValidation({
      filename: 'vmware-prod.json',
      rawContent: validRaw,
    });
    assert.equal(okSummary.valid, true, okSummary.errors.join('; '));
    assert.equal(okSummary.code, 'VMWARE_BUNDLE_VALIDATED');
    assert.equal(okSummary.esxiHostCount, 2);
    assert.equal(okSummary.conflictCount, 0);

    // Invalid JSON
    const badJson = parseAndValidateVmwareOfflineBundle({
      filename: 'broken.json',
      rawContent: '{ not valid json',
    });
    assert.equal(badJson.ok, false);

    // Unexpected top-level key
    const extraKey = parseAndValidateVmwareOfflineBundle({
      filename: 'extra.json',
      rawContent: JSON.stringify({ ...makeHardenedVmwareBundle(), rogueField: true }),
    });
    assert.equal(extraKey.ok, false);
    if (!extraKey.ok) {
      assert.equal(extraKey.code, 'INVALID_VMWARE_BUNDLE_SCHEMA');
    }

    // Unsupported schema version
    const wrongVer = parseAndValidateVmwareOfflineBundle({
      filename: 'v2.json',
      rawContent: JSON.stringify({ ...makeHardenedVmwareBundle(), schemaVersion: '2.0.0' }),
    });
    assert.equal(wrongVer.ok, false);

    // Oversized (> 512 KB)
    const oversized = parseAndValidateVmwareOfflineBundle({
      filename: 'huge.json',
      rawContent: JSON.stringify({
        ...makeHardenedVmwareBundle(),
        modules: { esxiHostAccess: { pad: 'x'.repeat(560 * 1024) } },
      }),
    });
    assert.equal(oversized.ok, false);

    // Single host claiming vcenterWideClaimSupported=true must be rejected
    const overclaim = parseAndValidateVmwareOfflineBundle({
      filename: 'overclaim.json',
      rawContent: JSON.stringify({
        ...makeHardenedVmwareBundle(),
        scope: {
          ...(makeHardenedVmwareBundle().scope as Record<string, unknown>),
          coverageLevel: 'single_esxi_host',
          singleHostSnapshot: true,
          vcenterWideClaimSupported: true,
        },
      }),
    });
    assert.equal(overclaim.ok, false);

    // Cross-platform bundles MUST be rejected with CROSS_PLATFORM_BUNDLE_REJECTED
    for (const foreignSchema of [
      'sovaeye.linux.offline_bundle',
      'sovaeye.windows.offline_bundle',
      'sovaeye.ad_identity.offline_bundle',
      'sovaeye.idp.sso_mfa',
    ]) {
      const foreign = parseAndValidateVmwareOfflineBundle({
        filename: 'foreign.json',
        rawContent: JSON.stringify({
          schemaId: foreignSchema,
          schemaVersion: '1.0.0',
          collectedAt: new Date().toISOString(),
        }),
      });
      assert.equal(foreign.ok, false);
      if (!foreign.ok) {
        assert.equal(foreign.code, 'CROSS_PLATFORM_BUNDLE_REJECTED');
      }
    }
  });

  it('3. vmware_esxi_lockdown_shell: evaluates hardened, insecure, EOL, standalone, conflicting, and insufficient-evidence fixtures', async () => {
    // 3a. Hardened fixture -> zero failures
    const hardenedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_esxi_lockdown_shell',
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'hardened.json',
        rawContent: JSON.stringify(makeHardenedVmwareBundle()),
      },
    });
    assert.equal(hardenedRes.status, 'completed');
    assert.ok(hardenedRes.findings.length >= 6);
    assert.equal(
      hardenedRes.findings.filter((f) => f.resultStatus === 'fail').length,
      0,
      'Hardened ESXi bundle must have zero failures'
    );
    assert.equal(
      hardenedRes.findings.find((f) => f.controlId === 'VMW-ESXI-002')?.resultStatus,
      'pass'
    );
    assert.equal(
      hardenedRes.findings.find((f) => f.controlId === 'VMW-ESXI-003')?.resultStatus,
      'pass'
    );

    // 3b. Insecure + EOL 6.7 + drift + conflict fixture
    const insecureBundle = makeHardenedVmwareBundle({
      esxiHosts: [
        {
          hostId: 'host-01',
          hostname: 'esxi01.corp.example',
          productName: 'VMware ESXi',
          version: '6.7.0',
          build: '19898904',
          managedByVcenter: true,
          reportedVcenterHostname: 'vc-wrong.corp.example', // host-vs-vCenter mismatch
          connectionState: 'connected',
          powerState: 'poweredOn',
        },
        {
          hostId: 'host-02',
          hostname: 'esxi02.corp.example',
          productName: 'VMware ESXi',
          version: '8.0.3',
          build: '24022510',
          managedByVcenter: true,
          reportedVcenterHostname: 'vc01.corp.example',
          connectionState: 'connected',
          powerState: 'poweredOn',
        },
      ],
      modules: {
        esxiHostAccess: {
          status: 'ok',
          hosts: [
            {
              hostId: 'host-01',
              hostname: 'esxi01.corp.example',
              managedByVcenter: true,
              lockdownMode: 'disabled',
              vcenterReportedLockdownMode: 'normal', // host-vs-vCenter lockdown conflict
              exceptionUsers: ['root', 'vpxuser', 'u2', 'u3', 'u4'],
              sshRunning: true,
              sshPolicy: 'on',
              esxiShellRunning: true,
              esxiShellPolicy: 'on',
              dcuiRunning: true,
              esxiShellTimeOutSeconds: 0,
              esxiShellInteractiveTimeOutSeconds: 0,
              dcuiTimeOutSeconds: 0,
              services: [
                { key: 'TSM-SSH', label: 'SSH', running: true, policy: 'on' },
                { key: 'TSM', label: 'ESXi Shell', running: true, policy: 'on' },
                { key: 'slpd', label: 'SLP', running: true, policy: 'on' },
                { key: 'CIMHttpServer', label: 'CIM', running: true, policy: 'on' },
              ],
              firewallRules: [
                {
                  id: 'sshServer',
                  label: 'SSH Server',
                  enabled: true,
                  allowedAllIps: true,
                  allowedIpSubnets: ['0.0.0.0/0'],
                  direction: 'inbound',
                },
              ],
              hostPostureContext: {
                secureBootEnabled: false,
                tpmPresent: false,
                tpmAttestationStatus: null,
                vibAcceptanceLevel: 'CommunitySupported',
                ntpRunning: false,
                syslogConfigured: false,
              },
            },
            {
              hostId: 'host-02',
              hostname: 'esxi02.corp.example',
              managedByVcenter: true,
              lockdownMode: 'normal',
              vcenterReportedLockdownMode: 'normal',
              exceptionUsers: ['vpxuser'],
              sshRunning: false,
              sshPolicy: 'off',
              esxiShellRunning: false,
              esxiShellPolicy: 'off',
              dcuiRunning: true,
              esxiShellTimeOutSeconds: 900,
              esxiShellInteractiveTimeOutSeconds: 900,
              dcuiTimeOutSeconds: 600,
              services: [
                { key: 'TSM-SSH', label: 'SSH', running: false, policy: 'off' },
                { key: 'TSM', label: 'ESXi Shell', running: false, policy: 'off' },
              ],
              firewallRules: [
                {
                  id: 'sshServer',
                  label: 'SSH Server',
                  enabled: true,
                  allowedAllIps: false,
                  allowedIpSubnets: ['10.10.0.0/24'],
                  direction: 'inbound',
                },
              ],
            },
          ],
          hostsTruncated: false,
        },
      },
    });

    const insecureRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_esxi_lockdown_shell',
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'insecure.json',
        rawContent: JSON.stringify(insecureBundle),
      },
    });
    assert.equal(insecureRes.status, 'completed');
    assert.equal(
      insecureRes.findings.find((f) => f.controlId === 'VMW-ESXI-000')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRes.findings.find((f) => f.controlId === 'VMW-ESXI-001')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRes.findings.find((f) => f.controlId === 'VMW-ESXI-002')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRes.findings.find((f) => f.controlId === 'VMW-ESXI-003')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRes.findings.find((f) => f.controlId === 'VMW-ESXI-004')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRes.findings.find((f) => f.controlId === 'VMW-ESXI-005')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRes.findings.find((f) => f.controlId === 'VMW-ESXI-006')?.resultStatus,
      'fail'
    );

    // 3c. Insufficient evidence (missing section -> insufficient_evidence, never PASS)
    const missingSectionBundle = makeHardenedVmwareBundle({ modules: {} });
    const missingSectionRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_esxi_lockdown_shell',
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'missing-section.json',
        rawContent: JSON.stringify(missingSectionBundle),
      },
    });
    assert.equal(missingSectionRes.status, 'insufficient_evidence');
    assert.ok(missingSectionRes.findings.every((f) => f.resultStatus !== 'pass'));

    // Standalone host with unknown version 9.9 + missing SSH/timeouts/firewall/hardware -> never PASS, no CVE fabrication
    const partialHostBundle = makeHardenedVmwareBundle({
      esxiHosts: [
        {
          hostId: 'host-01',
          hostname: 'esxi01.corp.example',
          version: '9.9.1',
          build: '9999999',
          managedByVcenter: false,
        },
      ],
      vcenter: { present: false, services: [], loggingAudit: null },
      scope: {
        coverageLevel: 'single_esxi_host',
        collectionMethod: 'offline_powercli_export',
        collectionSource: 'esxi01.corp.example',
        includesVcenter: false,
        singleHostSnapshot: true,
        vcenterWideClaimSupported: false,
        esxiHostCountCollected: 1,
        unsupportedAreas: ['vcenter_sso_rbac'],
        limitsApplied: {
          maxHosts: 1,
          maxRecordsPerCategory: 200,
          maxOutputBytes: 491520,
          maxRuntimeSeconds: 120,
        },
        truncatedSections: [],
      },
      modules: {
        esxiHostAccess: {
          status: 'partial',
          hosts: [
            {
              hostId: 'host-01',
              hostname: 'esxi01.corp.example',
              managedByVcenter: false,
              lockdownMode: null,
              exceptionUsers: null,
              sshRunning: null,
              sshPolicy: 'unknown',
              esxiShellRunning: null,
              esxiShellPolicy: 'unknown',
              dcuiRunning: null,
              esxiShellTimeOutSeconds: null,
              esxiShellInteractiveTimeOutSeconds: null,
              dcuiTimeOutSeconds: null,
              services: [],
              firewallRules: null,
              hostPostureContext: null,
            },
          ],
          hostsTruncated: false,
        },
      },
    });
    const partialRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_esxi_lockdown_shell',
      profile: makeVmwareProfile({ targetHost: 'esxi01.corp.example' }),
      authorization: makeVmwareAuth({ targetScope: 'esxi01.corp.example' }),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'standalone-partial.json',
        rawContent: JSON.stringify(partialHostBundle),
      },
    });
    assert.equal(partialRes.status, 'insufficient_evidence');
    assert.equal(
      partialRes.findings.find((f) => f.controlId === 'VMW-ESXI-001')?.resultStatus,
      'insufficient_evidence'
    );
    assert.equal(
      partialRes.findings.find((f) => f.controlId === 'VMW-ESXI-002')?.resultStatus,
      'not_applicable'
    );
    assert.equal(
      partialRes.findings.find((f) => f.controlId === 'VMW-ESXI-003')?.resultStatus,
      'insufficient_evidence'
    );
    assert.equal(
      partialRes.findings.find((f) => f.controlId === 'VMW-ESXI-004')?.resultStatus,
      'insufficient_evidence'
    );
    assert.equal(
      partialRes.findings.find((f) => f.controlId === 'VMW-ESXI-005')?.resultStatus,
      'insufficient_evidence'
    );
    assert.equal(
      partialRes.findings.find((f) => f.controlId === 'VMW-ESXI-006')?.resultStatus,
      'insufficient_evidence'
    );
    assert.ok(!JSON.stringify(partialRes.findings).includes('CVE-'));
  });

  it('4. vmware_vcenter_rbac_sso: enforces single-host anti-overclaim, role/propagation rules, conflict detection, built-in vs custom roles, and stale privileges', async () => {
    // 4a. Hardened fixture
    const hardenedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_vcenter_rbac_sso',
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'hardened-vc.json',
        rawContent: JSON.stringify(makeHardenedVmwareBundle()),
      },
    });
    assert.equal(hardenedRes.status, 'completed');
    assert.equal(
      hardenedRes.findings.filter((f) => f.resultStatus === 'fail').length,
      0,
      'Hardened vCenter RBAC/SSO bundle should have zero failures'
    );
    assert.equal(
      hardenedRes.findings.find((f) => f.controlId === 'VMW-RBAC-002')?.resultStatus,
      'pass'
    );
    assert.equal(
      hardenedRes.findings.find((f) => f.controlId === 'VMW-RBAC-004')?.resultStatus,
      'pass'
    );

    // 4b. Single ESXi host snapshot MUST NOT claim vCenter coverage -> insufficient_evidence
    const singleHostBundle = makeHardenedVmwareBundle({
      vcenter: { present: false, services: [], loggingAudit: null },
      scope: {
        coverageLevel: 'single_esxi_host',
        collectionMethod: 'offline_powercli_export',
        collectionSource: 'esxi01.corp.example',
        includesVcenter: false,
        singleHostSnapshot: true,
        vcenterWideClaimSupported: false,
        esxiHostCountCollected: 1,
        unsupportedAreas: ['vcenter_sso_rbac'],
        limitsApplied: {
          maxHosts: 1,
          maxRecordsPerCategory: 200,
          maxOutputBytes: 491520,
          maxRuntimeSeconds: 120,
        },
        truncatedSections: [],
      },
      modules: {
        vcenterRbacSso: {
          status: 'not_collected',
          ssoDomain: null,
          passwordPolicy: null,
          lockoutPolicy: null,
          identitySources: null,
          vamiAccess: null,
          roles: null,
          permissions: null,
        },
      },
    });
    const singleHostRbacRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_vcenter_rbac_sso',
      profile: makeVmwareProfile({ targetHost: 'esxi01.corp.example' }),
      authorization: makeVmwareAuth({ targetScope: 'esxi01.corp.example' }),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'single-esxi.json',
        rawContent: JSON.stringify(singleHostBundle),
      },
    });
    assert.equal(singleHostRbacRes.status, 'insufficient_evidence');
    assert.ok(singleHostRbacRes.findings.every((f) => f.resultStatus !== 'pass'));
    assert.ok(singleHostRbacRes.findings.some((f) => f.resultStatus === 'insufficient_evidence'));

    // 4c. Insecure + EOL vCenter 7.0 + SSO domain conflict + custom admin role + propagation sprawl + overlapping Admin/NoAccess + disabled/stale accounts
    const insecureRbacBundle = makeHardenedVmwareBundle({
      vcenter: {
        ...(makeHardenedVmwareBundle().vcenter as Record<string, unknown>),
        version: '7.0.3',
        ssoDomain: 'vsphere.local',
        loggingAudit: {
          remoteSyslogConfigured: true,
          syslogProtocol: 'udp',
          syslogTargetsCount: 1,
          auditLoggingEnabled: false,
        },
      },
      modules: {
        vcenterRbacSso: {
          status: 'ok',
          ssoDomain: 'other-sso.local', // conflict with vcenter.ssoDomain
          vamiAccess: {
            sshEnabled: true,
            bashShellEnabled: true,
            bashShellTimeoutMinutes: 0,
            webClientSessionTimeoutMinutes: 120,
          },
          passwordPolicy: {
            minLength: 8,
            minNumericChars: 0,
            minSpecialChars: 0,
            minUppercaseChars: 0,
            minLowercaseChars: 1,
            maxLifetimeDays: 0,
            passwordReuseCount: 0,
          },
          lockoutPolicy: {
            maxFailedAttempts: 0,
            failedAttemptIntervalSeconds: 0,
            autoUnlockIntervalSeconds: 0,
          },
          identitySources: [
            {
              name: 'corp.example',
              type: 'ad_over_ldap',
              isDefault: true,
              tlsEnabled: false,
            },
          ],
          roles: [
            {
              roleId: '-1',
              name: 'Admin',
              isSystem: false, // metadata conflict: built-in Admin marked isSystem=false
              privileges: ['Authorization.ModifyPermissions', 'Global.Settings'],
              privilegeCount: 312,
            },
            {
              roleId: '-5',
              name: 'NoAccess',
              isSystem: true,
              privileges: [],
              privilegeCount: 0,
            },
            {
              roleId: '2001',
              name: 'Custom-SuperAdmin',
              isSystem: false,
              privileges: [
                'Authorization.ModifyPermissions',
                'Authorization.ModifyRoles',
                'Host.Config.Settings',
              ],
              privilegeCount: 280,
            },
          ],
          permissions: [
            {
              principal: 'CORP\\Domain Users',
              isGroup: true,
              roleId: '-1',
              roleName: 'Admin',
              entityId: 'global-root',
              entityName: 'Global Root',
              entityType: 'Global',
              propagate: true,
              principalDisabled: false,
              principalOrphaned: false,
              lastActivityDaysAgo: 180,
            },
            {
              principal: 'CORP\\j.formeradmin',
              isGroup: false,
              roleId: '-1',
              roleName: 'Admin',
              entityId: 'group-d1',
              entityName: 'Datacenters',
              entityType: 'RootFolder',
              propagate: true,
              principalDisabled: true,
              principalOrphaned: true,
              lastActivityDaysAgo: 240,
            },
            {
              principal: 'CORP\\j.formeradmin',
              isGroup: false,
              roleId: '-5',
              roleName: 'NoAccess',
              entityId: 'domain-c1',
              entityName: 'Cluster-A',
              entityType: 'Cluster',
              propagate: true,
              principalDisabled: true,
              principalOrphaned: true,
              lastActivityDaysAgo: 240,
            },
          ],
          rolesTruncated: false,
          permissionsTruncated: false,
        },
      },
    });
    const insecureRbacRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_vcenter_rbac_sso',
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'insecure-vc-rbac.json',
        rawContent: JSON.stringify(insecureRbacBundle),
      },
    });
    assert.equal(insecureRbacRes.status, 'completed');
    assert.equal(
      insecureRbacRes.findings.find((f) => f.controlId === 'VMW-RBAC-000')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRbacRes.findings.find((f) => f.controlId === 'VMW-RBAC-001')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRbacRes.findings.find((f) => f.controlId === 'VMW-RBAC-002')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRbacRes.findings.find((f) => f.controlId === 'VMW-RBAC-003')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRbacRes.findings.find((f) => f.controlId === 'VMW-RBAC-004')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRbacRes.findings.find((f) => f.controlId === 'VMW-RBAC-005')?.resultStatus,
      'fail'
    );
    assert.equal(
      insecureRbacRes.findings.find((f) => f.controlId === 'VMW-RBAC-006')?.resultStatus,
      'fail'
    );

    // 4d. Anti-inference test: missing role definition and null propagate MUST emit insufficient_evidence (never PASS)
    const missingRoleDefBundle = makeHardenedVmwareBundle({
      modules: {
        vcenterRbacSso: {
          status: 'ok',
          ssoDomain: 'vsphere.local',
          vamiAccess: { sshEnabled: false, bashShellEnabled: false },
          passwordPolicy: null,
          lockoutPolicy: null,
          identitySources: null,
          roles: null,
          permissions: [
            {
              principal: 'CORP\\Mystery-Team',
              isGroup: true,
              roleId: '9999',
              roleName: 'UndefinedRole',
              entityId: 'group-d1',
              entityName: 'Datacenters',
              entityType: 'RootFolder',
              propagate: null,
              principalDisabled: null,
              principalOrphaned: null,
              lastActivityDaysAgo: null,
            },
          ],
          rolesTruncated: false,
          permissionsTruncated: false,
        },
      },
    });
    const antiInferRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_vcenter_rbac_sso',
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'missing-role-def.json',
        rawContent: JSON.stringify(missingRoleDefBundle),
      },
    });
    assert.equal(
      antiInferRes.findings.find((f) => f.controlId === 'VMW-RBAC-002')?.resultStatus,
      'insufficient_evidence'
    );
    assert.equal(
      antiInferRes.findings.find((f) => f.controlId === 'VMW-RBAC-003')?.resultStatus,
      'insufficient_evidence'
    );
    assert.equal(
      antiInferRes.findings.find((f) => f.controlId === 'VMW-RBAC-004')?.resultStatus,
      'insufficient_evidence'
    );
    assert.equal(
      antiInferRes.findings.find((f) => f.controlId === 'VMW-RBAC-006')?.resultStatus,
      'insufficient_evidence'
    );
  });

  it('5. vmware_tls_certificate_posture: tests hardened, weak TLS/crypto/trust/thumbprint, inventory conflicts, and certificate expiration edge cases', async () => {
    // 5a. Hardened fixture
    const hardenedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_tls_certificate_posture',
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'hardened-tls.json',
        rawContent: JSON.stringify(makeHardenedVmwareBundle()),
      },
    });
    assert.equal(hardenedRes.status, 'completed');
    assert.equal(hardenedRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.equal(
      hardenedRes.findings.find((f) => f.controlId === 'VMW-TLS-002')?.resultStatus,
      'pass'
    );
    assert.equal(
      hardenedRes.findings.find((f) => f.controlId === 'VMW-TLS-003')?.resultStatus,
      'pass'
    );
    assert.equal(
      hardenedRes.findings.find((f) => f.controlId === 'VMW-TLS-004')?.resultStatus,
      'pass'
    );
    assert.equal(
      hardenedRes.findings.find((f) => f.controlId === 'VMW-TLS-005')?.resultStatus,
      'pass'
    );
    assert.equal(
      hardenedRes.findings.find((f) => f.controlId === 'VMW-TLS-006')?.resultStatus,
      'pass'
    );

    // 5b. Certificate expiration edge cases using fixed referenceNow
    const refNow = new Date('2026-06-15T12:00:00.000Z');
    const makeCertBundle = (certOverrides: Record<string, unknown>) =>
      makeHardenedVmwareBundle({
        modules: {
          tlsCertificates: {
            status: 'ok',
            esxiCertificateMode: 'custom',
            tlsVerificationStrict: true,
            tlsEndpoints: [
              {
                endpointId: 'ep-vc01',
                targetType: 'vcenter_rhttpproxy',
                targetName: 'vc01.corp.example',
                tls10Enabled: false,
                tls11Enabled: false,
                tls12Enabled: true,
                tls13Enabled: true,
                weakCiphersEnabled: false,
                enabledWeakCipherNames: [],
              },
            ],
            certificates: [
              {
                certId: 'cert-edge',
                targetType: 'vcenter_machine_ssl',
                targetName: 'vc01.corp.example',
                subjectCn: 'vc01.corp.example',
                sanDnsNames: ['vc01.corp.example'],
                issuer: 'CN=Corp CA',
                issuerType: 'enterprise_ca',
                notBefore: '2025-06-15T12:00:00.000Z',
                notAfter: '2027-06-15T12:00:00.000Z',
                keyAlgorithm: 'RSA',
                keySizeBits: 2048,
                signatureAlgorithm: 'sha256WithRSAEncryption',
                chainComplete: true,
                hostnameMatchesTarget: true,
                ...certOverrides,
              },
            ],
            certificatesTruncated: false,
          },
        },
      });

    const runExpiryEdge = async (certOverrides: Record<string, unknown>) => {
      const r = await defaultAssessmentModuleRunner.execute({
        moduleId: 'vmware_tls_certificate_posture',
        profile: makeVmwareProfile(),
        authorization: makeVmwareAuth(),
        executionMethod: 'offline',
        moduleSettings: {
          certCriticalDays: 30,
          certWarningDays: 90,
          referenceNow: refNow.toISOString(),
        },
        offlineSnapshot: {
          filename: 'cert-edge.json',
          rawContent: JSON.stringify(makeCertBundle(certOverrides)),
        },
      });
      return r.findings.find((f) => f.controlId === 'VMW-TLS-003')!;
    };

    // Expired (notAfter < now) -> Critical fail
    const expiredFinding = await runExpiryEdge({ notAfter: '2026-06-14T12:00:00.000Z' });
    assert.equal(expiredFinding.resultStatus, 'fail');
    assert.equal(expiredFinding.severity, 'Critical');

    // Exact boundary (notAfter === now) -> Critical fail
    const exactBoundaryFinding = await runExpiryEdge({ notAfter: '2026-06-15T12:00:00.000Z' });
    assert.equal(exactBoundaryFinding.resultStatus, 'fail');
    assert.equal(exactBoundaryFinding.severity, 'Critical');

    // Not yet valid (notBefore > now) -> High fail
    const notYetValidFinding = await runExpiryEdge({
      notBefore: '2026-07-01T00:00:00.000Z',
      notAfter: '2027-07-01T00:00:00.000Z',
    });
    assert.equal(notYetValidFinding.resultStatus, 'fail');
    assert.equal(notYetValidFinding.severity, 'High');

    // Imminent expiry (<= 30 days) -> High fail
    const imminentFinding = await runExpiryEdge({ notAfter: '2026-07-05T12:00:00.000Z' });
    assert.equal(imminentFinding.resultStatus, 'fail');
    assert.equal(imminentFinding.severity, 'High');

    // Warning window (31..90 days) -> Medium warning
    const warningFinding = await runExpiryEdge({ notAfter: '2026-08-15T12:00:00.000Z' });
    assert.equal(warningFinding.resultStatus, 'warning');
    assert.equal(warningFinding.severity, 'Medium');

    // Missing notAfter -> insufficient_evidence (never PASS)
    const missingDateFinding = await runExpiryEdge({ notAfter: null });
    assert.equal(missingDateFinding.resultStatus, 'insufficient_evidence');

    // 5c. Weak TLS 1.0/1.1 + weak cipher + self-signed + hostname mismatch + RSA 1024 + SHA-1 + thumbprint + inventory conflict
    const weakTlsBundle = makeHardenedVmwareBundle({
      vcenter: {
        ...(makeHardenedVmwareBundle().vcenter as Record<string, unknown>),
        loggingAudit: {
          remoteSyslogConfigured: true,
          syslogProtocol: 'udp',
          syslogTargetsCount: 1,
          auditLoggingEnabled: true,
        },
      },
      modules: {
        tlsCertificates: {
          status: 'ok',
          esxiCertificateMode: 'thumbprint',
          tlsVerificationStrict: false,
          tlsEndpoints: [
            {
              endpointId: 'ep-esxi-unlisted',
              targetType: 'esxi_host',
              targetName: 'esxi-unlisted.corp.example', // not in esxiHosts -> conflict
              tls10Enabled: true,
              tls11Enabled: true,
              tls12Enabled: true,
              tls13Enabled: false,
              weakCiphersEnabled: true,
              enabledWeakCipherNames: ['TLS_RSA_WITH_RC4_128_SHA'],
            },
          ],
          certificates: [
            {
              certId: 'cert-weak',
              targetType: 'esxi_host',
              targetName: 'esxi-unlisted.corp.example',
              subjectCn: 'localhost.localdomain',
              sanDnsNames: ['localhost.localdomain'],
              issuer: 'CN=localhost.localdomain',
              issuerType: 'self_signed',
              notBefore: '2025-01-01T00:00:00.000Z',
              notAfter: '2027-01-01T00:00:00.000Z',
              keyAlgorithm: 'RSA',
              keySizeBits: 1024,
              signatureAlgorithm: 'sha1WithRSAEncryption',
              chainComplete: false,
              hostnameMatchesTarget: false,
            },
          ],
          certificatesTruncated: false,
        },
      },
    });
    const weakTlsRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_tls_certificate_posture',
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'weak-tls.json',
        rawContent: JSON.stringify(weakTlsBundle),
      },
    });
    assert.equal(weakTlsRes.findings.find((f) => f.controlId === 'VMW-TLS-000')?.resultStatus, 'fail');
    assert.equal(weakTlsRes.findings.find((f) => f.controlId === 'VMW-TLS-001')?.resultStatus, 'fail');
    assert.equal(weakTlsRes.findings.find((f) => f.controlId === 'VMW-TLS-002')?.resultStatus, 'fail');
    assert.equal(weakTlsRes.findings.find((f) => f.controlId === 'VMW-TLS-004')?.resultStatus, 'fail');
    assert.equal(weakTlsRes.findings.find((f) => f.controlId === 'VMW-TLS-005')?.resultStatus, 'fail');
    assert.equal(weakTlsRes.findings.find((f) => f.controlId === 'VMW-TLS-006')?.resultStatus, 'fail');
  });

  it('6. Determinism, evidence reference integrity, and automatic secret redaction across all 3 VMware modules', async () => {
    const leakedSecret = 'VmwareSuperSecretPass_8F1_9911!';
    const leakedPem = ["-----BEGIN", " PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----"].join('');
    const baseBundle = makeHardenedVmwareBundle();
    const modulesObj = baseBundle.modules as Record<string, Record<string, unknown>>;
    modulesObj.esxiHostAccess = {
      ...modulesObj.esxiHostAccess,
      vcenterPassword: leakedSecret,
      diagnosticNote: `vmware-api-session-id=abcdef1234567890abcd ${leakedPem}`,
    };
    const raw = JSON.stringify(baseBundle);

    for (const moduleId of [
      'vmware_esxi_lockdown_shell',
      'vmware_vcenter_rbac_sso',
      'vmware_tls_certificate_posture',
    ]) {
      const run1 = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeVmwareProfile(),
        authorization: makeVmwareAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'vmware-redaction.json', rawContent: raw },
      });
      const run2 = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeVmwareProfile(),
        authorization: makeVmwareAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'vmware-redaction.json', rawContent: raw },
      });

      assert.equal(run1.status, 'completed');
      assert.deepEqual(
        run1.findings.map((f) => f.findingId),
        run2.findings.map((f) => f.findingId),
        `${moduleId}: finding IDs must be deterministic across repeated runs`
      );
      assert.deepEqual(
        run1.findings.map((f) => f.fingerprint),
        run2.findings.map((f) => f.fingerprint),
        `${moduleId}: fingerprints must be deterministic`
      );

      // Every pass/fail/warning finding must reference an existing collected evidence ID
      const evidenceIds = new Set(run1.evidence.map((e) => e.evidenceId));
      for (const f of run1.findings) {
        if (f.resultStatus === 'pass' || f.resultStatus === 'fail' || f.resultStatus === 'warning') {
          assert.ok(f.evidenceReferences.length > 0, `${moduleId} ${f.controlId}: missing evidence ref`);
          for (const ref of f.evidenceReferences) {
            assert.ok(evidenceIds.has(ref), `${moduleId} ${f.controlId}: unknown evidence ref ${ref}`);
          }
        }
      }

      // Secrets must never appear in serialized execution result
      const serialized = JSON.stringify(run1);
      assert.ok(!serialized.includes(leakedSecret), `${moduleId}: password leaked in result`);
      assert.ok(!serialized.includes('BEGIN PRIVATE KEY'), `${moduleId}: PEM private key leaked`);
      assert.ok(
        run1.collectionErrors.some((e) => e.code === 'SENSITIVE_MATERIAL_REDACTED'),
        `${moduleId}: expected SENSITIVE_MATERIAL_REDACTED collection notice`
      );
    }
  });

  it('7. Authorization enforcement, read-only enforcement, remote/agent blocking, and planned module blocking', async () => {
    const raw = JSON.stringify(makeHardenedVmwareBundle());

    // Missing authorization
    const unauth = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_esxi_lockdown_shell',
      profile: makeVmwareProfile(),
      authorization: null,
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: raw },
    });
    assert.equal(unauth.status, 'failed');
    assert.equal(unauth.code, 'AUTHORIZATION_REQUIRED');

    // Mutating authorization rejected
    const mutating = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_vcenter_rbac_sso',
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth({
        operationMode: 'mutating' as unknown as 'read_only',
      }),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: raw },
    });
    assert.equal(mutating.status, 'failed');
    assert.equal(mutating.code, 'READ_ONLY_VIOLATION');

    // Remote and agent methods MUST return not_implemented on all 3 implemented VMware modules
    for (const moduleId of [
      'vmware_esxi_lockdown_shell',
      'vmware_vcenter_rbac_sso',
      'vmware_tls_certificate_posture',
    ]) {
      for (const method of ['remote', 'agent'] as const) {
        const res = await defaultAssessmentModuleRunner.execute({
          moduleId,
          profile: makeVmwareProfile({
            connectionMethod: method === 'remote' ? 'https_rest' : 'offline_snapshot',
          }),
          authorization: makeVmwareAuth(),
          executionMethod: method,
        });
        assert.equal(res.status, 'not_implemented');
        assert.equal(res.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
      }
    }

    // Stage 8J Storage modules MUST reject cross-domain VMware bundles cleanly
    for (const storageEntry of [
      { id: 'storage_backup_immutability', platformFamily: 'storage_backup' as const },
      { id: 'storage_nas_export_acl_exposure', platformFamily: 'storage_backup' as const },
    ]) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId: storageEntry.id,
        profile: makeVmwareProfile({ platformFamily: storageEntry.platformFamily }),
        authorization: makeVmwareAuth({ platformScope: [storageEntry.platformFamily] }),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'ok.json', rawContent: raw },
      });
      assert.equal(res.status, 'insufficient_evidence');
      assert.ok(res.collectionErrors.some((e) => e.code === 'CROSS_PLATFORM_BUNDLE_REJECTED'));
    }
  });

  it('8. Collector read-only safety audit and backward compatibility of existing offline bundle validators', () => {
    const collectorPath = path.resolve(
      process.cwd(),
      'collectors/vmware/sovaeye-vmware-collector.ps1'
    );
    assert.ok(fs.existsSync(collectorPath), 'VMware PowerCLI collector script must exist');
    const script = fs.readFileSync(collectorPath, 'utf8');

    // Strip comment lines before checking for mutating cmdlets
    const codeLines = script
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');

    const forbiddenMutatingCmdlets = [
      /\bSet-VMHost/i,
      /\bSet-VM\b/i,
      /\bSet-AdvancedSetting/i,
      /\bSet-VMHostService/i,
      /\bStart-VMHostService/i,
      /\bStop-VMHostService/i,
      /\bRestart-VMHost/i,
      /\bNew-VIRole/i,
      /\bSet-VIRole/i,
      /\bNew-VIPermission/i,
      /\bRemove-VIPermission/i,
      /\bInvoke-VMScript/i,
      /\bNew-VMHostAccount/i,
      /\bSet-VMHostAccount/i,
    ];
    for (const pattern of forbiddenMutatingCmdlets) {
      assert.ok(
        !pattern.test(codeLines),
        `VMware collector must not invoke mutating PowerCLI cmdlet matching ${pattern}`
      );
    }

    assert.ok(script.includes('sovaeye.vmware.offline_bundle'), 'Collector must declare schemaId');
    assert.ok(script.includes('MaxHosts'), 'Collector must enforce MaxHosts bound');
    assert.ok(script.includes('MaxRecordsPerCategory'), 'Collector must enforce record bound');
    assert.ok(script.includes('MaxOutputBytes'), 'Collector must enforce output byte bound');
    assert.ok(script.includes('MaxRuntimeSeconds'), 'Collector must enforce runtime bound');

    // Backward compatibility checks on existing offline validators
    const nowIso = new Date().toISOString();
    const linuxOk = summarizeLinuxOfflineBundleValidation({
      filename: 'linux.json',
      rawContent: JSON.stringify({
        schemaId: 'sovaeye.linux.offline_bundle',
        schemaVersion: '1.1.0',
        collector: { name: 'sovaeye-linux-collector.sh', version: '1.1.0', readOnly: true },
        collectedAt: nowIso,
        host: {
          hostnameIdentifier: 'srv01.local',
          osRelease: { id: 'ubuntu', versionId: '24.04', prettyName: 'Ubuntu 24.04 LTS' },
          kernelRelease: '6.8.0',
          architecture: 'x86_64',
        },
        collectionErrors: [],
        modules: {},
      }),
    });
    assert.equal(linuxOk.valid, true, linuxOk.errors.join('; '));

    const winOk = summarizeWindowsOfflineBundleValidation({
      filename: 'win.json',
      rawContent: JSON.stringify({
        schemaId: 'sovaeye.windows.offline_bundle',
        schemaVersion: '1.2.0',
        collector: { name: 'sovaeye-windows-collector.ps1', version: '1.2.0', readOnly: true },
        collectedAt: nowIso,
        host: {
          hostnameIdentifier: 'WIN-SRV01',
          caption: 'Microsoft Windows Server 2022 Standard',
          version: '10.0.20348',
          buildNumber: 20348,
          architecture: '64-bit',
          productType: 'Server',
          partOfDomain: true,
        },
        collectionErrors: [],
        modules: {},
      }),
    });
    assert.equal(winOk.valid, true, winOk.errors.join('; '));

    const adOk = summarizeAdOfflineBundleValidation({
      filename: 'ad.json',
      rawContent: JSON.stringify({
        schemaId: 'sovaeye.ad_identity.offline_bundle',
        schemaVersion: '1.1.0',
        collector: { name: 'sovaeye-ad-collector.ps1', version: '1.1.0', readOnly: true },
        collectedAt: nowIso,
        scope: {
          coverageLevel: 'single_domain_controller',
          collectionScopeType: 'single_dc',
          singleDcSnapshot: true,
          forestWideClaimSupported: false,
          queriedDomainController: 'dc01.corp.example',
          queriedDomainDns: 'corp.example',
        },
        executionContext: {
          isElevatedAdmin: true,
          adPowerShellModuleAvailable: true,
          groupPolicyModuleAvailable: true,
          executedOnDomainController: true,
        },
        domain: {
          dnsRoot: 'corp.example',
          netBiosName: 'CORP',
          domainMode: 'Windows2016Domain',
          forestMode: 'Windows2016Forest',
        },
        domainController: {
          hostnameIdentifier: 'dc01.corp.example',
          isDomainController: true,
          osCaption: 'Microsoft Windows Server 2022 Standard',
          osVersion: '10.0.20348',
          buildNumber: 20348,
        },
        collectionErrors: [],
        modules: {},
      }),
    });
    assert.equal(adOk.valid, true, adOk.errors.join('; '));

    const idpOk = summarizeIdpOfflineBundleValidation({
      filename: 'idp.json',
      rawContent: JSON.stringify({
        schemaId: 'sovaeye.idp.sso_mfa',
        schemaVersion: '1.0.0',
        collector: { name: 'idp-export', version: '1.0.0', readOnly: true },
        collectedAt: nowIso,
        provider: 'microsoft_entra_id',
        tenantDomain: 'corp.example',
        scope: {
          coverageLevel: 'tenant_scoped',
          collectionScopeType: 'tenant_scoped',
          tenantScoped: true,
          tenantWideComplete: true,
        },
        collectionErrors: [],
        conditionalAccessPolicies: [],
      }),
    });
    assert.equal(idpOk.valid, true, idpOk.errors.join('; '));
  });
});
