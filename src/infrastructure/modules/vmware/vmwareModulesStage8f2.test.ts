import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  IMPLEMENTED_VMWARE_MODULES,
  IMPLEMENTED_WINDOWS_MODULES,
  IMPLEMENTED_LINUX_MODULES,
  IMPLEMENTED_AD_MODULES,
  VMWARE_BUNDLE_SCHEMA_ID,
  VMWARE_BUNDLE_SCHEMA_VERSION,
  VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID,
  VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID,
  VMWARE_SYSLOG_NTP_PATCH_MODULE_ID,
  summarizeVmwareOfflineBundleValidation,
} from '../index.ts';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  defaultInfrastructureRegistry,
} from '../../index.ts';
import { defaultScannerRegistry } from '../../../scanners/index.ts';
import {
  CredentialManager,
  redactSecretsInObject,
} from '../../credentialManager.ts';
import { OperatorAuthService } from '../../operatorAuth.ts';
import type {
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
} from '../../types.ts';

function makeVmwareProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'prof_vmware_8f2_test',
    displayName: 'VMware Offline Stage 8F.2 Profile',
    platformFamily: 'vmware',
    adapterId: 'offline_evidence_bundle',
    connectionMethod: 'offline_snapshot',
    targetHost: 'vc01.corp.example',
    credentialRefId: null,
    tlsSettings: {
      verifyCertificates: true,
      allowSelfSigned: false,
    },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'collect_readonly_config', 'ingest_offline_snapshot'],
    authorizationScope: 'vc01.corp.example',
    status: 'unverified',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeVmwareAuth(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = Date.now();
  return {
    id: 'auth_vmware_8f2_test',
    targetScope: 'vc01.corp.example',
    platformScope: ['vmware'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: new Date(now + 2 * 60 * 60 * 1000).toISOString(),
    authorizingIdentity: 'virt-sec-lead@corp.example',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-2026-8F02',
    createdAt: new Date(now).toISOString(),
    ...overrides,
  };
}

function makeFullHardenedStage8f2Bundle(
  overrides: Record<string, unknown> = {}
): Record<string, unknown> {
  const now = new Date();
  const recentPatch = new Date(now.getTime() - 20 * 24 * 60 * 60 * 1000).toISOString();
  const base: Record<string, unknown> = {
    schemaId: VMWARE_BUNDLE_SCHEMA_ID,
    schemaVersion: VMWARE_BUNDLE_SCHEMA_VERSION,
    collector: {
      name: 'sovaeye-vmware-collector.ps1',
      version: '1.1.0',
      readOnly: true,
      durationMs: 2100,
    },
    collectedAt: now.toISOString(),
    scope: {
      coverageLevel: 'vcenter_inventory',
      collectionMethod: 'powercli_readonly_offline_export',
      collectionSource: 'vcenter:vc01.corp.example',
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
      instanceId: 'vc-prod-8f2',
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
      ],
      loggingAudit: {
        remoteSyslogConfigured: true,
        syslogProtocol: 'tls',
        syslogTargetsCount: 1,
        auditLoggingEnabled: true,
        logForwardingStatus: 'healthy',
      },
    },
    esxiHosts: [
      {
        hostId: 'host-101',
        hostname: 'esxi01.corp.example',
        productName: 'VMware ESXi',
        version: '8.0.3',
        build: '24022510',
        clusterName: 'Prod-Cluster-01',
        datacenterName: 'DC-Primary',
        managedByVcenter: true,
        reportedVcenterHostname: 'vc01.corp.example',
        connectionState: 'connected',
        powerState: 'poweredOn',
        inMaintenanceMode: false,
      },
      {
        hostId: 'host-102',
        hostname: 'esxi02.corp.example',
        productName: 'VMware ESXi',
        version: '8.0.3',
        build: '24022510',
        clusterName: 'Prod-Cluster-01',
        datacenterName: 'DC-Primary',
        managedByVcenter: true,
        reportedVcenterHostname: 'vc01.corp.example',
        connectionState: 'connected',
        powerState: 'poweredOn',
        inMaintenanceMode: false,
      },
    ],
    collectionErrors: [],
    modules: {
      esxiIntegrity: {
        status: 'ok',
        hostsTruncated: false,
        hosts: [
          {
            hostId: 'host-101',
            hostname: 'esxi01.corp.example',
            managedByVcenter: true,
            bootType: 'uefi',
            secureBootSupported: true,
            secureBootEnabled: true,
            secureBootEnforcedVerified: true,
            tpmPresent: true,
            tpmVersion: '2.0',
            tpmAttestationStatus: 'passed',
            tpmAttestationVerified: true,
            tpmAttestationTimestamp: now.toISOString(),
            vibAcceptanceLevel: 'PartnerSupported',
            vcenterReportedVibAcceptanceLevel: 'PartnerSupported',
            execInstalledOnly: true,
            vibInventoryCollected: true,
            totalVibCount: 2,
            vibsTruncated: false,
            signatureVerificationCollected: true,
            vibs: [
              {
                name: 'esx-base',
                version: '8.0.3-0.0.24022510',
                vendor: 'VMware',
                acceptanceLevel: 'VMwareCertified',
                signatureVerified: true,
                signatureStatus: 'valid',
              },
              {
                name: 'oem-nvme',
                version: '2.1.0-1OEM',
                vendor: 'OEMPartner',
                acceptanceLevel: 'PartnerSupported',
                signatureVerified: true,
                signatureStatus: 'valid',
              },
            ],
            imageProfile: {
              name: 'ESXi-8.0U3-24022510-standard',
              vendor: 'VMware, Inc.',
              acceptanceLevel: 'PartnerSupported',
              depotSource: 'vLCM-Depot',
            },
          },
          {
            hostId: 'host-102',
            hostname: 'esxi02.corp.example',
            managedByVcenter: true,
            bootType: 'uefi',
            secureBootSupported: true,
            secureBootEnabled: true,
            secureBootEnforcedVerified: true,
            tpmPresent: true,
            tpmVersion: '2.0',
            tpmAttestationStatus: 'passed',
            tpmAttestationVerified: true,
            tpmAttestationTimestamp: now.toISOString(),
            vibAcceptanceLevel: 'PartnerSupported',
            vcenterReportedVibAcceptanceLevel: 'PartnerSupported',
            execInstalledOnly: true,
            vibInventoryCollected: true,
            totalVibCount: 1,
            vibsTruncated: false,
            signatureVerificationCollected: true,
            vibs: [
              {
                name: 'esx-base',
                version: '8.0.3-0.0.24022510',
                vendor: 'VMware',
                acceptanceLevel: 'VMwareCertified',
                signatureVerified: true,
                signatureStatus: 'valid',
              },
            ],
            imageProfile: {
              name: 'ESXi-8.0U3-24022510-standard',
              vendor: 'VMware, Inc.',
              acceptanceLevel: 'PartnerSupported',
              depotSource: 'vLCM-Depot',
            },
          },
        ],
      },
      vswitchPolicies: {
        status: 'ok',
        physicalNetworkEvidenceCollected: false,
        switchesTruncated: false,
        portGroupsTruncated: false,
        hosts: [
          {
            hostId: 'host-101',
            hostname: 'esxi01.corp.example',
            standardSwitches: [
              {
                name: 'vSwitch0',
                uplinks: ['vmnic0', 'vmnic1'],
                securityPolicy: {
                  allowPromiscuous: false,
                  forgedTransmits: false,
                  macChanges: false,
                },
                portGroups: [
                  {
                    name: 'Management Network',
                    vlanId: 10,
                    vlanType: 'access',
                    trafficRole: 'management',
                    allowPromiscuous: false,
                    forgedTransmits: false,
                    macChanges: false,
                    inheritsSecurityPolicy: false,
                  },
                  {
                    name: 'vMotion Network',
                    vlanId: 20,
                    vlanType: 'access',
                    trafficRole: 'vmotion',
                    allowPromiscuous: null,
                    forgedTransmits: null,
                    macChanges: null,
                    inheritsSecurityPolicy: true,
                  },
                ],
              },
            ],
            vmkernelNics: [
              {
                device: 'vmk0',
                portGroupName: 'Management Network',
                switchName: 'vSwitch0',
                switchType: 'standard',
                vlanId: 10,
                managementTrafficEnabled: true,
                vmotionEnabled: false,
                vsanEnabled: false,
                faultToleranceEnabled: false,
                storageTrafficEnabled: false,
              },
              {
                device: 'vmk1',
                portGroupName: 'vMotion Network',
                switchName: 'vSwitch0',
                switchType: 'standard',
                vlanId: 20,
                managementTrafficEnabled: false,
                vmotionEnabled: true,
                vsanEnabled: false,
                faultToleranceEnabled: false,
                storageTrafficEnabled: false,
              },
            ],
            physicalUplinks: [
              { device: 'vmnic0', linkUp: true, speedMb: 10000, physicalSwitchObserved: false },
              { device: 'vmnic1', linkUp: true, speedMb: 10000, physicalSwitchObserved: false },
            ],
          },
        ],
        distributedSwitches: [
          {
            vdsId: 'dvs-01',
            name: 'Prod-VDS-01',
            version: '8.0.0',
            uplinkCount: 2,
            connectedHostNames: ['esxi01.corp.example', 'esxi02.corp.example'],
            portGroups: [
              {
                name: 'Prod-App-VLAN100',
                key: 'dvportgroup-100',
                isUplinkPortGroup: false,
                vlanId: 100,
                vlanType: 'access',
                trafficRole: 'vm_workload',
                allowPromiscuous: false,
                forgedTransmits: false,
                macChanges: false,
                overrideSecurityPolicyAllowed: false,
              },
              {
                name: 'Prod-VDS-01-DVUplinks',
                key: 'dvportgroup-uplink',
                isUplinkPortGroup: true,
                vlanId: 4095,
                vlanType: 'trunk',
                allowPromiscuous: null,
                forgedTransmits: null,
                macChanges: null,
              },
            ],
          },
        ],
      },
      syslogNtpPatch: {
        status: 'ok',
        hostsTruncated: false,
        vcenter: {
          hostname: 'vc01.corp.example',
          version: '8.0.3',
          build: '24022515',
          syslogTargets: [
            {
              destination: 'tls://siem01.corp.example:6514',
              protocol: 'tls',
              port: 6514,
              deliveryVerified: true,
              deliveryStatus: 'verified',
            },
          ],
          syslogServiceRunning: true,
          ntpServers: ['ntp1.corp.example', 'ntp2.corp.example'],
          ntpServiceRunning: true,
          timeSynchronized: true,
          clockOffsetMs: 14,
          lastPatchedAt: recentPatch,
          pendingUpdatesCount: 0,
          patchHistoryCollected: true,
        },
        hosts: [
          {
            hostId: 'host-101',
            hostname: 'esxi01.corp.example',
            version: '8.0.3',
            build: '24022510',
            imageProfileName: 'ESXi-8.0U3-24022510-standard',
            syslogGlobalLogHost: 'ssl://siem01.corp.example:6514',
            syslogTargets: [
              {
                destination: 'ssl://siem01.corp.example:6514',
                protocol: 'tls',
                port: 6514,
                deliveryVerified: true,
                deliveryStatus: 'verified',
              },
            ],
            syslogLocalPersistentLogDir: '[datastore-logs] esxi01',
            syslogLocalPersistent: true,
            syslogServiceRunning: true,
            syslogServicePolicy: 'on',
            timeSyncProtocol: 'ntp',
            ntpServers: ['ntp1.corp.example', 'ntp2.corp.example'],
            ntpServiceRunning: true,
            ntpServicePolicy: 'on',
            timeSynchronized: true,
            clockOffsetMs: 12,
            hostTimestampUtc: now.toISOString(),
            patchHistoryCollected: true,
            lastPatchedAt: recentPatch,
            installedPatchCount: 15,
            vlcmManaged: true,
            vlcmComplianceStatus: 'compliant',
            baselineName: 'Prod-vLCM-8.0U3',
            pendingSecurityUpdatesCount: 0,
          },
          {
            hostId: 'host-102',
            hostname: 'esxi02.corp.example',
            version: '8.0.3',
            build: '24022510',
            imageProfileName: 'ESXi-8.0U3-24022510-standard',
            syslogGlobalLogHost: 'ssl://siem01.corp.example:6514',
            syslogTargets: [
              {
                destination: 'ssl://siem01.corp.example:6514',
                protocol: 'tls',
                port: 6514,
                deliveryVerified: true,
                deliveryStatus: 'verified',
              },
            ],
            syslogLocalPersistentLogDir: '[datastore-logs] esxi02',
            syslogLocalPersistent: true,
            syslogServiceRunning: true,
            syslogServicePolicy: 'on',
            timeSyncProtocol: 'ntp',
            ntpServers: ['ntp1.corp.example', 'ntp2.corp.example'],
            ntpServiceRunning: true,
            ntpServicePolicy: 'on',
            timeSynchronized: true,
            clockOffsetMs: 9,
            hostTimestampUtc: now.toISOString(),
            patchHistoryCollected: true,
            lastPatchedAt: recentPatch,
            installedPatchCount: 15,
            vlcmManaged: true,
            vlcmComplianceStatus: 'compliant',
            baselineName: 'Prod-vLCM-8.0U3',
            pendingSecurityUpdatesCount: 0,
          },
        ],
      },
    },
  };
  return { ...base, ...overrides };
}

describe('Stage 8F.2 — Complete VMware & Virtualization Security Assessment (6/6 VMware · 38/60 Enterprise)', () => {
  it('1. Catalog & registry accounting: 6/6 VMware implemented, 60/60 Enterprise implemented, 0 planned, preserved Web/API (13/19) & Adapters (2/11)', () => {
    assert.equal(IMPLEMENTED_VMWARE_MODULES.size, 6);
    assert.equal(IMPLEMENTED_WINDOWS_MODULES.size, 12);
    assert.equal(IMPLEMENTED_LINUX_MODULES.size, 10);
    assert.equal(IMPLEMENTED_AD_MODULES.size, 10);

    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const vmwareDomain = metrics.byDomain.find((d) => d.domain === 'vmware_virtualization');
    assert.ok(vmwareDomain, 'vmware_virtualization domain must exist');
    assert.equal(vmwareDomain.total, 6);
    assert.equal(vmwareDomain.implemented, 6);
    assert.equal(vmwareDomain.planned, 0);

    const stage8f2Ids = [
      VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID,
      VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID,
      VMWARE_SYSLOG_NTP_PATCH_MODULE_ID,
    ];
    for (const id of stage8f2Ids) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Descriptor must exist for ${id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.equal(desc.evidenceSchema.schemaId, VMWARE_BUNDLE_SCHEMA_ID);
      assert.equal(desc.evidenceSchema.version, VMWARE_BUNDLE_SCHEMA_VERSION);
      assert.equal(desc.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(desc.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');
      assert.ok(defaultAssessmentModuleRegistry.getExecutable(id), `${id} must have executable`);
    }

    // Preserved Web/API scanners (19/19) and Stage 8A adapters (2/11)
    const scanners = defaultScannerRegistry.listModules();
    assert.equal(scanners.length, 19);
    assert.equal(scanners.filter((p) => p.implementationStatus === 'implemented').length, 19);

    const adapters = defaultInfrastructureRegistry.listAdapters();
    assert.equal(adapters.length, 11);
    assert.equal(adapters.filter((a) => a.executable).length, 11);
  });

  it('2. vmware_esxi_vib_secure_boot: hardened pass, Secure Boot disabled, TPM present vs verified attestation, VIB acceptance/signature, missing metadata & conflict handling', async () => {
    // 2A. Hardened bundle passes VMW-INT-001..006
    const hardened = await defaultAssessmentModuleRunner.execute({
      moduleId: VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID,
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'esxi-int-hardened.json',
        rawContent: JSON.stringify(makeFullHardenedStage8f2Bundle()),
      },
    });
    assert.equal(hardened.status, 'completed');
    assert.equal(hardened.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.equal(hardened.findings.find((f) => f.controlId === 'VMW-INT-002')?.resultStatus, 'pass');
    assert.equal(hardened.findings.find((f) => f.controlId === 'VMW-INT-003')?.resultStatus, 'pass');
    assert.equal(hardened.findings.find((f) => f.controlId === 'VMW-INT-004')?.resultStatus, 'pass');
    assert.equal(hardened.findings.find((f) => f.controlId === 'VMW-INT-005')?.resultStatus, 'pass');
    assert.equal(hardened.findings.find((f) => f.controlId === 'VMW-INT-006')?.resultStatus, 'pass');

    // 2B. TPM present WITHOUT verified runtime attestation MUST NEVER PASS (insufficient_evidence)
    const tpmUnverifiedBundle = makeFullHardenedStage8f2Bundle();
    const intModUnv = (tpmUnverifiedBundle.modules as Record<string, unknown>).esxiIntegrity as {
      hosts: Array<Record<string, unknown>>;
    };
    intModUnv.hosts[0].tpmPresent = true;
    intModUnv.hosts[0].tpmAttestationStatus = null;
    intModUnv.hosts[0].tpmAttestationVerified = null;
    intModUnv.hosts[0].signatureVerificationCollected = false;
    intModUnv.hosts[0].vibs = [
      {
        name: 'esx-base',
        version: '8.0.3',
        vendor: 'VMware',
        acceptanceLevel: 'VMwareCertified',
        signatureVerified: null,
        signatureStatus: 'unverified',
      },
    ];
    intModUnv.hosts[0].imageProfile = null;

    const tpmUnverifiedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID,
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'esxi-int-unverified.json',
        rawContent: JSON.stringify(tpmUnverifiedBundle),
      },
    });
    assert.equal(tpmUnverifiedRes.status, 'completed');
    assert.equal(
      tpmUnverifiedRes.findings.find((f) => f.controlId === 'VMW-INT-003')?.resultStatus,
      'insufficient_evidence',
      'TPM present alone without verified runtime attestation must never produce PASS'
    );
    assert.equal(
      tpmUnverifiedRes.findings.find((f) => f.controlId === 'VMW-INT-005')?.resultStatus,
      'insufficient_evidence',
      'Missing VIB signature verification metadata must never produce PASS'
    );
    assert.equal(
      tpmUnverifiedRes.findings.find((f) => f.controlId === 'VMW-INT-006')?.resultStatus,
      'insufficient_evidence',
      'Missing image profile metadata must never produce PASS'
    );

    // 2C. Insecure bundle: Secure Boot disabled, TPM attestation failed, CommunitySupported, execInstalledOnly=false, unsigned VIB, and host-vs-vCenter conflict
    const insecureBundle = makeFullHardenedStage8f2Bundle();
    const intModBad = (insecureBundle.modules as Record<string, unknown>).esxiIntegrity as {
      hosts: Array<Record<string, unknown>>;
    };
    intModBad.hosts[0].secureBootEnabled = false;
    intModBad.hosts[0].tpmAttestationStatus = 'failed';
    intModBad.hosts[0].tpmAttestationVerified = false;
    intModBad.hosts[0].vibAcceptanceLevel = 'CommunitySupported';
    intModBad.hosts[0].vcenterReportedVibAcceptanceLevel = 'PartnerSupported'; // conflict!
    intModBad.hosts[0].execInstalledOnly = false;
    intModBad.hosts[0].vibs = [
      {
        name: 'community-driver',
        version: '1.0',
        vendor: 'Community',
        acceptanceLevel: 'CommunitySupported',
        signatureVerified: false,
        signatureStatus: 'unsigned',
      },
    ];

    const insecureRes = await defaultAssessmentModuleRunner.execute({
      moduleId: VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID,
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'esxi-int-insecure.json',
        rawContent: JSON.stringify(insecureBundle),
      },
    });
    assert.equal(insecureRes.status, 'completed');
    assert.equal(insecureRes.findings.find((f) => f.controlId === 'VMW-INT-000')?.resultStatus, 'fail');
    assert.equal(insecureRes.findings.find((f) => f.controlId === 'VMW-INT-002')?.resultStatus, 'fail');
    assert.equal(insecureRes.findings.find((f) => f.controlId === 'VMW-INT-003')?.resultStatus, 'fail');
    const vibPolicyFinding = insecureRes.findings.find((f) => f.controlId === 'VMW-INT-004');
    assert.equal(vibPolicyFinding?.resultStatus, 'fail');
    assert.ok(
      vibPolicyFinding?.technicalExplanation.includes('does not by itself prove malicious'),
      'Must not falsely claim CommunitySupported proves malicious software'
    );
    assert.equal(insecureRes.findings.find((f) => f.controlId === 'VMW-INT-005')?.resultStatus, 'fail');
  });

  it('3. vmware_vswitch_network_isolation: VSS/vDS policies, IDS context awareness, VLAN 4095/trunk, VMkernel mixing, missing physical network evidence & policy conflicts', async () => {
    // 3A. Hardened virtual switches — physical segmentation MUST still be insufficient_evidence (never PASS)
    const hardened = await defaultAssessmentModuleRunner.execute({
      moduleId: VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID,
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'vswitch-hardened.json',
        rawContent: JSON.stringify(makeFullHardenedStage8f2Bundle()),
      },
    });
    assert.equal(hardened.status, 'completed');
    assert.equal(
      hardened.findings.find((f) => f.controlId === 'VMW-NET-001')?.resultStatus,
      'insufficient_evidence',
      'Missing physical switch/network evidence must never evaluate as PASS'
    );
    assert.equal(hardened.findings.find((f) => f.controlId === 'VMW-NET-002')?.resultStatus, 'pass');
    assert.equal(hardened.findings.find((f) => f.controlId === 'VMW-NET-003')?.resultStatus, 'pass');
    assert.equal(hardened.findings.find((f) => f.controlId === 'VMW-NET-004')?.resultStatus, 'pass');
    assert.equal(hardened.findings.find((f) => f.controlId === 'VMW-NET-005')?.resultStatus, 'pass');
    assert.equal(hardened.findings.find((f) => f.controlId === 'VMW-NET-006')?.resultStatus, 'pass');

    // 3B. Documented IDS monitoring port group with Promiscuous Mode emits context-aware WARNING (not High FAIL)
    const idsBundle = makeFullHardenedStage8f2Bundle();
    const vdsList = ((idsBundle.modules as Record<string, unknown>).vswitchPolicies as {
      distributedSwitches: Array<{ portGroups: Array<Record<string, unknown>> }>;
    }).distributedSwitches;
    vdsList[0].portGroups.push({
      name: 'IDS-SPAN-Sensor',
      key: 'dvpg-ids',
      isUplinkPortGroup: false,
      vlanId: 300,
      vlanType: 'access',
      trafficRole: 'ids_monitoring',
      authorizedPromiscuousContext: 'Approved SOC IDS sensor tap (CHG-9001)',
      allowPromiscuous: true,
      forgedTransmits: false,
      macChanges: false,
      overrideSecurityPolicyAllowed: false,
    });

    const idsRes = await defaultAssessmentModuleRunner.execute({
      moduleId: VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID,
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'vswitch-ids.json',
        rawContent: JSON.stringify(idsBundle),
      },
    });
    const idsProm = idsRes.findings.find((f) => f.controlId === 'VMW-NET-002');
    assert.equal(idsProm?.resultStatus, 'warning');
    assert.equal(idsProm?.severity, 'Medium');

    // 3C. Insecure bundle: Promiscuous on VM PG, Forged Transmits + MAC Changes, VLAN 4095, mixed VMkernel, policy conflict
    const badNet = makeFullHardenedStage8f2Bundle();
    const netMod = (badNet.modules as Record<string, unknown>).vswitchPolicies as {
      hosts: Array<{
        standardSwitches: Array<{ portGroups: Array<Record<string, unknown>> }>;
        vmkernelNics: Array<Record<string, unknown>>;
      }>;
      distributedSwitches: Array<{ portGroups: Array<Record<string, unknown>> }>;
    };
    netMod.hosts[0].standardSwitches[0].portGroups[1].inheritsSecurityPolicy = true;
    netMod.hosts[0].standardSwitches[0].portGroups[1].allowPromiscuous = true; // contradicts switch false while inheritsSecurityPolicy=true!
    netMod.hosts[0].vmkernelNics[0].vmotionEnabled = true; // mixes management + vMotion on vmk0!
    netMod.distributedSwitches[0].portGroups[0].allowPromiscuous = true;
    netMod.distributedSwitches[0].portGroups[0].forgedTransmits = true;
    netMod.distributedSwitches[0].portGroups[0].macChanges = true;
    netMod.distributedSwitches[0].portGroups[0].vlanId = 4095;
    netMod.distributedSwitches[0].portGroups[0].vlanType = 'trunk';

    const badNetRes = await defaultAssessmentModuleRunner.execute({
      moduleId: VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID,
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'vswitch-bad.json',
        rawContent: JSON.stringify(badNet),
      },
    });
    assert.equal(badNetRes.findings.find((f) => f.controlId === 'VMW-NET-000')?.resultStatus, 'fail');
    assert.equal(badNetRes.findings.find((f) => f.controlId === 'VMW-NET-002')?.resultStatus, 'fail');
    assert.equal(badNetRes.findings.find((f) => f.controlId === 'VMW-NET-003')?.resultStatus, 'fail');
    assert.equal(badNetRes.findings.find((f) => f.controlId === 'VMW-NET-004')?.resultStatus, 'fail');
    assert.equal(badNetRes.findings.find((f) => f.controlId === 'VMW-NET-005')?.resultStatus, 'fail');
  });

  it('4. vmware_syslog_ntp_patch_baseline: configured vs verified Syslog delivery, configured vs verified NTP sync, patch freshness & incomplete patch history', async () => {
    // 4A. Hardened bundle passes VMW-OPS-001..006
    const hardened = await defaultAssessmentModuleRunner.execute({
      moduleId: VMWARE_SYSLOG_NTP_PATCH_MODULE_ID,
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'ops-hardened.json',
        rawContent: JSON.stringify(makeFullHardenedStage8f2Bundle()),
      },
    });
    assert.equal(hardened.status, 'completed');
    assert.equal(hardened.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    for (const cid of ['VMW-OPS-001', 'VMW-OPS-002', 'VMW-OPS-003', 'VMW-OPS-004', 'VMW-OPS-005', 'VMW-OPS-006']) {
      assert.equal(
        hardened.findings.find((f) => f.controlId === cid)?.resultStatus,
        'pass',
        `${cid} should pass on fully verified hardened bundle`
      );
    }

    // 4B. Configured Syslog + Configured NTP WITHOUT delivery/sync/patch verification -> insufficient_evidence (NEVER PASS!)
    const unverifiedOps = makeFullHardenedStage8f2Bundle();
    const opsMod = (unverifiedOps.modules as Record<string, unknown>).syslogNtpPatch as {
      vcenter: Record<string, unknown>;
      hosts: Array<Record<string, unknown>>;
    };
    opsMod.hosts[0].syslogTargets = [
      {
        destination: 'ssl://siem01.corp.example:6514',
        protocol: 'tls',
        port: 6514,
        deliveryVerified: null,
        deliveryStatus: 'unverified',
      },
    ];
    opsMod.hosts[0].timeSynchronized = null;
    opsMod.hosts[0].clockOffsetMs = null;
    opsMod.hosts[0].patchHistoryCollected = false;
    opsMod.hosts[0].lastPatchedAt = null;
    opsMod.hosts[0].vlcmComplianceStatus = null;

    const unvRes = await defaultAssessmentModuleRunner.execute({
      moduleId: VMWARE_SYSLOG_NTP_PATCH_MODULE_ID,
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'ops-unverified.json',
        rawContent: JSON.stringify(unverifiedOps),
      },
    });
    // Config controls PASS, verification controls MUST be insufficient_evidence!
    assert.equal(unvRes.findings.find((f) => f.controlId === 'VMW-OPS-001')?.resultStatus, 'pass');
    assert.equal(
      unvRes.findings.find((f) => f.controlId === 'VMW-OPS-002')?.resultStatus,
      'insufficient_evidence',
      'Configured Syslog target without verified delivery must never PASS'
    );
    assert.equal(unvRes.findings.find((f) => f.controlId === 'VMW-OPS-003')?.resultStatus, 'pass');
    assert.equal(
      unvRes.findings.find((f) => f.controlId === 'VMW-OPS-004')?.resultStatus,
      'insufficient_evidence',
      'Configured NTP servers without verified sync must never PASS'
    );
    assert.equal(
      unvRes.findings.find((f) => f.controlId === 'VMW-OPS-006')?.resultStatus,
      'insufficient_evidence',
      'Missing patch history / vLCM compliance must never PASS'
    );

    // 4C. Insecure bundle: no remote syslog, excessive clock drift, EOL host, stale patch > 90d, non-compliant vLCM
    const badOps = makeFullHardenedStage8f2Bundle();
    (badOps.esxiHosts as Array<Record<string, unknown>>)[1].version = '7.0.3';
    const badOpsMod = (badOps.modules as Record<string, unknown>).syslogNtpPatch as {
      hosts: Array<Record<string, unknown>>;
    };
    badOpsMod.hosts[1].version = '7.0.3';
    badOpsMod.hosts[1].syslogGlobalLogHost = '';
    badOpsMod.hosts[1].syslogTargets = [];
    badOpsMod.hosts[1].syslogServiceRunning = false;
    badOpsMod.hosts[1].clockOffsetMs = 15000;
    badOpsMod.hosts[1].lastPatchedAt = new Date(Date.now() - 180 * 24 * 60 * 60 * 1000).toISOString();
    badOpsMod.hosts[1].vlcmComplianceStatus = 'non_compliant';

    const badOpsRes = await defaultAssessmentModuleRunner.execute({
      moduleId: VMWARE_SYSLOG_NTP_PATCH_MODULE_ID,
      profile: makeVmwareProfile(),
      authorization: makeVmwareAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'ops-insecure.json',
        rawContent: JSON.stringify(badOps),
      },
    });
    assert.equal(badOpsRes.findings.find((f) => f.controlId === 'VMW-OPS-001')?.resultStatus, 'fail');
    assert.equal(badOpsRes.findings.find((f) => f.controlId === 'VMW-OPS-002')?.resultStatus, 'fail');
    assert.equal(badOpsRes.findings.find((f) => f.controlId === 'VMW-OPS-004')?.resultStatus, 'fail');
    const eolFinding = badOpsRes.findings.find((f) => f.controlId === 'VMW-OPS-005');
    assert.equal(eolFinding?.resultStatus, 'fail');
    assert.ok(
      eolFinding?.technicalExplanation.includes('does NOT fabricate CVE mappings'),
      'Must explicitly disclaim version-only CVE fabrication'
    );
    assert.equal(badOpsRes.findings.find((f) => f.controlId === 'VMW-OPS-006')?.resultStatus, 'fail');
  });

  it('5. v1.0.0 backward compatibility, missing sections, oversized/malformed/cross-platform rejection & deterministic finding IDs + evidence refs', async () => {
    // 5A. Stage 8F.1-only v1.0.0 bundle validates cleanly and returns explicit insufficient_evidence for Stage 8F.2 modules
    const stage8f1OnlyBundle = {
      ...makeFullHardenedStage8f2Bundle(),
      modules: {
        esxiHostAccess: {
          status: 'ok',
          hosts: [],
          hostsTruncated: false,
        },
      },
    };
    const rawV10 = JSON.stringify(stage8f1OnlyBundle);
    const v10Val = summarizeVmwareOfflineBundleValidation({
      filename: 'stage8f1-v10.json',
      rawContent: rawV10,
    });
    assert.equal(v10Val.valid, true, v10Val.errors.join('; '));

    for (const modId of [
      VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID,
      VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID,
      VMWARE_SYSLOG_NTP_PATCH_MODULE_ID,
    ]) {
      const missingSecRes = await defaultAssessmentModuleRunner.execute({
        moduleId: modId,
        profile: makeVmwareProfile(),
        authorization: makeVmwareAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'stage8f1-v10.json', rawContent: rawV10 },
      });
      assert.equal(missingSecRes.status, 'insufficient_evidence');
      assert.equal(
        missingSecRes.findings.filter((f) => f.resultStatus === 'pass').length,
        0,
        `${modId} must never PASS when its bundle section is absent`
      );
    }

    // 5B. Oversized (> 512 KB), malformed JSON, and cross-platform Linux bundle are rejected
    const oversized = summarizeVmwareOfflineBundleValidation({
      filename: 'huge.json',
      rawContent: 'x'.repeat(530 * 1024),
    });
    assert.equal(oversized.valid, false);

    const malformed = summarizeVmwareOfflineBundleValidation({
      filename: 'broken.json',
      rawContent: '{ not valid json',
    });
    assert.equal(malformed.valid, false);

    const crossPlatform = summarizeVmwareOfflineBundleValidation({
      filename: 'linux.json',
      rawContent: JSON.stringify({
        schemaId: 'sovaeye.linux.offline_bundle',
        schemaVersion: '1.1.0',
        collector: { name: 'sovaeye-linux-collector.sh', version: '1.1.0', readOnly: true },
        collectedAt: new Date().toISOString(),
        host: { hostnameIdentifier: 'srv01' },
        modules: {},
      }),
    });
    assert.equal(crossPlatform.valid, false);
    assert.equal(crossPlatform.code, 'CROSS_PLATFORM_BUNDLE_REJECTED');

    // 5C. Deterministic / stable finding IDs & strict evidence reference integrity across repeated executions
    const fixedRaw = JSON.stringify(makeFullHardenedStage8f2Bundle());
    for (const modId of [
      VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID,
      VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID,
      VMWARE_SYSLOG_NTP_PATCH_MODULE_ID,
    ]) {
      const run1 = await defaultAssessmentModuleRunner.execute({
        moduleId: modId,
        profile: makeVmwareProfile(),
        authorization: makeVmwareAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'det.json', rawContent: fixedRaw },
      });
      const run2 = await defaultAssessmentModuleRunner.execute({
        moduleId: modId,
        profile: makeVmwareProfile(),
        authorization: makeVmwareAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'det.json', rawContent: fixedRaw },
      });

      const ids1 = run1.findings.map((f) => `${f.findingId}:${f.resultStatus}`);
      const ids2 = run2.findings.map((f) => `${f.findingId}:${f.resultStatus}`);
      assert.deepEqual(ids1, ids2, `${modId} findings must be deterministic`);

      const collectedEvidenceIds = new Set(run1.evidence.map((e) => e.evidenceId));
      assert.ok(collectedEvidenceIds.size > 0);
      for (const f of run1.findings) {
        assert.ok(f.evidenceReferences.length > 0, `${f.findingId} must cite evidence`);
        for (const ref of f.evidenceReferences) {
          assert.ok(
            collectedEvidenceIds.has(ref),
            `${f.findingId} references unknown evidence ID ${ref}`
          );
        }
      }
    }
  });

  it('6. Authorization, read-only enforcement, remote/agent 501 fail-closed & planned module rejection across all 3 Stage 8F.2 modules', async () => {
    const raw = JSON.stringify(makeFullHardenedStage8f2Bundle());
    const stage8f2Ids = [
      VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID,
      VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID,
      VMWARE_SYSLOG_NTP_PATCH_MODULE_ID,
    ];

    for (const modId of stage8f2Ids) {
      // Missing authorization
      const unauth = await defaultAssessmentModuleRunner.execute({
        moduleId: modId,
        profile: makeVmwareProfile(),
        authorization: null,
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'ok.json', rawContent: raw },
      });
      assert.equal(unauth.status, 'failed');
      assert.equal(unauth.code, 'AUTHORIZATION_REQUIRED');

      // Mutating mode rejected with READ_ONLY_VIOLATION
      const mutating = await defaultAssessmentModuleRunner.execute({
        moduleId: modId,
        profile: makeVmwareProfile(),
        authorization: makeVmwareAuth({
          operationMode: 'mutating' as unknown as 'read_only',
        }),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'ok.json', rawContent: raw },
      });
      assert.equal(mutating.status, 'failed');
      assert.equal(mutating.code, 'READ_ONLY_VIOLATION');

      // Remote & Agent execution strictly return EXECUTION_METHOD_NOT_IMPLEMENTED (HTTP 501)
      for (const method of ['remote', 'agent'] as const) {
        const blocked = await defaultAssessmentModuleRunner.execute({
          moduleId: modId,
          profile: makeVmwareProfile({
            connectionMethod: method === 'remote' ? 'https_rest' : 'offline_snapshot',
          }),
          authorization: makeVmwareAuth({
            allowedConnectionMethods: ['https_rest', 'offline_snapshot'],
          }),
          executionMethod: method,
        });
        assert.equal(blocked.status, 'not_implemented');
        assert.equal(blocked.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
      }
    }

    // Stage 8J Storage module rejects cross-domain VMware bundles cleanly
    const crossStorage = await defaultAssessmentModuleRunner.execute({
      moduleId: 'storage_backup_immutability',
      profile: makeVmwareProfile({
        platformFamily: 'storage_backup',
        connectionMethod: 'offline_snapshot',
      }),
      authorization: makeVmwareAuth({ platformScope: ['storage_backup'] }),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: raw },
    });
    assert.equal(crossStorage.status, 'insufficient_evidence');
    assert.ok(crossStorage.collectionErrors.some((e) => e.code === 'CROSS_PLATFORM_BUNDLE_REJECTED'));
  });

  it('7. Credential Manager & OperatorAuth security regression audit (no hardcoded passcodes, container-key string redaction, no secret exposure)', () => {
    // 7A. Structured container key `passwordPolicy` preserves valid object metadata while still redacting nested secrets
    const safeObj = redactSecretsInObject({
      passwordPolicy: {
        minLength: 14,
        passwordReuseCount: 5,
        adminPassword: 'SuperSecretNestedValue99!',
      },
      minSsoPasswordLength: 12,
    });
    assert.equal(safeObj.passwordPolicy.minLength, 14);
    assert.equal(safeObj.passwordPolicy.passwordReuseCount, 5);
    assert.equal(safeObj.passwordPolicy.adminPassword, '[REDACTED]');
    assert.equal(safeObj.minSsoPasswordLength, 12);

    // 7B. Raw string smuggled directly under `passwordPolicy` or `passwordSettingsObjects` MUST be redacted!
    const smuggled = redactSecretsInObject({
      passwordPolicy: 'RawPlaintextSecretSmuggled123!',
      passwordSettingsObjects: 'AnotherSmuggledSecret456!',
    });
    assert.equal(smuggled.passwordPolicy, '[REDACTED]');
    assert.equal(smuggled.passwordSettingsObjects, '[REDACTED]');

    // 7C. CredentialManager never exposes stored secrets via listReferences or getReference
    const cm = new CredentialManager();
    const created = cm.createReference({
      label: 'VMware Audit Token',
      category: 'api_token',
      storageBackend: 'ephemeral_memory',
      secretValue: 'top-secret-vmware-token-value-9999',
      allowedPlatforms: ['vmware'],
    });
    const serializedRefs = JSON.stringify(cm.listReferences());
    assert.ok(!serializedRefs.includes('top-secret-vmware-token-value-9999'));
    assert.equal(created.hasSecretConfigured, true);

    // 7D. OperatorAuthService has NO hardcoded default password and enforces SOVAEYE_OPERATOR_PASSCODE when set
    const prevEnv = process.env.SOVAEYE_OPERATOR_PASSCODE;
    try {
      delete process.env.SOVAEYE_OPERATOR_PASSCODE;
      const freshAuth = new OperatorAuthService();
      assert.equal(freshAuth.getStatus().mode, 'unclaimed_first_run');
      assert.equal(freshAuth.getStatus().passcodeConfigured, false);
      assert.throws(
        () => freshAuth.login('admin', 'admin123456'),
        (err: unknown) =>
          err instanceof Error &&
          (err as Error & { code?: string }).code === 'OPERATOR_SETUP_REQUIRED'
      );

      process.env.SOVAEYE_OPERATOR_PASSCODE = 'EnvConfiguredStrongPasscode!8F2';
      const envAuth = new OperatorAuthService();
      assert.equal(envAuth.getStatus().mode, 'env_passcode');
      assert.throws(
        () => envAuth.claimInitialPasscode('attacker', 'OverridePasscode!123'),
        /SOVAEYE_OPERATOR_PASSCODE/i
      );
      const session = envAuth.login('sec-op', 'EnvConfiguredStrongPasscode!8F2');
      assert.ok(session.token.length >= 32);
      assert.equal(envAuth.verifyBearerHeader(`Bearer ${session.token}`)?.operatorId, 'sec-op');
    } finally {
      if (prevEnv === undefined) {
        delete process.env.SOVAEYE_OPERATOR_PASSCODE;
      } else {
        process.env.SOVAEYE_OPERATOR_PASSCODE = prevEnv;
      }
    }
  });

  it('8. Collector v1.1.0 read-only static safety audit (covers all 6 VMware modules with zero mutating PowerCLI cmdlets)', () => {
    const collectorPath = path.resolve(
      process.cwd(),
      'collectors/vmware/sovaeye-vmware-collector.ps1'
    );
    assert.ok(fs.existsSync(collectorPath), 'VMware collector script must exist');
    const script = fs.readFileSync(collectorPath, 'utf8');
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
      /\bSet-VirtualSwitch/i,
      /\bSet-VirtualPortGroup/i,
      /\bSet-VDSwitch/i,
      /\bSet-VDPortgroup/i,
      /\bSet-SecurityPolicy/i,
      /\bAdd-VMHostNtpServer/i,
      /\bRemove-VMHostNtpServer/i,
      /\bInstall-VMHostPatch/i,
      /\bSet-VMHostSysLogServer/i,
    ];
    for (const pattern of forbiddenMutatingCmdlets) {
      assert.ok(
        !pattern.test(codeLines),
        `Collector must not invoke mutating PowerCLI cmdlet matching ${pattern}`
      );
    }

    assert.match(script, /\$COLLECTOR_VERSION\s*=\s*'1\.1\.0'/);
    assert.match(script, /\$SCHEMA_VERSION\s*=\s*'1\.0\.0'/);
    assert.ok(script.includes('esxiIntegrity'), 'Collector must output esxiIntegrity section');
    assert.ok(script.includes('vswitchPolicies'), 'Collector must output vswitchPolicies section');
    assert.ok(script.includes('syslogNtpPatch'), 'Collector must output syslogNtpPatch section');
    assert.ok(
      script.includes('physicalNetworkEvidenceCollected = $false'),
      'Collector must explicitly declare physical network evidence is not collected'
    );
  });
});
