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
import type { VmwareBundleScopeMetadata } from '../../infrastructure/modules/vmware/bundleSchema';

interface OfflineVmwareBundleValidationResponse {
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
  scope?: VmwareBundleScopeMetadata;
  vcenter?: {
    present: boolean;
    hostname: string | null;
    version: string | null;
    build: string | null;
  };
  esxiHostCount?: number;
  conflictCount?: number;
  availableSections?: string[];
  collectionErrorCount?: number;
  secretLeakRedacted?: boolean;
}

interface OfflineVmwareAssessmentPanelProps {
  module: AssessmentModuleDescriptor;
  authToken: string | null;
  operatorId: string | null;
  onRequestAuth: () => void;
}

function buildSyntheticVmwareSampleBundle(): string {
  const now = new Date();
  const notBefore = new Date(now.getTime() - 90 * 24 * 60 * 60 * 1000).toISOString();
  const vcNotAfter = new Date(now.getTime() + 260 * 24 * 60 * 60 * 1000).toISOString();
  const esxi1NotAfter = new Date(now.getTime() + 240 * 24 * 60 * 60 * 1000).toISOString();
  const esxi2NotAfter = new Date(now.getTime() + 45 * 24 * 60 * 60 * 1000).toISOString();

  return JSON.stringify(
    {
      schemaId: 'sovaeye.vmware.offline_bundle',
      schemaVersion: '1.0.0',
      collector: {
        name: 'sovaeye-vmware-collector.ps1',
        version: '1.0.0',
        readOnly: true,
        durationMs: 1840,
      },
      collectedAt: now.toISOString(),
      scope: {
        coverageLevel: 'vcenter_inventory',
        collectionMethod: 'synthetic_sample_reference',
        collectionSource: 'synthetic-vsphere8-sample',
        includesVcenter: true,
        singleHostSnapshot: false,
        vcenterWideClaimSupported: true,
        esxiHostCountCollected: 2,
        totalEsxiHostsInInventory: 2,
        unsupportedAreas: ['live_vcenter_rest_api', 'esxi_ssh_remote_execution'],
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
        instanceId: 'vc-sample-8f1-01',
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
          { name: 'applmgmt', state: 'started', startupType: 'automatic', exposedExternally: false },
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
        esxiHostAccess: {
          status: 'ok',
          hosts: [
            {
              hostId: 'host-101',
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
                { key: 'DCUI', label: 'Direct Console UI', running: true, policy: 'on' },
                { key: 'slpd', label: 'CIM SLP', running: false, policy: 'off' },
                { key: 'CIMHttpServer', label: 'CIM Server', running: false, policy: 'off' },
                { key: 'snmpd', label: 'SNMP Server', running: false, policy: 'off' },
              ],
              firewallRules: [
                {
                  id: 'sshServer',
                  label: 'SSH Server',
                  enabled: true,
                  allowedAllIps: false,
                  allowedIpSubnets: ['10.20.0.0/24'],
                  direction: 'inbound',
                },
                {
                  id: 'vSphereClient',
                  label: 'vSphere Web Access',
                  enabled: true,
                  allowedAllIps: false,
                  allowedIpSubnets: ['10.20.0.0/24'],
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
              hostId: 'host-102',
              hostname: 'esxi02.corp.example',
              managedByVcenter: true,
              lockdownMode: 'normal',
              vcenterReportedLockdownMode: 'normal',
              exceptionUsers: ['vpxuser', 'svc-backup-host'],
              sshRunning: true,
              sshPolicy: 'on',
              esxiShellRunning: false,
              esxiShellPolicy: 'off',
              dcuiRunning: true,
              esxiShellTimeOutSeconds: 0,
              esxiShellInteractiveTimeOutSeconds: 900,
              dcuiTimeOutSeconds: 600,
              services: [
                { key: 'TSM-SSH', label: 'SSH', running: true, policy: 'on' },
                { key: 'TSM', label: 'ESXi Shell', running: false, policy: 'off' },
                { key: 'DCUI', label: 'Direct Console UI', running: true, policy: 'on' },
                { key: 'slpd', label: 'CIM SLP', running: false, policy: 'off' },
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
              name: 'Custom-Infra-Automation',
              isSystem: false,
              privileges: ['Authorization.ModifyPermissions', 'Host.Config.Settings'],
              privilegeCount: 42,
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
              lastActivityDaysAgo: 12,
            },
            {
              principal: 'CORP\\svc-legacy-deployer',
              isGroup: false,
              roleId: '1001',
              roleName: 'Custom-Infra-Automation',
              entityId: 'group-d1',
              entityName: 'Datacenters',
              entityType: 'RootFolder',
              propagate: true,
              principalDisabled: false,
              principalOrphaned: false,
              lastActivityDaysAgo: 135,
            },
            {
              principal: 'CORP\\SOC-ReadOnly-Auditors',
              isGroup: true,
              roleId: '-2',
              roleName: 'ReadOnly',
              entityId: 'group-d1',
              entityName: 'Datacenters',
              entityType: 'RootFolder',
              propagate: true,
              principalDisabled: false,
              principalOrphaned: false,
              lastActivityDaysAgo: 4,
            },
          ],
          rolesTruncated: false,
          permissionsTruncated: false,
        },
        tlsCertificates: {
          status: 'ok',
          esxiCertificateMode: 'vmca',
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
              tls11Enabled: true,
              tls12Enabled: true,
              tls13Enabled: false,
              weakCiphersEnabled: true,
              enabledWeakCipherNames: ['TLS_RSA_WITH_3DES_EDE_CBC_SHA'],
            },
          ],
          certificates: [
            {
              certId: 'cert-vc01-machine-ssl',
              targetType: 'vcenter_machine_ssl',
              targetName: 'vc01.corp.example',
              subjectCn: 'vc01.corp.example',
              sanDnsNames: ['vc01.corp.example'],
              issuer: 'CN=Corp Enterprise Issuing CA 01, DC=corp, DC=example',
              issuerType: 'enterprise_ca',
              notBefore,
              notAfter: vcNotAfter,
              keyAlgorithm: 'RSA',
              keySizeBits: 2048,
              signatureAlgorithm: 'sha256WithRSAEncryption',
              chainComplete: true,
              hostnameMatchesTarget: true,
            },
            {
              certId: 'cert-esxi01-rui',
              targetType: 'esxi_host',
              targetName: 'esxi01.corp.example',
              subjectCn: 'esxi01.corp.example',
              sanDnsNames: ['esxi01.corp.example'],
              issuer: 'CN=Corp Enterprise Issuing CA 01, DC=corp, DC=example',
              issuerType: 'enterprise_ca',
              notBefore,
              notAfter: esxi1NotAfter,
              keyAlgorithm: 'RSA',
              keySizeBits: 2048,
              signatureAlgorithm: 'sha256WithRSAEncryption',
              chainComplete: true,
              hostnameMatchesTarget: true,
            },
            {
              certId: 'cert-esxi02-rui',
              targetType: 'esxi_host',
              targetName: 'esxi02.corp.example',
              subjectCn: 'esxi02.corp.example',
              sanDnsNames: ['esxi02.corp.example'],
              issuer: 'CN=CA, DC=vsphere, DC=local',
              issuerType: 'vmca_default_self_signed',
              notBefore,
              notAfter: esxi2NotAfter,
              keyAlgorithm: 'RSA',
              keySizeBits: 2048,
              signatureAlgorithm: 'sha256WithRSAEncryption',
              chainComplete: true,
              hostnameMatchesTarget: true,
            },
          ],
          certificatesTruncated: false,
        },
        esxiIntegrity: {
          status: 'ok',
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
                  name: 'oem-storage-driver',
                  version: '4.2.1-1OEM',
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
                depotSource: 'vLCM-Prod-Depot',
              },
            },
            {
              hostId: 'host-102',
              hostname: 'esxi02.corp.example',
              managedByVcenter: true,
              bootType: 'uefi',
              secureBootSupported: true,
              secureBootEnabled: false,
              secureBootEnforcedVerified: false,
              tpmPresent: true,
              tpmVersion: '2.0',
              tpmAttestationStatus: 'none',
              tpmAttestationVerified: false,
              vibAcceptanceLevel: 'CommunitySupported',
              vcenterReportedVibAcceptanceLevel: 'CommunitySupported',
              execInstalledOnly: false,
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
                  name: 'custom-nic-util',
                  version: '1.0.2',
                  vendor: 'Community',
                  acceptanceLevel: 'CommunitySupported',
                  signatureVerified: false,
                  signatureStatus: 'unsigned',
                },
              ],
              imageProfile: {
                name: 'ESXi-8.0U3-24022510-custom',
                vendor: 'Internal',
                acceptanceLevel: 'PartnerSupported',
                depotSource: 'local-offline-bundle',
              },
            },
          ],
          hostsTruncated: false,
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
                      allowPromiscuous: false,
                      forgedTransmits: false,
                      macChanges: false,
                      inheritsSecurityPolicy: false,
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
            {
              hostId: 'host-102',
              hostname: 'esxi02.corp.example',
              standardSwitches: [
                {
                  name: 'vSwitch0',
                  uplinks: ['vmnic0'],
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
                  vmotionEnabled: true,
                  vsanEnabled: false,
                  faultToleranceEnabled: false,
                  storageTrafficEnabled: false,
                },
              ],
              physicalUplinks: [
                { device: 'vmnic0', linkUp: true, speedMb: 10000, physicalSwitchObserved: false },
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
                  name: 'Legacy-Trunk-Test',
                  key: 'dvportgroup-4095',
                  isUplinkPortGroup: false,
                  vlanId: 4095,
                  vlanType: 'trunk',
                  vlanTrunkRanges: ['0-4094'],
                  trafficRole: 'vm_workload',
                  allowPromiscuous: true,
                  forgedTransmits: true,
                  macChanges: false,
                  overrideSecurityPolicyAllowed: true,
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
            clockOffsetMs: 12,
            lastPatchedAt: new Date(now.getTime() - 25 * 24 * 60 * 60 * 1000).toISOString(),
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
              clockOffsetMs: 18,
              hostTimestampUtc: now.toISOString(),
              patchHistoryCollected: true,
              lastPatchedAt: new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000).toISOString(),
              installedPatchCount: 14,
              vlcmManaged: true,
              vlcmComplianceStatus: 'compliant',
              baselineName: 'vSphere-8.0U3-Baseline',
              pendingSecurityUpdatesCount: 0,
            },
            {
              hostId: 'host-102',
              hostname: 'esxi02.corp.example',
              version: '8.0.3',
              build: '24022510',
              imageProfileName: 'ESXi-8.0U3-24022510-custom',
              syslogGlobalLogHost: 'udp://siem01.corp.example:514',
              syslogTargets: [
                {
                  destination: 'udp://siem01.corp.example:514',
                  protocol: 'udp',
                  port: 514,
                  deliveryVerified: null,
                  deliveryStatus: 'unverified',
                },
              ],
              syslogLocalPersistentLogDir: '[] /scratch/log',
              syslogLocalPersistent: false,
              syslogServiceRunning: true,
              syslogServicePolicy: 'on',
              timeSyncProtocol: 'ntp',
              ntpServers: ['ntp1.corp.example'],
              ntpServiceRunning: true,
              ntpServicePolicy: 'on',
              timeSynchronized: null,
              clockOffsetMs: null,
              hostTimestampUtc: now.toISOString(),
              patchHistoryCollected: true,
              lastPatchedAt: new Date(now.getTime() - 120 * 24 * 60 * 60 * 1000).toISOString(),
              installedPatchCount: 11,
              vlcmManaged: true,
              vlcmComplianceStatus: 'non_compliant',
              baselineName: 'vSphere-8.0U3-Baseline',
              pendingSecurityUpdatesCount: 3,
            },
          ],
        },
      },
    },
    null,
    2
  );
}

const FINDING_STATUS_META: Record<
  AssessmentFindingResultStatus,
  { label: string; dotClass: string; textClass: string }
> = {
  fail: { label: 'FAIL', dotClass: 'bg-red-600', textClass: 'text-red-700 dark:text-red-400' },
  warning: { label: 'WARNING', dotClass: 'bg-amber-500', textClass: 'text-amber-700 dark:text-amber-400' },
  pass: { label: 'PASS', dotClass: 'bg-emerald-600', textClass: 'text-emerald-700 dark:text-emerald-400' },
  insufficient_evidence: {
    label: 'INSUFFICIENT EVIDENCE',
    dotClass: 'bg-indigo-500',
    textClass: 'text-indigo-700',
  },
  collection_error: {
    label: 'COLLECTION ERROR',
    dotClass: 'bg-rose-600',
    textClass: 'text-rose-700',
  },
  not_applicable: {
    label: 'NOT APPLICABLE',
    dotClass: 'bg-slate-400',
    textClass: 'text-slate-600 dark:text-slate-400',
  },
  not_assessed: { label: 'NOT ASSESSED', dotClass: 'bg-slate-500', textClass: 'text-slate-700 dark:text-slate-300' },
  error: { label: 'ERROR', dotClass: 'bg-red-700', textClass: 'text-red-800 dark:text-red-300' },
};

export function OfflineVmwareAssessmentPanel({
  module,
  authToken,
  operatorId,
  onRequestAuth,
}: OfflineVmwareAssessmentPanelProps) {
  const [filename, setFilename] = useState('vmware-offline-bundle.json');
  const [rawBundleText, setRawBundleText] = useState('');
  const [targetHost, setTargetHost] = useState('vc01.corp.example');
  const [authorizingIdentity, setAuthorizingIdentity] = useState(
    operatorId || 'security-operator@org.local'
  );
  const [ticketOrReference, setTicketOrReference] = useState('CHG-2026-8F01');
  const [readOnlyConfirmed, setReadOnlyConfirmed] = useState(true);
  const [isSyntheticSampleLoaded, setIsSyntheticSampleLoaded] = useState(false);

  const [moduleSettings, setModuleSettings] = useState<Record<string, number>>(() => {
    const defaults: Record<string, number> = {};
    for (const [key, field] of Object.entries(module.configurationSchema || {})) {
      if (typeof field.default === 'number') {
        defaults[key] = field.default;
      }
    }
    return defaults;
  });

  const [validating, setValidating] = useState(false);
  const [validationResult, setValidationResult] =
    useState<OfflineVmwareBundleValidationResponse | null>(null);
  const [executing, setExecuting] = useState(false);
  const [executionResult, setExecutionResult] = useState<AssessmentModuleExecutionResult | null>(
    null
  );
  const [requestError, setRequestError] = useState<string | null>(null);

  useEffect(() => {
    if (operatorId) {
      setAuthorizingIdentity(operatorId);
    }
  }, [operatorId]);

  useEffect(() => {
    setExecutionResult(null);
    setRequestError(null);
    const defaults: Record<string, number> = {};
    for (const [key, field] of Object.entries(module.configurationSchema || {})) {
      if (typeof field.default === 'number') {
        defaults[key] = field.default;
      }
    }
    setModuleSettings(defaults);
  }, [module.id, module.configurationSchema]);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    const text = await file.text();
    setRawBundleText(text);
    setIsSyntheticSampleLoaded(false);
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
  };

  const handleLoadSyntheticSample = () => {
    setFilename('synthetic-vmware-vsphere8-sample-bundle.json');
    setRawBundleText(buildSyntheticVmwareSampleBundle());
    setTargetHost('vc01.corp.example');
    setIsSyntheticSampleLoaded(true);
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
  };

  const handleValidateBundle = async () => {
    if (!authToken) {
      onRequestAuth();
      return;
    }
    setValidating(true);
    setRequestError(null);
    setValidationResult(null);
    try {
      const resp = await fetch('/api/infrastructure/modules/validate-offline-bundle', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          platformFamily: 'vmware',
          offlineSnapshot: {
            filename,
            rawContent: rawBundleText,
            sourceLabel: 'operator_offline_upload',
          },
        }),
      });
      const data = (await resp.json().catch(() => ({}))) as OfflineVmwareBundleValidationResponse & {
        error?: string;
      };
      if (resp.status === 401) {
        setRequestError('Operator session expired or missing. Sign in to validate VMware bundles.');
        onRequestAuth();
        return;
      }
      setValidationResult(data);
      if (data.valid) {
        if (data.vcenter?.hostname) {
          setTargetHost(data.vcenter.hostname);
        } else if (data.platformMetadata?.hostIdentifier) {
          setTargetHost(data.platformMetadata.hostIdentifier);
        }
      }
    } catch {
      setRequestError('Unable to reach offline bundle validation endpoint.');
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
      const resp = await fetch(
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
              id: `auth_vmware_offline_${Date.now()}`,
              targetScope: targetHost.trim(),
              platformScope: ['vmware'],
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
      const data = await resp.json().catch(() => ({}));
      if (resp.status === 401) {
        setRequestError('Operator session required. Sign in to execute assessments.');
        onRequestAuth();
        return;
      }
      if (!data || typeof data !== 'object' || !('findings' in data)) {
        setRequestError(data?.error || `Execution failed (HTTP ${resp.status}).`);
        return;
      }
      setExecutionResult(data as AssessmentModuleExecutionResult);
    } catch {
      setRequestError('Unable to reach assessment execution endpoint.');
    } finally {
      setExecuting(false);
    }
  };

  const findingCounts = useMemo(() => {
    const list: readonly AssessmentControlFinding[] = executionResult?.findings ?? [];
    return {
      fail: list.filter((f) => f.resultStatus === 'fail').length,
      warning: list.filter((f) => f.resultStatus === 'warning').length,
      pass: list.filter((f) => f.resultStatus === 'pass').length,
      insufficient: list.filter((f) => f.resultStatus === 'insufficient_evidence').length,
      collectionError: list.filter(
        (f) => f.resultStatus === 'collection_error' || f.resultStatus === 'error'
      ).length,
      notApplicableOrAssessed: list.filter(
        (f) => f.resultStatus === 'not_applicable' || f.resultStatus === 'not_assessed'
      ).length,
    };
  }, [executionResult]);

  return (
    <div
      data-testid="offline-vmware-assessment-panel"
      className="space-y-4 rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-3 sm:p-4 dark:border-slate-800"
    >
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
        <div>
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <FileJson className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            <span>Offline VMware &amp; vSphere Evidence Bundle Assessment</span>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">
            Evaluates read-only vCenter and ESXi evidence collected via{' '}
            <span className="font-mono">collectors/vmware/sovaeye-vmware-collector.ps1</span> (
            <span className="font-mono">sovaeye.vmware.offline_bundle</span> v1.0.0, max 512 KB).
            Remote vCenter REST/SSH/PowerCLI and Agent execution remain strictly planned (HTTP 501).
            Single-host ESXi snapshots never prove vCenter-wide posture.
          </p>
        </div>
        <button
          type="button"
          onClick={handleLoadSyntheticSample}
          data-testid="load-vmware-reference-bundle-btn"
          className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-300"
        >
          Load Synthetic Sample Bundle (vCenter 8.0 + 2 ESXi Hosts)
        </button>
      </div>

      {isSyntheticSampleLoaded && (
        <div
          data-testid="vmware-synthetic-sample-notice"
          className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[11px] text-sky-900"
        >
          <strong>Synthetic Sample Bundle Loaded:</strong> This reference JSON is illustrative
          synthetic vSphere 8.0 sample data (not collected from a live vCenter or ESXi host). To
          assess a real environment, run{' '}
          <span className="font-mono">collectors/vmware/sovaeye-vmware-collector.ps1</span> with
          read-only permissions in your authorized vSphere environment and upload the generated{' '}
          <span className="font-mono">.json</span> file.
        </div>
      )}

      {!authToken && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2.5 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
            <span>Operator session required to validate VMware bundles and execute assessments.</span>
          </div>
          <button
            type="button"
            onClick={onRequestAuth}
            data-testid="open-operator-auth-btn"
            className="rounded-md bg-slate-900 px-3 py-1 text-[11px] font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            Sign In as Operator
          </button>
        </div>
      )}

      {/* Bundle Upload / JSON Editor */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="vmware-bundle-json"
            className="text-[11px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400"
          >
            VMware Evidence Bundle JSON ({filename})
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
          id="vmware-bundle-json"
          data-testid="vmware-bundle-textarea"
          rows={5}
          value={rawBundleText}
          onChange={(e) => {
            setRawBundleText(e.target.value);
            setIsSyntheticSampleLoaded(false);
            setValidationResult(null);
          }}
          placeholder="Paste sovaeye.vmware.offline_bundle v1.0.0 JSON or upload a collected .json file..."
          className="w-full rounded-md border border-slate-300 bg-white p-2.5 font-mono text-[11px] text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
        />
      </div>

      {/* Module-specific Configuration Parameters */}
      {Object.keys(module.configurationSchema || {}).length > 0 && (
        <div className="grid grid-cols-1 gap-2.5 rounded-md border border-slate-200 bg-white p-2.5 sm:grid-cols-2 dark:bg-[#111827] dark:border-slate-800">
          {Object.entries(module.configurationSchema || {}).map(([key, field]) => (
            <div key={key}>
              <label
                htmlFor={`vmware-setting-${key}`}
                className="block text-[11px] font-medium text-slate-700 dark:text-slate-300"
              >
                {field.label}
              </label>
              <input
                id={`vmware-setting-${key}`}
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
            htmlFor="vmware-offline-target-host"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Target vCenter / ESXi Scope
          </label>
          <input
            id="vmware-offline-target-host"
            type="text"
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="vmware-offline-auth-identity"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Authorizing Identity
          </label>
          <input
            id="vmware-offline-auth-identity"
            type="text"
            value={authorizingIdentity}
            onChange={(e) => setAuthorizingIdentity(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="vmware-offline-ticket-ref"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Ticket / Reference
          </label>
          <input
            id="vmware-offline-ticket-ref"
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
          Confirm explicit read-only assessment authorization for VMware virtualization scope{' '}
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
          data-testid="validate-vmware-bundle-btn"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-200"
        >
          <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{validating ? 'Validating...' : 'Validate VMware Bundle'}</span>
        </button>

        <button
          type="button"
          disabled={executing || !rawBundleText.trim() || !targetHost.trim()}
          onClick={() => void handleExecuteAssessment()}
          data-testid="execute-vmware-module-btn"
          className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{executing ? 'Assessing...' : `Execute ${module.id}`}</span>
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
          data-testid="vmware-bundle-validation-summary"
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
          {validationResult.valid && validationResult.platformMetadata && (
            <div className="mt-1.5 grid grid-cols-1 gap-x-4 gap-y-1 text-[11px] text-slate-700 sm:grid-cols-2 dark:text-slate-300">
              <div>
                Environment:{' '}
                <strong className="font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.platformMetadata.distribution}
                </strong>
              </div>
              <div>
                Schema / Build:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.schemaId}@{validationResult.schemaVersion} ·{' '}
                  {validationResult.platformMetadata.kernelVersion}
                </strong>
              </div>
              <div>
                Coverage Scope:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.scope?.coverageLevel ?? 'unknown'} (vCenter-wide:{' '}
                  {String(validationResult.scope?.vcenterWideClaimSupported ?? false)})
                </strong>
              </div>
              <div>
                Inventory:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  vCenter={String(validationResult.vcenter?.present ?? false)} · ESXi hosts=
                  {validationResult.esxiHostCount ?? 0} · Conflicts=
                  {validationResult.conflictCount ?? 0}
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
          data-testid="vmware-module-execution-results"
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
                data-testid="detected-vmware-environment"
                className="text-right font-mono text-[11px] text-slate-700 dark:text-slate-300"
              >
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {executionResult.platformMetadata.distribution}
                </div>
                <div className="text-slate-500 dark:text-slate-400">
                  {executionResult.platformMetadata.distributionVersion} ·{' '}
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
                        <span className={`inline-flex items-center gap-1 font-semibold ${meta.textClass}`}>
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
                      <span>Evidence: {finding.evidenceReferences.join(', ') || 'none'}</span>
                      <span>Source: {finding.evidenceSource}</span>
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
              data-testid="vmware-collection-errors-list"
              className="rounded-md border border-rose-200 bg-rose-50/70 p-3 text-xs"
            >
              <div className="flex items-center gap-1.5 font-semibold text-rose-900">
                <ShieldAlert className="h-3.5 w-3.5 text-rose-700" aria-hidden="true" />
                <span>
                  Collection &amp; Validation Errors ({executionResult.collectionErrors.length})
                </span>
              </div>
              <ul className="mt-1.5 space-y-1 text-[11px] text-rose-800">
                {executionResult.collectionErrors.map((err, idx) => (
                  <li key={`${err.code}-${idx}`}>
                    <span className="font-mono font-semibold">[{err.code}]</span> {err.message}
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
