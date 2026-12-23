import type {
  InfrastructureAdapter,
  InfrastructurePlatform,
  PlannedInfrastructureAdapter,
} from './types.ts';
import { createHttpsRestBaselineAdapter } from './adapters/httpsRestBaselineAdapter.ts';
import { createOfflineEvidenceAdapter } from './adapters/offlineEvidenceAdapter.ts';
import { createWindowsHostAuditAdapter } from './adapters/windowsHostAuditAdapter.ts';
import { createLinuxHostAuditAdapter } from './adapters/linuxHostAuditAdapter.ts';
import { createVmwareEsxiVcenterAdapter } from './adapters/vmwareEsxiVcenterAdapter.ts';
import { createNetworkDeviceAuditAdapter } from './adapters/networkDeviceAuditAdapter.ts';
import { createContainerOrchestrationAdapter } from './adapters/containerOrchestrationAdapter.ts';
import { createCloudPostureAdapter } from './adapters/cloudPostureAdapter.ts';
import { createStorageBackupAuditAdapter } from './adapters/storageBackupAuditAdapter.ts';
import { createIdentityInfraAdapter } from './adapters/identityInfraAdapter.ts';
import { createSecurityProductAdapter } from './adapters/securityProductAdapter.ts';

export const PLATFORM_FAMILIES: readonly InfrastructurePlatform[] = [
  {
    id: 'windows',
    name: 'Windows',
    description:
      'Windows Server and workstation hosts assessed via read-only HTTPS WinRM (port 5986) or offline configuration exports.',
    supportedConnectionMethods: ['winrm', 'offline_snapshot'],
    exampleProducts: ['Windows Server 2019/2022/2025', 'Windows 10/11 Enterprise'],
  },
  {
    id: 'linux',
    name: 'Linux',
    description:
      'Enterprise Linux servers and appliances assessed via host-key-verified read-only SSH or offline configuration bundles.',
    supportedConnectionMethods: ['ssh', 'offline_snapshot'],
    exampleProducts: ['RHEL / Rocky / AlmaLinux', 'Ubuntu LTS', 'Debian', 'SUSE Linux Enterprise'],
  },
  {
    id: 'vmware',
    name: 'VMware',
    description:
      'VMware vCenter Server and ESXi hypervisors assessed via IP-pinned read-only HTTPS REST APIs or offline snapshots.',
    supportedConnectionMethods: ['https_rest', 'offline_snapshot'],
    exampleProducts: ['VMware vCenter Server', 'VMware ESXi'],
  },
  {
    id: 'network_devices',
    name: 'Network Devices',
    description:
      'Firewalls, routers, and switches assessed via read-only management HTTPS APIs, host-key-verified SSH, or offline running-config snapshots.',
    supportedConnectionMethods: ['https_rest', 'ssh', 'offline_snapshot'],
    exampleProducts: ['Cisco IOS-XE', 'Juniper Junos', 'Fortinet FortiGate', 'MikroTik RouterOS'],
  },
  {
    id: 'containers_orchestration',
    name: 'Containers and Orchestration',
    description:
      'Kubernetes control planes assessed via read-only HTTPS APIs (with /secrets and /exec blocked) or offline exports.',
    supportedConnectionMethods: ['https_rest', 'offline_snapshot'],
    exampleProducts: ['Kubernetes API Server (v1.24+)', 'Amazon EKS / Azure AKS / Google GKE', 'Red Hat OpenShift (K8s Core APIs)'],
  },
  {
    id: 'cloud_platforms',
    name: 'Cloud Platforms',
    description:
      'Public and private cloud control planes assessed via read-only IP-pinned HTTPS APIs (AWS SigV4, Azure ARM, GCP REST) or offline snapshots.',
    supportedConnectionMethods: ['https_rest', 'offline_snapshot'],
    exampleProducts: ['AWS', 'Microsoft Azure', 'Google Cloud Platform', 'Generic HTTPS REST Control Plane'],
  },
  {
    id: 'storage_backup',
    name: 'Storage and Backup',
    description:
      'Enterprise SAN/NAS arrays and backup management planes assessed via read-only management APIs or offline snapshots.',
    supportedConnectionMethods: ['https_rest', 'offline_snapshot'],
    exampleProducts: ['NetApp ONTAP', 'Veeam Backup & Replication', 'Pure Storage FlashArray'],
  },
  {
    id: 'identity_infrastructure',
    name: 'Identity Infrastructure',
    description:
      'Directory services and identity providers assessed via read-only HTTPS REST (Microsoft Graph), TLS-verified LDAPS (port 636), HTTPS WinRM, or offline snapshots.',
    supportedConnectionMethods: ['https_rest', 'ldaps', 'winrm', 'offline_snapshot'],
    exampleProducts: ['Active Directory', 'Microsoft Entra ID', 'Enterprise LDAP / LDAPS'],
  },
  {
    id: 'security_products',
    name: 'Security Products',
    description:
      'EDR, SIEM, and security control planes assessed via read-only HTTPS REST APIs or cross-platform offline evidence bundles.',
    supportedConnectionMethods: ['https_rest', 'offline_snapshot'],
    exampleProducts: ['CrowdStrike Falcon', 'Microsoft Defender', 'Splunk Enterprise', 'Elastic Security'],
  },
];

/**
 * Authoritative 11 Base Infrastructure Adapters (Stage 8K: 11/11 implemented).
 * Every adapter is strictly read-only, enforces explicit operator authorization,
 * scrubs secrets, and reports honest verification status (unit + mock-tested;
 * external live vendor integration requires customer lab validation).
 */
export function createImplementedInfrastructureAdapters(): InfrastructureAdapter[] {
  return [
    createHttpsRestBaselineAdapter(),
    createOfflineEvidenceAdapter(),
    createWindowsHostAuditAdapter(),
    createLinuxHostAuditAdapter(),
    createVmwareEsxiVcenterAdapter(),
    createNetworkDeviceAuditAdapter(),
    createContainerOrchestrationAdapter(),
    createCloudPostureAdapter(),
    createStorageBackupAuditAdapter(),
    createIdentityInfraAdapter(),
    createSecurityProductAdapter(),
  ];
}

/**
 * All 11 authoritative Base Infrastructure Adapters are implemented as of Stage 8K.
 * Preserved as an empty readonly array for backward compatibility with callers and tests.
 */
export const PLANNED_INFRASTRUCTURE_ADAPTERS: readonly PlannedInfrastructureAdapter[] = [];
