import type {
  AssessmentModuleDescriptor,
  AuthoritativeReference,
  ExecutionMethodSupport,
  RequiredEvidenceSpec,
} from './types.ts';
import { ASSESSMENT_CATALOG_VERSION } from './types.ts';
import type { ConnectionMethod, PlatformFamilyId } from '../types.ts';
import type { ScannerConfigurationSchema } from '../../types/sovaeye.ts';

interface EnterpriseModuleSeed {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly domain:
    | 'vmware_virtualization'
    | 'network_firewall'
    | 'containers_kubernetes'
    | 'cloud_m365'
    | 'storage_backup';
  readonly platformFamily: PlatformFamilyId;
  readonly technology: string;
  readonly assessmentObjectives: readonly string[];
  readonly securityControlCategories: readonly string[];
  readonly requiredEvidence: readonly RequiredEvidenceSpec[];
  readonly executionMethods: readonly ExecutionMethodSupport[];
  readonly requiredPermissions: readonly string[];
  readonly requiredAuthorizationScopes: readonly string[];
  readonly transportRequirements: readonly ConnectionMethod[];
  readonly schemaId: string;
  readonly schemaFormat: 'json' | 'yaml' | 'structured_api';
  readonly configurationSchema?: ScannerConfigurationSchema;
  readonly knownLimitations: readonly string[];
  readonly references: readonly AuthoritativeReference[];
  readonly unavailableReason: string;
}

const AGENT_PLANNED: ExecutionMethodSupport = {
  method: 'agent',
  status: 'planned',
  protocolOrMechanism: 'Signed Mutual-TLS Read-Only Collector Agent',
  notes: 'Agent execution remains planned until an authenticated, signed, integrity-verified agent protocol is implemented.',
};

const HTTPS_REST_AND_OFFLINE: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'IP-Pinned HTTPS REST API (Official Vendor Control Plane API)',
    notes: 'Reuses Stage 7C/8A HttpsRestTransport once vendor API collector & security checks are implemented.',
  },
  {
    method: 'offline',
    status: 'planned',
    protocolOrMechanism: 'Exported JSON/YAML Configuration Snapshot (<= 512 KB)',
    notes: 'Uses Stage 8A untrusted offline snapshot validator once module checks are implemented.',
  },
  AGENT_PLANNED,
];

const NETDEV_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'Official Device HTTPS REST API or Host-Key-Verified Read-Only SSH',
    notes: 'Requires vendor REST parser or vetted host-key-pinned SSH transport (planned).',
  },
  {
    method: 'offline',
    status: 'planned',
    protocolOrMechanism: 'Exported Running-Config / JSON Snapshot (<= 512 KB)',
    notes: 'Parses sanitized offline device configs without live credentials once rules are implemented.',
  },
  {
    method: 'agent',
    status: 'unsupported',
    protocolOrMechanism: 'Not Applicable on Closed Network Appliances',
    notes: 'Closed network appliances do not support host-resident third-party agents.',
  },
];

const NETDEV_OFFLINE_SUPPORTED_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'Official Device HTTPS REST API or Host-Key-Verified Read-Only SSH',
    notes: 'Remote device REST API and SSH execution remain planned (HTTP 501) until a separately security-reviewed read-only transport is implemented.',
  },
  {
    method: 'offline',
    status: 'supported',
    protocolOrMechanism:
      'Sanitized Network & Firewall Offline Evidence Bundle (sovaeye.network_firewall.offline_bundle v1.0.0, <= 512 KB JSON)',
    notes:
      'Evaluates read-only sanitized offline configuration bundles produced by collectors/network/sovaeye-network-offline-normalizer.ps1 without live device credentials or network changes.',
  },
  {
    method: 'agent',
    status: 'unsupported',
    protocolOrMechanism: 'Not Applicable on Closed Network Appliances',
    notes: 'Closed network appliances do not support host-resident third-party agents (HTTP 501).',
  },
];

const K8S_OFFLINE_SUPPORTED_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'IP-Pinned Read-Only Kubernetes HTTPS REST API',
    notes:
      'Live remote Kubernetes API collection remains planned (HTTP 501) until a separately reviewed read-only Kubernetes API transport is implemented.',
  },
  {
    method: 'offline',
    status: 'supported',
    protocolOrMechanism:
      'Sanitized Containers & Kubernetes Offline Evidence Bundle (sovaeye.containers_kubernetes.offline_bundle v1.0.0, <= 512 KB JSON)',
    notes:
      'Evaluates read-only sanitized offline cluster exports produced by collectors/kubernetes/sovaeye-k8s-collector.sh without live cluster access or Secret values.',
  },
  AGENT_PLANNED,
];

const CLOUD_M365_OFFLINE_SUPPORTED_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'IP-Pinned Read-Only Cloud Control Plane / Microsoft Graph HTTPS REST API',
    notes:
      'Live remote Microsoft Graph, Azure ARM, AWS IAM/S3, and GCP API collection remains planned (HTTP 501) until a separately reviewed OAuth2/signed read-only cloud transport is implemented.',
  },
  {
    method: 'offline',
    status: 'supported',
    protocolOrMechanism:
      'Sanitized Cloud & Microsoft 365 Offline Evidence Bundle (sovaeye.cloud_m365.offline_bundle v1.0.0, <= 512 KB JSON)',
    notes:
      'Evaluates read-only sanitized offline tenant and cloud account exports produced by collectors/cloud/sovaeye-cloud-m365-collector.ps1 without live API tokens, client secrets, private keys, or object/mailbox payloads.',
  },
  AGENT_PLANNED,
];

function buildPlanned(seed: EnterpriseModuleSeed): AssessmentModuleDescriptor {
  return {
    id: seed.id,
    catalogVersion: ASSESSMENT_CATALOG_VERSION,
    name: seed.name,
    description: seed.description,
    domain: seed.domain,
    platformFamily: seed.platformFamily,
    technology: seed.technology,
    assessmentObjectives: seed.assessmentObjectives,
    securityControlCategories: seed.securityControlCategories,
    requiredEvidence: seed.requiredEvidence,
    executionMethods: seed.executionMethods,
    requiredPermissions: seed.requiredPermissions,
    requiredAuthorizationScopes: seed.requiredAuthorizationScopes,
    transportRequirements: seed.transportRequirements,
    evidenceSchema: {
      schemaId: seed.schemaId,
      version: '1.0.0',
      format: seed.schemaFormat,
      maxBytes: 512 * 1024,
    },
    configurationSchema: seed.configurationSchema ?? {},
    implementationStatus: 'planned',
    executable: false,
    testCoverageStatus: 'contract_only',
    knownLimitations: seed.knownLimitations,
    references: seed.references,
    unavailableReason: seed.unavailableReason,
  };
}

const VMWARE_OFFLINE_SUPPORTED_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'IP-Pinned HTTPS REST API (Official VMware vSphere REST / SDK API)',
    notes: 'Remote vCenter REST, SDK, SSH, and PowerCLI execution remain planned (HTTP 501) until a separately security-reviewed read-only vSphere transport is implemented.',
  },
  {
    method: 'offline',
    status: 'supported',
    protocolOrMechanism: 'Validated VMware Offline Evidence Bundle (sovaeye.vmware.offline_bundle v1.0.0, <= 512 KB JSON)',
    notes: 'Supported via Stage 8A hardened offline snapshot validator and read-only PowerCLI collector (collectors/vmware/sovaeye-vmware-collector.ps1).',
  },
  AGENT_PLANNED,
];

/**
 * 4. VMware and Virtualization (6 modules — 3 implemented offline in Stage 8F.1, 3 planned)
 */
export const VMWARE_VIRTUALIZATION_MODULES: readonly AssessmentModuleDescriptor[] = [
  buildPlanned({
    id: 'vmware_esxi_lockdown_shell',
    name: 'VMware ESXi Lockdown Mode, SSH & ESXi Shell Exposure',
    description:
      'Evaluates ESXi version lifecycle, Normal/Strict Lockdown Mode, SSH/ESXi Shell service state and startup policies, DCUI/shell idle timeouts, Exception Users hygiene, ESXi firewall rules, host configuration consistency, and host-vs-vCenter evidence conflicts.',
    domain: 'vmware_virtualization',
    platformFamily: 'vmware',
    technology: 'VMware ESXi 7.x / 8.x & vCenter Server',
    assessmentObjectives: [
      'Confirm Normal or Strict Lockdown Mode is enabled on vCenter-managed ESXi hosts and detect host-vs-vCenter state conflicts.',
      'Verify SSH (TSM-SSH) and ESXi Shell (TSM) daemons are stopped with non-auto-start policy and bounded idle timeouts.',
      'Audit ESXi management firewall rules, legacy services, Exception Users hygiene, and multi-host configuration consistency.',
    ],
    securityControlCategories: ['Hypervisor Hardening', 'Management Plane Security'],
    requiredEvidence: [
      {
        id: 'vmware_esxi_host_access',
        name: 'ESXi Lockdown, Shell, Timeout & Firewall State Snapshot',
        source: 'offline_snapshot (sovaeye.vmware.offline_bundle v1.0.0)',
        required: true,
        description: 'Read-only offline export of ESXi lockdown mode, Exception Users, TSM-SSH/TSM/DCUI service states, timeouts, firewall rules, and optional hardware/telemetry context.',
      },
    ],
    executionMethods: VMWARE_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['vCenter Read-Only role (offline PowerCLI export)', 'Never collects credentials or private keys'],
    requiredAuthorizationScopes: ['Target vCenter/ESXi hostname', 'vmware', 'read_only'],
    transportRequirements: ['https_rest', 'offline_snapshot'],
    schemaId: 'sovaeye.vmware.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxExceptionUsers: {
        type: 'number',
        label: 'Max Lockdown Exception Users',
        description: 'Maximum allowed accounts in the ESXi Lockdown Mode Exception Users list (root is always flagged).',
        default: 2,
        min: 0,
        max: 20,
      },
      maxShellTimeoutSeconds: {
        type: 'number',
        label: 'Max ESXi Shell Timeout (sec)',
        description: 'Maximum allowed ESXiShellTimeOut and ESXiShellInteractiveTimeOut in seconds.',
        default: 900,
        min: 60,
        max: 3600,
      },
      maxDcuiTimeoutSeconds: {
        type: 'number',
        label: 'Max DCUI Idle Timeout (sec)',
        description: 'Maximum allowed UserVars.DcuiTimeOut in seconds.',
        default: 600,
        min: 60,
        max: 3600,
      },
    },
    knownLimitations: [
      'Executes offline only via sovaeye.vmware.offline_bundle v1.0.0; remote vCenter REST/SDK/SSH/PowerCLI and agent execution remain planned (HTTP 501).',
      'Single ESXi host snapshots cover only that host and cannot represent the full vCenter inventory.',
      'Lifecycle checks rely on official release support timelines and never claim CVE vulnerabilities solely from version strings.',
    ],
    references: [
      { title: 'VMware vSphere Security Configuration Guide', authority: 'Broadcom / VMware' },
      { title: 'CIS VMware ESXi Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline bundles; remote and agent methods remain planned.',
  }),
  buildPlanned({
    id: 'vmware_esxi_vib_secure_boot',
    name: 'VMware ESXi VIB Acceptance Level, TPM & Secure Boot',
    description:
      'Assesses ESXi VIB acceptance levels (VMwareCertified/VMwareAccepted/PartnerSupported vs CommunitySupported), UEFI Secure Boot configuration, physical TPM 2.0 presence vs verified runtime attestation, execInstalledOnly kernel enforcement, VIB signature verification metadata, and image profile consistency.',
    domain: 'vmware_virtualization',
    platformFamily: 'vmware',
    technology: 'VMware ESXi Host Integrity',
    assessmentObjectives: [
      'Verify UEFI Secure Boot enforcement while distinguishing configured state from runtime cryptographic attestation.',
      'Audit physical TPM 2.0 presence independently from verified runtime host attestation without inferring attestation from TPM presence alone.',
      'Assess host VIB acceptance level, execInstalledOnly enforcement, installed VIB signature verification metadata, and multi-host image profile parity.',
    ],
    securityControlCategories: ['Hypervisor Integrity', 'Boot Security'],
    requiredEvidence: [
      {
        id: 'vmware_esxi_integrity',
        name: 'ESXi VIB Acceptance, Secure Boot, TPM Attestation & Image Profile Metadata',
        source: 'offline_snapshot (sovaeye.vmware.offline_bundle v1.0.0)',
        required: true,
        description:
          'Read-only ESXi Secure Boot state, TPM 2.0 presence/attestation status, VIB acceptance level, execInstalledOnly flag, installed VIB inventory/signature metadata, and image profile details.',
      },
    ],
    executionMethods: VMWARE_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['vCenter / ESXi Read-Only role (offline export)'],
    requiredAuthorizationScopes: ['Target vCenter/ESXi hostname', 'vmware', 'read_only'],
    transportRequirements: ['https_rest', 'offline_snapshot'],
    schemaId: 'sovaeye.vmware.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxAllowedCommunityVibs: {
        type: 'number',
        label: 'Max Allowed CommunitySupported VIBs',
        description:
          'Maximum tolerated CommunitySupported VIB packages before flagging a governance failure (0 = disallow all).',
        default: 0,
        min: 0,
        max: 25,
      },
    },
    knownLimitations: [
      'Executes offline only via sovaeye.vmware.offline_bundle v1.0.0; remote vCenter REST/SDK/PowerCLI and agent execution remain planned (HTTP 501).',
      'TPM attestation requires physical TPM 2.0 hardware and vCenter attestation telemetry; physical TPM presence alone never proves verified runtime attestation.',
      'CommunitySupported VIBs indicate missing VMware/partner signing and support validation rather than proof of malware; missing VIB signature evidence always emits insufficient_evidence.',
    ],
    references: [
      { title: 'VMware vSphere Security Configuration Guide', authority: 'Broadcom / VMware' },
      { title: 'CIS VMware ESXi Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline bundles; remote and agent methods remain planned.',
  }),
  buildPlanned({
    id: 'vmware_vcenter_rbac_sso',
    name: 'VMware vCenter SSO, RBAC Roles & Lockout Policy',
    description:
      'Audits vCenter Server lifecycle, VAMI SSH/Bash shell & audit logging, SSO password/lockout policies, identity federation, built-in vs custom VMware roles, propagated administrative access, conflicting permissions, and stale privileged assignments.',
    domain: 'vmware_virtualization',
    platformFamily: 'vmware',
    technology: 'VMware vCenter Server SSO, RBAC & VAMI',
    assessmentObjectives: [
      'Verify vCenter SSO password complexity, account lockout settings, encrypted/federated identity sources, and VAMI shell disablement.',
      'Distinguish built-in VMware roles from custom roles and flag custom roles with administrative or permission-modification privileges.',
      'Audit Global/RootFolder propagated Administrator access, conflicting role assignments, and stale/disabled privileged principals without inferring unverified inheritance.',
    ],
    securityControlCategories: ['Identity & Access Management', 'Virtualization Control Plane'],
    requiredEvidence: [
      {
        id: 'vmware_vcenter_sso_rbac',
        name: 'vCenter SSO Policy, RBAC Roles/Permissions & VAMI Export',
        source: 'offline_snapshot (sovaeye.vmware.offline_bundle v1.0.0)',
        required: true,
        description: 'Read-only vCenter SSO password/lockout policies, identity sources, built-in/custom role definitions, permission assignments with propagation flags, and VAMI/audit flags.',
      },
    ],
    executionMethods: VMWARE_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['vCenter Read-Only & Appliance Monitor role (offline export)'],
    requiredAuthorizationScopes: ['Target vCenter hostname', 'vmware', 'read_only'],
    transportRequirements: ['https_rest', 'offline_snapshot'],
    schemaId: 'sovaeye.vmware.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxRootAdminPrincipals: {
        type: 'number',
        label: 'Max Propagated Root Admin Principals',
        description: 'Maximum recommended principals holding propagated Global/RootFolder Administrator access.',
        default: 3,
        min: 1,
        max: 25,
      },
      minSsoPasswordLength: {
        type: 'number',
        label: 'Minimum SSO Password Length',
        description: 'Minimum required character length for vCenter SSO password policy.',
        default: 12,
        min: 8,
        max: 32,
      },
      staleAssignmentDays: {
        type: 'number',
        label: 'Stale Privileged Assignment Days',
        description: 'Inactivity threshold in days when principal activity metadata is available.',
        default: 90,
        min: 14,
        max: 365,
      },
    },
    knownLimitations: [
      'Executes offline only via sovaeye.vmware.offline_bundle v1.0.0; remote vCenter REST/SDK/PowerCLI and agent execution remain planned (HTTP 501).',
      'Requires vCenter Server inventory evidence; single ESXi host snapshots return insufficient_evidence.',
      'Does not expand external Active Directory group membership unless paired with SoVaEye AD & Identity modules; never infers effective privilege when role definitions or propagation flags are missing.',
    ],
    references: [
      { title: 'VMware vSphere Security Configuration Guide', authority: 'Broadcom / VMware' },
      { title: 'CIS VMware vCenter Server Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline bundles; remote and agent methods remain planned.',
  }),
  buildPlanned({
    id: 'vmware_vswitch_network_isolation',
    name: 'VMware vSwitch & vDS Security Policies & Isolation',
    description:
      'Evaluates Standard vSwitch and vSphere Distributed Switch (vDS) security policies (Promiscuous Mode with IDS/monitoring context, Forged Transmits, MAC Address Changes, vDS overrides), VLAN / Trunk 4095 exposure, VMkernel service separation (Management, vMotion, vSAN, Storage), uplink redundancy, and physical-layer visibility boundaries.',
    domain: 'vmware_virtualization',
    platformFamily: 'vmware',
    technology: 'VMware vSphere Standard / Distributed Switches',
    assessmentObjectives: [
      'Confirm Promiscuous Mode, Forged Transmits, and MAC Address Changes are rejected across Standard vSwitches and vDS port groups while recognizing documented IDS/monitoring context.',
      'Detect VLAN 4095 (VGT), overly broad VLAN trunks, native VLAN 1 / untagged VLAN 0 exposure, and conflicting switch/port-group overrides.',
      'Verify virtual-layer separation of Management, vMotion, vSAN, and Storage VMkernel interfaces from guest VM workloads while explicitly disclosing physical network segmentation boundaries.',
    ],
    securityControlCategories: ['Virtual Network Security', 'Segmentation'],
    requiredEvidence: [
      {
        id: 'vmware_vswitch_policies',
        name: 'vSwitch / vDS Port Group Security Policy & VMkernel Snapshot',
        source: 'offline_snapshot (sovaeye.vmware.offline_bundle v1.0.0)',
        required: true,
        description:
          'Read-only export of Standard vSwitches, vDS port group security policies, VLAN IDs/trunk ranges, VMkernel traffic service flags, and physical uplink associations.',
      },
    ],
    executionMethods: VMWARE_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['vCenter / ESXi Read-Only role (offline export)'],
    requiredAuthorizationScopes: ['Target vCenter/ESXi hostname', 'vmware', 'read_only'],
    transportRequirements: ['https_rest', 'offline_snapshot'],
    schemaId: 'sovaeye.vmware.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxTrunkVlansPerPortGroup: {
        type: 'number',
        label: 'Max VLANs per Trunk Port Group',
        description:
          'Maximum allowed VLAN span on a trunk port group before flagging overly broad VLAN trunk exposure.',
        default: 16,
        min: 1,
        max: 256,
      },
      minRedundantUplinks: {
        type: 'number',
        label: 'Minimum Redundant Uplinks',
        description: 'Minimum number of active physical uplinks expected per production virtual switch.',
        default: 2,
        min: 1,
        max: 8,
      },
    },
    knownLimitations: [
      'Executes offline only via sovaeye.vmware.offline_bundle v1.0.0; remote vCenter REST/SDK/PowerCLI and agent execution remain planned (HTTP 501).',
      'Virtual switch policies and VLAN tags alone NEVER prove physical switch ACL enforcement, upstream VLAN isolation, or end-to-end L2/L3 network segmentation.',
      'Documented IDS/SPAN monitoring port groups using Promiscuous Mode emit context-aware warnings rather than blind high-severity failures.',
    ],
    references: [
      { title: 'VMware vSphere Networking Security Policies', authority: 'Broadcom / VMware' },
      { title: 'CIS VMware ESXi Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline bundles; remote and agent methods remain planned.',
  }),
  buildPlanned({
    id: 'vmware_tls_certificate_posture',
    name: 'VMware vCenter & ESXi TLS Protocol & Certificate Posture',
    description:
      'Assesses vCenter and ESXi TLS protocol configuration (TLS 1.2/1.3 only, TLS 1.0/1.1 disabled), certificate expiration edge cases, VMCA vs Enterprise CA trust posture, cryptographic key/signature strength, and vCenter/ESXi certificate mode consistency.',
    domain: 'vmware_virtualization',
    platformFamily: 'vmware',
    technology: 'VMware vSphere TLS & VMCA',
    assessmentObjectives: [
      'Confirm deprecated TLS 1.0 and TLS 1.1 protocols and weak ciphers are disabled across vCenter services and ESXi hosts.',
      'Detect expired, not-yet-valid, imminently expiring, self-signed, hostname-mismatched, or weakly signed vCenter/STS/ESXi certificates.',
      'Verify strict CA-backed ESXi certificate mode, TLS remote syslog transport, and vCenter/host certificate inventory consistency.',
    ],
    securityControlCategories: ['Transport Encryption', 'PKI Hygiene'],
    requiredEvidence: [
      {
        id: 'vmware_tls_metadata',
        name: 'vCenter/ESXi TLS Protocol & Certificate Metadata Snapshot',
        source: 'offline_snapshot (sovaeye.vmware.offline_bundle v1.0.0)',
        required: true,
        description: 'Read-only TLS protocol flags and public certificate metadata (subject, issuer, notBefore, notAfter, key size, signature algorithm; never private keys).',
      },
    ],
    executionMethods: VMWARE_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['vCenter Read-Only role (offline export; public certificate metadata only)'],
    requiredAuthorizationScopes: ['Target vCenter/ESXi hostname', 'vmware', 'read_only'],
    transportRequirements: ['https_rest', 'offline_snapshot'],
    schemaId: 'sovaeye.vmware.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      certCriticalDays: {
        type: 'number',
        label: 'Critical Expiry Horizon (days)',
        description: 'Certificates expiring within this number of days fail with High severity.',
        default: 30,
        min: 1,
        max: 90,
      },
      certWarningDays: {
        type: 'number',
        label: 'Warning Expiry Horizon (days)',
        description: 'Certificates expiring within this number of days raise a Medium warning.',
        default: 90,
        min: 15,
        max: 365,
      },
    },
    knownLimitations: [
      'Executes offline only via sovaeye.vmware.offline_bundle v1.0.0; remote vCenter REST/SDK and agent execution remain planned (HTTP 501).',
      'Evaluates exported public certificate metadata and TLS policy settings only — never collects private keys and does not prove live network TLS handshake negotiation.',
      'Never bypasses TLS verification to connect to untrusted certificates.',
    ],
    references: [
      { title: 'Managing TLS Protocol Configuration in vSphere', authority: 'Broadcom / VMware' },
      { title: 'VMware vSphere Security Configuration Guide', authority: 'Broadcom / VMware' },
    ],
    unavailableReason: 'Implemented for offline bundles; remote and agent methods remain planned.',
  }),
  buildPlanned({
    id: 'vmware_syslog_ntp_patch_baseline',
    name: 'VMware ESXi Syslog, NTP & Hypervisor Patch Baseline',
    description:
      'Verifies remote Syslog configuration vs independently verified log delivery, persistent scratch logging, NTP/PTP server configuration vs verified clock synchronization, vSphere lifecycle/build parity, and patch history/vLCM baseline freshness without fabricating CVE mappings.',
    domain: 'vmware_virtualization',
    platformFamily: 'vmware',
    technology: 'VMware ESXi / vCenter Lifecycle & Logging',
    assessmentObjectives: [
      'Audit remote TLS Syslog targets and local persistent scratch storage while strictly distinguishing configured targets from verified SIEM delivery.',
      'Verify redundant NTP/PTP servers and daemon state independently from verified active clock synchronization and drift bounds.',
      'Evaluate ESXi/vCenter version lifecycle, multi-host build parity, and patch history/vLCM compliance freshness without inferring patch compliance solely from version strings.',
    ],
    securityControlCategories: ['Logging & Monitoring', 'Vulnerability & Patch Management'],
    requiredEvidence: [
      {
        id: 'vmware_logging_ntp_build',
        name: 'ESXi / vCenter Syslog, NTP, Time Sync & Patch Baseline Snapshot',
        source: 'offline_snapshot (sovaeye.vmware.offline_bundle v1.0.0)',
        required: true,
        description:
          'Read-only Syslog.global.logHost, persistent scratch logDir, vmsyslogd/ntpd service states, time synchronization telemetry, ESXi/vCenter version/build numbers, and patch history/vLCM compliance metadata.',
      },
    ],
    executionMethods: VMWARE_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['vCenter / ESXi Read-Only role (offline export)'],
    requiredAuthorizationScopes: ['Target vCenter/ESXi hostname', 'vmware', 'read_only'],
    transportRequirements: ['https_rest', 'offline_snapshot'],
    schemaId: 'sovaeye.vmware.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxClockOffsetMs: {
        type: 'number',
        label: 'Max Allowed Clock Offset (ms)',
        description: 'Maximum tolerable clock offset in milliseconds before failing time synchronization.',
        default: 5000,
        min: 100,
        max: 60000,
      },
      maxPatchAgeDays: {
        type: 'number',
        label: 'Max Patch Age Baseline (days)',
        description: 'Maximum days since last recorded ESXi/vCenter patch application before flagging stale patching.',
        default: 90,
        min: 14,
        max: 365,
      },
    },
    knownLimitations: [
      'Executes offline only via sovaeye.vmware.offline_bundle v1.0.0; remote vCenter REST/SDK/PowerCLI and agent execution remain planned (HTTP 501).',
      'Configured Syslog destinations never prove live SIEM ingestion, and configured NTP servers never prove active clock sync; missing verification telemetry emits insufficient_evidence.',
      'SoVaEye never claims full patch compliance solely from version strings and never fabricates CVE mappings without an authoritative Broadcom VMSA advisory feed.',
    ],
    references: [
      { title: 'VMware vSphere Security Configuration Guide', authority: 'Broadcom / VMware' },
      { title: 'CIS VMware ESXi Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline bundles; remote and agent methods remain planned.',
  }),
];

/**
 * 5. Network and Firewall (8 modules)
 */
export const NETWORK_FIREWALL_MODULES: readonly AssessmentModuleDescriptor[] = [
  buildPlanned({
    id: 'net_mgmt_plane_exposure',
    name: 'Network Device Management Plane Exposure & Isolation',
    description:
      'Audits firewall, router, and switch management interfaces from offline configuration bundles for cleartext Telnet/HTTP enablement, untrusted/public WAN management exposure, missing management ACL/trusted-host restrictions, SSHv2-only enforcement, and idle/banner hygiene.',
    domain: 'network_firewall',
    platformFamily: 'network_devices',
    technology: 'Cisco IOS-XE / NX-OS / ASA, Palo Alto PAN-OS, Fortinet FortiOS, Juniper Junos',
    assessmentObjectives: [
      'Detect enabled Telnet or plaintext HTTP management services.',
      'Verify management access is restricted to authorized out-of-band subnets/trusted hosts.',
      'Check SSHv2-only enforcement, bounded idle timeout, and executive login banner presence.',
    ],
    securityControlCategories: ['Management Plane Security', 'Attack Surface Reduction'],
    requiredEvidence: [
      {
        id: 'net_mgmt_config',
        name: 'Normalized Device Management Plane Configuration',
        source: 'offline_snapshot (modules.mgmtPlane)',
        required: true,
        description:
          'Read-only management interface bindings, protocol flags, trusted management ACLs, SSH version, idle timeout, and banner presence.',
      },
    ],
    executionMethods: NETDEV_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline device configuration export (no live device access)'],
    requiredAuthorizationScopes: ['Target device management host', 'network_devices', 'read_only'],
    transportRequirements: ['offline_snapshot', 'https_rest', 'ssh'],
    schemaId: 'sovaeye.network_firewall.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxIdleTimeoutMinutes: {
        type: 'number',
        label: 'Max Management Idle Timeout (minutes)',
        description: 'Maximum acceptable interactive management session idle timeout in minutes before failing.',
        default: 15,
        min: 1,
        max: 120,
      },
    },
    knownLimitations: [
      'Offline configuration bundle evaluation only; does not perform live port scanning, SSH probing, or remote device queries.',
      'Remote REST/SSH execution remains planned (HTTP 501); closed-appliance agent execution is unsupported (HTTP 501).',
      'Does not infer CVE patch status solely from firmware version strings.',
    ],
    references: [
      { title: 'NIST SP 800-41 Guidelines on Firewalls and Firewall Policy', authority: 'NIST' },
      { title: 'CIS Network Device Benchmarks (Cisco / Palo Alto / Juniper)', authority: 'Center for Internet Security' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'net_aaa_tacacs_radius',
    name: 'Network Device AAA (TACACS+ / RADIUS) & Local Fallback',
    description:
      'Evaluates centralized AAA authentication/authorization/accounting (TACACS+ / RADIUS), strong local password hashing (scrypt/PBKDF2 vs Type 7/MD5/cleartext), privileged enable hygiene, and break-glass local account discipline from sanitized offline bundles.',
    domain: 'network_firewall',
    platformFamily: 'network_devices',
    technology: 'Network Device AAA Frameworks',
    assessmentObjectives: [
      'Verify centralized AAA authentication and command accounting are configured with TLS/encrypted server posture.',
      'Detect weak reversible (Type 7), MD5 (Type 5), or cleartext local password hash formats in configuration exports.',
      'Confirm local privileged accounts are bounded strictly to break-glass fallback.',
    ],
    securityControlCategories: ['Identity & Access Management', 'Accounting & Auditing'],
    requiredEvidence: [
      {
        id: 'net_aaa_config',
        name: 'Device AAA & Local Account Hash-Type Metadata',
        source: 'offline_snapshot (modules.aaaAuth)',
        required: true,
        description:
          'Read-only AAA server groups, accounting flags, and redacted password algorithm indicators (zero secrets or hashes stored).',
      },
    ],
    executionMethods: NETDEV_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline device configuration export (no live device access)'],
    requiredAuthorizationScopes: ['Target device management host', 'network_devices', 'read_only'],
    transportRequirements: ['offline_snapshot', 'https_rest', 'ssh'],
    schemaId: 'sovaeye.network_firewall.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxLocalAdminAccounts: {
        type: 'number',
        label: 'Max Break-Glass Local Admin Accounts',
        description: 'Maximum acceptable count of enabled local administrative accounts before warning.',
        default: 2,
        min: 1,
        max: 10,
      },
    },
    knownLimitations: [
      'Offline configuration bundle evaluation only; does not test live TACACS+/RADIUS server reachability or authenticate against devices.',
      'Secret scrubbing strips raw RADIUS/TACACS+ shared keys, passwords, and hashes before evidence storage.',
      'Remote REST/SSH execution remains planned (HTTP 501); closed-appliance agent execution is unsupported (HTTP 501).',
    ],
    references: [
      { title: 'Cisco IOS-XE AAA Configuration Guide', authority: 'Cisco' },
      { title: 'CIS Network Device Benchmarks', authority: 'Center for Internet Security' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'net_snmp_hardening',
    name: 'Network Device SNMPv1/v2c Deprecation & SNMPv3 AuthPriv',
    description:
      'Detects active SNMPv1/v2c community strings, Read-Write SNMP access, missing SNMP ACL restrictions, and unencrypted SNMPv3 modes (noAuthNoPriv/authNoPriv).',
    domain: 'network_firewall',
    platformFamily: 'network_devices',
    technology: 'SNMP Management Subsystem',
    assessmentObjectives: [
      'Flag enabled SNMPv1 or SNMPv2c configurations and any Read-Write community bindings.',
      'Verify SNMPv3 uses AuthPriv (SHA-2 + AES) with source IP ACLs.',
    ],
    securityControlCategories: ['Management Plane Security', 'Protocol Hardening'],
    requiredEvidence: [
      {
        id: 'net_snmp_config',
        name: 'Device SNMP Configuration Metadata',
        source: 'offline_snapshot (modules.snmpConfig)',
        required: true,
        description:
          'Read-only SNMP version flags, SNMPv3 AuthPriv algorithm labels, access modes (RO/RW), source ACL attachments, and trap versions (community strings and SNMPv3 keys always scrubbed).',
      },
    ],
    executionMethods: NETDEV_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline device configuration export (no live device access)'],
    requiredAuthorizationScopes: ['Target device management host', 'network_devices', 'read_only'],
    transportRequirements: ['offline_snapshot', 'https_rest', 'ssh'],
    schemaId: 'sovaeye.network_firewall.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      minSnmpv3AesKeyBits: {
        type: 'number',
        label: 'Minimum SNMPv3 AES Key Bits (128 / 192 / 256)',
        description: 'Minimum acceptable AES encryption bit length for SNMPv3 AuthPriv users.',
        default: 128,
        min: 128,
        max: 256,
      },
    },
    knownLimitations: [
      'Offline configuration bundle evaluation only; never performs live UDP/161 SNMP polling or community-string probing.',
      'Community strings and SNMPv3 auth/priv passphrases are always redacted from stored evidence and findings.',
      'Remote REST/SSH execution remains planned (HTTP 501); closed-appliance agent execution is unsupported (HTTP 501).',
    ],
    references: [
      { title: 'RFC 3414 User-based Security Model (USM) for SNMPv3', authority: 'IETF' },
      { title: 'RFC 7860 Additional HMAC-SHA-2 Authentication Protocols for USM', authority: 'IETF' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'net_firewall_any_any_rules',
    name: 'Firewall Overly Permissive (Any-Any) & Shadowed Rules',
    description:
      'Analyzes exported enterprise firewall policy tables for Any-Source/Any-Destination/Any-Service allow rules, untrusted-zone exposure of sensitive administrative ports, missing logging on deny/allow rules, disabled security profiles, and shadowed rules.',
    domain: 'network_firewall',
    platformFamily: 'network_devices',
    technology: 'Next-Generation Firewalls (PAN-OS / FortiOS / ASA / SRX)',
    assessmentObjectives: [
      'Detect overly permissive Any-Any allow rules across security zones.',
      'Confirm implicit or explicit deny-all cleanup rules have logging enabled.',
      'Identify allow rules exposing administrative ports (SSH, RDP, SMB, WinRM) from untrusted zones and shadowed/unlogged rules.',
    ],
    securityControlCategories: ['Perimeter Security', 'Zero-Trust Segmentation'],
    requiredEvidence: [
      {
        id: 'net_firewall_policy_table',
        name: 'Normalized Firewall Security Policy Ruleset',
        source: 'offline_snapshot (modules.firewallRules)',
        required: true,
        description:
          'Read-only ordered firewall rule list with zones, source/dest objects, services, actions, security profiles, and log flags.',
      },
    ],
    executionMethods: NETDEV_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline firewall policy export (no live device access)'],
    requiredAuthorizationScopes: ['Target firewall management host', 'network_devices', 'read_only'],
    transportRequirements: ['offline_snapshot', 'https_rest'],
    schemaId: 'sovaeye.network_firewall.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxUnloggedAllowRules: {
        type: 'number',
        label: 'Max Unlogged Allow Rules',
        description: 'Maximum enabled allow rules without session logging before warning.',
        default: 0,
        min: 0,
        max: 50,
      },
    },
    knownLimitations: [
      'Evaluates exported static configuration rulesets only; never claims active runtime packet enforcement without separate runtime hit-count or flow telemetry.',
      'Large rulesets exceeding 512 KB offline cap require scoped exports or paginated API collection in future stages.',
      'Remote REST execution remains planned (HTTP 501); closed-appliance agent execution is unsupported (HTTP 501).',
    ],
    references: [
      { title: 'NIST SP 800-41 Guidelines on Firewalls and Firewall Policy', authority: 'NIST' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'net_vpn_ipsec_tls_crypto',
    name: 'VPN Gateway IPsec / SSL-VPN Cryptography Posture',
    description:
      'Evaluates site-to-site IPsec and remote-access SSL-VPN gateway profiles for IKEv1 deprecation, weak ciphers (DES/3DES/RC4), MD5/SHA-1 integrity, weak DH groups, and Perfect Forward Secrecy.',
    domain: 'network_firewall',
    platformFamily: 'network_devices',
    technology: 'IPsec IKEv2 & SSL/TLS VPN Gateways',
    assessmentObjectives: [
      'Detect IKEv1 aggressive mode, weak symmetric ciphers, SHA-1/MD5 HMACs, and DH groups < 14.',
      'Confirm Perfect Forward Secrecy (PFS) and modern TLS 1.2/1.3 ciphers on SSL-VPN portals.',
    ],
    securityControlCategories: ['Cryptography Hardening', 'Remote Access Security'],
    requiredEvidence: [
      {
        id: 'net_vpn_crypto_profiles',
        name: 'IPsec Phase 1/2 & SSL-VPN Cipher Profile Snapshot',
        source: 'offline_snapshot (modules.vpnCrypto)',
        required: true,
        description:
          'Read-only IKE/IPsec proposals, DH/PFS flags, and SSL-VPN TLS version/cipher/MFA metadata (pre-shared keys and private keys strictly scrubbed).',
      },
    ],
    executionMethods: NETDEV_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline VPN gateway configuration export (no live device access)'],
    requiredAuthorizationScopes: ['Target VPN gateway host', 'network_devices', 'read_only'],
    transportRequirements: ['offline_snapshot', 'https_rest', 'ssh'],
    schemaId: 'sovaeye.network_firewall.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      minDhGroup: {
        type: 'number',
        label: 'Minimum Acceptable IPsec Diffie-Hellman Group',
        description: 'Minimum Diffie-Hellman group number allowed for IPsec Phase 1 and Phase 2 PFS (14 = 2048-bit MODP, 19/20/21 = ECP).',
        default: 14,
        min: 14,
        max: 21,
      },
    },
    knownLimitations: [
      'Evaluates offline VPN cryptographic profiles only; does not probe live IKE/TLS handshakes or verify negotiated SA parameters.',
      'Pre-shared keys and private keys are never collected or retained in evidence.',
      'Remote REST/SSH execution remains planned (HTTP 501); closed-appliance agent execution is unsupported (HTTP 501).',
    ],
    references: [
      { title: 'NIST SP 800-77 Rev. 1 Guide to IPsec VPNs', authority: 'NIST' },
      { title: 'RFC 8221 Cryptographic Algorithm Implementation Requirements for ESP and AH', authority: 'IETF' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'net_routing_protocol_auth',
    name: 'BGP & OSPF Routing Protocol Authentication & Filtering',
    description:
      'Audits BGP and OSPF neighbor configurations for missing cryptographic authentication (TCP-AO/MD5/SHA-2), missing prefix-list/max-prefix safeguards, and passive-interface hygiene.',
    domain: 'network_firewall',
    platformFamily: 'network_devices',
    technology: 'Enterprise Core Routers (BGP / OSPF)',
    assessmentObjectives: [
      'Verify BGP and OSPF peering sessions enforce neighbor authentication.',
      'Confirm BGP maximum-prefix limits and inbound/outbound route filtering are applied.',
      'Check OSPF passive-interface default on access/non-transit links.',
    ],
    securityControlCategories: ['Routing Infrastructure Security', 'Availability & Integrity'],
    requiredEvidence: [
      {
        id: 'net_routing_config',
        name: 'BGP/OSPF Peer Authentication & Filter Metadata',
        source: 'offline_snapshot (modules.routingAuth)',
        required: true,
        description:
          'Read-only routing neighbor auth flags/algorithm labels, prefix-list references, max-prefix limits, GTSM flags, and OSPF passive-interface settings (all keys scrubbed).',
      },
    ],
    executionMethods: NETDEV_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline router configuration export (no live device access)'],
    requiredAuthorizationScopes: ['Target router management host', 'network_devices', 'read_only'],
    transportRequirements: ['offline_snapshot', 'https_rest', 'ssh'],
    schemaId: 'sovaeye.network_firewall.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxBgpPrefixLimit: {
        type: 'number',
        label: 'Max Acceptable BGP Peer Prefix Limit',
        description: 'Maximum configured BGP neighbor maximum-prefix cap before flagging unbounded exposure.',
        default: 50000,
        min: 10,
        max: 1000000,
      },
    },
    knownLimitations: [
      'Evaluates offline routing configuration only; does not inspect live BGP RIB tables or OSPF LSDB state.',
      'BGP neighbor passwords, TCP-AO/MD5 keys, and OSPF key-chain strings are always redacted before evaluation.',
      'Remote REST/SSH execution remains planned (HTTP 501); closed-appliance agent execution is unsupported (HTTP 501).',
    ],
    references: [
      { title: 'RFC 7454 BGP Operations and Security', authority: 'IETF' },
      { title: 'RFC 7474 Security Extension for OSPFv2 When Using Manual Key Management', authority: 'IETF' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'net_l2_switchport_hardening',
    name: 'Layer-2 Switchport Security, BPDU Guard & Native VLAN',
    description:
      'Evaluates enterprise switch configurations for unused active access ports, missing BPDU Guard/Root Guard, DHCP snooping, Dynamic ARP Inspection, and VLAN 1 trunk/native misuse.',
    domain: 'network_firewall',
    platformFamily: 'network_devices',
    technology: 'Enterprise L2/L3 Managed Switches',
    assessmentObjectives: [
      'Verify BPDU Guard, PortFast/Edge, and DHCP Snooping on access ports.',
      'Detect trunks permitting default VLAN 1 as native or unrestricted VLAN lists.',
      'Highlight administratively up but unused ports lacking shutdown/quarantine VLAN.',
    ],
    securityControlCategories: ['Layer-2 Network Security', 'Lateral Movement Prevention'],
    requiredEvidence: [
      {
        id: 'net_switchport_config',
        name: 'Switch Interface & VLAN Hardening Snapshot',
        source: 'offline_snapshot (modules.l2Switchport)',
        required: true,
        description:
          'Read-only switchport mode, native VLAN, trunk allowed VLANs, DTP, STP guard flags, DHCP snooping/DAI, and port-security/802.1X settings.',
      },
    ],
    executionMethods: NETDEV_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline switch configuration export (no live device access)'],
    requiredAuthorizationScopes: ['Target switch management host', 'network_devices', 'read_only'],
    transportRequirements: ['offline_snapshot', 'https_rest', 'ssh'],
    schemaId: 'sovaeye.network_firewall.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxUnusedActivePorts: {
        type: 'number',
        label: 'Max Unused Administratively-Up Switchports',
        description: 'Maximum acceptable count of unused administratively-up access ports before failing.',
        default: 0,
        min: 0,
        max: 50,
      },
    },
    knownLimitations: [
      'Evaluates sanitized offline switch configuration only; does not inspect live CAM/MAC tables, physical cable patches, or runtime STP convergence.',
      'Requires vendor-normalized interface configuration evidence in modules.l2Switchport.',
      'Remote REST/SSH execution remains planned (HTTP 501); closed-appliance agent execution is unsupported (HTTP 501).',
    ],
    references: [
      { title: 'CIS Cisco IOS / NX-OS Benchmarks', authority: 'Center for Internet Security' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'net_syslog_ntp_config_drift',
    name: 'Network Device Syslog, Authenticated NTP & Config Integrity',
    description:
      'Verifies remote Syslog export (TLS/TCP where supported), authenticated NTP servers, log timestamp precision, and unsaved running-vs-startup configuration drift from offline configuration bundles while distinguishing configured telemetry from verified runtime delivery.',
    domain: 'network_firewall',
    platformFamily: 'network_devices',
    technology: 'Network Infrastructure Telemetry & Timing',
    assessmentObjectives: [
      'Confirm remote Syslog destinations, transport security, and severity/timestamp settings are configured.',
      'Verify redundant authenticated NTP servers and report runtime sync/offset boundaries honestly.',
      'Flag unsaved running-vs-startup configuration drift or unverified persistence state.',
    ],
    securityControlCategories: ['Logging & Monitoring', 'Configuration Integrity'],
    requiredEvidence: [
      {
        id: 'net_telemetry_config',
        name: 'Device Syslog, NTP & Config Integrity Metadata',
        source: 'offline_snapshot (modules.syslogNtpConfig)',
        required: true,
        description:
          'Read-only logging targets, NTP authentication flags, optional runtime sync/delivery observations, and running/startup diff summary.',
      },
    ],
    executionMethods: NETDEV_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline device configuration export (no live device access)'],
    requiredAuthorizationScopes: ['Target device management host', 'network_devices', 'read_only'],
    transportRequirements: ['offline_snapshot', 'https_rest', 'ssh'],
    schemaId: 'sovaeye.network_firewall.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxClockOffsetMs: {
        type: 'number',
        label: 'Max Acceptable NTP Clock Offset (ms)',
        description: 'Maximum acceptable observed NTP clock offset in milliseconds when runtime sync telemetry is supplied.',
        default: 500,
        min: 10,
        max: 60000,
      },
    },
    knownLimitations: [
      'Offline configuration exports distinguish configured Syslog/NTP targets from verified runtime SIEM delivery or live NTP synchronization.',
      'NTP shared key material is always redacted from evidence records.',
      'Remote REST/SSH execution remains planned (HTTP 501); closed-appliance agent execution is unsupported (HTTP 501).',
    ],
    references: [
      { title: 'RFC 8633 Network Time Protocol Best Current Practices', authority: 'IETF' },
    ],
    unavailableReason: '',
  }),
];

/**
 * 6. Containers and Kubernetes (5 modules)
 */
export const CONTAINERS_KUBERNETES_MODULES: readonly AssessmentModuleDescriptor[] = [
  buildPlanned({
    id: 'k8s_apiserver_control_plane',
    name: 'Kubernetes API Server Auth & Control Plane Posture',
    description:
      'Evaluates Kubernetes API server configuration from sanitized offline exports for anonymous-auth=false, RBAC authorization mode, admission controllers, audit logging policy, endpoint/TLS hardening, and etcd encryption provider metadata.',
    domain: 'containers_kubernetes',
    platformFamily: 'containers_orchestration',
    technology: 'Kubernetes Control Plane (kube-apiserver)',
    assessmentObjectives: [
      'Confirm --anonymous-auth=false and RBAC authorization mode are enforced without AlwaysAllow.',
      'Verify core admission plugins (NodeRestriction, PodSecurity) and API server audit logging policy.',
      'Evaluate endpoint/TLS hardening and distinguish configured etcd encryption provider metadata from verified encryption effectiveness.',
    ],
    securityControlCategories: ['Cluster Control Plane Security', 'Authentication Hardening'],
    requiredEvidence: [
      {
        id: 'k8s_apiserver_flags',
        name: 'Kubernetes API Server Flags & Control-Plane Metadata Snapshot',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.apiServer metadata from collectors/kubernetes/sovaeye-k8s-collector.sh (sovaeye.containers_kubernetes.offline_bundle v1.0.0).',
      },
    ],
    executionMethods: K8S_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline Control-Plane Export / Sanitized Manifest Metadata'],
    requiredAuthorizationScopes: ['Target Kubernetes cluster scope', 'containers_orchestration', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.containers_kubernetes.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      minAuditLogMaxAgeDays: {
        type: 'number',
        label: 'Minimum Audit Log Retention (Days)',
        description: 'Minimum --audit-log-maxage retention in days before issuing a warning.',
        default: 30,
        min: 1,
        max: 3650,
      },
    },
    knownLimitations: [
      'Evaluates sanitized offline control-plane configuration metadata only; live Kubernetes API probing is not performed.',
      'Managed control planes (EKS/GKE/AKS) restrict direct static pod manifest inspection; supply provider control-plane metadata where available.',
      'Distinguishes configured encryption provider flags from independently verified etcd encryption-at-rest effectiveness.',
      'Remote HTTPS REST and agent execution remain planned (HTTP 501).',
    ],
    references: [
      { title: 'Kubernetes Securing a Cluster', authority: 'Kubernetes Documentation' },
      { title: 'CIS Kubernetes Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'k8s_rbac_least_privilege',
    name: 'Kubernetes RBAC Least Privilege & Wildcard Audit',
    description:
      'Audits sanitized offline Roles, ClusterRoles, RoleBindings, ClusterRoleBindings, and ServiceAccount metadata for excessive cluster-admin bindings, wildcard (*/*) rules, broad Secrets read grants, pods/exec/impersonate/escalate verbs, and default ServiceAccount token automount hygiene.',
    domain: 'containers_kubernetes',
    platformFamily: 'containers_orchestration',
    technology: 'Kubernetes RBAC',
    assessmentObjectives: [
      'Identify non-system subjects bound to cluster-admin or anonymous/unauthenticated groups.',
      'Detect wildcard verbs/resources, cluster-wide Secrets read privileges, and pods/exec or impersonate/escalate grants.',
      'Audit default ServiceAccount elevated bindings and automountServiceAccountToken hygiene.',
    ],
    securityControlCategories: ['Identity & Access Management', 'Least Privilege'],
    requiredEvidence: [
      {
        id: 'k8s_rbac_objects',
        name: 'Kubernetes Roles, ClusterRoles, Bindings & ServiceAccounts Export',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.rbac inventory (strictly never collects Kubernetes Secret values or ServiceAccount tokens).',
      },
    ],
    executionMethods: K8S_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline RBAC Export (get/list rbac.authorization.k8s.io and serviceaccounts only)'],
    requiredAuthorizationScopes: ['Target Kubernetes cluster scope', 'containers_orchestration', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.containers_kubernetes.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxNonSystemClusterAdminBindings: {
        type: 'number',
        label: 'Max Non-System cluster-admin Bindings',
        description: 'Maximum permitted non-system ClusterRoleBindings referencing cluster-admin.',
        default: 1,
        min: 0,
        max: 20,
      },
    },
    knownLimitations: [
      'Strictly never reads or retains Kubernetes Secret values or ServiceAccount bearer tokens.',
      'Evaluates sanitized offline RBAC inventory snapshots only; truncated inventories emit explicit completeness warnings.',
      'Remote HTTPS REST and agent execution remain planned (HTTP 501).',
    ],
    references: [
      { title: 'Kubernetes Role-Based Access Control (RBAC) Good Practices', authority: 'Kubernetes Documentation' },
      { title: 'CIS Kubernetes Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'k8s_pod_security_admission',
    name: 'Kubernetes Pod Security Standards & Privileged Workloads',
    description:
      'Assesses sanitized offline namespace Pod Security Admission labels (baseline/restricted) and workload securityContext metadata for privileged containers, allowPrivilegeEscalation, hostPID/hostIPC/hostNetwork/hostPath exposure, non-root/readOnlyRootFilesystem/capabilities/seccomp hardening, and CPU/memory limits.',
    domain: 'containers_kubernetes',
    platformFamily: 'containers_orchestration',
    technology: 'Kubernetes Pod Security Admission & Workloads',
    assessmentObjectives: [
      'Confirm workload namespaces enforce Pod Security Admission (baseline or restricted).',
      'Detect privileged containers, allowPrivilegeEscalation, host namespace sharing, and hostPath mounts.',
      'Verify runAsNonRoot, readOnlyRootFilesystem, capabilities.drop=ALL, seccompProfile, and container resource limits.',
    ],
    securityControlCategories: ['Workload Hardening', 'Container Isolation'],
    requiredEvidence: [
      {
        id: 'k8s_workload_specs',
        name: 'Namespaces & Workload Pod Security Specs Snapshot',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.podSecurity namespace labels and workload securityContext metadata (zero env secrets).',
      },
    ],
    executionMethods: K8S_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline Workload Export (get/list namespaces, deployments, daemonsets, statefulsets, pods)'],
    requiredAuthorizationScopes: ['Target Kubernetes cluster scope', 'containers_orchestration', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.containers_kubernetes.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxNamespacesWithoutPsaEnforce: {
        type: 'number',
        label: 'Max App Namespaces Without PSA Enforce',
        description: 'Maximum allowed non-system namespaces missing baseline/restricted PSA enforce labels.',
        default: 0,
        min: 0,
        max: 50,
      },
    },
    knownLimitations: [
      'Distinguishes missing securityContext fields (warning) from explicitly insecure configuration (fail).',
      'System namespaces (kube-system, kube-public, kube-node-lease, openshift-*) are excluded from application workload checks.',
      'Evaluates sanitized offline configuration exports only; live admission webhooks and kernel enforcement are not executed.',
      'Remote HTTPS REST and agent execution remain planned (HTTP 501).',
    ],
    references: [
      { title: 'Kubernetes Pod Security Standards', authority: 'Kubernetes Documentation' },
      { title: 'NSA/CISA Kubernetes Hardening Guide', authority: 'NSA / CISA' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'k8s_network_policy_segmentation',
    name: 'Kubernetes NetworkPolicy & Namespace Segmentation',
    description:
      'Assesses sanitized offline NetworkPolicy coverage, default-deny ingress/egress posture, overly broad allow-all rules and unrestricted 0.0.0.0/0 or ::/0 CIDRs, broad empty namespace/pod selectors, policyTypes/rule consistency, exposed NodePort/LoadBalancer Services, and explicit CNI packet-enforcement evidence boundaries.',
    domain: 'containers_kubernetes',
    platformFamily: 'containers_orchestration',
    technology: 'Kubernetes NetworkPolicy & Services',
    assessmentObjectives: [
      'Identify non-system workload namespaces lacking applicable NetworkPolicies or default-deny ingress/egress baselines.',
      'Detect broad allow-all rules, unrestricted 0.0.0.0/0 or ::/0 CIDRs, empty namespace/pod selectors, and policyTypes scope inconsistencies.',
      'Flag exposed NodePort, unrestricted LoadBalancer, or externalIPs Services and report CNI packet-level enforcement boundaries honestly.',
    ],
    securityControlCategories: ['Microsegmentation', 'Cluster Network Security'],
    requiredEvidence: [
      {
        id: 'k8s_netpol_services',
        name: 'Kubernetes NetworkPolicies & Service Exposure Metadata Snapshot',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.networkPolicies export of namespace list, NetworkPolicy summaries, Service exposure metadata, and CNI plugin metadata.',
      },
    ],
    executionMethods: K8S_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline NetworkPolicy Export (get/list namespaces, networkpolicies, services)'],
    requiredAuthorizationScopes: ['Target Kubernetes cluster scope', 'containers_orchestration', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.containers_kubernetes.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxUnprotectedNamespaces: {
        type: 'number',
        label: 'Max Unprotected App Namespaces',
        description: 'Maximum allowed non-system namespaces without applicable NetworkPolicies or default-deny ingress.',
        default: 0,
        min: 0,
        max: 50,
      },
    },
    knownLimitations: [
      'Verifies sanitized offline NetworkPolicy and Service configuration metadata; packet-level CNI dataplane enforcement is never assumed from NetworkPolicy existence alone.',
      'System namespaces (kube-system, kube-public, kube-node-lease, openshift-*) are excluded from application segmentation scoring.',
      'Remote HTTPS REST and agent execution remain planned (HTTP 501).',
    ],
    references: [
      { title: 'Kubernetes Network Policies', authority: 'Kubernetes Documentation' },
      { title: 'NSA/CISA Kubernetes Hardening Guide', authority: 'NSA / CISA' },
      { title: 'CIS Kubernetes Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'k8s_etcd_secrets_encryption',
    name: 'Kubernetes etcd Secrets Encryption-at-Rest & Transport Hardening',
    description:
      'Assesses sanitized offline etcd Secrets encryption-at-rest provider metadata (KMS v2 / AES-GCM vs legacy KMS v1 / AES-CBC / Secretbox vs plaintext identity), provider ordering and identity fallback rewrite posture, key rotation metadata, configuration-vs-runtime effectiveness boundaries, and etcd client/peer mTLS transport flags.',
    domain: 'containers_kubernetes',
    platformFamily: 'containers_orchestration',
    technology: 'etcd & Kubernetes Secrets Encryption',
    assessmentObjectives: [
      'Verify EncryptionConfiguration provider type, Secrets resource coverage, and strong provider selection (KMS v2 / AES-GCM / provider-managed KMS).',
      'Detect plaintext identity listed first or trailing identity fallbacks without confirmed Secret rewrites.',
      'Assess key rotation freshness metadata, etcd client/peer mTLS flags, and explicitly distinguish config flags from verified runtime ciphertext effectiveness.',
    ],
    securityControlCategories: ['Data Protection', 'Control Plane Hardening'],
    requiredEvidence: [
      {
        id: 'k8s_etcd_and_images',
        name: 'etcd Encryption-at-Rest & mTLS Metadata Snapshot',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.etcdAndImages provider type/order, rotation date metadata, and etcd mTLS boolean flags (strictly zero key material, zero Secret values, zero etcd DB dumps).',
      },
    ],
    executionMethods: K8S_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Control-Plane Config Metadata (boolean flags and provider types only; zero key or Secret access)'],
    requiredAuthorizationScopes: ['Target Kubernetes cluster scope', 'containers_orchestration', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.containers_kubernetes.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxKeyRotationAgeDays: {
        type: 'number',
        label: 'Max Key Rotation Age (Days)',
        description: 'Maximum acceptable age in days since the last recorded etcd/KMS encryption key rotation.',
        default: 90,
        min: 7,
        max: 365,
      },
    },
    knownLimitations: [
      'Strictly excludes encryption keys, KMS credentials/tokens, Kubernetes Secret payloads, and etcd database dumps; never attempts decryption.',
      'Configuration flags alone never produce a pass for runtime ciphertext effectiveness without independent verification metadata and Secret rewrite confirmation.',
      'Remote HTTPS REST and agent execution remain planned (HTTP 501).',
    ],
    references: [
      { title: 'Encrypting Confidential Data at Rest in Kubernetes', authority: 'Kubernetes Documentation' },
      { title: 'CIS Kubernetes Benchmark', authority: 'Center for Internet Security' },
      { title: 'NSA/CISA Kubernetes Hardening Guide', authority: 'NSA / CISA' },
    ],
    unavailableReason: '',
  }),
];

/**
 * 7. Cloud and Microsoft 365 (5 modules)
 */
export const CLOUD_M365_MODULES: readonly AssessmentModuleDescriptor[] = [
  buildPlanned({
    id: 'cloud_iam_root_mfa_least_priv',
    name: 'Cloud IAM Root/Admin MFA, Access Keys & Least Privilege',
    description:
      'Evaluates sanitized offline cloud IAM control-plane exports (AWS IAM / Azure RBAC / GCP IAM) for root/owner hardware MFA, active root access keys, stale or unused static access keys, wildcard (*:*) direct user policies, and workload identity federation.',
    domain: 'cloud_m365',
    platformFamily: 'cloud_platforms',
    technology: 'AWS IAM / Azure RBAC / Google Cloud IAM',
    assessmentObjectives: [
      'Confirm hardware MFA is enabled on root/super-admin accounts with zero active root access keys.',
      'Flag static IAM access keys older than rotation threshold or unused/dormant.',
      'Identify overly permissive wildcard (*:*) policies assigned directly to users or non-federated service principals.',
    ],
    securityControlCategories: ['Cloud IAM', 'Least Privilege'],
    requiredEvidence: [
      {
        id: 'cloud_iam_credential_report',
        name: 'Cloud IAM Account & Policy Metadata Export',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.iamPosture metadata from collectors/cloud/sovaeye-cloud-m365-collector.ps1 (sovaeye.cloud_m365.offline_bundle v1.0.0; never secret keys or tokens).',
      },
    ],
    executionMethods: CLOUD_M365_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline Cloud IAM Export (SecurityAudit / Reader metadata only)'],
    requiredAuthorizationScopes: ['Target Cloud tenant/account scope', 'cloud_platforms', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.cloud_m365.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxAccessKeyAgeDays: {
        type: 'number',
        label: 'Max Static Access Key Age (Days)',
        description: 'Flag active static access keys older than this threshold.',
        default: 90,
        min: 30,
        max: 365,
      },
    },
    knownLimitations: [
      'Evaluates sanitized offline IAM configuration metadata only; never connects to live cloud APIs or inspects secret access keys.',
      'Does not simulate cross-account assume-role chains, SCP evaluation, or live token issuance.',
      'Remote HTTPS REST and agent execution remain strictly planned (HTTP 501).',
    ],
    references: [
      { title: 'CIS Amazon Web Services / Azure / Google Cloud Benchmarks', authority: 'Center for Internet Security' },
      { title: 'AWS IAM Security Best Practices', authority: 'AWS Documentation' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'cloud_object_storage_exposure',
    name: 'Cloud Object Storage Public Access & Encryption Audit',
    description:
      'Audits sanitized offline cloud object storage metadata (AWS S3, Azure Storage Blob, GCS) for public read/write/list ACLs, account/bucket Block Public Access controls, HTTPS-only and TLS 1.2+ transport policies, default encryption-at-rest (KMS/CMEK), and versioning/immutability.',
    domain: 'cloud_m365',
    platformFamily: 'cloud_platforms',
    technology: 'AWS S3 / Azure Storage / Google Cloud Storage',
    assessmentObjectives: [
      'Detect buckets or containers permitting public read, write, list, or anonymous blob access.',
      'Verify account-level and resource-level Block Public Access / Public Access Prevention and HTTPS-only transport.',
      'Confirm default encryption-at-rest (SSE-KMS/CMEK) and versioning/soft-delete/immutability protection.',
    ],
    securityControlCategories: ['Data Protection', 'Cloud Storage Security'],
    requiredEvidence: [
      {
        id: 'cloud_storage_bucket_metadata',
        name: 'Cloud Object Storage ACL, Policy & Encryption Metadata',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.objectStorage metadata from collectors/cloud/sovaeye-cloud-m365-collector.ps1 (sovaeye.cloud_m365.offline_bundle v1.0.0; never reads object payloads or SAS tokens).',
      },
    ],
    executionMethods: CLOUD_M365_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline Storage Metadata Export (never reads object payloads or account keys)'],
    requiredAuthorizationScopes: ['Target Cloud tenant/account scope', 'cloud_platforms', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.cloud_m365.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      requireCustomerManagedKeys: {
        type: 'boolean',
        label: 'Require Customer-Managed Keys (KMS/CMEK)',
        description: 'Fail storage resources that rely solely on provider-managed encryption keys.',
        default: false,
      },
    },
    knownLimitations: [
      'Inspects sanitized bucket/storage-account configuration metadata only; never downloads stored objects or inspects SAS/account keys.',
      'Distinguishes default bucket encryption metadata from verified historical object encryption.',
      'Remote HTTPS REST and agent execution remain strictly planned (HTTP 501).',
    ],
    references: [
      { title: 'Amazon S3 Security Best Practices', authority: 'AWS Documentation' },
      { title: 'CIS Cloud Foundations Benchmarks', authority: 'Center for Internet Security' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'cloud_audit_logging_trails',
    name: 'Cloud Control-Plane Audit Trails & Log Immutability',
    description:
      'Evaluates sanitized offline control-plane audit logging metadata (AWS CloudTrail, Azure Activity Log, GCP Cloud Audit Logs) for multi-region/multi-scope coverage, administrative activity logging, centralized forwarding and retention, log integrity/encryption/access restrictions, and critical administrative alerting while distinguishing configured logging from verified runtime ingestion.',
    domain: 'cloud_m365',
    platformFamily: 'cloud_platforms',
    technology: 'AWS CloudTrail / Azure Monitor / GCP Cloud Audit Logs',
    assessmentObjectives: [
      'Confirm multi-region/organization control-plane audit trails cover all expected accounts, subscriptions, projects, and regions.',
      'Verify management/administrative activity logging, centralized sink forwarding, and minimum retention periods.',
      'Assess log file integrity validation, KMS encryption, retention lock, sink access restrictions, and critical administrative event alerting.',
    ],
    securityControlCategories: ['Logging & Monitoring', 'Forensic Readiness'],
    requiredEvidence: [
      {
        id: 'cloud_audit_trail_config',
        name: 'Cloud Audit Trail & Sink Configuration Snapshot',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.auditTrails metadata from collectors/cloud/sovaeye-cloud-m365-collector.ps1 (sovaeye.cloud_m365.offline_bundle v1.0.0–v1.1.0; never raw audit events, credentials, or tokens).',
      },
    ],
    executionMethods: CLOUD_M365_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline Audit Trail Export (SecurityAudit / Monitoring Reader metadata only)'],
    requiredAuthorizationScopes: ['Target Cloud tenant/account scope', 'cloud_platforms', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.cloud_m365.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      minAuditRetentionDays: {
        type: 'number',
        label: 'Minimum Audit Log Retention (Days)',
        description: 'Minimum configured audit log retention duration in days before failing.',
        default: 90,
        min: 30,
        max: 3650,
      },
    },
    knownLimitations: [
      'Evaluates sanitized offline audit trail and alert configuration metadata only; never ingests raw audit event streams or connects live to cloud APIs.',
      'Configuration metadata never proves logs are actively arriving, tamper-proof, or monitored in real time without independent runtime ingestion verification.',
      'Remote HTTPS REST and agent execution remain strictly planned (HTTP 501).',
    ],
    references: [
      { title: 'CIS Amazon Web Services / Azure / Google Cloud Benchmarks', authority: 'Center for Internet Security' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'cloud_network_perimeter_sg',
    name: 'Cloud Security Groups, Public Admin Ports & Flow Logs',
    description:
      'Evaluates sanitized offline cloud VPC Security Groups, Azure NSGs, and GCP VPC Firewall metadata for publicly exposed administrative/database ports (0.0.0.0/0, ::/0), broad ingress/egress rules and excessive CIDRs, public management interfaces, default-deny posture and rule conflicts, and VPC/NSG Flow Logs while distinguishing static rules from runtime reachability.',
    domain: 'cloud_m365',
    platformFamily: 'cloud_platforms',
    technology: 'AWS VPC / Azure NSG / GCP VPC Firewall',
    assessmentObjectives: [
      'Detect Security Groups, NSGs, or firewall rules exposing administrative (SSH, RDP, WinRM, K8s) or database ports to 0.0.0.0/0 or ::/0, plus unrestricted public management interfaces.',
      'Flag excessive CIDR masks, broad port-range ingress, unrestricted all-port egress, permissive default VPC groups, and conflicting/shadowed allow-vs-deny rules.',
      'Confirm VPC/NSG Flow Logs across scoped networks and clearly separate static rule metadata from effective runtime reachability.',
    ],
    securityControlCategories: ['Cloud Network Security', 'Attack Surface Reduction'],
    requiredEvidence: [
      {
        id: 'cloud_vpc_sg_rules',
        name: 'Cloud VPC Security Group / Firewall & Flow Log Metadata',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.networkPerimeter metadata from collectors/cloud/sovaeye-cloud-m365-collector.ps1 (sovaeye.cloud_m365.offline_bundle v1.0.0–v1.1.0; static rules and flow-log flags only).',
      },
    ],
    executionMethods: CLOUD_M365_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline Network Perimeter Export (SecurityAudit / Network Reader metadata only)'],
    requiredAuthorizationScopes: ['Target Cloud tenant/account scope', 'cloud_platforms', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.cloud_m365.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      requireVpcFlowLogs: {
        type: 'boolean',
        label: 'Require VPC / NSG Flow Logs on Scoped Networks',
        description: 'Fail assessment when any scoped VPC or VNet reports Flow Logs disabled.',
        default: true,
      },
    },
    knownLimitations: [
      'Static offline Security Group / NSG / VPC firewall rule analysis only; never performs live external port scanning or cloud API probing.',
      'Configured Security Group rules do not prove effective runtime network isolation or reachability across route tables, NACLs, peering, or gateways.',
      'Remote HTTPS REST and agent execution remain strictly planned (HTTP 501).',
    ],
    references: [
      { title: 'CIS Amazon Web Services / Azure / Google Cloud Benchmarks', authority: 'Center for Internet Security' },
      { title: 'NIST SP 800-41 Guidelines on Firewalls and Firewall Policy', authority: 'NIST' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'm365_entra_exchange_posture',
    name: 'Microsoft 365 & Entra ID Tenant Security Posture',
    description:
      'Evaluates sanitized offline Microsoft 365 and Entra ID tenant policy exports for Global Admin MFA and count bounds, Conditional Access / Security Defaults legacy authentication blocking, Exchange Online external auto-forwarding and SPF/DKIM/DMARC posture, SharePoint/OneDrive anonymous sharing, OAuth app consent, and Unified Audit Log.',
    domain: 'cloud_m365',
    platformFamily: 'cloud_platforms',
    technology: 'Microsoft 365 / Entra ID / Exchange Online / SharePoint',
    assessmentObjectives: [
      'Verify Global Administrator count bounds and mandatory phishing-resistant MFA.',
      'Confirm legacy authentication (IMAP/POP/SMTP Basic) is blocked tenant-wide via Conditional Access or Security Defaults.',
      'Verify Exchange Online external auto-forwarding blocks, SPF/DKIM/DMARC, SharePoint/OneDrive sharing restrictions, OAuth app consent, and Unified Audit Log.',
    ],
    securityControlCategories: ['SaaS / M365 Hardening', 'Identity & Data Protection'],
    requiredEvidence: [
      {
        id: 'm365_tenant_policy_snapshot',
        name: 'Microsoft 365 Tenant & Conditional Access Policy JSON',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.m365Tenant policy export from collectors/cloud/sovaeye-cloud-m365-collector.ps1 (sovaeye.cloud_m365.offline_bundle v1.0.0; never collects tokens, passwords, MFA secrets, or mailbox content).',
      },
    ],
    executionMethods: CLOUD_M365_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline Microsoft 365 / Entra ID Export (Global Reader / Security Reader metadata only)'],
    requiredAuthorizationScopes: ['Target Microsoft 365 tenant domain/ID', 'cloud_platforms', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.cloud_m365.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxGlobalAdmins: {
        type: 'number',
        label: 'Max Global Administrators',
        description: 'Maximum recommended number of permanent Global Administrator accounts in the tenant.',
        default: 5,
        min: 2,
        max: 20,
      },
    },
    knownLimitations: [
      'Evaluates sanitized offline Entra ID / Exchange / SharePoint policy metadata only; never connects live to Microsoft Graph or Exchange Online.',
      'Distinguishes exported policy metadata from verified runtime sign-in enforcement and Defender alert ingestion.',
      'Remote Microsoft Graph HTTPS REST and agent execution remain strictly planned (HTTP 501).',
    ],
    references: [
      { title: 'CIS Microsoft 365 Foundations Benchmark', authority: 'Center for Internet Security' },
      { title: 'CISA SCuBA M365 Security Configuration Baselines', authority: 'CISA' },
    ],
    unavailableReason: '',
  }),
];

const STORAGE_BACKUP_OFFLINE_SUPPORTED_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'IP-Pinned HTTPS REST API / Host-Key-Verified Read-Only SSH',
    notes: 'Remote backup/storage REST API and SSH execution remain planned (HTTP 501) until separately vetted live read-only adapters are implemented.',
  },
  {
    method: 'offline',
    status: 'supported',
    protocolOrMechanism:
      'Sanitized Storage & Backup Offline Evidence Bundle (sovaeye.storage_backup.offline_bundle v1.0.0, <= 512 KB JSON)',
    notes:
      'Evaluates read-only sanitized offline configuration bundles produced by collectors/storage/sovaeye-storage-backup-collector.ps1 without live credentials, share mounts, file reads, or key material.',
  },
  AGENT_PLANNED,
];

/**
 * 8. Storage and Backup (4 modules — all 4 implemented offline in Stage 8J)
 */
export const STORAGE_BACKUP_MODULES: readonly AssessmentModuleDescriptor[] = [
  buildPlanned({
    id: 'storage_backup_immutability',
    name: 'Backup Immutability, WORM & Ransomware Air-Gap Posture',
    description:
      'Assesses enterprise backup repositories and SAN/NAS snapshot policies for WORM / Object Lock / SafeMode immutability, immutable retention windows, deletion and clock-tamper protection, air-gap/offsite copy coverage, RPO/RTO alignment, admin isolation from production AD, and recorded recovery testing metadata.',
    domain: 'storage_backup',
    platformFamily: 'storage_backup',
    technology: 'Veeam Backup & Replication / NetApp SnapLock / Pure SafeMode / Rubrik',
    assessmentObjectives: [
      'Verify backup repositories enforce cryptographic immutability (WORM / S3 Object Lock Compliance / SafeMode / SnapLock).',
      'Confirm immutable retention windows meet minimum thresholds with deletion and override protections.',
      'Detect critical backup jobs lacking immutable or air-gapped copies, shared AD admin exposure, missing RPO/RTO, or stale/untested recovery metadata.',
    ],
    securityControlCategories: ['Ransomware Resilience', 'Backup Integrity'],
    requiredEvidence: [
      {
        id: 'storage_backup_immutability_policy',
        name: 'Backup Repository Immutability & Retention Metadata',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.backupImmutability metadata from collectors/storage/sovaeye-storage-backup-collector.ps1 (sovaeye.storage_backup.offline_bundle v1.0.0; never accesses backup payloads or secrets).',
      },
    ],
    executionMethods: STORAGE_BACKUP_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline Backup/Storage Export (auditor metadata only)'],
    requiredAuthorizationScopes: ['Target backup/storage management host', 'storage_backup', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.storage_backup.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      minImmutableDays: {
        type: 'number',
        label: 'Minimum Immutability Window (Days)',
        description: 'Flag immutable repositories with configured retention shorter than this threshold.',
        default: 14,
        min: 1,
        max: 365,
      },
    },
    knownLimitations: [
      'Evaluates sanitized offline configuration metadata only; never connects live to backup consoles or mounts repositories.',
      'Immutable configuration metadata never independently proves deletion resistance against physical/root compromise or end-to-end clean-room recoverability.',
      'Remote HTTPS REST and agent execution remain strictly planned (HTTP 501).',
    ],
    references: [
      { title: 'NIST SP 800-209 Security Guidelines for Storage Infrastructure', authority: 'NIST' },
      { title: 'CISA Ransomware Guide (Immutable Backups)', authority: 'CISA' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'storage_admin_plane_mfa_rbac',
    name: 'Storage & Backup Admin Console MFA, RBAC & Dual Approval',
    description:
      'Audits backup server and storage array management planes for mandatory MFA and break-glass limits, four-eyes/multi-admin verification on destructive actions, least-privilege RBAC and access reviews, isolated non-AD admin accounts, out-of-band management network isolation, and service account scoping.',
    domain: 'storage_backup',
    platformFamily: 'storage_backup',
    technology: 'Enterprise Storage & Backup Management Planes',
    assessmentObjectives: [
      'Confirm mandatory MFA is configured for all storage/backup console administrators with tightly bounded break-glass accounts.',
      'Verify dual-approval / four-eyes authorization is enabled for backup deletion and immutable retention changes.',
      'Check RBAC separation, AD domain isolation, private/OOB management interface restriction, and privileged session auditing.',
    ],
    securityControlCategories: ['Management Plane Security', 'Privileged Access Management'],
    requiredEvidence: [
      {
        id: 'storage_admin_access_config',
        name: 'Storage/Backup Console MFA, RBAC & Four-Eyes Settings',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.adminPlane metadata from collectors/storage/sovaeye-storage-backup-collector.ps1 (sovaeye.storage_backup.offline_bundle v1.0.0; strictly excludes passwords, MFA seeds, recovery codes, and API tokens).',
      },
    ],
    executionMethods: STORAGE_BACKUP_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline Storage/Backup Auditor Export (metadata only)'],
    requiredAuthorizationScopes: ['Target backup/storage management host', 'storage_backup', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.storage_backup.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxAccessReviewAgeDays: {
        type: 'number',
        label: 'Max Privileged Access Review Age (Days)',
        description: 'Warn when recorded storage/backup admin access recertification exceeds this age.',
        default: 90,
        min: 7,
        max: 365,
      },
    },
    knownLimitations: [
      'Evaluates sanitized offline management-plane configuration metadata only; never probes live consoles or BMC/IPMI interfaces.',
      'Configuration flags do not independently confirm live IdP MFA prompt execution or runtime RBAC enforcement.',
      'Remote HTTPS REST and agent execution remain strictly planned (HTTP 501).',
    ],
    references: [
      { title: 'NIST SP 800-209 Security Guidelines for Storage Infrastructure', authority: 'NIST' },
      { title: 'CISA Ransomware Guide', authority: 'CISA' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'storage_encryption_at_rest_transit',
    name: 'Storage & Backup Encryption-at-Rest and In-Transit',
    description:
      'Verifies volume, LUN, aggregate, snapshot, and backup archive encryption-at-rest (AES-256), external KMIP/KMS HA key custody and separation from volume admins, key rotation policies, and TLS 1.2/1.3 encryption across replication, management APIs, and KMIP channels without accessing key material.',
    domain: 'storage_backup',
    platformFamily: 'storage_backup',
    technology: 'SAN/NAS Encryption, External KMIP & Backup Transport TLS',
    assessmentObjectives: [
      'Confirm encryption-at-rest is enabled across volumes, aggregates, snapshots, and backup archives without weak ciphers.',
      'Verify external HA KMS/KMIP integration, duty separation from volume administrators, and key rotation freshness.',
      'Check TLS 1.2/1.3 enforcement and certificate verification on replication links, KMIP, and management APIs.',
    ],
    securityControlCategories: ['Data Protection', 'Cryptography Hardening'],
    requiredEvidence: [
      {
        id: 'storage_encryption_state',
        name: 'Storage Volume, KMS/KMIP & TLS Replication Metadata',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.encryption metadata from collectors/storage/sovaeye-storage-backup-collector.ps1 (sovaeye.storage_backup.offline_bundle v1.0.0; never accesses or retains encryption keys, passphrases, or KMIP private certificates).',
      },
    ],
    executionMethods: STORAGE_BACKUP_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline Storage Cryptography Metadata Export'],
    requiredAuthorizationScopes: ['Target backup/storage management host', 'storage_backup', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.storage_backup.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      requireExternalKms: {
        type: 'boolean',
        label: 'Require External KMS / KMIP',
        description: 'Fail when storage encryption relies solely on onboard/local key management.',
        default: false,
      },
      maxKeyRotationAgeDays: {
        type: 'number',
        label: 'Max Key Rotation Age (Days)',
        description: 'Flag key rotation policies when last recorded rotation exceeds this age.',
        default: 365,
        min: 30,
        max: 1095,
      },
    },
    knownLimitations: [
      'Strictly excludes encryption keys, KEK/DEK blobs, LUKS passphrases, and KMIP private certificates.',
      'Configuration flags do not independently verify runtime TLS handshakes or full-disk re-key completion.',
      'Remote HTTPS REST and agent execution remain strictly planned (HTTP 501).',
    ],
    references: [
      { title: 'NIST SP 800-209 Security Guidelines for Storage Infrastructure', authority: 'NIST' },
      { title: 'NIST SP 800-57 Recommendation for Key Management', authority: 'NIST' },
    ],
    unavailableReason: '',
  }),
  buildPlanned({
    id: 'storage_nas_export_acl_exposure',
    name: 'NAS Share Export ACLs & Anonymous Access Audit (NFS / SMB)',
    description:
      'Audits NAS NFS export policies and SMB share ACLs for wildcard (*) / 0.0.0.0/0 host exports, no_root_squash, legacy NFSv3 / AUTH_SYS without Kerberos (krb5i/krb5p), SMBv1, anonymous/guest/Everyone write exposure, SMB signing, and SMB encryption from policy metadata only.',
    domain: 'storage_backup',
    platformFamily: 'storage_backup',
    technology: 'Enterprise NAS (NetApp ONTAP / Dell PowerScale / TrueNAS / Windows SMB)',
    assessmentObjectives: [
      'Detect NFS exports permitting wildcard hosts or disabled root squashing (no_root_squash).',
      'Identify legacy NFSv2/v3 or AUTH_SYS exports lacking Kerberos krb5i/krb5p authentication.',
      'Detect SMB shares permitting Anonymous, Guest, or Everyone write access, SMBv1, missing signing, or disabled SMB encryption.',
    ],
    securityControlCategories: ['Data Access Control', 'Lateral Movement Prevention'],
    requiredEvidence: [
      {
        id: 'storage_nas_exports',
        name: 'NAS NFS Export Policy & SMB Share ACL Snapshot',
        source: 'offline_snapshot',
        required: true,
        description:
          'Sanitized offline modules.nasExports policy metadata from collectors/storage/sovaeye-storage-backup-collector.ps1 (sovaeye.storage_backup.offline_bundle v1.0.0; inspects policy metadata only, never mounts shares or reads file contents).',
      },
    ],
    executionMethods: STORAGE_BACKUP_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only Offline NAS Policy Auditor Export (metadata only)'],
    requiredAuthorizationScopes: ['Target NAS management host', 'storage_backup', 'read_only'],
    transportRequirements: ['offline_snapshot'],
    schemaId: 'sovaeye.storage_backup.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      requireSmbEncryption: {
        type: 'boolean',
        label: 'Require SMB Encryption',
        description: 'Fail SMB protocol posture when global or share-level SMB encryption is disabled.',
        default: true,
      },
    },
    knownLimitations: [
      'Inspects exported share/export policy metadata only; never mounts NFS/SMB shares or reads file contents.',
      'Offline share ACL metadata does not replace runtime NTFS/POSIX directory ACL audits or client-perspective mount tests.',
      'Remote HTTPS REST / SSH and agent execution remain strictly planned (HTTP 501).',
    ],
    references: [
      { title: 'NIST SP 800-209 Security Guidelines for Storage Infrastructure', authority: 'NIST' },
      { title: 'CISA Ransomware Guide', authority: 'CISA' },
    ],
    unavailableReason: '',
  }),
];
