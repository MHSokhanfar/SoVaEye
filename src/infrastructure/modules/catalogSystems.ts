import type {
  AssessmentModuleDescriptor,
  AuthoritativeReference,
  ExecutionMethodSupport,
  RequiredEvidenceSpec,
} from './types.ts';
import { ASSESSMENT_CATALOG_VERSION } from './types.ts';
import type { ConnectionMethod, PlatformFamilyId } from '../types.ts';
import type { ScannerConfigurationSchema } from '../../types/sovaeye.ts';

interface PlannedModuleSeed {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly domain: 'windows_security' | 'linux_security' | 'ad_identity';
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

const WIN_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'WinRM over HTTPS (5986) Read-Only Typed Collectors',
    notes: 'Requires vetted WinRM-over-HTTPS transport with TLS certificate verification (planned).',
  },
  {
    method: 'offline',
    status: 'planned',
    protocolOrMechanism: 'Signed/Exported Windows JSON Baseline Snapshot (<= 512 KB)',
    notes: 'Uses Stage 8A untrusted offline snapshot parser once module rule checks are implemented.',
  },
  AGENT_PLANNED,
];

const WIN_OFFLINE_SUPPORTED_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'WinRM over HTTPS (5986) Read-Only Typed Collectors',
    notes: 'Remote WinRM transport remains planned and is not implemented in Stage 8D.',
  },
  {
    method: 'offline',
    status: 'supported',
    protocolOrMechanism:
      'Read-Only Windows Offline Evidence Bundle (sovaeye.windows.offline_bundle v1.0.0 / v1.1.0 / v1.2.0 JSON, <= 512 KB)',
    notes:
      'Supported via Stage 8A hardened offline snapshot parser and collectors/windows/sovaeye-windows-collector.ps1.',
  },
  AGENT_PLANNED,
];

const LINUX_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'Host-Key-Verified Read-Only SSH Transport',
    notes: 'Requires vetted SSH transport with enrolled SHA-256 host key verification (planned).',
  },
  {
    method: 'offline',
    status: 'planned',
    protocolOrMechanism: 'Exported Linux Configuration Bundle (JSON/YAML/Conf, <= 512 KB)',
    notes: 'Uses Stage 8A untrusted offline snapshot parser once module rule checks are implemented.',
  },
  AGENT_PLANNED,
];

const LINUX_OFFLINE_SUPPORTED_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'Host-Key-Verified Read-Only SSH Transport',
    notes: 'Remote SSH transport remains planned and is not implemented in Stage 8C.',
  },
  {
    method: 'offline',
    status: 'supported',
    protocolOrMechanism:
      'Read-Only Linux Offline Evidence Bundle (sovaeye.linux.offline_bundle v1.0.0 / v1.1.0 JSON, <= 512 KB)',
    notes:
      'Supported via Stage 8A hardened offline snapshot parser and collectors/linux/sovaeye-linux-collector.sh.',
  },
  AGENT_PLANNED,
];

const AD_WINRM_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'WinRM over HTTPS (5986) / Read-Only AD Directory Query',
    notes: 'Requires read-only domain auditor session over encrypted WinRM or LDAPS collector (planned).',
  },
  {
    method: 'offline',
    status: 'planned',
    protocolOrMechanism: 'Exported Active Directory JSON Snapshot (<= 512 KB)',
    notes: 'Evaluates exported read-only AD policy/object JSON once module checks are implemented.',
  },
  AGENT_PLANNED,
];

const AD_OFFLINE_SUPPORTED_METHODS: readonly ExecutionMethodSupport[] = [
  {
    method: 'remote',
    status: 'planned',
    protocolOrMechanism: 'WinRM over HTTPS (5986) / Read-Only LDAPS Directory Query',
    notes: 'Remote WinRM/LDAPS transport remains planned and is not implemented in Stage 8E.',
  },
  {
    method: 'offline',
    status: 'supported',
    protocolOrMechanism:
      'Read-Only Active Directory Offline Evidence Bundle (sovaeye.ad_identity.offline_bundle v1.0.0 / v1.1.0 JSON, <= 512 KB)',
    notes:
      'Supported via Stage 8A hardened offline snapshot parser and collectors/ad/sovaeye-ad-collector.ps1.',
  },
  AGENT_PLANNED,
];


function buildPlanned(seed: PlannedModuleSeed): AssessmentModuleDescriptor {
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

/**
 * 1. Windows Security (12 modules)
 */
export const WINDOWS_SECURITY_MODULES: readonly AssessmentModuleDescriptor[] = [
  buildPlanned({
    id: 'win_account_lockout_password_policy',
    name: 'Windows Account Lockout & Local Password Policy',
    description:
      'Assesses local password complexity, minimum length, history, lockout threshold, duration, and Administrator/Guest account hygiene.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows Server 2019/2022/2025 & Windows 10/11 Enterprise',
    assessmentObjectives: [
      'Verify minimum password length, complexity, and history enforcement.',
      'Confirm brute-force lockout thresholds and reset windows meet enterprise baseline.',
      'Detect enabled Guest accounts or insecure local account defaults.',
    ],
    securityControlCategories: ['Identity & Access Management', 'Authentication Hardening'],
    requiredEvidence: [
      {
        id: 'win_secpol_account_policy',
        name: 'Local Security Policy Account Export',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Structured read-only export of local password and lockout policy attributes.',
      },
      {
        id: 'win_local_accounts_metadata',
        name: 'Local Built-In Account Status Metadata',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Enabled/disabled status and password-never-expires flags for local accounts.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 (Administrator recommended for full secedit /export policy)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      minimumPasswordLength: {
        type: 'number',
        label: 'Minimum Password Length',
        description: 'Minimum acceptable password length baseline.',
        default: 14,
        min: 8,
        max: 32,
      },
      maxLockoutThreshold: {
        type: 'number',
        label: 'Max Account Lockout Threshold',
        description: 'Maximum invalid logon attempts before account lockout.',
        default: 5,
        min: 1,
        max: 20,
      },
    },
    knownLimitations: [
      'Stage 8D.1 supports offline Windows evidence bundles only; remote WinRM and agent execution remain planned.',
      'Domain-joined systems may inherit Active Directory GPO password/lockout policies that override local security policy.',
      'Never collects SAM hashes, NTLM hashes, LSASS memory, or plaintext passwords.',
    ],
    references: [
      { title: 'Microsoft Security Baselines for Windows', authority: 'Microsoft Learn' },
      { title: 'CIS Microsoft Windows Server Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'win_smb_protocol_signing',
    name: 'Windows SMBv1 Deprecation, Signing & Encryption',
    description:
      'Evaluates SMBv1 feature removal, mandatory SMB client/server signing, SMB encryption enforcement, and anonymous null-session restrictions.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows SMB Server & Client Stack',
    assessmentObjectives: [
      'Confirm SMBv1 server and client components are disabled or removed.',
      'Verify SMB signing is required on both client and server roles.',
      'Check SMB encryption requirements and anonymous share enumeration restrictions.',
    ],
    securityControlCategories: ['Network Protocol Hardening', 'Lateral Movement Prevention'],
    requiredEvidence: [
      {
        id: 'win_smb_server_config',
        name: 'SMB Server Configuration Snapshot',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only SMB server settings (EnableSMB1Protocol, RequireSecuritySignature, EncryptData).',
      },
      {
        id: 'win_smb_client_config',
        name: 'SMB Client Configuration Snapshot',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only SMB client signing and guest logon settings.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 (SmbShare cmdlets & LanmanServer/LanmanWorkstation registry read access)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      requireSmbEncryption: {
        type: 'boolean',
        label: 'Require SMB Encryption',
        description: 'Flag hosts that do not require SMB 3.x encryption on file shares.',
        default: false,
      },
    },
    knownLimitations: [
      'Stage 8D.2 supports offline Windows evidence bundles only; remote WinRM and agent execution remain planned.',
      'Evaluates local host SMB configuration only; does not send TCP/445 probes or infer wire-level SMB negotiation.',
    ],
    references: [
      { title: 'SMB Security Enhancements', authority: 'Microsoft Learn' },
      { title: 'CIS Microsoft Windows Server Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'win_winrm_remoting_hardening',
    name: 'WinRM & PowerShell Remoting Hardening',
    description:
      'Audits WinRM listener protocols (HTTP vs HTTPS), Basic/unencrypted authentication prohibition, TrustedHosts wildcard abuse, and Kerberos enforcement.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows Remote Management (WinRM)',
    assessmentObjectives: [
      'Detect plaintext HTTP WinRM listeners and AllowUnencrypted=true settings.',
      'Ensure Basic authentication is disabled and Kerberos/Certificate auth is enforced.',
      'Flag wildcard (*) entries in WinRM Client TrustedHosts.',
    ],
    securityControlCategories: ['Management Plane Security', 'Transport Encryption'],
    requiredEvidence: [
      {
        id: 'win_winrm_service_config',
        name: 'WinRM Service & Listener Configuration',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only WinRM listener list, service auth flags, and client TrustedHosts setting.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 v1.2.0 (WS-Man config/listener, Group Policy registry, public certificate metadata, and NetSecurity firewall read access)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8D.3 supports offline Windows evidence bundles only; remote WinRM transport, remote PowerShell execution, and agent execution remain strictly planned.',
      'Assesses local WinRM configuration only; does not establish network connections, test live TLS negotiation, prove external network reachability, or verify certificate private-key availability.',
      'Never collects certificate private keys, passwords, credentials, or authentication tokens.',
    ],
    references: [
      { title: 'Installation and Configuration for Windows Remote Management', authority: 'Microsoft Learn' },
      { title: 'CIS Microsoft Windows Server Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM transport remains planned).',
  }),
  buildPlanned({
    id: 'win_defender_endpoint_posture',
    name: 'Microsoft Defender & Exploit Protection Posture',
    description:
      'Assesses Microsoft Defender real-time protection, tamper protection, Attack Surface Reduction (ASR) rules, cloud-delivered protection, and signature freshness.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Microsoft Defender Antivirus / Endpoint',
    assessmentObjectives: [
      'Confirm real-time monitoring, behavior monitoring, and tamper protection are enabled.',
      'Verify Attack Surface Reduction (ASR) rules are configured in audit or block mode.',
      'Detect stale antimalware signatures exceeding policy threshold.',
    ],
    securityControlCategories: ['Endpoint Protection', 'Malware Defense'],
    requiredEvidence: [
      {
        id: 'win_defender_status',
        name: 'Defender Service & Preference Status',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only Defender operational status, tamper state, signature timestamp, and ASR rule map.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 (Defender cmdlets & WSC metadata)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxSignatureAgeDays: {
        type: 'number',
        label: 'Max Signature Age (Days)',
        description: 'Flag antimalware definitions older than this threshold.',
        default: 7,
        min: 1,
        max: 30,
      },
    },
    knownLimitations: [
      'Stage 8D.1 supports offline Windows evidence bundles only; remote WinRM and agent execution remain planned.',
      'Third-party EDR/AV products may intentionally place Microsoft Defender into passive mode; SecurityCenter2 is only available on Workstation editions.',
    ],
    references: [
      { title: 'Attack Surface Reduction Rules Reference', authority: 'Microsoft Learn' },
      { title: 'Microsoft Defender Antivirus Security Baseline', authority: 'Microsoft Learn' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'win_audit_logging_policy',
    name: 'Windows Advanced Security Audit & Event Log Policy',
    description:
      'Verifies Advanced Audit Policy subcategories (Logon, Process Creation with command-line auditing, Privilege Use, Account Management) and event log retention sizing.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows Event Log & Advanced Audit Policy',
    assessmentObjectives: [
      'Confirm critical audit subcategories are enabled for Success and Failure.',
      'Verify Security, System, and Application log maximum sizes meet minimum retention baselines.',
      'Check Process Creation command-line inclusion policy.',
    ],
    securityControlCategories: ['Logging & Monitoring', 'Detection Engineering'],
    requiredEvidence: [
      {
        id: 'win_auditpol_subcategories',
        name: 'Advanced Audit Policy Subcategory Snapshot',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Structured audit subcategory settings and event log channel max sizes.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 (Administrator required for auditpol /get /category:* subcategory export)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8D.2 supports offline Windows evidence bundles only; remote WinRM and agent execution remain planned.',
      'Does not verify downstream SIEM ingestion or centralized log retention; evaluates local host audit configuration only.',
      'Never exports Windows Event Log entries or PII — channel sizing and policy metadata only.',
    ],
    references: [
      { title: 'Advanced Security Audit Policy Settings', authority: 'Microsoft Learn' },
      { title: 'NIST SP 800-92 Guide to Computer Security Log Management', authority: 'NIST' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'win_powershell_logging_constrained_mode',
    name: 'PowerShell Script Block Logging & Constrained Mode',
    description:
      'Assesses PowerShell v2 engine removal, Script Block Logging, Module Logging, Transcription settings, and Constrained Language Mode posture.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows PowerShell / PowerShell 7',
    assessmentObjectives: [
      'Detect legacy PowerShell v2 engine presence that bypasses modern logging.',
      'Verify Script Block Logging and Module Logging policy enforcement.',
      'Assess execution policy and language mode configuration.',
    ],
    securityControlCategories: ['Execution Control', 'Logging & Monitoring'],
    requiredEvidence: [
      {
        id: 'win_powershell_policy',
        name: 'PowerShell Security & Logging Configuration',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only registry/feature export of PowerShell v2 feature state and logging policies.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 (Registry policy read access; Administrator recommended for optional feature and DeviceGuard UMCI state)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8D.2 supports offline Windows evidence bundles only; remote WinRM and agent execution remain planned.',
      'Read-only policy inspection only; never executes test scripts, changes configuration, or collects command history, script contents, or transcripts.',
      'Never claims global Constrained Language Mode enforcement solely from a single local process observation.',
    ],
    references: [
      { title: 'About PowerShell Logging', authority: 'Microsoft Learn' },
      { title: 'CIS Microsoft Windows Server Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'win_lsa_credential_guard',
    name: 'Windows LSA Protection, WDigest & Credential Guard',
    description:
      'Evaluates RunAsPPL (LSA Protection), WDigest UseLogonCredential prohibition, Cached Logons Count, and Virtualization-Based Security / Credential Guard state.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows Local Security Authority (LSA) & VBS',
    assessmentObjectives: [
      'Confirm WDigest plaintext credential caching is disabled.',
      'Verify LSA RunAsPPL protection and Credential Guard status.',
      'Evaluate NTLM restriction and LM hash storage prohibition.',
    ],
    securityControlCategories: ['Credential Protection', 'Privilege Escalation Defense'],
    requiredEvidence: [
      {
        id: 'win_lsa_vbs_state',
        name: 'LSA & Credential Guard Configuration Snapshot',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only LSA registry settings and Device Guard / VBS operational status.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 (Registry LSA/DeviceGuard/WDigest & CIM Win32_DeviceGuard read access)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8D.2 supports offline Windows evidence bundles only; remote WinRM and agent execution remain planned.',
      'Hardware virtualization, UEFI Secure Boot, and OS edition determine whether Credential Guard can run on virtual guests.',
      'Never accesses LSASS memory, process handles, SAM/SECURITY hives, DPAPI blobs, LSA secrets, or authentication tokens.',
    ],
    references: [
      { title: 'Configuring Additional LSA Protection', authority: 'Microsoft Learn' },
      { title: 'Windows Defender Credential Guard Overview', authority: 'Microsoft Learn' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'win_rdp_network_level_auth',
    name: 'Windows RDP Network Level Authentication & Encryption',
    description:
      'Audits Remote Desktop Services exposure, mandatory Network Level Authentication (NLA), TLS security layer enforcement, encryption level, and session timeouts.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows Remote Desktop Services (RDP)',
    assessmentObjectives: [
      'Verify NLA (UserAuthentication=1) is enforced wherever RDP is enabled.',
      'Confirm TLS SecurityLayer and High/FIPS encryption level are required.',
      'Detect unconstrained clipboard/drive redirection or missing idle timeouts.',
    ],
    securityControlCategories: ['Remote Access Security', 'Transport Encryption'],
    requiredEvidence: [
      {
        id: 'win_rdp_policy',
        name: 'RDP Terminal Services Policy Snapshot',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only Terminal Server registry and policy parameters.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 v1.2.0 (Terminal Server/RDP-Tcp/Group Policy registry, TermService status, and NetSecurity firewall read access)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8D.3 supports offline Windows evidence bundles only; remote WinRM and agent execution remain strictly planned.',
      'Evaluates local host RDP configuration only; does not initiate RDP connections, test live NLA/CredSSP negotiation, or prove external network reachability / perimeter firewall filtering.',
      'Windows Home and Nano Server editions do not support incoming Remote Desktop Host and are reported as not applicable.',
    ],
    references: [
      { title: 'Configure Network Level Authentication for Remote Desktop Services', authority: 'Microsoft Learn' },
      { title: 'CIS Microsoft Windows Server Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'win_firewall_profile_posture',
    name: 'Windows Defender Firewall Profile & Inbound Policy',
    description:
      'Evaluates Domain, Private, and Public firewall profile enablement, default inbound block policy, logging settings, and broad Any-Any allow rules.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows Defender Firewall with Advanced Security',
    assessmentObjectives: [
      'Confirm Domain, Private, and Public firewall profiles are enabled with DefaultInboundAction=Block.',
      'Verify dropped-packet firewall logging is active.',
      'Flag overly broad inbound allow rules permitting Any remote address to administrative ports.',
    ],
    securityControlCategories: ['Host Network Security', 'Attack Surface Reduction'],
    requiredEvidence: [
      {
        id: 'win_firewall_profiles',
        name: 'Windows Firewall Profiles & Inbound Rules',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only export of firewall profile states and enabled inbound allow rules.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 (NetSecurity ActiveStore & PersistentStore read access)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8D.1 supports offline Windows evidence bundles only; remote WinRM and agent execution remain planned.',
      'Local firewall rules alone do not confirm external network exposure; perimeter firewalls and cloud NSGs are outside host-local scope.',
      'Third-party host firewall agents are not inspected by native NetSecurity queries.',
    ],
    references: [
      { title: 'Windows Defender Firewall with Advanced Security Administration', authority: 'Microsoft Learn' },
      { title: 'CIS Microsoft Windows Server Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'win_service_permissions_unquoted_paths',
    name: 'Windows Service ACLs & Unquoted Service Paths',
    description:
      'Inspects Windows service configurations for unquoted paths containing spaces, non-privileged write permissions on service binaries/registry keys, and risky LocalSystem services.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows Service Control Manager (SCM)',
    assessmentObjectives: [
      'Detect unquoted service binary paths with spaces outside System32.',
      'Identify non-administrator write/modify ACLs on service executable paths or service definitions.',
      'Highlight custom services running under LocalSystem without isolation.',
    ],
    securityControlCategories: ['Privilege Escalation Defense', 'Host Hardening'],
    requiredEvidence: [
      {
        id: 'win_services_inventory',
        name: 'Windows Service Definitions & Binary ACL Metadata',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only list of services, binary paths, start accounts, and normalized file/SCM ACLs.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 (Win32_Service, filesystem Get-Acl, and optional elevated sc.exe sdshow read access)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8D.2 supports offline Windows evidence bundles only; remote WinRM and agent execution remain planned.',
      'Read-only ACL inspection only; never creates files, modifies service definitions, changes ACLs, or attempts binary planting/exploitation.',
      'Distinguishes exploitable unquoted paths (verified writable candidate directory) from merely unquoted paths (low-severity hygiene).',
    ],
    references: [
      { title: 'Service Security and Access Rights', authority: 'Microsoft Learn' },
      { title: 'CWE-428: Unquoted Search Path or Element', authority: 'MITRE CWE' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'win_bitlocker_volume_encryption',
    name: 'Windows BitLocker Drive Encryption & TPM Posture',
    description:
      'Verifies OS and fixed data volume BitLocker encryption state, XTS-AES cipher strength, TPM protector presence, and recovery key backup indicators.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows BitLocker & TPM 2.0',
    assessmentObjectives: [
      'Confirm OS and fixed data volumes are fully encrypted.',
      'Verify XTS-AES-128 or XTS-AES-256 encryption method is configured.',
      'Check TPM protector readiness and absence of suspended protection.',
    ],
    securityControlCategories: ['Data Protection', 'Encryption at Rest'],
    requiredEvidence: [
      {
        id: 'win_bitlocker_volumes',
        name: 'BitLocker Volume & TPM Status Snapshot',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only volume encryption status, cipher method, protection status, and TPM state.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 (Administrator required for Get-BitLockerVolume, Get-Tpm, Confirm-SecureBootUEFI)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8D.1 supports offline Windows evidence bundles only; remote WinRM and agent execution remain planned.',
      'Never collects, exports, or stores BitLocker recovery passwords or key material — protector type metadata only.',
      'Virtual machines without vTPM or Legacy BIOS guests report TPM/Secure Boot status accurately without falsely passing.',
    ],
    references: [
      { title: 'BitLocker Drive Encryption Overview', authority: 'Microsoft Learn' },
      { title: 'CIS Microsoft Windows Enterprise Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'win_patch_update_compliance',
    name: 'Windows Security Update & Servicing Baseline',
    description:
      'Assesses OS build lifecycle support status, last installed cumulative security update age, Windows Update service configuration, and pending reboot staleness.',
    domain: 'windows_security',
    platformFamily: 'windows',
    technology: 'Windows Servicing & Update Stack',
    assessmentObjectives: [
      'Detect end-of-support Windows Server or workstation builds.',
      'Measure elapsed days since the most recent installed security hotfix/cumulative update.',
      'Verify Windows Update automatic servicing policy is not disabled without WSUS/SCCM management.',
    ],
    securityControlCategories: ['Vulnerability & Patch Management', 'Lifecycle Hygiene'],
    requiredEvidence: [
      {
        id: 'win_os_hotfix_inventory',
        name: 'OS Build & Installed Hotfix Metadata',
        source: 'winrm / offline_snapshot',
        required: true,
        description: 'Read-only OS build number, installed KB IDs with install dates, and WU policy settings.',
      },
    ],
    executionMethods: WIN_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/windows/sovaeye-windows-collector.ps1 (WMI Win32_QuickFixEngineering & WindowsUpdate policy registry read access)',
    ],
    requiredAuthorizationScopes: ['Target hostname', 'windows', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxPatchAgeDays: {
        type: 'number',
        label: 'Max Security Patch Age (Days)',
        description: 'Flag hosts without a security update installed within this window.',
        default: 35,
        min: 7,
        max: 180,
      },
    },
    knownLimitations: [
      'Stage 8D.1 supports offline Windows evidence bundles only; remote WinRM and agent execution remain planned.',
      'Local WMI hotfix history (Win32_QuickFixEngineering) alone does not prove a host is fully patched against all CVEs; SoVaEye never fabricates CVE coverage.',
      'Offline snapshots reflect patch state at export timestamp only.',
    ],
    references: [
      { title: 'Windows Server Release Information', authority: 'Microsoft Learn' },
      { title: 'NIST SP 800-40 Guide to Enterprise Patch Management Planning', authority: 'NIST' },
    ],
    unavailableReason: 'Implemented for offline Windows evidence bundles (remote WinRM remains planned).',
  }),
];

/**
 * 2. Linux Security (10 modules)
 */
export const LINUX_SECURITY_MODULES: readonly AssessmentModuleDescriptor[] = [
  buildPlanned({
    id: 'linux_sshd_hardening',
    name: 'Linux OpenSSH Server Hardening',
    description:
      'Evaluates sshd_config directives including PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, MaxAuthTries, X11Forwarding, and modern KEX/Cipher/MAC algorithms.',
    domain: 'linux_security',
    platformFamily: 'linux',
    technology: 'OpenSSH Server (sshd)',
    assessmentObjectives: [
      'Verify PermitRootLogin is set to no and PermitEmptyPasswords is disabled.',
      'Confirm key-based authentication is preferred and weak legacy ciphers/MACs/KEX are excluded.',
      'Check idle session timeouts (ClientAliveInterval / ClientAliveCountMax) and AllowUsers/AllowGroups.',
    ],
    securityControlCategories: ['Remote Access Security', 'Cryptography Hardening'],
    requiredEvidence: [
      {
        id: 'linux_sshd_effective_config',
        name: 'Effective sshd Configuration Snapshot',
        source: 'ssh / offline_snapshot',
        required: true,
        description: 'Read-only normalized sshd_config and drop-in configuration parameters.',
      },
    ],
    executionMethods: LINUX_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline evidence bundle collected via sovaeye-linux-collector.sh (root recommended for sshd -T)'],
    requiredAuthorizationScopes: ['Target hostname', 'linux', 'read_only'],
    transportRequirements: ['offline_snapshot', 'ssh'],
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      requireKeyOnlyAuth: {
        type: 'boolean',
        label: 'Require Key-Only SSH Authentication',
        description: 'Flag PasswordAuthentication yes as High severity.',
        default: true,
      },
    },
    knownLimitations: [
      'Stage 8C.1 supports offline evidence bundles only; remote SSH transport remains planned.',
      'Supported Linux distributions: Ubuntu 20.04/22.04/24.04 LTS, Debian 11/12, RHEL/Rocky/AlmaLinux 8/9, SLES 15.',
      'Conditional Match blocks require sshd -T -C evaluation for per-user/per-address accuracy.',
    ],
    references: [
      { title: 'OpenSSH sshd_config(5) Manual', authority: 'OpenBSD / OpenSSH' },
      { title: 'CIS Distribution Independent Linux Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline evidence bundles (remote SSH remains planned).',
  }),
  buildPlanned({
    id: 'linux_sudoers_privilege_escalation',
    name: 'Linux Sudoers & Privilege Escalation Boundaries',
    description:
      'Audits /etc/sudoers and /etc/sudoers.d policies for ownership/permissions, NOPASSWD rules, wildcard commands, risky shell-escape binaries, environment preservation, and hardening Defaults.',
    domain: 'linux_security',
    platformFamily: 'linux',
    technology: 'Linux sudo & Privileged Groups',
    assessmentObjectives: [
      'Verify strict root:root ownership and 0440/0400 mode on /etc/sudoers and drop-ins.',
      'Detect NOPASSWD ALL rules, wildcards, risky shell-escape binaries, and dangerous env preservation.',
      'Verify visudo -c syntax, Defaults use_pty, logfile, env_reset, and secure_path.',
    ],
    securityControlCategories: ['Privilege Management', 'Least Privilege'],
    requiredEvidence: [
      {
        id: 'linux_sudoers_policy',
        name: 'Normalized Sudoers Rules & Privileged Group Export',
        source: 'offline_snapshot (ssh planned)',
        required: true,
        description: 'Read-only /etc/sudoers, /etc/sudoers.d/* metadata and contents, visudo -c result, and privileged group counts.',
      },
    ],
    executionMethods: LINUX_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline audit collector privilege for /etc/sudoers and /etc/sudoers.d'],
    requiredAuthorizationScopes: ['Target hostname', 'linux', 'read_only'],
    transportRequirements: ['offline_snapshot', 'ssh'],
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8C.1 supports offline evidence bundles only; remote SSH transport remains planned.',
      'Unprivileged collector execution cannot read mode-0440 /etc/sudoers and will emit collection_error rather than PASS.',
      'Complex or ambiguous sudoers grammar is flagged for manual review (insufficient_evidence) rather than silently skipped.',
    ],
    references: [
      { title: 'Sudoers Manual', authority: 'Sudo Project' },
      { title: 'CIS Distribution Independent Linux Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline evidence bundles (remote SSH remains planned).',
  }),
  buildPlanned({
    id: 'linux_kernel_sysctl_hardening',
    name: 'Linux Kernel & Network Stack Sysctl Hardening',
    description:
      'Evaluates effective runtime /proc/sys parameters against persistent /etc/sysctl.d configuration including ASLR, ptrace_scope, kptr_restrict, dmesg_restrict, rp_filter, syncookies, ICMP redirects, eBPF, and IP forwarding.',
    domain: 'linux_security',
    platformFamily: 'linux',
    technology: 'Linux Kernel sysctl',
    assessmentObjectives: [
      'Verify memory and kernel exposure mitigations (ASLR, kptr_restrict, dmesg_restrict, suid_dumpable, unprivileged_bpf_disabled, ptrace_scope).',
      'Confirm network stack protections (tcp_syncookies, rp_filter, source routing, and ICMP redirects).',
      'Detect runtime-versus-persistent sysctl drift and honor router/container/IPv6-disabled applicability.',
    ],
    securityControlCategories: ['Kernel Hardening', 'Host Network Security'],
    requiredEvidence: [
      {
        id: 'linux_sysctl_values',
        name: 'Runtime & Persistent Kernel Sysctl Snapshot',
        source: 'offline_snapshot (ssh planned)',
        required: true,
        description: 'Read-only /proc/sys runtime kernel parameters and persistent /etc/sysctl.conf & sysctl.d/*.conf files.',
      },
    ],
    executionMethods: LINUX_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline collector access to /proc/sys and /etc/sysctl.d'],
    requiredAuthorizationScopes: ['Target hostname', 'linux', 'read_only'],
    transportRequirements: ['offline_snapshot', 'ssh'],
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      isRouterOrContainerNode: {
        type: 'boolean',
        label: 'Host Acts as Router / Container Node',
        description: 'Exempt ip_forward=1 when host intentionally routes container or gateway traffic.',
        default: false,
      },
    },
    knownLimitations: [
      'Stage 8C.1 supports offline evidence bundles only; remote SSH transport remains planned.',
      'Container nodes intentionally enable ip_forward; set isRouterOrContainerNode=true when applicable.',
      'Kernel parameters absent from /proc/sys (e.g., uncompiled Yama LSM) are marked not_assessed rather than PASS.',
    ],
    references: [
      { title: 'Linux Kernel Sysctl Documentation', authority: 'kernel.org' },
      { title: 'CIS Distribution Independent Linux Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline evidence bundles (remote SSH remains planned).',
  }),
  buildPlanned({
    id: 'linux_pam_password_account_aging',
    name: 'Linux PAM Authentication & Password Aging Policy',
    description:
      'Evaluates distribution-specific PAM stacks (pam_pwquality, pam_pwhistory, pam_faillock, pam_unix hashing), /etc/login.defs, /etc/default/useradd, and metadata-only account aging counts without ever collecting password hashes.',
    domain: 'linux_security',
    platformFamily: 'linux',
    technology: 'Linux PAM & shadow-utils',
    assessmentObjectives: [
      'Verify strong password hashing algorithms (SHA-512/yescrypt), pam_pwquality, pam_pwhistory, and pam_faillock lockout.',
      'Separate /etc/login.defs new-user defaults from actual existing-account aging metadata.',
      'Verify UID 0 uniqueness and zero empty-password accounts without ever collecting /etc/shadow password hashes.',
    ],
    securityControlCategories: ['Authentication Hardening', 'Identity & Access Management'],
    requiredEvidence: [
      {
        id: 'linux_pam_login_defs',
        name: 'PAM Policy, login.defs & Account Aging Metadata',
        source: 'offline_snapshot (ssh planned)',
        required: true,
        description: 'Read-only distro PAM stack files, login.defs, useradd defaults, pwquality/faillock configs, and metadata-only aging counts (never shadow hashes).',
      },
    ],
    executionMethods: LINUX_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline audit collector (never collects /etc/shadow password hashes)'],
    requiredAuthorizationScopes: ['Target hostname', 'linux', 'read_only'],
    transportRequirements: ['offline_snapshot', 'ssh'],
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8C.1 supports offline evidence bundles only; remote SSH transport remains planned.',
      'Strictly prohibited from collecting raw /etc/shadow password hashes; any accidentally included hashes are redacted on ingestion.',
      'Unsupported Linux distributions mark PAM stack layout checks as not_assessed.',
    ],
    references: [
      { title: 'Linux-PAM System Administrators Guide', authority: 'Linux-PAM Project' },
      { title: 'CIS Distribution Independent Linux Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline evidence bundles (remote SSH remains planned).',
  }),
  buildPlanned({
    id: 'linux_mac_selinux_apparmor',
    name: 'Linux Mandatory Access Control (SELinux / AppArmor)',
    description:
      'Assesses whether SELinux or AppArmor is installed and running in Enforcing mode rather than Disabled or Permissive, and detects unconfined network-facing daemons.',
    domain: 'linux_security',
    platformFamily: 'linux',
    technology: 'SELinux & AppArmor',
    assessmentObjectives: [
      'Verify SELinux enforcing mode or AppArmor enforced profile coverage.',
      'Detect disabled or permissive MAC configurations on production Linux hosts.',
      'Highlight unconfined listening services.',
    ],
    securityControlCategories: ['Mandatory Access Control', 'Process Confinement'],
    requiredEvidence: [
      {
        id: 'linux_mac_status',
        name: 'SELinux / AppArmor Mode & Profile Status',
        source: 'offline_snapshot (ssh planned)',
        required: true,
        description:
          'Read-only SELinux getenforce/sestatus/config or AppArmor aa-status/service/kernel enablement and unconfined daemon summary.',
      },
    ],
    executionMethods: LINUX_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline audit collector (root recommended for aa-status profile enumeration)'],
    requiredAuthorizationScopes: ['Target hostname', 'linux', 'read_only'],
    transportRequirements: ['offline_snapshot', 'ssh'],
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8C.2 supports offline evidence bundles only (schema v1.1.0+); remote SSH transport remains planned.',
      'Distributions differ in default MAC framework (RHEL-family uses SELinux; Ubuntu/Debian/SLES use AppArmor); unsupported distributions emit not_assessed.',
      'Unprivileged collector execution cannot enumerate AppArmor profiles via aa-status and emits collection_error rather than PASS.',
    ],
    references: [
      { title: 'Red Hat Enterprise Linux Using SELinux', authority: 'Red Hat Documentation' },
      { title: 'Ubuntu Security AppArmor Documentation', authority: 'Canonical' },
    ],
    unavailableReason: 'Implemented for offline evidence bundles (remote SSH remains planned).',
  }),
  buildPlanned({
    id: 'linux_host_firewall_posture',
    name: 'Linux Host Firewall Posture (nftables / firewalld / UFW)',
    description:
      'Audits host firewall activation, default-deny inbound policy, loopback rules, and unrestricted public ingress rules across nftables, iptables, firewalld, or UFW.',
    domain: 'linux_security',
    platformFamily: 'linux',
    technology: 'nftables / iptables / firewalld / UFW',
    assessmentObjectives: [
      'Confirm an active host firewall service with a default-deny inbound policy.',
      'Detect conflicting firewall daemons running simultaneously.',
      'Flag unrestricted 0.0.0.0/0 allow rules on management ports.',
    ],
    securityControlCategories: ['Host Network Security', 'Attack Surface Reduction'],
    requiredEvidence: [
      {
        id: 'linux_firewall_ruleset',
        name: 'Normalized Host Firewall Status & Ruleset',
        source: 'ssh / offline_snapshot',
        required: true,
        description: 'Read-only firewall framework status, default policies, and normalized inbound rules.',
      },
    ],
    executionMethods: LINUX_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline firewall ruleset export capability (CAP_NET_ADMIN / root recommended)'],
    requiredAuthorizationScopes: ['Target hostname', 'linux', 'read_only'],
    transportRequirements: ['offline_snapshot', 'ssh'],
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8C.1 supports offline evidence bundles only; remote SSH transport remains planned.',
      'Evaluates local host firewall ruleset policy only; does not assert external network reachability.',
      'Reading nftables/iptables runtime rulesets requires read-only CAP_NET_ADMIN / root collection privileges; unprivileged bundles report collection_error rather than PASS.',
    ],
    references: [
      { title: 'nftables Wiki & Reference', authority: 'Netfilter Project' },
      { title: 'CIS Distribution Independent Linux Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline evidence bundles (remote SSH remains planned).',
  }),
  buildPlanned({
    id: 'linux_auditd_logging_coverage',
    name: 'Linux Auditd Rules & Remote Syslog Coverage',
    description:
      'Evaluates auditd daemon enablement, critical audit rule coverage (identity files, sudoers, kernel module loads, privileged exec), log disk-full behavior, and remote syslog forwarding.',
    domain: 'linux_security',
    platformFamily: 'linux',
    technology: 'Linux auditd & rsyslog / systemd-journald',
    assessmentObjectives: [
      'Confirm auditd is enabled and critical security rules are loaded.',
      'Verify audit rule immutability flag (-e 2) and log retention settings.',
      'Check remote syslog/journald forwarding configuration.',
    ],
    securityControlCategories: ['Logging & Monitoring', 'Detection Engineering'],
    requiredEvidence: [
      {
        id: 'linux_auditd_config',
        name: 'Auditd Rules, Daemon Config & Syslog Forwarding Snapshot',
        source: 'offline_snapshot (ssh planned)',
        required: true,
        description:
          'Read-only auditd service status, auditctl -s/-l runtime output, /etc/audit/auditd.conf, /etc/audit/rules.d/*.rules, and sanitized rsyslog/journal-upload forwarding config.',
      },
    ],
    executionMethods: LINUX_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline audit collector (root / CAP_AUDIT_CONTROL recommended for auditctl -s/-l)'],
    requiredAuthorizationScopes: ['Target hostname', 'linux', 'read_only'],
    transportRequirements: ['offline_snapshot', 'ssh'],
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8C.2 supports offline evidence bundles only (schema v1.1.0+); remote SSH transport remains planned.',
      'Evaluates local host auditd and remote log shipper configuration only; does not validate downstream SIEM ingestion or network reachability.',
      'Unprivileged collector execution cannot run auditctl -l/-s and reports collection_error / insufficient_evidence rather than PASS.',
    ],
    references: [
      { title: 'Linux Audit Documentation', authority: 'Red Hat / Linux Audit Project' },
      { title: 'NIST SP 800-92 Guide to Computer Security Log Management', authority: 'NIST' },
    ],
    unavailableReason: 'Implemented for offline evidence bundles (remote SSH remains planned).',
  }),
  buildPlanned({
    id: 'linux_filesystem_permissions_suid',
    name: 'Linux Critical File Permissions & SUID/SGID Audit',
    description:
      'Verifies ownership and mode bits on critical system files (/etc/passwd, /etc/shadow, /etc/group, cron directories, SSH host keys), sticky-bit enforcement, and unexpected SUID/SGID binaries.',
    domain: 'linux_security',
    platformFamily: 'linux',
    technology: 'Linux POSIX Filesystem Permissions',
    assessmentObjectives: [
      'Confirm strict ownership and permissions on /etc/shadow, /etc/passwd, and SSH private host keys.',
      'Detect world-writable directories lacking sticky bit.',
      'Flag non-baseline SUID/SGID binaries on local filesystems.',
    ],
    securityControlCategories: ['Host Hardening', 'Privilege Escalation Defense'],
    requiredEvidence: [
      {
        id: 'linux_file_permissions_manifest',
        name: 'Critical File Mode & SUID/SGID Metadata Export',
        source: 'offline_snapshot (ssh planned)',
        required: true,
        description:
          'Metadata-only stat records for /etc/passwd, /etc/shadow, /etc/group, cron dirs, SSH host keys, plus bounded world-writable directory and SUID/SGID path inventories.',
      },
    ],
    executionMethods: LINUX_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline audit collector (metadata stat only, never reads private key contents or /etc/shadow hashes)'],
    requiredAuthorizationScopes: ['Target hostname', 'linux', 'read_only'],
    transportRequirements: ['offline_snapshot', 'ssh'],
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8C.2 supports offline evidence bundles only (schema v1.1.0+); remote SSH transport remains planned.',
      'Inspects metadata (stat) only; strictly never reads SSH private key material or /etc/shadow contents.',
      'SUID/SGID and world-writable scans are bounded by time and entry limits; truncated scans emit warning rather than PASS.',
    ],
    references: [
      { title: 'CIS Distribution Independent Linux Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline evidence bundles (remote SSH remains planned).',
  }),
  buildPlanned({
    id: 'linux_package_security_updates',
    name: 'Linux Package Integrity & Security Patch Posture',
    description:
      'Evaluates OS release support lifecycle, GPG signature enforcement on package repositories (apt/dnf/yum/zypper), pending security updates, and unattended security upgrade settings.',
    domain: 'linux_security',
    platformFamily: 'linux',
    technology: 'APT / DNF / YUM / Zypper Package Managers',
    assessmentObjectives: [
      'Verify repository GPG verification (gpgcheck=1 / signed-by) is enforced.',
      'Identify pending security advisories and stale kernel versions requiring reboot.',
      'Detect end-of-life Linux distribution releases.',
    ],
    securityControlCategories: ['Vulnerability & Patch Management', 'Supply Chain Integrity'],
    requiredEvidence: [
      {
        id: 'linux_package_posture',
        name: 'OS Release, Repo GPG & Pending Security Update Metadata',
        source: 'offline_snapshot (ssh planned)',
        required: true,
        description:
          'Read-only /etc/os-release, sanitized repository GPG settings, cache-only pending security update counts, unattended upgrade config, and running vs installed kernel state.',
      },
    ],
    executionMethods: LINUX_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline audit collector (never installs packages or mutates package caches)'],
    requiredAuthorizationScopes: ['Target hostname', 'linux', 'read_only'],
    transportRequirements: ['offline_snapshot', 'ssh'],
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8C.2 supports offline evidence bundles only (schema v1.1.0+); remote SSH transport remains planned.',
      'Cache-only pending update checks reflect local package metadata freshness; air-gapped hosts without synced cache emit collection_error / insufficient_evidence rather than PASS.',
      'OS EOL checks track standard vendor security support windows and do not detect paid extended maintenance subscriptions (ESM/ELS) offline.',
    ],
    references: [
      { title: 'NIST SP 800-40 Guide to Enterprise Patch Management Planning', authority: 'NIST' },
      { title: 'CIS Distribution Independent Linux Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline evidence bundles (remote SSH remains planned).',
  }),
  buildPlanned({
    id: 'linux_systemd_service_exposure',
    name: 'Linux Systemd Daemons & Service Sandboxing',
    description:
      'Audits enabled network-facing systemd units, unnecessary legacy services (telnet, rsh, ftp, avahi), socket listeners bound to wildcard interfaces, and systemd sandboxing directives.',
    domain: 'linux_security',
    platformFamily: 'linux',
    technology: 'systemd Service Manager',
    assessmentObjectives: [
      'Detect legacy cleartext or unnecessary network daemons enabled at boot.',
      'Identify services listening on 0.0.0.0/:: without explicit baseline approval.',
      'Check systemd unit hardening directives (ProtectSystem, NoNewPrivileges, PrivateTmp) on custom services.',
    ],
    securityControlCategories: ['Attack Surface Reduction', 'Service Hardening'],
    requiredEvidence: [
      {
        id: 'linux_systemd_units',
        name: 'Systemd Enabled Units & Socket Listener Metadata',
        source: 'offline_snapshot (ssh planned)',
        required: true,
        description:
          'Read-only enabled/running systemd units, legacy daemon checks, ss listening socket inventory, and custom /etc/systemd/system/*.service sandboxing properties.',
      },
    ],
    executionMethods: LINUX_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: ['Read-only offline audit collector (root recommended for process names in ss -tulnp)'],
    requiredAuthorizationScopes: ['Target hostname', 'linux', 'read_only'],
    transportRequirements: ['offline_snapshot', 'ssh'],
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8C.2 supports offline evidence bundles only (schema v1.1.0+); remote SSH transport remains planned.',
      'Non-systemd Linux distributions (Alpine/OpenRC, SysVinit) mark systemd unit and sandboxing checks as not_applicable.',
      'Local socket binding inspection does not assert external network reachability; evaluate alongside host and perimeter firewalls.',
    ],
    references: [
      { title: 'systemd.exec(5) Sandboxing Documentation', authority: 'systemd / freedesktop.org' },
      { title: 'CIS Distribution Independent Linux Benchmark', authority: 'Center for Internet Security' },
    ],
    unavailableReason: 'Implemented for offline evidence bundles (remote SSH remains planned).',
  }),
];

/**
 * 3. Active Directory and Identity (10 modules)
 */
export const AD_IDENTITY_MODULES: readonly AssessmentModuleDescriptor[] = [
  buildPlanned({
    id: 'ad_domain_password_fgpp',
    name: 'AD Domain Password Policy & Fine-Grained Policies',
    description:
      'Assesses Default Domain Password Policy and Fine-Grained Password Policies (PSOs) for minimum length, complexity, reversible encryption prohibition, and lockout settings.',
    domain: 'ad_identity',
    platformFamily: 'identity_infrastructure',
    technology: 'Microsoft Active Directory Domain Services (AD DS)',
    assessmentObjectives: [
      'Confirm reversible encryption is disabled across domain and all PSOs.',
      'Verify minimum password length and lockout thresholds meet organizational policy.',
      'Ensure privileged groups are covered by stricter Fine-Grained Password Policies.',
    ],
    securityControlCategories: ['Identity & Access Management', 'Authentication Hardening'],
    requiredEvidence: [
      {
        id: 'ad_password_policies',
        name: 'Default Domain & Fine-Grained Password Policy Export',
        source: 'offline_snapshot (winrm/ldaps planned)',
        required: true,
        description: 'Read-only domain password policy attributes, msDS-PasswordSettings objects, and Default Domain Policy GPO metadata.',
      },
    ],
    executionMethods: AD_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/ad/sovaeye-ad-collector.ps1 (Domain User / AD Security Auditor with read access to CN=Password Settings Container for PSOs; GroupPolicy RSAT optional for GPO cross-check)',
    ],
    requiredAuthorizationScopes: ['Target domain controller', 'identity_infrastructure', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.ad_identity.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8E.1 supports offline Active Directory evidence bundles only; remote WinRM/LDAPS and agent execution remain planned.',
      'Does not test credentials, read password hashes, or perform password spraying; strictly evaluates read-only directory policy metadata.',
      'Single-domain/DC snapshots do not assert password policy compliance across other domains in the forest, and Default Domain Policy does not apply to accounts overridden by PSOs.',
    ],
    references: [
      { title: 'Fine-Grained Password Policies in AD DS', authority: 'Microsoft Learn' },
      { title: 'NIST SP 800-63B Digital Identity Guidelines', authority: 'NIST' },
    ],
    unavailableReason: 'Implemented for offline Active Directory evidence bundles (remote WinRM/LDAPS remains planned).',
  }),
  buildPlanned({
    id: 'ad_kerberos_delegation_posture',
    name: 'AD Kerberos Delegation Audit (Unconstrained / Constrained / RBCD)',
    description:
      'Detects non-DC accounts trusted for Unconstrained Delegation, Constrained Delegation with protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION), and risky RBCD attributes.',
    domain: 'ad_identity',
    platformFamily: 'identity_infrastructure',
    technology: 'Active Directory Kerberos',
    assessmentObjectives: [
      'Identify any non-Domain Controller computer or user configured for Unconstrained Delegation.',
      'Flag accounts configured with protocol transition (S4U2Self) to Tier-0 services.',
      'Surface unexpected msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD) assignments.',
    ],
    securityControlCategories: ['Kerberos Security', 'Lateral Movement Prevention'],
    requiredEvidence: [
      {
        id: 'ad_delegation_objects',
        name: 'AD Kerberos Delegation Attribute Snapshot',
        source: 'offline_snapshot (winrm/ldaps planned)',
        required: true,
        description: 'Read-only export of userAccountControl delegation flags, msDS-AllowedToDelegateTo, RBCD descriptors, and Tier-0 AccountNotDelegated posture.',
      },
    ],
    executionMethods: AD_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/ad/sovaeye-ad-collector.ps1 (Read-only AD directory object read access)',
    ],
    requiredAuthorizationScopes: ['Target domain controller', 'identity_infrastructure', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.ad_identity.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8E.1 supports offline Active Directory evidence bundles only; remote WinRM/LDAPS and agent execution remain planned.',
      'Read-only directory attribute evaluation only; never requests, relays, or abuses Kerberos tickets.',
      'Evaluates a single queried domain only; cross-domain/forest delegation posture requires collecting evidence from each domain.',
    ],
    references: [
      { title: 'Kerberos Constrained Delegation Overview', authority: 'Microsoft Learn' },
      { title: 'MITRE ATT&CK T1558 / Active Directory Delegation Guidance', authority: 'Microsoft / MITRE' },
    ],
    unavailableReason: 'Implemented for offline Active Directory evidence bundles (remote WinRM/LDAPS remains planned).',
  }),
  buildPlanned({
    id: 'ad_kerberoasting_asrep_exposure',
    name: 'AD SPN / Kerberoasting & AS-REP Roastable Exposure',
    description:
      'Identifies user accounts with Service Principal Names (SPNs), accounts with DONT_REQ_PREAUTH enabled, weak Kerberos encryption types (RC4/DES), and non-gMSA service accounts.',
    domain: 'ad_identity',
    platformFamily: 'identity_infrastructure',
    technology: 'Active Directory Kerberos Authentication',
    assessmentObjectives: [
      'Detect user accounts with DONT_REQ_PREAUTH (AS-REP roastable).',
      'Identify privileged or aged human/service user accounts with SPNs using RC4/DES encryption.',
      'Verify migration to Group Managed Service Accounts (gMSA) with AES encryption.',
    ],
    securityControlCategories: ['Kerberos Security', 'Credential Protection'],
    requiredEvidence: [
      {
        id: 'ad_spn_kerberos_accounts',
        name: 'AD SPN & Kerberos Encryption Metadata',
        source: 'offline_snapshot (winrm/ldaps planned)',
        required: true,
        description: 'Read-only directory attributes (servicePrincipalName, userAccountControl, msDS-SupportedEncryptionTypes, pwdLastSet, gMSA counts, and Kerberos Policy).',
      },
    ],
    executionMethods: AD_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/ad/sovaeye-ad-collector.ps1 (Read-only AD directory query privilege; GroupPolicy RSAT optional for Kerberos ticket lifetimes)',
    ],
    requiredAuthorizationScopes: ['Target domain controller', 'identity_infrastructure', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.ad_identity.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8E.1 supports offline Active Directory evidence bundles only; remote WinRM/LDAPS and agent execution remain planned.',
      'Strictly metadata-only; never requests TGS/AS-REP tickets, extracts Kerberos hashes, or performs offline cracking.',
      'Excludes krbtgt and Group Managed Service Accounts (gMSA) from user-SPN Kerberoasting exposure to prevent false positives.',
    ],
    references: [
      { title: 'Group Managed Service Accounts Overview', authority: 'Microsoft Learn' },
      { title: 'Decrypting the Selection of Supported Kerberos Encryption Types', authority: 'Microsoft Learn' },
    ],
    unavailableReason: 'Implemented for offline Active Directory evidence bundles (remote WinRM/LDAPS remains planned).',
  }),
  buildPlanned({
    id: 'ad_privileged_group_hygiene',
    name: 'AD Tier-0 Privileged Group & AdminSDHolder Hygiene',
    description:
      'Audits membership counts, nested groups, Protected Users adoption, and AdminSDHolder/adminCount anomalies across Domain Admins, Enterprise Admins, Schema Admins, and Backup Operators.',
    domain: 'ad_identity',
    platformFamily: 'identity_infrastructure',
    technology: 'Active Directory Tier-0 Access Control',
    assessmentObjectives: [
      'Highlight excessive or nested membership in Tier-0 privileged groups.',
      'Check Protected Users group enrollment for privileged accounts.',
      'Detect orphaned adminCount=1 accounts no longer in privileged groups.',
    ],
    securityControlCategories: ['Privileged Access Management', 'Least Privilege'],
    requiredEvidence: [
      {
        id: 'ad_privileged_groups',
        name: 'Tier-0 Group Membership & AdminCount Metadata',
        source: 'offline_snapshot (winrm/ldaps planned)',
        required: true,
        description: 'Read-only recursive membership snapshot of Tier-0 groups, Protected Users group, and orphaned adminCount=1 principals.',
      },
    ],
    executionMethods: AD_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/ad/sovaeye-ad-collector.ps1 (Read-only AD group membership and user metadata access)',
    ],
    requiredAuthorizationScopes: ['Target domain controller', 'identity_infrastructure', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.ad_identity.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8E.1 supports offline Active Directory evidence bundles only; remote WinRM/LDAPS and agent execution remain planned.',
      'Nested group membership is surfaced for authorization and ACL review rather than automatically claimed exploitable.',
      'Custom delegated Tier-0 groups outside built-in AD groups are not automatically enumerated in Stage 8E.1.',
    ],
    references: [
      { title: 'Securing Privileged Access Reference Model', authority: 'Microsoft Learn' },
      { title: 'Protected Users Security Group', authority: 'Microsoft Learn' },
    ],
    unavailableReason: 'Implemented for offline Active Directory evidence bundles (remote WinRM/LDAPS remains planned).',
  }),
  buildPlanned({
    id: 'ad_ldap_signing_channel_binding',
    name: 'AD LDAP Signing, LDAPS & Channel Binding Enforcement',
    description:
      'Verifies Domain Controller LDAPServerIntegrity=2 (signing required), LdapEnforceChannelBinding=2, valid LDAPS certificates, and absence of anonymous LDAP binds.',
    domain: 'ad_identity',
    platformFamily: 'identity_infrastructure',
    technology: 'Active Directory LDAP / LDAPS',
    assessmentObjectives: [
      'Confirm LDAP signing is mandatory on Domain Controllers.',
      'Verify LDAP channel binding tokens are required to mitigate NTLM relay.',
      'Check LDAPS certificate validity and anonymous bind restrictions.',
    ],
    securityControlCategories: ['Directory Transport Security', 'Relay Attack Mitigation'],
    requiredEvidence: [
      {
        id: 'ad_dc_ldap_settings',
        name: 'Domain Controller LDAP Signing & Channel Binding Snapshot',
        source: 'offline_snapshot (winrm/ldaps planned)',
        required: true,
        description: 'Read-only DC-local NTDS parameters (LDAPServerIntegrity, LdapEnforceChannelBinding), dsHeuristics, public LDAPS cert metadata, and Default Domain Controllers Policy GPO cross-check.',
      },
    ],
    executionMethods: AD_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected directly on each Domain Controller via collectors/ad/sovaeye-ad-collector.ps1 (HKLM NTDS\\Parameters, Cert:\\LocalMachine\\My public metadata, and Configuration partition read access)',
    ],
    requiredAuthorizationScopes: ['Target domain controller', 'identity_infrastructure', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.ad_identity.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8E.1 supports offline Active Directory evidence bundles only; remote WinRM/LDAPS and agent execution remain planned.',
      'DC-local NTDS registry and LDAPS certificate findings apply only to the single queried Domain Controller and never prove multi-DC or forest-wide compliance.',
      'Public LDAPS certificate metadata checks never extract private keys and do not prove live TCP 636 TLS handshakes or execute NTLM relay tests.',
    ],
    references: [
      { title: '2020 LDAP Channel Binding and LDAP Signing Requirements for Windows', authority: 'Microsoft Support / Learn' },
    ],
    unavailableReason: 'Implemented for offline Active Directory evidence bundles (remote WinRM/LDAPS remains planned).',
  }),
  buildPlanned({
    id: 'ad_adcs_certificate_templates',
    name: 'Active Directory Certificate Services (ADCS) Template Posture',
    description:
      'Audits published ADCS certificate templates and CA settings for risky enrollment flags (client authentication + enrollee-supplied SAN without manager approval), weak enrollment ACLs, and HTTP web enrollment.',
    domain: 'ad_identity',
    platformFamily: 'identity_infrastructure',
    technology: 'Active Directory Certificate Services (ADCS)',
    assessmentObjectives: [
      'Detect published templates combining client auth EKU, enrollee-supplied subject, and broad enroll ACLs.',
      'Verify CA EditFlags (EDITF_ATTRIBUTESUBJECTALTNAME2) is disabled.',
      'Check Certificate Authority Web Enrollment HTTPS and EPA requirements.',
    ],
    securityControlCategories: ['PKI Security', 'Privilege Escalation Defense'],
    requiredEvidence: [
      {
        id: 'ad_adcs_templates',
        name: 'ADCS Certificate Templates & CA Configuration Export',
        source: 'offline_snapshot (winrm planned)',
        required: true,
        description: 'Read-only export of pKICertificateTemplate objects, enrollment/write ACLs, and Enterprise CA policy metadata.',
      },
    ],
    executionMethods: AD_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/ad/sovaeye-ad-collector.ps1 v1.1.0+ (Read-only AD Configuration Partition access; CA host registry/IIS access optional)',
    ],
    requiredAuthorizationScopes: ['Target domain / CA', 'identity_infrastructure', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.ad_identity.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8E.2 supports offline Active Directory evidence bundles only (schema v1.1.0); remote WinRM and agent execution remain planned.',
      'Strictly passive template and ACL inspection; never requests or enrolls certificates.',
      'Evaluates verified template/ACL combinations only; does not assert full ESC1-ESC8 coverage where CA host IIS/NDES/CEP/CES or DC StrongCertificateBindingEnforcement registry settings are uncollected.',
    ],
    references: [
      { title: 'KB5014754 Certificate-Based Authentication Changes on Windows Domain Controllers', authority: 'Microsoft Learn' },
    ],
    unavailableReason: 'Implemented for offline Active Directory evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'ad_gpo_permissions_sysvol',
    name: 'AD GPO Delegation, SYSVOL Permissions & Hardened UNC',
    description:
      'Evaluates Group Policy Object write/edit delegation, SYSVOL share ACL integrity, Hardened UNC Paths (RequireMutualAuthentication/RequireIntegrity), and legacy GPP cpassword artifacts.',
    domain: 'ad_identity',
    platformFamily: 'identity_infrastructure',
    technology: 'Active Directory Group Policy & SYSVOL',
    assessmentObjectives: [
      'Detect non-Tier-0 principals with write/edit permissions on high-impact GPOs.',
      'Verify Hardened UNC Path policies for \\\\*\\SYSVOL and \\\\*\\NETLOGON.',
      'Confirm absence of deprecated Group Policy Preferences encrypted password attributes.',
    ],
    securityControlCategories: ['Configuration Integrity', 'Privilege Escalation Defense'],
    requiredEvidence: [
      {
        id: 'ad_gpo_acls',
        name: 'GPO Links, Delegation ACLs & Hardened UNC Metadata',
        source: 'offline_snapshot (winrm planned)',
        required: true,
        description: 'Read-only GPO permissions, domain/OU link topology, SYSVOL policy folder ACLs, Hardened UNC policy values, and boolean-only GPP cpassword indicator.',
      },
    ],
    executionMethods: AD_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/ad/sovaeye-ad-collector.ps1 v1.1.0+ (Read-only GPO, AD, and SYSVOL folder metadata access)',
    ],
    requiredAuthorizationScopes: ['Target domain controller', 'identity_infrastructure', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.ad_identity.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8E.2 supports offline Active Directory evidence bundles only (schema v1.1.0); remote WinRM and agent execution remain planned.',
      'Distinguishes ordinary delegated OU administration from privilege-impacting Domain Root / DC OU / Tier-0 GPO write paths.',
      'Never dumps full SYSVOL contents or outputs encrypted/decrypted credential strings if legacy GPP cpassword indicators are detected; flags boolean/GPO name metadata only.',
    ],
    references: [
      { title: 'MS15-011 / Hardened UNC Paths Guidance', authority: 'Microsoft Learn' },
    ],
    unavailableReason: 'Implemented for offline Active Directory evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'ad_trust_sid_filtering',
    name: 'AD Domain & Forest Trust SID Filtering Audit',
    description:
      'Audits external, forest, and bidirectional Active Directory trusts for disabled SID filtering (quarantine), TGT delegation across trusts, and selective authentication posture.',
    domain: 'ad_identity',
    platformFamily: 'identity_infrastructure',
    technology: 'Active Directory Trusts',
    assessmentObjectives: [
      'Identify external or forest trusts where SID filtering is weakened or disabled.',
      'Detect cross-trust TGT delegation enablement.',
      'Review bidirectional trusts lacking Selective Authentication.',
    ],
    securityControlCategories: ['Trust Boundaries', 'Identity Architecture'],
    requiredEvidence: [
      {
        id: 'ad_trust_objects',
        name: 'AD TrustedDomain Object Attributes',
        source: 'offline_snapshot (winrm planned)',
        required: true,
        description: 'Read-only export of trustDirection, trustType, intra-forest flags, trustAttributes bitmasks, and sIDHistory count.',
      },
    ],
    executionMethods: AD_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/ad/sovaeye-ad-collector.ps1 v1.1.0+ (Read-only AD trust object read access)',
    ],
    requiredAuthorizationScopes: ['Target domain controller', 'identity_infrastructure', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.ad_identity.offline_bundle',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8E.2 supports offline Active Directory evidence bundles only (schema v1.1.0); remote WinRM and agent execution remain planned.',
      'Evaluates trust metadata from the queried domain perspective only and distinguishes configuration flags from proven cross-forest exploit paths.',
      'Incomplete trustAttributes bitmasks emit insufficient_evidence rather than inferring trust security.',
    ],
    references: [
      { title: 'Active Directory Forest Trust Security Considerations', authority: 'Microsoft Learn' },
    ],
    unavailableReason: 'Implemented for offline Active Directory evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'ad_stale_accounts_krbtgt',
    name: 'AD Stale Accounts & KRBTGT Key Rotation Age',
    description:
      'Evaluates KRBTGT password rotation age, inactive enabled user/computer accounts exceeding policy thresholds, and enabled accounts with PasswordNeverExpires.',
    domain: 'ad_identity',
    platformFamily: 'identity_infrastructure',
    technology: 'Active Directory Lifecycle Management',
    assessmentObjectives: [
      'Verify KRBTGT password age is within organizational rotation policy (e.g., <= 180 days).',
      'Identify enabled user and computer accounts stale beyond inactivity threshold.',
      'Flag privileged accounts configured with PasswordNeverExpires.',
    ],
    securityControlCategories: ['Identity Lifecycle Hygiene', 'Kerberos Security'],
    requiredEvidence: [
      {
        id: 'ad_account_hygiene_summary',
        name: 'KRBTGT & Account Timestamp Hygiene Snapshot',
        source: 'offline_snapshot (winrm planned)',
        required: true,
        description: 'Read-only timestamps (pwdLastSet, lastLogonTimestamp) and bounded account lifecycle hygiene summaries.',
      },
    ],
    executionMethods: AD_OFFLINE_SUPPORTED_METHODS,
    requiredPermissions: [
      'Read-only offline evidence bundle collected via collectors/ad/sovaeye-ad-collector.ps1 v1.1.0+ (Read-only AD user/computer/service account metadata access)',
    ],
    requiredAuthorizationScopes: ['Target domain controller', 'identity_infrastructure', 'read_only'],
    transportRequirements: ['offline_snapshot', 'winrm'],
    schemaId: 'sovaeye.ad_identity.offline_bundle',
    schemaFormat: 'json',
    configurationSchema: {
      maxKrbtgtAgeDays: {
        type: 'number',
        label: 'Max KRBTGT Password Age (Days)',
        description: 'Flag KRBTGT keys older than this many days.',
        default: 180,
        min: 30,
        max: 730,
      },
      staleAccountDays: {
        type: 'number',
        label: 'Stale Account Inactivity Window (Days)',
        description: 'Flag enabled accounts inactive beyond this window.',
        default: 90,
        min: 14,
        max: 365,
      },
    },
    knownLimitations: [
      'Stage 8E.2 supports offline Active Directory evidence bundles only (schema v1.1.0); remote WinRM and agent execution remain planned.',
      'lastLogonTimestamp has up to a 14-day replication lag by AD design, and single-DC exports do not merge non-replicated lastLogon across all DCs.',
      'Strictly read-only metadata evaluation; never collects passwords, hashes, or Kerberos tickets, never attempts KRBTGT rotation, and never equates null lastLogonTimestamp with confirmed inactivity.',
    ],
    references: [
      { title: 'Best Practices for Securing Active Directory', authority: 'Microsoft Learn' },
    ],
    unavailableReason: 'Implemented for offline Active Directory evidence bundles (remote WinRM remains planned).',
  }),
  buildPlanned({
    id: 'idp_sso_mfa_conditional_access',
    name: 'Enterprise IdP SSO, MFA & Conditional Access Posture',
    description:
      'Assesses enterprise identity providers (Microsoft Entra ID, Okta, Keycloak) from explicit read-only configuration exports for MFA enforcement vs registration, phishing-resistant FIDO2/WebAuthn policy, legacy protocol blocking, and session lifetime limits.',
    domain: 'ad_identity',
    platformFamily: 'identity_infrastructure',
    technology: 'Microsoft Entra ID / Okta / Keycloak',
    assessmentObjectives: [
      'Verify MFA enforcement across all administrative and standard user cohorts (distinguishing registration from enforcement).',
      'Confirm legacy authentication protocols and weak MFA factors are blocked without broad exclusions or disabled/report-only gaps.',
      'Evaluate token/session lifetimes, break-glass exclusions, and admin consent policies.',
    ],
    securityControlCategories: ['Identity & Access Management', 'Strong Authentication'],
    requiredEvidence: [
      {
        id: 'idp_policy_snapshot',
        name: 'IdP Authentication & Conditional Access Policy JSON',
        source: 'offline_snapshot (https_rest planned)',
        required: true,
        description: 'Explicit read-only offline JSON export (sovaeye.idp.sso_mfa v1.0.0 or AD bundle modules.idpPolicy) with provider, MFA registration, Conditional Access/Sign-On policies, and auth methods.',
      },
    ],
    executionMethods: [
      {
        method: 'remote',
        status: 'planned',
        protocolOrMechanism: 'IP-Pinned HTTPS REST API (Official IdP Read-Only APIs)',
        notes: 'Live remote IdP HTTPS REST collection remains strictly planned (returns HTTP 501 NOT_IMPLEMENTED).',
      },
      {
        method: 'offline',
        status: 'supported',
        protocolOrMechanism: 'Read-Only Exported IdP Policy JSON Snapshot (sovaeye.idp.sso_mfa v1.0.0, <= 512 KB)',
        notes: 'Supported for explicitly modeled providers (microsoft_entra_id, okta, keycloak) via Stage 8A untrusted offline snapshot validation.',
      },
      AGENT_PLANNED,
    ],
    requiredPermissions: ['IdP Security Reader / Read-Only Policy Export Scope (offline JSON)'],
    requiredAuthorizationScopes: ['Target IdP tenant domain', 'identity_infrastructure', 'read_only'],
    transportRequirements: ['offline_snapshot', 'https_rest'],
    schemaId: 'sovaeye.idp.sso_mfa',
    schemaFormat: 'json',
    knownLimitations: [
      'Stage 8E.2 supports explicit read-only offline IdP configuration exports only; live Entra ID/Okta/Keycloak HTTPS REST collection and OAuth2 token exchange remain planned.',
      'Explicitly supports microsoft_entra_id, okta, and keycloak schemas; unsupported or missing providers return insufficient_evidence rather than PASS.',
      'Never retains access tokens, refresh tokens, JWTs, or OAuth client secrets from imported exports.',
    ],
    references: [
      { title: 'NIST SP 800-63B Digital Identity Guidelines', authority: 'NIST' },
      { title: 'Microsoft Entra Conditional Access Documentation', authority: 'Microsoft Learn' },
    ],
    unavailableReason: 'Implemented for offline IdP configuration exports (remote HTTPS REST API collection remains planned).',
  }),
];
