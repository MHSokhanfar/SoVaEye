# SoVaEye — Enterprise Assessment Module Roadmap (60-Module Plan)

**Catalog Version:** `1.0.0`  
**Long-Term Product Target:** Minimum **50** genuinely implemented, independently testable security assessment modules  
**Planning Catalog Size:** **60** modules across 8 enterprise infrastructure domains (10-module buffer to remain ≥ 50 after future scope refinement or deduplication)

---

## 1. Strict Implementation Status & Counting Rules

A module is **never** counted as `implemented` merely because it exists in this roadmap, appears in the GUI, passes connectivity checks, or returns hardcoded findings. Every operational module must implement:
1. Read-only evidence collection over an explicitly supported, authorized transport (`https_rest`, vetted `ssh`, vetted `winrm`, or Stage 8A untrusted `offline_snapshot`).
2. Strict schema validation and missing-evidence detection (`missing` required evidence **never** evaluates as `pass`; it emits `insufficient_evidence` + `MISSING_REQUIRED_EVIDENCE`).
3. Deterministic security rule evaluation producing normalized, secret-scrubbed findings citing verified collected evidence IDs and timestamps.
4. Automated unit and integration tests covering valid evidence, insecure configurations, missing evidence, malformed inputs, and authorization failure paths.

### Current Status Summary (Catalog v1.0.0 — Stage 8J Complete)

| Metric | Count | Notes |
|---|---|---|
| **Total Catalog Modules** | **60** | Authoritative registry in `src/infrastructure/modules/catalog.ts` |
| **Implemented (Operational)** | **60** | 12 Windows + 10 Linux + 10 AD/Identity + 6 VMware + 8 Network + 5 Containers/K8s + 5 Cloud/M365 + 4 Storage & Backup (`sovaeye.storage_backup.offline_bundle` v1.0.0) via offline evidence bundles |
| **Partial** | **0** | Not counted as operational |
| **Planned** | **0** | All 60 Enterprise Assessment catalog modules are operational via offline evidence bundles (`remote` & `agent` transports remain planned `HTTP 501`) |
| **Unsupported** | **0** | Explicitly blocked |

*Tracked Separately (Preserved Operational Capabilities):*
- **Web/API Scanners (`src/scanners/`):** **13** executable passive modules (**10** `implemented_and_verified` + **3** `implemented_but_incomplete` Stage 7A baselines) + **6** planned modules (`19` total; see `docs/WEB_API_SCANNER_AUDIT.md`).
- **Stage 8A Base Adapters (`src/infrastructure/`):** **2** connectivity/ingestion primitives (`https_rest_baseline`, `offline_evidence_bundle`) + **9** planned platform adapters.

---

## 2. Domain Distribution Overview

| # | Domain ID | Domain Name | Platform Family | Catalog Target | Implemented | Planned |
|---|---|---|---|---:|---:|---:|
| 1 | `windows_security` | Windows Security | `windows` | 12 | 12 | 0 |
| 2 | `linux_security` | Linux Security | `linux` | 10 | 10 | 0 |
| 3 | `ad_identity` | Active Directory and Identity | `identity_infrastructure` | 10 | 10 | 0 |
| 4 | `vmware_virtualization` | VMware and Virtualization | `vmware` | 6 | 6 | 0 |
| 5 | `network_firewall` | Network and Firewall | `network_devices` | 8 | 8 | 0 |
| 6 | `containers_kubernetes` | Containers and Kubernetes | `containers_orchestration` | 5 | 5 | 0 |
| 7 | `cloud_m365` | Cloud and Microsoft 365 | `cloud_platforms` | 5 | 5 | 0 |
| 8 | `storage_backup` | Storage and Backup | `storage_backup` | 4 | 4 | 0 |
| | **Total** | **8 Enterprise Domains** | | **60** | **60** | **0** |

---

## 3. Complete 60-Module Specification Catalog

### Domain 1 — Windows Security (12 Modules)

All 12 Windows modules enforce `winrm` (HTTPS 5986 with TLS certificate verification, planned) and `offline_snapshot` (Stage 8A JSON parser, ≤ 512 KB). `agent` remains `planned` pending a signed mTLS collector architecture.

| # | Module ID | Name | Key Security Scope & Objectives | Required Permissions | Required Evidence & Schema (`v1.0.0`/`v1.1.0`/`v1.2.0`, JSON) | Status |
|---|---|---|---|---|---|---|
| 1 | `win_account_lockout_password_policy` | Windows Account Lockout & Local Password Policy | Password length/complexity/history, lockout thresholds, Guest/local account hygiene | Offline collector (`sovaeye-windows-collector.ps1`, Admin recommended for `secedit`) | `win_secpol_account_policy`, `win_local_accounts_metadata` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 2 | `win_smb_protocol_signing` | Windows SMBv1 Deprecation, Signing & Encryption | SMBv1 removal, mandatory client/server signing, SMB3 encryption, null-session blocks | Offline collector (`sovaeye-windows-collector.ps1` v1.1.0+, Admin recommended for SMB cmdlets) | `win_smb_server_config`, `win_smb_client_config` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 3 | `win_winrm_remoting_hardening` | WinRM & PowerShell Remoting Hardening | Local WinRM service, AllowUnencrypted, Basic/Digest vs Kerberos, CredSSP, HTTP vs HTTPS listeners, TrustedHosts, local firewall, policy drift, public HTTPS cert metadata | Offline collector (`sovaeye-windows-collector.ps1` v1.2.0, Admin recommended for local `WSMan:\localhost\*`; zero remote WinRM) | `win_winrm_service_config` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 4 | `win_defender_endpoint_posture` | Microsoft Defender & Exploit Protection Posture | Real-time/tamper protection, ASR rules, cloud protection, signature age, risky exclusions | Offline collector (`sovaeye-windows-collector.ps1`, Defender & WSC read) | `win_defender_status` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 5 | `win_audit_logging_policy` | Windows Advanced Security Audit & Event Log Policy | Advanced audit subcategories, `SCENoApplyLegacyAuditPolicy`, process command-line logging, event log sizes | Offline collector (`sovaeye-windows-collector.ps1` v1.1.0+, Admin required for `auditpol`) | `win_auditpol_subcategories` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 6 | `win_powershell_logging_constrained_mode` | PowerShell Script Block Logging & Constrained Mode | PSv2 removal, Script Block & Module Logging, transcription policy, Constrained Language | Offline collector (`sovaeye-windows-collector.ps1` v1.1.0+, read-only policy keys; zero history/transcripts) | `win_powershell_policy` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 7 | `win_lsa_credential_guard` | Windows LSA Protection, WDigest & Credential Guard | RunAsPPL, WDigest disabled, cached logons, VBS / Credential Guard, NTLM hardening | Offline collector (`sovaeye-windows-collector.ps1` v1.1.0+, read-only LSA/DeviceGuard metadata) | `win_lsa_vbs_state` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 8 | `win_rdp_network_level_auth` | Windows RDP Network Level Authentication & Encryption | Local `fDenyTSConnections`, mandatory NLA (`not_applicable` when disabled), TLS `SecurityLayer`, `MinEncryptionLevel`, local IPv4/IPv6 firewall rules, GPO vs local conflicts, `TermService` & edition support | Offline collector (`sovaeye-windows-collector.ps1` v1.2.0, local Terminal Server registry/service/firewall read; zero live RDP probes) | `win_rdp_policy` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 9 | `win_firewall_profile_posture` | Windows Defender Firewall Profile & Inbound Policy | Domain/Private/Public ActiveStore vs PersistentStore profiles, default inbound block, dropped-packet logs, broad allow rules | Offline collector (`sovaeye-windows-collector.ps1`, NetSecurity read) | `win_firewall_profiles` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 10 | `win_service_permissions_unquoted_paths` | Windows Service ACLs & Unquoted Service Paths | False-positive-resistant CWE-428 unquoted binary paths, non-admin service/binary/SCM write ACLs | Offline collector (`sovaeye-windows-collector.ps1` v1.1.0+, Admin recommended for ACL reads) | `win_services_inventory` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 11 | `win_bitlocker_volume_encryption` | Windows BitLocker Drive Encryption & TPM Posture | OS/fixed volume encryption, XTS-AES cipher, TPM 2.0 & Secure Boot (never reads recovery keys) | Offline collector (`sovaeye-windows-collector.ps1`, Admin required for BitLocker/TPM/SecureBoot) | `win_bitlocker_volumes` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |
| 12 | `win_patch_update_compliance` | Windows Security Update & Servicing Baseline | OS support/EOL lifecycle, cumulative update age, pending reboot, WU/WSUS HTTPS policy | Offline collector (`sovaeye-windows-collector.ps1`, WMI & WU registry read) | `win_os_hotfix_inventory` (`sovaeye.windows.offline_bundle`) | `implemented` (offline) |

### Domain 2 — Linux Security (10 Modules)

All 10 Linux modules enforce host-key-verified read-only `ssh` (planned) and `offline_snapshot` (≤ 512 KB). Raw `/etc/shadow` hashes and SSH private keys are strictly excluded from all schemas.

| # | Module ID | Name | Key Security Scope & Objectives | Required Permissions | Required Evidence & Schema (`v1.0.0`/`v1.1.0`, JSON) | Status |
|---|---|---|---|---|---|---|
| 13 | `linux_sshd_hardening` | Linux OpenSSH Server Hardening | `PermitRootLogin no`, key-only auth, strong KEX/Cipher/MAC, idle timeouts, `Include` & `Match` handling | Offline collector (`sovaeye-linux-collector.sh`) | `linux_sshd_effective_config` (`sovaeye.linux.offline_bundle`) | `implemented` (offline) |
| 14 | `linux_sudoers_privilege_escalation` | Linux Sudoers & Privilege Escalation Boundaries | File perms (`0440`), `NOPASSWD: ALL`, wildcards, constrained vs unconstrained risky binaries, env preservation, `use_pty`/`logfile` | Offline collector (`sovaeye-linux-collector.sh`) | `linux_sudoers_policy` (`sovaeye.linux.offline_bundle`) | `implemented` (offline) |
| 15 | `linux_kernel_sysctl_hardening` | Linux Kernel & Network Stack Sysctl Hardening | Runtime vs persistent drift, ASLR, `ptrace_scope`, `kptr_restrict`, `syncookies`, `rp_filter`, eBPF, redirects | Offline collector (`sovaeye-linux-collector.sh`) | `linux_sysctl_values` (`sovaeye.linux.offline_bundle`) | `implemented` (offline) |
| 16 | `linux_pam_password_account_aging` | Linux PAM Authentication & Password Aging Policy | Distro PAM stack & ordering, `nullok`, RHEL stack parity, `pam_pwquality`, `pam_pwhistory`, `pam_faillock`, SHA-512/yescrypt, metadata-only aging | Offline collector (never shadow hashes) | `linux_pam_login_defs` (`sovaeye.linux.offline_bundle`) | `implemented` (offline) |
| 17 | `linux_mac_selinux_apparmor` | Linux Mandatory Access Control (SELinux / AppArmor) | Distro-aware SELinux/AppArmor enforcing mode, runtime-vs-config drift, profile coverage, unconfined network daemons | Offline collector (`sovaeye-linux-collector.sh` v1.1.0) | `linux_mac_status` (`sovaeye.linux.offline_bundle`) | `implemented` (offline) |
| 18 | `linux_host_firewall_posture` | Linux Host Firewall Posture (nftables / firewalld / UFW) | Active vs installed framework, backend-aware manager detection, default-deny inbound, conflict detection, persistence, management ingress | Offline collector (`sovaeye-linux-collector.sh`) | `linux_firewall_ruleset` (`sovaeye.linux.offline_bundle`) | `implemented` (offline) |
| 19 | `linux_auditd_logging_coverage` | Linux Auditd Rules & Remote Syslog Coverage | `auditd` active/enabled, kernel audit state, critical identity/sudo/MAC/time/exec rules, `-e 2` immutability, failure actions, remote syslog | Offline collector (`sovaeye-linux-collector.sh` v1.1.0) | `linux_auditd_config` (`sovaeye.linux.offline_bundle`) | `implemented` (offline) |
| 20 | `linux_filesystem_permissions_suid` | Linux Critical File Permissions & SUID/SGID Audit | Metadata-only `stat` for `/etc/shadow`, `/etc/passwd`, SSH private keys, cron dirs, sticky bit, non-baseline SUID/SGID, `/tmp` mount flags | Offline collector (`stat` only, zero key/hash content) | `linux_file_permissions_manifest` (`sovaeye.linux.offline_bundle`) | `implemented` (offline) |
| 21 | `linux_package_security_updates` | Linux Package Integrity & Security Patch Posture | Distro EOL lifecycle, repo GPG enforcement, cached pending security advisories, stale-cache warnings, pending kernel reboot, auto-updates | Offline collector (read-only cached metadata, URL creds scrubbed) | `linux_package_posture` (`sovaeye.linux.offline_bundle`) | `implemented` (offline) |
| 22 | `linux_systemd_service_exposure` | Linux Systemd Daemons & Service Sandboxing | Legacy cleartext services, `0.0.0.0`/`[::]` wildcard listeners, `NoNewPrivileges`/`ProtectSystem`/`PrivateTmp` sandboxing | Offline collector (`sovaeye-linux-collector.sh` v1.1.0) | `linux_systemd_units` (`sovaeye.linux.offline_bundle`) | `implemented` (offline) |

### Domain 3 — Active Directory and Identity (10 Modules)

Modules 23–31 cover Active Directory Domain Services (`offline_snapshot` via `sovaeye.ad_identity.offline_bundle` v1.0.0 / v1.1.0; `winrm`/`ldaps` remote and `agent` remain strictly `planned`, metadata-only, zero ticket requests or certificate enrollment). Module 32 covers enterprise IdPs (`offline_snapshot` via `sovaeye.idp.sso_mfa` v1.0.0 or `modules.idpPolicy`; `https_rest` remote and `agent` remain strictly `planned`).

| # | Module ID | Name | Key Security Scope & Objectives | Required Permissions | Required Evidence & Schema (JSON) | Status |
|---|---|---|---|---|---|---|
| 23 | `ad_domain_password_fgpp` | AD Domain Password Policy & Fine-Grained Policies | Default Domain Policy & PSO length, lockout, reversible encryption prohibition, GPO vs AD drift | Offline collector (`sovaeye-ad-collector.ps1`, Domain User / PSO container read) | `ad_password_policies` (`sovaeye.ad_identity.offline_bundle`) | `implemented` (offline) |
| 24 | `ad_kerberos_delegation_posture` | AD Kerberos Delegation Audit (Unconstrained / Constrained / RBCD) | Non-DC Unconstrained Delegation, S4U2Self protocol transition, sensitive target SPNs, risky RBCD ACLs | Offline collector (`sovaeye-ad-collector.ps1`, read-only AD object read) | `ad_delegation_objects` (`sovaeye.ad_identity.offline_bundle`) | `implemented` (offline) |
| 25 | `ad_kerberoasting_asrep_exposure` | AD SPN / Kerberoasting & AS-REP Roastable Exposure | `DONT_REQ_PREAUTH`, user SPNs with RC4/DES (excluding `krbtgt`/gMSA), gMSA adoption (metadata only) | Offline collector (`sovaeye-ad-collector.ps1`, read-only AD directory query) | `ad_spn_kerberos_accounts` (`sovaeye.ad_identity.offline_bundle`) | `implemented` (offline) |
| 26 | `ad_privileged_group_hygiene` | AD Tier-0 Privileged Group & AdminSDHolder Hygiene | Tier-0 group bloat/nesting, Protected Users enrollment (DFL-aware), orphaned `adminCount=1` | Offline collector (`sovaeye-ad-collector.ps1`, read-only AD group membership read) | `ad_privileged_groups` (`sovaeye.ad_identity.offline_bundle`) | `implemented` (offline) |
| 27 | `ad_ldap_signing_channel_binding` | AD LDAP Signing, LDAPS & Channel Binding Enforcement | `LDAPServerIntegrity=2`, `LdapEnforceChannelBinding=2`, public LDAPS cert metadata, no anon bind, GPO drift | Offline collector on DC (`sovaeye-ad-collector.ps1`, local DC registry & public cert metadata) | `ad_dc_ldap_settings` (`sovaeye.ad_identity.offline_bundle`) | `implemented` (offline) |
| 28 | `ad_adcs_certificate_templates` | Active Directory Certificate Services (ADCS) Template Posture | Published SAN+clientAuth combos, SubCA/AnyPurpose/Agent templates, write ACLs, CA `EditFlags`, Web Enrollment HTTP/EPA | Offline collector (`sovaeye-ad-collector.ps1` v1.1.0, AD Config & CA config read) | `ad_adcs_templates` (`sovaeye.ad_identity.offline_bundle`) | `implemented` (offline) |
| 29 | `ad_gpo_permissions_sysvol` | AD GPO Delegation, SYSVOL Permissions & Hardened UNC | Tier-0 vs delegated-OU GPO write ACLs, SYSVOL ACLs, Hardened UNC paths, boolean-only `cpassword` indicator | Offline collector (`sovaeye-ad-collector.ps1` v1.1.0, GPO & SYSVOL metadata read) | `ad_gpo_acls` (`sovaeye.ad_identity.offline_bundle`) | `implemented` (offline) |
| 30 | `ad_trust_sid_filtering` | AD Domain & Forest Trust SID Filtering Audit | External SID quarantine, forest vs intra-forest boundary, cross-trust TGT delegation, Selective Auth, RC4/AES, `sIDHistory` | Offline collector (`sovaeye-ad-collector.ps1` v1.1.0, AD trust object read) | `ad_trust_objects` (`sovaeye.ad_identity.offline_bundle`) | `implemented` (offline) |
| 31 | `ad_stale_accounts_krbtgt` | AD Stale Accounts & KRBTGT Key Rotation Age | Configurable KRBTGT key age & stale thresholds, privileged `PasswordNeverExpires`, null-timestamp separation, 14-day lag notice | Offline collector (`sovaeye-ad-collector.ps1` v1.1.0, AD user/computer metadata) | `ad_account_hygiene_summary` (`sovaeye.ad_identity.offline_bundle`) | `implemented` (offline) |
| 32 | `idp_sso_mfa_conditional_access` | Enterprise IdP SSO, MFA & Conditional Access Posture | Entra ID/Okta/Keycloak MFA enforcement vs registration, CA exclusions/conflicts, FIDO2 vs SMS/Voice, legacy auth block, session TTL | Offline tenant policy export (`sovaeye.idp.sso_mfa` or AD bundle `modules.idpPolicy`) | `idp_policy_snapshot` (`sovaeye.idp.sso_mfa`) | `implemented` (offline) |

### Domain 4 — VMware and Virtualization (6 Modules — 6/6 Implemented Offline)

All 6 VMware & Virtualization modules execute via strictly read-only offline bundles (`sovaeye.vmware.offline_bundle` v1.0.0, `<= 512 KB`, collected externally via `collectors/vmware/sovaeye-vmware-collector.ps1` v1.1.0). Remote vCenter REST/SSH/PowerCLI and `agent` execution remain strictly `planned` (`HTTP 501`).

| # | Module ID | Name | Key Security Scope & Objectives | Required Permissions | Required Evidence & Schema (`v1.0.0`, JSON) | Status |
|---|---|---|---|---|---|---|
| 33 | `vmware_esxi_lockdown_shell` | VMware ESXi Lockdown Mode, SSH & ESXi Shell Exposure | Normal/Strict Lockdown Mode, SSH/ESXi Shell disabled, DCUI/shell idle timeouts, exception users, ESXi firewall, legacy services, multi-host consistency | Offline collector (`sovaeye-vmware-collector.ps1` v1.1.0, vCenter/ESXi Read-Only role) | `vmware_esxi_host_access` (`sovaeye.vmware.offline_bundle`) | `implemented` (offline) |
| 34 | `vmware_esxi_vib_secure_boot` | VMware ESXi VIB Acceptance Level, TPM & Secure Boot | ESXi lifecycle, UEFI Secure Boot configured vs verified, TPM 2.0 presence vs verified attestation, VIB acceptance level & `execInstalledOnly`, VIB inventory & signatures, image profile parity | Offline collector (`sovaeye-vmware-collector.ps1` v1.1.0, vCenter/ESXi Read-Only role) | `vmware_esxi_integrity` (`sovaeye.vmware.offline_bundle`) | `implemented` (offline) |
| 35 | `vmware_vcenter_rbac_sso` | VMware vCenter SSO, RBAC Roles & Lockout Policy | vCenter SSO lockout/complexity, identity source LDAPS/federation, built-in vs custom roles, Global/RootFolder propagation, role conflicts, stale privileged accounts, VAMI shell state | Offline collector (`sovaeye-vmware-collector.ps1` v1.1.0, vCenter Read-Only & Appliance Monitor) | `vmware_vcenter_sso_rbac` (`sovaeye.vmware.offline_bundle`) | `implemented` (offline) |
| 36 | `vmware_vswitch_network_isolation` | VMware vSwitch & vDS Security Policies & Isolation | Standard vSwitch/vDS inventory, physical switch visibility boundary, context-aware Promiscuous Mode, Forged Transmits/MAC Changes, vDS overrides, VLAN 4095/trunk/VLAN 1, VMkernel isolation, uplink redundancy | Offline collector (`sovaeye-vmware-collector.ps1` v1.1.0, vCenter/ESXi Read-Only role) | `vmware_vswitch_policies` (`sovaeye.vmware.offline_bundle`) | `implemented` (offline) |
| 37 | `vmware_tls_certificate_posture` | VMware vCenter & ESXi TLS Protocol & Certificate Posture | TLS 1.2/1.3 only, weak cipher ban, cert expiration edge cases, VMCA vs Enterprise CA trust/chain/SAN, key/sig crypto strength, ESXi cert mode & strict TLS verification | Offline collector (`sovaeye-vmware-collector.ps1` v1.1.0, vCenter/ESXi Read-Only role) | `vmware_tls_metadata` (`sovaeye.vmware.offline_bundle`) | `implemented` (offline) |
| 38 | `vmware_syslog_ntp_patch_baseline` | VMware ESXi Syslog, NTP & Hypervisor Patch Baseline | Remote Syslog & scratch storage, `vmsyslogd` & delivery verification separation, NTP/PTP config vs active time sync & drift, lifecycle/build parity, patch history & vLCM compliance | Offline collector (`sovaeye-vmware-collector.ps1` v1.1.0, vCenter/ESXi Read-Only role) | `vmware_logging_ntp_build` (`sovaeye.vmware.offline_bundle`) | `implemented` (offline) |

### Domain 5 — Network and Firewall (8 Modules — 8/8 Implemented Offline)

All 8 Network & Firewall modules execute via strictly read-only sanitized offline configuration bundles (`sovaeye.network_firewall.offline_bundle` v1.0.0, `<= 512 KB`, normalized offline via `collectors/network/sovaeye-network-offline-normalizer.ps1` v1.1.0). Remote vendor `https_rest` and host-key-verified `ssh` remain `planned` (`HTTP 501`), and **`agent` is explicitly `unsupported`** (`HTTP 501`) for closed network appliances. Shared keys, passwords, hashes, community strings, SNMPv3 passphrases, VPN PSKs, and BGP/OSPF keys are always scrubbed before persistence/evaluation.

| # | Module ID | Name | Key Security Scope & Objectives | Required Permissions | Required Evidence & Schema (`v1.0.0`, JSON) | Status |
|---|---|---|---|---|---|---|
| 39 | `net_mgmt_plane_exposure` | Network Device Management Plane Exposure & Isolation | Telnet/HTTP disabled, untrusted/WAN management isolation, management ACLs/OOB, SSHv2 only, idle timeout, login banners | Offline normalizer (`sovaeye-network-offline-normalizer.ps1` v1.1.0, zero live device access) | `net_mgmt_config` (`sovaeye.network_firewall.offline_bundle`) | `implemented` (offline) |
| 40 | `net_aaa_tacacs_radius` | Network Device AAA (TACACS+ / RADIUS) & Local Fallback | Centralized AAA auth/authz/accounting, scrypt/PBKDF2 vs Type 7/MD5/cleartext hashes, enable secret hygiene, break-glass local accounts | Offline normalizer (`sovaeye-network-offline-normalizer.ps1` v1.1.0, zero live device access) | `net_aaa_config` (`sovaeye.network_firewall.offline_bundle`) | `implemented` (offline) |
| 41 | `net_snmp_hardening` | Network Device SNMPv1/v2c Deprecation & SNMPv3 AuthPriv | SNMPv1/v2c & RW deprecation, default community indicators, SNMPv3 AuthPriv (SHA-2/AES), source ACLs, SNMPv3 AuthPriv traps | Offline normalizer (`sovaeye-network-offline-normalizer.ps1` v1.1.0, zero live device access) | `net_snmp_config` (`sovaeye.network_firewall.offline_bundle`) | `implemented` (offline) |
| 42 | `net_firewall_any_any_rules` | Firewall Overly Permissive (Any-Any) & Shadowed Rules | Any-Any allow rules, untrusted-zone admin port exposure, deny/allow logging, security profiles, shadowed rules, runtime enforcement boundary | Offline normalizer (`sovaeye-network-offline-normalizer.ps1` v1.1.0, zero live device access) | `net_firewall_policy_table` (`sovaeye.network_firewall.offline_bundle`) | `implemented` (offline) |
| 43 | `net_vpn_ipsec_tls_crypto` | VPN Gateway IPsec / SSL-VPN Cryptography Posture | IKEv1/Aggressive Mode deprecation, DES/3DES/MD5/SHA-1 ban, DH group >= 14 & PFS, SSL-VPN TLS 1.2/1.3, remote-access MFA & IPsec cert/DPD | Offline normalizer (`sovaeye-network-offline-normalizer.ps1` v1.1.0, zero live device access) | `net_vpn_crypto_profiles` (`sovaeye.network_firewall.offline_bundle`) | `implemented` (offline) |
| 44 | `net_routing_protocol_auth` | BGP & OSPF Routing Protocol Authentication & Filtering | BGP neighbor auth (TCP-AO/MD5/SHA-2), eBGP prefix-lists & max-prefix, eBGP GTSM, OSPF HMAC-SHA-256 auth, OSPF `passive-interface default` | Offline normalizer (`sovaeye-network-offline-normalizer.ps1` v1.1.0, zero live device access) | `net_routing_config` (`sovaeye.network_firewall.offline_bundle`) | `implemented` (offline) |
| 45 | `net_l2_switchport_hardening` | Layer-2 Switchport Security, BPDU Guard & Native VLAN | BPDU Guard/PortFast, DHCP Snooping & DAI + trust boundary, trunk DTP/native VLAN 1/all-VLANs, unused port shutdown/quarantine, Port-Security/802.1X/storm control | Offline normalizer (`sovaeye-network-offline-normalizer.ps1` v1.1.0, zero live device access) | `net_switchport_config` (`sovaeye.network_firewall.offline_bundle`) | `implemented` (offline) |
| 46 | `net_syslog_ntp_config_drift` | Network Device Syslog, Authenticated NTP & Config Integrity | Remote Syslog export (TLS/TCP), timestamps, authenticated redundant NTP, runtime delivery/sync boundary, running-vs-startup drift | Offline normalizer (`sovaeye-network-offline-normalizer.ps1` v1.1.0, zero live device access) | `net_telemetry_config` (`sovaeye.network_firewall.offline_bundle`) | `implemented` (offline) |

### Domain 6 — Containers and Kubernetes (5 Modules — 5/5 Implemented Offline)

All 5 Containers & Kubernetes modules execute via strictly read-only sanitized offline cluster evidence bundles (`sovaeye.containers_kubernetes.offline_bundle` v1.0.0–v1.1.0, `<= 512 KB`, collected externally via `collectors/kubernetes/sovaeye-k8s-collector.sh` v1.1.0). Remote Kubernetes `https_rest` and `agent` execution remain strictly `planned` (`HTTP 501`). Kubernetes Secret payloads, encryption keys, KMS credentials/tokens, etcd database dumps, ServiceAccount tokens, and kubeconfig keys are strictly never collected.

| # | Module ID | Name | Key Security Scope & Objectives | Required Permissions | Required Evidence & Schema (`v1.0.0`/`v1.1.0`, JSON) | Status |
|---|---|---|---|---|---|---|
| 47 | `k8s_apiserver_control_plane` | Kubernetes API Server Auth & Control Plane Posture | `--anonymous-auth=false`, RBAC mode without `AlwaysAllow`, admission plugins (`NodeRestriction`, `PodSecurity`), audit logging & retention, endpoint/TLS hardening, etcd encryption flag vs verification | Offline collector (`sovaeye-k8s-collector.sh` v1.1.0, read-only manifest/metadata) | `k8s_apiserver_flags` (`sovaeye.containers_kubernetes.offline_bundle`) | `implemented` (offline) |
| 48 | `k8s_rbac_least_privilege` | Kubernetes RBAC Least Privilege & Wildcard Audit | Non-system `cluster-admin` & anonymous bindings, `*/*` verbs/resources, cluster-wide `secrets` read, `pods/exec`/`impersonate`/`escalate`, default ServiceAccount token automount hygiene | Offline collector (`sovaeye-k8s-collector.sh` v1.1.0, read-only RBAC/SA metadata; never Secrets) | `k8s_rbac_objects` (`sovaeye.containers_kubernetes.offline_bundle`) | `implemented` (offline) |
| 49 | `k8s_pod_security_admission` | Kubernetes Pod Security Standards & Privileged Workloads | Namespace PSA `enforce` labels, privileged/privilege escalation, `hostPID`/`hostIPC`/`hostNetwork`/`hostPath`, non-root/readOnlyRootFS/capabilities/seccomp, CPU/memory limits | Offline collector (`sovaeye-k8s-collector.sh` v1.1.0, read-only namespaces/workloads; zero env secrets) | `k8s_workload_specs` (`sovaeye.containers_kubernetes.offline_bundle`) | `implemented` (offline) |
| 50 | `k8s_network_policy_segmentation` | Kubernetes NetworkPolicy & Namespace Segmentation | Namespace coverage & default-deny ingress/egress, broad allow-all rules & `0.0.0.0/0`/`::/0` CIDRs, empty selectors & `policyTypes` consistency, NodePort/LoadBalancer exposure, CNI enforcement boundary | Offline collector (`sovaeye-k8s-collector.sh` v1.1.0, read-only namespaces/networkpolicies/services) | `k8s_netpol_services` (`sovaeye.containers_kubernetes.offline_bundle`) | `implemented` (offline) |
| 51 | `k8s_etcd_secrets_encryption` | Kubernetes etcd Secrets Encryption-at-Rest & Transport Hardening | Encryption provider type (`kms_v2`/`aesgcm` vs legacy/plaintext `identity`), provider order & rewrite posture, key rotation age, config-vs-runtime effectiveness boundary, etcd client/peer mTLS flags | Offline collector (`sovaeye-k8s-collector.sh` v1.1.0, boolean manifest flags only; zero keys/Secrets/etcd DB) | `k8s_etcd_and_images` (`sovaeye.containers_kubernetes.offline_bundle`) | `implemented` (offline) |

### Domain 7 — Cloud and Microsoft 365 (5 Modules — 5/5 Implemented Offline)

All 5 Cloud & Microsoft 365 modules execute via strictly read-only sanitized offline Cloud & M365 bundles (`sovaeye.cloud_m365.offline_bundle` v1.0.0–v1.1.0, `<= 512 KB`, collected externally via `collectors/cloud/sovaeye-cloud-m365-collector.ps1` v1.1.0). Remote cloud/Graph `https_rest` and `agent` execution remain strictly `planned` (`HTTP 501`).

| # | Module ID | Name | Key Security Scope & Objectives | Required Permissions | Required Evidence & Schema (`v1.0.0`/`v1.1.0`, JSON) | Status |
|---|---|---|---|---|---|---|
| 52 | `cloud_iam_root_mfa_least_priv` | Cloud IAM Root/Admin MFA, Access Keys & Least Privilege | Root hardware MFA, zero root keys, stale/unused static keys, wildcard admin & direct-user policies, workload identity federation | Offline collector (`sovaeye-cloud-m365-collector.ps1` v1.1.0, SecurityAudit / Reader role) | `cloud_iam_credential_report` (`sovaeye.cloud_m365.offline_bundle`) | `implemented` (offline) |
| 53 | `cloud_object_storage_exposure` | Cloud Object Storage Public Access & Encryption Audit | Public read/write/list & anonymous blob access, Block Public Access, HTTPS-only/TLS 1.2+, SSE-KMS/CMEK, versioning/soft-delete/immutability | Offline collector (`sovaeye-cloud-m365-collector.ps1` v1.1.0, Storage Metadata Reader; zero payload reads) | `cloud_storage_bucket_metadata` (`sovaeye.cloud_m365.offline_bundle`) | `implemented` (offline) |
| 54 | `cloud_audit_logging_trails` | Cloud Control-Plane Audit Trails & Log Immutability | Multi-region/multi-scope CloudTrail/Activity/Audit coverage, centralized destinations & retention, integrity validation, KMS & retention lock, admin alerting, runtime ingestion boundary | Offline collector (`sovaeye-cloud-m365-collector.ps1` v1.1.0, SecurityAudit / Logging Reader; zero raw log events) | `cloud_audit_trail_config` (`sovaeye.cloud_m365.offline_bundle`) | `implemented` (offline) |
| 55 | `cloud_network_perimeter_sg` | Cloud Security Groups, Public Admin Ports & Flow Logs | `0.0.0.0/0`/`::/0` admin/DB ingress & public mgmt interfaces, broad ingress/egress & CIDRs, default SG & rule priority conflicts, VPC/NSG flow logs, runtime reachability boundary | Offline collector (`sovaeye-cloud-m365-collector.ps1` v1.1.0, SecurityAudit / Network Reader; zero packet capture) | `cloud_vpc_sg_rules` (`sovaeye.cloud_m365.offline_bundle`) | `implemented` (offline) |
| 56 | `m365_entra_exchange_posture` | Microsoft 365 & Entra ID Tenant Security Posture | Global Admin count & phishing-resistant MFA, CA/Security Defaults & legacy auth block, Exchange forwarding & SPF/DKIM/DMARC, SharePoint/OneDrive sharing & OAuth app consent, Unified Audit Log | Offline collector (`sovaeye-cloud-m365-collector.ps1` v1.1.0, Global Reader / Security Reader; zero mailbox reads) | `m365_tenant_policy_snapshot` (`sovaeye.cloud_m365.offline_bundle`) | `implemented` (offline) |

### Domain 8 — Storage and Backup (4 Modules — 4/4 Implemented Offline)

All 4 Storage & Backup modules execute via strictly read-only sanitized offline bundles (`sovaeye.storage_backup.offline_bundle` v1.0.0 and legacy `sovaeye.storage.*` contract IDs, `<= 512 KB`, collected externally via `collectors/storage/sovaeye-storage-backup-collector.ps1` v1.0.0) — never mounting shares, reading backups, or exporting encryption keys. Remote appliance/API and `agent` execution remain strictly `planned` (`HTTP 501`).

| # | Module ID | Name | Key Security Scope & Objectives | Required Permissions | Required Evidence & Schema (`v1.0.0`, JSON) | Status |
|---|---|---|---|---|---|---|
| 57 | `storage_backup_immutability` | Backup Immutability, WORM & Ransomware Air-Gap Posture | WORM / S3 Object Lock / SafeMode immutability, retention window, air-gap copies, recovery test metadata, runtime resilience boundary | Offline collector (`sovaeye-storage-backup-collector.ps1`, read-only metadata) | `storage_backup_immutability_policy` (`sovaeye.storage_backup.offline_bundle`) | `implemented` (offline) |
| 58 | `storage_admin_plane_mfa_rbac` | Storage & Backup Admin Console MFA, RBAC & Dual Approval | Console MFA, four-eyes/MAV delete approval, AD domain isolation, role separation, OOB mgmt, runtime auth boundary | Offline collector (`sovaeye-storage-backup-collector.ps1`, read-only metadata) | `storage_admin_access_config` (`sovaeye.storage_backup.offline_bundle`) | `implemented` (offline) |
| 59 | `storage_encryption_at_rest_transit` | Storage & Backup Encryption-at-Rest and In-Transit | AES-256 volume/archive/snapshot encryption, external KMIP vs onboard KMS, key rotation, TLS 1.2/1.3 replication & mgmt, zero key export | Offline collector (`sovaeye-storage-backup-collector.ps1`, read-only metadata; zero keys) | `storage_encryption_state` (`sovaeye.storage_backup.offline_bundle`) | `implemented` (offline) |
| 60 | `storage_nas_export_acl_exposure` | NAS Share Export ACLs & Anonymous Access Audit (NFS / SMB) | Wildcard NFS exports, `no_root_squash`, SMB Everyone/anon write, SMBv1/NFSv3, Kerberos/SMB encryption, zero file reads | Offline collector (`sovaeye-storage-backup-collector.ps1`, share ACL metadata only) | `storage_nas_exports` (`sovaeye.storage_backup.offline_bundle`) | `implemented` (offline) |

---

## 4. Phased Delivery Waves (60/60 Enterprise Modules Operational)

All 8 delivery waves across the authoritative 60-module Enterprise Assessment Catalog are complete:

1. **Wave 1 (Completed — Stages 8C.1 & 8C.2): Complete Offline Linux Security Domain (10/10 Implemented Offline)**
   - Built on Stage 8A hardened `offlineSnapshotTransport` (zero-network, 512 KB cap, prototype-safe JSON parser) and `sovaeye-linux-collector.sh` (`v1.1.0`, read-only, secret-free).
   - Delivered all **10 Linux Security modules** (`linux_sshd_hardening`, `linux_sudoers_privilege_escalation`, `linux_kernel_sysctl_hardening`, `linux_pam_password_account_aging`, `linux_host_firewall_posture`, `linux_mac_selinux_apparmor`, `linux_auditd_logging_coverage`, `linux_filesystem_permissions_suid`, `linux_package_security_updates`, `linux_systemd_service_exposure`) with real evidence parsers, deterministic checks, negative/missing-evidence fixtures, and live GUI execution/results inspection.
2. **Wave 2 (Completed — Stages 8D.1, 8D.2 & 8D.3): Complete Offline Windows Security Domain (12/12 Implemented Offline)**
   - Built on Stage 8A hardened `offlineSnapshotTransport` and `sovaeye-windows-collector.ps1` (`v1.2.0`, read-only, secret-free).
   - Delivered all **12 Windows Security modules** (`win_account_lockout_password_policy`, `win_smb_protocol_signing`, `win_winrm_remoting_hardening`, `win_defender_endpoint_posture`, `win_audit_logging_policy`, `win_powershell_logging_constrained_mode`, `win_lsa_credential_guard`, `win_rdp_network_level_auth`, `win_firewall_profile_posture`, `win_service_permissions_unquoted_paths`, `win_bitlocker_volume_encryption`, `win_patch_update_compliance`).
3. **Wave 3 (Completed — Stages 8E.1 & 8E.2: Complete Offline AD & Identity Domain — 10/10 Implemented Offline -> 32/60 Total)**
   - Delivered all **10 Active Directory & Identity modules** (`ad_domain_password_fgpp`, `ad_privileged_group_hygiene`, `ad_kerberos_delegation_posture`, `ad_kerberoasting_asrep_exposure`, `ad_ldap_signing_channel_binding`, `ad_adcs_certificate_templates`, `ad_gpo_permissions_sysvol`, `ad_trust_sid_filtering`, `ad_stale_accounts_krbtgt`, `idp_sso_mfa_conditional_access`) via `sovaeye-ad-collector.ps1` (`v1.1.0`), `sovaeye.ad_identity.offline_bundle` (`v1.0.0`/`v1.1.0`), and `sovaeye.idp.sso_mfa` (`v1.0.0`), while keeping all `remote` (`winrm`/`ldaps`/`https_rest`) and `agent` methods strictly `planned`.
4. **Wave 4 (Completed — Stages 8F.1 & 8F.2: Complete Offline VMware & Virtualization Domain — 6/6 Implemented Offline -> 38/60 Total)**
   - Delivered all **6 VMware & Virtualization modules** via `sovaeye.vmware.offline_bundle` (`v1.0.0`) and `collectors/vmware/sovaeye-vmware-collector.ps1` (`v1.1.0`).
5. **Wave 5 (Completed — Stages 8G.1 & 8G.2: Complete Offline Network & Firewall Domain — 8/8 Implemented Offline -> 46/60 Total)**
   - Delivered all **8 Network & Firewall modules** via `sovaeye.network_firewall.offline_bundle` (`v1.0.0`) and `collectors/network/sovaeye-network-offline-normalizer.ps1` (`v1.1.0`) (`remote` remains `planned`, `agent` remains `unsupported`).
6. **Wave 6 (Completed — Stages 8H.1 & 8H.2: Complete Offline Containers & Kubernetes Domain — 5/5 Implemented Offline -> 51/60 Total)**
   - Delivered all **5 Containers & Kubernetes modules** via `sovaeye.containers_kubernetes.offline_bundle` (`v1.0.0` / `v1.1.0`) and `collectors/kubernetes/sovaeye-k8s-collector.sh` (`v1.1.0`).
7. **Wave 7 (Completed — Stages 8I.1 & 8I.2: Complete Offline Cloud & Microsoft 365 Domain — 5/5 Implemented Offline -> 56/60 Total)**
   - Delivered all **5 Cloud & Microsoft 365 modules** via `sovaeye.cloud_m365.offline_bundle` (`v1.0.0` / `v1.1.0`) and `collectors/cloud/sovaeye-cloud-m365-collector.ps1` (`v1.1.0`).
8. **Wave 8 (Completed — Stage 8J: Complete Offline Storage & Backup Domain — 4/4 Implemented Offline -> 60/60 Total, 0 Planned)**
   - Delivered all **4 Storage & Backup modules** (`storage_backup_immutability`, `storage_admin_plane_mfa_rbac`, `storage_encryption_at_rest_transit`, `storage_nas_export_acl_exposure`) via `sovaeye.storage_backup.offline_bundle` (`v1.0.0`, backward-compatible with legacy `sovaeye.storage.*` schema IDs) and `collectors/storage/sovaeye-storage-backup-collector.ps1` (`v1.0.0`), completing **60/60** Enterprise Assessment modules while keeping all `remote` and `agent` transports strictly `planned` (`HTTP 501`).
