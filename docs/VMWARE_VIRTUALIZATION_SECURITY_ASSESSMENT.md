# SoVaEye — VMware & Virtualization Security Assessment (Stage 8F.2)

**Schema:** `sovaeye.vmware.offline_bundle` (`v1.0.0`, JSON, max `512 KB`, fully backward-compatible across Stage 8F.1 and Stage 8F.2)  
**Collector:** `collectors/vmware/sovaeye-vmware-collector.ps1` (`v1.1.0`, read-only PowerCLI, outputs `schemaVersion: "1.0.0"`)  
**Domain Status:** **6 / 6** operational (`offline` only); **0 / 6** remaining `planned`

---

## 1. Scope & Execution Model

Stages 8F.1 and 8F.2 complete all **6** VMware & Virtualization security assessment modules from SoVaEye's authoritative 60-module enterprise catalog using the established read-only offline evidence bundle architecture.

### Implemented Modules (6 / 6 — Offline Only)

| Module ID | Name | Primary Focus | Offline | Remote (vCenter REST/SSH) | Agent |
|---|---|---|---|---|---|
| `vmware_esxi_lockdown_shell` | VMware ESXi Lockdown Mode, SSH & ESXi Shell Exposure | ESXi lockdown mode, SSH (`TSM-SSH`) / ESXi Shell (`TSM`), idle timeouts, exception users, ESXi firewall, legacy services, multi-host consistency | **Supported** | Planned (`HTTP 501`) | Planned (`HTTP 501`) |
| `vmware_esxi_vib_secure_boot` | VMware ESXi VIB Acceptance Level, TPM & Secure Boot | ESXi lifecycle, UEFI Secure Boot configured vs runtime verification, TPM 2.0 presence strictly separated from verified runtime attestation, VIB acceptance level & `execInstalledOnly`, VIB inventory & signature verification metadata, image profile parity | **Supported** | Planned (`HTTP 501`) | Planned (`HTTP 501`) |
| `vmware_vcenter_rbac_sso` | VMware vCenter SSO, RBAC Roles & Lockout Policy | vCenter lifecycle, VAMI SSH/Bash shell, SSO password & lockout policy, identity source encryption/federation, built-in vs custom roles, Global/RootFolder propagation, role conflicts, stale privileged assignments | **Supported** | Planned (`HTTP 501`) | Planned (`HTTP 501`) |
| `vmware_vswitch_network_isolation` | VMware vSwitch & vDS Security Policies & Isolation | Standard vSwitch vs vDS inventory, explicit physical switch visibility boundary, context-aware Promiscuous Mode, Forged Transmits & MAC Changes, vDS security override flag, VLAN 4095 / broad trunk / VLAN 1 / untagged VLAN 0, VMkernel vs workload VLAN separation, uplink redundancy | **Supported** | Planned (`HTTP 501`) | Planned (`HTTP 501`) |
| `vmware_tls_certificate_posture` | VMware vCenter & ESXi TLS Protocol & Certificate Posture | TLS 1.0/1.1 deprecation, weak ciphers, certificate expiration edge cases, VMCA vs Enterprise CA trust/chain/SAN match, RSA/ECDSA/SHA-2 crypto strength, ESXi certificate mode (`thumbprint` vs `vmca`/`custom`), strict TLS verification | **Supported** | Planned (`HTTP 501`) | Planned (`HTTP 501`) |
| `vmware_syslog_ntp_patch_baseline` | VMware ESXi Syslog, NTP & Hypervisor Patch Baseline | Remote Syslog config & persistent scratch, `vmsyslogd` & delivery verification separated from target config, NTP/PTP config & daemon state, active time sync & drift separated from server config, vSphere lifecycle & build parity, patch history & vLCM compliance | **Supported** | Planned (`HTTP 501`) | Planned (`HTTP 501`) |

### Security & Scope Boundaries

1. **Zero Remote Execution:** SoVaEye's backend never connects to vCenter REST/SDK, never runs SSH against ESXi or VCSA, never invokes PowerCLI, and never modifies hypervisors, VMs, accounts, roles, certificates, or virtual switches.
2. **Offline Evidence Only:** Operators collect read-only configuration exports externally in an authorized vSphere environment and upload or paste the JSON bundle into SoVaEye with explicit `operationMode: 'read_only'` authorization.
3. **Single-Host Anti-Overclaim:** A single ESXi host snapshot (`scope.coverageLevel: 'single_esxi_host'` or `scope.singleHostSnapshot: true`) is strictly rejected if it sets `vcenterWideClaimSupported: true`. Evaluating `vmware_vcenter_rbac_sso` against a single ESXi host snapshot returns `insufficient_evidence` rather than fabricating vCenter compliance.
4. **No Missing-Evidence PASS:** Missing required sections, missing fields (e.g., certificate expiration dates, role definitions, propagation flags, firewall rules, hardware Secure Boot/TPM attestation, VIB inventory/signatures, physical switch segmentation, Syslog delivery proof, active NTP sync, patch history) ALWAYS produce `insufficient_evidence` — never `PASS`.
5. **No Version-Only CVE Claims:** Supported vs EOL VMware lifecycle status (`8.0` supported; `7.0`, `6.7`, `6.5`, `6.0`, `5.5` EOL; unknown versions marked `unknown`) is evaluated deterministically without claiming specific CVEs from version strings alone.
6. **Validation Environment Honesty:** Because the development/verification sandbox runs on Linux without a live VMware vCenter or ESXi environment, Stage 8F.1 and Stage 8F.2 verification uses deterministic synthetic/fixture bundles and unit/API/GUI tests — live vSphere validation is explicitly not claimed.

---

## 2. Offline Evidence Bundle Schema (`sovaeye.vmware.offline_bundle` v1.0.0)

All VMware bundles route through Stage 8A's hardened `validateAndParseOfflineSnapshot()` (`<= 512 KB`, prototype-pollution stripping, executable/binary/path-traversal rejection) followed by strict allowlist validation in `src/infrastructure/modules/vmware/bundleSchema.ts`.

### Top-Level Structure

- `schemaId`: `"sovaeye.vmware.offline_bundle"` (cross-platform Linux, Windows, AD, and IdP schemas are explicitly rejected with `CROSS_PLATFORM_BUNDLE_REJECTED`).
- `schemaVersion`: `"1.0.0"`
- `collector`: `{ name, version, readOnly: true, durationMs? }`
- `collectedAt`: ISO-8601 UTC timestamp (future timestamps rejected; age > `168h` flagged stale).
- `scope`: `{ coverageLevel ('single_esxi_host' | 'multi_esxi_hosts' | 'vcenter_inventory' | 'partial_vcenter_inventory'), collectionMethod, collectionSource, includesVcenter, singleHostSnapshot, vcenterWideClaimSupported, esxiHostCountCollected, totalEsxiHostsInInventory, unsupportedAreas[], limitsApplied, truncatedSections[] }`
- `vcenter`: `{ present, instanceId, hostname, productName, version, build, apiVersion, applianceOsVersion, ssoDomain, vcenterManagedHostCount, deploymentType, services[], loggingAudit }`
- `esxiHosts`: bounded array (`<= 100` hosts) of `{ hostId, hostname, productName, version, build, clusterName, datacenterName, managedByVcenter, reportedVcenterHostname, connectionState, powerState, inMaintenanceMode }`
- `collectionErrors`: array of `{ section, item, code, message }`
- `modules`:
  - `esxiHostAccess` — per-host lockdown mode, vCenter-reported lockdown mode, exception users, SSH (`sshRunning`/`sshPolicy`) & ESXi Shell (`esxiShellRunning`/`esxiShellPolicy`) state, DCUI/shell idle timeouts, services (`TSM-SSH`, `TSM`, `DCUI`, `slpd`, `CIMHttpServer`, `snmpd`), firewall rules (`id`, `label`, `enabled`, `allowedAllIps`, `allowedIpSubnets[]`, `direction`), and optional `hostPostureContext` (`secureBootEnabled`, `tpmPresent`, `tpmAttestationStatus`, `vibAcceptanceLevel`, `ntpRunning`, `syslogConfigured`).
  - `vcenterRbacSso` — SSO domain, `vamiAccess` (`sshEnabled`, `bashShellEnabled`, `bashShellTimeoutMinutes`, `webClientSessionTimeoutMinutes`), `passwordPolicy`, `lockoutPolicy`, `identitySources[]`, `roles[]` (`roleId`, `name`, `isSystem`, `privileges[]`, `privilegeCount`), and `permissions[]` (`principal`, `isGroup`, `roleId`, `roleName`, `entityId`, `entityName`, `entityType`, `propagate`, `principalDisabled`, `principalOrphaned`, `lastActivityDaysAgo`).
  - `tlsCertificates` — `esxiCertificateMode` (`vmca`/`custom`/`thumbprint`/`unknown`), `tlsVerificationStrict`, `tlsEndpoints[]` (`endpointId`, `targetType`, `targetName`, `tls10Enabled`, `tls11Enabled`, `tls12Enabled`, `tls13Enabled`, `weakCiphersEnabled`, `enabledWeakCipherNames[]`), and public X.509 `certificates[]` (`certId`, `targetType`, `targetName`, `subjectCn`, `sanDnsNames[]`, `issuer`, `issuerType`, `notBefore`, `notAfter`, `keyAlgorithm`, `keySizeBits`, `signatureAlgorithm`, `chainComplete`, `hostnameMatchesTarget`).
  - `esxiIntegrity` — per-host `hosts[]` containing `secureBootConfigured`, `secureBootVerified`, `tpmPresent`, `tpmVersion`, `tpmAttestationStatus` (`passed` | `failed` | `not_available` | `unknown`), `vcenterReportedAttestationStatus`, `vibAcceptanceLevel` (`VMwareCertified` | `VMwareAccepted` | `PartnerSupported` | `CommunitySupported` | `unknown`), `execInstalledOnlyEnabled`, `imageProfileName`, `vibInventoryCollected`, `totalVibCount`, `communitySupportedVibs[]`, `unsignedOrUnverifiedVibs[]`, and `vibSignatureVerificationAvailable`.
  - `vswitchPolicies` — `physicalNetworkEvidenceCollected` (must remain `false` unless out-of-band switch configs are included), `standardSwitches[]`, `distributedSwitches[]`, `portGroups[]` (`portGroupName`, `switchType`, `switchName`, `intendedRole` including `ids_monitoring`, `vlanId`, `vlanTrunkRanges[]`, `promiscuousMode`, `forgedTransmits`, `macChanges`, `overrideSecurityPolicyAllowed`, `inheritedFromSwitch`, `effectivePromiscuousMode`, `effectiveForgedTransmits`, `effectiveMacChanges`), `vmkernelNics[]` (`device`, `portGroupName`, `vlanId`, `services[]`, `ipVersion`), and `physicalUplinks[]`.
  - `syslogNtpPatch` — `vcenterPatchBaseline` (`version`, `build`, `lastPatchedAt`, `vlcmManaged`, `patchHistoryCollected`, `pendingSecurityUpdateCount`, `ntpServers[]`, `ntpServiceRunning`, `timeSynchronized`, `clockOffsetMs`, `syslogTargets[]`, `syslogDeliveryVerified`) and per-host `hosts[]` (`hostId`, `hostname`, `version`, `build`, `syslogTargets[]`, `syslogTransport`, `syslogServiceRunning`, `syslogDeliveryVerified`, `persistentScratchConfigured`, `scratchLocation`, `ntpServers[]`, `ptpEnabled`, `ntpServiceRunning`, `ntpStartupPolicy`, `timeSynchronized`, `clockOffsetMs`, `lastPatchedAt`, `patchHistoryCollected`, `vlcmComplianceStatus`, `imageProfileName`).

### Prohibited Data & Defensive Redaction

Bundles must **never** include vCenter/ESXi passwords, `vmware-api-session-id` cookies, bearer/JWT tokens, PEM private keys, PKCS#12/PFX blobs, `/etc/shadow` hashes, or personal user data. Any accidentally included secret is automatically scrubbed prior to evidence storage and emits a recoverable `SENSITIVE_MATERIAL_REDACTED` collection notice. In Stage 8F.2, `CredentialManager` redaction was further hardened so structured metadata container keys (`passwordPolicy`, `passwordSettingsObjects`) are only exempted when their value is a structured object (never raw string secrets).

---

## 3. External Read-Only Collection Procedure

Run `collectors/vmware/sovaeye-vmware-collector.ps1` from an authorized administrative workstation with VMware PowerCLI installed and an already-established read-only `Connect-VIServer` session:

```powershell
# 1. Connect using a Read-Only vCenter or ESXi account (interactive or corporate vault — never hardcode secrets)
Connect-VIServer -Server vc01.corp.example

# 2. Collect bounded read-only offline evidence JSON (max 512 KB)
.\collectors\vmware\sovaeye-vmware-collector.ps1 `
  -OutputPath .\vc01-vmware-bundle.json `
  -MaxHosts 25 `
  -MaxRecordsPerCategory 200 `
  -MaxRuntimeSeconds 120 `
  -MaxOutputBytes 491520

# 3. Disconnect and upload vc01-vmware-bundle.json into SoVaEye's Infrastructure -> Assessment Modules tab
Disconnect-VIServer -Server vc01.corp.example -Confirm:$false
```

The collector invokes strictly read-only `Get-*` and view queries, enforces host/record/runtime/byte caps, scrubs sensitive patterns defensively, and records explicit `unsupportedAreas` (such as VAMI SSH/Bash shell or SSO password policy if REST/SSO read permissions are absent) rather than fabricating defaults.

---

## 4. Module Control Detection Logic & Limitations

### 4.1 `vmware_esxi_lockdown_shell` (`VMW-ESXI-000..006`)
- `VMW-ESXI-000`: Scope, staleness (>168h), truncation, and cross-layer host-vs-vCenter conflicts (e.g., host `reportedVcenterHostname` mismatch or host vs vCenter lockdown mode contradiction).
- `VMW-ESXI-001`: ESXi version lifecycle (supported `8.0` vs EOL `<= 7.0` vs unknown version `insufficient_evidence` without fabricating CVEs).
- `VMW-ESXI-002`: Lockdown Mode (`normal`/`strict` `pass`, `disabled` on vCenter-managed host `High` `fail`, standalone host `not_applicable`, missing `insufficient_evidence`).
- `VMW-ESXI-003`: SSH (`TSM-SSH`) and ESXi Shell (`TSM`) running state & startup policy (`on` -> `fail`/`warning`).
- `VMW-ESXI-004`: `ESXiShellTimeOut`, `ESXiShellInteractiveTimeOut`, `DcuiTimeOut`, `SuppressShellWarning`, and Exception Users (`root` in exception users -> `High` `fail`; count exceeding configurable `maxExceptionUsers` -> `warning`).
- `VMW-ESXI-005`: ESXi firewall rules (`allowedAllIps: true` on management rules -> `High` `fail`) and legacy services (`slpd`, `CIMHttpServer`, `snmpd`).
- `VMW-ESXI-006`: Multi-host configuration consistency drift across hosts and optional hardware context (Secure Boot / TPM — missing metadata emits `insufficient_evidence`, never `pass`).

### 4.2 `vmware_vcenter_rbac_sso` (`VMW-RBAC-000..006`)
- `VMW-RBAC-000`: Single-host / missing-vCenter guard (`insufficient_evidence`), scope/staleness/truncation, and SSO domain / cross-layer conflict detection.
- `VMW-RBAC-001`: vCenter lifecycle, VAMI SSH & Bash shell exposure, exposed services, and audit/Syslog summary.
- `VMW-RBAC-002`: SSO password length/complexity/reuse (configurable `minSsoPasswordLength`), lockout thresholds, identity source LDAPS/TLS encryption, and federation/MFA status.
- `VMW-RBAC-003`: Built-in (`isSystem: true`) vs custom role classification, high-risk admin-equivalent custom role detection, and built-in role metadata conflict detection.
- `VMW-RBAC-004`: Global & RootFolder propagated Admin sprawl (configurable `maxRootAdminPrincipals`), broad group assignments (`Everyone`/`Domain Users`), and strict anti-inference enforcement (missing role definition or `propagate === null` emits `insufficient_evidence`).
- `VMW-RBAC-005`: Conflicting (`Admin` + `NoAccess` on same principal) and overlapping root + child role assignments.
- `VMW-RBAC-006`: Disabled and stale privileged assignments (configurable `staleAssignmentDays`); missing principal status/activity metadata emits `insufficient_evidence`.

### 4.3 `vmware_tls_certificate_posture` (`VMW-TLS-000..006`)
- `VMW-TLS-000`: Scope, staleness, truncation, and TLS/certificate target-vs-inventory conflict checks.
- `VMW-TLS-001`: vCenter/ESXi lifecycle and cleartext (`udp`/`tcp`) remote Syslog transport warning.
- `VMW-TLS-002`: TLS 1.0/1.1 enablement (`High` `fail`) and weak cipher suites (3DES, RC4, NULL, EXPORT, MD5, CBC-SHA1).
- `VMW-TLS-003`: Deterministic certificate expiration evaluation against `notBefore`/`notAfter` (expired or `notAfter <= now` -> `Critical` `fail`; `notBefore > now` -> `High` `fail`; `<= certCriticalDays` -> `High` `fail`; `<= certWarningDays` -> `Medium` `warning`; missing/unparseable dates -> `insufficient_evidence`).
- `VMW-TLS-004`: Self-signed certificates, default VMCA vs Enterprise/Subordinate CA distinction, certificate chain completeness, and CN/SAN hostname match.
- `VMW-TLS-005`: Cryptographic key & signature strength (`RSA < 2048`, `ECDSA < 256`, `SHA-1`/`MD5`).
- `VMW-TLS-006`: ESXi certificate mode (`thumbprint` -> `High` `fail`, `vmca` -> `warning`, `custom` -> `pass`) and strict TLS verification (`strictTlsVerificationEnabled: false` -> `High` `fail`).

### 4.4 `vmware_esxi_vib_secure_boot` (`VMW-INT-000..006`)
- `VMW-INT-000`: Scope, freshness (>168h), truncation, and host-vs-vCenter TPM attestation conflict detection.
- `VMW-INT-001`: ESXi version lifecycle (`8.0` supported vs EOL `<= 7.0` vs unknown `insufficient_evidence`).
- `VMW-INT-002`: UEFI Secure Boot configuration strictly separated from runtime enforcement verification (`secureBootVerified === false` -> `fail`; `secureBootConfigured: true` with `secureBootVerified: null` -> `insufficient_evidence`, never `pass`).
- `VMW-INT-003`: TPM 2.0 hardware presence strictly separated from verified runtime attestation (`tpmPresent: true` alone with unverified/missing attestation -> `insufficient_evidence`, never `pass`; failed attestation -> `High` `fail`).
- `VMW-INT-004`: VIB acceptance level (`CommunitySupported` -> `High` `fail` as unsigned/community acceptance policy risk without falsely labeling packages as malware; `PartnerSupported` -> `warning`; `VMwareCertified`/`VMwareAccepted` -> `pass`) and `execInstalledOnly` enforcement.
- `VMW-INT-005`: Installed VIB inventory & signature verification metadata (missing inventory or unavailable signature metadata -> `insufficient_evidence`; configurable `maxAllowedCommunityVibs`, default `0`).
- `VMW-INT-006`: Image profile baseline and multi-host integrity parity across hosts.

### 4.5 `vmware_vswitch_network_isolation` (`VMW-NET-000..006`)
- `VMW-NET-000`: Scope, freshness, truncation, and switch/port-group inheritance or VLAN conflict detection.
- `VMW-NET-001`: Standard vSwitch vs Distributed Switch (vDS) inventory and explicit physical switch visibility boundary (`physicalNetworkEvidenceCollected !== true` always emits `insufficient_evidence` noting that physical switch ACLs, router segmentation, and firewall enforcement cannot be verified from hypervisor metadata alone).
- `VMW-NET-002`: Context-aware Promiscuous Mode (`Accept` on VM/management port groups -> `High` `fail`; `Accept` on documented `ids_monitoring` port groups -> `Medium` `warning` requiring isolation review; missing -> `insufficient_evidence`).
- `VMW-NET-003`: Forged Transmits & MAC Address Changes (`Accept` -> `High`/`Medium` `fail`) and vDS per-port security policy override flag (`overrideSecurityPolicyAllowed: true` -> `Medium` `warning`).
- `VMW-NET-004`: VLAN hygiene (`4095` VGT trunk -> `High` `fail`; broad trunk range exceeding configurable `maxTrunkVlansPerPortGroup`, default `16` -> `Medium` `warning`; native VLAN `1` or untagged VLAN `0` -> `warning`).
- `VMW-NET-005`: VMkernel service separation (`management`, `vmotion`, `vsan`, `storage`/`iscsi`/`nfs`) vs guest VM workload VLANs (shared VLAN between VMkernel management/storage/vMotion and VM workloads -> `High` `fail`).
- `VMW-NET-006`: Physical uplink association & redundancy (configurable `minRedundantUplinks`, default `2`; missing uplink metadata -> `insufficient_evidence`).

### 4.6 `vmware_syslog_ntp_patch_baseline` (`VMW-OPS-000..006`)
- `VMW-OPS-000`: Scope, freshness, truncation, and ESXi/vCenter version-build consistency checks between top-level inventory and `syslogNtpPatch`.
- `VMW-OPS-001`: Remote Syslog target configuration, transport protocol (`tls`/`ssl` preferred vs `udp`/`tcp` cleartext `warning`), and persistent scratch location (`/tmp/scratch` or unconfigured -> `warning`).
- `VMW-OPS-002`: `vmsyslogd` daemon state and remote log delivery verification strictly separated from configured Syslog targets (configured targets alone with `syslogDeliveryVerified !== true` -> `insufficient_evidence`, never `pass`).
- `VMW-OPS-003`: NTP/PTP server configuration, redundant server count, and `ntpd`/`ptpd` daemon running & startup policy.
- `VMW-OPS-004`: Active time synchronization and clock drift strictly separated from configured NTP servers (configured NTP servers alone with `timeSynchronized !== true` -> `insufficient_evidence`, never `pass`; offset exceeding configurable `maxClockOffsetMs`, default `5000` -> `fail`/`warning`).
- `VMW-OPS-005`: vCenter & ESXi lifecycle and multi-host build parity (flags EOL releases and build drift across hosts without claiming specific CVEs from version/build strings alone).
- `VMW-OPS-006`: Patch history, vLCM compliance, and patch freshness (configurable `maxPatchAgeDays`, default `90`; missing patch history or `patchHistoryCollected !== true` -> `insufficient_evidence`, never `pass`).

### False-Positive & Evidence Limitations
- Offline bundles represent a point-in-time configuration snapshot and do not prove active wire-level TLS negotiation, live SIEM ingestion, active NTP peer synchronization unless explicitly captured, or external firewall/physical-switch reachability.
- Certificate revocation (CRL/OCSP), private-key protection, and hardware root-of-trust attestation beyond exported vSphere metadata are not verified offline.
- Directory group membership nested inside Active Directory groups granted vCenter permissions is outside a vCenter-only export; correlate with SoVaEye's AD & Identity modules (`ad_privileged_group_hygiene`).
- Version and build numbers determine VMware lifecycle status and multi-host parity only; SoVaEye never infers or fabricates CVE vulnerability status solely from ESXi/vCenter version strings.
