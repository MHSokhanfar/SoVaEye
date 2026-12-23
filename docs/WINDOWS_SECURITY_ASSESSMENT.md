# SoVaEye — Windows Security Assessment (Stage 8D.3 — 12/12 Complete)

**Status:** Stage 8D.3 Complete — **12 / 12** Windows Security catalog modules operational via read-only offline evidence bundles (`sovaeye.windows.offline_bundle` v1.0.0 / v1.1.0 / v1.2.0).  
**Execution Methods:** `offline` (`supported`) · `remote` WinRM over HTTPS (`planned`) · `agent` (`planned`).

---

## 1. Scope & Implemented Windows Modules (12 / 12 Complete)

The enterprise catalog defines **12** Windows Security modules (`src/infrastructure/modules/catalogSystems.ts`). Stage 8D.1 delivered the first **5**, Stage 8D.2 delivered **5** additional modules, and Stage 8D.3 completes the final **2** modules (**12 / 12** total; **0** remaining planned Windows modules) without changing any existing catalog IDs or introducing remote execution:

| # | Module ID | Stage | Status | Evidence Spec(s) | Key Controls Assessed |
|---|---|---|---|---|---|
| 1 | `win_patch_update_compliance` | 8D.1 | **Implemented (Offline)** | `win_os_hotfix_inventory` | `WIN-PATCH-000` (bundle staleness), `WIN-PATCH-001` (OS support/EOL build), `WIN-PATCH-002` (latest installed security hotfix age vs `maxPatchAgeDays`), `WIN-PATCH-003` (pending reboot), `WIN-PATCH-004` (`wuauserv` & WU/WSUS HTTPS policy) |
| 2 | `win_account_lockout_password_policy` | 8D.1 | **Implemented (Offline)** | `win_secpol_account_policy`, `win_local_accounts_metadata` | `WIN-ACCT-000` (staleness), `WIN-ACCT-DOMAIN` (domain/GPO override context), `WIN-ACCT-001` (password length/complexity/history/age/reversible encryption), `WIN-ACCT-002` (lockout threshold/duration/window), `WIN-ACCT-003` (built-in Guest/Administrator hygiene), `WIN-ACCT-004` (`PasswordNeverExpires` / `PasswordRequired=false`), `WIN-ACCT-005` (local Administrators & sensitive group membership) |
| 3 | `win_defender_endpoint_posture` | 8D.1 | **Implemented (Offline)** | `win_defender_status` | `WIN-DEF-000` (staleness), `WIN-DEF-001` (third-party AV/EDR & Passive Mode handling, `WinDefend` service, real-time & behavior monitoring, preference conflict detection), `WIN-DEF-002` (Tamper Protection), `WIN-DEF-003` (signature age vs `maxSignatureAgeDays`), `WIN-DEF-004` (ASR rules & PUA/MAPS cloud protection), `WIN-DEF-005` (risky path/extension/process exclusions) |
| 4 | `win_firewall_profile_posture` | 8D.1 | **Implemented (Offline)** | `win_firewall_profiles` | `WIN-FW-000` (staleness), `WIN-FW-001` (`MpsSvc` service & NetSecurity availability), `WIN-FW-002` (Domain/Private/Public `ActiveStore` vs `PersistentStore` enabled & `DefaultInboundAction=Block`), `WIN-FW-003` (dropped-packet logging `LogBlocked`), `WIN-FW-004` (broad `Any`-source inbound `Allow` rules to `Any` or admin ports) |
| 5 | `win_bitlocker_volume_encryption` | 8D.1 | **Implemented (Offline)** | `win_bitlocker_volumes` | `WIN-BL-000` (staleness), `WIN-BL-001` (OS & fixed data volume `FullyEncrypted` + `ProtectionStatus=On`, suspended-protection detection), `WIN-BL-002` (XTS-AES vs legacy CBC cipher strength), `WIN-BL-003` (TPM 2.0 readiness & protector type metadata), `WIN-BL-004` (UEFI Secure Boot state) |
| 6 | `win_smb_protocol_signing` | 8D.2 | **Implemented (Offline)** | `win_smb_server_config`, `win_smb_client_config` | `WIN-SMB-000` (staleness), `WIN-SMB-001` (SMBv1 feature/service/server protocol deprecation & conflict detection), `WIN-SMB-002` (SMB server & client signing: distinguishes mandatory vs supported-only vs disabled + effective vs registry conflict), `WIN-SMB-003` (SMB3 `EncryptData` & `RejectUnencryptedAccess`, respecting `requireSmbEncryption`), `WIN-SMB-004` (null-session & anonymous share/pipe hardening: `RestrictAnonymous`, `RestrictAnonymousSAM`, `EveryoneIncludesAnonymous`, `RestrictNullSessAccess`, `NullSessionPipes`, `NullSessionShares`) |
| 7 | `win_audit_logging_policy` | 8D.2 | **Implemented (Offline)** | `win_auditpol_subcategories` | `WIN-AUDIT-000` (staleness), `WIN-AUDIT-001` (`SCENoApplyLegacyAuditPolicy` advanced-audit precedence & legacy conflict detection), `WIN-AUDIT-002` (authentication & logon subcategories: Logon, Account Lockout, Special Logon, Credential Validation, Kerberos), `WIN-AUDIT-003` (account mgmt, policy change, sensitive privilege use, Process Creation + `ProcessCreationIncludeCmdLine_Enabled`), `WIN-AUDIT-004` (Security / PowerShell Operational / System Event Log enabled state, retention mode, and configured size thresholds) |
| 8 | `win_powershell_logging_constrained_mode` | 8D.2 | **Implemented (Offline)** | `win_powershell_policy` | `WIN-PS-000` (staleness), `WIN-PS-001` (Script Block Logging across native/WOW64/PSCore with conflict detection), `WIN-PS-002` (Module Logging & Transcription policy metadata — never reads transcript contents), `WIN-PS-003` (legacy PowerShell v2 engine / downgrade risk), `WIN-PS-004` (Constrained Language Mode: strictly separates system-enforced WDAC/AppLocker/`__PSLockdownPolicy` from collector-process `observedProcessLanguageMode`) |
| 9 | `win_lsa_credential_guard` | 8D.2 | **Implemented (Offline)** | `win_lsa_vbs_state` | `WIN-LSA-000` (staleness), `WIN-LSA-001` (LSA Protection `RunAsPPL` / `RunAsPPLBoot` runtime vs configured state), `WIN-LSA-002` (VBS & Credential Guard: distinguishes running & verified vs configured-not-running vs unsupported hardware/VM vs disabled vs unavailable/conflicting), `WIN-LSA-003` (WDigest `UseLogonCredential` cleartext caching), `WIN-LSA-004` (`NoLMHash`, `LmCompatibilityLevel` NTLMv2 enforcement, `CachedLogonsCount` bounds) |
| 10 | `win_service_permissions_unquoted_paths` | 8D.2 | **Implemented (Offline)** | `win_services_inventory` | `WIN-SVC-000` (staleness), `WIN-SVC-001` (false-positive-resistant CWE-428 unquoted service paths: distinguishes confirmed exploitable writable candidate dir `Critical`/`High` `fail` vs missing/partial ACLs `Medium` `insufficient_evidence` vs non-writable hygiene `Low` `warning` vs clean `pass`), `WIN-SVC-002` (service executable & parent directory non-admin write ACLs), `WIN-SVC-003` (SCM service configuration write/change ACLs), `WIN-SVC-004` (non-Microsoft/custom `LocalSystem` service hygiene) |
| 11 | `win_winrm_remoting_hardening` | 8D.3 | **Implemented (Offline)** | `win_winrm_service_config` | `WIN-WINRM-000` (staleness / collection errors), `WIN-WINRM-001` (WinRM service exposure & startup posture), `WIN-WINRM-002` (`AllowUnencrypted`), `WIN-WINRM-003` (Basic/Digest strictly separated from Kerberos/Negotiate), `WIN-WINRM-004` (CredSSP contextual delegation risk), `WIN-WINRM-005` (HTTP vs HTTPS listeners: distinguishes HTTP+`AllowUnencrypted`/`Basic` `fail` from HTTP+Kerberos message encryption `warning`), `WIN-WINRM-006` (listener address, IPv4/IPv6 filters & `TrustedHosts=*`), `WIN-WINRM-007` (local WinRM firewall rules — distinct from external reachability), `WIN-WINRM-008` (Group Policy vs local WS-Man drift), `WIN-WINRM-009` (HTTPS public certificate metadata only — zero private keys) |
| 12 | `win_rdp_network_level_auth` | 8D.3 | **Implemented (Offline)** | `win_rdp_policy` | `WIN-RDP-000` (staleness / collection errors), `WIN-RDP-001` (`fDenyTSConnections` enabled/disabled or unsupported Home/Core/Nano edition), `WIN-RDP-002` (NLA `UserAuthentication`: `not_applicable` when RDP disabled to prevent false positives; `High` `fail` when RDP enabled + NLA=0), `WIN-RDP-003` (`SecurityLayer`: `0` legacy RDP `fail`, `1` Negotiate `warning`, `2` SSL/TLS `pass`), `WIN-RDP-004` (`MinEncryptionLevel`: `<=1` Low `fail`, `2` Client Compatible `warning`, `3`/`4` High/FIPS `pass`), `WIN-RDP-005` (local IPv4/IPv6 RDP firewall posture & stale-rule check), `WIN-RDP-006` (Group Policy vs local Terminal Server / RDP-Tcp registry conflict), `WIN-RDP-007` (`TermService` state vs `fDenyTSConnections`), `WIN-RDP-008` (OS edition & lifecycle support) |

*Scope Boundary Reminder:* Completing `win_winrm_remoting_hardening` and `win_rdp_network_level_auth` assesses **local host configuration** via offline evidence bundles only. Remote WinRM transport, remote PowerShell execution, live RDP probing, and collector agent execution remain strictly **unimplemented / planned** (`HTTP 501 EXECUTION_METHOD_NOT_IMPLEMENTED`).

---

## 2. Supported Windows Editions & Build Matrix

`src/infrastructure/modules/windows/bundleSchema.ts` explicitly evaluates OS build numbers and product types against the verified Windows lifecycle matrix:

| Windows Edition / Release | Product Family | Build Number | Lifecycle State |
|---|---|---|---|
| Windows Server 2025 | `windows_server` | `26100` | `supported` |
| Windows Server 2022 LTSC | `windows_server` | `20348` | `supported` |
| Windows Server 2019 LTSC | `windows_server` | `17763` | `supported` |
| Windows 11 24H2 | `windows_client` | `26100` | `supported` |
| Windows 11 23H2 | `windows_client` | `22631` | `supported` |
| Windows 11 22H2 | `windows_client` | `22621` | `extended_or_eos` |
| Windows 10 22H2 | `windows_client` | `19045` | `extended_or_eos` |

- Known legacy/EOL builds (e.g., Windows Server 2012 R2 `9600`, Windows 7 / Server 2008 R2 `7601`, Windows 10 `1507–21H2`, Windows 11 `21H2`) are explicitly flagged as `eol` (`Critical` `fail` in `WIN-PATCH-001`).
- Unrecognized builds are flagged as `unsupported` rather than guessed.

---

## 3. Read-Only PowerShell Offline Collector (`collectors/windows/sovaeye-windows-collector.ps1` v1.2.0)

### Usage (PowerShell 5.1+ or PowerShell 7 on Windows)
```powershell
# Recommended: Run from an elevated (Administrator) PowerShell session for full telemetry
.\collectors\windows\sovaeye-windows-collector.ps1 -OutputPath .\win-host-bundle.json

# Optional soft runtime ceiling (default 45s, allowed 10..120s)
.\collectors\windows\sovaeye-windows-collector.ps1 -OutputPath .\win-host-bundle.json -MaxRuntimeSeconds 60
```

### Exact Read-Only Commands / APIs & Required Privileges
| Section | Read-Only APIs / Cmdlets | Privilege Notes |
|---|---|---|
| `host` | `Get-CimInstance Win32_OperatingSystem`, `Win32_ComputerSystem`, `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | Standard user or Administrator |
| `patch` | `Get-CimInstance Win32_QuickFixEngineering`, `Get-CimInstance Win32_Service (wuauserv)`, WU policy & pending-reboot registry keys | Standard user or Administrator |
| `accounts` | `secedit.exe /export /areas SECURITYPOLICY` (isolated temp `.inf` deleted in `finally`), fallback `net.exe accounts`, `Get-LocalUser`, `Get-LocalGroupMember` | **Administrator recommended** for `secedit /export` (`PasswordComplexity`, `ClearTextPassword`); unprivileged runs record `PRIVILEGE_REQUIRED` in `collectionErrors` |
| `defender` | `Get-CimInstance Win32_Service (WinDefend)`, `Get-MpComputerStatus`, `Get-MpPreference`, `root/SecurityCenter2 AntiVirusProduct` (Workstation only) | Standard user or Administrator (some preference details require Administrator) |
| `firewall` | `Get-CimInstance Win32_Service (MpsSvc)`, `Get-NetFirewallProfile -PolicyStore ActiveStore/PersistentStore`, `Get-NetFirewallRule`, `Get-NetFirewallPortFilter`, `Get-NetFirewallAddressFilter` | Standard user or Administrator |
| `bitlocker` | `Get-BitLockerVolume` (`KeyProtectorType` ONLY), `Get-Tpm`, `Win32_Tpm`, `Confirm-SecureBootUEFI` | **Administrator required**; unprivileged runs emit `collectionErrors` and modules emit `collection_error` / `not_assessed` (never `PASS`) |
| `smb` | `Get-SmbServerConfiguration`, `Get-SmbClientConfiguration`, `LanmanServer\Parameters`, `LanmanWorkstation\Parameters`, `mrxsmb10` service, `Lsa` null-session keys, `Get-WindowsOptionalFeature`/`Get-WindowsFeature` | **Administrator recommended** for full SMB cmdlets & optional feature state; registry fallback recorded transparently |
| `audit` | `auditpol.exe /get /category:* /r`, `Lsa\SCENoApplyLegacyAuditPolicy`, `Audit\ProcessCreationIncludeCmdLine_Enabled`, `Get-WinEvent -ListLog` (metadata only — never event payloads) | **Administrator required** for `auditpol.exe /get`; unprivileged runs emit explicit `PRIVILEGE_REQUIRED` in `collectionErrors` |
| `powershell` | Read-only HKLM policy keys (`ScriptBlockLogging`, `ModuleLogging`, `Transcription`, `WOW6432Node`, `PowerShellCore`), `ExecutionPolicy`, PS v2 feature/registry metadata, WDAC/AppLocker/`__PSLockdownPolicy` metadata, `$ExecutionContext.SessionState.LanguageMode` | Standard user or Administrator; **never** reads PSReadLine command history, script files, or transcript file contents |
| `lsa` | `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` (`RunAsPPL`, `RunAsPPLBoot`, `LsaCfgFlags`, `NoLMHash`, `LmCompatibilityLevel`), `WDigest\UseLogonCredential`, `Winlogon\CachedLogonsCount`, `DeviceGuard`, `root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard` | Standard user or Administrator (WMI `Win32_DeviceGuard` may require elevated rights on hardened hosts) |
| `services` | `Get-CimInstance Win32_Service` (bounded `MaxServices=120`), `Get-Acl` on executable/parent/candidate unquoted path directories (reparse-point safe), `sc.exe sdshow <service>` bounded to risky/custom services | **Administrator recommended** for complete binary/directory/SCM ACL reads; missing ACLs downgrade to `insufficient_evidence` rather than false `PASS` or false `Critical` |
| `winrm` | `Get-CimInstance Win32_Service (WinRM)`, HKLM WinRM Group Policy keys, local read-only `Get-ChildItem`/`Get-Item` on `WSMan:\localhost\Service|Client|Listener`, `Cert:\LocalMachine\My` **public metadata only** (`Subject`, `Issuer`, `NotBefore`, `NotAfter`, `EnhancedKeyUsageList`, `SignatureAlgorithm` — never private keys), filtered WinRM firewall rules | **Administrator recommended** for `WSMan:\localhost\*`; strictly local inspection (never `Test-WSMan`, `Invoke-Command`, `Enter-PSSession`, or `Enable-PSRemoting`) |
| `rdp` | Edition RDP support check, `Get-CimInstance Win32_Service (TermService, UmRdpService)`, HKLM `Terminal Server`, `RDP-Tcp`, and Terminal Services Group Policy registry keys, filtered IPv4/IPv6 RDP firewall rules | Standard user or Administrator; strictly local registry/service/firewall inspection (never initiates RDP connections) |

### Safety, Boundedness & Secret-Exclusion Guarantees
- **Strictly Read-Only:** Never invokes mutating cmdlets (`Set-*`, `Enable-*`, `Disable-*`, `New-*`, `Remove-*`, `Enable-PSRemoting`, `Set-WSManQuickConfig`, `sc.exe config/sdset`), never initiates remote sessions (`Test-WSMan`, `Invoke-Command`, `Enter-PSSession`, `mstsc`), and never uses `Invoke-Expression`, `Invoke-WebRequest`, or `Invoke-RestMethod`.
- **Bounded Execution & Size:** Enforces `MaxRuntimeSeconds` (default 45s), item caps (120 hotfixes, 100 local users, 50 group members, 40 ASR rules, 50 exclusions, 80 inbound rules, 20 volumes, 120 audit subcategories, 120 services, 25 WinRM listeners, 40 WinRM/RDP firewall rules), string length caps, and a **490 KB** output ceiling (safely below SoVaEye's 512 KB ingestion cap).
- **Reparse-Point / Symlink Defense:** Refuses writing to or reading ACLs across NTFS reparse points / symlinks.
- **Zero Secret / Private-Key / Content Collection + Defensive Server-Side Redaction:** Never reads LSASS memory, SAM/NTDS/SECURITY hives, NTLM hashes, Kerberos tickets, DPAPI blobs, certificate private keys (`.PrivateKey` / PFX export), BitLocker `KeyProtector.RecoveryPassword`, PSReadLine `ConsoleHost_history.txt`, PowerShell transcript contents, or event log message payloads. Both `bundleSchema.ts` and `credentialManager.ts` defensively scrub any accidentally injected private keys, PFX blobs, recovery passwords, NTLM `LM:NT` hash pairs, Bearer/Basic tokens, inline URL credentials, or secret/history fields while whitelisting strictly non-secret boolean/numeric policy fields (`useLogonCredential`, `credentialGuard*`).

---

## 4. Bundle Schema (`sovaeye.windows.offline_bundle` v1.0.0, v1.1.0 & v1.2.0)

- Validated through Stage 8A's hardened `validateAndParseOfflineSnapshot()` (512 KB cap, `.json` allowlist, path-traversal & executable signature blocking, prototype-pollution stripping, SHA-256 integrity hash).
- **Backward Compatibility:** `1.0.0` (Stage 8D.1), `1.1.0` (Stage 8D.2), and `1.2.0` (Stage 8D.3) are all accepted. Existing `v1.0.0` and `v1.1.0` bundles continue to pass earlier modules cleanly; executing `win_winrm_remoting_hardening` or `win_rdp_network_level_auth` against a `v1.0.0`/`v1.1.0` bundle lacking `modules.winrm`/`modules.rdp` explicitly returns `insufficient_evidence` (`MISSING_REQUIRED_EVIDENCE`), never false `PASS`.
- Strict property allowlists reject unexpected top-level, `host`, and `modules` keys (`patch`, `accounts`, `defender`, `firewall`, `bitlocker`, `smb`, `audit`, `powershell`, `lsa`, `services`, `winrm`, `rdp`).
- Rejects timestamps > 24 hours in the future and flags bundles older than **168 hours (7 days)** with explicit staleness warnings (`*-000`).
- Rejects contradictory host metadata (e.g., `productType: "DomainController"` with `partOfDomain: false`).

---

## 5. Offline Workflow (API & GUI)

1. Collect a bundle on an authorized Windows host using `collectors/windows/sovaeye-windows-collector.ps1` (v1.2.0).
2. In SoVaEye, open **Infrastructure → Assessment Modules → Windows Security** and select any of the **12** implemented Windows modules.
3. Sign in as Operator (`POST /api/infrastructure/auth/login`), upload or paste the `.json` bundle (or click **Load Synthetic Sample Bundle (Win Server 2022)** — clearly labeled as synthetic illustrative data, not collected from your machine — to test the UI workflow across all 12 modules).
4. Click **Validate Bundle** (`POST /api/infrastructure/modules/validate-offline-bundle` with `platformFamily: "windows"`) to verify schema version, OS support status, SHA-256 digest, and available sections.
5. Confirm explicit read-only authorization for the target asset scope and click **Execute `<module_id>`** (`POST /api/infrastructure/modules/:id/execute` with `executionMethod: "offline"`).

---

## 6. Known Limitations & Honest Engineering Boundaries

1. **Offline Only (Remote WinRM & Agent Remain Strictly Planned):** Assessing `win_winrm_remoting_hardening` inspects *local* WinRM configuration from an offline bundle; it does **not** implement remote WinRM-over-HTTPS (5986) execution, remote PowerShell invocation, or signed mTLS collector agent execution (both remain strictly `planned` and return `HTTP 501 EXECUTION_METHOD_NOT_IMPLEMENTED`).
2. **Local Configuration vs. Live Negotiation & External Reachability:**
   - Local WinRM listeners, HTTPS public certificate metadata (`LocalMachine\My`), and local WinRM firewall rules do **not** prove private-key accessibility, live TLS handshake negotiation, or external internet/perimeter reachability.
   - Local RDP registry/GPO settings (`fDenyTSConnections`, `UserAuthentication`, `SecurityLayer`, `MinEncryptionLevel`) and local RDP firewall rules do **not** perform live RDP/CredSSP handshakes or prove external network reachability.
3. **No Wire-Level SMB Negotiation Proof:** Local SMB server/client policy configuration assesses host configuration only; it does not prove active wire-level SMB dialect negotiation, remote share exposure, or perimeter port-445 filtering.
4. **No SIEM Delivery or Log Retention Proof:** Local `auditpol` subcategories and Event Log channel size metadata do not prove downstream SIEM ingestion, forwarding agent health, or off-host log retention/immutability.
5. **Constrained Language Mode Scope:** Local PowerShell process `observedProcessLanguageMode` only reflects the collector process and is never treated as system-wide WDAC/AppLocker enforcement.
6. **No Live Exploitation Proof for Services:** Unquoted service path and service ACL findings evaluate parsed path segments and collected Windows ACL metadata without writing test files or modifying services; missing ACLs downgrade to `insufficient_evidence`.
7. **No Fabricated CVE Coverage & Domain GPO Precedence:** Local hotfix history does not prove zero CVEs. On domain-joined hosts, GPO precedence is surfaced explicitly.
8. **No Live Windows Host in Linux Build Sandbox:** Collector PowerShell syntax and runtime execution must be verified on a real Windows Server 2019/2022/2025 or Windows 10/11 host prior to production rollout (see Section 7).

---

## 7. Real Windows Host Integration Verification Procedure

Run the following checklist on a lab Windows Server 2022 or Windows 11 host:
1. Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\collectors\windows\sovaeye-windows-collector.ps1 -OutputPath .\lab-win.json` as Administrator and verify exit code `0`, `schemaVersion: "1.2.0"`, and file size `< 512 KB`.
2. Inspect `lab-win.json` to confirm zero certificate private keys, PFX data, recovery passwords, hashes, PSReadLine history, transcript contents, or event payloads appear anywhere in the file.
3. Run the same script as a standard (non-admin) user and confirm `collectionErrors` records `PRIVILEGE_REQUIRED` / query errors cleanly without crashing, and SoVaEye reports `collection_error` / `insufficient_evidence` / `not_assessed` (never false `PASS`) on uncollected sections.
4. Upload `lab-win.json` into SoVaEye's **Infrastructure → Assessment Modules → Windows Security** panel, validate via `Validate Bundle`, and execute all 12 implemented Windows modules.

