# SoVaEye — Active Directory & Identity Security Assessment (Stage 8E.2 Complete)

**Domain:** `ad_identity` (`platformFamily: 'identity_infrastructure'`)  
**Stage 8E.2 Status:** **10 / 10** operational offline assessment modules (**0** remaining planned AD/Identity modules)  
**Enterprise Catalog Total:** **32 / 60** operational (**12/12** Windows Security · **10/10** Linux Security · **10/10** Active Directory & Identity · **28** planned)  
**Bundle Schemas:** `sovaeye.ad_identity.offline_bundle` (`v1.0.0` / `v1.1.0`) · `sovaeye.idp.sso_mfa` (`v1.0.0`)

---

## 1. Complete Active Directory & Identity Catalog Inventory (10 / 10 Modules)

All 10 catalog IDs are defined authoritatively in `src/infrastructure/modules/catalogSystems.ts`. Stages 8E.1 and 8E.2 together complete the entire `ad_identity` domain as deterministic, strictly read-only `offline` assessment modules while preserving `remote` and `agent` execution strictly as `planned` (`HTTP 501 EXECUTION_METHOD_NOT_IMPLEMENTED`).

| # | Module ID | Name | Required Evidence ID | Schema Contract | Stage |
|---|---|---|---|---|---|
| 1 | `ad_domain_password_fgpp` | AD Domain Password Policy & Fine-Grained Policies | `ad_password_policies` | `sovaeye.ad_identity.offline_bundle` (`modules.passwordPolicy`) | Stage 8E.1 |
| 2 | `ad_privileged_group_hygiene` | AD Tier-0 Privileged Group & AdminSDHolder Hygiene | `ad_privileged_groups` | `sovaeye.ad_identity.offline_bundle` (`modules.privilegedGroups`) | Stage 8E.1 |
| 3 | `ad_kerberos_delegation_posture` | AD Kerberos Delegation Audit (Unconstrained / Constrained / RBCD) | `ad_delegation_objects` | `sovaeye.ad_identity.offline_bundle` (`modules.kerberosDelegation`) | Stage 8E.1 |
| 4 | `ad_kerberoasting_asrep_exposure` | AD SPN / Kerberoasting & AS-REP Roastable Exposure | `ad_spn_kerberos_accounts` | `sovaeye.ad_identity.offline_bundle` (`modules.kerberosExposure`) | Stage 8E.1 |
| 5 | `ad_ldap_signing_channel_binding` | AD LDAP Signing, LDAPS & Channel Binding Enforcement | `ad_dc_ldap_settings` | `sovaeye.ad_identity.offline_bundle` (`modules.ldapHardening`) | Stage 8E.1 |
| 6 | `ad_adcs_certificate_templates` | Active Directory Certificate Services (ADCS) Template Posture | `ad_adcs_templates` | `sovaeye.ad_identity.offline_bundle` v1.1.0 (`modules.adcsTemplates`) | Stage 8E.2 |
| 7 | `ad_gpo_permissions_sysvol` | AD GPO Delegation, SYSVOL Permissions & Hardened UNC | `ad_gpo_acls` | `sovaeye.ad_identity.offline_bundle` v1.1.0 (`modules.gpoSysvol`) | Stage 8E.2 |
| 8 | `ad_trust_sid_filtering` | AD Domain & Forest Trust SID Filtering Audit | `ad_trust_objects` | `sovaeye.ad_identity.offline_bundle` v1.1.0 (`modules.trusts`) | Stage 8E.2 |
| 9 | `ad_stale_accounts_krbtgt` | AD Stale Accounts & KRBTGT Key Rotation Age | `ad_account_hygiene_summary` | `sovaeye.ad_identity.offline_bundle` v1.1.0 (`modules.staleAccountsKrbtgt`) | Stage 8E.2 |
| 10 | `idp_sso_mfa_conditional_access` | Enterprise IdP SSO, MFA & Conditional Access Posture | `idp_policy_snapshot` | `sovaeye.idp.sso_mfa` (`v1.0.0`) or `modules.idpPolicy` in AD v1.1.0 | Stage 8E.2 |

---

## 2. Offline-Only Scope & Security Boundaries

1. **Strictly Read-Only Offline Evidence Execution:** All ten `ad_identity` modules support **only** `executionMethod: 'offline'`. Both `remote` (WinRM/LDAPS/HTTPS REST) and `agent` remain strictly `planned` and return `HTTP 501 EXECUTION_METHOD_NOT_IMPLEMENTED`.
2. **Zero Directory Modification & Zero Offensive Probing:** Neither `collectors/ad/sovaeye-ad-collector.ps1` nor the backend evaluators ever modify AD objects, GPOs, ACLs, CA configs, or KRBTGT; never request Kerberos TGS/AS-REP tickets or enroll ADCS certificates; never probe IIS/LDAP/LDAPS ports over the network; and never execute remote PowerShell (`Invoke-Command`, `Invoke-Expression`, `Enter-PSSession`).
3. **Zero Sensitive Secret or PII Extraction:** Never collects or retains NTDS.dit, SAM, LSA secrets, DPAPI blobs, Kerberos keys, password hashes (`unicodePwd`, `dBCSPwd`, `supplementalCredentials`, `msDS-ManagedPassword`), certificate private keys, PFX exports, OAuth client secrets, JWT/Bearer access tokens, or GPP `cpassword` encrypted/decrypted secret strings (only boolean `gppCpasswordDetected` + GPO name).
4. **Defensive Secret & PII Redaction:** Both `bundleSchema.ts` and `idpBundleSchema.ts` recursively scrub sensitive keys and patterns (NTLM hashes, PEM private keys, `$krb5tgs$`/`$krb5asrep$`, JWT tokens, `Bearer` credentials, `clientSecret`, `cpasswordValue`, inline URL credentials, and PII fields).
5. **Single-DC & Scope Transparency:** AD DS bundles enforce `scope.forestWideClaimSupported === false`; IdP exports declare `tenant_scoped` vs `partial_tenant` and `unsupportedAreas`.

---

## 3. Read-Only PowerShell Collector v1.1.0 (`collectors/ad/sovaeye-ad-collector.ps1`)

```powershell
# Run on a Domain Controller or Domain-Joined Workstation with RSAT
.\sovaeye-ad-collector.ps1 -OutputPath .\sovaeye-ad-bundle.json -StaleAccountDays 90

# Bounded collection overrides
.\sovaeye-ad-collector.ps1 `
  -OutputPath .\sovaeye-ad-bundle.json `
  -Server dc01.corp.example `
  -StaleAccountDays 90 `
  -MaxRecordsPerCategory 250 `
  -MaxRuntimeSeconds 120 `
  -MaxOutputBytes 491520
```

- **Backward Compatibility:** Schema validator `sovaeye.ad_identity.offline_bundle` accepts both `v1.0.0` and `v1.1.0` bundles. When a `v1.0.0` bundle is run against a Stage 8E.2 AD module, the missing section cleanly returns `insufficient_evidence` (`MISSING_REQUIRED_EVIDENCE`) and never `PASS`.
- **Bounded Safeguards:** `-MaxRecordsPerCategory` (250/500), `-MaxRuntimeSeconds` (120/300), `-MaxOutputBytes` (491520/524288), reparse-point path protection, and boolean-only SYSVOL `cpassword` XML attribute scanning.

---

## 4. Stage 8E.1 & 8E.2 Security Controls Summary

### Stage 8E.1 Modules (1–5)
- **`ad_domain_password_fgpp` (`AD-PWD-000..006`):** Default Domain Password Policy, reversible encryption ban, lockout policy, DFL-aware FGPP (PSO) visibility/strength, Default Domain Policy GPO vs AD object drift.
- **`ad_privileged_group_hygiene` (`AD-PRIV-000..006`):** Tier-0 bloat (enabled vs disabled), nested groups, DFL-aware `Protected Users` coverage, orphaned `adminCount=1`, `AccountNotDelegated` hygiene.
- **`ad_kerberos_delegation_posture` (`AD-KDEL-000..005`):** Non-DC Unconstrained Delegation, S4U2Self protocol transition vs Kerberos-only, sensitive target SPNs, RBCD ACLs on DCs/servers.
- **`ad_kerberoasting_asrep_exposure` (`AD-KRB-000..005`):** AS-REP roastable accounts, Kerberoastable user SPNs (excluding `krbtgt`/gMSA), weak DES/RC4 encryption types, gMSA adoption.
- **`ad_ldap_signing_channel_binding` (`AD-LDAP-000..007`):** Non-DC execution guard, `LDAPServerIntegrity=2`, `LdapEnforceChannelBinding=2`, anonymous LDAP (`dsHeuristics`), public LDAPS cert metadata, GPO vs local DC drift.

### Stage 8E.2 Modules (6–10)
- **`ad_adcs_certificate_templates` (`AD-ADCS-000..006`):**
  - Published vs unpublished template separation; missing enrollment ACLs return `insufficient_evidence`.
  - Flags published templates combining `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` + Client/Smartcard Auth EKU + missing Manager Approval (`CT_FLAG_PEND_ALL_REQUESTS`) / 0 Authorized Signatures + low-privilege enrollment ACLs (`AD-ADCS-001`, Critical).
  - Flags SubCA/Any-Purpose/Enrollment Agent exposure (`AD-ADCS-002`), non-Tier-0 template ownership/write ACLs (`AD-ADCS-003`), CA `EDITF_ATTRIBUTESUBJECTALTNAME2` / weak CA ACLs (`AD-ADCS-004`), HTTP Web Enrollment & missing HTTPS EPA (`AD-ADCS-005`), and explicit ADCS scope boundary (`AD-ADCS-006`).
- **`ad_gpo_permissions_sysvol` (`AD-GPO-000..005`):**
  - Strictly distinguishes Tier-0 / Domain Root / Domain Controllers OU GPO write paths (`Critical` `fail`) from ordinary delegated standard-OU GPO edits (`Low` `warning`) to avoid false-critical inflation (`AD-GPO-001`).
  - Checks non-Tier-0 GPO ownership (`AD-GPO-002`), SYSVOL Policy directory ACLs (`AD-GPO-003`), MS15-011 Hardened UNC Paths for `\\*\SYSVOL` & `\\*\NETLOGON` (`AD-GPO-004`), and boolean-only legacy GPP `cpassword` indicators (`AD-GPO-005`).
- **`ad_trust_sid_filtering` (`AD-TRUST-000..006`):**
  - External trust missing `TRUST_ATTRIBUTE_QUARANTINED_DOMAIN` (`0x4`) (`AD-TRUST-001` Critical; incomplete attributes -> `insufficient_evidence`).
  - Forest trust `TreatAsExternal`/`Quarantine` warning vs intra-forest Parent-Child architectural distinction (`AD-TRUST-002`, noting forest is AD's security boundary).
  - Cross-trust TGT delegation `0x800` (`AD-TRUST-003`), inbound Selective Authentication `0x10` (`AD-TRUST-004`), RC4-only vs AES (`AD-TRUST-005`), and `sIDHistory` hygiene with explicit exploitability boundary notice (`AD-TRUST-006`).
- **`ad_stale_accounts_krbtgt` (`AD-LIFE-000..006`):**
  - Configurable `maxKrbtgtAgeDays` (default `180`, range `30..730`) & `staleAccountDays` (default `90`, range `14..365`) via `moduleSettings` (`AD-LIFE-001`).
  - Stale enabled & `PasswordNeverExpires` privileged accounts (`AD-LIFE-002`), strict separation of null `lastLogonTimestamp` from confirmed stale users (`AD-LIFE-003`), stale computers (`AD-LIFE-004`), non-gMSA service `PasswordNeverExpires` (`AD-LIFE-005`), and mandatory 14-day AD `lastLogonTimestamp` replication lag notice (`AD-LIFE-006`).
- **`idp_sso_mfa_conditional_access` (`IDP-MFA-000..007`):**
  - Explicit supported provider allowlist (`microsoft_entra_id`, `okta`, `keycloak`); missing or unsupported providers strictly return `insufficient_evidence` (`IDP-MFA-000`, never `PASS`).
  - Distinguishes passive MFA user registration from active Conditional Access / Security Defaults enforcement (`IDP-MFA-001`, `IDP-MFA-002`).
  - Flags disabled, report-only, and conflicting policies or broad user/group/app exclusions (`IDP-MFA-003`), legacy auth protocols (`IDP-MFA-004`), SMS/Voice vs phishing-resistant FIDO2/WebAuthn (`IDP-MFA-005`), break-glass bounds (`IDP-MFA-006`), and SSO session lifetimes / user OAuth app consent (`IDP-MFA-007`).

---

## 5. Known Limitations & Honest Verification Boundaries

1. **No Live AD DS, ADCS, or IdP Tenant Execution in Build Sandbox:** SoVaEye's build/test sandbox runs on Linux with no live Windows Domain Controller, Enterprise CA, or Microsoft Entra ID / Okta / Keycloak tenant. All 10 modules, schema validators, redactors, API routes, GUI workflow, and static safety properties of `sovaeye-ad-collector.ps1` are verified via automated tests, live API requests, and headless browser inspection using realistic synthetic/fixture offline bundles — never claiming live directory or IdP execution.
2. **Offline Metadata vs Wire/Host State:** Offline ADCS/GPO/Trust metadata cannot evaluate remote CA host IIS/RPC reachability, KDC registry values on uninspected DCs (`StrongCertificateBindingEnforcement`), or foreign-domain ACLs. Offline IdP policy exports capture configuration at snapshot time and cannot execute live conditional-access sign-in evaluation.
3. **Remote WinRM / LDAPS / Vendor REST & Agent Deferred:** Live `remote` execution and `agent` execution remain strictly `planned` (`HTTP 501 EXECUTION_METHOD_NOT_IMPLEMENTED`).
