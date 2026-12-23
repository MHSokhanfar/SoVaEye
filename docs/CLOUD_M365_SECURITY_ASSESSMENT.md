# SoVaEye — Cloud & Microsoft 365 Security Assessment (Stage 8I.2 — Domain Complete)

**Status:** Stage 8I.2 Complete — **5 / 5** Cloud & Microsoft 365 modules implemented offline (**100%**); **0** planned Cloud & Microsoft 365 modules remain.  
**Enterprise Catalog Progression:** **56 / 60** operational modules (**93%**), **0** partial, **4** planned (Storage & Backup domain only), **0** unsupported.  
**Preserved Separate Catalogs:** Web/API Scanners **13 / 19** executable · Stage 8A Base Infrastructure Adapters **2 / 11** executable.

---

## 1. Authoritative Cloud & Microsoft 365 Module Inventory (5 / 5 Operational)

| # | Module ID | Stage | Status | Execution Support | Primary Control IDs | Evidence Section |
|---|---|---|---|---|---|---|
| 1 | `cloud_iam_root_mfa_least_priv` | 8I.1 | **`implemented`** | `offline` supported · `remote`/`agent` planned (`HTTP 501`) | `CLOUD-IAM-001` .. `CLOUD-IAM-005` | `modules.iamPosture` |
| 2 | `cloud_object_storage_exposure` | 8I.1 | **`implemented`** | `offline` supported · `remote`/`agent` planned (`HTTP 501`) | `CLOUD-STOR-001` .. `CLOUD-STOR-005` | `modules.objectStorage` |
| 3 | `cloud_audit_logging_trails` | 8I.2 | **`implemented`** | `offline` supported · `remote`/`agent` planned (`HTTP 501`) | `CLOUD-AUDIT-001` .. `CLOUD-AUDIT-005` | `modules.auditTrails` |
| 4 | `cloud_network_perimeter_sg` | 8I.2 | **`implemented`** | `offline` supported · `remote`/`agent` planned (`HTTP 501`) | `CLOUD-NET-001` .. `CLOUD-NET-005` | `modules.networkPerimeter` |
| 5 | `m365_entra_exchange_posture` | 8I.1 | **`implemented`** | `offline` supported · `remote`/`agent` planned (`HTTP 501`) | `M365-TENANT-001` .. `M365-TENANT-005` | `modules.m365Tenant` |

---

## 2. Dedicated Offline Evidence Bundle Architecture (`v1.0.0` & `v1.1.0`)

- **Schema ID:** `sovaeye.cloud_m365.offline_bundle`
- **Supported Schema Versions:** `1.0.0` (Stage 8I.1, fully backward-compatible) and `1.1.0` (Stage 8I.2, adding optional `modules.auditTrails` and `modules.networkPerimeter` sections).
- **Maximum Bundle Size:** **512 KB** (`524,288` bytes), routed through Stage 8A `validateAndParseOfflineSnapshot()` (`json` only, prototype-key stripping, binary/shebang rejection, SHA-256 integrity hashing).
- **Bounded Collections:**
  - Stage 8I.1: `staticAccessKeys` (max `200`), `wildcardPolicies` (max `150`), `buckets` (max `200`), `conditionalAccessPolicies` (max `100`), `highPrivilegeAppGrants` (max `100`), `emailAuthDomains` (max `50`), `collectionErrors` (max `100`).
  - Stage 8I.2: `trails` (max `100`), `alertRules` (max `100`), `expectedScopes` / `coveredScopes` (max `100`), `securityGroups` (max `150`), rules per group (max `200`), total rules across groups (max `600`), `publicManagementInterfaces` (max `100`).
- **Scope & Cross-Domain Enforcement:**
  - Requires explicit tenant/subscription/account identity (`tenantId`, `tenantDomain`, `subscriptionId`, `accountId`, or `projectId`), collection timestamp (`collectedAt`, non-future, staleness flagged after `168h`), and `collector.readOnly === true`.
  - Rejects non-Cloud bundles (Linux, Windows, AD, VMware, Network, Kubernetes) with `CROSS_PLATFORM_BUNDLE_REJECTED`.
  - Binds the bundle's declared tenant/account/subscription identity to the authorized `targetHost` / `targetScope`, failing closed with `TENANT_SCOPE_MISMATCH` on scope mismatch.
- **Recursive Secret & Token Redaction:**
  - Automatically scrubs raw OAuth access/refresh tokens, JWTs (`eyJ...`), AWS access/secret keys (`AKIA...` / `ASIA...`), Azure client secrets & SAS signatures (`sig=...`), GCP private key PEM blocks, MFA TOTP secrets, and recovery codes before persistence or finding generation, recording `SENSITIVE_MATERIAL_REDACTED` in `collectionErrors` and `secretLeakRedacted: true` on validation.

---

## 3. Read-Only Offline Collector & Execution Boundaries

- **Collector Script:** `collectors/cloud/sovaeye-cloud-m365-collector.ps1` (`v1.1.0`)
- **Read-Only Design:** Executes exclusively read-only CLI/Graph metadata queries (`az`, `aws`, `Get-Mg*`, Exchange/SharePoint policy cmdlets, `aws cloudtrail describe-trails`, `az monitor diagnostic-settings subscription list`, `az network nsg list`) with `-MaxObjects` bounding and a `491,520`-byte output cap. Always sets `collector.readOnly = $true`, `scope.runtimeEnforcementVerified = $false`, `runtimeIngestionVerified = $false`, and `runtimeReachabilityVerified = $false`.
- **Never Collected:** No cloud passwords, secret access keys, OAuth bearer/refresh tokens, client secrets, SAS tokens, KMS key material, bucket/blob object payloads, SharePoint/OneDrive files, user mailbox content, raw audit log events, or VPC flow-log traffic payloads.
- **Strict Scope Limitations:**
  - **No Live Cloud / Microsoft Graph API Execution:** `remote` (`https_rest`) and `agent` remain strictly `planned` and fail closed with `HTTP 501 EXECUTION_METHOD_NOT_IMPLEMENTED`.
  - **No Remediation or Mutations:** Mutating authorization modes (e.g., `remediate`) are rejected with `HTTP 403 READ_ONLY_VIOLATION`.
  - **Configuration Metadata vs. Runtime Verification:** Offline exports do not simulate live IAM assume-role chains (`CLOUD-IAM-005`), inspect historical bucket objects (`CLOUD-STOR-004`), verify live Conditional Access/Defender runtime alert delivery (`M365-TENANT-005`), prove live log delivery/SIEM ingestion/tamper-proofing (`CLOUD-AUDIT-005`), or perform live external packet reachability / NACL / route-table simulation (`CLOUD-NET-005`).
  - **Missing Evidence Never Passes:** Missing or unavailable sections or fields produce explicit `insufficient_evidence` (`evidenceQuality: 'missing' | 'partial'`) rather than `pass`.

---

## 4. Assessment Rules & Control IDs (All 5 Modules)

### A. `cloud_iam_root_mfa_least_priv` (`modules.iamPosture` — Stage 8I.1)
- `CLOUD-IAM-001` — Root/Owner Hardware MFA & zero active root access keys (`not_applicable` when `rootAccountApplicable: false`).
- `CLOUD-IAM-002` — Static access key age/rotation & dormant/unused keys (configurable `maxAccessKeyAgeDays`, default `90`, range `30–365`).
- `CLOUD-IAM-003` — Overly permissive full-wildcard (`*:*` / Owner) & direct-to-user privileged policy assignments.
- `CLOUD-IAM-004` — Workload Identity Federation adoption vs. long-lived static service-account keys & non-expiring privileged SPNs.
- `CLOUD-IAM-005` — Offline IAM configuration metadata vs. verified runtime effective privilege-path boundary.

### B. `cloud_object_storage_exposure` (`modules.objectStorage` — Stage 8I.1)
- `CLOUD-STOR-001` — Public read, write, list, or anonymous blob access across S3, Azure Storage, and GCS buckets (metadata only).
- `CLOUD-STOR-002` — Account-level and bucket-level Block Public Access / Public Access Prevention guardrails.
- `CLOUD-STOR-003` — HTTPS-only (`SecureTransport` / `supportsHttpsTrafficOnly`), minimum TLS `>= 1.2`, and Azure static Shared Key access.
- `CLOUD-STOR-004` — Default encryption-at-rest (KMS/CMEK vs. provider-managed; configurable `requireCustomerManagedKeys`, default `false`) & legacy-object verification boundary.
- `CLOUD-STOR-005` — Object versioning, soft-delete recovery windows, and WORM Object Lock / immutability retention policies.

### C. `cloud_audit_logging_trails` (`modules.auditTrails` — Stage 8I.2)
- `CLOUD-AUDIT-001` — Multi-region/multi-scope control-plane audit trail coverage, enabled status, management/admin & IAM event capture, and expected-vs-covered scope gap analysis.
- `CLOUD-AUDIT-002` — Centralized audit log destination/forwarding configuration and retention duration (configurable `minAuditRetentionDays`, default `90`, range `30–3650`).
- `CLOUD-AUDIT-003` — Log file integrity validation, KMS/CMEK encryption, WORM/retention-lock configuration, and log destination public-access/ACL restrictions.
- `CLOUD-AUDIT-004` — Critical administrative security monitoring & alerting rules (`root_or_owner_usage`, `iam_policy_change`, `audit_config_change`, `network_perimeter_change`).
- `CLOUD-AUDIT-005` — Explicit offline configuration metadata vs. independently verified runtime log delivery, SIEM ingestion, and tamper-resistance boundary (never claims `pass` from configuration metadata alone).

### D. `cloud_network_perimeter_sg` (`modules.networkPerimeter` — Stage 8I.2)
- `CLOUD-NET-001` — Public exposure (`0.0.0.0/0`, `::/0`, `*`, `Internet`) of administrative and database ports (`SSH 22`, `RDP 3389`, `WinRM 5985/5986`, `SMB 445`, `K8s API 6443`, `Docker 2375/2376`, `SQL/MySQL/Postgres/Oracle/Redis/Mongo/ES`) and unrestricted public management interfaces.
- `CLOUD-NET-002` — Broad ingress/egress rules (any-protocol / all-ports / overly wide public CIDR ranges) across Security Groups and NSGs.
- `CLOUD-NET-003` — Default VPC Security Group restriction, default-deny ingress/egress posture, allow-before-deny rule priority conflicts, and tier-to-tier segmentation hygiene.
- `CLOUD-NET-004` — VPC/VNet Flow Logs and NSG flow logging coverage (configurable `requireVpcFlowLogs`, default `true`), rejected-traffic capture, and expected-vs-covered scope comparison.
- `CLOUD-NET-005` — Explicit offline SG/NSG rule metadata vs. verified runtime packet reachability, routing tables, NACLs, and NAT/peering evaluation boundary.

### E. `m365_entra_exchange_posture` (`modules.m365Tenant` — Stage 8I.1)
- `M365-TENANT-001` — Global Administrator count bounds (`2..maxGlobalAdmins`, configurable default `5`, range `2–20`) & phishing-resistant MFA enforcement.
- `M365-TENANT-002` — Conditional Access / Security Defaults MFA baseline, legacy authentication blocking, report-only gaps, and broad CA exclusions.
- `M365-TENANT-003` — Exchange Online automatic external email forwarding blocking & accepted-domain SPF/DKIM/DMARC enforcement.
- `M365-TENANT-004` — SharePoint/OneDrive anonymous sharing links, Entra guest invitation restrictions, end-user OAuth app consent, and high-privilege Microsoft Graph app grants.
- `M365-TENANT-005` — Microsoft Purview Unified Audit Log ingestion, Defender security baseline, and offline policy-vs-runtime enforcement boundary.

---

## 5. API & UI Integration

- **Bundle Validation:** `POST /api/infrastructure/modules/validate-offline-bundle` (operator-authenticated, `HTTP 401` unauthenticated) routes `platformFamily: 'cloud_platforms'` / `'cloud_m365'` and auto-detects `sovaeye.cloud_m365.offline_bundle` (`v1.0.0` and `v1.1.0`).
- **Module Execution:** `POST /api/infrastructure/modules/:id/execute` executes all **5** implemented Cloud & M365 modules with `executionMethod: 'offline'`, returns `HTTP 501 EXECUTION_METHOD_NOT_IMPLEMENTED` for `remote`/`agent`, `HTTP 501 NOT_IMPLEMENTED` for the 4 remaining Storage & Backup planned modules (`storage_backup_immutability`, `storage_admin_plane_mfa_rbac`, `storage_encryption_at_rest_transit`, `storage_nas_export_acl_exposure`), and `HTTP 403 READ_ONLY_VIOLATION` for non-read-only authorization.
- **Enterprise UI:** `OfflineCloudM365AssessmentPanel` is mounted inside the **Cloud & Microsoft 365** domain workspace (`DomainDetailView`) for all **5** operational modules, with a clearly labeled synthetic sample bundle (`Contoso Prod Cloud & M365 Tenant`, `v1.1.0`), file/paste validation, module settings (`maxAccessKeyAgeDays`, `requireCustomerManagedKeys`, `minAuditRetentionDays`, `requireVpcFlowLogs`, `maxGlobalAdmins`), and evidence-linked findings display.
