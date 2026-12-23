# SoVaEye — Base Infrastructure Adapter Catalog (Stage 8K / 8L / 8M)

## 1. Executive Summary

The SoVaEye Base Infrastructure Adapter subsystem (`src/infrastructure/`) provides **11 authoritative, read-only infrastructure connectivity adapters** across **9 platform families**. This catalog is strictly separate from:

- **Web & API Security Scanners (`src/scanners/`)**: **19 / 19** implemented and verified (0 incomplete, 0 planned).
- **Enterprise Assessment Modules (`src/infrastructure/modules/`)**: **60 / 60** implemented and operational (0 planned, 0 partial, 0 unsupported).

### Separated Implementation vs. Verification Accounting (Stage 8L / 8M)

Implementation status, offline simulation coverage, and external verification status are never merged:

| Metric Dimension | Count | Status Detail |
|---|---:|---|
| **Total Authoritative Adapters** | **11** | Exact authoritative catalog IDs preserved |
| **Implementation Status — Implemented** | **11** | All 11 registered as executable handlers |
| **Implementation Status — Incomplete / Planned** | **0** | `PLANNED_INFRASTRUCTURE_ADAPTERS = []` |
| **Verification — Unit-Tested** | **11** | Automated unit tests in `node:test` |
| **Verification — Mock / Loopback Verified** | **11** | **3** `loopback_verified` (real local `ssh2.Server` / `tls.createServer`) + **8** `mock_verified` |
| **Verification — Offline Simulation Exercised (Stage 8M)** | **11** | Executed end-to-end across 5 deterministic environments & 24 fault scenarios (`evidence_origin: 'simulation'`; never updates real vendor status) |
| **Verification — Staging Verified** | **0** | No external staging lab reachable in build environment |
| **Verification — Real Vendor Verified** | **0** | No live customer/vendor appliances validated yet |
| **Verification — Not Externally Verified** | **11** | Requires authorized customer/lab validation (`Pilot-Ready`) |

---

## 2. Authoritative 11-Adapter Catalog

| # | Adapter ID | Display Name | Platform Family | Supported Connection Methods | Supported Vendor Connectors | Implementation Status | Stage 8L Verification Tier |
|---:|---|---|---|---|---|---|---|
| 1 | `https_rest_baseline` | HTTPS / REST Infrastructure API Adapter | `cloud_platforms` | `https_rest` | `generic_https_rest` | `implemented` | `mock_verified` (0 staging / 0 live vendor) |
| 2 | `offline_evidence_bundle` | Offline Infrastructure Snapshot Adapter | `security_products` | `offline_snapshot` | `offline_json_yaml_conf` | `implemented` | `mock_verified` (0 staging / 0 live vendor) |
| 3 | `windows_host_audit` | Windows Host Audit Adapter | `windows` | `winrm`, `offline_snapshot` | `microsoft_windows` | `implemented` | `mock_verified` (0 staging / 0 live vendor) |
| 4 | `linux_host_audit` | Linux Host Audit Adapter | `linux` | `ssh`, `offline_snapshot` | `rhel`, `rocky`, `almalinux`, `ubuntu`, `debian`, `sles`, `generic_linux` | `implemented` | `loopback_verified` (real loopback `ssh2.Server` · 0 staging / 0 live vendor) |
| 5 | `vmware_esxi_vcenter` | VMware ESXi / vCenter Adapter | `vmware` | `https_rest`, `offline_snapshot` | `vmware_vcenter`, `vmware_esxi` | `implemented` | `mock_verified` (0 staging / 0 live vendor) |
| 6 | `network_device_audit` | Network & Firewall Device Adapter | `network_devices` | `https_rest`, `ssh`, `offline_snapshot` | `cisco_ios_xe`, `juniper_junos`, `fortinet_fortigate`, `mikrotik_routeros` | `implemented` | `loopback_verified` (real loopback `ssh2.Server` · 0 staging / 0 live vendor) |
| 7 | `container_orchestration_audit` | Kubernetes & Container Orchestration Adapter | `containers_orchestration` | `https_rest`, `offline_snapshot` | `kubernetes`, `amazon_eks`, `azure_aks`, `google_gke`, `openshift` | `implemented` | `mock_verified` (0 staging / 0 live vendor) |
| 8 | `cloud_posture_audit` | Cloud Platform Posture Adapter (AWS / Azure / GCP) | `cloud_platforms` | `https_rest`, `offline_snapshot` | `aws`, `azure`, `gcp` | `implemented` | `mock_verified` (0 staging / 0 live vendor) |
| 9 | `storage_backup_audit` | Storage & Backup Systems Adapter | `storage_backup` | `https_rest`, `offline_snapshot` | `netapp_ontap`, `veeam_bdr`, `pure_storage` | `implemented` | `mock_verified` (0 staging / 0 live vendor) |
| 10 | `identity_infra_audit` | Identity & Directory Infrastructure Adapter | `identity_infrastructure` | `https_rest`, `ldaps`, `winrm`, `offline_snapshot` | `active_directory`, `microsoft_entra_id`, `ldap_directory` | `implemented` | `loopback_verified` (real loopback `tls.createServer` · 0 staging / 0 live vendor) |
| 11 | `security_product_audit` | Security Products & SIEM/EDR Adapter | `security_products` | `https_rest`, `offline_snapshot` | `crowdstrike_falcon`, `microsoft_defender`, `splunk`, `elastic_security` | `implemented` | `mock_verified` (0 staging / 0 live vendor) |

---

## 3. Unified Adapter Contract & Execution States

Every adapter implements the `InfrastructureAdapter` contract (`src/infrastructure/types.ts`):

- **Metadata**: `id`, `displayName`, `description`, `version`, `platformFamily`, `supportedProducts`, `supportedVendors`, `supportedProtocols`, `supportedConnectionMethods`, `requiredPermissions`, `capabilities`, `configurationSchema`, `requiredCredentialCategories`, `supportsReadOnly: true`, `implementationStatus: 'implemented'`, `collectionLimitations`, `verificationStatus`.
- **Operations**:
  - `validateConnection(context)` — Staged non-destructive verification (`configuration` → `credentials` → `reachability` → `authentication` → `platform_identification` → `permissions`).
  - `collectEvidence(context)` — Strictly read-only evidence collection producing SHA-256-hashed `InfrastructureEvidence` records, evidence-linked `InfrastructureFinding` & `SoVaEyeFinding` objects, and explicit `partialErrors` when individual read-only queries fail (e.g., HTTP 403 insufficient permissions).
- **Explicit Execution States (`AdapterExecutionStatus`)**:
  - `configuration_valid` — Profile syntax and policy checks passed; prerequisite credential or live step not yet run.
  - `connection_successful` — Transport reachability and TLS/host-key verification succeeded (e.g., offline snapshot validated or transport reachable).
  - `authentication_successful` — Remote authentication and platform identity verified.
  - `collection_successful` — Read-only evidence collected cleanly with zero partial errors.
  - `insufficient_evidence` — Connected/authenticated, but partial or full read-only permission denial (e.g., HTTP 403) or missing sections prevented complete collection; **never** fabricated as pass.
  - `unsupported` — Requested vendor, transport, or protocol combination is explicitly unsupported.
  - `connection_failed` — DNS/IP safety rejection, TLS failure, SSH host-key mismatch, authentication failure, timeout, malformed response, or operator cancellation.

---

## 4. API & UI Exposure

- `GET /api/infrastructure/adapters` — Returns all 11 adapters with separated `implementationSummary` and `verificationSummary`.
- `GET /api/infrastructure/adapters/:id` — Returns full metadata, schema, limitations, and verification status for a single adapter.
- `POST /api/infrastructure/profiles` — Operator-authenticated profile creation with server-side host/scope/transport/SSH-host-key validation.
- `POST /api/infrastructure/connections/validate` — Operator-authenticated staged connection validation.
- `POST /api/infrastructure/connections/collect` — Operator-authenticated read-only evidence collection returning `runId`, `executionStatus`, SHA-256 `evidence`, normalized `findings`, and `partialErrors`.
- `POST /api/infrastructure/connections/collect/:runId/cancel` — Cancels an active collection run via `AbortController`.
- **GUI (`Infrastructure` → `Platform Catalog`, `Connection Profiles`, `Connection Testing`)**: Displays all 11 adapters, separated implementation vs. external verification badges, vendor/transport/credential forms (including SSH SHA-256 pinning and LDAPS port 636), and live collection/evidence/findings inspection.
