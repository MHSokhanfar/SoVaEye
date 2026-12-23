# Stage 8M — Deterministic Enterprise Simulation Environments

SoVaEye includes **5 deterministic, strictly offline enterprise environments** defined in `src/infrastructure/simulation/environments.ts`. Collectively, these 5 environments exercise **100% of the authoritative 11 Base Infrastructure Adapters**, **Enterprise Assessment Modules**, and **Web & API Security Scanners** using synthetic `.sim.sovaeye.invalid` hostnames and deterministic seeds.

Every environment carries `evidence_origin: "simulation"` and displays `SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE`.

---

## Coverage Matrix Across All 11 Authoritative Base Adapters

| # | Base Infrastructure Adapter | Environments Exercising Adapter | Protocol / Simulation Mode |
| :--- | :--- | :--- | :--- |
| 1 | `https_rest_baseline` | C (Financial Services), D (Cloud-Native) | `https_rest` (`in_process_mock_transport`) + loopback TLS test (`local_protocol_server`) |
| 2 | `offline_evidence_bundle` | A, B, C, D, E (Enterprise Modules + Snapshot targets) | `offline_snapshot` (`static_response_fixture`) |
| 3 | `windows_host_audit` | A, B, C, E | `winrm` (`in_process_mock_transport`) |
| 4 | `linux_host_audit` | A, B, C, E | `ssh` (`in_process_mock_transport`) + loopback SSH2 test (`local_protocol_server`) |
| 5 | `vmware_esxi_vcenter` | B (Hybrid Enterprise) | `https_rest` (`in_process_mock_transport`) |
| 6 | `network_device_audit` | A, C, E | `ssh` / `https_rest` (`in_process_mock_transport`) |
| 7 | `container_orchestration_audit` | B, D | `https_rest` (`in_process_mock_transport`) |
| 8 | `cloud_posture_audit` | B, D | `https_rest` (`in_process_mock_transport`) |
| 9 | `storage_backup_audit` | C, E | `https_rest` (`in_process_mock_transport`) |
| 10 | `identity_infra_audit` | A (AD LDAPS), B (AD LDAPS + Entra Graph), C (AD LDAPS), E (AD LDAPS) | `ldaps` + `https_rest` (`in_process_mock_transport`) |
| 11 | `security_product_audit` | A, B, C, D, E | `https_rest` (`in_process_mock_transport`) |

---

## Environment Profiles

### 1. Environment A — `env_small_enterprise` (Small Enterprise Baseline)
- **Archetype:** Single-site SMB corporate network with unhardened baseline drift.
- **Synthetic Targets (5 adapters + offline module):**
  - `sim-envA-win-01` (`windows_host_audit`, WinRM HTTPS) — Windows Server with disabled firewall profiles and Defender drift.
  - `sim-envA-lin-01` (`linux_host_audit`, SSH2) — Ubuntu Linux host with `PermitRootLogin yes` and `PasswordAuthentication yes`.
  - `sim-envA-ad-01` (`identity_infra_audit`, LDAPS RFC 4511 BER) — Active Directory DC with baseline directory policy telemetry.
  - `sim-envA-fw-01` (`network_device_audit`, SSH2) — Cisco IOS-XE perimeter device with legacy services enabled.
  - `sim-envA-siem-01` (`security_product_audit`, HTTPS REST) — Elastic Security SIEM cluster with degraded fleet/detection rule coverage.
  - Offline Enterprise Module: `linux_sshd_hardening`.
- **Purpose:** Fast smoke verification of core host, identity, network, and SIEM workflows with high-signal baseline findings.

### 2. Environment B — `env_hybrid_enterprise` (Mid-Size Hybrid Enterprise)
- **Archetype:** Hybrid data center + virtualization + Kubernetes + AWS + Entra ID.
- **Synthetic Targets (7 adapters + offline module):**
  - `sim-envB-win-01` (`windows_host_audit`, WinRM)
  - `sim-envB-lin-01` (`linux_host_audit`, SSH2)
  - `sim-envB-ad-01` (`identity_infra_audit`, LDAPS)
  - `sim-envB-entra-01` (`identity_infra_audit`, Microsoft Entra ID Graph API `microsoft_entra_id`)
  - `sim-envB-vcenter-01` (`vmware_esxi_vcenter`, vSphere REST API)
  - `sim-envB-k8s-01` (`container_orchestration_audit`, Kubernetes API Server)
  - `sim-envB-aws-01` (`cloud_posture_audit`, AWS SigV4 REST API)
  - `sim-envB-siem-01` (`security_product_audit`, Elastic Security REST)
  - Offline Enterprise Module: `linux_sshd_hardening`.
- **Purpose:** Exercises multi-cloud, virtualization session lifecycle (vSphere session teardown on cancel), Kubernetes RBAC/namespace pagination, and dual-protocol identity collection.

### 3. Environment C — `env_financial_services` (Regulated Financial Services)
- **Archetype:** High-compliance banking environment with storage/backup, core APIs, identity, network, and Web/API portal.
- **Synthetic Targets (7 adapters + offline snapshot + Web/API scanner target):**
  - `sim-envC-win-01` (`windows_host_audit`)
  - `sim-envC-lin-01` (`linux_host_audit`)
  - `sim-envC-ad-01` (`identity_infra_audit`, LDAPS)
  - `sim-envC-fw-01` (`network_device_audit`)
  - `sim-envC-rest-01` (`https_rest_baseline`)
  - `sim-envC-storage-01` (`storage_backup_audit`, NetApp ONTAP REST)
  - `sim-envC-siem-01` (`security_product_audit`)
  - `sim-envC-offline-01` (`offline_evidence_bundle`)
  - Offline Web & API Target: `https://portal.finserv.sim.sovaeye.invalid` (OpenAPI spec + HTTP/TLS/DNS/header/API/SQLi/XSS/command-injection posture scanners).
- **Purpose:** End-to-end compliance posture simulation including storage encryption/snapshot immutability, offline bundle ingestion, cross-target isolation testing, and Web/API report generation.

### 4. Environment D — `env_cloud_native` (Cloud-Native SaaS Platform)
- **Archetype:** Container-first SaaS organization on AWS + Kubernetes + API Gateway + SIEM.
- **Synthetic Targets (4 adapters + offline snapshot + Web/API scanner target):**
  - `sim-envD-k8s-01` (`container_orchestration_audit`)
  - `sim-envD-aws-01` (`cloud_posture_audit`)
  - `sim-envD-apigw-01` (`https_rest_baseline`)
  - `sim-envD-siem-01` (`security_product_audit`)
  - `sim-envD-offline-01` (`offline_evidence_bundle`)
  - Offline Web & API Target: `https://api.cloudnative.sim.sovaeye.invalid` (OpenAPI spec + passive Web/API scanners).
- **Purpose:** Validates REST/JSON pagination, rate-limit (`429`), auth (`401`/`403`), server error (`500`), malformed JSON, and empty inventory behaviors across cloud/container adapters and Web/API scanners.

### 5. Environment E — `env_security_mature` (Hardened Security-Mature Enterprise)
- **Archetype:** Well-hardened enterprise baseline designed to validate low false-positive rates and clean posture reporting.
- **Synthetic Targets (6 adapters + offline snapshot + offline module):**
  - `sim-envE-win-01` (`windows_host_audit`, hardened)
  - `sim-envE-lin-01` (`linux_host_audit`, hardened `PermitRootLogin no`, `PasswordAuthentication no`)
  - `sim-envE-ad-01` (`identity_infra_audit`, hardened LDAPS)
  - `sim-envE-fw-01` (`network_device_audit`, hardened Cisco IOS-XE)
  - `sim-envE-storage-01` (`storage_backup_audit`, hardened NetApp ONTAP)
  - `sim-envE-siem-01` (`security_product_audit`, healthy Elastic Security)
  - `sim-envE-offline-01` (`offline_evidence_bundle`, hardened snapshot)
- **Purpose:** Validates that hardened configurations reduce high/critical finding noise while maintaining strict evidence-backed integrity and explicit limitation reporting.
