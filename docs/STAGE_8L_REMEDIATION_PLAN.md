# Stage 8L — Remediation & Staging Validation Plan

**Current Classification:** `Pilot-Ready`  
**Target Classification:** `Production-Ready` (requires completing Priority 1 and Priority 2 gates below)

---

## Priority 1 — External Staging & Real Vendor Interoperability Validation (Blocker for `Production-Ready`)

Because **0 / 11** Base Infrastructure Adapters have been verified against live vendor appliances in this build environment, execute the following staged validation sequence inside an authorized enterprise lab before promoting any adapter to `staging_verified` or `vendor_verified`:

| Wave | Adapters | Staging Target Appliances | Required Pre-Flight Setup | Promotion Criteria |
| --- | --- | --- | --- | --- |
| **Wave 1 (Core Hosts & Directory)** | `linux_host_audit`, `windows_host_audit`, `identity_infra_audit` | Ubuntu 24.04 LTS + RHEL 9 (SSH); Windows Server 2022 (WinRM HTTPS 5986); AD DC (LDAPS 636) + Entra ID sandbox tenant | Enroll real SHA-256 SSH host keys; install enterprise CA certs on WinRM/LDAPS; provision read-only auditor accounts | Valid connect + collect, `401`/`403` handling, untrusted cert/wrong host-key fail-closed, zero secret leak, zero orphaned shells/sessions |
| **Wave 2 (Virtualization & Kubernetes)** | `vmware_esxi_vcenter`, `container_orchestration_audit` | vCenter Server 8.0 (Read-Only SSO); Kubernetes v1.28+ cluster (read-only ClusterRole without `secrets`/`pods/exec`) | Valid CA TLS chains; least-privilege RBAC/SSO roles | Confirmed `DELETE /api/session` cleanup on vCenter; bounded pagination on K8s; verified `403` on restricted namespaces; zero secret/env exposure |
| **Wave 3 (Cloud & Network)** | `cloud_posture_audit`, `network_device_audit` | Sandbox AWS account, Azure subscription, GCP project; Cisco IOS-XE 17.x / Juniper Junos / FortiGate 7.x / MikroTik 7.x lab | AWS `SecurityAudit`, Azure `Reader`, GCP `Viewer`; read-only network privilege accounts + SSH host keys | Confirmed SigV4 & OAuth2 auth, `403` partial-error separation (no false findings), strictly `show`/read-only commands on network gear |
| **Wave 4 (Storage, Security Tooling, Baseline/Offline)** | `storage_backup_audit`, `security_product_audit`, `https_rest_baseline`, `offline_evidence_bundle` | NetApp ONTAP Simulator / Veeam B&R v12 / Pure lab; Elastic 8.x / Splunk / CrowdStrike / Defender sandbox; sanitized real customer offline exports | Read-only API tokens/OAuth2 clients; valid TLS chains | Confirmed metadata-only reads (zero restore/quarantine/delete calls), rate-limit `429` graceful failure, SHA-256 evidence verification |

### Governance Rule for Status Promotion
- Never manually mark `stagingVerified: true` or `realVendorIntegrationTested: true` without attaching dated lab test evidence (target product/version, read-only principal role, pass/fail output across all 12 failure modes).
- Record `lastSuccessfulValidationAt` exclusively from actual completed `validateConnection()` executions persisted on verified profiles.

---

## Priority 2 — Software Supply Chain Hygiene Cleanup (Non-CVE)

Execute in a dedicated maintenance PR with full regression test verification (`bun install --frozen-lockfile`, `bun audit --prod`, `npx tsc --noEmit`, full unit/integration test suite):

1. **`DEP-HYGIENE-01` (Remove unused prod dependencies):** Remove `motion` and `dotenv` from `package.json` and regenerate `bun.lock` cleanly via `bun remove motion dotenv`.
2. **`DEP-HYGIENE-02` (Move compile-time types to `devDependencies`):** Move `@types/js-yaml`, `@types/pdfkit`, and `@types/ssh2` from `dependencies` to `devDependencies`; evaluate separating dev-only `vite` / `@vitejs/plugin-react` / `@tailwindcss/vite` from production runtime containers.
3. **`DEP-HYGIENE-03` (Harden CI/container installs):** Enforce `bun install --frozen-lockfile` and `bun audit --prod` in CI; document pure-JS fallback for `ssh2` when building container images with `--ignore-scripts`.
4. **Scheduled Non-Breaking Patch Updates:** Apply verified patch/minor updates (`vite 8.4.1`, `@vitejs/plugin-react 6.3.1`, `recharts 3.11.3`, `@google/genai 3.7.0`, `@types/node 22.20.7`, `@types/react 19.3.3`, `autoprefixer 10.7.1`) in a dedicated tested maintenance cycle.
5. **Major Upgrades (Deferred):** Plan `express 4 -> 5` and `lucide-react 0.546 -> 1.x` only as deliberate, migration-tested epics—never as automatic upgrades.

---

## Exit Criteria for `Production-Ready`

SoVaEye may advance from **`Pilot-Ready`** to **`Production-Ready`** only when:
1. Priority 1 staging/vendor validation reaches `staging_verified` / `vendor_verified` for all in-scope customer platforms.
2. Priority 2 dependency hygiene items (`DEP-HYGIENE-01..03`) are closed and CI enforces `bun install --frozen-lockfile && bun audit --prod`.
3. External pilot operational controls (operator auth persistence, backup/restore drill, TLS reverse-proxy deployment) pass customer UAT.
