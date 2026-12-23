# Plugin & Extensibility Architecture

SoVaEye organizes security assessments into three strongly typed, registry-driven extension points: **Web & API Scanners**, **Enterprise Assessment Modules**, and **Infrastructure Adapters**.

---

## 1. Web & API Scanner Registry (`src/scanners/registry.ts`)

- Implements `ScannerRegistry` with duplicate-ID rejection (`DuplicateScannerError`) and schema validation (`InvalidScannerDefinitionError`).
- Registers **19 native defensive scanners** (`IMPLEMENTED_NATIVE_SCANNERS`) covering HTTP security headers, TLS/certificates, cookies, CORS, HTTP methods, DNS posture, `security.txt`, sensitive info exposure, API/OpenAPI posture, GraphQL posture, WebSocket posture, JWT posture, auth posture, file upload, and static/passive XSS, SQLi, SSRF, command-injection, and file-inclusion checks.
- Scanners execute read-only/non-destructive checks using `safeHttpClient` and return normalized findings with explicit `result_status` (`fail`, `warning`, `insufficient_evidence`, `pass`, `not_applicable`) so missing data is never misreported as a pass.

---

## 2. Enterprise Assessment Module Registry (`src/infrastructure/assessmentRegistry.ts`)

- Implements `AssessmentModuleRegistry` managing **60 implemented enterprise assessment modules** across 8 domains:
  - Linux Security (10)
  - Windows Security (12)
  - Active Directory & Identity (10)
  - Cloud & Microsoft 365 (6)
  - Containers & Kubernetes (6)
  - Network & Firewalls (6)
  - Storage & Backup (5)
  - VMware Virtualization (5)
- Executed via `AssessmentModuleRunner` against normalized read-only evidence bundles (live adapter output, offline air-gapped JSON bundles, or isolated synthetic simulation fixtures).

---

## 3. Infrastructure Adapter Registry (`src/infrastructure/adapterRegistry.ts`)

- Implements `InfrastructureAdapterRegistry` and `InfrastructureAdapterManager` managing **11 implemented base infrastructure adapters** (HTTPS REST, Offline Snapshot, Windows Host, Linux Host, VMware ESXi/vCenter, Network & Firewall, Kubernetes/Containers, Cloud Posture, Storage & Backup, Identity & Directory, and Security/SIEM Products).
- Enforces read-only operation allowlists (`ALLOWED_READONLY_OPERATIONS`), host-key-verified SSH where applicable, encrypted credential references, and explicit 5-tier validation transparency (`configured` → `locally_validated` → `connectivity_tested` → `authentication_validated` → `operational`).
- Currently **`0/11`** adapters have been validated against live commercial vendor appliances.
