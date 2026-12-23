# SoVaEye — Stage 8K Base Infrastructure Adapter Test Report

## 1. Executive Test Summary

All automated unit, transport, mock-integration, API, browser, and full-repository regression checks passed with **zero failures**.

| Verification Layer | Result | Scope & Exact Counts |
|---|---|---|
| **TypeScript Typecheck (`tsc --noEmit`)** | **PASS (0 errors)** | Entire frontend, backend (`server.ts`), scanners, enterprise modules, transports, and all 11 adapters |
| **Stage 8K Transport & Adapter Suites** | **PASS (21 / 21)** | `stage8k.transports.test.ts` + `stage8k.adapters.test.ts` (15 suites, 0 failed, 0 skipped) |
| **Full Repository Regression Suite** | **PASS (345 / 345)** | All `src/**/*.test.ts` files across 44 suites (19/19 Web/API, 60/60 Enterprise, Stage 7I Ops, Stage 8A + 8K Adapters) |
| **Production Build (`vite build`)** | **PASS** | Clean client bundle compilation via `compile_applet` |
| **Live Server API Verification (`localhost:3000`)** | **PASS** | `GET /api/infrastructure/adapters` (`11/11`), `GET /api/infrastructure/adapters/linux_host_audit`, `GET /api/plugins` (`19/19`), `GET /api/infrastructure/modules` (`60/60`), unauth `401`, mutating op `403`, authenticated offline validate + collect (`3` findings, `sha256` digest, `secretLeaked: false`) |
| **Real Browser Verification (Playwright Chromium)** | **PASS (0 console errors)** | Desktop `1440x900` + Mobile `390x844` (`scrollWidth: 390 === clientWidth: 390`), Platform Catalog `11/11`, Adapter Inspector, Operator Sign-In, Connection Profiles (all 11 adapters), Connection Testing |
| **External Live Vendor Lab Verification** | **0 / 11 (Not Performed)** | **Explicit honesty disclosure**: No live Windows, Linux, VMware, Cisco/Juniper/FortiGate/MikroTik, Kubernetes, AWS/Azure/GCP, NetApp/Veeam, AD/Entra, or EDR/SIEM vendor infrastructure was connected during Stage 8K testing |

---

## 2. Stage 8K Transport Test Coverage (`src/infrastructure/transports/stage8k.transports.test.ts`)

1. **Real Loopback SSH-2 (`ssh2.Server`)**:
   - Connected real `SshReadOnlyTransport` to an ephemeral loopback `ssh2.Server` with RSA-2048 host key.
   - Verified constant-time SHA-256 host-key pinning succeeds on exact match and **fails closed** (`SSH_HOST_KEY_MISMATCH`) on mismatch.
   - Verified allowlisted command execution (`uname -a`), rejection of unlisted command IDs (`SSH_COMMAND_NOT_ALLOWLISTED`), rejection of mutating commands (`rm -rf` → `READ_ONLY_VIOLATION`), and clean session closure.
   - Verified bad password fails with `AUTHENTICATION_FAILED` without leaking the secret.
2. **WinRM HTTPS WS-Man Transport**:
   - Verified plaintext port `5985` and `verifyServerCertificate: false` are unconditionally rejected.
   - Verified SOAP 1.2 `Identify` and full `Create` → `Command` → `Receive` → `Delete` shell lifecycle, including guaranteed `Delete` cleanup when a command fails.
3. **LDAPS TLS-Only Transport**:
   - Verified plaintext port `389` and `verifyServerCertificate: false` are unconditionally rejected.
   - Verified RFC 4511 BER encoding/decoding for `BindRequest`, `SearchRequest`, and `UnbindRequest` cleanup, runtime blocking of forbidden password attributes (`unicodePwd`, `userPassword`), and auth/permission error handling.
4. **HTTPS REST Helpers**:
   - Verified deterministic AWS SigV4 (`HMAC-SHA256`) `Authorization` + `X-Amz-Date` signing.
   - Verified bounded pagination, OAuth2 client-credentials token exchange, and strict `DELETE` restriction to session cleanup paths only.

---

## 3. Stage 8K Adapter Test Coverage (`src/infrastructure/adapters/stage8k.adapters.test.ts`)

- **Registry & Honesty Verification**: Confirmed all 11 authoritative adapter IDs are `implemented` & `executable: true`, `PLANNED_INFRASTRUCTURE_ADAPTERS.length === 0`, and all 11 report `unitTested: true`, `mockIntegrationTested: true`, `realVendorIntegrationTested: false`.
- **All 9 Newly Implemented Adapters + 2 Preserved Adapters**:
  - `windows_host_audit`: WinRM HTTPS validation, SMBv1/Firewall/WinRM findings, secret redaction, HTTP 401 auth failure without secret leak.
  - `linux_host_audit`: Host-key-pinned SSH validation & collection, `PermitRootLogin` / `PasswordAuthentication` / inactive firewall findings, private key scrubbing.
  - `vmware_esxi_vcenter`: vSphere session auth (`POST /api/session`), host/cluster/datastore collection, ESXi finding generation, **mandatory `DELETE /api/session` cleanup**, session token & password scrubbing.
  - `network_device_audit`: Cisco IOS-XE allowlisted SSH collection (`show ip http server status` plaintext HTTP finding) and explicit `executionStatus: 'unsupported'` rejection for unknown vendors.
  - `container_orchestration_audit`: Runtime block of `/api/v1/secrets` and `/exec`, privileged pod & `cluster-admin` binding findings, malformed non-JSON response rejection (`MALFORMED_RESPONSE`).
  - `cloud_posture_audit`: AWS SigV4 collection and HTTP 403 recorded as `partialErrors` + `insufficient_evidence` (never false pass).
  - `storage_backup_audit`: NetApp ONTAP REST collection & unencrypted volume finding.
  - `identity_infra_audit`: TLS LDAPS RootDSE + domain password policy search & weak `minPwdLength` finding.
  - `security_product_audit`: Elastic Security REST cluster health & posture collection without credential leakage.
  - `https_rest_baseline` & `offline_evidence_bundle`: End-to-end manager integration & regression verification across all 11 adapters (`InfrastructureAdapterManager`), plus malformed JSON resilience.

---

## 4. Defects Discovered & Fixed During Testing

1. **SSH Denylist False Positive on `/etc/passwd` and `2>/dev/null` (`src/infrastructure/transports/sshTransport.ts`)**: Initial denylist regexes blocked safe `2>/dev/null` stderr suppression and `/etc/passwd` path arguments in `LINUX_READONLY_COMMANDS`. Refined to allow `2>/dev/null` and `/etc/passwd` while continuing to block `>`/`>>` file redirections and `passwd` / `sudo passwd` / `/usr/bin/passwd` command invocations.
2. **Kubernetes Non-JSON Validation Guard (`src/infrastructure/adapters/containerOrchestrationAdapter.ts`)**: Added explicit `MALFORMED_RESPONSE` rejection when `/api/v1/namespaces?limit=1` returns HTTP 200 with non-JSON content.
3. **LDAPS Password Policy Forwarding (`src/infrastructure/adapters/identityInfraAdapter.ts`)**: Forwarded LDAPS `minPwdLength` and `lockoutThreshold` search results into posture evaluation and fixed a variable reference caught by `tsc --noEmit`.
4. **Legacy Test Baseline Alignment**: Updated 15 pre-Stage 8K catalog-preservation test assertions from `2 implemented / 9 planned` to `11 implemented / 0 planned` while keeping an isolated synthetic planned-adapter guard test in `src/infrastructure/infrastructure.test.ts`.
