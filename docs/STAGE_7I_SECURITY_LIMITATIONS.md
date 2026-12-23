# SoVaEye — Stage 7I Known Security & Operational Limitations

This document records the exact, verified security boundaries and operational limitations of SoVaEye at the conclusion of Stage 7I. Do not deploy beyond these boundaries without implementing the listed prerequisites.

---

## 1. Authentication & Access Control Limitations

- **Single-Operator Authentication Only:** SoVaEye uses a single shared server operator passcode (`SOVAEYE_OPERATOR_PASSCODE` in production, or single first-run claim in development). There is **no** multi-user identity directory, **no** Role-Based Access Control (RBAC), **no** SSO/OIDC/SAML integration, **no** MFA, and **no** multi-tenant data isolation.
- **Session Storage Model:** Bearer tokens are held strictly in browser JavaScript memory (`InfrastructureView.tsx`) and hashed with SHA-256 in SQLite (`operator_sessions`) with an 8-hour TTL. Refreshing the browser tab clears the in-memory token from the client (operators must sign in again; the backend session remains valid until expiry or explicit logout).
- **In-Memory Brute-Force Tracker:** Sliding-window failed login lockout (`5` failures in `5` minutes -> `60s` HTTP `429` lockout per IP/client key) is tracked in server memory. Restarting the server resets lockout counters, and deployments behind a reverse proxy must ensure accurate client IP forwarding or enforce proxy-level rate limiting.

---

## 2. Persistence & Scalability Limitations

- **Single-Node Embedded SQLite Only:** Persistence uses Node 22 built-in `node:sqlite` (`DatabaseSync`, marked experimental in Node 22.x) on local filesystem storage in WAL mode. It does **not** support multi-replica horizontal scaling, high-availability active-active clustering, or shared network filesystems (NFS/SMB).
- **Browser-Local Workbench History Cache:** While backend Web/API assessments now persist in SQLite (`GET /api/assessments`), the frontend Workbench UI still maintains a browser-local history cache (`localStorage` key `sovaeye_scan_history_v1`) for immediate client rendering. Clearing browser storage clears that client cache (server SQLite records remain accessible via authenticated API).

---

## 3. Secret Management Limitations

- **No External KMS / Secret Vault Integration:** SoVaEye does not integrate with HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, or GCP Secret Manager.
- **Ephemeral Credentials Clear on Restart:** Infrastructure credentials registered with `storageBackend: 'ephemeral_memory'` are intentionally kept in volatile process memory only and are **lost on every server restart** (never written to SQLite, logs, exports, or backups). For persistent pilot workflows, use `storageBackend: 'environment_variable'` backed by host-level secret injection.
- **Host Filesystem Protection Required:** SQLite database files and backups are unencrypted on disk (no SQLCipher/at-rest DB encryption inside the app). Protect `SOVAEYE_DB_PATH` and `SOVAEYE_BACKUP_DIR` with OS full-disk encryption and strict POSIX permissions (`0600`/`0700`).

---

## 4. Audit Trail Limitations

- **Append-Only via API, Not Cryptographically Tamper-Proof:** `AuditLogService` (`src/ops/auditLog.ts`) exposes no update or delete methods and there are no modify/delete HTTP endpoints on `/api/audit-events`. However, a privileged administrator with direct host OS filesystem access to the SQLite file could still alter or delete rows.
- **No Built-In SIEM / WORM Forwarding:** For compliance regimes requiring tamper-evident or immutable audit records, operators must ship audit logs off-host to an external append-only SIEM or WORM archive.

---

## 5. Transport, Network & Deployment Limitations

- **No Built-In TLS Termination:** Express listens on plain HTTP (`0.0.0.0:$PORT`). Pilot and production deployments **must** place SoVaEye behind a TLS-terminating reverse proxy with strict network/VPN access control.
- **No Container / Orchestration Packaging:** No `Dockerfile`, `docker-compose.yml`, or Kubernetes manifests are included or tested in this repository.
- **Controlled Assessment Scope:** Web/API scanners (`19/19`) and Enterprise Assessment modules (`60/60`) operate strictly in passive/read-only/offline-evidence modes. Live remote infrastructure adapters remain `2/11` executable (`https_rest_baseline`, `offline_evidence_bundle`) and `9/11` planned (`SSH`/`WinRM`/vendor remote protocols are not implemented).

---

## 6. Prerequisites Before Moving from `Pilot-Ready` to `Production-Ready`

1. Multi-user identity integration (OIDC/SAML SSO) with granular RBAC roles (`viewer`, `operator`, `admin`) and per-user attribution.
2. Managed relational database (PostgreSQL) with TLS connections, automated point-in-time recovery (PITR), and HA failover.
3. External secret manager / KMS integration replacing ephemeral memory secrets and plaintext env passcodes.
4. External SIEM / tamper-evident audit log forwarding and centralized metrics/alerting.
5. Tested container packaging, TLS reverse-proxy reference config, load/soak testing, and independent third-party penetration testing.
