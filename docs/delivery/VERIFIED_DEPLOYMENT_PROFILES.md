# SoVaEye v1.0.0 — Verified & Unverified Deployment Profiles

**Product:** SoVaEye (`v1.0.0` baseline)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Stage 10B Acceptance Verdict:** **`Cross-Platform Validation — Passed with Documented Limitations.`**

> **Strict Labeling Policy:** Only profiles backed by actual execution on the exact target stack are marked **VERIFIED**. Any operating system, daemon, proxy, or storage service not executed live in Stage 10A/10B is explicitly marked **UNVERIFIED (`NOT TESTED`)** and must not be represented as validated.

---

## 1. VERIFIED Deployment Profile (1 Profile Only)

### Profile V1 — Single-Node Debian 12 Pilot Behind Nginx TLS 1.2/1.3 Reverse Proxy *(Without Live `systemd` Verification)*

| Attribute | Verified Specification |
| --- | --- |
| **Profile Status** | **VERIFIED WITH LIMITATIONS** *(Live `systemd` PID 1 & host reboot remain `NOT TESTED`)* |
| **Release Artifact** | `release/sovaeye-1.0.0.tar.gz` (`sha256: d0b2d6ee621d6a2a635ada90e22ab16b5f15facd6732d7dccb9c6f2fae8fe68c`) |
| **Operating System** | `Debian GNU/Linux 12 (bookworm)` (`x86_64`) |
| **Runtime** | Node.js `v22.24.0`, Bun `1.4.5` (or npm `10.9.9`), `tsx` direct entrypoint |
| **Database & Storage** | Embedded SQLite WAL on local POSIX filesystem (`0700` data/backup dirs, `0600` DB & backup files) |
| **Reverse Proxy & TLS** | **Nginx `1.22.1` + OpenSSL `3.0.22`** terminating `TLSv1.2`/`TLSv1.3` with valid SAN cert, HTTP→HTTPS `301`, catch-all invalid-`Host` `return 444`, `client_max_body_size 2m`, `X-Frame-Options: DENY` |
| **Required App Env** | `NODE_ENV=production`, `PORT=3000`, `APP_URL=https://<fqdn>`, `SOVAEYE_TRUST_PROXY=loopback`, `SOVAEYE_DB_PATH`, `SOVAEYE_BACKUP_DIR`, `SOVAEYE_PROVIDER_SECRET_KEY` (64 hex), `SOVAEYE_BOOTSTRAP_TOKEN` (retained in `0600` env for `v1.0.0`; safely removable post-setup in candidate `v1.0.1`), `SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS=true`, `SOVAEYE_ENABLE_SOURCE_BROWSER=false` |
| **Verified Controls** | Clean-room unpack & install, 724 checksum verification, IAM/RBAC, CSRF/Origin checks, `HttpOnly; Secure` cookies, HSTS/CSP/nosniff headers, local backup/restore & corruption refusal, upgrade/rollback, `SIGTERM` drain & `SIGKILL` WAL recovery, Desktop & Mobile Chromium UI rendering |
| **Known Limitations** | (1) Live `systemd`/`journald`/host reboot not tested in sandbox; (2) In untouched `v1.0.0`, keep Node bound strictly to `127.0.0.1:3000` behind Nginx because of `OPS-10B-01` (remediated in candidate `v1.0.1`); (3) In untouched `v1.0.0`, retain `SOVAEYE_BOOTSTRAP_TOKEN` in `0600` env file across restarts (`DEP-002`, remediated in candidate `v1.0.1`); (4) Off-site S3 verified only against isolated local TLS 1.3 + SigV4 server (live AWS S3/MinIO `NOT TESTED`). |

---

## 2. UNVERIFIED Deployment Profiles (`NOT TESTED` — Pending Customer Host Validation)

The following target profiles are architecturally intended for enterprise Linux pilots, **have NOT been executed in Stage 10A/10B**, and **must NOT be treated as validated** until executed on a real customer or lab VM:

| Profile ID | Target Stack | Status | Missing Validation |
| --- | --- | --- | --- |
| **Profile U1** | **Debian 12 + `systemd` (`sovaeye.service`) + Nginx TLS** | **UNVERIFIED (`NOT TESTED`)** | Live `systemctl enable/start/restart`, `SIGKILL` auto-respawn, `journald`, full host reboot |
| **Profile U2** | **Ubuntu Server 22.04 LTS + `systemd` + Nginx TLS** | **UNVERIFIED (`NOT TESTED`)** | Full clean-room Ubuntu 22.04 LTS install, runtime, proxy, `systemd`, and reboot validation |
| **Profile U3** | **Ubuntu Server 24.04 LTS + `systemd` + Nginx TLS** | **UNVERIFIED (`NOT TESTED`)** | Full clean-room Ubuntu 24.04 LTS install, runtime, proxy, `systemd`, and reboot validation |
| **Profile U4** | **AlmaLinux 9 (SELinux Enforcing) + `systemd` + Nginx/Apache TLS** | **UNVERIFIED (`NOT TESTED`)** | Full clean-room AlmaLinux 9 install, SELinux policy/labeling verification, proxy, `systemd`, and reboot |
| **Profile U5** | **Any Linux + Apache HTTP Server (`mod_proxy` + `mod_ssl`)** | **UNVERIFIED (`NOT TESTED`)** | Live Apache TLS termination, header forwarding, cookie/CSRF round-trip, invalid `Host` rejection |
| **Profile U6** | **Any Linux + Live External S3 Off-Site DR (AWS S3 / MinIO / Ceph RGW)** | **UNVERIFIED (`NOT TESTED`)** | Live external bucket capability check, upload, read-back SHA-256 verification, and full DR restore drill |

---

## 3. Explicitly Unsupported Architectures (Do Not Deploy)

- Multi-node active-active or active-passive clustering sharing SQLite
- Hosting SQLite WAL files on NFS, SMB/CIFS, EFS, or distributed filesystems
- Direct public internet exposure without a hardened TLS 1.2/1.3 reverse proxy and corporate VPN/network ACLs
- External SQL databases (PostgreSQL, MySQL, SQL Server) — not implemented in `v1.0.0`
- Production deployment claiming live vendor certification (`0/11` external vendor environments validated)
