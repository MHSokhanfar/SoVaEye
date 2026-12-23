# SoVaEye v1.0.0 — Enterprise Platform & Infrastructure Deployment Matrix

**Product:** SoVaEye (`v1.0.0` untouched Stage 9M baseline; candidate `v1.0.1` patches tracked separately)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**External Vendor Appliance Validation:** `0/11` live commercial vendor environments validated

---

## 1. Operating System & Runtime Support Matrix

| Platform / Component | Version / Scope | Validation Status | Evidence Type | Required Customer Pre-Pilot Action |
| --- | --- | --- | --- | --- |
| **Debian 12 (`bookworm`) x86_64** | Node.js `v22.24.0`, npm `10.9.9`, Bun `1.4.5`, embedded SQLite WAL | **PASS WITH LIMITATIONS** | Actual live clean-room execution (Stage 10A + Stage 10B) on untouched `release/sovaeye-1.0.0.tar.gz` | Validate live `systemd` unit & reboot recovery on target customer host |
| **Ubuntu Server 22.04 LTS** | Node.js `>= 22.0.0` | **`NOT TESTED`** | Unavailable in validation sandbox | Customer must run Stage 10A/10B clean-room acceptance checklist on target VM before pilot sign-off |
| **Ubuntu Server 24.04 LTS** | Node.js `>= 22.0.0` | **`NOT TESTED`** | Unavailable in validation sandbox | Customer must run Stage 10A/10B clean-room acceptance checklist on target VM before pilot sign-off |
| **AlmaLinux 9** | Node.js `>= 22.0.0` (SELinux Enforcing) | **`NOT TESTED`** | Unavailable in validation sandbox | Customer must validate clean-room install, SELinux booleans/contexts (`httpd_can_network_connect`, `/var/lib/sovaeye`), and `systemd` |
| **Windows / macOS Server Production** | Any | **UNSUPPORTED** | POSIX `0700`/`0600` confinement & Linux pilot architecture only | Do not deploy as production/pilot server |

---

## 2. Infrastructure Boundary & Operations Matrix

| Infrastructure Layer | Target | Validation Status | Evidence Type | Notes / Limitations |
| --- | --- | --- | --- | --- |
| **Reverse Proxy & TLS** | **Nginx `1.22.1` + OpenSSL `3.0.22` (TLS 1.2/1.3)** | **PASS** *(with `OPS-10B-01` fixed in candidate `v1.0.1`)* | Actual live Nginx + OpenSSL execution (`PRX-01`–`PRX-08`) against untouched `v1.0.0` | Require `SOVAEYE_TRUST_PROXY=loopback` (or exact proxy hop/CIDR), `APP_URL=https://...`, `X-Forwarded-Proto: https`, `X-Frame-Options: DENY`, catch-all invalid-`Host` `return 444` |
| **Reverse Proxy & TLS** | **Apache HTTP Server (`httpd`/`apache2`)** | **`NOT TESTED`** | Not installed in validation sandbox | Must be validated on customer host before deployment |
| **Reverse Proxy & TLS** | **Caddy / HAProxy / Envoy** | **`NOT TESTED`** | Not installed in validation sandbox | Must satisfy identical TLS 1.2/1.3, header forwarding, and `client_max_body_size` contract |
| **Service Supervision** | **Linux `systemd` (`sovaeye.service`) + `journald` + Reboot** | **`NOT TESTED`** *(Static unit audit completed)* | Container PID 1 is `start.sh`; no `systemctl`/`journalctl` | Direct Debian 12 `SIGTERM`/`SIGKILL` recovery passed in Stage 10A; live `systemd` & reboot require customer host test |
| **Database Engine** | **Embedded SQLite WAL (Local SSD POSIX)** | **PASS** | Stage 10A + Stage 10B live & automated tests | Local POSIX SSD only; **NFS / SMB / EFS / multi-writer clustering strictly unsupported** |
| **Off-Site Backup (S3 Protocol)** | **S3-Compatible HTTPS TLS 1.3 + AWS SigV4 (Isolated Local Server)** | **PASS (Protocol Validation Only)** | Live API/SSRF/SecretVault (`S3-01`–`S3-04`) + isolated local TLS 1.3/SigV4 server (`S3-05`–`S3-11`) | Verified TLS CA rejection, SigV4 auth, retry recovery, corruption refusal, rotation, and full restore |
| **Off-Site Backup (Live Cloud/Hosted)** | **AWS S3 / MinIO / Ceph RGW / Cloudflare R2** | **`NOT TESTED`** | No external credentials or MinIO binary in sandbox | Customer must run `test-connection`, replication, and 1 DR restore drill against their bucket |
| **Commercial Infrastructure Adapters** | **11 Vendor Adapters** (AD, Azure/M365, Linux/Windows, VMware, K8s, Network, IdP, Storage, Splunk, Slack) | **`0/11` Live Vendor Validated** | Automated unit/mock/offline-bundle tests only | Offline bundle evaluation works; live vendor APIs remain customer-pilot validation items |

---

## 3. Version Comparison: Untouched `v1.0.0` vs. Candidate `v1.0.1` Patches

| Capability / Behavior | Untouched `release/sovaeye-1.0.0.tar.gz` | Candidate `v1.0.1` (Repository Code) |
| --- | --- | --- |
| Stage 9M SHA-256 Baseline Integrity | `d0b2d6ee...` (Preserved Untouched) | Not yet packaged as a new release tarball |
| Spoofed `X-Forwarded-Proto: https` with `SOVAEYE_TRUST_PROXY=false` | Emits HSTS over plain HTTP (**`OPS-10B-01`**) | Ignored unless `SOVAEYE_TRUST_PROXY` is enabled (Verified PASS) |
| Removing `SOVAEYE_BOOTSTRAP_TOKEN` post-setup in `NODE_ENV=production` | Refuses restart unless `SOVAEYE_OPERATOR_PASSCODE` is set (`DEP-002` / **`OPS-10B-02`**) | Boots cleanly on initialized DBs while failing closed on fresh/wiped DBs (Verified PASS) |
| Post-setup `CFG_BOOTSTRAP_TOKEN_LINGERING` advice in production | Suppressed unless passcode set | Actively advises removal once setup is locked (Verified PASS) |
