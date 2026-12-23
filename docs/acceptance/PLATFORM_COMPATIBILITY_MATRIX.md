# SoVaEye v1.0.0 — Platform Compatibility Matrix

**Product:** SoVaEye (`v1.0.0`)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**External Vendor Appliance Validation:** `0/11` live commercial vendor environments validated  
**Baseline Release Package Tested:** `release/sovaeye-1.0.0.tar.gz` (SHA-256: `d0b2d6ee621d6a2a635ada90e22ab16b5f15facd6732d7dccb9c6f2fae8fe68c`, untouched Stage 9M artifact)

---

## 1. Host Environment & Virtualization Capability Disclosure

Independent deployment validation was executed inside the available Linux container host. Before running tests, host OS, runtime versions, and OS-virtualization capabilities were audited directly:

| Dimension | Verified Value |
| :--- | :--- |
| **Available Validation OS** | `Debian GNU/Linux 12 (bookworm)` (`Linux 4.19.0-gvisor x86_64`) |
| **Node.js Runtime** | `v22.24.0` |
| **npm Runtime** | `10.9.9` |
| **Bun Runtime** | `1.4.5` |
| **Headless Browser** | Chromium (`playwright-cli` / `/ms-playwright`) |
| **Container / VM / Init Tools** | `docker`, `podman`, `lxc`, `systemd-nspawn`, `systemctl`, `qemu-system-x86_64` — **NOT INSTALLED** |

Because container/VM/systemd runtimes are unavailable in this environment, **Ubuntu Server 22.04 LTS**, **Ubuntu Server 24.04 LTS**, **AlmaLinux 9**, live `systemd` supervision, and live TLS reverse-proxy termination could not be executed locally and are recorded honestly as **`NOT TESTED`** below. No target platform was simulated or substituted.

---

## 2. Operating System & Runtime Compatibility Matrix

| Target Platform | Architecture | Runtime Verified | Execution Method | Status | Key Findings & Notes | Residual Risk |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **Debian GNU/Linux 12 (Bookworm)** | `x86_64` | Node.js `v22.24.0`, Bun `1.4.5`, npm `10.9.9` | Isolated `/tmp` clean-room unpack of untouched `release/sovaeye-1.0.0.tar.gz` (`NODE_ENV=production`) + live HTTP API, SQLite WAL, process signal, and Chromium desktop/mobile tests | **PASS WITH LIMITATIONS** | All 29 live API/process/SQLite checks + 14 desktop/mobile browser views passed when launched via `./node_modules/.bin/tsx server.ts` and retaining `SOVAEYE_BOOTSTRAP_TOKEN` in `0600` env (`DEP-001`, `DEP-002`). | `DEP-001` (`node server.ts` fails; `tsx` required) and `DEP-002` (bootstrap token required on production restart) documented with verified workarounds; `systemd` not tested on this host. |
| **Ubuntu Server 22.04 LTS** | `x86_64` / `arm64` | Expected Node.js `22.x` LTS | Not executed (no Ubuntu 22.04 VM/container available in host environment) | **NOT TESTED** | Package has zero native C++ addons (`node:sqlite` built into Node 22); requires independent customer/lab clean-room validation prior to pilot on Ubuntu 22.04. | OS-specific glibc/Node 22 packaging, `systemd` sandboxing (`ProtectSystem=strict`), AppArmor, and firewall defaults unverified on Ubuntu 22.04. |
| **Ubuntu Server 24.04 LTS** | `x86_64` / `arm64` | Expected Node.js `22.x` LTS | Not executed (no Ubuntu 24.04 VM/container available in host environment) | **NOT TESTED** | Requires independent clean-room validation on Ubuntu 24.04 LTS VM/host before approving Ubuntu 24.04 pilot rollout. | Ubuntu 24.04 AppArmor/systemd defaults and Node 22 repo installation unverified. |
| **AlmaLinux 9** | `x86_64` / `arm64` | Expected Node.js `22.x` LTS | Not executed (no AlmaLinux 9 VM/container available in host environment) | **NOT TESTED** | Requires independent clean-room validation on AlmaLinux 9 VM/host before approving RHEL-family pilot rollout. | SELinux enforcing policies on `/opt/sovaeye`, `/var/lib/sovaeye`, and Nginx reverse proxy loopback (`httpd_can_network_connect`) unverified. |

---

## 3. Operational Infrastructure & Component Compatibility Matrix

| Component / Layer | Scope in v1.0.0 | Environment | Actual Execution Method | Expected Result | Observed Result | Status | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **Embedded Database** | SQLite 3 via built-in `node:sqlite` (WAL mode) | Debian 12, Node `v22.24.0` | Clean-room init, online backup, atomic restore, `SIGTERM`, `SIGKILL` recovery | `PRAGMA journal_mode = wal`, `PRAGMA integrity_check = ok` | Verified `wal` and `ok` across normal boot, restore, and `SIGKILL` crash recovery | **PASS** | Single-node local POSIX SSD only; NFS/SMB strictly unsupported. |
| **Dependency Lockfile Workflow** | `bun install --frozen-lockfile` | Debian 12, Bun `1.4.5` | Clean-room `bun install --frozen-lockfile` inside unpacked release tarball | Reproducible install matching bundled `bun.lock` | 256 packages installed cleanly with `0` audit vulnerabilities | **PASS** | `tsx` is in `devDependencies` (`DEP-001`); installing with `--omit=dev` or `--production` breaks startup in `v1.0.0`. |
| **Server Entrypoint (`tsx`)** | `./node_modules/.bin/tsx server.ts` | Debian 12, Node `v22.24.0` | Live startup in `NODE_ENV=production` | `/api/health` (`200`) and `/api/ready` (`200`) | Started cleanly; `SIGTERM` exited `0`; process-group `SIGKILL` recovered cleanly | **PASS** | Process manager must signal the full process group (`KillMode=control-group`, `DEP-005`). |
| **Server Entrypoint (`node server.ts`)** | Direct Node 22 TypeScript strip-types | Debian 12, Node `v22.24.0` | Direct invocation `node server.ts` on unpacked tarball | Start cleanly or report explicit incompatibility | Failed with `ERR_MODULE_NOT_FOUND` on extensionless `'./database'` import in `src/ops/index.ts` | **FAIL** | Confirmed finding `DEP-001`. Workaround (`./node_modules/.bin/tsx server.ts`) documented across deployment guides; compile JS entrypoint or promote `tsx` in `v1.0.1`. |
| **Desktop & Mobile Browsers** | Chromium Desktop (`1440×900`) & Mobile (`390×844`) | Debian 12 + Headless Chromium | Live `playwright-cli` walkthrough against clean-room `http://localhost:3103–3105` (`NODE_ENV=production`) | Zero console/page/5xx errors, zero horizontal overflow, full First-Run Setup Wizard + 14 views + Sign Out | `0` console errors, `0` page errors, `0` 5xx responses, `0` horizontal overflows across 14 views, dark/light theme verified | **PASS** | Firefox, Safari, and Edge not directly tested in this container. |
| **Systemd Service Unit** | `/etc/systemd/system/sovaeye.service` | Host without `systemd` | Static unit inspection only (`systemctl` unavailable) | Service starts, restarts, and stops cleanly under `ProtectSystem=strict` | Unit template corrected for `tsx` + `KillMode=control-group`, not executed on live `systemd` | **NOT TESTED** | Must be verified on target Ubuntu 22.04/24.04 or AlmaLinux 9 pilot host prior to go-live. |
| **TLS Reverse Proxy (Nginx/Caddy/Envoy)** | TLS 1.2/1.3 + `X-Forwarded-Proto: https` | Host without reverse proxy | Tested `X-Forwarded-Proto: https` header handling directly against Express (`HSTS` emitted) | Full TLS termination, `HSTS`, cookie preservation, `X-Frame-Options: DENY` | Express emitted `Strict-Transport-Security` when `X-Forwarded-Proto: https` supplied; live Nginx/Caddy/Envoy termination not executed | **NOT TESTED** | Must verify real TLS proxy config and `X-Frame-Options: DENY` injection in customer pilot staging. |
| **Commercial Infrastructure Adapters (11/11)** | Firewall / Network / Identity / Cloud / Endpoint adapters | Offline Simulation + Unit/Mock | Unit/loopback + Offline Simulation Lab (`POST /api/simulation/runs` `201`) | Clear separation of offline simulation vs live vendor validation | `11/11` implemented/unit/simulated; `0/11` real vendor appliances validated | **NOT TESTED** *(Live Vendors)* | Live commercial vendor compatibility remains `0/11`; explicitly disclosed to pilot customers. |

---

## 4. Explicitly Unsupported Configurations in v1.0.0

- Multi-node active-active or active-passive clustering / horizontal scaling
- External RDBMS backends (PostgreSQL, MySQL, MariaDB, SQL Server)
- Network filesystems (NFS, SMB/CIFS, EFS) hosting SQLite WAL database files
- Native enterprise SSO (SAML 2.0, OIDC, LDAP) or hardware MFA/WebAuthn
- Claiming live certification against external commercial security appliances (`0/11` validated)
