# SoVaEye v1.0.0 — Stage 10B Systemd & Service Supervision Acceptance Report

**Product:** SoVaEye (`v1.0.0` baseline)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Live `systemd` Execution Status:** **`NOT TESTED`** *(Host container runs `start.sh` as PID 1; `systemctl` and `journalctl` are not installed)*

---

## 1. Scope & Honesty Boundary

Live `systemd` supervision, unit activation (`systemctl enable --now sovaeye`), `journald` log collection, crash-loop restarts (`Restart=on-failure`), and full host reboot recovery **could not be executed** in the validation environment because the host container does not boot `systemd` as PID 1 and does not include `systemctl` or `journalctl`.

Accordingly:
- **Live `systemd` / `journald` / host-reboot verification:** **`NOT TESTED`**
- **Static security & configuration audit of the documented `sovaeye.service` unit:** **COMPLETED (Audit Only — Not a Substitute for Live Host Testing)**
- **Direct Debian 12 process-group lifecycle testing (`SIGTERM` graceful drain & `SIGKILL` crash recovery):** **PASS (Historical Stage 10A Evidence)**

---

## 2. Live `systemd` Test Matrix

| Test ID | Verification Scenario | Result | Evidence / Limitation |
| --- | --- | --- | --- |
| `SYS-01` | Dedicated unprivileged user (`sovaeye`), `0700` state dirs, `0600` `/etc/sovaeye/sovaeye.env` | `NOT TESTED` (under `systemd`) | File mode enforcement (`0700`/`0600`) verified directly in Node/POSIX on Debian 12 (Stage 10A & `stage9k.securityHardening.test.ts`); `systemd` `User=`/`Group=` sandboxing requires customer Linux host test |
| `SYS-02` | `systemctl enable --now sovaeye` & `systemctl status sovaeye` | `NOT TESTED` | `systemctl` unavailable; PID 1 is `start.sh` |
| `SYS-03` | `systemctl restart sovaeye` & graceful `SIGTERM` drain | `NOT TESTED` (via `systemd`) | Direct `SIGTERM` graceful drain verified in Stage 10A (`UPGRADE_ROLLBACK_ACCEPTANCE_REPORT.md`): `/api/ready` flipped to `503`, `server.shutdown` audit recorded, SQLite WAL closed cleanly |
| `SYS-04` | `kill -9` (`SIGKILL`) automatic restart via `Restart=on-failure` | `NOT TESTED` (via `systemd`) | Direct `SIGKILL` crash + manual restart verified in Stage 10A: WAL replayed cleanly, `PRAGMA integrity_check` = `ok`, audit chain intact; automatic `systemd` respawn requires live `systemd` host |
| `SYS-05` | `journald` structured logging & zero secret leakage in journal output | `NOT TESTED` | `journalctl` unavailable; direct stdout/stderr inspection in Stage 10A confirmed zero secrets printed during startup/shutdown |
| `SYS-06` | Full OS reboot recovery (`WantedBy=multi-user.target`) | `NOT TESTED` | Container environment cannot perform OS reboot |
| `SYS-07` | Environment variable update + restart workflow | `NOT TESTED` (via `systemd`) | Verified directly via process restart in Stage 10A and `stage10b.deploymentOperations.test.ts` |

---

## 3. Static Audit of Documented `/etc/systemd/system/sovaeye.service`

Audited against the published unit file in `docs/delivery/CUSTOMER_DEPLOYMENT_GUIDE.md` (lines 100–124):

| Directive | Published Value | Audit Finding | Operational Impact / Recommendation |
| --- | --- | --- | --- |
| `Type` | `simple` | **OK** | Matches `tsx server.ts` foreground execution (no forking daemon). |
| `User` / `Group` | `sovaeye` / `sovaeye` | **OK** | Runs strictly unprivileged; prevents root execution. |
| `WorkingDirectory` | `/opt/sovaeye` | **OK** | Ensures relative static bundle resolution (`dist/`) and `package.json` lookup succeed. |
| `EnvironmentFile` | `/etc/sovaeye/sovaeye.env` | **OK** | Must remain `chmod 600` owned by `sovaeye:sovaeye` (or `root:sovaeye` `0640`). Never place secrets inline in `sovaeye.service`. |
| `ExecStart` | `/opt/sovaeye/node_modules/.bin/tsx /opt/sovaeye/server.ts` | **PASS (Verified Fix from Stage 10A `DEP-001`)** | Avoids spawning an intermediate `npm` wrapper process that can intercept `SIGTERM` or orphan the child Node process. |
| `KillMode` | `control-group` | **OK** | Ensures both the `tsx` supervisor and child Node.js process receive `SIGTERM` cleanly within the cgroup. |
| `Restart` / `RestartSec` | `on-failure` / `5` | **ADVISORY** | Good baseline; recommend adding `[Unit]` directives `StartLimitIntervalSec=300` and `StartLimitBurst=5` to prevent tight crash loops on permanent misconfiguration (e.g., corrupted env file or missing `SOVAEYE_PROVIDER_SECRET_KEY`). |
| `TimeoutStopSec` | `30` | **OK** | Safely exceeds SoVaEye's 4.5-second bounded worker drain + SQLite checkpoint shutdown sequence. |
| `NoNewPrivileges` | `true` | **OK** | Blocks privilege escalation via SUID/SGID binaries. |
| `PrivateTmp` | `true` | **OK** | Isolates `/tmp` namespace from other host services. |
| `ProtectSystem` | `strict` | **OK** | Mounts the entire filesystem read-only except explicitly allowlisted `ReadWritePaths`. |
| `ReadWritePaths` | `/var/lib/sovaeye` | **OK** | Strictly confines SQLite WAL writes (`data/`) and backup writes (`backups/`) to `/var/lib/sovaeye`. |
| Additional Hardening (Optional) | *(Not yet in unit)* | **RECOMMENDED FOR CUSTOMER HOSTS** | Consider adding `ProtectHome=true`, `ProtectKernelTunables=true`, `ProtectControlGroups=true`, `RestrictSUIDSGID=true`, `UMask=0077`, and `MemoryMax=1536M` during customer-host `systemd` validation. Note: do **not** enable `MemoryDenyWriteExecute=true` because V8 JIT in Node.js requires writable+executable JIT pages. |

---

## 4. Recommended Customer-Host `systemd` Acceptance Procedure

Before promoting a `systemd`-managed pilot host into customer operational use, execute the following 6 checks on the target Linux server (Debian 12, Ubuntu 22.04/24.04, or AlmaLinux 9):

1. Validate unit syntax: `sudo systemd-analyze verify /etc/systemd/system/sovaeye.service`
2. Verify confinement & permissions: confirm `sovaeye` cannot write to `/opt/sovaeye` or `/etc/sovaeye`, while SQLite WAL files inside `/var/lib/sovaeye/data` are created with `0600`.
3. Verify startup & readiness: `sudo systemctl enable --now sovaeye && curl -sf http://127.0.0.1:3000/api/ready`.
4. Verify graceful restart: `sudo systemctl restart sovaeye` and inspect `journalctl -u sovaeye -n 50 --no-pager` for clean drain and zero secret leakage.
5. Verify crash recovery: send `sudo kill -9 "$(systemctl show -p MainPID --value sovaeye)"`, confirm `systemd` respawns within `5s`, `/api/ready` returns `200`, and `POST /api/admin/health/run` reports SQLite `integrity_check = ok` and valid audit hash chain.
6. Verify full host reboot: reboot host, confirm `systemctl is-active sovaeye` returns `active`, and confirm previously created Super Admin login and assessment history persist intact.
