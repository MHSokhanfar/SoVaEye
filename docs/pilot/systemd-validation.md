# SoVaEye v1.0.1 — Systemd Service & Lifecycle Validation Report

**Overall Status:** **`NOT EXECUTED`** *(Host container runs `/bin/bash ./start.sh` as PID 1; `systemctl` and `systemd-analyze` are not present.)*  
**Compensating Evidence:** Process-level `SIGTERM` graceful shutdown (`69 ms`), `SIGKILL` crash recovery (`31 ms`), and bootstrap-token removal restarts were directly validated on Debian 12 without `systemd`.

---

## 1. Environment Constraint Disclosure

Inspection of the test host confirmed:
- **PID 1:** `/bin/bash ./start.sh`
- **`systemctl`:** `NOT_AVAILABLE`
- **`systemd-analyze`:** `NOT_AVAILABLE`
- **`journalctl` / `journald`:** Not running as host init system
- **Host Reboot Test:** Not executable inside container runtime

Accordingly, all native `systemd` unit startup, `journald` log forwarding, cgroup resource limits, sandboxing directives, and OS-level reboot persistence checks remain strictly **`NOT EXECUTED`**.

---

## 2. Hardened Reference `sovaeye.service` Unit

Pilot operators deploying on native Linux VMs (Debian 12, Ubuntu 22.04/24.04 LTS, AlmaLinux 9) must deploy a least-privilege unit modeled on the repository deployment template (`deploy/systemd/sovaeye.service`):

```ini
[Unit]
Description=SoVaEye Enterprise Security Operations Platform
Documentation=https://internal.example.local/sovaeye/docs
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sovaeye
Group=sovaeye
WorkingDirectory=/opt/sovaeye
EnvironmentFile=/etc/sovaeye/sovaeye.env
ExecStart=/usr/bin/node /opt/sovaeye/node_modules/.bin/tsx /opt/sovaeye/server.ts
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s
KillSignal=SIGTERM

# Filesystem & Privilege Sandboxing
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictRealtime=true
ReadWritePaths=/var/lib/sovaeye /var/backups/sovaeye

# Resource Guardrails (Single-Node Baseline)
LimitNOFILE=65536
MemoryMax=2G
CPUQuota=300%

# Structured Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier=sovaeye

[Install]
WantedBy=multi-user.target
```

### Environment File Protection (`/etc/sovaeye/sovaeye.env`)
- Owner: `root:sovaeye`, mode `0640` (readable by `sovaeye`, never world-readable).
- Remove `SOVAEYE_BOOTSTRAP_TOKEN` from `/etc/sovaeye/sovaeye.env` immediately after initial Super Admin creation, then run `systemctl restart sovaeye`.

---

## 3. Pilot Host `systemd` Acceptance Checklist (To Be Executed on Customer VM)

Before declaring a pilot VM operationally accepted, the host administrator must execute and record:

1. **Static Unit Security Audit:**
   - `systemd-analyze verify /etc/systemd/system/sovaeye.service` (expect 0 errors).
   - `systemd-analyze security sovaeye.service` (confirm sandboxing exposure score and verify `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, and `UMask=0077`).
2. **Lifecycle & Graceful Shutdown:**
   - `systemctl enable --now sovaeye` -> verify `active (running)` and `/api/ready` HTTP `200`.
   - `systemctl stop sovaeye` -> confirm clean WAL checkpoint and exit code `0` within `TimeoutStopSec=30s`.
3. **Crash Auto-Recovery:**
   - `kill -9 $(systemctl show -p MainPID --value sovaeye)` -> confirm `systemd` restarts service after `RestartSec=5s`, `/api/ready` returns `200`, and audit log hash-chain remains `valid: true`.
4. **Log Hygiene (`journald`):**
   - `journalctl -u sovaeye -n 200 --no-pager` -> confirm structured logs emit without leaking `SOVAEYE_PROVIDER_SECRET_KEY`, `SOVAEYE_BOOTSTRAP_TOKEN`, session cookies, or plaintext credentials.
5. **Host Reboot Persistence:**
   - Reboot VM, verify `sovaeye.service` and reverse proxy auto-start cleanly and retain all persisted pilot records.
