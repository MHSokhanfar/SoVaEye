# SoVaEye Linux Security Assessment — Stage 8C.2 (10/10 Operational Offline Modules)

## Scope & Honest Implementation Status

Stage 8C.2 completes the **Linux Security** assessment domain by implementing the remaining five planned Linux modules on top of Stage 8C.1, bringing the Linux domain to **10 / 10 genuinely operational modules** for **offline evidence bundle execution only**.

- **Implemented Enterprise Assessment Modules**: `10 / 60` (all 10 Linux Security catalog modules)
  - Stage 8C.1 (5 modules): `linux_sshd_hardening`, `linux_sudoers_privilege_escalation`, `linux_kernel_sysctl_hardening`, `linux_pam_password_account_aging`, `linux_host_firewall_posture`
  - Stage 8C.2 (5 modules): `linux_mac_selinux_apparmor`, `linux_auditd_logging_coverage`, `linux_filesystem_permissions_suid`, `linux_package_security_updates`, `linux_systemd_service_exposure`
- **Remaining Planned Enterprise Assessment Modules**: `50 / 60` (`0` partial, `0` unsupported)
- **Execution Method Support (All 10 Linux Modules)**:
  - `offline`: **Supported** (`sovaeye.linux.offline_bundle` JSON `v1.0.0` and `v1.1.0`, max 512 KB, parsed through Stage 8A hardened `validateAndParseOfflineSnapshot`)
  - `remote` (SSH): **Planned** (blocked fail-closed with HTTP `501 EXECUTION_METHOD_NOT_IMPLEMENTED`)
  - `agent`: **Planned** (blocked fail-closed with HTTP `501 EXECUTION_METHOD_NOT_IMPLEMENTED`)

## Supported Linux Distribution Matrix

| Distribution | Supported Versions | Distro Family | Default Expected MAC Framework |
|---|---|---|---|
| Ubuntu LTS | `20.04`, `22.04`, `24.04` | `debian_family` | AppArmor |
| Debian | `11`, `12` | `debian_family` | AppArmor |
| RHEL / Rocky Linux / AlmaLinux | `8`, `9` | `rhel_family` | SELinux |
| SUSE Linux Enterprise Server (SLES) | `15` | `suse_family` | AppArmor |

Bundles from unsupported Linux distributions or versions are explicitly flagged (`supportedDistribution: false`), emit informational warnings, and mark distro-specific controls (such as PAM stack layout, expected MAC baseline, or distribution EOL lifecycle) as `not_assessed` rather than silently assuming Ubuntu or RHEL defaults.

## Read-Only Offline Evidence Collector (`v1.1.0`) & Schema Evolution

Script: `collectors/linux/sovaeye-linux-collector.sh` (`COLLECTOR_VERSION=1.1.0`, `SCHEMA_VERSION=1.1.0`)

```bash
# Run on the target Linux host (root recommended for sshd -T, /etc/sudoers, /etc/shadow metadata counts,
# auditctl/auditd rules, SUID/SGID scan, and nft/iptables rulesets)
sudo bash collectors/linux/sovaeye-linux-collector.sh --output /tmp/linux-host-bundle.json
```

### Schema Backward Compatibility (`v1.0.0` & `v1.1.0`)

- `src/infrastructure/modules/linux/bundleSchema.ts` accepts both `schemaVersion: "1.0.0"` (Stage 8C.1) and `schemaVersion: "1.1.0"` (Stage 8C.2).
- Existing `v1.0.0` bundles continue to execute all 5 Stage 8C.1 modules cleanly.
- Running a Stage 8C.2 module against a `v1.0.0` bundle that lacks the new `modules.mac` / `modules.auditd` / `modules.filesystem` / `modules.packages` / `modules.systemd` sections fails safely with `insufficient_evidence` (`MISSING_REQUIRED_EVIDENCE`) — never `PASS`.

### Collector & Ingestion Safety Properties

- **Strictly read-only**: Never mutates system configuration, services, users, packages, or firewall rules; never executes commands referenced inside sudoers; never refreshes package repositories over the network (uses strictly offline/cached package metadata).
- **Zero secret or private-key collection**:
  - Never prints or collects `/etc/shadow` password hashes (only collects numeric aging/empty-password counts via `awk` without ever emitting `$2`, and metadata-only `stat` permissions/ownership).
  - Never reads SSH private keys (`/etc/ssh/ssh_host_*_key`) — uses `safe_stat_only` to emit numeric mode/uid/gid metadata only.
  - Strips inline URL credentials (`scheme://user:pass@host`) from package repository configuration files (`/etc/apt/sources.list*`, `/etc/yum.repos.d/*`, `/etc/zypp/repos.d/*`) before writing JSON.
- **Defensive ingestion scrubbing**: Both `src/infrastructure/modules/linux/bundleSchema.ts` and `src/infrastructure/credentialManager.ts` additionally detect and redact any accidentally included shadow crypt hashes (`$6$`, `$y$`, `$5$`, `$1$`, `$2b$`), PEM private key blocks/headers, and inline URL credentials during import and finding normalization.
- **Symlink, timeout & size protection**: Refuses symlinks (`SYMLINK_REJECTED`), bounds individual file reads (24 KB), command outputs (32 KB), per-command timeouts (`5s` standard, `8s` bounded `find -xdev` SUID/SGID scan across standard mount prefixes), unit/item counts, and total bundle size (512 KB enforced by Stage 8A `offlineSnapshotTransport.ts`).
- **Explicit collection errors**: Missing binaries, timeouts, or insufficient privileges record structured entries in `collectionErrors[]` and never translate into `PASS` findings.

## All 10 Implemented Linux Modules & Check Coverage

| # | Module ID | Required Evidence ID | Key Checks, Semantics & Refinements |
|---|---|---|---|
| 1 | `linux_sshd_hardening` | `linux_sshd_effective_config` | OpenSSH first-match-wins `Include` parser, `sshd -T` vs file conflict detection (`insufficient_evidence`), `sshd -t` syntax validation, **always warns (`LNX-SSH-MATCH`) when `Match` blocks exist** (noting `sshd -T` reflects only the collector execution context, not per-user/per-address overrides), version-aware `Protocol` (`not_applicable` on OpenSSH ≥ 7.4), `PermitRootLogin`, `PermitEmptyPasswords`, `PasswordAuthentication`, `PubkeyAuthentication`, `MaxAuthTries`, `LoginGraceTime`, `X11Forwarding`, `AllowTcpForwarding`, `ClientAliveInterval/CountMax`, and OpenSSH-version-contextualized crypto checks (`Ciphers`/`MACs`/`KexAlgorithms`). |
| 2 | `linux_sudoers_privilege_escalation` | `linux_sudoers_policy` | Conservative line-continuation/alias/rule parser (unparseable grammar flagged `insufficient_evidence`), ownership (`0:0`) & mode (`0440`/`0400`) validation, `visudo -c`, `NOPASSWD: ALL` & scoped `NOPASSWD`, wildcard specs, **differentiated risky-binary findings (`LNX-SUDO-007`)** separating unconstrained shells/editors/interpreters or wildcard commands (`High` `fail`) from argument-constrained elevated utilities (`Medium` `warning`, explicitly noting binary name alone does not confirm escalation), `!env_reset`/`env_keep`/`SETENV`, and `Defaults` (`use_pty`, `logfile`, `env_reset`, `secure_path`). |
| 3 | `linux_kernel_sysctl_hardening` | `linux_sysctl_values` | Evaluates runtime `/proc/sys` values against persistent `/etc/sysctl.conf`, `/etc/sysctl.d/*.conf`, and `/usr/lib/sysctl.d/*.conf` files; detects runtime-vs-persistent reboot-regression drift (`warning`); honors `isRouterOrContainerNode`, `ipv6Disabled`, kernel version (`unprivileged_bpf_disabled` ≥ 4.4), and optional LSM availability (`yama.ptrace_scope` → `not_assessed`). |
| 4 | `linux_pam_password_account_aging` | `linux_pam_login_defs` | Distro-family PAM layout awareness (`common-password`/`common-auth` vs `system-auth`/`password-auth`), **`LNX-PAM-ORDER` stack-order validation** (`pam_unix.so` before `pam_pwquality`/`pam_pwhistory` or before `pam_faillock preauth` → `High` `fail`), **`LNX-PAM-NULLOK` warning**, **RHEL `system-auth` vs `password-auth` consistency check (`LNX-PAM-CONSISTENCY`)**, `pam_pwquality` + `pwquality.conf` conflict detection, `pam_pwhistory`, password hashing (`yescrypt`/`sha512` vs `md5`), `pam_faillock`, `/etc/login.defs`, `/etc/default/useradd` `INACTIVE`, and metadata-only existing-account aging counts. |
| 5 | `linux_host_firewall_posture` | `linux_firewall_ruleset` | Distinguishes active runtime frameworks (`nftables`, `iptables`, `firewalld`, `ufw`) from installed-but-stopped binaries, **recognizes `firewalld (nftables backend)` and `ufw (iptables-nft/netfilter backend)` cleanly without false conflict findings**, checks true conflicting managers, default inbound policy (`DROP`/`REJECT` vs `ACCEPT`), broad accept rules, unrestricted management-port rules (**explicitly noting local host rules only — external perimeter/security groups are out of scope**), and boot persistence. |
| 6 | `linux_mac_selinux_apparmor` | `linux_mac_status` | Distro-aware MAC evaluation (SELinux expected on RHEL/Rocky/AlmaLinux; AppArmor expected on Ubuntu/Debian/SLES; `not_assessed` for unsupported distros), runtime vs persistent SELinux mode (`getenforce` vs `/etc/selinux/config`, flagging enforcing-vs-permissive/disabled drift), AppArmor loaded/enforced/complain profile coverage and unconfined network processes (`aa-status`), and SELinux unconfined daemon/service context inspection. |
| 7 | `linux_auditd_logging_coverage` | `linux_auditd_config` | Evaluates `auditd` service active + boot-enabled state, kernel audit runtime status (`auditctl -s` enabled `1`/`2` vs `0`), persistent vs active audit rules coverage across CIS-aligned domains (identity/auth files, sudoers/privilege escalation, MAC policy edits, login/session logs, time/clock changes, kernel modules, privileged execs), audit immutability (`-e 2`), disk-space/failure handling (`max_log_file_action`, `space_left_action`, `admin_space_left_action`), and local/remote syslog forwarding (`rsyslog` / `journald` / `audisp`). |
| 8 | `linux_filesystem_permissions_suid` | `linux_file_permissions_manifest` | Strictly metadata-only (`stat`) verification of `/etc/passwd`, `/etc/group`, `/etc/shadow` (`0640`/`0600`/`0000` root/shadow), `/etc/gshadow`, SSH host private key permissions (`0600`/`0640`, never reading key content), cron directories, world-writable directories missing the sticky bit (`+t`), world-writable sensitive files, non-baseline SUID/SGID binaries (with explicit truncation disclosure if bounded scan capped), and temporary/volatile mount options (`noexec`, `nosuid`, `nodev` on `/tmp`, `/var/tmp`, `/dev/shm`). |
| 9 | `linux_package_security_updates` | `linux_package_posture` | Offline/cached package manager posture (`apt`/`dpkg` on Debian/Ubuntu, `dnf`/`yum`/`rpm` on RHEL family, `zypper`/`rpm` on SLES), supported distribution EOL lifecycle detection (e.g., Ubuntu 18.04 / Debian 10 / CentOS 7 → `fail`; unsupported/unknown distro → `not_assessed`), repository GPG signature verification (`gpgcheck=0` / `trusted=yes` / `AllowUnauthenticated` → `High` `fail`), pending security update count & package list (explicitly warning when offline metadata cache is stale or unrefreshed), reboot-required & running-vs-installed kernel version mismatch, and automatic security update configuration (`unattended-upgrades` / `dnf-automatic`). |
| 10 | `linux_systemd_service_exposure` | `linux_systemd_units` | Audits enabled/active systemd units for legacy insecure cleartext daemons (`telnet`, `rsh`, `rlogin`, `rexec`, `vsftpd`, `tftp`, `xinetd`, `ypserv`, `avahi-daemon`, `cups`), inspects listening network sockets (`ss -tulnp` / `netstat`) bound to wildcard `0.0.0.0`/`[::]` with explicit note that external firewall reachability is not verified, and evaluates systemd unit sandboxing directives (`NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, `PrivateTmp`, `ProtectKernelTunables`, `RestrictAddressFamilies`, `CapabilityBoundingSet`, non-root `User`) on network-facing services. |

## API Endpoints

- `POST /api/infrastructure/modules/validate-offline-bundle` (Operator Bearer token required): Validates `sovaeye.linux.offline_bundle` JSON (`v1.0.0` or `v1.1.0`) through Stage 8A safety checks and returns detected Linux distribution, kernel, architecture, SHA-256, available sections across all 10 Linux modules, secret-redaction status, and collection error counts.
- `POST /api/infrastructure/modules/:id/execute` (Operator Bearer token required): Executes any of the 10 implemented Linux modules with explicit read-only authorization (`operationMode: "read_only"`, non-expired `expiresAt`, matching `targetScope`) using either a saved `profileId` or a validated `offlineTarget` when `executionMethod === "offline"`. Planned modules (`50 / 60`) and unsupported execution methods (`remote`, `agent`) remain fail-closed with HTTP `501`.

## Known Offline Assessment Limitations

1. **Point-in-time snapshot**: Offline bundles reflect host state at `collectedAt`; bundles older than 24 hours emit a staleness warning.
2. **Local host visibility only**: Firewall rules and wildcard listeners reflect local host configuration and cannot verify upstream cloud security groups, VPC NACLs, or perimeter firewalls.
3. **Offline package metadata cache**: Pending security updates reflect the target host's locally cached apt/dnf/zypper metadata because the collector strictly forbids network writes/refreshes.
4. **Root privilege coverage**: Running the collector without root prevents reading restricted files (`/etc/sudoers`, `/etc/audit/rules.d/`, `sshd -T`, `nft list ruleset`, `aa-status`); missing sections are reported as `collection_error` or `insufficient_evidence`, never `PASS`.
