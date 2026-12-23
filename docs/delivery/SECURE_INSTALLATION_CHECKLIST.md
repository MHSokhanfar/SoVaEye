# SoVaEye v1.0.0 — Secure Installation Checklist

Verify every security hardening control during installation before admitting regular users.

| # | Security Control | Verification Requirement | Status |
| :---: | :--- | :--- | :---: |
| 1 | **Archive & Checksum Verification** | `sha256sum -c SHA256SUMS.txt` passes on both the outer tarball and unpacked package directory (plus GPG/Cosign signature verification once published). | [ ] |
| 2 | **Least-Privilege OS Account** | SoVaEye executes as dedicated non-root user `sovaeye` with `NoNewPrivileges=true` and `ProtectSystem=strict`. | [ ] |
| 3 | **Directory & File Permissions** | `/var/lib/sovaeye/data`, `/var/lib/sovaeye/backups`, and `/etc/sovaeye` have `0700` permissions; `/etc/sovaeye/sovaeye.env` has `0600` permissions. | [ ] |
| 4 | **Production Runtime Mode** | `NODE_ENV=production` is set; `SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS=true` and `SOVAEYE_ENABLE_SOURCE_BROWSER=false`. | [ ] |
| 5 | **SecretVault Key Provisioned** | `SOVAEYE_PROVIDER_SECRET_KEY` is a unique 32-byte random key (`openssl rand -hex 32`), stored outside SQLite and backed up in the organization's secret manager. | [ ] |
| 6 | **First-Run Setup Permanently Locked** | First-Run Super Admin onboarding completed (`GET /api/auth/status` reports `requiresBootstrap: false`; replay returns `409`). Keep `SOVAEYE_BOOTSTRAP_TOKEN` (`>= 16` chars) restricted in `0600` `/etc/sovaeye/sovaeye.env` for `v1.0.0` production startups. | [ ] |
| 7 | **TLS & Cookie Hardening** | Reverse proxy enforces HTTPS-only, sends `X-Forwarded-Proto: https`, and session cookies include `HttpOnly`, `Secure`, `SameSite=None; Partitioned` (protected by mandatory per-session `X-CSRF-Token`). | [ ] |
| 8 | **HTTP Security Headers Intact** | Response headers include `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Strict-Transport-Security`, plus reverse-proxy `X-Frame-Options: DENY` for standalone deployments. | [ ] |
| 9 | **Fail-Closed Egress Policies** | Outbound webhook, Splunk ES, and off-site S3 allowlists contain only explicitly approved hostnames/CIDRs (empty if unused). | [ ] |
| 10 | **RBAC Least Privilege** | Operational analysts, auditors, and viewers receive scoped roles rather than `Super Admin`. | [ ] |
| 11 | **Audit Logging Active** | Hash-chained audit log verification passes in **Administration → Audit & Governance**. | [ ] |
| 12 | **Baseline Backup Completed** | First verified online local backup created and validated in **Administration → Backup & Recovery**. | [ ] |
