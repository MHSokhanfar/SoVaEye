# SoVaEye Enterprise — Security Hardening Guide

> **Target Architecture:** Single-Node Node.js + Embedded SQLite WAL (`Enterprise Pilot-Ready`)

---

## 1. Mandatory Production Environment Configuration

Set these variables securely via your host secret manager, systemd `EnvironmentFile` (`0600`), or container secret store (never commit `.env` files to source control):

```bash
NODE_ENV=production
APP_URL=https://sovaeye.example.internal
SOVAEYE_ALLOWED_ORIGINS=https://sovaeye.example.internal
SOVAEYE_TRUST_PROXY=1

# Mandatory 32-byte AES-256-GCM master key (generate: openssl rand -hex 32)
SOVAEYE_PROVIDER_SECRET_KEY=<64-hex-chars>

# Mandatory in production prior to first-run onboarding (generate: openssl rand -hex 24)
SOVAEYE_BOOTSTRAP_TOKEN=<48-hex-chars>

# Dedicated service-owned paths with 0700 directory permissions
SOVAEYE_DB_PATH=/var/lib/sovaeye/db/sovaeye.sqlite
SOVAEYE_BACKUP_DIR=/var/lib/sovaeye/backups
```

### Post-Onboarding Cleanup
Once the initial Super Admin account is created through the First-Run Setup Wizard (or CLI bootstrap), **unset and remove `SOVAEYE_BOOTSTRAP_TOKEN`** from the environment configuration so it cannot linger in process metadata.

---

## 2. Reverse Proxy & TLS Termination (Required for Pilot/Enterprise Use)

SoVaEye listens on HTTP internally (`0.0.0.0:3000`). Always place it behind a TLS-terminating reverse proxy (Nginx, Envoy, Caddy, or enterprise ALB/load balancer):

1. **Bind / Firewall Port 3000:** Restrict port `3000` to loopback or the reverse proxy's private subnet so external callers cannot bypass the proxy or forge `X-Forwarded-*` headers.
2. **Enforce TLS 1.2+:** Use strong AEAD ciphers and valid enterprise PKI / ACME certificates.
3. **Pass Canonical Proxy Headers:**
   - `X-Forwarded-Proto: https` (triggers `Secure` cookies and `Strict-Transport-Security` header)
   - `X-Forwarded-For: $remote_addr` (overwrite client-supplied values rather than blindly appending!)
   - `X-Forwarded-Host: $host`
4. **Match `SOVAEYE_TRUST_PROXY`:** Set `SOVAEYE_TRUST_PROXY=1` for a single proxy hop, or set it to the exact trusted proxy CIDR/loopback value. Leave unset (`false`) if no reverse proxy is present.
5. **Apply Edge Rate Limiting:** Configure proxy/WAF rate limits on `/api/auth/login`, `/api/auth/bootstrap*`, and `/api/auth/password-reset/complete` to complement SoVaEye's in-process rate limiter and SQLite account lockout.
6. **Layer Corporate SSO / MFA:** Because SoVaEye currently uses local IAM credentials without native OIDC/SAML/MFA (**RR-003**), front the application with an enterprise identity-aware proxy (IAP) or VPN enforcing corporate MFA.

---

## 3. Host OS & Filesystem Hardening

- Run SoVaEye under a dedicated, non-root Linux service account (e.g., `sovaeye`) with a locked login shell (`/usr/sbin/nologin`).
- Store `SOVAEYE_DB_PATH` and `SOVAEYE_BACKUP_DIR` on an encrypted disk volume (LUKS / dm-crypt / KMS-encrypted EBS).
- Verify permissions periodically:
  - Data and backup directories: `0700` (`drwx------`)
  - `sovaeye.sqlite`, `sovaeye.sqlite-wal`, `sovaeye.sqlite-shm`, and local `.sqlite`/`.manifest.json` backups: `0600` (`-rw-------`).
- Enable systemd sandboxing where applicable (`NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/sovaeye`).

---

## 4. SecretVault Key Rotation Procedure

1. Generate a new 32-byte key: `openssl rand -hex 32`.
2. Move the current `SOVAEYE_PROVIDER_SECRET_KEY` value into `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`.
3. Set `SOVAEYE_PROVIDER_SECRET_KEY` to the new key and restart SoVaEye gracefully (`SIGTERM`).
4. Re-save or trigger rotation on encrypted integration credentials (AI Providers, Slack, Splunk HEC, Splunk ES) so stored ciphertexts re-encrypt under the new key fingerprint.
5. Verify a fresh database backup succeeds with the new key, then unset `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` once zero records reference the old fingerprint.

---

## 5. Outbound Network & SSRF Policy Hardening

- Keep private-network scanning disabled (`allowPrivateTargets = false`) unless explicitly assessing authorized internal targets.
- Configure integration host allowlists strictly via server-side environment variables; SoVaEye rejects client-supplied network policy overrides.
- Configure egress firewall rules on the SoVaEye host to block outbound access to cloud instance metadata endpoints (`169.254.169.254/32`, `fd00:ec2::254/128`) as host-level defense-in-depth alongside `SafeHttpClient`.
