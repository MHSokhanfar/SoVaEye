# SoVaEye Enterprise — Installation & Configuration Guide

**Classification:** Enterprise Pilot-Ready (Schema v15)  
**External Vendor Validation Disclosure:** `0/11` infrastructure adapters verified against live enterprise tenants (Splunk ES live tenant validation remains pending). Unverified external integrations do not block local installation readiness.

---

## 1. Deployment Scope & Honest Architecture Boundaries

SoVaEye Enterprise runs as a **single-node Node.js + Express + Vite application** backed by an embedded **SQLite database in WAL (Write-Ahead Logging) mode**.

**Supported today:**
- Single-node Linux / macOS / container host execution on Node.js 20+ LTS behind an enterprise TLS-terminating reverse proxy (Nginx, Envoy, HAProxy, Caddy, or ALB).
- Persistent local SQLite database (`SOVAEYE_DB_PATH`, default `./data/sovaeye.sqlite`) with automatic schema migrations (currently `v15`).
- Authenticated local backups, retention enforcement, automated scheduling, and optional off-site S3-compatible backup replication (Stages 9A & 9B).
- Local SecretVault (`AES-256-GCM` with record-bound AAD) using an environment-managed 32-byte master key (`SOVAEYE_PROVIDER_SECRET_KEY`).

**Not claimed or supported in this release:**
- Multi-node active-active HA clustering or distributed SQLite replication.
- Managed external RDBMS (PostgreSQL / MySQL / SQL Server).
- Bundled Docker Compose, Kubernetes Helm charts, or external KMS / HSM integration.

---

## 2. Prerequisites

1. **Runtime:** Node.js `>= 22.5.0` (required for built-in `node:sqlite`, `npm` included).
2. **Storage:** Dedicated local volume (not NFS/SMB for SQLite WAL files) with at least **512 MiB free disk space** recommended (under **100 MiB** blocks installation readiness).
3. **Filesystem Permissions:** Dedicated non-root service user with `rwx` access to:
   - Data directory (parent of `SOVAEYE_DB_PATH`, e.g., `/var/lib/sovaeye/data`)
   - Backup directory (`SOVAEYE_BACKUP_DIR`, e.g., `/var/lib/sovaeye/backups`)
   - Restore staging directory (created on demand under `SOVAEYE_BACKUP_DIR`)
   - OS temporary directory (`os.tmpdir()`)
4. **Reverse Proxy & TLS:** Enterprise TLS-terminating reverse proxy forwarding `Host`, `X-Forwarded-Proto: https`, and `X-Forwarded-For` to `http://127.0.0.1:3000`.

---

## 3. Initial Installation Steps

### Step 1: Install Dependencies and Build

```bash
npm ci
npm run build
```

### Step 2: Prepare Persistent Directories

```bash
mkdir -p /var/lib/sovaeye/data /var/lib/sovaeye/backups
chmod 750 /var/lib/sovaeye/data /var/lib/sovaeye/backups
```

### Step 3: Generate Required Secrets

```bash
# 32-byte SecretVault master key (store an offline copy in your enterprise secret manager)
openssl rand -hex 32

# One-time First-Run Bootstrap token (required when NODE_ENV=production)
openssl rand -hex 24
```

### Step 4: Configure Server Environment

Set the required environment variables in your process manager (systemd `EnvironmentFile`, Vault Agent, or host secret injection) — **never commit `.env` files to source control**:

```bash
NODE_ENV=production
PORT=3000
APP_URL=https://sovaeye.example.internal
SOVAEYE_TRUST_PROXY=1
SOVAEYE_DB_PATH=/var/lib/sovaeye/data/sovaeye.sqlite
SOVAEYE_BACKUP_DIR=/var/lib/sovaeye/backups
SOVAEYE_PROVIDER_SECRET_KEY=<64-hex-char-32-byte-key>
SOVAEYE_BOOTSTRAP_TOKEN=<48-hex-char-bootstrap-token>
SOVAEYE_BOOTSTRAP_ALLOWED_ORIGINS=https://sovaeye.example.internal
SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS=true
SOVAEYE_ENABLE_SOURCE_BROWSER=false
```

See [Configuration Reference](../configuration/CONFIGURATION_REFERENCE.md) for all 10 configuration domains, validation rules, and restart requirements.

### Step 5: Start SoVaEye

```bash
npm run start
```

Verify basic health probes:

```bash
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
```

SoVaEye **never** initiates automatic outbound connections to external integrations during startup.

---

## 4. First-Run Super Admin Onboarding (Stage 9F)

1. Navigate to `https://sovaeye.example.internal/` in your browser.
2. When no Super Admin exists, SoVaEye renders the **First-Run Setup Wizard**.
3. Choose a custom Super Admin username (not hardcoded to `superadmin`), strong password, and supply the `SOVAEYE_BOOTSTRAP_TOKEN` (required in production).
4. Upon completion, SoVaEye creates the Super Admin account, persists setup completion in SQLite (`system_setup_state`), and permanently closes public bootstrap endpoints.
5. Remove `SOVAEYE_BOOTSTRAP_TOKEN` from the host environment on your next scheduled restart.

---

## 5. Post-Installation Verification (Stage 9G)

1. Sign in as Super Admin and open **Administration → Installation & Config**.
2. Click **Run Local Validation** (`POST /api/admin/installation/validate`) to run a local-only, zero-network verification pass across all 10 configuration domains, SQLite WAL & integrity (`PRAGMA quick_check`), directory permissions, disk capacity, and SecretVault readiness.
3. Review the Readiness Classification (`Operationally Ready`, `Ready with Warnings`, `Installation Ready`, or `Blocked`) and resolve any blocking issues or warnings.
4. Open **Administration → Backup & Recovery** and create + verify an initial baseline backup.
5. Configure optional integrations in their authoritative tabs (AI Providers, Backup & Recovery, or Integrations & CLI), then explicitly run **Test Connectivity** when ready to verify live reachability and authentication.

---

## 6. Related Documentation

- [Deployment Readiness Checklist](./DEPLOYMENT_READINESS_CHECKLIST.md)
- [Configuration Reference](../configuration/CONFIGURATION_REFERENCE.md)
- [SecretVault Operational Readiness](../security/SECRETVAULT_OPERATIONAL_READINESS.md)
- [Installation Troubleshooting Guide](./INSTALLATION_TROUBLESHOOTING.md)
