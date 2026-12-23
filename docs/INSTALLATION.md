# SoVaEye Installation Guide

This guide covers installing and deploying **SoVaEye** on a single-node Linux host for enterprise pilot operation.

> **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
> Multi-node clustering, external PostgreSQL/MySQL databases, and active-active high availability are **not** supported in this release.

---

## 1. System Requirements

| Component | Minimum (Evaluation) | Recommended (Enterprise Pilot) |
| :--- | :--- | :--- |
| **Node.js Runtime** | `22.x` LTS | `22.x` LTS (latest security patch) |
| **CPU** | 2 vCPU | 4 vCPU |
| **Memory** | 2 GB RAM | 4 GB RAM |
| **Disk** | 5 GB local SSD | 20+ GB local SSD (WAL + local backup retention) |
| **Filesystem** | POSIX local disk | Local ext4/XFS/APFS (do **not** place SQLite WAL on NFS/SMB) |
| **Network** | Localhost / internal VLAN | Reverse proxy with TLS 1.2+/1.3 termination |

---

## 2. Build & Installation Steps

1. **Provision a dedicated service account** (recommended on Linux):
   ```bash
   sudo useradd --system --create-home --shell /usr/sbin/nologin sovaeye
   ```

2. **Install dependencies and build the frontend bundle** (do **not** use `--omit=dev` or `--production` in `v1.0.0`, as `tsx` is required at runtime):
   ```bash
   # Using Bun (matches bundled bun.lock):
   bun install --frozen-lockfile

   # Or using npm:
   npm install

   npm run build
   ```
   Verify that `dist/` contains the compiled client bundle and assets.

3. **Prepare restricted local data and backup directories:**
   ```bash
   mkdir -p /var/lib/sovaeye/data /var/lib/sovaeye/backups
   chmod 700 /var/lib/sovaeye /var/lib/sovaeye/data /var/lib/sovaeye/backups
   ```

4. **Configure required environment variables** (never commit secrets to version control):
   ```bash
   NODE_ENV=production
   PORT=3000
   SOVAEYE_DB_PATH=/var/lib/sovaeye/data/sovaeye.sqlite
   SOVAEYE_BACKUP_DIR=/var/lib/sovaeye/backups
   SOVAEYE_PROVIDER_SECRET_KEY=$(openssl rand -hex 32)
   SOVAEYE_BOOTSTRAP_TOKEN=$(openssl rand -hex 24)
   SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS=true
   SOVAEYE_ENABLE_SOURCE_BROWSER=false
   ```

   > **Important:** Store a copy of `SOVAEYE_PROVIDER_SECRET_KEY` in your organization's secret manager. Without it, encrypted credentials in backups cannot be decrypted after disaster recovery.

---

## 3. Production Startup Enforcement

When `NODE_ENV=production` is set, SoVaEye enforces fail-closed security gates on startup:

- `SOVAEYE_BOOTSTRAP_TOKEN` (minimum 16 characters) is required to authorize first-run Super Admin creation via the web wizard or API.
- `SOVAEYE_ENABLE_SOURCE_BROWSER` defaults to `false`.
- Session cookies automatically enforce `Secure` when accessed over HTTPS (including behind a trusted TLS reverse proxy sending `X-Forwarded-Proto: https`).
- Outbound webhook, Splunk ES, and S3 off-site replication targets remain fail-closed until explicitly allowlisted.

---

## 4. First-Run Super Admin Onboarding

### Option A — Web First-Run Setup Wizard

1. Start the server via the bundled TypeScript runner (`./node_modules/.bin/tsx server.ts` or `npm run dev` with `NODE_ENV=production`). Note: invoking raw `node server.ts` directly is unsupported in `v1.0.0` due to extensionless TypeScript imports.
2. Browse to your TLS endpoint (e.g., `https://sovaeye.internal.example.com`).
3. Provide the `SOVAEYE_BOOTSTRAP_TOKEN` value and create your initial **Super Admin** account.
4. Keep `SOVAEYE_BOOTSTRAP_TOKEN` in your `0600`-protected `/etc/sovaeye/sovaeye.env` for `v1.0.0` restarts (`NODE_ENV=production` startup validation checks that it is configured). Once Super Admin creation succeeds, `/api/auth/bootstrap` is permanently locked in SQLite (`409 Conflict`).

### Option B — CLI Bootstrap Script

For headless provisioning without exposing the web bootstrap flow, run the bundled CLI bootstrap script against your configured `SOVAEYE_DB_PATH`. See **Administration → Installation & Config** after first login to verify setup state.

---

## 5. Reverse Proxy & TLS Termination

SoVaEye serves HTTP on `PORT` (default `3000`) and expects TLS termination at a hardened reverse proxy (such as Nginx, Caddy, or Envoy) in pilot environments:

- Terminate TLS 1.2/1.3 at the reverse proxy and redirect HTTP (`80`) to HTTPS (`443`).
- Forward `Host`, `X-Forwarded-For`, and `X-Forwarded-Proto: https` headers.
- Preserve `Set-Cookie` headers (`HttpOnly`, `Secure`, `SameSite=None; Partitioned` over HTTPS) and add `X-Frame-Options: DENY` at the reverse proxy layer for standalone non-embedded deployments.
- Restrict administrative access to trusted corporate VPN or management subnets.

---

## 6. Graceful Lifecycle & Process Management

SoVaEye handles `SIGTERM` and `SIGINT` gracefully:

1. Stops accepting new HTTP connections.
2. Signals background workers (webhook delivery, backup scheduler, health/metrics collectors) to finish active ticks within a bounded drain window.
3. Flushes SQLite WAL checkpoints cleanly and closes the database handle before exit.

Configure your process supervisor (e.g., `systemd` with `TimeoutStopSec=30`) so SoVaEye always completes its graceful shutdown sequence.

---

## 7. Post-Installation Verification Checklist

- [ ] `GET /api/health` returns `200 OK`
- [ ] Super Admin login works and sets an `HttpOnly` session cookie
- [ ] **Administration → Installation & Config** reports zero blocking configuration errors
- [ ] **Administration → System Health → Overview** self-health check passes
- [ ] **Administration → System Health → Security Posture** shows all baseline controls active
- [ ] Manual online backup succeeds under **Administration → Backup & Recovery**
