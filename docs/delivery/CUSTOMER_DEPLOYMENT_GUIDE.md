# SoVaEye v1.0.0 — Enterprise Customer Deployment Guide

**Product:** SoVaEye (`v1.0.0`)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**External Vendor Appliance Validation:** `0/11` live commercial vendor environments validated

---

## 1. Supported Deployment Topology

SoVaEye `v1.0.0` is engineered and validated strictly for a **single-node Linux/POSIX host** running **Node.js `>= 22.0.0`** with an **embedded SQLite database in WAL mode** behind a customer-managed TLS reverse proxy.

```text
Enterprise Users (HTTPS 443)
        |
        v
Customer Reverse Proxy (Nginx / Caddy / Envoy — TLS 1.2+/1.3 termination)
        | HTTP (loopback 127.0.0.1:3000 + X-Forwarded-Proto: https)
        v
SoVaEye Single-Node Process (Node.js 22+, dedicated unprivileged OS user)
        |
        +--> Local SSD: /var/lib/sovaeye/data/sovaeye.sqlite (+ -wal / -shm) [chmod 700]
        +--> Local SSD: /var/lib/sovaeye/backups/                             [chmod 700]
        +--> Optional Fail-Closed Egress: Approved Webhooks / Slack / Splunk HEC & ES / S3 / AI
```

### Explicitly Unsupported in v1.0.0
- Multi-node active-active or active-passive clustering
- External relational databases (PostgreSQL, MySQL, SQL Server)
- Hosting SQLite WAL files on NFS, SMB/CIFS, or shared network filesystems
- Native SAML 2.0, OIDC, LDAP authentication, or hardware MFA/WebAuthn
- Claiming live certification against commercial vendor infrastructure appliances (`0/11` validated)

---

## 2. Package Verification & Unpacking

Before installing on any customer host, verify package integrity (and detached GPG/Cosign signatures once published and signed by the release authority):

```bash
# 1. Verify top-level release checksums
sha256sum -c SHA256SUMS.txt

# 2. Extract the release tarball into an installation directory
mkdir -p /opt/sovaeye
tar -xzf sovaeye-1.0.0.tar.gz -C /opt/sovaeye --strip-components=1

# 3. Verify every file inside the unpacked release package
cd /opt/sovaeye
sha256sum -c SHA256SUMS.txt
```

---

## 3. Host Provisioning & Dependency Installation

1. Create a dedicated unprivileged system user and restricted state directories:
   ```bash
   sudo useradd --system --home-dir /var/lib/sovaeye --shell /usr/sbin/nologin sovaeye
   sudo mkdir -p /var/lib/sovaeye/data /var/lib/sovaeye/backups /etc/sovaeye
   sudo chown -R sovaeye:sovaeye /opt/sovaeye /var/lib/sovaeye
   sudo chmod 700 /var/lib/sovaeye /var/lib/sovaeye/data /var/lib/sovaeye/backups /etc/sovaeye
   ```
2. Install Node.js dependencies (the compiled frontend bundle is already shipped in `dist/`; do **not** pass `--omit=dev` or `--production` in `v1.0.0` because the `tsx` TypeScript runtime entrypoint is declared in `devDependencies`):
   ```bash
   cd /opt/sovaeye
   # Preferred when Bun is installed (matches bundled bun.lock):
   bun install --frozen-lockfile
   # Or using npm:
   npm install
   ```

---

## 4. Environment Configuration (`/etc/sovaeye/sovaeye.env`)

Copy `.env.example` to `/etc/sovaeye/sovaeye.env` (`chmod 600`, owned by `sovaeye:sovaeye`) and set required production pilot values:

```bash
NODE_ENV=production
PORT=3000
SOVAEYE_DB_PATH=/var/lib/sovaeye/data/sovaeye.sqlite
SOVAEYE_BACKUP_DIR=/var/lib/sovaeye/backups
SOVAEYE_PROVIDER_SECRET_KEY=<64-hex-chars from: openssl rand -hex 32>
SOVAEYE_BOOTSTRAP_TOKEN=<48-hex-chars from: openssl rand -hex 24>
SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS=true
SOVAEYE_ENABLE_SOURCE_BROWSER=false
```

- Back up `SOVAEYE_PROVIDER_SECRET_KEY` in your enterprise secret vault immediately; it is never written to SQLite.
- Leave `SOVAEYE_DELIVERY_ALLOWED_HOSTS` and `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` empty unless outbound integrations are explicitly approved by security architecture.

---

## 5. Systemd Service & Graceful Lifecycle

Create `/etc/systemd/system/sovaeye.service`:

```ini
[Unit]
Description=SoVaEye Enterprise Security Assessment Platform (Single-Node Pilot)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sovaeye
Group=sovaeye
WorkingDirectory=/opt/sovaeye
EnvironmentFile=/etc/sovaeye/sovaeye.env
ExecStart=/opt/sovaeye/node_modules/.bin/tsx /opt/sovaeye/server.ts
KillMode=control-group
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/sovaeye

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sovaeye
sudo systemctl status sovaeye
```

---

## 6. TLS Reverse Proxy Requirements

Configure Nginx, Caddy, or Envoy in front of `127.0.0.1:3000`:
- Enforce TLS 1.2/1.3 with corporate PKI or trusted CA certificates.
- Forward `Host`, `X-Forwarded-For`, and `X-Forwarded-Proto: https`.
- Do not strip `Set-Cookie`, `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, or `Strict-Transport-Security`.
- Add `X-Frame-Options: DENY` (and `frame-ancestors 'none'` if not embedding in an authorized corporate portal) at the reverse proxy layer for standalone customer deployments.
- Restrict inbound access to trusted corporate VPN or security-operations management subnets.

---

## 7. Initial Super Admin Onboarding

1. Browse to `https://<your-sovaeye-host>/`.
2. Complete the **First-Run Setup Wizard** using the `SOVAEYE_BOOTSTRAP_TOKEN` value and a strong password (12+ characters with uppercase, lowercase, digit, and symbol).
3. **Important (`v1.0.0` runtime startup gate):** Keep `SOVAEYE_BOOTSTRAP_TOKEN` configured inside your `0600`-protected `/etc/sovaeye/sovaeye.env` file for `v1.0.0` restarts (`NODE_ENV=production` startup validation requires it to remain present). Once the initial Super Admin is created, `/api/auth/bootstrap` is permanently locked in SQLite and returns `409 Conflict` on any replay attempt even while the variable remains set.
4. Proceed directly to [Post-Installation Verification](./POST_INSTALLATION_VERIFICATION.md).
