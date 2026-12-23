# Splunk Enterprise Security (ES) 8.x On-Premises — Deployment & Runtime Configuration Guide

This guide explains how system administrators and security engineers configure, deploy, verify, and operate SoVaEye's integration with an **on-premises Splunk Enterprise Security (ES) 8.x** environment.

For step-by-step administrator execution, template configuration, and complete variable parser rules, see:
* [Splunk ES 8.x On-Premises Operator Execution Runbook](../deployment/SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md)
* [Splunk ES Environment Variables Reference](../configuration/SPLUNK_ES_ENVIRONMENT_VARIABLES.md)
* [Non-Secret On-Premises Environment Template](../../config/examples/splunk-es-onprem.env.example)
* [Local Read-Only Configuration Validator](../../scripts/validate-splunk-es-onprem-config.sh)

---

## 1. Overview and Architecture

SoVaEye connects to Splunk Enterprise Security 8.x over **HTTPS** using the Splunk management REST API and Mission Control Public v2 REST endpoints. The Splunk ES REST integration is strictly isolated from SoVaEye's Splunk HTTP Event Collector (HEC) integration across credentials, encryption contexts, network allowlists, database tables, API routes, and RBAC permissions.

```text
[Authorized Administrator / SOC Operator]
          │ HTTPS (TLS 1.2/1.3)
          ▼
[Enterprise Reverse Proxy]
          │ HTTP (loopback / private network, port 3000)
          ▼
[SoVaEye Server (Node.js >= 22.5, server.ts)]
   ├── Embedded SQLite WAL DB (splunk_es_integrations, audit_logs)
   ├── SecretVault (AES-256-GCM, key from SOVAEYE_PROVIDER_SECRET_KEY)
   ├── Outbound Security Policy (FQDN allowlist, RFC1918 CIDR, port list)
   └── Pinned HTTPS Client (DNS IP pinning, strict TLS, optional custom CA, no redirects)
          │ HTTPS (TCP 8089 or 443)
          ▼
[On-Premises Splunk ES 8.x Search Head]
   ├── /services/server/info & /services/apps/local/* (Discovery)
   └── /servicesNS/nobody/missioncontrol/public/v2/* (Mission Control API)
```

### Implemented vs. Planned / Unsupported Functionality

| Capability Area | Current Status | Details |
| --- | --- | --- |
| Encrypted Splunk ES credential storage (AES-256-GCM) | **Implemented** | Backed by `SOVAEYE_PROVIDER_SECRET_KEY` (environment-managed master key). |
| Scoped outbound network & internal CA policy | **Implemented** | Strict HTTPS, FQDN allowlist, RFC1918 IPv4 CIDR validation, DNS pinning, redirect blocking, optional server-managed PEM CA bundle. |
| Read-only connectivity & capability discovery | **Implemented** | `POST /api/integrations/splunk-es/:id/test` and `GET /api/integrations/splunk-es/:id/capabilities`. |
| Read-only ES 8.x Findings, Investigations & Notes retrieval | **Implemented** | Bounded read-only API routes under `/api/integrations/splunk-es/:id/...` (requires `splunk_es.notables.view` / `splunk_es.investigations.view`). |
| Controlled single-Finding triage updates (ES 8.x) | **Implemented** | Audited, idempotent single-finding updates (requires `splunk_es.notables.manage`). |
| Investigation triage mutations (ES 8.x) | **Disabled / Deferred** | Write routes are unmounted by default (`HTTP 404`) and capability status remains `deferred` pending live tenant verification and explicit authorization. |
| Web UI status visibility | **Implemented** | Read-only live status row in **Integrations & CLI Tooling → Integration Status** (`splunk_es_rest`). |
| Web UI configuration form for Splunk ES REST | **Not yet implemented** | Registration, updates, credential rotation, and connectivity tests are performed via the authenticated `/api/integrations/splunk-es` REST API. |
| External KMS / HSM integration | **Unsupported** | Master key is environment-managed only (`externalKmsIntegrated: false`). |
| Private IPv6 (ULA) outbound allowlisting | **Unsupported** | Scoped private network policy supports RFC1918 IPv4 CIDRs only; private IPv6 (`fc00::/7`) is blocked. |
| Docker / Kubernetes / multi-replica clustering | **Not packaged / Unsupported** | SoVaEye runs as a single-instance Node.js process with local POSIX SQLite WAL storage. |

---

## 2. Supported Deployment Topology

SoVaEye is validated for a **single-instance Node.js deployment** running behind an enterprise TLS-terminating reverse proxy (for example, Nginx, Envoy, Caddy, or an internal load balancer):

* **Application Server:** Single Linux host running Node.js `>= 22.5.0` (`npm run start` → `node server.ts`).
* **Database Storage:** Embedded SQLite in WAL mode (`SOVAEYE_DB_PATH`) on **local POSIX disk** (SSD/NVMe) with `0700` directory and `0600` file permissions. Do **not** place the SQLite file on NFS/SMB or share one database file across multiple processes.
* **Egress Path:** Unidirectional outbound HTTPS from the SoVaEye host to the on-premises Splunk ES 8.x Search Head (or Search Head Cluster VIP / reverse proxy) on port `8089` or `443`.
* **Container / Orchestration Note:** No `Dockerfile`, Compose file, or Kubernetes manifest is packaged or tested for the SoVaEye web server in this release.

---

## 3. Prerequisites and Compatibility Requirements

### SoVaEye Host Prerequisites
* **Node.js:** `>= 22.5.0` (required for built-in `node:sqlite`).
* **Build Tooling:** `npm ci` (or `npm install`), `npm run build`, and `npm run start`.
* **Service Account:** Dedicated non-root Linux account owning the SoVaEye data/backup directories.
* **Enterprise IAM Bootstrapped:** An initial Super Admin account created via first-run bootstrap (`SOVAEYE_BOOTSTRAP_TOKEN` in production) or `scripts/bootstrap-super-admin.ts`.

### SoVaEye RBAC Prerequisites
Splunk ES permissions are strictly isolated from Splunk HEC (`splunk.manage`) and from the default `Administrator` role:

| Built-in SoVaEye Role | Splunk ES Permissions Granted by Default | Typical Responsibility |
| --- | --- | --- |
| `Super Admin` | All 9 `splunk_es.*` permissions | Platform ownership, custom role assignment, full management. |
| `Integration Operator` | `splunk_es.view`, `splunk_es.manage` | **Recommended least-privilege role** for registering, updating, rotating credentials, and testing Splunk ES integrations. |
| `SOC Analyst` | `splunk_es.view`, `splunk_es.notables.view`, `splunk_es.investigations.view` | Read-only operational viewing of ES status, Findings, Investigations, and Notes. |
| `Administrator`, `Security Manager`, `Auditor`, `Viewer` | None by default | Must be explicitly assigned a role with `splunk_es.view` / `splunk_es.manage` if access is needed. |

### Target Splunk Enterprise Security Prerequisites
* **Splunk Enterprise & ES Version:** Splunk Enterprise compatible with **Splunk Enterprise Security 8.x** with the `SplunkEnterpriseSecuritySuite` and `missioncontrol` apps installed and enabled on the target Search Head.
* **FQDN Resolution:** The target Search Head must have a resolvable multi-label FQDN (for example, `splunk-es-sh01.corp.example.internal`). Raw IP literals and single-label hostnames are rejected.
* **IPv4-Only Private Resolution:** Ensure internal DNS for the configured FQDN returns only approved RFC1918 IPv4 `A` records (no private IPv6 ULA `AAAA` records, no unapproved mixed IPs).
* **HTTPS Enabled:** `splunkd` management REST (port `8089`) or an internal TLS reverse proxy (port `443`) must serve a valid X.509 certificate whose SAN matches the configured FQDN.

---

## 4. Required Splunk Service Account and Minimum Permissions

Create a **dedicated, non-human service account** inside Splunk Enterprise Security for SoVaEye rather than reusing personal analyst or administrator credentials.

### Authentication Requirements
* **Supported Authentication Types:** Token-based authentication **only**:
  * `bearer_token` → SoVaEye sends `Authorization: Bearer <token>` (standard for Splunk JWT authentication tokens).
  * `splunk_token` → SoVaEye sends `Authorization: Splunk <token>`.
* **Prohibited Authentication Types:** Username/password credentials and Splunk session keys are **rejected** by SoVaEye (`HTTP 400 SPLUNK_ES_FORBIDDEN_FIELD` / `SPLUNK_ES_AUTH_TYPE_UNSUPPORTED`).
* **Token Constraints:** Must be `16–4096` printable ASCII characters with no whitespace, no control characters, no PEM private keys, and **no scheme prefix** (do not prepend `Bearer ` or `Splunk `).

### Minimum Splunk Service-Account Permissions (Least Privilege)
Assign a custom least-privilege Splunk role granting only the capabilities needed for your operational scope:

1. **Connectivity & Version/Capability Discovery (Minimum Baseline):**
   * REST read access to `/services/server/info`
   * REST read access to `/services/authentication/current-context`
   * REST read access to `/services/apps/local/SplunkEnterpriseSecuritySuite` and `/services/apps/local/missioncontrol`
2. **Read-Only Mission Control Operations (Findings, Investigations & Notes):**
   * Read access to `/servicesNS/nobody/missioncontrol/public/v2/findings` (and `/findings/{id}`)
   * Read access to `/servicesNS/nobody/missioncontrol/public/v2/investigations` (and `/investigations/{id}`, `/investigations/{id}/notes`)
3. **Optional — Controlled Single-Finding Triage (Only If Required):**
   * Splunk Enterprise Security analyst capability required to update findings (e.g., `edit_notable_events` / equivalent ES 8.x finding-edit role capability).
4. **Explicitly Avoid:** Do **not** grant Splunk `admin`, `sc_admin`, `admin_all_objects`, arbitrary SPL write/delete capabilities, or saved-search deployment rights unless explicitly required and approved by your security architecture.

---

## 5. Required Network Connectivity and Firewall Rules

| Traffic Flow | Protocol & Port | Source | Destination | Notes |
| --- | --- | --- | --- | --- |
| SoVaEye → Splunk ES Search Head | TCP `8089` *(or `443` if reverse-proxied)* | SoVaEye server egress IP | Splunk ES 8.x Search Head (or SHC VIP) | HTTPS only; HTTP plaintext is rejected. |
| SoVaEye → Internal DNS | UDP/TCP `53` | SoVaEye server | Corporate DNS resolver | Must resolve the ES Search Head FQDN to approved RFC1918 IPv4 address(es) within 4 seconds. |

* **No Inbound Firewall Rules from Splunk to SoVaEye:** All Splunk ES REST calls are initiated outbound from SoVaEye.
* **No HTTP Redirects:** Ensure any load balancer or reverse proxy in front of Splunk ES does **not** return `301`/`302`/`303`/`307`/`308` redirects; SoVaEye blocks all redirects fail-closed (`SPLUNK_ES_REDIRECT_BLOCKED`).

---

## 6. REST API Endpoint and Port Requirements

### Base Endpoint URL Format
When registering the integration in SoVaEye, specify the **origin only**:

```text
https://splunk-es-sh01.corp.example.internal:8089
```
*(Or `https://splunk-es.corp.example.com` if proxied on TCP port `443`.)*

SoVaEye strictly validates the base URL and rejects:
* Non-HTTPS schemes (`http://`)
* Raw IPv4/IPv6 literals (`https://10.24.8.15:8089`)
* Single-label hostnames (`https://splunk-sh01:8089`)
* Embedded URL paths (e.g., `/services/...`), query parameters, fragments, or embedded credentials (`user:pass@host`)
* Ports not listed in `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` (default: `8089,443`)

### Outbound Client Guardrails (Enforced Automatically)
* **Request Timeout:** Default `8,000 ms` (clamped between `500 ms` and `15,000 ms`).
* **Response Size Cap:** Default `200,000` bytes (hard maximum `256,000` bytes).
* **Concurrency Cap:** Maximum `2` concurrent in-flight requests per integration (`12` global outbound limit).
* **Per-Integration Rate Limits:**
  * Connectivity tests: `6` requests / 60 seconds
  * Credential rotations: `5` requests / 60 seconds
  * Operational reads: `30` requests / 60 seconds
  * Controlled mutations: `10` requests / 60 seconds
* **Automatic Retries:** Disabled for Splunk ES requests to prevent load amplification and duplicate mutations.

---

## 7. TLS Certificate Validation and Internal CA Configuration

SoVaEye unconditionally enforces TLS certificate validation (`rejectUnauthorized: true`) and TLS Server Name Indication (SNI) hostname matching against the configured FQDN. Certificate verification **cannot** be disabled.

### Option A — Publicly Trusted Certificate
If your on-premises Search Head (or reverse proxy) presents a valid certificate signed by a publicly trusted Certificate Authority, leave `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` unset and set `customCaEnabled: false` when registering the integration.

### Option B — Enterprise Internal PKI / Custom CA
If your on-premises Search Head uses a certificate signed by an internal corporate CA:

1. Export the enterprise Root CA and any required Intermediate CA certificates in **PEM format** (ASCII `.pem` / `.crt` containing `-----BEGIN CERTIFICATE-----` blocks only — **never** include private keys).
2. Copy the bundle to a protected server-managed directory on the SoVaEye host, for example:
   ```bash
   sudo mkdir -p /etc/sovaeye/certs
   sudo cp /path/to/enterprise-splunk-ca-bundle.pem /etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem
   sudo chown root:sovaeye /etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem
   sudo chmod 640 /etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem
   ```
3. Verify the file contains only certificates (no private keys) and is `<= 2 MB`:
   ```bash
   grep -E 'BEGIN (CERTIFICATE|.*PRIVATE KEY)' /etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem
   ```
4. Set `SOVAEYE_SPLUNK_ES_CA_CERT_PATH=/etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem` in the SoVaEye server environment and restart SoVaEye.
5. Set `"customCaEnabled": true` when registering the Splunk ES integration.

**How SoVaEye Uses the Custom CA:**
* SoVaEye validates every certificate block with `crypto.X509Certificate`, computes a SHA-256 bundle fingerprint, and **augments** (never globally replaces) Node.js's built-in root CAs strictly for Splunk ES integrations that have `customCaEnabled: true`.
* API clients can never pass CA paths, PEM strings, or `rejectUnauthorized` overrides (`HTTP 400 SPLUNK_ES_FORBIDDEN_FIELD`).

---

## 8. SecretVault Setup and Key Management

SoVaEye encrypts every Splunk ES authentication token before storing it in SQLite (`splunk_es_integrations`) using **AES-256-GCM** with a unique 12-byte random IV, 16-byte authentication tag, and per-integration AAD (`splunk_es_integration:<id>:auth:<authenticationType>:v1`).

### Key Specification & Generation
* **Environment Variable:** `SOVAEYE_PROVIDER_SECRET_KEY`
* **Required Size & Encoding:** Exactly **32 bytes (256 bits)** encoded as:
  * **64 hexadecimal characters**, OR
  * **43–44 canonical Base64 / Base64URL characters**
* **Local Generation (Run on a Secure Admin Workstation or Target Host — Never Commit Output):**
  ```bash
  # Hexadecimal (64 chars) — recommended
  openssl rand -hex 32

  # Or Base64 (44 chars)
  openssl rand -base64 32
  ```

### Secure Storage, Persistence & Backup Requirements
* Inject `SOVAEYE_PROVIDER_SECRET_KEY` via your organization's secret manager or a root/service-owned host environment file (`chmod 600`) located **outside** the Git repository and web root.
* **Key Backup Requirement:** SQLite database backups (`POST /api/ops/backup`) contain encrypted ciphertext only and **never** include `SOVAEYE_PROVIDER_SECRET_KEY`. Store a separate, access-controlled backup of the master key in your enterprise secret vault/HSM.
* **Consequences of Losing or Replacing the Key:**
  * If `SOVAEYE_PROVIDER_SECRET_KEY` is lost or replaced without using `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`, SoVaEye cannot decrypt stored credentials (`HTTP 500 SECRET_DECRYPTION_FAILED`).
  * Recovery requires configuring a valid master key and re-entering replacement tokens for each affected integration.
* **Mandatory Secret Hygiene:** Never commit keys or tokens to Git, paste them into screenshots, share them in chat/tickets, pass them inline in world-readable shell histories, or log them.

---

## 9. Outbound Host and Private CIDR Allowlist Configuration

SoVaEye uses defense-in-depth layers to prevent Server-Side Request Forgery (SSRF) when allowing internal on-premises destinations:

| Control Layer | What It Enforces | Example (Narrowly Scoped) |
| --- | --- | --- |
| **Internal Hostname Allowlist** (`SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`) | Restricts target FQDNs (exact host or `.domain.suffix`). Rejects IP literals, wildcards, single-label hosts, loopback, and cloud metadata names. | `splunk-es-sh01.corp.example.internal` |
| **Private IPv4 CIDR Allowlist** (`SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`) | Restricts resolved IPv4 addresses strictly to approved RFC1918 subnets. Must be paired with internal hosts. | `10.24.8.15/32` |
| **Allowed Ports** (`SOVAEYE_SPLUNK_ES_ALLOWED_PORTS`) | Restricts destination TCP ports (default `8089,443`). | `8089` |
| **DNS / IP Pinning** | Resolves all `A` and `AAAA` records before connecting; rejects the entire host if **any** record is prohibited (including mixed public/private or private IPv6 ULA); dials the validated IP directly via custom lookup (`agent: false`) and re-verifies `socket.remoteAddress` after connect to prevent DNS rebinding (zero-TOCTOU). | Always enforced |
| **Redirect Blocking** | Sets `followRedirects: false`, `maxRedirects: 0`; rejects any `3xx` response (`SPLUNK_ES_REDIRECT_BLOCKED`). | Always enforced |
| **TLS Verification & Custom CA** | Unconditional `rejectUnauthorized: true` with SNI `servername`; optional server-managed PEM CA bundle (`SOVAEYE_SPLUNK_ES_CA_CERT_PATH`). | Always enforced |

### Prohibited / Dangerous Configurations (Do Not Use)
* **Never** attempt to set `0.0.0.0/0` (rejected by the RFC1918 parser).
* **Avoid** broad RFC1918 ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) without documented architectural justification — prefer single-host `/32` CIDRs or a dedicated Search Head subnet (e.g., `/28`).
* **Never** use `*` wildcard hostnames (rejected by the parser; use exact FQDNs whenever possible).
* **Never** disable TLS certificate verification or enable HTTP redirects as a troubleshooting workaround (SoVaEye blocks both at the transport layer).

---

## 10. Environment Variable Reference Table

| Variable | Required (On-Premises) | Example (Non-Sensitive Placeholders) | Default |
| --- | :---: | --- | --- |
| `SOVAEYE_PROVIDER_SECRET_KEY` | **Yes** | `<64-hex-char-master-key>` | *(unset — fails closed `503`)* |
| `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` | Rotation only | `<previous-64-hex-char-master-key>` | *(unset)* |
| `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` | **Yes** | `splunk-es-sh01.corp.example.internal` | *(unset — fail closed)* |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` | **Yes** | `10.24.8.15/32` | *(unset — private blocked)* |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` | Optional | `8089` | `8089,443` |
| `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` | Internal PKI only | `/etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem` | *(unset — system CAs only)* |
| `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` | No *(Cloud/public only)* | *(leave unset for private on-prem)* | *(unset)* |

See [Splunk ES Environment Variables Reference](../configuration/SPLUNK_ES_ENVIRONMENT_VARIABLES.md) for complete validation rules and error codes.

---

## 11. SoVaEye Runtime Configuration & Deployment Examples

> **Critical Reminder:** `server.ts` does **not** automatically parse `.env` files. Variables must exist in the Node.js process environment (`process.env`) when the server starts.

### A. Protected Linux Environment File + Node.js 22 `--env-file`

Create a protected environment file outside the repository (owned by the service account, `chmod 600`):

```bash
sudo install -d -m 700 -o sovaeye -g sovaeye /etc/sovaeye
sudo touch /etc/sovaeye/sovaeye.env
sudo chown sovaeye:sovaeye /etc/sovaeye/sovaeye.env
sudo chmod 600 /etc/sovaeye/sovaeye.env
```

Populate `/etc/sovaeye/sovaeye.env` using a secure editor or secret-management agent (all values below are placeholders):

```ini
NODE_ENV=production
PORT=3000
SOVAEYE_DB_PATH=/var/lib/sovaeye/sovaeye.sqlite
SOVAEYE_BACKUP_DIR=/var/lib/sovaeye/backups
SOVAEYE_BOOTSTRAP_TOKEN=<high-entropy-bootstrap-token-min-16-chars>

# SecretVault master key (generate locally with: openssl rand -hex 32)
SOVAEYE_PROVIDER_SECRET_KEY=<64-hex-char-master-key>

# Splunk ES 8.x On-Premises outbound policy
SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS=splunk-es-sh01.corp.example.internal
SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS=10.24.8.15/32
SOVAEYE_SPLUNK_ES_ALLOWED_PORTS=8089
SOVAEYE_SPLUNK_ES_CA_CERT_PATH=/etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem
```

Build and start SoVaEye (Node.js `>= 22.5.0` supports `--env-file` natively without echoing secrets into shell history):

```bash
npm ci
npm run build
node --env-file=/etc/sovaeye/sovaeye.env server.ts
```

### B. Linux systemd Deployment (Illustrative Administrator-Managed Template)

SoVaEye supports running under a Linux service manager such as `systemd` with a `chmod 600` `EnvironmentFile`. Because the repository does **not** ship a pre-packaged `.service` file, administrators manage their own unit file (adjust user, group, working directory, and Node.js path to match your host):

```ini
# Illustrative example only — choose your own service name (e.g., /etc/systemd/system/sovaeye.service)
[Unit]
Description=SoVaEye Enterprise Security Assessment Platform
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sovaeye
Group=sovaeye
WorkingDirectory=/opt/sovaeye
EnvironmentFile=/etc/sovaeye/sovaeye.env
ExecStart=/usr/bin/node server.ts
Restart=on-failure
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=15

# Filesystem & privilege hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/sovaeye

[Install]
WantedBy=multi-user.target
```

Apply and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now sovaeye
```

### C. Local Development / Evaluation Execution

For non-production local testing, export variables from an untracked local `chmod 600` file into the current shell session before running `npm run dev` (`tsx server.ts`):

```bash
set -a
source /path/to/local-sovaeye.env
set +a
npm run dev
```

*(Never commit local `.env` files to Git; confirm `.env` is excluded from version control.)*

### D. Docker / Container Deployment Status

Dockerfiles, container images, and Kubernetes manifests are **not** packaged or tested for the SoVaEye Node.js server in this release. Deploy SoVaEye on a dedicated Linux host with local POSIX storage for SQLite WAL durability.

---

## 12. Restart and Redeployment Requirements

Any change to `SOVAEYE_PROVIDER_SECRET_KEY`, `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`, or `SOVAEYE_SPLUNK_ES_*` requires restarting the SoVaEye process so the updated environment variables are loaded into `process.env`.

1. **Graceful Stop:** Send `SIGTERM` (e.g., `sudo systemctl restart sovaeye`). SoVaEye flips `/api/ready` to `503`, drains active requests, runs `PRAGMA wal_checkpoint(TRUNCATE)`, and closes SQLite cleanly.
2. **Verify Liveness & Readiness:**
   ```bash
   curl -fsS http://127.0.0.1:3000/api/health
   curl -fsS http://127.0.0.1:3000/api/ready
   ```
   Both endpoints must return `HTTP 200`.

---

## 13. Administration Workflow: Verifying Runtime & Registering Splunk ES

### Current UI vs. API Administration Boundary
* **Web UI Visibility:**
  * **Integrations & CLI Tooling → Integration Status** displays the live status row for **Splunk Enterprise Security — REST API (ES 7.x / 8.x, On-Prem & Cloud)** (`splunk_es_rest`) and links its API prefix `/api/integrations/splunk-es` (accessible to `Integration Operator` and `Super Admin`).
  * **Administration → AI Providers** displays the shared SecretVault encryption status (`SOVAEYE_PROVIDER_SECRET_KEY` configured/valid + 16-char fingerprint) — requires `ai_providers.view` (`Super Admin`, `Administrator`, or `Security Manager`; `Integration Operator` verifies SecretVault status directly via `GET /api/integrations/splunk-es`).
  * **Administration → Audit & Governance** displays secret-free audit records (`splunk_es_integration.*`) — requires `audit.view` (`Super Admin`, `Administrator`, `Security Manager`, or `Auditor`; not granted to `Integration Operator` by default).
* **Registration, Rotation & Connectivity Testing:** Because a dedicated Splunk ES REST configuration form is not yet built in the web UI, perform registration, credential rotation, and connectivity tests via the authenticated `/api/integrations/splunk-es` API using an account holding **`splunk_es.manage`** (such as `Integration Operator` or `Super Admin`).

### Step-by-Step Administrator Workflow

1. **Complete Host Preparation:** Configure `SOVAEYE_PROVIDER_SECRET_KEY`, `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`, optional `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` / `SOVAEYE_SPLUNK_ES_CA_CERT_PATH`, and restart SoVaEye.
2. **Sign In & Verify Runtime Readiness:**
   * Sign in to SoVaEye in the browser (or authenticate via `POST /api/auth/login` to obtain an authenticated session cookie + `X-CSRF-Token`, or Bearer session token).
   * Check **Administration → AI Providers** to confirm SecretVault is active, or query `GET /api/integrations/splunk-es` (requires `splunk_es.view`) and verify:
     * `vault.configured === true`, `vault.valid === true`, `vault.persistentStorageEnabled === true`
     * `networkPolicy.privateDestinationsEnabled === true`
     * `networkPolicy.allowedInternalHosts` and `networkPolicy.allowedPrivateIpv4Cidrs` match your intended Search Head
     * `networkPolicy.tlsVerificationRequired === true` and `networkPolicy.redirectsAllowed === false`
     * `networkPolicy.customCaConfigured === true` (if using internal PKI)
3. **Register the Splunk ES 8.x Integration (`POST /api/integrations/splunk-es`):**
   * Prepare the JSON payload safely **without placing any token in shell history or command-line arguments (`argv`)**. Using Bash built-ins (`read -rs`, `printf`) with `jq -Rs` (stdin) and `curl -K` (config stream) ensures neither the Splunk token nor the SoVaEye session token appears in process listings (`/proc/<pid>/cmdline`) or shell history:
   ```bash
   # Prompts silently for tokens (not echoed or saved in shell history)
   read -rs -p "SoVaEye Session Token: " SOVAEYE_SESSION_TOKEN; echo
   read -rs -p "Splunk ES Service Account Token: " SPLUNK_ES_TOKEN; echo

   # Pipe the Splunk token via stdin (jq -Rs) and pass the Authorization header via curl -K stream
   printf '%s' "$SPLUNK_ES_TOKEN" | jq -Rs \
     --arg name "Splunk-ES8-OnPrem-Staging" \
     --arg desc "On-premises Splunk ES 8.x Search Head (read-only service account)" \
     --arg url "https://splunk-es-sh01.corp.example.internal:8089" \
     --arg authType "bearer_token" \
     --argjson customCa true \
     '{
       name: $name,
       description: $desc,
       enabled: true,
       deploymentType: "on_prem",
       configuredVersionFamily: "es_8x",
       endpointUrl: $url,
       authenticationType: $authType,
       credentialToken: .,
       customCaEnabled: $customCa
     }' | curl -fsS -X POST "https://sovaeye.corp.example.internal/api/integrations/splunk-es" \
       -K <(printf 'header = "Authorization: Bearer %s"\n' "$SOVAEYE_SESSION_TOKEN") \
       -H "Content-Type: application/json" \
       --data-binary @-

   unset SPLUNK_ES_TOKEN
   ```
   * **Expected Result:** `HTTP 201 Created` returning the integration record (`id`: `splkes_...`, `hasCredentials: true`, `credentialMaskedHint: "••••XXXX"`, `destinationScope: "approved_internal_https"`). No plaintext token, ciphertext, IV, or auth tag is ever returned.
4. **Verify UI Visibility:** Open **Integrations & CLI Tooling → Integration Status**, click **Refresh**, and confirm the **Splunk Enterprise Security — REST API** row reflects `1 ES instance configured (1 enabled, ...)`.

---

## 14. Credential Handling and Rotation

### Rotating the Splunk ES Service-Account Token
1. Generate a replacement bounded-lifetime token for the service account in Splunk ES.
2. Submit the replacement token to `POST /api/integrations/splunk-es/:id/rotate-credential` (requires `splunk_es.manage`; rate-limited to `5/min`) without exposing either token in shell history or command-line arguments:
   ```bash
   read -rs -p "New Splunk ES Token: " NEW_SPLUNK_ES_TOKEN; echo

   printf '%s' "$NEW_SPLUNK_ES_TOKEN" | jq -Rs \
     --arg authType "bearer_token" \
     '{ credentialToken: ., authenticationType: $authType }' | \
     curl -fsS -X POST "https://sovaeye.corp.example.internal/api/integrations/splunk-es/<integration-id>/rotate-credential" \
       -K <(printf 'header = "Authorization: Bearer %s"\n' "$SOVAEYE_SESSION_TOKEN") \
       -H "Content-Type: application/json" \
       --data-binary @-

   unset NEW_SPLUNK_ES_TOKEN
   ```
   SoVaEye re-encrypts the token with a fresh 12-byte IV, updates `credentialMaskedHint` and `credentialUpdatedAt`, and records a secret-free `splunk_es_integration.credential_rotated` audit event.
3. Run the connectivity test (`POST /api/integrations/splunk-es/:id/test`) to confirm authentication succeeds.
4. Immediately revoke the old token inside Splunk ES.

### Emergency Revocation / Disablement
1. Disable the integration immediately in SoVaEye:
   * `POST /api/integrations/splunk-es/:id/disable` (or `PATCH /api/integrations/splunk-es/:id/enabled` with `{"enabled": false}`).
2. Revoke the token inside Splunk ES.
3. To permanently purge the encrypted record while retaining sanitized audit logs, call `DELETE /api/integrations/splunk-es/:id`.

### Rotating the SecretVault Master Key (`SOVAEYE_PROVIDER_SECRET_KEY`)
1. Copy the current key into `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`.
2. Generate a new 32-byte key (`openssl rand -hex 32`) and set it as `SOVAEYE_PROVIDER_SECRET_KEY`.
3. Restart SoVaEye (existing Splunk ES credentials continue working via automatic decryption fallback to `_PREVIOUS`).
4. **Re-encrypt Stored Credentials Under the New Key:**
   * For AI Providers: run `POST /api/ai-providers/rotate-keys` (or click **Rotate Keys** in **Administration → AI Providers**).
   * **Important for Splunk ES:** `POST /api/ai-providers/rotate-keys` re-encrypts AI provider rows **only**. To re-encrypt each Splunk ES integration under the new primary master key, re-submit or rotate each Splunk ES integration token via `POST /api/integrations/splunk-es/:id/rotate-credential` and verify that each integration's `credentialKeyFingerprint` matches `vault.keyFingerprint` from `GET /api/integrations/splunk-es`.
5. Remove `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` from the host environment and restart SoVaEye.

---

## 15. Connectivity Test Procedure

Execute the strictly read-only connectivity and capability discovery test (`POST /api/integrations/splunk-es/:id/test`, requires `splunk_es.manage`, rate-limited to `6/min`) while passing the session token via `curl -K` rather than command-line arguments:

```bash
curl -fsS -X POST "https://sovaeye.corp.example.internal/api/integrations/splunk-es/<integration-id>/test" \
  -K <(printf 'header = "Authorization: Bearer %s"\n' "$SOVAEYE_SESSION_TOKEN")

unset SOVAEYE_SESSION_TOKEN
```

### What the Connectivity Test Executes (Strictly Read-Only)
1. `GET /services/server/info?output_mode=json` — validates network policy, DNS pinning, TLS/CA trust, and authentication.
2. `GET /services/authentication/current-context?output_mode=json` — inspects effective service-account capabilities.
3. `GET /services/apps/local/SplunkEnterpriseSecuritySuite?output_mode=json` — detects installed ES version.
4. `GET /services/apps/local/missioncontrol?output_mode=json` — detects Mission Control availability.
5. Bounded (`count=1`) read-only probes of Mission Control v2 Findings (`/findings`), Investigations (`/investigations`), and Correlation Searches (`/saved/searches`).

**Safety Guarantees:** The connectivity test never runs arbitrary SPL, never creates or modifies Findings/Notables/Investigations, and never deploys correlation searches.

### Reviewing Results & Diagnostics
* Inspect the returned `testResult` (or call `GET /api/integrations/splunk-es/:id/capabilities`):
  * `outcome`: Expected `connected` (other values: `partially_detected`, `authentication_failed`, `permission_denied`, `tls_failed`, `dns_failed`, `endpoint_blocked`, `timeout`, `unsupported_version`, `unsupported_deployment`, `unavailable`).
  * `adapter`: Expected `es8_adapter` for verified On-Premises ES 8.x.
  * `versionDetection`: Confirm `detectedVersionFamily === "es_8x"`, `detectedSplunkVersion`, and `detectedEsVersion`.
  * `deploymentDetection`: Confirm `detectedDeploymentType === "on_prem"`.
  * `capabilities`: Check each capability's `status` (`supported`, `unsupported`, `requires_permission`, `not_tested`, `deferred`). Note that a successful connectivity test proves basic REST reachability and discovery, **not** that every ES API or write capability is permitted; `mission_control_investigation_update` remains `deferred`.
* Open **Integrations & CLI Tooling → Integration Status** and click **Refresh** to verify the UI shows **Connected** with the latest check timestamp.
* Review **Administration → Audit & Governance** (filter by `splunk_es_integration.`) to confirm sanitized audit events were logged.

---

## 16. Troubleshooting and Common Error Scenarios

> **Security Rule:** Never disable TLS certificate verification, bypass hostname validation, enable HTTP redirects, or allow `0.0.0.0/0` / broad private subnets as a workaround.

| Scenario | Observable Symptom | Likely Cause | Safe Diagnostic Procedure | Corrective Action | Relevant Log / Status Source |
| --- | --- | --- | --- | --- | --- |
| **1. SecretVault not configured or invalid** | `HTTP 503` `SECRET_ENCRYPTION_KEY_MISSING` or `SECRET_ENCRYPTION_KEY_INVALID` on create/update/rotate/decrypt. | `SOVAEYE_PROVIDER_SECRET_KEY` is unset, wrong length (not 32 bytes), or invalid hex/base64. | Check `GET /api/integrations/splunk-es` → `vault.configured`, `vault.valid`, `vault.configurationError`, or inspect **Administration → AI Providers**. | Generate a 32-byte key (`openssl rand -hex 32`), inject it into the server environment, and restart SoVaEye. | `GET /api/integrations/splunk-es` (`vault`), Administration → AI Providers |
| **2. SecretVault persistent storage unavailable** | `vault.persistentStorageEnabled: false`; saving credentials fails closed (`HTTP 503`). | Master key missing/invalid, or SQLite database directory is read-only/unavailable. | Check `GET /api/ready` (`checks.database`) and `GET /api/integrations/splunk-es` (`vault`). Verify directory ownership/permissions on `SOVAEYE_DB_PATH`. | Fix `SOVAEYE_PROVIDER_SECRET_KEY` and ensure local POSIX write permissions (`0700`/`0600`) for the SoVaEye service user, then restart. | `GET /api/ready`, `GET /api/ops/diagnostics`, `GET /api/integrations/splunk-es` |
| **3. Internal hostname not allowlisted** | `HTTP 403` `SPLUNK_ES_HOST_NOT_ALLOWLISTED` on registration or connection test (`outcome: endpoint_blocked`). | Target FQDN is not listed in `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`, or single-label/IP literal was used. | Inspect `GET /api/integrations/splunk-es` → `networkPolicy.allowedInternalHosts` and compare against the exact lowercase FQDN in `endpointUrl`. | Add the exact Search Head FQDN to `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` (paired with `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`) and restart SoVaEye. | `GET /api/integrations/splunk-es` (`networkPolicy`), `audit_logs` |
| **4. Private destination blocked** | `HTTP 403` `SPLUNK_ES_PROHIBITED_DESTINATION` or `SPLUNK_ES_UNSUPPORTED_PRIVATE_IPV6_POLICY` (`outcome: endpoint_blocked`). | Host was placed in `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` instead of `_INTERNAL_HOSTS`, resolved IPv4 is outside `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`, or DNS returns a private IPv6 ULA (`AAAA`) / loopback / metadata address. | Run `dig +short A <fqdn>` and `dig +short AAAA <fqdn>` on the SoVaEye host; compare against `networkPolicy.allowedPrivateIpv4Cidrs`. | Move the host to `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`, add its exact RFC1918 `/32` CIDR to `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`, and ensure DNS does not return private IPv6 ULA records. Restart SoVaEye. | `testResult.errorCode`, `GET /api/integrations/splunk-es` (`networkPolicy`) |
| **5. Port not allowed** | `HTTP 403` `SPLUNK_ES_PORT_NOT_APPROVED` (`outcome: endpoint_blocked`). | Endpoint port (e.g., custom reverse-proxy port) is not in `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` (default `8089,443`). | Inspect `networkPolicy.allowedPorts` via `GET /api/integrations/splunk-es`. | Either point to standard `8089`/`443` or explicitly add the approved management TCP port to `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` and restart SoVaEye. | `GET /api/integrations/splunk-es` (`networkPolicy`), API response |
| **6. DNS resolution failure** | `HTTP 502` `SPLUNK_ES_DNS_FAILED` (`outcome: dns_failed`). | SoVaEye host cannot reach internal DNS, FQDN does not exist in internal DNS, or DNS lookup exceeded the 4-second timeout. | Run `getent hosts <fqdn>` or `dig <fqdn>` from the SoVaEye host. Verify `/etc/resolv.conf` and firewall rules to internal DNS. | Fix internal DNS A-record or host resolver configuration; verify resolution completes promptly. | `testResult.outcome`, `lastErrorCode`, `audit_logs` |
| **7. Connection timeout or refused** | `HTTP 504` `SPLUNK_ES_TIMEOUT` (`outcome: timeout`) or `HTTP 502` `SPLUNK_ES_UNAVAILABLE` (`outcome: unavailable`). | Firewall drops/rejects TCP `8089`/`443`, `splunkd` management port is not listening, or Search Head is overloaded (`> 8s` timeout). | From the SoVaEye host, verify TCP reachability (e.g., `nc -vz <fqdn> 8089`) without sending credentials. Check firewall logs and `splunkd` status on the Search Head. | Permit TCP `8089` (or `443`) from SoVaEye's egress IP to the Search Head and confirm `splunkd` is healthy. | `testResult.outcome`, `testResult.latencyMs`, firewall / `splunkd.log` |
| **8. TLS certificate validation failure** | `HTTP 502` `SPLUNK_ES_TLS_FAILED` (`outcome: tls_failed`), `HTTP 503` `SPLUNK_ES_CA_NOT_CONFIGURED`, or `HTTP 500` `SPLUNK_ES_INVALID_CA_CONFIG`. | Self-signed/internal CA cert not trusted, missing intermediate CA, SAN/hostname mismatch, expired cert, `customCaEnabled: true` without `SOVAEYE_SPLUNK_ES_CA_CERT_PATH`, or malformed PEM file / private key inside bundle. | Inspect `networkPolicy.customCaConfigured`, `customCaCertificateCount`, and `customCaFingerprintSha256`. On the host, test chain with `openssl s_client -connect <fqdn>:8089 -servername <fqdn> -CAfile /etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem -verify_return_error </dev/null`. | Supply a valid PEM CA bundle (root + intermediates, no private keys, `<= 2 MB`), fix Search Head certificate SAN/expiry, ensure `customCaEnabled` matches your TLS setup, and restart SoVaEye. | `testResult.errorCode`, `GET /api/integrations/splunk-es` (`networkPolicy`), `custom_ca_support` capability |
| **9. Authentication failure** | `outcome: authentication_failed` (`SPLUNK_ES_AUTH_FAILED`, Splunk `HTTP 401`). | Token expired, revoked, mistyped, wrong `authenticationType` (`bearer_token` vs `splunk_token`), or Splunk token authentication disabled on the Search Head. | Confirm token status/expiry in Splunk ES (`Settings → Tokens`) and verify `authenticationType` on the SoVaEye record (`GET /api/integrations/splunk-es/:id`). | Enable token authentication in Splunk if disabled, issue a fresh token, and rotate it in SoVaEye via `POST /api/integrations/splunk-es/:id/rotate-credential`. | `testResult.outcome`, `audit_logs`, Splunk `splunkd_access.log` |
| **10. Missing Splunk permissions** | `outcome: permission_denied` (`SPLUNK_ES_PERMISSION_DENIED`, Splunk `HTTP 403`) or individual capabilities marked `requires_permission`. | Dedicated Splunk service account lacks read access to `/services/server/info`, `/services/apps/local/*`, or Mission Control v2 endpoints. | Inspect `GET /api/integrations/splunk-es/:id/capabilities` to see which specific capabilities report `requires_permission`. | Grant only the minimum required read capabilities to the dedicated Splunk service-account role, then re-run `POST /api/integrations/splunk-es/:id/test`. | `GET /api/integrations/splunk-es/:id/capabilities`, Splunk audit/access logs |
| **11. Integration registration failure** | `HTTP 400`, `403`, `409`, or `503` on `POST /api/integrations/splunk-es`. | Duplicate integration `name` (`409 SPLUNK_ES_NAME_CONFLICT`), forbidden client key (`400 SPLUNK_ES_FORBIDDEN_FIELD`), pasted `Bearer ` prefix in token (`400 SPLUNK_ES_CREDENTIAL_INVALID`), missing `splunk_es.manage` RBAC permission (`403`), or unconfigured SecretVault/allowlist. | Read the sanitized JSON `code` and `error` fields in the API response and verify caller permissions via `GET /api/auth/me`. | Correct the offending field (origin-only HTTPS URL, raw token without scheme prefix, unique name), ensure caller holds `splunk_es.manage`, and verify SecretVault + network allowlists. | API error response (`code`), **Administration → Audit & Governance** |
| **12. Connectivity test failure or rate limit** | `HTTP 429` `SPLUNK_ES_TEST_RATE_LIMITED` or `outcome: partially_detected` / `unsupported_version`. | More than `6` tests in 60s, or `/services/apps/local/SplunkEnterpriseSecuritySuite` / `missioncontrol` returned `403`/`404` or non-ES 8.x version. | Wait for `Retry-After` seconds on `429`. Inspect `testResult.versionDetection.detectionEvidence` and `capabilities`. | Ensure the target URL points to the Splunk **ES 8.x Search Head** (not an Indexer or Universal Forwarder) and that the service account can read ES app metadata. | `testResult`, `GET /api/integrations/splunk-es/:id/capabilities` |
| **13. Environment variables not loaded after restart** | `vault.configured: false` or `networkPolicy.allowedInternalHosts: []` despite editing a `.env` file. | `server.ts` does **not** auto-load `.env`; old process was not restarted; or systemd unit is missing `EnvironmentFile=` / `daemon-reload`. | Check `GET /api/health` (`uptimeSeconds` should reset after restart) and `GET /api/integrations/splunk-es` (`vault` and `networkPolicy`). Confirm `EnvironmentFile=` path and file permissions (`0600`, readable by service user). | Inject variables via systemd `EnvironmentFile=` or `node --env-file=... server.ts`, run `systemctl daemon-reload && systemctl restart <service>`, and re-verify `GET /api/integrations/splunk-es`. | `GET /api/health`, `GET /api/integrations/splunk-es`, `systemctl status` / `journalctl` |

---

## 17. Production Deployment & Security Checklists

### Production Deployment Checklist
- [ ] Dedicated non-root Linux service account and local POSIX directory (`chmod 700`) provisioned for `SOVAEYE_DB_PATH` and `SOVAEYE_BACKUP_DIR`.
- [ ] `NODE_ENV=production`, `SOVAEYE_DB_PATH`, `SOVAEYE_BACKUP_DIR`, and `SOVAEYE_BOOTSTRAP_TOKEN` configured and verified.
- [ ] `SOVAEYE_PROVIDER_SECRET_KEY` (32-byte key) generated locally, stored in a secret manager / `chmod 600` host file, and backed up separately from SQLite backups.
- [ ] `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` scoped to the exact ES 8.x Search Head FQDN(s) and paired with narrowly scoped RFC1918 `/32` CIDR(s) in `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`.
- [ ] `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` narrowed to the exact management port (`8089` or `443`).
- [ ] For internal PKI: `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` configured with valid PEM CA certificate(s) only (no private keys, `<= 2 MB`, read-only permissions).
- [ ] SoVaEye built (`npm ci && npm run build`), started/restarted with environment injected (not relying on `.env` auto-loading), and verified via `GET /api/health` and `GET /api/ready`.
- [ ] `GET /api/integrations/splunk-es` confirms `vault.valid === true`, `vault.persistentStorageEnabled === true`, and `networkPolicy.privateDestinationsEnabled === true`.
- [ ] Dedicated least-privilege Splunk ES 8.x service account and bounded-lifetime token provisioned.
- [ ] Integration registered via `POST /api/integrations/splunk-es`, verified via `POST /api/integrations/splunk-es/:id/test` (`outcome: connected`, `detectedVersionFamily: es_8x`, `adapter: es8_adapter`), and confirmed in **Integrations & CLI Tooling → Integration Status**.

### Administrator Security Checklist
- [ ] Dedicated least-privilege SoVaEye role (`Integration Operator`) used for integration setup rather than sharing `Super Admin` credentials.
- [ ] Dedicated least-privilege Splunk ES service account used (no `admin` / `sc_admin` privileges; separate from Splunk HEC tokens).
- [ ] No plaintext secrets or master keys stored in Git, `.env` files inside repositories, shell history, tickets, screenshots, or logs.
- [ ] Narrow `/32` RFC1918 CIDRs and exact FQDNs enforced (no broad `/8`/`/16` ranges or unnecessary suffixes).
- [ ] Strict TLS verification (`tlsVerificationRequired: true`) and redirect blocking (`redirectsAllowed: false`) confirmed intact.
- [ ] Automated SQLite backup schedule (`POST /api/ops/backup`) and off-host encrypted backup verification configured alongside separate master-key escrow.
- [ ] Token expiration calendar and rotation runbook (`POST /api/integrations/splunk-es/:id/rotate-credential`) established.
- [ ] Audit log review enabled in **Administration → Audit & Governance** for `splunk_es_integration.*` events.
