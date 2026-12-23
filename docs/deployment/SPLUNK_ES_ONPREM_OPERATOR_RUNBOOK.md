# Splunk ES 8.x On-Premises — Operator Execution Runbook

This runbook provides an end-to-end, sequential execution procedure for an authorized system administrator to configure SoVaEye's host runtime, establish encrypted credential storage and scoped outbound network controls, register an approved **on-premises Splunk Enterprise Security (ES) 8.x** integration, and execute one read-only connectivity test.

For deeper architecture and troubleshooting details, refer to:
- [Splunk ES 8.x On-Premises Deployment & Runtime Configuration Guide](../integrations/SPLUNK_ES_8_ON_PREMISES.md)
- [Splunk ES Environment Variables Reference](../configuration/SPLUNK_ES_ENVIRONMENT_VARIABLES.md)
- [Non-Secret On-Premises Environment Template](../../config/examples/splunk-es-onprem.env.example)
- [Local Read-Only Configuration Validator](../../scripts/validate-splunk-es-onprem-config.sh)

> **Operational Scope & Safety Boundary**
> - This procedure configures **read-only connectivity and capability discovery** against an approved Splunk ES 8.x Search Head.
> - Do **not** weaken TLS verification, disable redirect blocking, allow `0.0.0.0/0`, or bypass outbound allowlists.
> - Do **not** place secrets in Git, command-line arguments (`argv`), shell history, tickets, screenshots, or logs.
> - Splunk ES 8.x Investigation triage mutations remain **disabled and unmounted** by default (`HTTP 404`) and are outside the scope of this runbook.

---

## A. Pre-Deployment Inventory

Collect and verify every item below with your Splunk ES and infrastructure administrators before modifying host configuration. All values below are **placeholders** — replace them with your organization's approved values during execution.

| Inventory Item | Placeholder Example | Verification Requirement |
| --- | --- | --- |
| **Splunk ES 8.x Search Head FQDN** | `splunk-es-sh01.corp.example.internal` | Multi-label FQDN only. Raw IP literals and single-label hostnames are rejected by SoVaEye. |
| **Splunk REST API TCP Port** | `8089` *(or `443` if reverse-proxied)* | Must serve HTTPS (`splunkd` management REST or TLS reverse proxy) with **no HTTP redirects**. |
| **Resolved Destination IPv4 Address(es)** | `10.24.8.15` | Must be RFC1918 IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`). Confirm internal DNS returns **no** private IPv6 ULA (`AAAA`) or unapproved mixed IPs (`dig +short A <fqdn>` and `dig +short AAAA <fqdn>`). |
| **Required Private CIDR** | `10.24.8.15/32` | Prefer a single-host `/32` CIDR (or smallest dedicated Search Head subnet, e.g., `/28`). |
| **TLS Certificate Chain & CA Requirements** | Internal PKI PEM bundle at `/etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem` *(or public CA)* | Search Head TLS certificate must be unexpired with a SAN matching the FQDN. If signed by an internal CA, obtain the PEM Root + Intermediate CA certificates (**no private keys**, `<= 2 MB`). |
| **SoVaEye Runtime Deployment Method** | Single-instance Linux Node.js `>= 22.5.0` behind TLS reverse proxy (`systemd` or `node --env-file`) | Docker and Kubernetes are **not** packaged or supported in this release. SQLite must reside on local POSIX disk (not NFS/SMB). |
| **SoVaEye Runtime Service Account** | `sovaeye` (non-root Linux account) | Owns SQLite data/backup directories (`chmod 700`) and reads the protected env file (`chmod 600`) and optional CA bundle (`chmod 640`/`644`). |
| **Approved Read-Only Splunk Service Account & Token** | Dedicated non-human Splunk account + bounded-lifetime JWT (`bearer_token`) or Splunk token (`splunk_token`) | Minimum read-only capabilities for `/services/server/info`, `/services/authentication/current-context`, `/services/apps/local/SplunkEnterpriseSecuritySuite`, `/services/apps/local/missioncontrol`, and Mission Control v2 read endpoints. Never use `admin`/`sc_admin` or username/password auth. |
| **SoVaEye Administrator Account & RBAC Permission** | User assigned **`Integration Operator`** (`splunk_es.view`, `splunk_es.manage`) or **`Super Admin`** | Note: The default `Administrator` role and Splunk HEC (`splunk.manage`) do **not** include `splunk_es.manage`. |

---

## B. SecretVault Configuration

SoVaEye encrypts Splunk ES tokens before storing them in SQLite (`splunk_es_integrations`) using **AES-256-GCM** (`src/ai/secretVault.ts`) with a unique 12-byte random IV, 16-byte authentication tag, and per-integration AAD (`splunk_es_integration:<id>:auth:<authenticationType>:v1`). Plaintext credential storage is prohibited; if `SOVAEYE_PROVIDER_SECRET_KEY` is missing or malformed, SoVaEye fails closed (`HTTP 503`).

### 1. Accepted Key Encodings (Verified Against Implementation)
`SOVAEYE_PROVIDER_SECRET_KEY` must decode to **exact 32 bytes (256 bits)** in one of two formats (leading/trailing whitespace is trimmed):
- **Hexadecimal (Recommended):** Exactly **64 hex characters** (`[0-9a-fA-F]{64}`).
- **Base64 / Base64URL:** Exactly **43–44 canonical Base64 or Base64URL characters** decoding to 32 bytes.

### 2. Local Key Generation Without Terminal/History Exposure
Never generate or commit keys in a repository, and never echo keys into shared terminals or logs. Generate the key directly into a protected `chmod 600` file on the target host (or import it from your enterprise secret manager):

```bash
# 1. Create a root/service-owned directory and 0600 environment file outside the repository
sudo install -d -m 700 -o sovaeye -g sovaeye /etc/sovaeye
sudo install -m 600 -o sovaeye -g sovaeye /dev/null /etc/sovaeye/sovaeye.env

# 2. Populate the non-secret template first
sudo cp config/examples/splunk-es-onprem.env.example /etc/sovaeye/sovaeye.env
sudo chown sovaeye:sovaeye /etc/sovaeye/sovaeye.env
sudo chmod 600 /etc/sovaeye/sovaeye.env

# 3. Generate a 32-byte key directly into the protected file without printing it to stdout
#    or passing it in command-line arguments (uses Node.js, already required on the host)
sudo -u sovaeye bash -c '
  set +o history
  umask 077
  KEY=$(openssl rand -hex 32) \
  node -e '\''
    const fs = require("node:fs");
    const p = "/etc/sovaeye/sovaeye.env";
    const text = fs.readFileSync(p, "utf8");
    const placeholder = "SOVAEYE_PROVIDER_SECRET_KEY=<REPLACE_WITH_64_HEX_CHAR_OR_44_CHAR_BASE64_KEY>";
    if (!text.includes(placeholder)) throw new Error("Placeholder not found in " + p);
    fs.writeFileSync(p, text.replace(placeholder, "SOVAEYE_PROVIDER_SECRET_KEY=" + process.env.KEY), { mode: 0o600 });
  '\''
'
```

*(Alternatively, retrieve the 32-byte key from your organization's enterprise secret manager and write it into `/etc/sovaeye/sovaeye.env` with mode `0600`.)*

### 3. Key Backup, Rotation & Accidental Replacement Protection
- **Separate Escrow Required:** SQLite backups (`POST /api/ops/backup`, requires `backups.create`) contain encrypted ciphertext only and **never** contain `SOVAEYE_PROVIDER_SECRET_KEY`. Store an access-controlled backup of the master key separately in your enterprise secret vault/HSM.
- **Preventing Data Loss & Rotation Nuance:** Replacing `SOVAEYE_PROVIDER_SECRET_KEY` without preserving the old key in `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` immediately breaks decryption of all stored credentials (`HTTP 500 SECRET_DECRYPTION_FAILED`), requiring manual token re-entry for every integration. During rotation, note that `POST /api/ai-providers/rotate-keys` re-encrypts AI Provider rows **only** — each Splunk ES integration must be individually re-encrypted via `POST /api/integrations/splunk-es/:id/rotate-credential` (verifying `credentialKeyFingerprint === vault.keyFingerprint`) before removing `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`.
- **Verification After Restart:** Never inspect the raw key value. Verify runtime loading via `GET /api/integrations/splunk-es` (available to `Integration Operator` and `Super Admin`; confirm `vault.configured === true`, `vault.valid === true`, `vault.persistentStorageEnabled === true`, and record the non-sensitive 16-character `vault.keyFingerprint`). Users with `ai_providers.view` (`Super Admin`, `Administrator`, `Security Manager`) can also verify SecretVault status in **Administration → AI Providers**.

---

## C. On-Premises Outbound Policy

Configure all four server-side policy variables in `/etc/sovaeye/sovaeye.env` to match your approved inventory. Leave `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` **unset** for private RFC1918 on-premises deployments (that variable is strictly for Splunk Cloud / publicly routable HTTPS hosts).

```ini
# Exact Search Head FQDN (multi-label only; no "*" wildcards, no raw IP literals)
SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS=splunk-es-sh01.corp.example.internal

# Single-host RFC1918 IPv4 /32 CIDR matching the resolved A record of the FQDN above
SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS=10.24.8.15/32

# Narrow to the exact approved Splunk ES HTTPS REST port (default if unset: 8089,443)
SOVAEYE_SPLUNK_ES_ALLOWED_PORTS=8089

# Optional — required ONLY if the Search Head uses an enterprise/internal PKI certificate
SOVAEYE_SPLUNK_ES_CA_CERT_PATH=/etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem
```

### Parser & Policy Rules Enforced by SoVaEye (`src/integrations/splunk/es/splunkEsSecurity.ts`)
1. **Mandatory Pairing:** Setting `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` without `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` fails closed (`HTTP 400 SPLUNK_ES_INVALID_NETWORK_POLICY`).
2. **Hostname Syntax:** Exact multi-label FQDN (`splunk-es-sh01.corp.example.internal`) or dot-prefixed domain suffix (`.corp.example.internal`, >= 2 labels). Wildcards (`*.corp.example.internal`), raw IPs (`10.24.8.15`), single-label names (`splunk`), loopback, `.arpa`, and cloud metadata namespaces are rejected.
3. **CIDR Scope:** The runtime parser accepts RFC1918 IPv4 CIDRs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) with prefix `/8`–`/32` and no leading zeros where the entire network-to-broadcast range lies inside one RFC1918 block. `0.0.0.0/0`, public ranges, loopback, link-local/metadata, CGNAT, cross-boundary masks, and private IPv6 ULA (`fc00::/7`) are rejected fail-closed. Although the parser syntactically accepts broad RFC1918 ranges (`/8`–`/16`), **always use a single-host `/32` CIDR** (or the smallest dedicated Search Head subnet) for least-privilege SSRF defense; the local validator flags masks broader than `/24` with `[WARN]`.
4. **Custom CA Bundle Setup (If Using Internal PKI):**
   ```bash
   sudo install -d -m 755 -o root -g sovaeye /etc/sovaeye/certs
   sudo install -m 640 -o root -g sovaeye /path/to/enterprise-splunk-ca-bundle.pem /etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem
   ```
   - Must be a regular PEM file (`1 byte–2 MB`) containing valid X.509 `-----BEGIN CERTIFICATE-----` blocks only (blank lines and `#` comments allowed; private keys rejected with `HTTP 500 SPLUNK_ES_INVALID_CA_CONFIG`).
   - `rejectUnauthorized: true` and redirect blocking (`redirectsAllowed: false`) remain unconditionally enforced.

### Run the Local Read-Only Pre-Restart Validator
Before restarting SoVaEye, run the local validation script against your protected environment file (executes zero network calls and prints zero secrets):

```bash
sudo -u sovaeye bash scripts/validate-splunk-es-onprem-config.sh --env-file /etc/sovaeye/sovaeye.env
```

Do not proceed until all required checks report `PASS`.

---

## D. Runtime Configuration and Safe Restart

> **Critical Implementation Fact:** `server.ts` does **not** import or call `dotenv.config()`. Simply saving a `.env` file in the repository directory will **not** load variables into SoVaEye. Variables must be injected into the Node.js process environment (`process.env`) when the server starts.

SoVaEye supports single-instance Linux Node.js `>= 22.5.0` execution via two verified startup methods:

### Method 1 — Production Linux `systemd` Service (Recommended)
Because the repository does not bundle a pre-packaged `.service` file, create and manage an administrator-owned unit file (adjust `WorkingDirectory`, `User`, `Group`, and `ExecStart` Node.js binary path for your host):

1. Ensure local POSIX data and backup directories exist with `0700` permissions:
   ```bash
   sudo install -d -m 700 -o sovaeye -g sovaeye /var/lib/sovaeye /var/lib/sovaeye/backups
   ```
2. Confirm `/etc/sovaeye/sovaeye.env` also sets required production runtime settings (`NODE_ENV=production`, `PORT=3000`, `SOVAEYE_DB_PATH=/var/lib/sovaeye/sovaeye.sqlite`, `SOVAEYE_BACKUP_DIR=/var/lib/sovaeye/backups`, and `SOVAEYE_BOOTSTRAP_TOKEN` >= 16 chars if first-run bootstrap has not yet completed).
3. Build the production frontend bundle (`npm ci && npm run build`).
4. Create `/etc/systemd/system/sovaeye.service`:
   ```ini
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

   NoNewPrivileges=true
   PrivateTmp=true
   ProtectSystem=strict
   ReadWritePaths=/var/lib/sovaeye

   [Install]
   WantedBy=multi-user.target
   ```
5. **Ownership & Runtime Access Note:** Under `systemd`, the service manager reads `EnvironmentFile=` as `root` before dropping privileges to `User=sovaeye`, so `root:root` `0600` works for `systemd`-only hosts. Using `sovaeye:sovaeye` `0600` allows both `systemd` and direct `sudo -u sovaeye` execution of `node --env-file=...` and `scripts/validate-splunk-es-onprem-config.sh --env-file ...`.
6. **Node.js TypeScript Execution Note:** `npm run start` executes `node server.ts`. On Node.js `>= 22.18` (verified on `v22.24.0`), `node server.ts` runs TypeScript directly by default; on Node.js `22.5`–`22.17`, run via `node --experimental-strip-types server.ts` or `npx tsx server.ts`.
7. Reload systemd and perform a graceful restart (`SIGTERM` flips `/api/ready` to `503`, drains in-flight requests, runs `PRAGMA wal_checkpoint(TRUNCATE)`, and closes SQLite cleanly):
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable sovaeye
   sudo systemctl restart sovaeye
   sudo systemctl status sovaeye --no-pager
   ```

### Method 2 — Direct Node.js 22 `--env-file` Execution (Staging / Non-systemd Hosts)
```bash
npm ci
npm run build
sudo -u sovaeye node --env-file=/etc/sovaeye/sovaeye.env server.ts
```
*(For local non-production evaluation with `npm run dev`, export variables from a `chmod 600` file outside Git using `set -a; source /path/to/sovaeye.env; set +a; npm run dev`.)*

### Verify Health, Readiness & Runtime Environment Loading
```bash
# 1. Liveness check (expected HTTP 200 and low uptimeSeconds confirming fresh restart)
curl -fsS http://127.0.0.1:3000/api/health

# 2. Readiness check (expected HTTP 200 with SQLite & migration readiness)
curl -fsS http://127.0.0.1:3000/api/ready
```

---

## E. Integration Registration and Single Connectivity Test

### Current UI vs. API Boundary & Role-Specific UI Visibility
- **Web UI (Read-Only Visibility):**
  - **Integrations & CLI Tooling → Integration Status** shows the live summary row for **Splunk Enterprise Security — REST API (ES 7.x / 8.x, On-Prem & Cloud)** (`splunk_es_rest`) (visible to `Integration Operator` and `Super Admin` via `integrations.view` / `splunk_es.view`).
  - **Administration → AI Providers** shows SecretVault readiness (`configured`, `valid`, 16-char fingerprint) — requires `ai_providers.view` (`Super Admin`, `Administrator`, or `Security Manager`; `Integration Operator` verifies SecretVault via `GET /api/integrations/splunk-es` instead).
  - **Administration → Audit & Governance** shows secret-free audit records (`splunk_es_integration.*`) — requires `audit.view` (`Super Admin`, `Administrator`, `Security Manager`, or `Auditor`; `Integration Operator` does not hold `audit.view` by default).
- **API-Only Operations (Current Release):** Creating, updating, rotating credentials for, and testing Splunk ES REST integrations are currently performed via the authenticated **`/api/integrations/splunk-es`** REST API because an interactive Splunk ES configuration form is not yet implemented in the web UI.

> **Secret Hygiene Rule for All CLI Commands Below:**
> Every example uses Bash built-ins (`read -rs`, `printf`) paired with `jq -Rs` (stdin) and `curl -K <(...)` (file-descriptor config stream) so neither your password, your SoVaEye session token, nor the Splunk ES service-account token ever enters shell history or process command-line arguments (`/proc/<pid>/cmdline`).

### Step 1 — Authenticate to SoVaEye (`POST /api/auth/login`)
Set your SoVaEye base URL (via your reverse proxy or local loopback) and authenticate interactively as a user with `splunk_es.manage` (recommended: `Integration Operator` or `Super Admin`):

```bash
SOVAEYE_URL="https://sovaeye.corp.example.internal"   # Replace with your SoVaEye URL (or http://127.0.0.1:3000 locally)

read -r  -p "SoVaEye Username: " SOVAEYE_USER
read -rs -p "SoVaEye Password: " SOVAEYE_PASS; echo

SOVAEYE_SESSION_TOKEN=$(
  printf '%s' "$SOVAEYE_PASS" | jq -Rs --arg u "$SOVAEYE_USER" '{username: $u, password: .}' | \
    curl -fsS -X POST "${SOVAEYE_URL}/api/auth/login" \
      -H "Content-Type: application/json" \
      --data-binary @- | jq -r '.accessToken'
)
unset SOVAEYE_PASS

test -n "$SOVAEYE_SESSION_TOKEN" && [ "$SOVAEYE_SESSION_TOKEN" != "null" ] && echo "Login succeeded (token stored in memory only)."
```

### Step 2 — Verify Required RBAC Permission (`GET /api/auth/me`)
Confirm your authenticated account holds both `splunk_es.view` and `splunk_es.manage`:

```bash
curl -fsS "${SOVAEYE_URL}/api/auth/me" \
  -K <(printf 'header = "Authorization: Bearer %s"\n' "$SOVAEYE_SESSION_TOKEN") | \
  jq '{username: .user.username, roles: .user.roles, hasView: (.user.permissions | index("splunk_es.view") != null), hasManage: (.user.permissions | index("splunk_es.manage") != null)}'
```
*Both `hasView` and `hasManage` must be `true`.*

### Step 3 — Verify Runtime SecretVault & Outbound Network Policy (`GET /api/integrations/splunk-es`)
Confirm the running process loaded your environment variables before registering:

```bash
curl -fsS "${SOVAEYE_URL}/api/integrations/splunk-es" \
  -K <(printf 'header = "Authorization: Bearer %s"\n' "$SOVAEYE_SESSION_TOKEN") | \
  jq '{vault, networkPolicy, existingIntegrationCount: (.integrations | length)}'
```
Verify:
- `vault.configured === true`, `vault.valid === true`, `vault.persistentStorageEnabled === true`, `vault.keyFingerprint` is a 16-char hex string.
- `networkPolicy.privateDestinationsEnabled === true`.
- `networkPolicy.allowedInternalHosts` contains your Search Head FQDN.
- `networkPolicy.allowedPrivateIpv4Cidrs` contains your `/32` CIDR.
- `networkPolicy.allowedPorts` contains your management port (`8089` or `443`).
- `networkPolicy.tlsVerificationRequired === true` and `networkPolicy.redirectsAllowed === false`.
- If using internal PKI: `networkPolicy.customCaConfigured === true` and `networkPolicy.customCaCertificateCount >= 1`.

### Step 4 — Register the Splunk ES 8.x Integration (`POST /api/integrations/splunk-es`)
Submit the approved read-only service-account token **only** through the authenticated API (raw token without `Bearer ` or `Splunk ` prefix; set `customCaEnabled` to `false` if using a publicly trusted certificate):

```bash
read -rs -p "Splunk ES Service Account Token (raw, no Bearer/Splunk prefix): " SPLUNK_ES_TOKEN; echo

CREATE_RESPONSE=$(
  printf '%s' "$SPLUNK_ES_TOKEN" | jq -Rs \
    --arg name "Splunk-ES8-OnPrem-Primary" \
    --arg desc "Approved on-premises Splunk ES 8.x Search Head (read-only service account)" \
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
    }' | curl -fsS -X POST "${SOVAEYE_URL}/api/integrations/splunk-es" \
      -K <(printf 'header = "Authorization: Bearer %s"\n' "$SOVAEYE_SESSION_TOKEN") \
      -H "Content-Type: application/json" \
      --data-binary @-
)
unset SPLUNK_ES_TOKEN

INTEGRATION_ID=$(printf '%s' "$CREATE_RESPONSE" | jq -r '.integration.id')
printf '%s\n' "$CREATE_RESPONSE" | jq '.integration | {id, name, enabled, endpointUrl, destinationScope, deploymentType, configuredVersionFamily, authenticationType, customCaEnabled, hasCredentials, credentialMaskedHint, credentialKeyFingerprint}'
```

### Step 5 — Verify Encrypted Storage & Registration Confirmation
Confirm from the sanitized JSON output above (and optionally re-fetch `GET /api/integrations/splunk-es/${INTEGRATION_ID}`):
- `id` starts with `splkes_` and `enabled === true`.
- `destinationScope === "approved_internal_https"`.
- `hasCredentials === true` and `credentialMaskedHint` shows only `"••••XXXX"`.
- `credentialKeyFingerprint` matches `vault.keyFingerprint` from Step 3 (proving AES-256-GCM encryption under the active SecretVault master key).
- No plaintext token, ciphertext, IV, or auth tag appears anywhere in the response.
- In the web UI, open **Integrations & CLI Tooling → Integration Status**, click **Refresh**, and confirm the **Splunk Enterprise Security — REST API** row lists `1` configured integration.

### Step 6 — Execute One Read-Only Connectivity Test (`POST /api/integrations/splunk-es/:id/test`)
Execute **one** read-only connectivity and capability discovery check (rate-limited to `6/min`, never runs arbitrary SPL, never modifies Splunk state):

```bash
curl -fsS -X POST "${SOVAEYE_URL}/api/integrations/splunk-es/${INTEGRATION_ID}/test" \
  -K <(printf 'header = "Authorization: Bearer %s"\n' "$SOVAEYE_SESSION_TOKEN") | \
  jq '{
    outcome: .testResult.outcome,
    httpStatus: .testResult.httpStatus,
    latencyMs: .testResult.latencyMs,
    adapter: .testResult.adapter,
    errorCode: .testResult.errorCode,
    versionDetection: .testResult.versionDetection,
    deploymentDetection: .testResult.deploymentDetection,
    capabilities: (.testResult.capabilities | map({capability, status}))
  }'
```

### Step 7 — Review Sanitized Diagnostics & Clean Up Session
1. Review the capability report (`GET /api/integrations/splunk-es/${INTEGRATION_ID}/capabilities`) if you need per-capability permission detail.
2. Open **Integrations & CLI Tooling → Integration Status** and confirm status shows **Connected**.
3. Have a user with `audit.view` (such as `Auditor` or `Super Admin`) review **Administration → Audit & Governance** and confirm secret-free `splunk_es_integration.created` and `splunk_es_integration.connection_tested` events were logged.
4. Revoke the temporary CLI session and clear shell memory:
   ```bash
   curl -fsS -X POST "${SOVAEYE_URL}/api/auth/logout" \
     -K <(printf 'header = "Authorization: Bearer %s"\n' "$SOVAEYE_SESSION_TOKEN") >/dev/null
   unset SOVAEYE_SESSION_TOKEN CREATE_RESPONSE INTEGRATION_ID
   ```

---

## F. Post-Configuration Verification Checklist

Evaluate every row below before declaring onboarding complete. **Any `FAIL` or `BLOCKED` item stops sign-off.**

| # | Verification Area | Evidence Source | PASS Criteria | FAIL Criteria | BLOCKED Criteria |
| --- | --- | --- | --- | --- | --- |
| 1 | **Server Health & Readiness** | `GET /api/health` & `GET /api/ready` | Both return `HTTP 200`; `uptimeSeconds` reflects post-restart boot. | Non-`200` HTTP status, crash loop, or SQLite readiness failure. | Service not restarted after editing environment file. |
| 2 | **SecretVault Readiness** | `GET /api/integrations/splunk-es` → `vault` | `configured: true`, `valid: true`, `keyFingerprint` non-null (16 hex chars), `configurationError: null`. | `valid: false` (`SECRET_ENCRYPTION_KEY_INVALID`). | `configured: false` (`SOVAEYE_PROVIDER_SECRET_KEY` unset in running process). |
| 3 | **Persistent Secret Storage** | `GET /api/integrations/splunk-es` → `vault` | `persistentStorageEnabled: true` and SQLite file on local POSIX disk (`0600`). | `persistentStorageEnabled: false` or write error (`HTTP 503`). | Database directory permissions or key missing. |
| 4 | **Environment Variable Loading** | `GET /api/integrations/splunk-es` (`vault`, `networkPolicy`) | All configured Splunk ES and SecretVault values reflected in API summary after restart. | Server fails startup validation (`validateRuntimeConfig`). | `.env` edited without injecting into process environment or restarting server. |
| 5 | **Internal Hostname Allowlist** | `networkPolicy.allowedInternalHosts` | Contains exact approved Search Head FQDN; no wildcards or raw IPs. | `HTTP 400 SPLUNK_ES_INVALID_NETWORK_POLICY` or `HTTP 403 SPLUNK_ES_HOST_NOT_ALLOWLISTED`. | `allowedInternalHosts: []` (unset). |
| 6 | **Private CIDR Authorization** | `networkPolicy.allowedPrivateIpv4Cidrs` & `privateDestinationsEnabled` | `privateDestinationsEnabled: true`; contains narrow RFC1918 `/32` (or approved minimal subnet) matching DNS `A` record; no private IPv6 ULA. | `HTTP 400 SPLUNK_ES_INVALID_NETWORK_POLICY` or `HTTP 403 SPLUNK_ES_PROHIBITED_DESTINATION` / `SPLUNK_ES_UNSUPPORTED_PRIVATE_IPV6_POLICY`. | `allowedPrivateIpv4Cidrs: []` (unset). |
| 7 | **Allowed REST Port** | `networkPolicy.allowedPorts` | Contains approved HTTPS REST port (`8089` or `443`). | `HTTP 403 SPLUNK_ES_PORT_NOT_APPROVED` or invalid port syntax. | Firewall blocks TCP `8089`/`443` from SoVaEye egress IP (`timeout`/`unavailable`). |
| 8 | **TLS Certificate Validation** | `networkPolicy` & `testResult` | `tlsVerificationRequired: true`, `redirectsAllowed: false`; if internal PKI, `customCaConfigured: true`, `customCaCertificateCount >= 1`, and test has no TLS error. | `outcome: tls_failed` (`SPLUNK_ES_TLS_FAILED`) or `HTTP 500 SPLUNK_ES_INVALID_CA_CONFIG`. | `customCaEnabled: true` while `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` is unset (`HTTP 503 SPLUNK_ES_CA_NOT_CONFIGURED`). |
| 9 | **Integration Registration** | `POST /api/integrations/splunk-es` & `GET /api/integrations/splunk-es/:id` | Exactly one enabled integration (`splkes_...`), `destinationScope: approved_internal_https`, `hasCredentials: true`, `credentialKeyFingerprint === vault.keyFingerprint`. | `HTTP 400`/`403`/`409`/`503` on registration or unintended duplicates. | Caller lacks `splunk_es.manage` RBAC permission (`HTTP 403`). |
| 10 | **Authentication Result** | `POST /api/integrations/splunk-es/:id/test` | Authenticated cleanly (not `authentication_failed` or `permission_denied`). | `outcome: authentication_failed` (`HTTP 401`) or `permission_denied` (`HTTP 403`). | Service account or token not yet provisioned in Splunk ES. |
| 11 | **Connectivity Test Outcome** | `POST /api/integrations/splunk-es/:id/test` & `GET .../capabilities` | `outcome: connected`, `adapter: es8_adapter`, `detectedVersionFamily: es_8x`, `detectedDeploymentType: on_prem`, `mission_control_investigation_update` remains `deferred`. | `tls_failed`, `dns_failed`, `endpoint_blocked`, `timeout`, `unsupported_version`, `unsupported_deployment`, or `unavailable`. | Upstream preflight or registration item (1–10) not yet passed (`0` tests invoked). |

---

## Related Documentation
- [Splunk ES 8.x On-Premises Deployment & Runtime Configuration Guide](../integrations/SPLUNK_ES_8_ON_PREMISES.md)
- [Splunk ES Environment Variables Reference](../configuration/SPLUNK_ES_ENVIRONMENT_VARIABLES.md)
- [Controlled Enterprise Pilot Deployment Guide](../STAGE_7I_DEPLOYMENT_GUIDE.md)
- [Secret Management & Security Model](../STAGE_8N1_SECRET_MANAGEMENT_SECURITY.md)
