# Splunk Enterprise Security (ES) — Environment Variables Reference

This reference documents every server-side environment variable used by SoVaEye to encrypt Splunk Enterprise Security (ES) credentials, enforce outbound network allowlists, and verify internal TLS certificate authorities.

All variables in this document are **server-side only**. They cannot be supplied or overridden through the web interface, REST API payloads, or browser storage.

> **Important Runtime Note on `.env` Files:** The SoVaEye server (`server.ts`) reads configuration directly from `process.env` and does **not** automatically load a `.env` file on startup. When running locally or on Linux, inject these variables through your service manager (for example, a systemd `EnvironmentFile`), your secret manager, Node.js `--env-file`, or exported shell variables before starting the process.

---

## Quick Reference Summary

| Variable Name | Status (On-Premises ES 8.x) | Default | Server Restart Required |
| --- | --- | --- | :---: |
| `SOVAEYE_PROVIDER_SECRET_KEY` | **Required** | *(unset — encrypted storage disabled)* | Yes |
| `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` | Optional *(key rotation only)* | *(unset)* | Yes |
| `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` | **Required** *(for private RFC1918 networks)* | *(unset — empty)* | Yes |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` | **Required** *(when internal hosts are set)* | *(unset — private destinations blocked)* | Yes |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` | Optional | `8089,443` | Yes |
| `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` | Optional *(required for internal PKI)* | *(unset — system root CAs only)* | Yes *(recommended on file update too)* |
| `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` | Optional *(Splunk Cloud / public HTTPS only)* | *(unset — empty)* | Yes |

> **Isolation from Splunk HEC:** Splunk Enterprise Security REST variables (`SOVAEYE_SPLUNK_ES_*`) are completely separate from Splunk HTTP Event Collector variables (`SOVAEYE_SPLUNK_*`) and webhook delivery variables (`SOVAEYE_DELIVERY_*`). Configuring a host for Splunk HEC does **not** authorize Splunk ES REST connectivity.

---

## 1. SecretVault Encryption Variables

### `SOVAEYE_PROVIDER_SECRET_KEY`

* **Status:** **Required** to persist, update, rotate, or use Splunk ES credentials (shared with AI Providers, Slack Webhooks, and Splunk HEC).
* **Purpose:** Supplies the 256-bit master key for SoVaEye's authenticated AES-256-GCM SecretVault. Each Splunk ES credential token is encrypted with a unique 12-byte random IV, a 16-byte authentication tag, and per-integration Associated Authenticated Data (AAD) binding the integration ID and authentication type before storage in SQLite. The master key itself is never stored in SQLite, backups, logs, or API responses.
* **Accepted Format:** Exactly **32 bytes (256 bits)** in one of two encodings (leading/trailing whitespace is trimmed):
  * **Hexadecimal:** 64 hex characters (`[0-9a-fA-F]{64}`).
  * **Base64 / Base64URL:** 43–44 canonical Base64 or Base64URL characters (`[A-Za-z0-9+/=_-]{43,44}`) that decode to exactly 32 bytes and re-encode canonically.
* **Placeholder Example:**
  ```bash
  SOVAEYE_PROVIDER_SECRET_KEY=<64-hex-char-or-44-char-base64-master-key>
  ```
* **Default Behavior:** When unset, `ProviderSecretVault` reports `configured: false`, `valid: false`, and `persistentStorageEnabled: false`. The server still boots, but persistent credential storage and decryption are disabled.
* **Validation & Failure Behavior:**
  * Unset key → fails closed with `HTTP 503` (`SECRET_ENCRYPTION_KEY_MISSING`).
  * Malformed or wrong-length key → fails closed with `HTTP 503` (`SECRET_ENCRYPTION_KEY_INVALID`).
  * Plaintext credential storage is unconditionally prohibited.
* **Server Restart Required:** **Yes.**
* **Security Implications:**
  * Generate locally using a cryptographic RNG such as `openssl rand -hex 32` or `openssl rand -base64 32`.
  * Store in an enterprise secret manager or a `chmod 600` root/service-owned host environment file outside the repository.
  * Never commit to Git, pass directly in world-readable command-line arguments, or include in screenshots/tickets.
  * External KMS/HSM integration is **not** implemented; protecting and backing up this key is the host administrator's responsibility. Losing this key renders existing encrypted credentials in SQLite and SQLite backups unrecoverable until credentials are re-entered.

---

### `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`

* **Status:** **Optional** (used strictly during master-key rotation).
* **Purpose:** Enables zero-downtime decryption fallback when rotating `SOVAEYE_PROVIDER_SECRET_KEY`. SoVaEye attempts decryption with the primary key first, and if authentication fails, falls back to the previous key. All newly written or rotated credentials are always encrypted under the primary key.
* **Accepted Format:** Same as `SOVAEYE_PROVIDER_SECRET_KEY` (exact 32-byte key in 64-character hex or 43–44-character canonical Base64/Base64URL).
* **Placeholder Example:**
  ```bash
  SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS=<previous-32-byte-master-key-during-rotation>
  ```
* **Default Behavior:** Unset (`previousKeyConfigured: false`). Only the primary key is attempted during decryption.
* **Validation & Failure Behavior:** If malformed, the previous key is treated as unconfigured (`previousKeyConfigured: false`). If decryption fails under both primary and previous keys (or AAD/ciphertext tampering occurred), SoVaEye returns `HTTP 500` (`SECRET_DECRYPTION_FAILED`).
* **Server Restart Required:** **Yes** (both when adding for rotation and when removing after rotation completes).
* **Security Implications:** Remove `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` promptly after every stored integration credential has been re-encrypted under the new primary key and verified.

---

## 2. Outbound Network & Allowlist Variables

### `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`

* **Status:** **Required** for on-premises Splunk ES 8.x deployments hosted on private RFC1918 networks.
* **Purpose:** Explicitly authorizes internal on-premises Splunk ES Search Head hostnames (exact FQDNs or narrowly scoped domain suffixes) that are permitted to resolve to approved private IPv4 ranges.
* **Accepted Format:** Comma-separated list of lowercase-normalized FQDNs or dot-prefixed domain suffixes (whitespace and trailing dots are trimmed; duplicates are ignored):
  * **Exact FQDN (Recommended):** Must contain at least two DNS labels (e.g., `splunk-es-sh01.corp.example.internal` or `es.secops.example.com`).
  * **Dot-Prefixed Suffix:** Leading dot followed by at least two DNS labels (e.g., `.secops.example.internal`). Matches subdomains only (does not match the bare suffix itself).
  * **Disallowed Formats:**
    * Wildcard syntax (`*` such as `*.example.com`) is **rejected**.
    * Raw IPv4 or IPv6 literals (e.g., `10.20.30.40`) are **rejected**.
    * Single-label hostnames (e.g., `splunk` or `.internal`) are **rejected**.
    * Loopback and cloud metadata namespaces (`localhost`, `*.localhost`, `localhost.localdomain`, `ip6-localhost`, `ip6-loopback`, `*.arpa`, `*.home.arpa`, `metadata`, `metadata.goog`, `*.google.internal`, `*.azure.internal`, `*.ec2.internal`, `*.compute.internal`, `*.metadata.internal`, `instance-data`) are **unconditionally rejected**.
* **Placeholder Example:**
  ```bash
  SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS=splunk-es-sh01.corp.example.internal
  ```
* **Default Behavior:** Unset (`allowedInternalHosts: []`, `privateDestinationsEnabled: false`).
* **Validation & Failure Behavior:**
  * Invalid syntax, wildcard, IP literal, or prohibited namespace → fails closed with `HTTP 400` (`SPLUNK_ES_INVALID_NETWORK_POLICY`).
  * Configured **without** at least one valid CIDR in `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` → fails closed with `HTTP 400` (`SPLUNK_ES_INVALID_NETWORK_POLICY`).
  * Target endpoint hostname not matching any configured rule → rejected with `HTTP 403` (`SPLUNK_ES_HOST_NOT_ALLOWLISTED`).
* **Server Restart Required:** **Yes.**
* **Security Implications:** Prefer exact FQDNs (single Search Head or load balancer VIP) rather than broad domain suffixes to minimize outbound SSRF blast radius.

---

### `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`

* **Status:** **Required** whenever `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` is configured.
* **Purpose:** Restricts the resolved IPv4 addresses of approved internal Splunk ES hosts to specific administrator-authorized RFC1918 private network ranges.
* **Accepted Format:** Comma-separated list of IPv4 CIDR blocks in `a.b.c.d/prefix` notation:
  * Octets must be valid decimal `0–255` with no leading zeros.
  * Prefix length must be `/8` through `/32` with no leading zeros.
  * The **entire** CIDR range (from network address through broadcast address) must fall strictly within a single RFC1918 block:
    * `10.0.0.0/8`
    * `172.16.0.0/12`
    * `192.168.0.0/16`
  * **Disallowed Formats:** `0.0.0.0/0`, public IP ranges, loopback (`127.0.0.0/8`), link-local / cloud metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), multicast, IPv6 CIDRs (including private IPv6 ULA `fc00::/7`), or bare IPs without `/prefix`.
* **Placeholder Example (Recommended Single-Host `/32`):**
  ```bash
  SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS=10.24.8.15/32
  ```
* **Default Behavior:** Unset (`allowedPrivateIpv4Cidrs: []`, `privateDestinationsEnabled: false`). All private network destinations are blocked by default. Setting CIDRs without `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` does **not** permit connections because raw IP literals are always blocked (`HTTP 403 SPLUNK_ES_IP_LITERAL_FORBIDDEN`).
* **Validation & Failure Behavior:**
  * Non-RFC1918 or malformed CIDR → fails closed with `HTTP 400` (`SPLUNK_ES_INVALID_NETWORK_POLICY`).
  * If DNS for an approved internal host resolves to **any** IP address outside these CIDRs (or includes any private IPv6 ULA / loopback / link-local / metadata record), the **entire** request is rejected fail-closed (`HTTP 403 SPLUNK_ES_PROHIBITED_DESTINATION` or `SPLUNK_ES_UNSUPPORTED_PRIVATE_IPV6_POLICY`).
* **Server Restart Required:** **Yes.**
* **Security Implications:** Use `/32` host CIDRs (or the smallest possible dedicated Search Head subnet such as `/28`) rather than broad `/8`, `/12`, or `/16` blocks. Never attempt to allow `0.0.0.0/0` or unrestricted RFC1918 ranges.

---

### `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS`

* **Status:** **Optional.**
* **Purpose:** Restricts the destination TCP ports permitted for Splunk ES HTTPS management endpoints.
* **Accepted Format:** Comma-separated list of decimal TCP port numbers between `1` and `65535` (1–5 digits, deduplicated).
* **Placeholder Example:**
  ```bash
  SOVAEYE_SPLUNK_ES_ALLOWED_PORTS=8089
  ```
  *(Or `8089,443` when supporting both direct `splunkd` management port `8089` and an HTTPS reverse proxy on `443`.)*
* **Default Behavior:** When unset or empty, defaults to **`8089,443`** (`[8089, 443]`).
* **Validation & Failure Behavior:**
  * Non-numeric or out-of-range port (`< 1` or `> 65535`) → fails closed with `HTTP 400` (`SPLUNK_ES_INVALID_NETWORK_POLICY`).
  * Integration endpoint URL using a port not in this list → rejected with `HTTP 403` (`SPLUNK_ES_PORT_NOT_APPROVED`).
* **Server Restart Required:** **Yes.**
* **Security Implications:** Narrow this to only the exact management port your Splunk ES deployment uses (for example, `8089` only if direct management access is used without a `443` proxy).

---

### `SOVAEYE_SPLUNK_ES_CA_CERT_PATH`

* **Status:** **Optional** (required when an on-premises Splunk ES Search Head presents a TLS certificate signed by an enterprise/internal PKI rather than a public CA, and the integration has `customCaEnabled: true`).
* **Purpose:** Points SoVaEye to a server-managed PEM file containing the internal root and/or intermediate CA certificates used to verify the Splunk ES Search Head's TLS certificate chain.
* **Accepted Format:** Filesystem path (absolute path strongly recommended; resolved via `path.resolve()`) to a regular UTF-8 PEM file on the SoVaEye host:
  * Must not contain control characters (`\r`, `\n`, `\0`).
  * Must reference an existing regular file readable by the SoVaEye service account.
  * Size must be between **1 byte and 2 MB** (`2,097,152` bytes).
  * Must contain one or more valid X.509 PEM blocks (`-----BEGIN CERTIFICATE-----` ... `-----END CERTIFICATE-----`).
  * Only blank lines and `#` comment lines are allowed outside certificate blocks.
  * Must **not** contain any private key block (`-----BEGIN ... PRIVATE KEY-----`).
* **Placeholder Example:**
  ```bash
  SOVAEYE_SPLUNK_ES_CA_CERT_PATH=/etc/sovaeye/certs/enterprise-splunk-ca-bundle.pem
  ```
* **Default Behavior:** Unset (`customCaConfigured: false`, `customCaCertificateCount: 0`). SoVaEye validates TLS certificates using Node.js's built-in root CA store only.
* **Validation & Failure Behavior:**
  * Missing file, unreadable permissions, directory path, empty or `> 2 MB` file, private key detected, invalid X.509 syntax, or unexpected trailing content → fails closed with `HTTP 500` (`SPLUNK_ES_INVALID_CA_CONFIG`).
  * Integration configured with `customCaEnabled: true` while `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` is unset → fails closed with `HTTP 503` (`SPLUNK_ES_CA_NOT_CONFIGURED`).
  * Augments Node.js's default root CAs **strictly for Splunk ES requests with `customCaEnabled: true`**; never globally disables TLS verification (`rejectUnauthorized: true` is unconditionally enforced).
* **Server Restart Required:** **Yes** when adding, changing, or removing the environment variable. Restart is also recommended after updating certificate contents on disk so administrators can re-verify the SHA-256 bundle fingerprint cleanly.
* **Security Implications:**
  * Store the PEM file in a root-owned directory with read-only permissions for the SoVaEye service account (e.g., `0644` or `0640`).
  * Include **only** the required enterprise CA certificate(s) — never include server private keys or unrelated untrusted CAs.
  * Never accept CA paths or certificates from API clients (client attempts to pass `caCertPath`, `caBundle`, or `rejectUnauthorized` are rejected with `HTTP 400 SPLUNK_ES_FORBIDDEN_FIELD`).

---

### `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS`

* **Status:** **Optional** — primarily for **Splunk Cloud** deployments (or publicly routable HTTPS Splunk ES endpoints). **Not used for standard private-network On-Premises deployments.**
* **Purpose:** Authorizes publicly resolvable HTTPS Splunk ES hostnames (such as Splunk Cloud stacks).
* **Relevance to On-Premises vs. Splunk Cloud:**
  * **On-Premises on Private RFC1918 Networks (Typical):** Leave `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` **unset**. Configure `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` + `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` instead. Any host matched only by `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` is classified as `public_https` and will be **blocked** if DNS resolves to an RFC1918 private IP address.
  * **On-Premises on Publicly Routable IPs (Rare):** Only applicable if the Search Head uses a non-internal DNS domain and resolves exclusively to publicly routable IP addresses.
  * **Splunk Cloud:** Required for Splunk Cloud management endpoints (e.g., `tenant-stack.splunkcloud.com`).
* **Accepted Format:** Comma-separated list of exact FQDNs or dot-prefixed domain suffixes (same multi-label syntax as `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`, no wildcards, no raw IP literals). Additionally **rejects** internal-only DNS suffixes (`.internal`, `.local`, `.localdomain`).
* **Placeholder Example (Splunk Cloud only):**
  ```bash
  SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS=example-stack.splunkcloud.com
  ```
* **Default Behavior:** Unset (`allowedPublicHosts: []`). If both `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` and `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` are empty, all Splunk ES connections fail closed (`HTTP 403 SPLUNK_ES_HOST_NOT_ALLOWLISTED`).
* **Validation & Failure Behavior:**
  * Invalid syntax, wildcard, IP literal, prohibited namespace, or internal-only suffix (`.internal`, `.local`, `.localdomain`) → fails closed with `HTTP 400` (`SPLUNK_ES_INVALID_NETWORK_POLICY`).
* **Server Restart Required:** **Yes.**
* **Security Implications:** Scope to exact tenant hostnames rather than broad suffixes.

---

## 3. Related Core Runtime Variables (Production Context)

When deploying SoVaEye in production (`NODE_ENV=production`), ensure core runtime variables from `.env.example` are also configured alongside the Splunk ES variables above:

* `NODE_ENV=production` — enables production startup checks and static frontend serving.
* `PORT=3000` — HTTP listen port behind your TLS-terminating reverse proxy.
* `SOVAEYE_DB_PATH` — path on local POSIX storage for the SQLite WAL database (cannot be `:memory:` in production).
* `SOVAEYE_BACKUP_DIR` — confined directory for verified SQLite backups.
* `SOVAEYE_BOOTSTRAP_TOKEN` — required in `NODE_ENV=production` (`>= 16` characters) for initial Super Admin bootstrap (if not bootstrapping via CLI).

---

## Related Documentation

* [Splunk ES 8.x On-Premises Integration & Runtime Configuration Guide](../integrations/SPLUNK_ES_8_ON_PREMISES.md)
* [Controlled Enterprise Pilot Deployment Guide](../STAGE_7I_DEPLOYMENT_GUIDE.md)
* [Secret Management & Security Model](../STAGE_8N1_SECRET_MANAGEMENT_SECURITY.md)
