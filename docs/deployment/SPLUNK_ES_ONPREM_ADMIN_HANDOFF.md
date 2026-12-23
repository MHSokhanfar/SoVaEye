# Splunk ES 8.x On-Premises — Final Administrator Handoff

**Product:** SoVaEye Enterprise Security Assessment Platform  
**Integration Scope:** On-Premises Splunk Enterprise Security (ES) 8.x (Strictly Read-Only Connectivity & Capability Discovery)  
**Target Audience:** Authorized System Administrator & Security Operations Integration Operator  
**Handoff Status:** Ready for Administrator Execution

This document is the final operational handoff for executing the completed Splunk ES 8.x On-Premises onboarding procedure in a safe, auditable, and reproducible sequence. It consolidates prerequisites, responsibilities, exact execution order, secret-handling prohibitions, validation checkpoints, rollback/recovery procedures, and a sanitized execution record sheet.

---

## 1. Authoritative Reference Package

| Artifact | Purpose | Path |
| --- | --- | --- |
| **Operator Execution Runbook** | Step-by-step commands, systemd/Node.js setup, API registration, and connectivity test procedure | [SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md](SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md) |
| **Deployment & Architecture Guide** | Architecture, firewall rules, TLS/CA design, credential rotation, and 13 troubleshooting scenarios | [SPLUNK_ES_8_ON_PREMISES.md](../integrations/SPLUNK_ES_8_ON_PREMISES.md) |
| **Environment Variables Reference** | Complete parser rules, defaults, validation errors, and security impact for every variable | [SPLUNK_ES_ENVIRONMENT_VARIABLES.md](../configuration/SPLUNK_ES_ENVIRONMENT_VARIABLES.md) |
| **Non-Secret Environment Template** | Placeholder-only starting template to copy outside the repository (`chmod 600`) | [splunk-es-onprem.env.example](../../config/examples/splunk-es-onprem.env.example) |
| **Local Read-Only Config Validator** | Offline validator verifying Node.js, SecretVault key encoding/length, hosts, RFC1918 CIDRs, ports, and CA PEM bundle | [validate-splunk-es-onprem-config.sh](../../scripts/validate-splunk-es-onprem-config.sh) |

---

## 2. Exact Prerequisites

Confirm **all** prerequisites below before starting execution:

### Host & Runtime Prerequisites
- **Supported Topology:** Single-instance Linux host running Node.js `>= 22.5.0` (Node.js `>= 22.18` recommended for default `node server.ts` execution; Node `22.5`–`22.17` uses `node --experimental-strip-types server.ts` or `npx tsx server.ts`) behind an enterprise TLS-terminating reverse proxy. Docker, Kubernetes, and shared-DB multi-replica deployments are **not** packaged or supported.
- **Local POSIX Storage:** Dedicated local SSD/NVMe directories for SQLite WAL (`SOVAEYE_DB_PATH`) and backups (`SOVAEYE_BACKUP_DIR`), owned by the non-root SoVaEye service user (`chmod 700`). Never place SQLite on NFS/SMB or `:memory:` in production.
- **No `.env` Auto-Loading:** `server.ts` does **not** call `dotenv.config()`. Environment variables must be injected into the process via `systemd` `EnvironmentFile=` or `node --env-file=... server.ts`.
- **CLI Tools on Operator Host:** `node` (`>= 22.5.0`), `openssl`, `curl`, `jq`, and Bash.

### Target Splunk ES 8.x & Network Prerequisites
- **Search Head FQDN:** Approved multi-label FQDN (e.g., `splunk-es-sh01.corp.example.internal`). Raw IP literals and single-label hostnames are rejected.
- **Private IPv4 Resolution:** Internal DNS returns approved RFC1918 IPv4 `A` record(s) only (no private IPv6 ULA `AAAA` records, which are blocked fail-closed). Record the exact single-host **`/32`** CIDR (e.g., `10.24.8.15/32`). Although the runtime parser accepts `/8`–`/32` within a single RFC1918 block, **always use `/32`** for single-host destinations (masks broader than `/24` trigger `[WARN]`).
- **HTTPS Port & Firewall:** Outbound TCP `8089` (or `443` if reverse-proxied) permitted from SoVaEye egress IP to the Search Head; UDP/TCP `53` to internal DNS. No inbound firewall rules from Splunk to SoVaEye; no HTTP `3xx` redirects.
- **TLS / Internal CA:** Valid, unexpired Search Head certificate with matching SAN. If signed by internal PKI, obtain the PEM Root + Intermediate CA certificate bundle (`<= 2 MB`, certificates only, **no private keys**).
- **Dedicated Splunk Service Account:** Least-privilege non-human Splunk account with a bounded-lifetime `bearer_token` or `splunk_token` (no `admin`/`sc_admin`, no username/password auth, no shared Splunk HEC tokens).

### SoVaEye IAM & RBAC Prerequisites
- **Registration & Connectivity Testing (API-Only):** Account assigned **`Integration Operator`** (`splunk_es.view`, `splunk_es.manage`, `integrations.view`) or **`Super Admin`**. Note that `Administrator` and `splunk.manage` (HEC) do **not** include `splunk_es.manage`.
- **Audit Log & Backup Review:** `Integration Operator` does **not** hold `audit.view`, `ai_providers.view`, or `backups.create` by default. Coordinate with an **`Auditor`** or **`Super Admin`** for **Administration → Audit & Governance** review and pre-change SQLite backups (`POST /api/ops/backup`).

---

## 3. Mandatory Secret-Handling Warnings (Non-Negotiable)

> **STRICT PROHIBITION — NEVER SHARE OR EXPOSE SECRETS**
>
> The executing administrator must **NEVER** share, paste, commit, email, screenshot, ticket, or include in any handoff report, terminal log, or chat message any of the following:
> 1. **`SOVAEYE_PROVIDER_SECRET_KEY`** (or `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`)
> 2. **Splunk bearer tokens or Splunk authentication tokens**
> 3. **SoVaEye or Splunk passwords** (or `SOVAEYE_BOOTSTRAP_TOKEN` / `SOVAEYE_OPERATOR_PASSCODE`)
> 4. **Private keys** (TLS server/CA private keys, SSH keys, or PEM private key blocks)
> 5. **Unredacted environment files** (such as `/etc/sovaeye/sovaeye.env` or any local `.env`)
>
> **Additional Operational Hygiene Rules:**
> - Never pass tokens or passwords in command-line arguments (`argv` — visible in `/proc/<pid>/cmdline`). Always use the Runbook's `read -rs` + `printf` + `jq -Rs` + `curl -K <(...)` pattern.
> - Never disable TLS certificate verification (`rejectUnauthorized`), bypass hostname matching, enable HTTP redirects, or widen CIDRs to `0.0.0.0/0` or broad `/8`–`/16` ranges.
> - Escrow `SOVAEYE_PROVIDER_SECRET_KEY` separately from SQLite backups in your enterprise secret vault/HSM.

---

## 4. Administrator Responsibilities

| Role | Responsibilities |
| --- | --- |
| **Linux Host / Platform Administrator** | Provision `/etc/sovaeye/sovaeye.env` (`0600`) and optional CA bundle (`/etc/sovaeye/certs/...`, `0640`/`0644`); generate/escrow `SOVAEYE_PROVIDER_SECRET_KEY`; configure narrow FQDN + `/32` RFC1918 CIDR + port; run pre-restart validator; take pre-change backup; restart SoVaEye cleanly (`SIGTERM`); verify `/api/health` and `/api/ready`. |
| **SoVaEye Integration Operator** *(or Super Admin)* | Authenticate via `POST /api/auth/login`; confirm `splunk_es.manage` via `GET /api/auth/me`; verify loaded runtime policy via `GET /api/integrations/splunk-es`; register exactly one approved integration via `POST /api/integrations/splunk-es`; execute **one** read-only test via `POST /api/integrations/splunk-es/:id/test`; verify UI status in **Integrations & CLI Tooling → Integration Status**; revoke CLI session. |
| **Splunk ES Administrator** | Provision least-privilege read-only service account and bounded-lifetime token; supply Search Head FQDN, IPv4 `/32`, REST port, and internal CA PEM bundle (if applicable); revoke old tokens after rotation or rollback. |
| **Auditor / Super Admin** | Verify secret-free `splunk_es_integration.*` audit events in **Administration → Audit & Governance**; verify pre-change SQLite backup integrity; sign off on sanitized execution results. |

---

## 5. Sequential Execution Order & Validation Checkpoints

Execute every phase **strictly in order**. Do **not** proceed past a `FAIL` or `BLOCKED` checkpoint.

| Phase | Action | Exact Command / Endpoint | Referenced Section | Checkpoint (Expected PASS vs. BLOCKED) |
| --- | --- | --- | --- | --- |
| **1. Pre-Change Backup** | Create verified SQLite backup before changes (`Super Admin` / `backups.create`) | `POST /api/ops/backup` | [Deployment Guide §4](../STAGE_7I_DEPLOYMENT_GUIDE.md) | **PASS:** Backup `.sqlite` + `.manifest.json` created. **BLOCKED:** Storage permissions/disk error. |
| **2. Prepare Host Env File & Optional CA** | Copy template outside repo (`chmod 600`), populate real FQDN, `/32` CIDR, port, CA path, and inject locally generated 32-byte `SOVAEYE_PROVIDER_SECRET_KEY` (escrow separately) | `cp config/examples/splunk-es-onprem.env.example /etc/sovaeye/sovaeye.env` + Runbook §B.2 & §C | [Runbook §B–§C](SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md) | **PASS:** `0600` ownership (`sovaeye:sovaeye` for `node --env-file` & validator, or `root:root` for systemd-only); CA PEM has certificates only (`<= 2 MB`, no private keys). **BLOCKED:** Missing inventory item or CA bundle. |
| **3. Offline Pre-Restart Validation** | Run strictly local, read-only validator (`0` network calls, `0` secret output) | `sudo -u sovaeye bash scripts/validate-splunk-es-onprem-config.sh --env-file /etc/sovaeye/sovaeye.env` | [Runbook §C](SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md) | **PASS:** Exit `0`, `0` `[FAIL]` items (resolve any broad-CIDR or placeholder `[WARN]` items). **BLOCKED:** Any `[FAIL]` item. |
| **4. Graceful Restart & Probes** | Reload `systemd` and restart SoVaEye via `SIGTERM` (or start via `node --env-file=... server.ts`), then probe liveness/readiness | `sudo systemctl daemon-reload && sudo systemctl restart sovaeye`<br>`curl -fsS http://127.0.0.1:3000/api/health`<br>`curl -fsS http://127.0.0.1:3000/api/ready` | [Runbook §D](SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md) | **PASS:** Both endpoints return `HTTP 200` and low `uptimeSeconds` confirms fresh boot. **BLOCKED:** Startup error or un-restarted process. |
| **5. Authenticate & Verify RBAC** | Obtain session token without exposing credentials in `argv`/history; confirm `splunk_es.view` + `splunk_es.manage` | `POST /api/auth/login` + `GET /api/auth/me` (Runbook §E Steps 1–2) | [Runbook §E Steps 1–2](SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md) | **PASS:** `hasView: true`, `hasManage: true`. **BLOCKED:** `401`/`403` or wrong role (`Administrator` lacks `splunk_es.manage`). |
| **6. Verify Runtime Policy Loaded** | Inspect sanitized runtime SecretVault and network policy summary | `GET /api/integrations/splunk-es` (Runbook §E Step 3) | [Runbook §E Step 3](SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md) | **PASS:** `vault.valid: true`, `vault.persistentStorageEnabled: true`, `networkPolicy.privateDestinationsEnabled: true`, exact FQDN & `/32` CIDR loaded, `tlsVerificationRequired: true`, `redirectsAllowed: false`, and `customCaConfigured: true` (if internal PKI). **BLOCKED:** Any false/empty field (`server.ts` did not load env file). |
| **7. Register Integration (API-Only)** | Submit approved integration metadata and raw token via stdin/`curl -K` | `POST /api/integrations/splunk-es` (Runbook §E Step 4) | [Runbook §E Steps 4–5](SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md) | **PASS:** `HTTP 201`, `id: splkes_...`, `enabled: true`, `destinationScope: approved_internal_https`, `hasCredentials: true`, `credentialKeyFingerprint === vault.keyFingerprint`. **BLOCKED:** `400`/`403`/`409`/`503`. |
| **8. Single Read-Only Connectivity Test** | Execute **one** bounded read-only discovery test (`6/min` rate limit; no SPL, no writes) | `POST /api/integrations/splunk-es/:id/test` (Runbook §E Step 6) | [Runbook §E Step 6](SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md) | **PASS:** `outcome: connected`, `adapter: es8_adapter`, `detectedVersionFamily: es_8x`, `detectedDeploymentType: on_prem`, `mission_control_investigation_update: deferred`. **BLOCKED/FAIL:** `tls_failed`, `dns_failed`, `endpoint_blocked`, `authentication_failed`, `permission_denied`, `timeout`, or `unsupported_version`. |
| **9. UI, Audit & Session Cleanup** | Confirm **Connected** row in UI, verify secret-free audit records (`audit.view`), and revoke CLI session | UI: **Integrations & CLI Tooling → Integration Status** + **Administration → Audit & Governance**<br>CLI: `POST /api/auth/logout` + `unset` vars | [Runbook §E Step 7](SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md) | **PASS:** UI shows `Connected`; audit logs contain `splunk_es_integration.created` & `.connection_tested`; CLI token revoked & cleared from shell. |

> **Resource Conservation Policy:** Execute requests sequentially (never in parallel), do not run load tests or repeated retries, and stop after the single connectivity test until authorized for any subsequent read-only validation phase.

---

## 6. Rollback and Recovery Checklist

Use this checklist immediately if an error, policy violation, suspected token exposure, or service instability occurs:

- [ ] **Immediate Integration Disablement (Non-Destructive):** Call `POST /api/integrations/splunk-es/<integration-id>/disable` (or `PATCH /api/integrations/splunk-es/<integration-id>/enabled` with `{"enabled": false}`) to halt all outbound Splunk ES activity immediately.
- [ ] **Token Compromise / Revocation:** Revoke the Splunk service-account token inside Splunk ES immediately. To purge the encrypted record in SoVaEye while preserving sanitized audit history, call `DELETE /api/integrations/splunk-es/<integration-id>`.
- [ ] **Environment Configuration Rollback:** Restore the previous known-good `/etc/sovaeye/sovaeye.env` (keeping mode `0600`), re-run `scripts/validate-splunk-es-onprem-config.sh --env-file /etc/sovaeye/sovaeye.env`, restart SoVaEye via `SIGTERM`, and verify `GET /api/health` and `GET /api/ready` both return `HTTP 200`.
- [ ] **Master-Key Rotation / Recovery Discipline:**
  - **NEVER** delete or overwrite `SOVAEYE_PROVIDER_SECRET_KEY` while encrypted integrations exist without first copying the old key into `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` and restarting.
  - Remember that `POST /api/ai-providers/rotate-keys` re-encrypts AI Provider rows **only** — re-encrypt every Splunk ES integration individually via `POST /api/integrations/splunk-es/:id/rotate-credential` and verify `credentialKeyFingerprint === vault.keyFingerprint` before removing `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`.
  - If the master key is lost without escrow, configure a newly generated 32-byte key, restart SoVaEye, and rotate/re-enter replacement tokens for every affected integration.
- [ ] **Database Recovery (Only If Needed):** Stop SoVaEye cleanly (`SIGTERM`), verify the pre-change `.sqlite` backup SHA-256 against its `.manifest.json`, restore the backup onto local POSIX storage (`0600`), restart SoVaEye, and confirm `GET /api/ready` returns `HTTP 200`.
- [ ] **Session Cleanup:** Revoke any temporary CLI session (`POST /api/auth/logout`) and `unset` all shell variables.

---

## 7. Sanitized Execution Results Record

Complete this table **without recording any secret values, raw tokens, passwords, private keys, or unredacted environment files**.

| Field | Recorded Sanitized Value |
| --- | --- |
| **Execution Date / Time (UTC)** | `YYYY-MM-DDTHH:MM:SSZ` |
| **Executing Host Administrator (Name / Ticket ID)** | `<name / change-ticket-id>` |
| **Executing Integration Operator (SoVaEye Username)** | `<username>` |
| **Reviewing Auditor / Super Admin** | `<username>` |
| **Deployment Method Used** | `[ ] systemd EnvironmentFile` / `[ ] node --env-file` |
| **Pre-Change Backup ID / Verified SHA-256** | `<backup-id / sha256-prefix>` |
| **Validator Exit Code & Summary (`validate-splunk-es-onprem-config.sh`)** | `Exit: <0/1> — <X> passed, <Y> warnings, <Z> failed` |
| **Server Probes Post-Restart (`/api/health`, `/api/ready`)** | `health: <200>, ready: <200>, uptimeSeconds: <N>` |
| **SecretVault Status (`GET /api/integrations/splunk-es`)** | `configured: <bool>, valid: <bool>, persistentStorageEnabled: <bool>, keyFingerprint: <16-hex-prefix>` |
| **Network Policy Summary (Sanitized)** | `privateDestinationsEnabled: <bool>, ports: <[8089]>, customCaConfigured: <bool>, customCaCertCount: <N>, tlsVerificationRequired: true, redirectsAllowed: false` |
| **Registered Integration ID & Scope** | `id: <splkes_...>, destinationScope: <approved_internal_https>, hasCredentials: <bool>, credentialKeyFingerprint matches vault: <bool>` |
| **Single Connectivity Test Outcome (`POST .../test`)** | `outcome: <connected/...>, httpStatus: <N>, latencyMs: <N>, adapter: <es8_adapter>, detectedVersionFamily: <es_8x>, detectedDeploymentType: <on_prem>` |
| **Detected Splunk / ES Versions** | `Splunk: <x.y.z>, ES: <8.x.y>` |
| **Investigation Mutation Gate Confirmed Deferred?** | `[ ] Yes (mission_control_investigation_update: deferred)` |
| **UI Status & Sanitized Audit Events Verified?** | `[ ] Yes (Integration Status: Connected; audit events logged)` |
| **CLI Session Revoked & Shell Variables Cleared?** | `[ ] Yes` |
| **Overall Onboarding Result** | `[ ] PASS` / `[ ] BLOCKED` / `[ ] FAIL (Rolled Back)` |
| **Notes / Follow-Up Actions (Sanitized Only)** | `<non-sensitive notes only>` |
