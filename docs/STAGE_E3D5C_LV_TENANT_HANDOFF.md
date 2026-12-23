# SoVaEye — Stage E3-D5C-LV-WAIT: Splunk ES 8.x Administrator Tenant Handoff Package

**Product:** SoVaEye Enterprise Security Assessment Platform  
**Workstream:** Splunk Enterprise Security 8.x Integration  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Handoff Scope:** External Non-Production Tenant Provisioning & Read-Only Validation Preparation (**Stage E3-D5C-LV-R2**)  
**Mutation Activation Notice:** **NO MUTATION ACTIVATION IS INCLUDED IN THIS HANDOFF.** All four Investigation mutation safeguards remain closed, `liveVerifiedWriteGateOpen` remains `false`, and production mutation execution remains **DISABLED**.

---

## 1. Purpose of the Live Validation

This handoff prepares an authorized, **non-production** Splunk Enterprise Security `8.x` environment so the SoVaEye team—upon explicit Product Owner authorization—can execute **Stage E3-D5C-LV-R2 (strictly read-only validation)**.

The live read-only validation verifies:
- Real HTTPS connectivity, DNS pinning, strict TLS validation, and redirect rejection.
- Token-based authentication and least-privilege service-account permissions.
- Evidence-based Splunk platform version, ES `8.x` version, deployment type, and capability detection.
- Read-only Mission Control Public v2 Investigation list/detail retrieval (`GET /servicesNS/nobody/missioncontrol/public/v2/investigations*`), including real Investigation ID format (`@` watchpoint) and raw vs. display field formats (`status`, `disposition`, `urgency`, `owner`, `sensitivity`).
- Read-only Investigation Notes retrieval (`GET /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}/notes`, Stage E3-D5B) where supported and authorized.

No remote Investigations, Notables, Findings, or Notes will be created, modified, or deleted.

---

## 2. Supported Deployment Targets (Independently Validated)

Each deployment target must be provisioned and validated **independently**. Validation of one environment does **not** establish compatibility with the other:

1. **Splunk ES 8.x On-Premises** — Dedicated non-production/staging Splunk Enterprise Search Head running Splunk ES `8.x` with Mission Control enabled.
2. **Splunk Cloud with Splunk ES 8.x** — Dedicated non-production/sandbox Splunk Cloud stack running Splunk ES `8.x`, **subject to independent confirmation with the Splunk Cloud Administrator** that management REST API access, Mission Control Public v2 endpoints, and ACS `search-api` IP allowlisting are enabled and supported on the stack. Do **not** assume Splunk Cloud REST availability.

*(Splunk ES `7.x` deployments are out of scope for Stage E3-D5C Investigation workflows and fail closed.)*

---

## 3. Infrastructure Prerequisites

### Target Splunk Environment
- Dedicated **non-production** Splunk ES `8.x` tenant (never production SOC).
- `SplunkEnterpriseSecuritySuite` (`8.x`) and `missioncontrol` apps installed and active.
- At least one explicitly designated non-production test Investigation available for read-only inspection.

### SoVaEye Host Environment Variables (Server-Managed Only)
Configure only through the host's secure runtime configuration/secret manager (never committed to `.env` or source control, and never passed via API requests):

| Variable | Target Scope | Code-Verified Format & Requirement |
| --- | --- | --- |
| `SOVAEYE_PROVIDER_SECRET_KEY` | Both | Required 32-byte master key (`64` hex chars or `43–44` canonical base64 chars; generate via `openssl rand -hex 32`). Fails closed (`HTTP 503`) if missing/invalid. |
| `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` | Splunk Cloud / Public | Comma-separated exact public FQDNs or dot-prefixed suffixes (e.g. `<stack>.splunkcloud.com`). Rejects raw IP literals, loopback/metadata hosts, and `.internal`/`.local`/`.localdomain`. |
| `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` | On-Premises | Comma-separated exact internal FQDNs or dot-prefixed suffixes. **Must** be paired with `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`. |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` | On-Premises | Comma-separated RFC 1918 IPv4 CIDRs (`/8`–`/32` strictly inside `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`). Rejects loopback, link-local/metadata, public IPs, and IPv6. |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` | Both | Optional comma-separated TCP ports `1..65535` (defaults to `8089,443`). |
| `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` | On-Premises (optional) | Optional host filesystem path to a regular PEM file (`1 byte–2 MB`, valid X.509 certificates only, zero private keys) for internal enterprise PKI. Not applicable to Splunk Cloud. |

Full code-verified validation rules are documented in `docs/STAGE_E3D5C_LV_TENANT_PROVISIONING_CHECKLIST.md`.

---

## 4. Network & TLS Requirements

- **HTTPS Only & Strict TLS:** `rejectUnauthorized: true` is unconditionally enforced; certificate chain and hostname SAN/CN must validate cleanly. Never disable TLS verification.
- **DNS Pinning & Redirect Blocking:** Stage 7C pinned-IP dialing validates all resolved A/AAAA records against policy and rejects all `3xx` HTTP redirects (`SPLUNK_ES_REDIRECT_BLOCKED`).
- **On-Premises Internal PKI:** Use `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` + `customCaEnabled: true` (server-managed CA file only).
- **Splunk Cloud Public CA & ACS:** Use public CA trust only (`customCaEnabled: false`). Confirm SoVaEye egress IP(s) are allowlisted in Splunk Cloud **Search Head API (`search-api`)** via ACS.
- **Isolation From Splunk HEC:** Splunk ES REST uses separate host allowlists, endpoints, and credentials from Splunk HEC. Never reuse HEC tokens or allowlists.

---

## 5. Service-Account Least-Privilege Requirements

Provision a dedicated non-human Splunk ES service account using **token-based authentication** (`bearer_token` or `splunk_token`; username/password auth is prohibited by SoVaEye):

- **Required Remote Read Permissions:**
  - Read-only discovery: `GET /services/server/info`, `GET /services/apps/local`
  - Read-only Mission Control Investigations: `GET /servicesNS/nobody/missioncontrol/public/v2/investigations` and `GET .../investigations/{id}`
  - Read-only Mission Control Investigation Notes *(where supported)*: `GET .../investigations/{id}/notes`
- **Prohibited Remote Permissions:**
  - Do **not** grant `admin`, `sc_admin`, Investigation write/create/close/delete, Notes write/edit/delete, Notable/Finding write, or SPL output/modification capabilities.
- **SoVaEye Stage 8P RBAC Separation:**
  - Onboarding/connectivity operator: `splunk_es.manage` + `splunk_es.view` (`splunk.manage` HEC does not grant ES access).
  - Read-only validation operator: `splunk_es.investigations.view` (do **not** grant `splunk_es.investigations.manage` unnecessarily; do **not** alter production roles).

---

## 6. Secure SecretVault Onboarding Instructions

Use **only** SoVaEye's existing authenticated Administration workflow (`/api/integrations/splunk-es`, surfaced in **Administration → Integrations** under `splunk_es_rest`) backed by `ProviderSecretVault` (AES-256-GCM with isolated per-integration AAD `splunk_es_integration:<id>:auth:<authenticationType>:v1`). Do **not** introduce any second credential store.

1. Authenticate as an operator holding `splunk_es.manage`.
2. Register the non-production integration via `POST /api/integrations/splunk-es` with allowed JSON keys only: `name`, `description`, `enabled`, `deploymentType` (`"on_prem"` or `"cloud"`), `configuredVersionFamily` (`"es_8x"`), `endpointUrl`, `authenticationType` (`"bearer_token"` or `"splunk_token"`), `credentialToken` (raw token `16–4096` printable ASCII chars without `"Bearer "`/`"Splunk "` prefix), and `customCaEnabled`.
3. Supply `credentialToken` strictly through an interactive masked input or non-logged secret manager pipe — **never** write real tokens into documentation, shell history, `.env`, fixtures, screenshots, tickets, or logs.
4. Confirm `HTTP 201` returns only non-secret metadata and masked hint (`••••XXXX`).
5. Rotate credentials via `POST /api/integrations/splunk-es/:id/rotate-credential` and revoke/disable via `POST /api/integrations/splunk-es/:id/disable` or `DELETE /api/integrations/splunk-es/:id` (plus immediate token revocation in Splunk).

---

## 7. Required Administrator Confirmations

Before notifying the SoVaEye team that a tenant is ready for Stage E3-D5C-LV-R2, the environment administrator must explicitly confirm in writing:

- [ ] Target Splunk ES `8.x` tenant is strictly **non-production** and explicitly authorized for read-only validation.
- [ ] Deployment type (`on_prem` or `cloud`) is identified and tracked independently.
- [ ] *(Splunk Cloud only)* Management REST API availability, Mission Control Public v2 access, and ACS `search-api` IP allowlisting have been confirmed with the Splunk Cloud Administrator.
- [ ] Required host environment variables (`SOVAEYE_PROVIDER_SECRET_KEY`, `SOVAEYE_SPLUNK_ES_ALLOWED_*`, and optional `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` for On-Premises) are configured via secure runtime injection without widening allowlists or disabling TLS.
- [ ] Service account is dedicated, token-authenticated, and restricted strictly to read/discovery permissions (no mutation/admin grants).
- [ ] Integration has been onboarded via `/api/integrations/splunk-es` (SecretVault) and initial read-only connectivity test (`POST /api/integrations/splunk-es/:id/test`) passed.
- [ ] A dedicated non-production test Investigation ID is available for read-only retrieval.

---

## 8. Sanitized Evidence Package to Return to the SoVaEye Team

> **Strict Exclusion Rule:** **NEVER** include credentials, bearer/splunk tokens, `Authorization` headers, cookies, private keys, raw secrets, unnecessary personal information (PII), or sensitive raw Note bodies in any returned evidence or ticket.

Return the completed `docs/STAGE_E3D5C_LV_TENANT_READINESS_CHECKLIST.md` along with the following **sanitized metadata only**:

| # | Evidence Item | Required Sanitized Content |
| --- | --- | --- |
| 1 | **Deployment Type & ES Version** | `on_prem` or `cloud`, detected Splunk platform version, detected ES `8.x.y` version, Mission Control version, detected adapter (`es8_adapter` or `es8_cloud_restricted`). |
| 2 | **Integration Identifier (Non-Secret)** | SoVaEye integration ID (`splkes_...`) and masked token hint (`••••XXXX`) only. |
| 3 | **Connectivity Result** | `POST /api/integrations/splunk-es/:id/test` connection status, HTTP status classification, and latency (ms). |
| 4 | **TLS Verification Result** | Public CA vs. server-managed custom CA mode, CA bundle SHA-256 fingerprint (if custom CA), hostname/chain pass status, and redirect blocking confirmation. |
| 5 | **Authentication Result** | Auth scheme (`bearer_token` / `splunk_token`) and sanitized pass/fail outcome. |
| 6 | **Permission Verification Result** | Remote service-account least-privilege role summary + SoVaEye RBAC read-only verification (`splunk_es.investigations.view` `200`; `splunk_es.notables.manage` `403` on investigation ledger). |
| 7 | **Capability Detection Output** | Sanitized output of `GET /api/integrations/splunk-es/:id/capabilities` (statuses & limitations; confirm `mission_control_investigation_update` remains `deferred`). |
| 8 | **Investigation List/Detail Retrieval Result** | HTTP status, pagination metadata, observed Investigation ID syntactic pattern (whether `@` appears), and raw vs. normalized field formats for `status`, `status_label`, `disposition`, `disposition_label`, `urgency`, `owner`, `sensitivity`. |
| 9 | **Notes Retrieval Result *(where supported)*** | HTTP status, container/item structural keys, and `attachmentCount` metadata only (**zero** raw Note text or PII). |
| 10 | **Timestamp & Sanitized Error Classifications** | UTC timestamp(s), SoVaEye correlation ID(s), and any sanitized error code(s) (`SPLUNK_ES_*`). |

---

## 9. Execution Handoff Procedure (Strict Sequence)

Do **not** skip or reorder steps, and do **not** execute live read-only R2 validation without Product Owner authorization:

1. **Administrator** provisions the authorized non-production Splunk ES `8.x` tenant (On-Premises and/or Splunk Cloud independently).
2. **Administrator** configures required SoVaEye host-level environment variables (`SOVAEYE_PROVIDER_SECRET_KEY`, scoped `SOVAEYE_SPLUNK_ES_ALLOWED_*`, optional `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` for On-Premises).
3. **Administrator** configures the dedicated least-privilege read/discovery Splunk service account and issues its bounded token.
4. **Authorized SoVaEye Operator** (`splunk_es.manage`) registers the integration through the existing authenticated `/api/integrations/splunk-es` SecretVault workflow.
5. **Authorized SoVaEye Operator** executes the existing read-only connectivity test (`POST /api/integrations/splunk-es/:id/test`).
6. **Administrator & SoVaEye Team** confirm environment identity, TLS trust, capability report, and least-privilege permissions (updating `docs/STAGE_E3D5C_LV_TENANT_READINESS_CHECKLIST.md` with evidence).
7. **Product Owner (Mohammad Hossein Sokhanfar)** explicitly authorizes Stage **E3-D5C-LV-R2** read-only execution.
8. **SoVaEye Engineering** executes Stage **E3-D5C-LV-R2** strictly read-only, archives the sanitized report (`docs/STAGE_E3D5C_LV_R2_READ_ONLY_VALIDATION.md`), and submits it for Product Owner review.

---

## 10. Blocker Reporting Instructions

If any prerequisite cannot be met (for example, Splunk Cloud stack blocks management REST `8089`, ACS IP allowlisting is denied, internal CA PEM fails validation, or Mission Control Public v2 returns `403`/`404`):

1. **Stop immediately** — do not weaken TLS, widen allowlists, elevate service-account permissions to admin, or run state-changing endpoints.
2. Record the following sanitized blocker details in `docs/STAGE_E3D5C_LV_TENANT_READINESS_CHECKLIST.md` and report them to the Product Owner and SoVaEye Engineering:
   - Target deployment type (`on_prem` or `cloud`) and UTC timestamp.
   - Exact checklist step where the blocker occurred (Steps 1–8 above).
   - Sanitized HTTP status code and SoVaEye error code (e.g. `SPLUNK_ES_AUTH_FAILED`, `SPLUNK_ES_ENDPOINT_NOT_FOUND`, `SPLUNK_ES_INVALID_CA_CONFIG`, `SPLUNK_ES_REDIRECT_BLOCKED`).
   - Suspected owner to resolve (Network/Firewall, PKI, Splunk Cloud Admin/ACS, or SoVaEye Engineering).
   - Confirm zero credentials or sensitive payloads are attached.

---

## 11. Explicit Non-Activation Statement

- **No mutation activation is included or authorized in this handoff.**
- All four Investigation mutation safeguards remain closed (`mission_control_investigation_update` forced `deferred`, mutation routes unmounted `404`, service fail-closed `422`, REST client `liveVerifiedWriteGateOpen === false`).
- Stage **E3-D5D** has not started. Production readiness is **not** claimed.
