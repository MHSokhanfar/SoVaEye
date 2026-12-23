# SoVaEye v1.0.1 — Commercial Vendor & Outbound Integration Validation Report

**Live Commercial Vendor Appliances Validated:** **`0 / 11`** (`NOT EXECUTED`)  
**Locally Validated Adapter & Outbound Modules:** **`17 / 17`** (`locally_validated` via contract/mock/unit tests)  
**Operational Tier (`operational`):** **`0 / 17`**

---

## 1. Strict 5-Tier Validation Taxonomy

SoVaEye enforces a non-inflatable 5-tier integration status model across both documentation and the live **Administration → Pilot Acceptance** UI (`GET /api/admin/pilot-readiness`):

| Tier | Enum Value | Meaning |
|---|---|---|
| 1 | `configured` | Operator has supplied endpoint metadata and credentials (stored encrypted in `SecretVault`), not yet tested. |
| 2 | `locally_validated` | Adapter request builders, response parsers, auth headers, pagination, error handling, and SSRF guardrails verified against deterministic unit/mock suites only. **Does not prove live vendor appliance compatibility.** |
| 3 | `connectivity_tested` | Live TCP/TLS network reachability verified against a real target appliance or service from the pilot host. |
| 4 | `authentication_validated` | Real read-only API token/credential accepted by the target appliance with HTTP `200` and scoped privilege verification. |
| 5 | `operational` | Sustained live polling/delivery completed cleanly under pilot load with verified data normalization and zero unrecovered faults. |

---

## 2. Commercial Infrastructure Vendor Adapters (`0 / 11` Live Validated)

| # | Vendor / Product | Category | Current Tier | Live Appliance Status |
|---|---|---|---|---|
| 1 | Cisco Catalyst / IOS-XE / DNA Center | Network & Switching | `locally_validated` | **NOT EXECUTED** (`0` live appliances) |
| 2 | Cisco Firepower (FMC) | NGFW | `locally_validated` | **NOT EXECUTED** |
| 3 | Palo Alto Networks (PAN-OS / Panorama) | NGFW | `locally_validated` | **NOT EXECUTED** |
| 4 | Fortinet FortiGate / FortiManager | NGFW | `locally_validated` | **NOT EXECUTED** |
| 5 | Check Point SmartConsole / Management API | NGFW | `locally_validated` | **NOT EXECUTED** |
| 6 | Juniper Junos / Space / Mist | Network & Routing | `locally_validated` | **NOT EXECUTED** |
| 7 | Arista EOS / CloudVision | Data Center Switching | `locally_validated` | **NOT EXECUTED** |
| 8 | F5 BIG-IP (iControl REST) | ADC / WAF | `locally_validated` | **NOT EXECUTED** |
| 9 | Splunk Enterprise Security (REST API) | SIEM / SOAR | `locally_validated` | **NOT EXECUTED** |
| 10 | Microsoft Defender / Entra / Sentinel | Cloud / EDR / IAM | `locally_validated` | **NOT EXECUTED** |
| 11 | CrowdStrike Falcon | EDR / XDR | `locally_validated` | **NOT EXECUTED** |

*(Additional outbound/DR integration channels — Splunk HEC, ServiceNow/Jira Ticketing, Generic Webhooks, Syslog/SIEM Forwarding, S3-Compatible Off-Node Backup, and Optional AI Providers — likewise remain at `locally_validated` until exercised against live customer endpoints.)*

---

## 3. Prioritized Read-Only Pilot Onboarding Plan

During customer pilot execution, vendor integrations should be promoted through Tiers 3 → 4 → 5 incrementally using **strictly read-only credentials** in non-critical lab or staging segments first:

1. **Wave 1 (Telemetry & SIEM Read-Only):** Splunk ES REST + Splunk HEC + Webhook Delivery (lowest blast radius; validates outbound TLS, proxy routing, and rate-limit backoff).
2. **Wave 2 (NGFW Read-Only Posture):** Palo Alto Panorama / Fortinet FortiGate / Cisco FMC using dedicated read-only API accounts scoped to posture/policy read endpoints only.
3. **Wave 3 (Network & ADC Read-Only):** Cisco IOS-XE, Arista EOS, Juniper, F5 BIG-IP read-only inventory & configuration drift collection.
4. **Wave 4 (Cloud / EDR Read-Only):** Microsoft Sentinel/Defender and CrowdStrike Falcon OAuth2 client-credential read-only scopes.

### Mandatory Pilot Guardrails per Vendor
- Never use super-admin or write-capable appliance credentials during pilot validation.
- Enforce TLS certificate verification (`rejectUnauthorized: true`) with enterprise CA trust bundles; never disable TLS verification in production or pilot.
- Validate rate-limit/timeout circuit breaker behavior under deliberate transient failure before promoting any adapter to `operational`.
