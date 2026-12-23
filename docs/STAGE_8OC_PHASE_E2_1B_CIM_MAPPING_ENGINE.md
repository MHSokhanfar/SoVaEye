# SoVaEye — Stage 8O-C Phase E2-1B: Enterprise Splunk CIM Mapping Engine

- **Product:** SoVaEye (Product Owner: Mohammad Hossein Sokhanfar)
- **Stage / Phase:** Stage 8O-C Phase E2-1B — Enterprise Splunk CIM Mapping Engine
- **Preceding Completed Phases:** Stage 7C, Stage 8O-A, Stage 8O-B, Stage 8O-C Phases A, B, C, D, E1, E2A, E2-1A
- **Deferred Future Phases (NOT Started):** Stage 8O-C Phase E2-2 / E2-3 (per-integration CIM profile persistence, Admin API/UI selection, Splunk Technology Add-on `props.conf`/`transforms.conf`/`tags.conf`/`eventtypes.conf`), Phase E3 (Splunk ES correlation/RBA/Notable Events), Phase E4 (`useACK=1` indexer acknowledgment)
- **Product Classification:** `Pilot-Ready`
- **Live Splunk / Splunk ES Verification:** `NOT VERIFIED`

---

## 1. Architecture Overview

Phase E2-1B introduces an independent, deterministic, pure TypeScript **CIM Mapping Engine** under `src/integrations/splunk/cim/`:

- `src/integrations/splunk/cim/types.ts` — Versioned profile IDs, CIM dataset contracts, collision-free `CimEventEnrichment` namespace type, and `CimMappingError`.
- `src/integrations/splunk/cim/cimMappingProfiles.ts` — Versioned profile registry (`canonical_only`, `cim_5x_v1`) and fail-closed `resolveCimMappingProfile()`.
- `src/integrations/splunk/cim/cimFieldValidators.ts` — Strict field validators, approved scanner-category allowlist, severity mapping table, secret redaction, array/string bounds, and prototype-pollution guards.
- `src/integrations/splunk/cim/mappings/alerts.ts` — Splunk CIM 5.x **Alerts** mapper for `finding.created` and `finding.severity_changed`.
- `src/integrations/splunk/cim/mappings/vulnerabilities.ts` — Deferred CIM 5.x **Vulnerabilities** dataset scaffold (`enabledInProfiles: []`) plus verified Phase E2-1A vulnerability metadata validator.
- `src/integrations/splunk/cim/cimMappingRegistry.ts` — Extensible, immutable-by-default routing registry mapping `(eventType, profile)` to dataset mappers or `CUSTOM_ONLY`.
- `src/integrations/splunk/cim/cimMappingEngine.ts` — Pure `CimMappingEngine` and top-level `mapCanonicalEvent(event, profile, options?)` entry point.

### Logical Pipeline Flow

```text
Verified SoVaEye Event Producer (AssessmentLifecycleManager / server.ts / DeliveryWorker)
  → SplunkEventFanoutService (canonical allowlist minimization + deterministic idempotency)
  → Stage 8O-A DeliveryEngine (SQLite WAL queue, retry, dead-letter, atomic claims)
  → SplunkHecProvider (optional cimMappingProfile, default: canonical_only)
  → normalizeSoVaEyeEventForSplunk()
       1. Canonical Phase B + Phase E2-1A normalization & secret scrubbing
       2. Fail-closed CIM profile resolution (default: canonical_only)
       3. Opt-in CimMappingEngine.mapCanonicalEvent() -> collision-free event.cim
       4. HEC envelope assembly + 64 KB payload ceiling enforcement
  → Stage 7C safeHttpRequest (HTTPS-only, DNS pinning, strict TLS, no redirects)
  → Splunk HEC (/services/collector/event, useACK=0)
```

No parallel queue, worker, HTTP client, credential vault, database migration, public REST API, or Administration UI was added.

---

## 2. Canonical Event Contract (Pre-Existing Baseline)

Canonical normalized events (`SplunkNormalizedEvent` in `src/integrations/splunk/types.ts`) emitted by `normalizeSoVaEyeEventForSplunk()` contain:

- **Required root fields:** `event_id`, `event_type`, `event_time` (ISO-8601 UTC), `event_version` (`"1.0.0"`), `product` (`"SoVaEye"`), `severity` (`critical | high | medium | low | informational`), `severity_rank` (`1..5`), `category`, `title`, `source_module`, `tags`.
- **Optional canonical fields (omitted when absent):** `integration_id`, `delivery_id`, `idempotency_key`, `correlation_id`, `assessment_id`, `finding_id`, `rule_id`, `target`, `asset`, `description`, `evidence`, `remediation`, `confidence`, `details`.
- **Unchanged sourcetypes:**
  - `sovaeye:security:finding` (`finding.created`, `finding.severity_changed`)
  - `sovaeye:security:assessment` (`assessment.completed`, `assessment.failed`)
  - `sovaeye:security:infrastructure` (`infrastructure.assessment_completed`)
  - `sovaeye:security:delivery` (`delivery.dead_lettered`)
  - `sovaeye:security:healthcheck` (`integration.connection_test`)

### Field Placement & Zero-Collision Strategy

Mapped CIM fields are **never** written over root canonical fields (`category`, `severity`, `description`, `product`, `tags`). Instead, when an opt-in CIM profile maps a supported event, CIM metadata and fields are placed under a dedicated, versioned, collision-free `event.cim` object:

```json
"cim": {
  "profile": "cim_5x_v1",
  "mapping_version": "1.0.0/1.0.0",
  "cim_spec_version": "5.x",
  "dataset": "alerts",
  "fields": { ... }
}
```

In `canonical_only` mode and for all `CUSTOM_ONLY` / `UNSUPPORTED` events, the `cim` key is completely absent (`'cim' in event === false`).

---

## 3. Supported Mapping Profiles

| Profile ID | Version | CIM Spec | Default? | Behavior |
| --- | --- | --- | --- | --- |
| `canonical_only` | `1.0.0` | `null` | **Yes** | Default when profile is omitted, `null`, or empty string. Preserves canonical events byte-for-byte with zero CIM fields. |
| `cim_5x_v1` | `1.0.0` | `5.x` | No (Opt-In) | Preserves all canonical fields untouched and adds collision-free `event.cim` Alerts fields for `finding.created` and `finding.severity_changed` only. |
| Any other string or non-string value | — | — | — | **Fail closed** with `CimMappingError('SPLUNK_INVALID_CIM_PROFILE', 400)`. |

### Deferred Per-Integration Persistence Schema (Not Implemented in E2-1B)

Per-integration CIM profile persistence is intentionally deferred to a later approved phase to keep Phase E2-1B free of unapproved DB migrations and public API/UI changes. The proposed future SQLite Migration v7 column is:

```sql
-- Proposed future Migration v7 (DEFERRED — NOT APPLIED IN PHASE E2-1B):
ALTER TABLE splunk_integrations
  ADD COLUMN cim_mapping_profile TEXT NOT NULL DEFAULT 'canonical_only'
  CHECK (cim_mapping_profile IN ('canonical_only', 'cim_5x_v1'));
```

Existing integrations will automatically remain on `'canonical_only'` with zero breaking behavior.

---

## 4. Supported CIM Datasets

| Dataset ID | Splunk CIM 5.x Data Model | Active in `cim_5x_v1`? | Purpose |
| --- | --- | --- | --- |
| `alerts` | **Alerts** | **Yes** | Maps verified security finding events (`finding.created`, `finding.severity_changed`). |
| `vulnerabilities` | **Vulnerabilities** | **No (Deferred)** | Registered as an extensible dataset scaffold (`enabledInProfiles: []`) with verified Phase E2-1A metadata validators (`cvss`, `cvss_vector`, `cwe_ids`, `owasp_categories`, `confidence`, `evidence`). Deferred until verified asset inventory (`dest`) and vulnerability-lifecycle semantics are approved. |

---

## 5. Per-Event Mapping Matrix

| Canonical Event Type | Sourcetype (Unchanged) | `canonical_only` | `cim_5x_v1` Classification | CIM Dataset | Notes |
| --- | --- | --- | --- | --- | --- |
| `finding.created` | `sovaeye:security:finding` | `CANONICAL_ONLY` | `CIM_MAPPED` | `alerts` | Verified finding fields mapped under `event.cim.fields`; canonical fields preserved. |
| `finding.severity_changed` | `sovaeye:security:finding` | `CANONICAL_ONLY` | `CIM_MAPPED` | `alerts` | Current finding state mapped to Alerts; `details.previous_severity` stays custom SoVaEye; **never** mapped to CIM Change. |
| `assessment.completed` | `sovaeye:security:assessment` | `CANONICAL_ONLY` | `CUSTOM_ONLY` | None | Assessment execution summary; never mapped to Alerts or Vulnerabilities. |
| `assessment.failed` | `sovaeye:security:assessment` | `CANONICAL_ONLY` | `CUSTOM_ONLY` | None | Platform execution failure is not automatically a security alert. |
| `infrastructure.assessment_completed` | `sovaeye:security:infrastructure` | `CANONICAL_ONLY` | `CUSTOM_ONLY` | None | Aggregate infrastructure summary; never mapped to Inventory, Vulnerabilities, or Alerts. |
| `delivery.dead_lettered` | `sovaeye:security:delivery` | `CANONICAL_ONLY` | `CUSTOM_ONLY` | None | Outbound delivery reliability telemetry; not a security finding. |
| `integration.connection_test` | `sovaeye:security:healthcheck` | `CANONICAL_ONLY` | `CUSTOM_ONLY` | None | Synthetic connectivity test; never mapped to CIM. |

---

## 6. Field-Level Mapping and Provenance (`cim_5x_v1` — Alerts)

| CIM Field (`event.cim.fields.*`) | Canonical Source Field | Validation / Transformation | When Omitted |
| --- | --- | --- | --- |
| `signature` | `event.title` | Control-char stripped, secret-scrubbed, capped at `240` chars. | Absent or blank after sanitization. |
| `signature_id` | `event.rule_id` | Must match `^[a-zA-Z0-9][a-zA-Z0-9._:/-]{1,127}$`; rejects `finding_fingerprint` and 64-hex SHA-256 hashes. | `rule_id` absent, invalid, or equal to fingerprint. |
| `severity` | `event.severity` | Explicit allowlist (`critical`, `high`, `medium`, `low`, `informational`). | Unrecognized or non-string severity. |
| `description` | `event.description` | Sanitized canonical description (Phase E2-1A `summary`-preferred), secret-scrubbed, capped at `2,048` chars. | Missing or whitespace-only (never fabricated). |
| `vendor` | `event.product` | Emitted as `"SoVaEye"` strictly when `event.product === 'SoVaEye'`. | `product !== 'SoVaEye'`. |
| `product` | `event.product` | Emitted as `"SoVaEye"` strictly when `event.product === 'SoVaEye'`. | `product !== 'SoVaEye'`. |
| `category` | `event.category` | Mapped strictly via `APPROVED_SOVAEYE_TO_CIM_CATEGORY` covering all 19 verified Web & API scanner categories (e.g., `"Security Headers"` -> `"http_security_headers"`, `"HTTP Methods Security"` -> `"http_methods_misconfiguration"`). | Unapproved/free-form categories (including `"General"`). |
| `tag` | `event.tags` + dataset tag `"alert"` | Lowercase slug allowlist `^[a-z0-9][a-z0-9_-]{0,47}$`, deduplicated, capped at `16` items. | No valid tags present. |

---

## 7. Severity Mapping Rules

| Canonical SoVaEye Severity | CIM Alerts `severity` | Coercion? |
| --- | --- | --- |
| `critical` | `critical` | Exact |
| `high` | `high` | Exact |
| `medium` | `medium` | Exact |
| `low` | `low` | Exact |
| `informational` / `info` | `informational` | Explicit normalized alias |
| Any other value / non-string | *(omitted)* | Never coerced |

---

## 8. Omitted Fields and Reasons

| Field | Status | Reason |
| --- | --- | --- |
| `src` | **Omitted** | SoVaEye's defensive scanner origin is not an adversary network source. |
| `dest` | **Omitted** | Assessment target URLs/hostnames do not universally represent verified CIM Alerts attack destination telemetry (e.g., passive spec/config audits). |
| `user` | **Omitted** | The assessment operator initiated the scan and is not a security event actor/subject. |
| `app` | **Omitted** | `source_module` identifies a SoVaEye scanner plugin, not the assessed target application. |
| `cve` | **Omitted** | SoVaEye scanners do not produce verified CVE identifiers; never derived from versions or prose. |
| `change_type`, `change_user` | **Omitted** | `finding.severity_changed` reflects a finding delta between assessments, not an administrative infrastructure change. |

---

## 9. Security and Sanitization Behavior

- **Pure Execution:** Zero network sockets, zero SQLite queries, and zero credential decryption inside `src/integrations/splunk/cim/`.
- **Prototype-Pollution & Circular Protection:** `assertNoPrototypePollution()` rejects `__proto__`, `constructor`, `prototype` (`SPLUNK_CIM_PROTOTYPE_POLLUTION`) and circular graphs (`SPLUNK_CIM_PAYLOAD_CIRCULAR`) across all modes.
- **Secret Redaction:** `sanitizeCimString()` scrubs Bearer tokens, JWTs, API keys, passwords, and `knownSecretsToScrub` (including the active HEC token when invoked through `SplunkHecProvider`).
- **Immutability & Anti-Spoofing:** Input events are deep-cloned (never mutated), and any untrusted caller-supplied `cim` block on input is stripped before routing.
- **Bounded Payloads:** All CIM string/array fields enforce hard caps, and `normalizeSoVaEyeEventForSplunk()` still enforces `SPLUNK_MAX_PAYLOAD_BYTES` (`65,536` bytes) over the final HEC envelope.

---

## 10. Representative Synthetic Examples

> **Note:** All examples below are **SYNTHETIC DATA** for documentation purposes only.

### 10.1 Canonical `finding.created` Input & `canonical_only` Output (Identical)

```json
{
  "event_id": "asmt_synth_01:fnd:0:METH-001",
  "event_type": "finding.created",
  "event_time": "2026-12-09T08:00:00.000Z",
  "event_version": "1.0.0",
  "product": "SoVaEye",
  "assessment_id": "asmt_synth_01",
  "finding_id": "METH-001",
  "rule_id": "http_methods_security:METH-001",
  "target": "https://api.synthetic.example/",
  "asset": {
    "host": "api.synthetic.example",
    "url": "https://api.synthetic.example/v1/trace",
    "platform": "web_api"
  },
  "severity": "medium",
  "severity_rank": 3,
  "category": "HTTP Methods Security",
  "title": "HTTP TRACE Method Advertised",
  "description": "Server advertises diagnostic TRACE method in HTTP response metadata.",
  "source_module": "http_methods_security",
  "confidence": "high",
  "tags": ["sovaeye", "security_finding", "finding_created", "http_methods_security"],
  "details": {
    "finding_fingerprint": "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff",
    "cvss_score": 5.3,
    "cwe_ids": ["CWE-693"]
  }
}
```

### 10.2 `cim_5x_v1` Enriched Output (Same Synthetic `finding.created` Event)

```json
{
  "event_id": "asmt_synth_01:fnd:0:METH-001",
  "event_type": "finding.created",
  "event_time": "2026-12-09T08:00:00.000Z",
  "event_version": "1.0.0",
  "product": "SoVaEye",
  "assessment_id": "asmt_synth_01",
  "finding_id": "METH-001",
  "rule_id": "http_methods_security:METH-001",
  "target": "https://api.synthetic.example/",
  "asset": {
    "host": "api.synthetic.example",
    "url": "https://api.synthetic.example/v1/trace",
    "platform": "web_api"
  },
  "severity": "medium",
  "severity_rank": 3,
  "category": "HTTP Methods Security",
  "title": "HTTP TRACE Method Advertised",
  "description": "Server advertises diagnostic TRACE method in HTTP response metadata.",
  "source_module": "http_methods_security",
  "confidence": "high",
  "tags": ["sovaeye", "security_finding", "finding_created", "http_methods_security"],
  "details": {
    "finding_fingerprint": "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff",
    "cvss_score": 5.3,
    "cwe_ids": ["CWE-693"]
  },
  "cim": {
    "profile": "cim_5x_v1",
    "mapping_version": "1.0.0/1.0.0",
    "cim_spec_version": "5.x",
    "dataset": "alerts",
    "fields": {
      "signature": "HTTP TRACE Method Advertised",
      "signature_id": "http_methods_security:METH-001",
      "severity": "medium",
      "description": "Server advertises diagnostic TRACE method in HTTP response metadata.",
      "vendor": "SoVaEye",
      "product": "SoVaEye",
      "category": "http_methods_misconfiguration",
      "tag": ["alert", "sovaeye", "security_finding", "finding_created", "http_methods_security"]
    }
  }
}
```

### 10.3 Synthetic `finding.created` Event with Missing Optional Metadata (`cim_5x_v1`)

When `rule_id` is absent, `description` is absent, and `category` is `"General"` (not in the approved scanner category allowlist), those fields are cleanly omitted from `event.cim.fields` rather than fabricated:

```json
{
  "event_id": "asmt_synth_02:fnd:0:LEGACY-1",
  "event_type": "finding.created",
  "event_time": "2026-12-09T08:05:00.000Z",
  "event_version": "1.0.0",
  "product": "SoVaEye",
  "severity": "low",
  "severity_rank": 2,
  "category": "General",
  "title": "Informational Header Banner Exposed",
  "source_module": "legacy_importer",
  "tags": ["sovaeye", "security_finding"],
  "cim": {
    "profile": "cim_5x_v1",
    "mapping_version": "1.0.0/1.0.0",
    "cim_spec_version": "5.x",
    "dataset": "alerts",
    "fields": {
      "signature": "Informational Header Banner Exposed",
      "severity": "low",
      "vendor": "SoVaEye",
      "product": "SoVaEye",
      "tag": ["alert", "sovaeye", "security_finding"]
    }
  }
}
```

---

## 11. Distinction Between CIM Concepts (Critical Operational Boundary)

JSON field enrichment alone does **not** make SoVaEye events accelerated Splunk CIM data model members or Splunk ES Notable Events. Five separate layers exist in Splunk deployments:

1. **CIM Field Normalization (Implemented in Phase E2-1B — opt-in `cim_5x_v1`):** Produces clean, semantically validated, collision-free CIM field values (`event.cim.fields.*`) inside outbound JSON events.
2. **Splunk Field Extraction & Aliases (NOT implemented in E2-1B):** Splunk `props.conf` / `transforms.conf` (`KV_MODE = json`, `FIELDALIAS-*`, `EVAL-*`) mapping `cim.fields.*` to search-time root CIM fields (`signature`, `signature_id`, `severity`, `category`, `vendor`, `product`, `description`).
3. **CIM Data Model Membership (NOT implemented in E2-1B):** Splunk `eventtypes.conf` and `tags.conf` assigning dataset constraint tags (e.g., `tag=alert` for the Alerts data model) to the `sovaeye:security:finding` sourcetype.
4. **Data Model Acceleration (NOT implemented in E2-1B):** Splunk Enterprise / Splunk Cloud administrator-configured summary ranges, indexes allowlists (`cim_Alerts_indexes`), and TSIDX acceleration jobs.
5. **Splunk Enterprise Security Correlation & Notable Events (NOT implemented in E2-1B):** Splunk ES correlation searches, Risk-Based Alerting (RBA) risk modifiers, adaptive response actions, and Incident Review Notable Event generation.

---

## 12. Backward Compatibility, Limitations & Future Extension Points

- **Backward Compatibility:** Default profile is strictly `canonical_only`. All existing Stage 7C, 8O-A, 8O-B, and 8O-C tests and runtime behaviors remain 100% unchanged (`440 / 440` passing).
- **Known Limitations:**
  - Live Splunk Enterprise / Splunk Cloud HEC ingestion and search-time extraction are **NOT VERIFIED** (tested solely via deterministic unit tests and mocked transports).
  - Per-integration profile selection is not yet persisted in SQLite or exposed in the REST API / Administration UI.
  - Only CIM 5.x **Alerts** is active in `cim_5x_v1`; **Vulnerabilities** is intentionally deferred.
- **Future Extension Points:**
  - **Phase E2-2 / E2-3:** Add SQLite Migration v7 (`cim_mapping_profile`), admin API/UI opt-in profile selection, and Splunk TA `props.conf`/`transforms.conf`/`eventtypes.conf`/`tags.conf` artifacts.
  - **Future CIM Profiles:** Register additional profiles (`cim_5x_v2`, `cim_6x_v1`) and dataset mappers in `CimMappingRegistry` without modifying any event producer.
