# SoVaEye — Stage 8O-C Phase E2-2: Splunk CIM Compatibility & Technology Add-on Foundation (`TA_SoVaEye_CIM`)

**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage / Phase:** Stage 8O-C Phase E2-2  
**Add-on Package ID & Version:** `TA_SoVaEye_CIM` v`1.0.0`  
**Product Classification:** `Pilot-Ready`  
**Live Splunk Enterprise / Splunk Cloud Runtime Verification:** **`NOT VERIFIED`**

---

## 1. Executive Summary

Stage 8O-C Phase E2-2 delivers the Splunk-side compatibility foundation (`splunk/TA_SoVaEye_CIM/`) for SoVaEye's existing Phase E2-1B CIM Mapping Engine (`src/integrations/splunk/cim/`). It enables Splunk Search Heads running `Splunk_SA_CIM` (CIM 5.x) to parse all five SoVaEye HEC JSON sourcetypes cleanly at search time, alias verified CIM 5.x **Alerts** fields without overwriting canonical SoVaEye root fields, and apply `tag=alert` strictly to `finding.created` and `finding.severity_changed` events emitted under the opt-in `cim_5x_v1` profile.

Phase E2-2 introduces **zero** breaking changes to SoVaEye runtime code, canonical schemas, SQLite tables, REST APIs, or Administration UI. The default SoVaEye CIM profile remains `canonical_only`.

---

## 2. Architecture Overview

```
SoVaEye Backend (Stage 8O-C)
  └─ normalizeSoVaEyeEventForSplunk(envelope, { cimMappingProfile })
       ├─ canonical_only (default) -> Canonical JSON only (no `cim` block)
       └─ cim_5x_v1 (opt-in)       -> Canonical JSON + `cim: { profile, dataset, fields }` (findings only)
  └─ SplunkHecProvider -> POST /services/collector/event (HTTPS, useACK=0)
       └─ Outer HEC envelope: { time, host?, source, sourcetype, index?, event: <Canonical JSON> }

Splunk Enterprise / Splunk Cloud
  ├─ HEC Receiver: extracts envelope metadata -> `_time`, `host`, `source`, `sourcetype`, `index`
  │                stores ONLY `envelope.event` as `_raw`
  └─ Search Head (`TA_SoVaEye_CIM` v1.0.0 + `Splunk_SA_CIM` 5.x)
       ├─ default/props.conf      -> KV_MODE = json (all 5 sourcetypes)
       │                             FIELDALIAS-* ... ASNEW ... + EVAL-vendor_product (finding only)
       ├─ default/eventtypes.conf -> 2 narrow finding Alerts event types
       ├─ default/tags.conf       -> `alert = enabled` ONLY on those 2 event types
       └─ metadata/default.meta   -> exports props/eventtypes/tags to `system` (write: admin)
```

---

## 3. Repository Layout & TA Directory Structure

```
splunk/TA_SoVaEye_CIM/
├── default/
│   ├── app.conf                  # Package metadata (TA_SoVaEye_CIM v1.0.0, is_visible=false)
│   ├── props.conf                # 5 explicit sourcetype stanzas; KV_MODE=json; ASNEW aliases + EVAL-vendor_product
│   ├── eventtypes.conf           # 2 narrow Alerts event types requiring cim.profile & cim.dataset
│   └── tags.conf                 # `alert = enabled` strictly on the 2 finding event types
├── metadata/
│   └── default.meta              # System export for props/eventtypes/tags; admin-only write
├── README/
│   └── README.md                 # Operator install/upgrade/removal/topology/security guide
├── tests/
│   └── validation_searches.spl   # 6-group SPL validation suite (NOT bundled in runtime tarball)
└── package/
    ├── build-ta-package.mjs      # Deterministic tar.gz + SHA-256 packager (NOT bundled in tarball)
    └── dist/                     # Gitignored build artifacts (TA_SoVaEye_CIM-1.0.0.tar.gz + .sha256)
```

**Intentional Omissions:**
- `default/transforms.conf` is intentionally omitted because search-time JSON extraction + `FIELDALIAS` (`ASNEW`) + `EVAL-vendor_product` requires zero regex transforms or lookup tables.
- `local/` is never committed and is ignored via `.gitignore` (`splunk/TA_SoVaEye_CIM/local/`).

---

## 4. Exact HEC Envelope vs. Indexed `_raw` Representation

### 4.1 Wire Payload Sent by `SplunkHecProvider` (`POST /services/collector/event`)

```json
{
  "time": 1796779800,
  "source": "sovaeye",
  "sourcetype": "sovaeye:security:finding",
  "index": "sovaeye_security",
  "event": {
    "event_id": "evt_finding_created_001",
    "event_type": "finding.created",
    "event_time": "2026-12-09T01:30:00.000Z",
    "event_version": "1.0",
    "product": "SoVaEye",
    "rule_id": "http_methods:METH-001",
    "severity": "high",
    "severity_rank": 4,
    "category": "HTTP Methods Security",
    "title": "Dangerous HTTP TRACE Method Enabled",
    "description": "HTTP TRACE method returned 200 OK reflecting request headers.",
    "source_module": "http_methods",
    "tags": ["sovaeye", "security_finding", "finding_created", "http_methods_security"],
    "cim": {
      "profile": "cim_5x_v1",
      "cim_version": "5.x",
      "mapper_version": "1.0.0",
      "dataset": "alerts",
      "fields": {
        "signature": "Dangerous HTTP TRACE Method Enabled",
        "signature_id": "http_methods:METH-001",
        "severity": "high",
        "description": "HTTP TRACE method returned 200 OK reflecting request headers.",
        "vendor": "SoVaEye",
        "product": "SoVaEye",
        "category": "http_methods_misconfiguration",
        "tag": ["alert", "sovaeye", "security_finding", "finding_created", "http_methods_security"]
      }
    }
  }
}
```

### 4.2 What Splunk Stores in `_raw` & Extracts via `KV_MODE = json`

Per Splunk HEC `/services/collector/event` behavior, Splunk maps `time`, `source`, `sourcetype`, `host`, and `index` to event metadata and stores **only the JSON object inside `"event"`** as `_raw`.

Therefore, search-time JSON extraction produces:
- Root canonical fields: `event_id`, `event_type`, `event_time`, `product`, `rule_id`, `severity`, `category`, `title`, `description`, `details.*`, `asset.*`
- Nested CIM paths: `cim.profile`, `cim.dataset`, `cim.fields.signature`, `cim.fields.signature_id`, `cim.fields.severity`, `cim.fields.description`, `cim.fields.vendor`, `cim.fields.product`, `cim.fields.category`, `cim.fields.tag{}`

Because `_raw` does **not** contain the outer `"event"` wrapper, `props.conf` references `cim.fields.*` directly (never `event.cim.fields.*`).

---

## 5. Sourcetype Scope & Extraction Policy

| Sourcetype | Canonical Event Types | CIM Compatibility | `props.conf` Directives |
| --- | --- | --- | --- |
| `sovaeye:security:finding` | `finding.created`, `finding.severity_changed` | CIM 5.x **Alerts** (opt-in `cim_5x_v1` only) | `KV_MODE = json`, `TRUNCATE = 65536`, `FIELDALIAS-* ASNEW`, `EVAL-vendor_product` |
| `sovaeye:security:assessment` | `assessment.completed`, `assessment.failed` | `CUSTOM_ONLY` | `KV_MODE = json`, `TRUNCATE = 65536` only |
| `sovaeye:security:infrastructure` | `infrastructure.assessment_completed` | `CUSTOM_ONLY` | `KV_MODE = json`, `TRUNCATE = 65536` only |
| `sovaeye:security:delivery` | `delivery.dead_lettered` | `CUSTOM_ONLY` | `KV_MODE = json`, `TRUNCATE = 65536` only |
| `sovaeye:security:healthcheck` | `integration.connection_test` | `CUSTOM_ONLY` | `KV_MODE = json`, `TRUNCATE = 65536` only |

**Why `INDEXED_EXTRACTIONS = json` is omitted:** Official Splunk documentation warns against combining `INDEXED_EXTRACTIONS = JSON` with `KV_MODE = json` because it duplicates every field value and increases index storage overhead. `TA_SoVaEye_CIM` uses pure search-time `KV_MODE = json`.

---

## 6. CIM 5.x Alerts Field Alias & Eval Contract

| Splunk Output Field | Source Expression (`props.conf`) | Preservation / Collision Behavior |
| --- | --- | --- |
| `signature` | `cim.fields.signature ASNEW signature` | Populated only when `cim_5x_v1` emits verified finding title. |
| `signature_id` | `cim.fields.signature_id ASNEW signature_id` | Populated only from verified stable `rule_id`; 64-hex `fingerprint` never substituted. |
| `severity` | `cim.fields.severity ASNEW severity` | Preserves canonical root `severity` (`critical`/`high`/`medium`/`low`/`informational`). |
| `description` | `cim.fields.description ASNEW description` | Preserves canonical root `description`; omitted if finding has no description. |
| `vendor` | `cim.fields.vendor ASNEW vendor` | `"SoVaEye"` when `cim_5x_v1` is active; omitted on `canonical_only`. |
| `product` | `cim.fields.product ASNEW product` | Preserves canonical root `product` (`"SoVaEye"`). |
| `vendor_product` | `EVAL-vendor_product = if(isnotnull('cim.fields.vendor') AND isnotnull('cim.fields.product'), ...)` | Evaluates to `"SoVaEye"` when both CIM fields exist; `null()` (omitted) on `canonical_only`. |
| `cim_category` | `cim.fields.category ASNEW cim_category` | Exposes controlled CIM category token without overwriting canonical root `category`. |

---

## 7. Omitted Unverified Fields & Non-Collision Guarantees

- **Canonical Root Protection:** Every `FIELDALIAS-*` uses `ASNEW`. Canonical `category`, `severity`, `description`, and `product` are never clobbered.
- **Reserved `tag` Protection:** `props.conf` never touches `tag`. Splunk's `tag` field is managed exclusively by `eventtypes.conf` + `tags.conf`.
- **No Fabricated Network/Identity/Change/CVE Fields:** `src`, `dest`, `user`, `app`, `cve`, `change_type`, and `change_user` are intentionally omitted at both the CIM Mapping Engine layer and the TA layer.

---

## 8. Narrow Event Types & Tags Design

### `default/eventtypes.conf`

- `[sovaeye_security_finding_created_alert]`:
  `sourcetype="sovaeye:security:finding" event_type="finding.created" "cim.profile"="cim_5x_v1" "cim.dataset"="alerts"`
- `[sovaeye_security_finding_severity_changed_alert]`:
  `sourcetype="sovaeye:security:finding" event_type="finding.severity_changed" "cim.profile"="cim_5x_v1" "cim.dataset"="alerts"`

### `default/tags.conf`

- `[eventtype=sovaeye_security_finding_created_alert]` → `alert = enabled`
- `[eventtype=sovaeye_security_finding_severity_changed_alert]` → `alert = enabled`

**Excluded Tags:** `change`, `vulnerability`, `report`, and `inventory` are never emitted.

---

## 9. Negative Isolation for `CUSTOM_ONLY` & `canonical_only` Events

Requiring all four predicates (`sourcetype`, `event_type`, `"cim.profile"="cim_5x_v1"`, and `"cim.dataset"="alerts"`) guarantees that:
1. Default `canonical_only` findings never enter CIM Alerts and never receive `signature`, `vendor`, `vendor_product`, or `tag=alert`.
2. All 5 `CUSTOM_ONLY` event types (`assessment.completed`, `assessment.failed`, `infrastructure.assessment_completed`, `delivery.dead_lettered`, `integration.connection_test`) never match Alerts event types and never enter the CIM Alerts Data Model.

---

## 10. Knowledge Object Permissions & Precedence (`metadata/default.meta`)

- Global default stanza `[]`: `access = read : [ * ], write : [ admin ]`, `export = none`.
- `[props]`, `[eventtypes]`, `[tags]`: `export = system` so `Splunk_SA_CIM` and analyst search apps resolve SoVaEye search-time definitions seamlessly.
- Administrators must keep local customizations in `local/` so upgrades to `default/` remain non-destructive.

---

## 11. Deterministic Packaging Workflow

`splunk/TA_SoVaEye_CIM/package/build-ta-package.mjs` produces reproducible `.tar.gz` archives:
- Reads `id` (`TA_SoVaEye_CIM`) and `version` (`1.0.0`) from `default/app.conf`.
- Stages **only** the 6 allowlisted runtime files (`README/README.md`, `default/app.conf`, `default/eventtypes.conf`, `default/props.conf`, `default/tags.conf`, `metadata/default.meta`).
- Scans every file for secret/credential patterns prior to archiving.
- Uses GNU `tar --format=ustar --sort=name --mtime=2026-01-01T00:00:00Z --owner=0 --group=0 --numeric-owner` + `gzip -n -9` for byte-for-byte reproducible archives and SHA-256 digests.
- Verifies `tar -tzf` contents match the exact allowlist with zero `tests/`, `package/`, `local/`, or `.env*` entries.

---

## 12. SPL Validation Suite (`tests/validation_searches.spl`)

Provides six structured validation groups for lab execution:
- **9.1** Event inventory by `sourcetype`, `event_type`, `cim.profile`, `cim.dataset` (Extraction)
- **9.2** CIM field extraction & alias table verifying preserved canonical fields and omitted `src`/`dest`/`user`/`app`/`cve`/`change_type` (Normalization)
- **9.3** Severity vocabulary conformance (`critical`/`high`/`medium`/`low`/`informational`) (Normalization)
- **9.4** Event Type & Tag verification confirming `tag=alert` only (Tagging)
- **9.5** `| datamodel Alerts Alerts search` (Membership) and `| tstats summariesonly=true ... from datamodel=Alerts.Alerts` (Acceleration — clearly separated from search-time membership)
- **9.6** Negative validation queries asserting `count = 0` for all 5 `CUSTOM_ONLY` event types and all `canonical_only` findings.

---

## 13. Automated Verification Coverage (`src/integrations/splunk/cim/stage8oc.ta.test.ts`)

1. Required TA directory layout, intentional omission of `transforms.conf`, absence of tracked `local/`, and `.gitignore` rules.
2. Strict Splunk `.conf` / `.meta` INI syntax parsing (balanced stanzas, zero duplicates, zero wildcard stanzas, zero `INDEXED_EXTRACTIONS` collision, `ASNEW`-only aliases, reserved `tag` protection, canonical `category` protection).
3. Exact 5-sourcetype parity with `SOVAEYE_SPLUNK_EVENT_CATALOG` + `sovaeye:security:healthcheck`.
4. Real `normalizeSoVaEyeEventForSplunk()` payload generation + HEC `_raw` unwrapping + search-time simulation for positive `finding.created`, positive `finding.severity_changed`, and sparse findings.
5. Negative exclusion verification for `canonical_only` findings and all 5 `CUSTOM_ONLY` event types.
6. Secret/credential leakage scan across all TA files and SPL searches.
7. Two-run byte-for-byte deterministic packaging check + `tar -tzf` allowlist verification + `.sha256` digest check.

---

## 14. Splunk Reference Sources & Tooling Limitations

- **Authoritative Splunk Documentation Consulted:**
  - Splunk Enterprise HEC `/services/collector/event` JSON payload format & `_raw` unwrapping.
  - Splunk `props.conf` search-time JSON extraction (`KV_MODE = json` vs. `INDEXED_EXTRACTIONS = JSON`), `FIELDALIAS` `ASNEW`, and `EVAL-*`.
  - Splunk Common Information Model (CIM) 5.x **Alerts** Data Model dataset constraint (`tag=alert`) and field vocabulary.
- **Container Tooling Limitations:**
  - `splunk`, `btool`, `slim`, and `splunk-appinspect` are **NOT installed** in this container environment.
  - No live Splunk Enterprise or Splunk Cloud instance is reachable from this container.

---

## 15. Lab Installation & Verification Guide

1. Build package: `node splunk/TA_SoVaEye_CIM/package/build-ta-package.mjs`
2. Verify checksum & file list: `sha256sum -c` and `tar -tzf` on `TA_SoVaEye_CIM-1.0.0.tar.gz`.
3. Install on a non-production Splunk Search Head (with `Splunk_SA_CIM` 5.x installed) and restart Splunk.
4. Run `splunk btool props list sovaeye:security:finding --debug`, `splunk btool eventtypes list --debug`, and `splunk btool tags list --debug` to verify merged precedence.
5. Add the SoVaEye HEC target index to the `cim_Alerts_indexes` macro in `Splunk_SA_CIM`.
6. Ingest sample `canonical_only` and `cim_5x_v1` SoVaEye events via HEC and execute all queries in `splunk/TA_SoVaEye_CIM/tests/validation_searches.spl`.

---

## 16. Deployment Topology Matrix

- **Search Head / SHC:** Required (all search-time knowledge objects live here).
- **Indexer / Indexer Cluster:** Optional (only needed for non-HEC raw JSON file replay or index-time `TRUNCATE` consistency).
- **Heavy Forwarder:** Optional (HEC metadata parsing does not require the TA).
- **Universal Forwarder:** Not required.

---

## 17. Security Posture & Supply-Chain Guarantees

- Zero credentials, HEC tokens, private keys, or customer/environment URLs anywhere in TA files, tests, or generated archives.
- Zero executable code (no Python, no shell scripts, no modular inputs, no custom search commands, no alert actions) inside the runtime Splunk tarball.
- Deterministic packaging with SHA-256 checksum output and strict allowlist verification.

---

## 18. Backward Compatibility Guarantee

- `canonical_only` remains SoVaEye's default CIM profile.
- Zero modifications to SoVaEye TypeScript runtime modules, SQLite schema, REST APIs, or GUI.
- Removing `TA_SoVaEye_CIM` from Splunk leaves all indexed canonical SoVaEye JSON events intact and searchable.

---

## 19. Explicit Unverified Boundaries & Non-Claims

The following items are **NOT VERIFIED** and **NOT CLAIMED** in Phase E2-2:
- Live Splunk Enterprise / Splunk Cloud runtime execution (`NOT VERIFIED`)
- Live `btool` / `splunk-appinspect` / `slim` execution (`NOT VERIFIED` — binaries unavailable in container)
- Live Splunk CIM 5.x Data Model membership (`| datamodel`) and acceleration (`| tstats`) (`NOT VERIFIED`)
- Splunkbase certification or Splunk Cloud vetting (`NOT CERTIFIED / NOT VETTED`)
- Splunk Enterprise Security (ES) Notable Events, RBA, Correlation Searches, Incident Review (`OUT OF SCOPE / NOT IMPLEMENTED`)
- Vulnerabilities CIM dataset activation (`DEFERRED`)

---

## 20. Deferred Next Phases (Requires Explicit Approval)

Phase E2-2 stops cleanly here. The following remain deferred pending explicit Product Owner authorization:
- **Phase E2-3:** Per-integration CIM profile persistence & Administration UI selector (`canonical_only` vs. `cim_5x_v1`).
- **Phase E3:** Splunk Enterprise Security (ES) Notable Events / RBA integration (only after live Splunk + CIM lab verification).
- **Phase E4:** Splunk HEC `useACK=1` Indexer Acknowledgment channel polling.
