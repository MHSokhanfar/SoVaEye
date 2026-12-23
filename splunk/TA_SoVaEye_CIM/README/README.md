# SoVaEye CIM Compatibility Add-on (`TA_SoVaEye_CIM`)

- **Package ID:** `TA_SoVaEye_CIM`
- **Version:** `1.0.0`
- **Author:** Mohammad Hossein Sokhanfar
- **License / Product:** Part of the SoVaEye Enterprise Defensive Security Assessment Platform (Stage 8O-C Phase E2-2)

---

## 1. Overview

`TA_SoVaEye_CIM` is a lightweight, search-time-only Splunk Technology Add-on that provides:

1. Explicit search-time JSON parsing (`KV_MODE = json`, no `INDEXED_EXTRACTIONS` duplication) for all five SoVaEye HEC sourcetypes:
   - `sovaeye:security:finding`
   - `sovaeye:security:assessment`
   - `sovaeye:security:infrastructure`
   - `sovaeye:security:delivery`
   - `sovaeye:security:healthcheck`
2. Non-destructive Splunk CIM 5.x **Alerts** field aliases (`FIELDALIAS-* ... ASNEW ...`) and `EVAL-vendor_product` on `sovaeye:security:finding`, reading strictly from verified `cim.fields.*` produced by SoVaEye's opt-in `cim_5x_v1` mapping profile.
3. Narrow search-time Event Types (`eventtypes.conf`) and Tags (`tags.conf`) that apply `tag=alert` **only** to `finding.created` and `finding.severity_changed` events explicitly emitted with `"cim.profile"="cim_5x_v1"` and `"cim.dataset"="alerts"`.

All canonical root SoVaEye fields (`event_id`, `event_type`, `title`, `rule_id`, `severity`, `category`, `description`, `details.*`, `asset.*`) are preserved untouched.

---

## 2. Verification & Certification Status (Important)

- **Static configuration, fixture simulation, and deterministic packaging:** Verified in automated SoVaEye repository tests.
- **Live Splunk Enterprise / Splunk Cloud runtime execution:** **NOT VERIFIED** in the SoVaEye build container.
- **Live Splunk CIM 5.x Data Model (`| datamodel` / `| tstats`) acceleration:** **NOT VERIFIED** (requires customer/lab Splunk deployment with `Splunk_SA_CIM`).
- **Splunkbase certification / Splunk Cloud vetting / AppInspect:** **NOT CERTIFIED / NOT VETTED**.
- **Splunk Enterprise Security (ES) Notable Events / RBA / Correlation Searches:** **NOT INCLUDED** (explicitly out of scope for v1.0.0).

Administrators must validate this add-on in a non-production Splunk lab before deploying to production.

---

## 3. Target Compatibility & Deployment Topology

| Component | Target Requirement | Verification Status |
| --- | --- | --- |
| **Splunk Enterprise** | 9.x (search-time `props.conf`, `eventtypes.conf`, `tags.conf`, `KV_MODE = json`) | Designed for compatibility — **Live runtime NOT VERIFIED** |
| **Splunk Common Information Model Add-on (`Splunk_SA_CIM`)** | 5.x (`Alerts` Data Model) | Designed for compatibility — **Live CIM runtime NOT VERIFIED** |
| **SoVaEye HEC Ingestion** | `POST /services/collector/event` (`useACK=0`), profile `cim_5x_v1` for Alerts | Unit & fixture verified |

### Where to Install

| Splunk Tier | Install `TA_SoVaEye_CIM`? | Purpose |
| --- | --- | --- |
| **Search Head / Search Head Cluster** | **Required** | Search-time `KV_MODE = json`, `FIELDALIAS-*`, `EVAL-vendor_product`, `eventtypes.conf`, `tags.conf`, and `metadata/default.meta` global export for `Splunk_SA_CIM`. |
| **Indexer / Indexer Cluster** | **Optional** | Only needed if you also replay raw JSON files directly (non-HEC) or want sourcetype `TRUNCATE`/`LINE_BREAKER` settings present at index time. HEC `/services/collector/event` sets `_time`, `sourcetype`, `source`, `host`, and `index` from the HEC JSON envelope. |
| **Heavy Forwarder (HEC receiver)** | **Optional** | Not required for search-time CIM normalization; safe to install if HEC endpoints terminate on a Heavy Forwarder. |
| **Universal Forwarder** | **Not Required** | SoVaEye pushes directly to Splunk HEC over HTTPS. |

---

## 4. Installation, Upgrade & Removal

### Build the Deterministic Package

From the SoVaEye repository root:

```bash
node splunk/TA_SoVaEye_CIM/package/build-ta-package.mjs
```

This generates:
- `splunk/TA_SoVaEye_CIM/package/dist/TA_SoVaEye_CIM-1.0.0.tar.gz`
- `splunk/TA_SoVaEye_CIM/package/dist/TA_SoVaEye_CIM-1.0.0.tar.gz.sha256`

Verify archive integrity before installation:

```bash
sha256sum -c splunk/TA_SoVaEye_CIM/package/dist/TA_SoVaEye_CIM-1.0.0.tar.gz.sha256
tar -tzf splunk/TA_SoVaEye_CIM/package/dist/TA_SoVaEye_CIM-1.0.0.tar.gz
```

### Install on a Single Splunk Search Head / Standalone Instance

1. **Splunk Web:** Go to **Apps → Manage Apps → Install app from file**, upload `TA_SoVaEye_CIM-1.0.0.tar.gz`, and restart Splunk when prompted.
2. **CLI:**
   ```bash
   tar -xzf TA_SoVaEye_CIM-1.0.0.tar.gz -C "$SPLUNK_HOME/etc/apps/"
   "$SPLUNK_HOME/bin/splunk" restart
   ```
3. **Configure CIM Index Macro:** In `Splunk_SA_CIM` (**Settings → Advanced search → Search macros → `cim_Alerts_indexes`**), include the index receiving SoVaEye HEC events.
4. **Run Validation Searches:** Execute the SPL queries in `splunk/TA_SoVaEye_CIM/tests/validation_searches.spl` (not bundled in the runtime tarball) to verify extraction, normalization, tagging, and negative exclusion.

### Search Head Cluster (SHC)

Place the extracted `TA_SoVaEye_CIM/` folder under `$SPLUNK_HOME/etc/shcluster/apps/` on the SHC Deployer and run `splunk apply shcluster-bundle`.

### Upgrade

Never edit files under `default/`. Place all site-specific customizations in `local/` (e.g., `$SPLUNK_HOME/etc/apps/TA_SoVaEye_CIM/local/props.conf`). On upgrade, replace the add-on via Splunk Web ("Upgrade app") or extract the new tarball over `$SPLUNK_HOME/etc/apps/TA_SoVaEye_CIM/`; Splunk preserves `local/` overrides across upgrades.

### Removal

1. Disable or remove `$SPLUNK_HOME/etc/apps/TA_SoVaEye_CIM/`.
2. Restart the Search Head.
3. Removal is completely non-destructive: raw canonical SoVaEye events in Splunk indexes remain intact and searchable via `sourcetype="sovaeye:security:*"`.

---

## 5. Configuration Precedence & Field Preservation

- **Splunk Precedence:** `local/` overrides `default/` per standard Splunk `.conf` layering.
- **No Canonical Overwrites:** Every `FIELDALIAS-*` uses `ASNEW`, guaranteeing canonical root fields (`severity`, `description`, `product`, `category`) are never overwritten.
- **Category Separation:** Canonical `category` (human-readable scanner category) stays untouched; the controlled CIM category token (`cim.fields.category`) is exposed as `cim_category`.
- **Reserved `tag` Protection:** `props.conf` never aliases or evaluates `tag`; `tag=alert` is applied exclusively through `eventtypes.conf` and `tags.conf`.
- **Omitted Unverified Fields:** `src`, `dest`, `user`, `app`, `cve`, and `change_type` are intentionally NOT populated because SoVaEye does not claim verified CIM provenance for them.
- **CUSTOM_ONLY Isolation:** `assessment.completed`, `assessment.failed`, `infrastructure.assessment_completed`, `delivery.dead_lettered`, `integration.connection_test`, and all `canonical_only` finding events never match the Alerts event types and never receive `tag=alert`.

---

## 6. Security Guarantees

- Zero credentials, HEC tokens, API keys, private keys, or environment-specific URLs are stored in this add-on.
- Zero custom Python/shell scripts, inputs, modular inputs, alert actions, or external network calls exist in this add-on.
- `metadata/default.meta` restricts write permissions strictly to `[ admin ]` while exporting search-time knowledge objects (`props`, `eventtypes`, `tags`) read-only to `system`.
