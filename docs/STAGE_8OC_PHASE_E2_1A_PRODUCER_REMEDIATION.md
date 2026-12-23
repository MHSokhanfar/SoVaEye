# SoVaEye — Stage 8O-C Phase E2-1A: Producer Accuracy & Data Integrity Remediation

- **Stage / Phase:** Stage 8O-C Phase E2-1A (Producer Accuracy & Data Integrity Remediation)
- **Preceding Completed Phase:** Stage 8O-C Phase E2A (Splunk CIM Architecture Discovery & Event Mapping Assessment)
- **Next Planned Phase (NOT Started):** Stage 8O-C Phase E2-1B (CIM Mapping Engine)
- **Product Classification:** `Pilot-Ready`
- **External Splunk / Splunk ES Verification:** `NOT VERIFIED` (no live Splunk Enterprise, Splunk Cloud, or Splunk ES verification performed; no CIM compliance claimed in Phase E2-1A)

---

## 1. Problems Discovered

Following Phase E2A architecture discovery and direct inspection of SoVaEye's operational event producers (`src/ops/assessmentManager.ts`, `server.ts`, `src/scanners/normalizer.ts`, `src/integrations/splunk/splunkEventFanout.ts`, `src/integrations/splunk/splunkEventNormalizer.ts`), five data-integrity defects were confirmed:

1. **Broken Finding Description Mapping (`f.description` vs. `f.summary`):**
   - `NormalizedAssessmentFinding` (`src/scanners/types.ts`) and `Finding` (`src/types/sovaeye.ts`) populate `summary` (and not `description`).
   - `AssessmentLifecycleManager.execute()` previously read `(f as { description?: string }).description`, causing `description` on emitted `finding.created` events to drop valid scanner summaries (resulting in `undefined` / omitted `description` in downstream Splunk HEC and Slack payloads).
2. **Dropped Verified Finding Metadata:**
   - Verified security assessment metadata already produced by SoVaEye's 19 Web & API scanners and `normalizeFindings()` (`cvss_score`, `cvss_vector`, `cwe_ids`, `owasp_categories`, `confidence`, `evidence`, `detected_at`, `module_version`) was omitted when constructing `finding.created` operational events and not allowlisted in `CANONICAL_DATA_FIELDS_BY_EVENT`.
3. **Missing Stable Scanner Rule / Check Identifier (`rule_id`):**
   - `finding.created` previously carried only `findingId` (scanner check code) and `fingerprint` (instance-level SHA-256 hash incorporating `affected_url` and `scanner_name`). No stable, URL-independent rule identifier existed to correlate identical security check failures across different assets or repeated scans without overloading `fingerprint`.
4. **Inaccurate Infrastructure Asset Context (`profileName` Conflated with `asset.host`):**
   - `POST /api/infrastructure/connections/collect` in `server.ts` emitted `profileName` and `profileId` on `infrastructure.assessment_completed` without emitting verified `targetHost`, `assetId`, `platformFamily`, `vendor`, or `port`.
   - `splunkEventNormalizer.ts` fell back to `host: profileName` when building `asset.host`, incorrectly treating an operator-defined human label (e.g., `"Prod ESXi Cluster (Primary)"`) as a network host identifier.
5. **Silent 50-Finding Event Truncation Cap:**
   - `AssessmentLifecycleManager.execute()` previously enforced `const maxFindingEvents = Math.min(findings.length, 50);`, silently discarding finding events 51..N with zero warning, zero audit log entry, and zero observability fields on `assessment.completed`.

---

## 2. Exact Source Files Created & Modified

### Created
- `src/ops/eventProducerHelpers.ts` — Shared pure helper functions for safe finding description extraction, verified finding metadata allowlisting, bounded/redacted structured evidence sanitization, stable `rule_id` derivation, and verified infrastructure asset-context event construction.
- `src/integrations/splunk/stage8oc.e2_1a.test.ts` — Focused Phase E2-1A regression test suite (`5 / 5` passing) covering all five remediation areas and end-to-end delivery/isolation guarantees.
- `docs/STAGE_8OC_PHASE_E2_1A_PRODUCER_REMEDIATION.md` — This remediation report.

### Modified
- `src/types/sovaeye.ts` — Added backward-compatible optional `rule_id?: string` to `Finding`.
- `src/scanners/types.ts` — Added optional `rule_id?: string` to `ScannerFindingDraft`.
- `src/scanners/normalizer.ts` — Populated optional `rule_id` via `deriveStableFindingRuleId()` without altering `fingerprint`.
- `src/ops/runtimeConfig.ts` — Added bounded, configurable `maxFindingEventsPerAssessment` (`SOVAEYE_MAX_FINDING_EVENTS_PER_ASSESSMENT`, default `1000`, range `1..10000`) and `findingEventChunkSize` (`SOVAEYE_FINDING_EVENT_CHUNK_SIZE`, default `25`, range `1..250`).
- `src/ops/assessmentManager.ts` — Replaced broken `f.description` lookup and silent 50-event cap with `buildFindingEventData()`, bounded async chunk emission yielding via `setImmediate`, explicit truncation auditing (`assessment.finding_events_truncated`), completeness fields on `assessment.completed`, and `findingEventSummary` on `AssessmentExecutionResult`.
- `src/ops/index.ts` — Wired `maxFindingEvents` and `findingEventChunkSize` from runtime config into `AssessmentLifecycleManager`.
- `server.ts` — Replaced inline `infrastructure.assessment_completed` payload construction in `POST /api/infrastructure/connections/collect` with `buildInfrastructureAssessmentCompletedData()`.
- `src/integrations/splunk/types.ts` — Added optional `rule_id` on `SplunkNormalizedEvent` and optional `asset_id`, `profile_name`, `platform_family`, `vendor`, `port` on `SplunkNormalizedAsset`.
- `src/integrations/splunk/splunkEventFanout.ts` — Updated `CANONICAL_DATA_FIELDS_BY_EVENT` allowlist for verified fields on `finding.created`, `finding.severity_changed`, `assessment.completed`, and `infrastructure.assessment_completed`.
- `src/integrations/splunk/splunkEventNormalizer.ts` — Preserved safe finding description, `rule_id`, verified finding metadata in `details`, bounded/redacted `evidence` (while preserving 64 KB `SPLUNK_PAYLOAD_TOO_LARGE` rejection on oversized raw inputs), `assessment.completed` completeness fields, and strict `infrastructure.assessment_completed` asset-context mapping (never mapping `profileName` to `asset.host`).
- `.env.example` — Documented `SOVAEYE_MAX_FINDING_EVENTS_PER_ASSESSMENT=1000` and `SOVAEYE_FINDING_EVENT_CHUNK_SIZE=25`.
- `docs/IMPLEMENTATION_STATUS.md` — Recorded Phase E2-1A completion while maintaining `Pilot-Ready` classification and explicit non-CIM / non-live-Splunk boundaries.

---

## 3. Before / After Event Examples (Synthetic Data Only)

### 3.1 `finding.created` Normalized Splunk Event

**Before Phase E2-1A (defect: missing `description`, missing `rule_id`, missing verified metadata):**
```json
{
  "sourcetype": "sovaeye:security:finding",
  "event": {
    "event_id": "asmt_01:fnd:0:METH-001",
    "event_type": "finding.created",
    "event_time": "2026-12-08T10:15:30.000Z",
    "event_version": "1.0.0",
    "product": "SoVaEye",
    "assessment_id": "asmt_01",
    "finding_id": "METH-001",
    "target": "https://api.customer.example/",
    "asset": {
      "host": "api.customer.example",
      "url": "https://api.customer.example/v1/trace",
      "platform": "web_api"
    },
    "severity": "medium",
    "severity_rank": 3,
    "category": "HTTP Methods",
    "title": "HTTP TRACE Method Advertised",
    "remediation": "Disable HTTP TRACE at the reverse proxy and origin server.",
    "source_module": "http_methods_security",
    "tags": ["sovaeye", "security_finding", "finding_created", "http_methods"],
    "details": {
      "finding_fingerprint": "f8c3..."
    }
  }
}
```

**After Phase E2-1A (remediated: preserved `description`, stable `rule_id`, verified metadata, redacted bounded `evidence`):**
```json
{
  "sourcetype": "sovaeye:security:finding",
  "event": {
    "event_id": "asmt_01:fnd:0:METH-001",
    "event_type": "finding.created",
    "event_time": "2026-12-08T10:15:30.000Z",
    "event_version": "1.0.0",
    "product": "SoVaEye",
    "assessment_id": "asmt_01",
    "finding_id": "METH-001",
    "rule_id": "http_methods_security:METH-001",
    "target": "https://api.customer.example/",
    "asset": {
      "host": "api.customer.example",
      "url": "https://api.customer.example/v1/trace",
      "platform": "web_api"
    },
    "severity": "medium",
    "severity_rank": 3,
    "category": "HTTP Methods",
    "title": "HTTP TRACE Method Advertised",
    "description": "Server advertises diagnostic TRACE method in HTTP response metadata.",
    "evidence": {
      "method": "OPTIONS",
      "allowHeader": "GET, HEAD, OPTIONS, TRACE",
      "authorization": "[REDACTED]"
    },
    "remediation": "Disable HTTP TRACE at the reverse proxy and origin server.",
    "source_module": "http_methods_security",
    "confidence": "high",
    "tags": ["sovaeye", "security_finding", "finding_created", "http_methods"],
    "details": {
      "finding_fingerprint": "f8c3...",
      "cvss_score": 5.3,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
      "cwe_ids": ["CWE-693"],
      "owasp_categories": ["A05:2021-Security Misconfiguration"],
      "detected_at": "2026-12-08T10:15:30.000Z",
      "module_version": "1.2.0"
    }
  }
}
```

### 3.2 `infrastructure.assessment_completed` Normalized Splunk Event

**Before Phase E2-1A (defect: `profileName` mapped to `asset.host`, no `targetHost`/`assetId`/`platformFamily`/`vendor`/`port`):**
```json
{
  "sourcetype": "sovaeye:security:infrastructure",
  "event": {
    "event_id": "col_esxi_01:completed",
    "event_type": "infrastructure.assessment_completed",
    "target": "Prod ESXi Cluster (Primary)",
    "asset": {
      "host": "Prod ESXi Cluster (Primary)",
      "profile_id": "prof_esxi_prod_01",
      "adapter_id": "vmware_esxi_vcenter",
      "platform": "infrastructure"
    }
  }
}
```

**After Phase E2-1A (remediated: verified `targetHost` -> `asset.host`, `profileName` isolated as profile metadata):**
```json
{
  "sourcetype": "sovaeye:security:infrastructure",
  "event": {
    "event_id": "col_esxi_01:completed",
    "event_type": "infrastructure.assessment_completed",
    "target": "vcenter-01.corp.example",
    "asset": {
      "host": "vcenter-01.corp.example",
      "asset_id": "asset_prof_esxi_prod_01",
      "profile_id": "prof_esxi_prod_01",
      "profile_name": "Prod ESXi Cluster (Primary)",
      "adapter_id": "vmware_esxi_vcenter",
      "platform": "infrastructure",
      "platform_family": "vmware",
      "vendor": "VMware",
      "port": 443
    },
    "details": {
      "profile_name": "Prod ESXi Cluster (Primary)",
      "platform_family": "vmware",
      "vendor": "VMware",
      "port": 443,
      "operation": "collect_readonly_config",
      "status": "completed",
      "evidence_count": 1,
      "findings_count": 1
    }
  }
}
```
When `targetHost` is absent or invalid (e.g., offline bundle collection), `asset.host` is omitted (`undefined`), `asset.profile_name` retains the operator label, and `target` falls back to `profileId` rather than `profileName`.

---

## 4. Finding Metadata Field Provenance & Classification

Every candidate field was traced directly in `src/scanners/types.ts`, `src/scanners/normalizer.ts`, `src/scanners/modules/*.ts`, and `src/types/sovaeye.ts`:

| Candidate Field | Code Provenance | Classification | Validation / Sanitization Applied | Promoted to Finding Events? |
| --- | --- | --- | --- | --- |
| `cvss_score` | Populated on `NormalizedAssessmentFinding.cvss_score` by scanner drafts / `normalizer.ts` | `VERIFIED_AND_SAFE` | Must be finite number `0 <= v <= 10`, rounded to 1 decimal; never derived from severity | Yes (`cvssScore` -> `details.cvss_score`) |
| `cvss_vector` | Populated on `NormalizedAssessmentFinding.cvss_vector` | `VERIFIED_AND_SAFE` | Must match `^CVSS:3\.[01]/[A-Za-z0-9:/_-]{10,120}$` | Yes (`cvssVector` -> `details.cvss_vector`) |
| `cwe_ids` | Populated on `NormalizedAssessmentFinding.cwe_ids` (string array) | `VERIFIED_AND_SAFE` | Normalized to uppercase `^CWE-\d{1,6}$`, deduplicated, max 16 entries; never inferred from title/prose | Yes (`cweIds` -> `details.cwe_ids`) |
| `owasp_categories` | Populated on `NormalizedAssessmentFinding.owasp_categories` (string array) | `VERIFIED_AND_SAFE` | Non-empty redacted strings, max 120 chars each, deduplicated, max 12 entries | Yes (`owaspCategories` -> `details.owasp_categories`) |
| `confidence` | Populated on `NormalizedAssessmentFinding.confidence` (`High`/`Medium`/`Low`) | `VERIFIED_AND_SAFE` | Strict allowlist `high` \| `medium` \| `low` (case-normalized) | Yes (`confidence` -> top-level `confidence`) |
| `evidence` | Populated on `NormalizedAssessmentFinding.evidence` (structured object) | `VERIFIED_BUT_REQUIRES_SANITIZATION` | Deep prototype-pollution stripping, sensitive key redaction, secret/token/URL scrubbing, depth ≤ 4, keys ≤ 20, array items ≤ 12, nodes ≤ 64, leaf ≤ 256 chars, hard byte ceiling `FINDING_EVIDENCE_MAX_BYTES = 2048` | Yes (`evidence` -> top-level `evidence`, bounded & redacted) |
| `detected_at` | Populated on `NormalizedAssessmentFinding.detected_at` (ISO-8601 UTC string) | `VERIFIED_AND_SAFE` | Validated via `Date.parse()`, canonicalized with `.toISOString()` | Yes (`detectedAt` -> `details.detected_at`) |
| `module_version` | Populated on `NormalizedAssessmentFinding.module_version` from `plugin.version` | `VERIFIED_AND_SAFE` | Strict semver/version pattern `^[0-9]+(?:\.[0-9]+){1,3}(?:-[A-Za-z0-9._-]+)?$` | Yes (`moduleVersion` -> `details.module_version`) |

Fields that are absent, null, empty, or invalid are strictly omitted. SoVaEye never invents CVEs, derives CVSS scores from severity labels, or guesses CWE/OWASP tags from prose.

---

## 5. Stable `rule_id` Design & Limitations

- **Derivation (`deriveStableFindingRuleId` in `src/ops/eventProducerHelpers.ts`):**
  1. If a scanner or caller explicitly supplies a valid `rule_id` matching `^[a-zA-Z0-9][a-zA-Z0-9._:/-]{1,127}$` (not equal to `fingerprint` and not a 64-hex SHA-256 digest), that value is preserved.
  2. Otherwise, if BOTH an immutable `module_id` (`^[a-z][a-z0-9_-]{1,63}$`) AND an immutable static check code (`^[A-Z][A-Z0-9]{1,15}(?:-[A-Z0-9]{1,16}){1,3}$`, e.g., `HDR-005`, `METH-001`, `API-SEC-003`, `TLS-001B`) are present, `rule_id` is composed deterministically as `<module_id>:<check_code>` (e.g., `security_headers:HDR-005`).
  3. All 19 verified Web & API scanners in `src/scanners/modules/` were inspected and confirmed to emit static immutable `plugin.id` and static uppercase `draft.id` check codes.
- **Strict Separation from `fingerprint`:**
  - `fingerprint` (`normalizer.ts`) remains 100% unchanged and continues to represent a specific finding instance (`affected_url` + finding identity).
  - `rule_id` represents the check definition and stays identical across different targets, URLs, and repeated assessments.
  - `fingerprint` is never copied into `rule_id`, and mutable text fields (`title`, `summary`, `description`) are never hashed to create a `rule_id`.
- **Limitations:**
  - Findings originating from external or legacy callers that lack both an explicit `rule_id` and a verifiable `(module_id, static_check_code)` pair omit `rule_id` cleanly (`undefined`) rather than synthesizing an unstable identifier.

---

## 6. Infrastructure Asset-Context Correction

- Implemented `buildInfrastructureAssessmentCompletedData()` in `src/ops/eventProducerHelpers.ts` and wired it into `POST /api/infrastructure/connections/collect` in `server.ts`.
- Verified fields emitted when valid:
  - `profileId` and `profileName` (strictly profile metadata; never treated as `asset.host`).
  - `targetHost` (validated hostname or IPv4/IPv6 literal, no whitespace/schemes/credentials; mapped to `asset.host` and `target` in `splunkEventNormalizer.ts`).
  - `assetId` (verified `result.assetId` from `InfrastructureAdapterManager`, validated against safe identifier pattern and never copied from `profileName`; mapped to `asset.asset_id`).
  - `platformFamily` (allowlisted platform family token; mapped to `asset.platform_family` and `details.platform_family`).
  - `vendor` (sanitized vendor string; mapped to `asset.vendor` and `details.vendor`).
  - `port` (strict finite integer `1..65535`; invalid values `0`, negative, fractional, `>65535`, or `NaN` are omitted).
- Excluded fields: `credentialRefId`, `adapterConfig`, `tlsSettings`, `sshHostKeyRef`, and all secret/credential material are strictly excluded at both the producer and canonical fan-out allowlist layers.
- Event type (`infrastructure.assessment_completed`) and sourcetype (`sovaeye:security:infrastructure`) remain unchanged; Slack Block Kit formatting (`buildInfrastructureAssessmentSlackMessage`) remains fully backward-compatible.

---

## 7. Finding Event Completeness Strategy

- **Removed Silent 50-Event Cap:** Replaced `Math.min(findings.length, 50)` in `AssessmentLifecycleManager.execute()` with complete finding event emission up to an explicit, operator-configurable safety ceiling:
  - `SOVAEYE_MAX_FINDING_EVENTS_PER_ASSESSMENT` (default `1000`, bounded `1..10000`).
  - `SOVAEYE_FINDING_EVENT_CHUNK_SIZE` (default `25`, bounded `1..250`).
- **Bounded Async Chunking:** Finding events are emitted in chunks of `findingEventChunkSize` yielding between chunks via `setImmediate` so large finding batches do not starve the Node.js event loop, HTTP server, or SQLite delivery worker.
- **Deterministic IDs & Idempotency:** Each finding event uses deterministic `eventId = "${assessmentId}:fnd:${idx}:${findingId}"`, preserving Stage 8O-A/8O-C SHA-256 idempotency deduplication across retries and replays.
- **Explicit Truncation Audit & Observability:** If a scan exceeds `maxFindingEventsPerAssessment`, truncation is never silent:
  1. `AssessmentLifecycleManager` records a dedicated `assessment.finding_events_truncated` audit log entry with `totalFindings`, `producedCount`, `truncatedCount`, and `maxFindingEventsLimit`.
  2. `assessment.completed` includes `findingEventsProduced`, `findingEventsTruncated`, `findingEventsComplete`, and `maxFindingEventsLimit` (normalized into `details.*` for Splunk HEC).
  3. `AssessmentExecutionResult.findingEventSummary` returns the exact summary programmatically.
- **Distinction of Lifecycle Counts:** Produced finding events (`findingEventsProduced`), enqueued deliveries (`enqueuedCount`), delivered deliveries (`status = 'delivered'`), permanently failed deliveries (`status = 'permanently_failed'`), and dead-lettered deliveries (`status = 'dead_letter'`) remain strictly separated and independently auditable.

---

## 8. Security & Redaction Safeguards

- **Unchanged Security Controls:** Stage 7C `safeHttpClient` (IP pinning, SSRF blocking, redirect rejection, strict TLS), `ProviderSecretVault` AES-256-GCM encryption, HEC token scrubbing, server-only Splunk private-network policy, Stage 8O-A Delivery Engine, Stage 8O-B Slack provider, and Stage 8O-C Splunk HEC provider were preserved intact.
- **Multi-Layer Secret Scrubbing:** Finding `description`, `evidence`, and `owasp_categories` are scrubbed via `redactSecretsInString()` and `redactSecretString()`, and `splunkEventNormalizer.ts` applies recursive key-name redaction (`authorization`, `cookie`, `password`, `token`, `hec_token`, `api_key`, etc.) plus `knownSecretsToScrub` before JSON serialization.
- **Payload Ceiling Preserved:** Structured finding `evidence` is bounded to `2,048` bytes (`FINDING_EVIDENCE_MAX_BYTES`), while `splunkEventNormalizer.ts` continues to reject oversized raw payloads exceeding `SPLUNK_MAX_PAYLOAD_BYTES` (`65,536` bytes) with `SPLUNK_PAYLOAD_TOO_LARGE` (`invalid_payload`).
- **Prototype Pollution & Invalid Number Guards:** `__proto__`, `constructor`, and `prototype` keys are stripped in `eventProducerHelpers.ts` and rejected in `splunkEventNormalizer.ts`; `NaN`/`Infinity` values are omitted at the producer and rejected by the Splunk normalizer (`SPLUNK_PAYLOAD_INVALID_NUMBER`).

---

## 9. Test Results

Verified directly in this repository after all Phase E2-1A edits:

- **Phase E2-1A focused suite (`src/integrations/splunk/stage8oc.e2_1a.test.ts`):** `5 / 5` PASS
  1. Finding description fix (summary preserved, fallback, empty omission, secret redaction)
  2. Verified finding metadata preservation, bounded/redacted evidence, zero fabrication
  3. Stable scanner `rule_id` consistency, separation from `fingerprint`, omission when untrusted
  4. Infrastructure asset-context correction (`targetHost != profileName`, missing `targetHost`, `assetId`, `platformFamily`, `vendor`, valid/invalid ports, zero credential leakage, Slack compatibility)
  5. Finding event completeness for `0`, `1`, `50`, `51`, and `125` findings, deterministic IDs, idempotency deduplication, explicit truncation audit at ceiling `60`, and multi-integration failure isolation (Splunk A `65/65 delivered`, Splunk B `55/55 permanently_failed`, Slack `55/55 delivered`)
- **Stage 8O-C Phase B (`stage8oc.security.test.ts`):** `8 / 8` PASS
- **Stage 8O-C Phase C (`stage8oc.provider.test.ts`):** `8 / 8` PASS
- **Stage 8O-C Phase D (`stage8oc.admin.test.ts`):** `5 / 5` PASS
- **Stage 8O-C Phase E1 (`stage8oc.fanout.test.ts`):** `10 / 10` PASS
- **Stage 8O-B Slack (`stage8ob.slack.test.ts`):** `7 / 7` PASS
- **Stage 8O-A Delivery Engine (`stage8oa.delivery.test.ts`):** `12 / 12` PASS
- **Stage 7C Secure HTTP Client (`safeHttpClient.test.ts`):** `16 / 16` PASS
- **Full Repository Suite (`npx tsx --test $(find src -name '*.test.ts' | sort)`):** **`435 / 435` PASS** (`51` suites, `0` failed, `0` skipped, `0` cancelled)
- **TypeScript (`npx tsc --noEmit` / `npm run lint`):** `0` errors
- **Production Build (`npm run build`):** PASS

---

## 10. Known Limitations

1. **Not CIM-Compliant Yet:** Phase E2-1A only remedies SoVaEye operational event producer data quality and completeness. No Splunk CIM mapping engine, CIM profile (`cim_5x_v1`), or Splunk ES Notable Event / RBA integration is implemented in this phase.
2. **No Live Splunk Delivery Tested:** All tests execute against local mocked/loopback transports in an isolated environment; live Splunk Enterprise / Splunk Cloud verification remains `NOT VERIFIED`.
3. **Configurable Safety Ceiling:** While the silent 50-finding cap is removed (default ceiling is now `1,000` finding events per assessment, configurable up to `10,000`), extreme assessments exceeding the configured ceiling will still cap event emission—now explicitly audited via `assessment.finding_events_truncated` and reported in `assessment.completed`.
4. **Legacy/External Finding Producers Without Static Check Codes:** Findings injected without an explicit `rule_id` and without a verified `(module_id, static_check_code)` pair intentionally omit `rule_id` rather than synthesizing unstable identifiers.
5. **Infrastructure Individual Finding Events:** Consistent with the Phase E2-1A scope boundary, no new infrastructure event types (such as per-finding infrastructure events) were introduced; `infrastructure.assessment_completed` remains the sole infrastructure operational event.
