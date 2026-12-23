# SoVaEye Enterprise — Performance Baseline (Stage 9I)

> **Classification:** Enterprise Pilot-Ready (Single-Node Node.js + Embedded SQLite WAL)
> **Real External Vendor Validation:** `0/11` infrastructure adapters externally validated against live vendor systems (all scanner/module/adapter benchmarks below use synthetic/in-process targets).

---

## 1. Benchmark Environment & Hardware Context

All baseline and post-optimization measurements in Stage 9I were recorded in the same controlled runtime environment:

| Dimension | Measured Value |
| --- | --- |
| Runtime | Node.js `v22.24.0` (`node:sqlite` WAL + Express 4 + React 19 / Vite 8) |
| OS / Architecture | Linux `x64` |
| CPU | `4` vCPUs |
| Host Memory | `4096 MiB` total RAM (`~2691–3077 MiB` free during runs) |
| Storage | Local POSIX filesystem (SQLite WAL mode, `PRAGMA synchronous = FULL`, `busy_timeout = 5000 ms`) |
| Schema Version | v15 (Pre-Stage 9I baseline) → v16 (Post-Stage 9I additive composite indexes) |

---

## 2. Workload Classification & Architecture Profile

| Workload | Primary Bottleneck Type | Execution Boundary |
| --- | --- | --- |
| Express API Reads (`/api/health`, `/api/ready`, `/api/audit/events`, `/api/admin/*`) | I/O & Event-Loop / SQLite Read | Main Node.js event loop, concurrent WAL readers |
| Immutable Audit Writes (`auditLog.record`) | Database Write Serialization + SHA-256 CPU | SQLite `BEGIN IMMEDIATE` single-writer lock + cryptographic chain link |
| Audit Chain Verification (`auditLog.verifyIntegrity`) | CPU (SHA-256) + Synchronous SQLite Scan | `O(N)` over all `audit_events` rows (`40.05–43.19 ms` at 2,000 rows) |
| 19 Web & API Security Scanners | Network I/O + HTML/Spec Parsing CPU | Bounded concurrency (`SOVAEYE_MAX_CONCURRENT_ASSESSMENTS`, default `2–3`) |
| 60 Enterprise Assessment Modules / 11 Adapters | External Network I/O (or Offline Bundle Parsing) | Read-only bounded execution with per-module timeouts |
| SQLite Backup & SHA-256 Verification | Disk I/O + Crypto CPU | Atomic staged backup + SHA-256 manifest + `PRAGMA integrity_check` |
| Webhook Delivery Queue (8 Managed Workers) | Outbound HTTP I/O + SQLite Status Updates | Durable queue with lease expiration & exponential backoff |
| React SPA Initial Bundle & Admin Operations UI | Client JS Parse/Transfer + API Fan-out | Vite production bundle + React rendering |

---

## 3. Pre-Optimization vs. Post-Optimization Baseline Summary

### 3.1 Measured SQLite Query & Service Latency (2,000 Audit Rows, 1,500 Webhook Deliveries)

| Query / Service Path | Pre-Stage 9I (v15) | Post-Stage 9I (v16) | Measured Change |
| --- | --- | --- | --- |
| `audit_by_actor_ts` (`WHERE actor_id=? ORDER BY timestamp_utc DESC LIMIT 50`) | `0.274 ms` (`SCAN idx_audit_events_timestamp`) | `0.13 ms` avg / `0.09 ms` p50 (`SEARCH idx_audit_events_actor_ts`) | **-52.6%** (eliminated full index scan) |
| `audit_by_outcome_ts` (`WHERE outcome=? ORDER BY timestamp_utc DESC LIMIT 50`) | `0.321 ms` (`SCAN idx_audit_events_timestamp`) | `0.09 ms` avg / `0.08 ms` p50 (`SEARCH idx_audit_events_outcome_ts`) | **-72.0%** (eliminated full index scan) |
| `dlv_delivered_last24h` (`COUNT(*) WHERE status='delivered' AND completed_at>=?`) | `0.279 ms` (`SEARCH status=?` non-covering) | `0.07 ms` avg (`COVERING INDEX idx_webhook_deliveries_status_completed`) | **-74.9%** |
| `dlv_stale_processing_lease` (`WHERE status='processing' AND claimed_at<=?`) | `0.181 ms` | `0.06 ms` avg | **-66.9%** |
| `auditLog.verifyIntegrity()` (2,000 rows, full cryptographic scan) | `40.05 ms` avg | `43.19 ms` avg (full scan preserved) / **`0.26 ms`** avg (O(1) read-only cache hit) | **-99.4%** on unchanged read-only polls |
| `reliabilityService.getOverview()` (2,000 audit rows) | `69.39 ms` avg | **`12.92 ms`** avg (`12.25 ms` p50, `15.21 ms` p95) | **-81.4%** (5.37× faster) |
| `getUnifiedHealth()` | `3.38 ms` avg | **`2.29 ms`** avg (`2.00 ms` p50, `3.06 ms` p95) | **-32.2%** |

### 3.2 Measured API Endpoint Baseline (Post-Stage 9I, Single-User Local HTTP)

| Endpoint | Throughput (req/s) | p50 | p95 | p99 | Error Rate |
| --- | --- | --- | --- | --- | --- |
| `GET /api/health` | `380.23` | `1.64 ms` | `4.42 ms` | `19.66 ms` | `0.0%` |
| `GET /api/ready` | `536.38` | `1.33 ms` | `2.60 ms` | `11.74 ms` | `0.0%` |
| `GET /api/ops/health/summary` | `258.23` | `3.70 ms` | `5.04 ms` | `5.63 ms` | `0.0%` |
| `GET /api/audit/events?limit=50` | `347.46` | `2.61 ms` | `4.07 ms` | `4.28 ms` | `0.0%` |
| `GET /api/admin/reliability/overview` | `145.23` | `6.28 ms` | `9.54 ms` | `13.11 ms` | `0.0%` |
| `GET /api/admin/performance/overview` | `168.28` | `3.73 ms` | `17.39 ms` | `22.25 ms` | `0.0%` |

### 3.3 Measured Frontend Production Bundle Baseline

| Artifact Metric | Pre-Stage 9I | Post-Stage 9I | Measured Change |
| --- | --- | --- | --- |
| Monolithic / Initial Entry JS | `3.8 MB` (`3,900 KB` single chunk) | `261 KB` (`index`) + `529 KB` (`vendor-react`) + `51 KB` (`vendor-icons`) + `1.5 KB` (`runtime`) = **`842.5 KB`** | **-78.4% initial JS payload** |
| Deferred Lazy Chunks (loaded on route navigation) | `0 KB` (all eager) | `vendor-charts` (`1.2 MB`), `AdministrationView` (`721 KB`), `InfrastructureView` (`645 KB`), `IntegrationsView` (`206 KB`), `SecurityAssessmentsView` (`125 KB`), `SettingsView` (`58 KB`), `PluginsView` (`56 KB`), `ReportsView` (`29 KB`), `FindingsView` (`25 KB`), `AuditTrailView` (`15 KB`) | Deferred until workspace visited |
| System Operations Initial Mount Requests | `8` eager API calls | `4` core API calls (secondary sub-tabs lazy-fetched) | **-50% mount fan-out** |

### 3.4 Synthetic Scanner, Catalog & Backup Baselines

| Workload (Synthetic / Isolated Workspace) | Measured Value | Notes |
| --- | --- | --- |
| Full synthetic Web/API scan (`standard` profile, 19 implemented scanners, 16 active on synthetic HTTP response) | `46.74 ms` (`19` findings, `+0.49 MiB` RSS delta) | Synthetic local transport; live network targets depend on target RTT |
| HTML Executive Report Generation (`renderReportHtml`) | `4.32 ms` (`31,395 bytes`) | Deterministic in-process rendering |
| Audit Event Ingestion (`auditLog.record`, 2,000 sequential hash-chained rows) | `804.34 ms` (`2,486.51 writes/sec`) | Includes SHA-256 chain computation + WAL `synchronous=FULL` |
| SQLite Backup Creation (`1.05 MB` DB under concurrent HTTP traffic) | `44.89 ms` create / `7.41 ms` verify (`valid: true`) | Zero API errors during backup |
| Managed Background Workers | `8` workers verified | Bounded concurrency & clean shutdown |
| Catalog Preservation | `19/19` Web/API scanners, `60/60` Enterprise Modules, `11/11` Adapters, `76` IAM permissions | `0/11` real external vendor validation |
