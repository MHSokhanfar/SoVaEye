# SoVaEye Enterprise — Capacity Planning Guide (Stage 9I)

> **Deployment Architecture:** Single-Node Node.js Process + Embedded SQLite WAL on Local POSIX SSD/NVMe
> **Classification:** Enterprise Pilot-Ready
> **Evidence Transparency:** Capacity figures below explicitly separate **Measured Single-Node Benchmarks** (recorded on 4 vCPU / 4 GiB RAM Linux) from **Conservative Sizing Recommendations** (engineering estimates with safety headroom).

---

## 1. Traceable Measured Capacity Envelope (4 vCPU / 4 GiB RAM Reference Host)

| Metric | Measured Result | Conditions & Bound |
| --- | --- | --- |
| Sustained Mixed API Throughput | `288.39 req/s` (`p50 32.59 ms`, `p95 50.60 ms`, `0%` errors) | 200 mixed requests at concurrency `10` |
| Concurrency Ramp Saturation Curve (`GET /api/admin/performance/overview`) | `c=2`: `p95 15.58 ms` (`231 req/s`) → `c=10`: `p95 71.22 ms` (`221 req/s`) → `c=20`: `p95 260.14 ms` (`219 req/s`) | Throughput plateaus around `~220 req/s` on single Node.js event loop; queuing drives p95 up above `c=10` |
| Bounded Burst Tolerance | `60` simultaneous requests: `p95 186.09 ms`, `0` errors (`294.93 req/s`) | No crashes, no timeouts |
| Concurrent Admin Dashboards | `12` concurrent polling clients: `p95 78.96 ms`, `0%` errors | 36 requests across health, reliability, performance |
| SQLite Write Throughput (Hash-Chained Audit) | `2,486.51 writes/sec` sequential; `0.36 ms` avg / `0.49 ms` p95 under concurrent reads | WAL mode, `PRAGMA synchronous = FULL`, `0` busy retries exhausted |
| Backup Under Active API Traffic (`1.05 MiB` DB) | `44.89 ms` backup + `7.41 ms` verify; API `p95 35.14 ms` (`0%` errors) | Scales linearly with SQLite file size (~`40–60 ms` per MiB on local SSD) |
| Event-Loop Lag Under Load | `p50 24.10 ms`, `p95 52.53 ms`, `p99 89.78 ms` (`healthy`) | `monitorEventLoopDelay` (20 ms resolution) |
| Process Memory Footprint | Baseline `~271 MiB` RSS → Post-load `~302 MiB` RSS (`+31.08 MiB`, Heap `74.33 MiB`) | Bounded telemetry ring buffers prevent unbounded growth |

---

## 2. Recommended Deployment Sizing Tiers (Engineering Estimates Derived from Measured Envelope)

> Note: The table below applies a **3×–5× operational safety margin** to measured single-node benchmarks to account for real network scanner latency, larger SQLite databases (100 MiB–2 GiB), scheduled compliance evaluations, and backup windows.

| Dimension | Small Pilot (Tier 1) | Mid-Size Enterprise Pilot (Tier 2) | Single-Node Upper Envelope (Tier 3) |
| --- | --- | --- | --- |
| **Host Compute** | `2 vCPU`, `4 GiB RAM` | `4 vCPU`, `8 GiB RAM` | `8 vCPU`, `16 GiB RAM` |
| **Storage (Local POSIX SSD/NVMe)** | `40 GiB` (DB + 30d backups) | `100 GiB` (DB + 90d backups + evidence) | `250 GiB` NVMe (strictly local POSIX; never NFS/SMB) |
| **Concurrent Interactive Operators** | `1–10` | `10–30` | `30–50` (beyond this, see Scalability Assessment) |
| **Concurrent Web/API Assessments (`SOVAEYE_MAX_CONCURRENT_ASSESSMENTS`)** | `2` | `3–4` | `4–6` (bounded by target I/O & heap headroom) |
| **Webhook Delivery Queue Rate** | Up to `100 events/min` | Up to `500 events/min` | Up to `1,000 events/min` sustained |
| **Audit Event Volume (Local SQLite)** | `< 250,000` rows | `250,000–1,000,000` rows | `1,000,000–2,500,000` rows (forward to SIEM for long-term WORM) |
| **Backup Window & DB Size Impact** | `< 250 MiB` DB (~`1–5s` backup) | `250 MiB–1 GiB` DB (~`5–25s` backup) | `1–3 GiB` DB (~`25–90s` backup; schedule off-peak) |

---

## 3. Built-In Capacity Warning Thresholds

`PerformanceService` monitors live runtime thresholds and surfaces operator warnings inside **Administration → System Operations → Performance & Capacity**:

| Signal | Warning Threshold | Critical Threshold | Operator Action |
| --- | --- | --- | --- |
| API p95 Latency | `>= 500 ms` | `>= 1,500 ms` | Inspect top slow routes, check concurrent scans & disk I/O |
| API Error Rate (`>= 20` reqs) | `>= 5%` | `>= 5%` with `5xx > 0` | Check recent failures, auth/rate-limit spikes, or DB errors |
| Event-Loop Lag (p95) | `>= 100 ms` | `>= 250 ms` | Stagger scheduled compliance/backup jobs; reduce sync CPU bursts |
| Process Memory (RSS) | `>= 768 MiB` | `>= 1,536 MiB` | Lower assessment concurrency; verify host RAM & growth trend |
| SQLite Lock Retries Exhausted | — | `> 0` | Eliminate external file locks; reduce concurrent write bursts |
| SQLite Slow Operations | `> 0` ops `>= 500 ms` | — | Verify local SSD I/O and WAL checkpoint frequency |
| Webhook Queue Depth | `>= 100` queued | `>= 500` queued | Verify Slack/Splunk reachability and circuit breaker status |

---

## 4. Storage Growth & Retention Planning

- **Audit Events:** ~`0.9–1.4 KB` per hash-chained row (including JSON metadata & indexes). At `10,000` events/day, expect `~3.5–5.0 GiB/year` before SIEM offload.
- **Assessments & Findings:** Controlled by `SOVAEYE_RETENTION_DAYS` (default `30` days) with automatic expired-assessment purging on boot and bounded finding-event chunking.
- **Backups:** Local backup directory should be provisioned for at least `(maxBackupCount + 2) × peakDatabaseSize` to guarantee atomic staging space plus pre-restore safety snapshots.
- **Off-Site DR:** Configure Stage 9B S3-compatible off-site replication with verified retention policies so local disk capacity does not constrain DR history.
