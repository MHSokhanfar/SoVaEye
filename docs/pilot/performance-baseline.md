# SoVaEye v1.0.1 — Single-Node Performance & Capacity Baseline

> **Single-Node Non-Extrapolation Warning:** All measurements below were collected on a **single Debian 12 node with embedded SQLite WAL**. SoVaEye v1.0.1 does **not** support active-active clustering, distributed locking, or horizontal multi-node scaling. Do **not** extrapolate these figures to multi-node production clusters or high-volume concurrent enterprise deployments without a dedicated architectural scaling phase.

---

## 1. Benchmark Environment & Methodology

| Parameter | Observed Value |
|---|---|
| **Host OS** | `Debian GNU/Linux 12 (bookworm)` (`Linux localhost 4.19.0-gvisor x86_64`) |
| **CPU Allocation** | 4 vCPUs |
| **Memory / Swap** | 4,096 MiB RAM / 0 MiB Swap |
| **Root Storage** | 504 GiB virtual disk |
| **Runtime** | Node.js `v22.24.0` (native `node:sqlite`, WAL mode enabled) |
| **Methodology** | Reproducible direct execution against `createOperationalRuntime` and live HTTP server (`127.0.0.1`) using real `scrypt-v1` password hashing, SHA-256 hash-chained audit logs, `DeliveryQueueRepository`, `SelfHealthService`, and coordinated SQLite WAL backup/restore in an isolated temporary directory. |

---

## 2. Measured Single-Node Performance Results (All 9 Metric Domains)

| # | Metric Domain | Workload / Sample Size | Measured Result |
|---|---|---|---|
| 1 | **Runtime & Cold Server Startup** | `createOperationalRuntime` init / Clean-room `tsx server.ts` cold start | Runtime init: **`56.95 ms`** · Full HTTP cold start: **`6,266 ms`** |
| 2 | **Authentication (`scrypt-v1`)** | 20 sequential Super Admin logins | `p50 = 146.58 ms` · `p95 = 170.27 ms` · `max = 170.27 ms` *(intentionally CPU-hardened against brute-force)* |
| 3 | **Session Token Verification** | 200 session lookups across 20 active sessions | `p50 = 0.51 ms` · `p95 = 0.92 ms` · `p99 = 1.33 ms` |
| 4 | **Live HTTP API Latency & Burst** | 100 requests to `/api/health` + 20 concurrent `/api/ready` burst | `/api/health`: `p50 = 1.58 ms`, `p95 = 3.62 ms`, `p99 = 36.48 ms` · 20-concurrent `/api/ready`: **`24.11 ms`** total (`20/20 HTTP 200`) |
| 5 | **Hash-Chained Audit Write & Verify** | 250 sequential hash-chained audit inserts + full 272-record chain verification | Writes: **`117.97 ms`** (`2,119.2 records/sec`) · Full chain verify: **`8.16 ms`** (`valid: true`) |
| 6 | **Self-Health & Unified Health Snapshots** | Manual `SelfHealthService.executeHealthCheckRun` + Unified Health read | Self-Health diagnostic run: **`85.49 ms`** · Unified Health snapshot: **`2.15 ms`** |
| 7 | **Webhook Delivery Queue Throughput** | Enqueue + worker claim of 50 deliveries (`DeliveryQueueRepository`) | **`21.81 ms`** (`2,292.4 deliveries/sec`, `50/50` claimed cleanly) |
| 8 | **Online Backup & Coordinated Restore** | Online WAL backup (`1.12 MB`) + Preflight + Atomic `CONFIRM_RESTORE` | Online backup: **`31.55 ms`** (`58 ms` over live Nginx HTTPS) · Preflight: **`11.29 ms`** (`ready: true`) · Atomic restore: **`80.06 ms`** (POSIX `0600`, post-restore chain `valid: true`) |
| 9 | **Storage Growth & Process Resource Footprint** | Delta across benchmark workload (20 users/sessions, 272 audit rows, 50 queued deliveries, diagnostic run) | SQLite DB growth: `4,096 B` → `1,122,304 B` (**`+1.07 MiB`**) · Process RSS: `216.8 MiB` → `251.8 MiB` · Heap Used: `60.7 MiB` · CPU: `3,740 ms` user / `70 ms` sys *(dominated by 20× `scrypt`)* |

---

## 3. Recommended Controlled Enterprise Pilot Capacity Envelope

Based on the measured single-node profile (and accounting for `scrypt` login CPU cost and SQLite single-writer WAL serialization):

- **Recommended Pilot VM Sizing:** 4 vCPU, 4–8 GiB RAM, fast SSD/NVMe volume (`>= 50 GiB` free for DB + local rolling backups).
- **Concurrent Authenticated Operators:** Up to **15–25 concurrent interactive users** (session verification is sub-millisecond; burst logins should be staggered or rate-limited because each `scrypt` login consumes ~150 ms of CPU).
- **Audit & Event Ingestion:** Sustained pilot operational audit rates (`< 200 events/sec` average, burst capacity `> 2,000 events/sec` on local SSD).
- **Hard Architectural Boundaries:**
  - Single process / single SQLite writer only (no multi-instance load balancing behind Nginx/Apache).
  - Do not place SQLite data directories on NFS/SMB network shares (WAL locking requires local POSIX filesystem semantics).
