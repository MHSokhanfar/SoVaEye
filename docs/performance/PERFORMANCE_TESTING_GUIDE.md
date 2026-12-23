# SoVaEye Enterprise — Performance Testing Guide (Stage 9I)

This guide documents how to run repeatable, safe, isolated performance and load verification benchmarks against SoVaEye Enterprise.

---

## 1. Safety Rules & Boundaries

- **Never run load or stress tests against production customer deployments or real external vendor APIs.**
- **Zero production stress endpoints exist:** `/api/admin/performance/*` exposes strictly read-only, RBAC-protected (`system.operations.view` / `settings.view`) telemetry with `Cache-Control: no-store`.
- **Isolated temporary state:** Both the automated test suite and standalone CLI benchmark runner create isolated temporary SQLite databases and backup directories under `os.tmpdir()` and delete them cleanly upon completion.
- **Synthetic targets only:** Scanner and integration benchmarks use in-process or local loopback synthetic stubs so external networks and customer infrastructure are never contacted (`0/11` real external vendor validation remains unchanged).

---

## 2. Running the Automated Performance & Optimization Test Suite

Run the Stage 9I `node:test` verification suite:

```bash
npx --yes tsx --test src/ops/stage9i.performance.test.ts
```

What this verifies:
1. Bounded circular buffer retention (5,000+ pushes never exceed capacity) and exact `p50`/`p95`/`p99` percentile math.
2. Dynamic API route normalization (`/api/assessments/:id`, UUIDs, numeric IDs) and bounded route map cardinality.
3. Honest `available: false` reporting for unexecuted workloads and memory growth slope calculation (`>= 2` samples spanning `>= 10s`).
4. SQLite Schema v16 additive composite indexes verified via `EXPLAIN QUERY PLAN` (`SEARCH ... USING INDEX`).
5. Safe O(1)-validated read-only audit integrity caching: immediate invalidation on `auditLog.record()` and 100% tamper detection on full `verifyIntegrity()` and `runSafeReconciliation()`.
6. RBAC (`401` unauthenticated, `403` viewer, `200` authorized with `Cache-Control: no-store`) and `404` for non-existent stress endpoints.
7. Backup creation and SHA-256 verification interleaved with concurrent WAL writes plus preservation of 19 scanners, 60 enterprise modules, and 11 infrastructure adapters.

---

## 3. Running the Full 12-Scenario Repeatable Benchmark Runner

Execute the standalone CLI benchmark suite:

```bash
npx --yes tsx scripts/run-stage9i-benchmarks.ts
```

### Included Controlled Load & Stress Scenarios

| # | Scenario | What It Measures |
| --- | --- | --- |
| 1 | Baseline Single-User API | p50/p95/p99 latency & RPS across 6 core endpoints |
| 2 | Gradual Concurrency Ramp-Up | `2 → 5 → 10 → 20` concurrent clients on `/api/admin/performance/overview` |
| 3 | Sustained Moderate Mixed Load | 200 mixed authenticated API requests at concurrency `10` |
| 4 | Short Bounded Burst | 60 simultaneous requests against `/api/ops/health/summary` |
| 5 | Concurrent Dashboard Polling | 12 concurrent admin clients polling health, reliability, and performance |
| 6 | Assessment Concurrency Saturation | Verifies `maxConcurrent` limit enforcement (`HTTP 429`) and clean slot release |
| 7 | Webhook Delivery Queue Growth | Enqueues 100 durable deliveries, verifies backpressure warning trigger, measures batch drain |
| 8 | SQLite Read/Write Contention | 100 concurrent audit writes interleaved with 50 HTTP audit reads under WAL |
| 9 | Backup During Normal Activity | `createDatabaseBackup` + `verifyDatabaseBackup` concurrent with 30 active API calls |
| 10 | Memory, CPU & Event-Loop Pressure | Measures RSS delta, heap used, and `perf_hooks.monitorEventLoopDelay` p50/p95/p99 |
| 11 | Graceful Degradation Under Overload | Trips integration circuit breaker (`open`) and confirms core APIs remain `200 OK` |
| 12 | Post-Load Recovery | Confirms latency returns to single-user baseline with zero stuck workers or locks |

---

## 4. Verifying Production Frontend Bundle Sizes

Rebuild the Vite production bundle and inspect emitted chunks:

```bash
npm run build
ls -lh dist/assets/
```

Confirm that the initial entry chunk (`index-*.js`) remains split from lazy-loaded workspace bundles (`AdministrationView-*.js`, `InfrastructureView-*.js`, `vendor-charts-*.js`, etc.).

---

## 5. Inspecting Live Telemetry in the Administration UI

Authorized administrators (`system.operations.view` or `settings.view`) can inspect live bounded session telemetry in:

**Administration → System Operations → Performance & Capacity**

or via authenticated API calls:
- `GET /api/admin/performance/overview`
- `GET /api/admin/performance/endpoints`
- `GET /api/admin/performance/workers`
- `GET /api/admin/performance/capacity`
