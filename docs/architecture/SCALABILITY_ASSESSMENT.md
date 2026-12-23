# SoVaEye Enterprise — Scalability Assessment & Future Architecture Proposal (Stage 9I)

> **Scope Disclosure:** This document is an **architectural assessment and future roadmap proposal only**. Stage 9I does **not** migrate SQLite to PostgreSQL, implement clustering, or deploy distributed workers. SoVaEye remains a **Single-Node Node.js + Embedded SQLite WAL** platform classified as **Enterprise Pilot-Ready**.

---

## 1. Current Single-Node Architectural Limits

SoVaEye's current single-process architecture is deliberately simple, reliable, and zero-external-database-dependency for enterprise pilot deployments. Measured Stage 9I evidence confirms it handles up to `~220–290 req/s` mixed API load and `~2,486` audit writes/sec on a 4 vCPU node. However, five hard structural limits constrain horizontal scaling:

1. **Single-Process Node.js Event Loop:** HTTP API serving, compliance evaluation, scanner orchestration, backup verification, and background workers share one JS thread. Synchronous CPU-bound tasks (e.g., full `O(N)` SHA-256 verification of `> 500,000` audit rows or large PDF/HTML report exports) directly increase API tail latency (`p95`/`p99`).
2. **SQLite Single-Writer Lock Contention:** SQLite WAL allows concurrent readers alongside one writer, but all mutating transactions (`audit_events` hash-chaining, webhook state transitions, assessment persistence, compliance snapshots) serialize on a single writer lock on one local POSIX volume.
3. **No Shared-Nothing Multi-Node Active/Active Operation:** Embedded SQLite cannot be safely shared across multiple compute nodes over NFS/SMB without severe corruption risk. High availability today is limited to cold/warm single-node recovery via Stage 9A/9B backups and off-site S3 replication.
4. **Co-Located Background Workers & Scanners:** Heavy Web/API scans, compliance schedules, and webhook delivery retries compete for the same process memory and CPU budget as interactive operators.
5. **Local Database Storage for Large Evidence & Audit Archives:** Storing unbounded historical evidence blobs and multi-million-row audit histories inside a single SQLite file increases backup duration, WAL checkpoint time, and `PRAGMA quick_check` / full hash-chain verification cost linearly with file size.

---

## 2. Scaling Triggers (When to Evolve Beyond Single-Node)

Consider transitioning from the single-node pilot topology to the multi-node enterprise architecture when any of the following sustained triggers are approached:

- Sustained concurrent operators `> 50` or sustained API traffic `> 150 req/s` with strict `< 200 ms` p95 SLA.
- Concurrent active assessments required `> 6` simultaneously.
- Local SQLite database size `> 5–10 GiB` or audit table `> 2,500,000` rows.
- Mandatory Active/Active High Availability (zero-downtime rolling upgrades or RPO `< 5 minutes` / RTO `< 2 minutes`).
- Strict workload isolation between untrusted target scanning and the control-plane API / IAM database.

---

## 3. Proposed Future Distributed Enterprise Architecture (Assessment Only)

### 3.1 Relational Database Tier (PostgreSQL Migration Path)
- **Target:** Managed PostgreSQL 16+ with row-level MVCC locking, native connection pooling (`PgBouncer`), streaming read replicas, and automated Point-in-Time Recovery (PITR).
- **Compatibility Design:** Introduce a repository/storage abstraction behind existing services (`AuditLogService`, `IamRepository`, `DeliveryRepository`, `ComplianceRepository`) while preserving the existing SQLite adapter for single-node/air-gapped deployments.
- **Audit Chain Scaling:** Partition `audit_events` by month with per-partition cryptographic anchors and continuous forwarding to external WORM/SIEM storage so full-chain verification stays bounded.

### 3.2 Dedicated Worker & Scanner Isolation
- **Control Plane:** Stateless horizontally scalable Node.js API replicas behind a TLS-terminating load balancer (sticky sessions eliminated via PostgreSQL/Redis-backed session validation).
- **Worker Plane:** Separate background worker processes/containers for:
  - Web/API Security Scanner pool (network-segmented egress with SSRF/IP-pinning controls preserved)
  - Enterprise Infrastructure Assessment worker pool
  - Outbound Webhook / Slack / Splunk Delivery worker pool (using `SELECT ... FOR UPDATE SKIP LOCKED` durable job claiming)
  - Scheduled Compliance & Remediation SLA worker (leader-elected via PostgreSQL advisory locks)

### 3.3 Object Storage for Evidence, Reports & Artifacts
- Move large immutable evidence bundles, HTML/PDF assessment reports, and offline infrastructure snapshots out of the relational database into S3-compatible Object Storage (encrypted with customer-managed KMS keys and SHA-256 content addressing), retaining only compact metadata and digests in PostgreSQL.

### 3.4 Multi-Node High Availability & Zero-Downtime Operations
- **Control Plane HA:** `>= 2` stateless API pods across availability zones with `/api/health` (liveness) and `/api/ready` (readiness) probes.
- **Secret Management:** Integrate KMS / HashiCorp Vault / cloud secret stores while preserving Stage 8O/9G SecretVault envelope encryption semantics.
- **Observability:** Export Stage 9C/9I Prometheus metrics and OpenTelemetry traces to centralized monitoring stacks.

---

## 4. Phased Implementation Roadmap (Future Stages — Not Implemented in Stage 9I)

| Phase | Milestone | Risk Profile |
| --- | --- | --- |
| Phase A | Extract async `StorageAdapter` interface & isolate CPU-heavy audit verification / PDF export into Node `worker_threads` | Low (single-node compatible) |
| Phase B | Offload large assessment reports & offline bundles to S3-compatible object storage | Low–Medium |
| Phase C | Introduce PostgreSQL backend option alongside SQLite + `SKIP LOCKED` job queues | Medium–High |
| Phase D | Split Scanner/Delivery workers into independent horizontally scaled services + Active/Active HA control plane | High (requires distributed integration & failover certification) |
