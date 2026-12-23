# SoVaEye v1.0.1 — Controlled Enterprise Pilot Validation & Operational Acceptance

**Product:** SoVaEye Enterprise (`1.0.1`, local unsigned Release Candidate `v1.0.1-rc2`)  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Final Verdict:** **`Enterprise Pilot Validation Passed with Documented Limitations`**

---

## Purpose

This directory contains the complete, evidence-driven Stage 10D validation package for deploying SoVaEye v1.0.1 into a controlled enterprise pilot environment. Every claim is grounded in directly observed commands, automated test execution, live Nginx TLS reverse-proxy execution, single-node capacity benchmarking, and source code inspection.

Where an infrastructure target or commercial appliance was unavailable in this test environment, it is explicitly marked **`NOT EXECUTED`** — never upgraded to `PASS` and never substituted with simulated results.

---

## Document Index (12 Deliverables)

| # | Document | Scope |
|---|---|---|
| 1 | [`README.md`](./README.md) | Package index, baseline artifact hashes, scope, and verdict summary |
| 2 | [`validation-matrix.md`](./validation-matrix.md) | End-to-end requirement-to-evidence traceability matrix (`PASS` / `NOT EXECUTED`) |
| 3 | [`linux-platform-validation.md`](./linux-platform-validation.md) | Debian 12 live validation; explicit `NOT EXECUTED` status and onboarding playbooks for Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, and AlmaLinux 9 |
| 4 | [`systemd-validation.md`](./systemd-validation.md) | Explicit `NOT EXECUTED` status for native `systemd` / `journald` / reboot; hardened least-privilege unit specification and pilot verification checklist |
| 5 | [`reverse-proxy-validation.md`](./reverse-proxy-validation.md) | Live Nginx TLS 1.2/1.3 reverse-proxy validation; explicit `NOT EXECUTED` status and reference configuration for Apache `httpd` |
| 6 | [`external-storage-validation.md`](./external-storage-validation.md) | Strict separation between Local S3 Protocol Simulation (`16/16 PASS`), Local S3 Service (`NOT EXECUTED`), and Live External S3/MinIO/Ceph/R2 (`NOT EXECUTED`) |
| 7 | [`vendor-integration-validation.md`](./vendor-integration-validation.md) | Honest `0/11` live commercial vendor appliance accounting, 5-tier validation taxonomy, and prioritized read-only pilot onboarding plan |
| 8 | [`operational-acceptance.md`](./operational-acceptance.md) | All 14 operational fault scenarios mapped to detection, health-state transitions, alerts, audit evidence, recovery, and operator guidance |
| 9 | [`performance-baseline.md`](./performance-baseline.md) | Measured single-node Debian 12 capacity baseline (9 metric domains) with explicit single-node non-extrapolation warning |
| 10 | [`security-regression.md`](./security-regression.md) | Full 13-control security regression gate, `bun audit` (`0` vulnerabilities / 334 packages), RBAC & SecretVault verification |
| 11 | [`residual-risks.md`](./residual-risks.md) | Enterprise pilot residual risk register with severities, compensating controls, and closure criteria |
| 12 | [`pilot-acceptance-report.md`](./pilot-acceptance-report.md) | Executive acceptance report issuing the formal pilot verdict and production-readiness boundary |

---

## Preserved Historical Release Artifacts & Candidate Lineage

Historical release artifacts are strictly preserved without modification or overwrite:

| Release | Status | Artifact | Size | SHA-256 |
|---|---|---|---|---|
| `v1.0.0` (Stage 9M) | Preserved Baseline (`OK`) | `release/sovaeye-1.0.0.tar.gz` | 4,685,350 B | `d0b2d6ee621d6a2a635ada90e22ab16b5f15facd6732d7dccb9c6f2fae8fe68c` |
| `v1.0.0` (Stage 9M) | Preserved SBOM (`OK`) | `release/sovaeye-1.0.0.cdx.json` | 304,781 B | `b706661a6d4420c5357cf8f93ed3fe8b0637db4c97e44bec76395e450328c2de` |
| `v1.0.1-rc1` (Stage 10C) | Preserved RC1 (`OK`) | `release/v1.0.1-rc1/sovaeye-1.0.1.tar.gz` | 4,739,697 B | `a48e63bf7279f52a9f6d6472327eb7a9edacbcea0c90c9a6bb9d3bb6b5ef3b14` |
| `v1.0.1-rc1` (Stage 10C) | Preserved RC1 SBOM (`OK`) | `release/v1.0.1-rc1/sovaeye-1.0.1.cdx.json` | 304,781 B | `4538d1466c0235e3fe2147216406d075f27e0b35e3d60c1a4d1ec564b0097cbf` |
| `v1.0.1-rc2` (Stage 10D) | Local, Unsigned, Unpublished RC2 | `release/v1.0.1-rc2/sovaeye-1.0.1.tar.gz` | See `release/v1.0.1-rc2/SHA256SUMS.txt` | Authoritative checksums published in `release/v1.0.1-rc2/SHA256SUMS.txt` |

---

## Operator Visibility

Authorized administrators (`system.operations.view`, `health.view`, or `settings.view`) can inspect live sanitized pilot acceptance telemetry in the product UI under **Administration → Pilot Acceptance** or via `GET /api/admin/pilot-readiness` (`Cache-Control: no-store`). No secrets, credentials, session tokens, or host filesystem paths are exposed.
