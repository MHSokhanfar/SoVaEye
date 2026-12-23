# Stage 8M — Enterprise Simulation & Evidence Validation Architecture

## 1. Purpose and Verification Boundary

Stage 8M delivers a strictly **offline**, deterministic enterprise simulation and evidence-validation subsystem for SoVaEye (`src/infrastructure/simulation/`). It enables operators and engineers to exercise the **real** 11 Base Infrastructure Adapters, **real** Enterprise Assessment Modules, **real** Web & API Security Scanners, **real** finding normalizers, **real** SQLite persistence, and **real** HTML/PDF/JSON report exporters end-to-end without customer or vendor staging infrastructure.

### Hard Provenance & Verification Boundaries

- **Real vendor verification remains `0/11`:** Simulated execution NEVER promotes an adapter to `staging_verified` or `vendor_verified`, and NEVER mutates `connection_profiles` or `credential_references` belonging to real targets.
- **Product operational classification remains `Pilot-Ready`:** Simulation improves assessment realism, fault-handling assurance, and evidence integrity verification without fabricating real vendor appliance interoperability.
- **Explicit provenance marking:** Every simulated target, evidence record, infrastructure finding, SoVaEye finding, API response, UI panel, and exported report carries:
  - `evidence_origin: "simulation"`
  - `SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE`
  - `updatesRealVendorVerification: false` / `updates_real_vendor_verification: false`
- **Strictly offline execution:** Zero external DNS lookups, zero outbound HTTP/HTTPS/SSH/WinRM/LDAPS connections, zero arbitrary command execution, and zero real credentials.

---

## 2. Subsystem Isolation & Data Flow

```text
Authenticated Operator (/api/simulation/* via requireInfrastructureOperator)
        │
        ▼
EnterpriseSimulationManager (src/infrastructure/simulation/simulationManager.ts)
        ├─► Ephemeral Isolated CredentialManager (synthetic secrets only; never persisted)
        ├─► Ephemeral Isolated InfrastructureAdapterRegistry + InfrastructureAdapterManager
        ├─► REAL 11 Base Infrastructure Adapters (transport-boundary simulator injection)
        │       ├─ local_protocol_server     (real local loopback ssh2.Server / tls.createServer tests)
        │       ├─ in_process_mock_transport (offline HTTP/REST, WinRM, SSH2, LDAPS BER simulators)
        │       └─ static_response_fixture   (offline evidence bundles & config snapshots)
        ├─► REAL AssessmentModuleRunner      (offline enterprise module evaluation)
        ├─► REAL executeAssessmentPlan       (offline Web & API scanner evaluation)
        ├─► Evidence Deduplication & 12-Check Integrity Validator (evidenceValidator.ts)
        ├─► SQLite Persistence (simulation_runs table, Schema Migration v2)
        └─► AuditLogService (simulation.started / completed / failed / cancel / reset / report_exported)
```

### Key Architectural Guarantees

1. **No parallel assessment engine:** Every simulated target runs through the exact production adapter validation, scope check, read-only authorization check, evidence creation (`createInfrastructureEvidence`), secret redaction (`redactSecretsInObject` / `redactSecretString`), and finding normalization (`normalizeInfrastructureFinding` / `toSoVaEyeFinding`).
2. **Protocol simulator fidelity classification:** Every execution record declares its `simulationMode`:
   - `local_protocol_server`: Real local TCP loopback servers (`127.0.0.1` `ssh2.Server` and `tls.createServer`) verifying real wire framing, SHA-256 SSH host-key pinning, and strict TLS verification.
   - `in_process_mock_transport`: In-process protocol simulators injected at adapter factory boundaries (`dnsResolver`, `transport`, `connector`/`sshConnector`, `ldapsSocketFactory`) producing authentic WinRM SOAP XML, VMware vSphere REST, Kubernetes API JSON, AWS SigV4 XML/JSON, NetApp ONTAP REST, Microsoft Entra Graph JSON, RFC 4511 LDAPS BER frames, Elastic Security REST, and Cisco IOS-XE / Linux SSH outputs.
   - `static_response_fixture`: Deterministic offline evidence bundle fixtures ingested via `offline_evidence_bundle` and `AssessmentModuleRunner`.
3. **Security controls preserved:** TLS certificate verification (`verifyCertificates: true`, `allowSelfSigned: false`), SSH host-key pinning (`strictHostKeyChecking: true`), read-only authorization enforcement, IP validation, and operator session authentication (`requireInfrastructureOperator`) are never weakened for simulation.
4. **Hardening discovery fixed during Stage 8M:** Evidence Integrity Check #11 caught that when a multi-line PEM private key was registered as a credential and a target echoed only an inner secret line in command stdout, exact full-string matching missed the single-line fragment. `redactSecretString()` in `src/infrastructure/credentialManager.ts` was hardened to scrub non-header inner lines (`>= 12` chars) of multi-line PEM secrets across all adapters.

---

## 3. Authenticated Simulation API Surface

All endpoints require an authenticated operator Bearer session (`requireInfrastructureOperator` — unauthenticated requests receive `401 Unauthorized`):

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/simulation/environments` | List all 5 deterministic enterprise environment profiles |
| `GET` | `/api/simulation/environments/:id` | Retrieve single environment profile and synthetic target inventory |
| `GET` | `/api/simulation/scenarios` | List baseline + all 24 deterministic fault scenarios |
| `GET` | `/api/simulation/scenarios/:id` | Retrieve single scenario definition |
| `POST` | `/api/simulation/runs` | Execute an offline simulation (`environmentId`, `scenarioId`, optional `seed`, optional `Idempotency-Key`) |
| `GET` | `/api/simulation/runs` | List persisted simulation run summaries |
| `GET` | `/api/simulation/runs/:runId` | Retrieve full simulation run detail (adapter executions, findings, integrity report) |
| `GET` | `/api/simulation/runs/:runId/evidence` | Retrieve evidence records and 12-check integrity validation report |
| `POST` | `/api/simulation/runs/:runId/cancel` | Cancel an active simulation run |
| `GET` | `/api/simulation/runs/:runId/report` | Retrieve normalized `ScanReport` with simulation provenance metadata |
| `POST` | `/api/simulation/runs/:runId/export` | Export simulated report in `html`, `pdf`, or `json` format with explicit simulation banners |
| `POST` | `/api/simulation/reset` | Cancel active simulations and purge `simulation_runs` without touching real profiles |

---

## 4. Persistence, Recovery & Resource Bounds

- **Schema Migration v2 (`v2_simulation_runs_schema`):** Adds isolated `simulation_runs` table and indexes (`idx_simulation_runs_started`, `idx_simulation_runs_idempotency`, `idx_simulation_runs_status`) in SQLite (`src/ops/database.ts`).
- **Crash/Restart Orphan Recovery:** `db.recoverOrphanedSimulations()` transitions any `queued` or `running` simulation runs left by an abrupt restart to `failed` with `error_code = 'INTERRUPTED_BY_RESTART'`.
- **Bounded Resources:** Default cap of `3` concurrent simulation runs (`429` on excess), `50` persisted runs retention ceiling, and `500` evidence records per run.
- **Minimal UI Integration:** Adds a single `Simulation` sub-tab inside `InfrastructureView.tsx` (`src/components/infrastructure/SimulationTab.tsx`) preserving the existing SoVaEye layout, navigation, and styling.
