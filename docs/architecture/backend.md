# Backend Architecture

The backend is a Node.js `>= 22.0.0` Express application initialized via `server.ts` and backed by the modular runtime assembled in `src/ops/index.ts` (`createOperationalRuntime`).

---

## Runtime Initialization (`createOperationalRuntime`)

When `server.ts` starts:
1. **Configuration Validation (`src/ops/runtimeConfig.ts`):** Validates environment variables and fails closed in `NODE_ENV=production` if `SOVAEYE_PROVIDER_SECRET_KEY` is missing/weak or if an unbootstrapped database lacks `SOVAEYE_BOOTSTRAP_TOKEN`.
2. **Database & Migrations (`src/ops/database.ts`):** Opens embedded SQLite WAL (`0600` POSIX permissions), runs integrity checks, and applies additive migrations sequentially up to Schema v18.
3. **Crash Recovery:** Marks orphaned `running`/`queued` assessments, simulation runs, webhook deliveries, and health-check runs left behind by abrupt crashes (`SIGKILL`).
4. **Service Graph Assembly:** Instantiates `AuditLogService`, `FindingsTriageService`, `IamService`, `ProviderSecretVault`, `AiProviderService`, `AssessmentLifecycleManager`, `BackupRestoreCoordinator`, `BackupReplicationManager`, `ComplianceEvaluationService`, `ReliabilityService`, `PerformanceService`, `SelfHealthService`, `SecurityPostureService`, and integration services.
5. **Graceful Shutdown (`SIGTERM`/`SIGINT`):** Rejects new API requests with HTTP `503` (keeping `/api/health` and `/api/ready` responsive for probes), drains schedulers/workers, checkpoints SQLite WAL, and exits cleanly.

---

## HTTP Middleware & Route Architecture

- **Request Pipeline:** `x-powered-by` disabled → fail-closed `trust proxy` parsing (`parseTrustProxySetting`) → 2 MiB JSON body limit → latency collector → sanitized `X-Correlation-Id` → hardened HTTP security headers (`applySecurityResponseHeaders`) → shutdown & restore-freeze gate.
- **Mounted Modular Routers:**
  - `/api/auth/*` (`src/iam/iamRouter.ts`)
  - `/api/admin/iam/*` (`src/iam/iamRouter.ts`)
  - `/api/compliance/*` (`src/compliance/complianceRouter.ts`)
  - `/api/admin/installation/*` (`src/ops/installation/`)
  - `/api/admin/reliability/*` (`src/ops/reliability/`)
  - `/api/admin/performance/*` (`src/ops/performance/`)
  - `/api/admin/health/*` (`src/ops/health/`)
  - `/api/integrations/splunk/*` & `/api/integrations/splunk-es/*` (`src/integrations/splunk/`)
- **Core Inline Routes in `server.ts`:** Assessments lifecycle, Web/API scanner execution, infrastructure adapter operations, `/api/reports/export` (6 formats), `/api/findings/triage`, `/api/findings/export`, `/api/admin/pilot-readiness`, audit export, and backup/restore triggers. *(Modular extraction of remaining inline route groups is tracked as `TD-001` in `docs/community/technical-debt-register.md`.)*
