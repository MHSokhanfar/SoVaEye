# Contributing to SoVaEye

Thank you for your interest in contributing to **SoVaEye**. We welcome bug fixes, defensive scanner enhancements, infrastructure adapter improvements, documentation updates, real-world environment test reports, and security hardening pull requests.

Please review our [Code of Conduct](CODE_OF_CONDUCT.md) and [Security Policy](SECURITY.md) before contributing. **Never report exploitable security vulnerabilities in public issues or pull requests.**

---

## 1. Development Environment Setup

### Prerequisites
- **Node.js `>= 22.0.0`** (required for built-in `node:sqlite` and `node:test`)
- Git and a POSIX-compatible shell (Linux/macOS or WSL2)

### Setup Steps
```bash
# 1. Fork and clone the repository
git clone https://github.com/mhusokhanfar/SoVaEye.git
cd SoVaEye

# 2. Install dependencies from the committed lockfile
npm install

# 3. Create local development config (never commit .env)
cp .env.example .env

# 4. Run the full verification baseline before making changes
npm run lint
npm test
npm run build

# 5. Start the full-stack dev server (Express API + Vite frontend on http://localhost:3000)
npm run dev
```

See [`docs/development/local-setup.md`](docs/development/local-setup.md) for detailed configuration options, debugging, and database inspection workflows.

---

## 2. How to Extend SoVaEye

### Adding a Web / API Security Scanner
1. Implement a non-destructive defensive scanner module under `src/scanners/modules/` implementing the `ScannerPlugin` contract (`src/scanners/types.ts`).
2. Route all outbound requests through `src/network/safeHttpClient.ts` so SSRF, private-IP, and cloud-metadata egress controls remain enforced.
3. Register the scanner in `src/scanners/registry.ts` (`IMPLEMENTED_NATIVE_SCANNERS`).
4. Add unit and negative/edge-case tests under `src/scanners/` using `node:test` and deterministic local HTTP fixtures (zero external internet calls during tests).

### Adding an Infrastructure Adapter
1. Implement the read-only adapter contract in `src/infrastructure/adapters/` and register it in `src/infrastructure/index.ts`.
2. Explicitly classify its validation status honestly (`locally_validated` until real hardware/appliance verification evidence exists — never inflate `0/11` live vendor claims).
3. Ensure credentials are referenced exclusively via `CredentialManager` / `ProviderSecretVault` (AES-256-GCM) and never logged.

### Adding an AI Provider
1. Add provider metadata in `src/ai/providerCatalog.ts` and client transport handling in `src/ai/providerRuntime.ts`.
2. Store API keys exclusively via `ProviderSecretVault` and route outbound calls through SSRF-hardened clients.
3. Add unit tests verifying secret redaction and error sanitization in `src/ai/`.

### Adding an Outbound Integration
1. Place integration services under `src/integrations/<vendor>/` and reuse the durable SQLite `DeliveryEngine` (`src/integrations/delivery/`) for retries and dead-letter handling.
2. Enforce host allowlists, TLS verification, and least-privilege RBAC permissions.

### Adding a Compliance Control
1. Define the control and evidence mapping in `src/compliance/controlCatalog.ts` and `src/compliance/evidenceMappings.ts`.
2. Add deterministic evaluation tests in `src/compliance/` covering pass, fail, and insufficient-evidence states.

### Adding an IAM Permission
1. Register the permission key in `src/iam/permissionCatalog.ts` and map least-privilege defaults in `SYSTEM_ROLES`.
2. Add an idempotent SQLite migration in `src/ops/database.ts` (`MIGRATIONS`) seeding `iam_permissions` and `iam_role_permissions` with `ON CONFLICT` / `INSERT OR IGNORE`.
3. Enforce the permission on backend routes via `authorizePermission(...)` or `rbacGuards.requirePermission(...)` and add `401`/`403`/`200` HTTP RBAC tests.

### Creating a Database Migration
1. Append a strictly additive versioned migration to `MIGRATIONS` in `src/ops/database.ts`.
2. Never edit or delete prior migration versions — existing deployments upgrade sequentially from earlier schema versions.
3. Preserve append-only triggers on `audit_events` and add migration + rollback/restore tests.

---

## 3. Code Quality & Security Standards

- **TypeScript Strictness:** All code must pass `npm run lint` (`tsc --noEmit`) with zero errors.
- **No Unvalidated External Claims:** Never mark a placeholder module as implemented or report simulated data as real target evidence.
- **Security by Default:**
  - Parameterized SQLite queries only.
  - Validate and bound all API inputs; return sanitized error messages.
  - Set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on sensitive API and export responses.
  - Never commit secrets, `.env` files, SQLite databases, or real customer data.
- **Testing:** Every bug fix or new capability requires automated regression tests runnable via `npm test`. Never delete or weaken existing tests to pass CI.

---

## 4. Submitting a Pull Request

1. Branch from `main` using a descriptive branch name (e.g., `fix/csv-formula-guard`, `feat/sarif-export`).
2. Keep pull requests focused on a single logical change.
3. Complete every section of the [Pull Request Template](.github/pull_request_template.md):
   - Clear problem statement and implementation summary
   - Security impact assessment
   - Test evidence (`npm run lint`, `npm test`, `npm run build`)
   - Documentation and migration impact
   - Backward compatibility considerations
4. Ensure all GitHub Actions CI checks pass before requesting review.

See [`docs/development/contributing.md`](docs/development/contributing.md) and [`docs/development/testing.md`](docs/development/testing.md) for deeper developer workflows.
