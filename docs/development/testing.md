# Testing & Verification Guide

SoVaEye uses Node.js's built-in `node:test` runner executed via `tsx` (`./node_modules/.bin/tsx --test`) with zero external test framework lock-in. All automated tests run deterministically offline without requiring external internet targets or commercial appliances.

---

## Core Verification Commands

```bash
# 1. TypeScript static typecheck (must pass with 0 errors)
npm run lint

# 2. Run the full automated test suite (all src/**/*.test.ts)
./node_modules/.bin/tsx --test $(find src -name '*.test.ts' | sort)

# 3. Run a targeted test file during development
./node_modules/.bin/tsx --test src/ops/stage10e.openSourceCapabilities.test.ts

# 4. Production frontend bundle check
npm run build

# 5. Repository hygiene, secret scan, and CycloneDX 1.5 SBOM verification
npm run release:manifest
npm run release:sbom -- --out /tmp/sovaeye-test.cdx.json
```

---

## Test Categories Across the Repository (`77` Test Files / `649` Tests)

| Area | Representative Test Suites | Coverage Focus |
| :--- | :--- | :--- |
| **Web & API Scanners** | `src/scanners/*.test.ts` | All 19 native scanners, OpenAPI/GraphQL/spec safety, XSS/SQLi/SSRF posture, report HTML/SARIF/CSV/MD export |
| **Enterprise Modules & Simulation** | `src/infrastructure/**/*.test.ts` | 60 enterprise modules, 11 base adapter contracts, offline bundle schemas, zero-egress simulation provenance |
| **IAM, RBAC & Auth** | `src/iam/*.test.ts` | `scrypt-v1` hashing, password policies, lockout, sessions, CSRF/Origin, 83 permissions, 7 system roles |
| **Security Hardening & Assurance** | `src/ops/stage9k.securityHardening.test.ts`, `src/ops/stage10c.securityAssurance.test.ts`, `src/ai/secretVault.test.ts`, `src/network/safeHttpClient.test.ts` | Proxy trust boundaries, conditional HSTS, SecretVault AES-256-GCM, SSRF/DNS pinning, audit tamper detection |
| **Backup, DR & Operations** | `src/ops/stage9a.backup.test.ts`, `src/ops/stage9b.backup.test.ts`, `src/ops/stage10b.deploymentOperations.test.ts` | Online WAL backup, preflight + `CONFIRM_RESTORE`, Local S3 SigV4 simulation (`16/16`), retention |
| **Reliability, Perf, Self-Health & Pilot** | `src/ops/stage9h.reliability.test.ts`, `src/ops/stage9i.performance.test.ts`, `src/ops/stage9j.selfHealth.test.ts`, `src/ops/stage10d.pilotAcceptance.test.ts`, `src/ops/stage10e.openSourceCapabilities.test.ts` | Circuit breakers, SQLite contention, Self-Health diagnostics, sanitized Pilot Acceptance, SQLite v18 Findings Triage & SARIF/CSV/MD exporters |

---

## Writing Effective Regression Tests

- Use isolated temporary directories (`fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-test-...'))`) and always clean up in `finally` blocks.
- Bind ephemeral local HTTP servers strictly to `127.0.0.1` port `0`.
- For every new API route, include negative tests for `401` (unauthenticated), `403` (insufficient RBAC role such as `viewer`), `400` (malformed input), and `Cache-Control: no-store`.
- Never weaken or skip existing assertions to make a branch pass CI.
