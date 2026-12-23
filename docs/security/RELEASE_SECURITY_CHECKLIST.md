# SoVaEye — Pre-Release Security Checklist (`v1.0.1` Release Candidate)

> **Target Candidate:** `SoVaEye v1.0.1` (`release/v1.0.1-rc1/`)  
> **Assessed Date:** 2026-12-19  
> **Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
> **Assurance Verdict:** **`Security Assurance Passed with Documented Limitations.`**

---

## 1. Release Integrity & Baseline Preservation Gates

| # | Gate | Verification Evidence | Status |
|---|---|---|---|
| 1 | Historical `v1.0.0` release artifacts untouched | `(cd release && sha256sum -c SHA256SUMS.txt)` → `sovaeye-1.0.0.tar.gz: OK`, `sovaeye-1.0.0.cdx.json: OK` | **PASS** |
| 2 | Separate `v1.0.1` RC output directory used (`--out-dir release/v1.0.1-rc1`) | Verified `release/v1.0.1-rc1/sovaeye-1.0.1.tar.gz`, `sovaeye-1.0.1.cdx.json`, `SHA256SUMS.txt`, and `sovaeye-1.0.1-release-summary.json` | **PASS** |
| 3 | Version consistency across package, health endpoints, backup metadata, and User-Agent | `1.0.1` aligned in `package.json`, `server.ts`, `src/ops/backupTypes.ts`, `src/ops/index.ts`, `src/ops/operationalHealth.ts`, `src/ai/providerRuntime.ts`, `src/network/safeHttpClient.ts` | **PASS** |
| 4 | Exclusion of test files, secrets, `.env`, `data/`, `node_modules/`, and internal stage docs from tarball | Automated check inside `scripts/build-release-package.ts` + `src/ops/stage9m.releaseEngineering.test.ts` | **PASS** |
| 5 | Reproducible extraction & inner SHA-256 verification | `scripts/build-release-package.ts` verifies 100% of extracted inner files against `SHA256SUMS.txt` | **PASS** |

---

## 2. Security Remediation & Regression Gates

| # | Gate | Verification Evidence | Status |
|---|---|---|---|
| 6 | Stage 10B fixes (`SEC-10B-001`, `SEC-10B-002`) independently validated | `src/ops/stage10b.deploymentOperations.test.ts` + `src/ops/stage10c.securityAssurance.test.ts` | **PASS** |
| 7 | All Stage 10C security findings (`SEC-10C-001`..`SEC-10C-005`) remediated & regression-tested | `src/ops/stage10c.securityAssurance.test.ts` (all 5 suites pass) | **PASS** |
| 8 | Zero known dependency vulnerabilities (`bun audit`) | `bun audit` → `0 vulnerabilities` across 334 packages | **PASS** |
| 9 | Updated CycloneDX 1.5 SBOM generated & validated | `docs/release/sovaeye-1.0.1.cdx.json` (261 components, 258 SHA-512 digests, 0 undeclared licenses) | **PASS** |
| 10 | Strict TypeScript check & production build pass cleanly | `npm run lint` (`tsc --noEmit`) + `npm run build` (`vite build`) exit code `0` | **PASS** |
| 11 | Full automated test suite passes without regressions | `./node_modules/.bin/tsx --test` across all `src/**/*.test.ts` files | **PASS** |
| 12 | Clean-room `v1.0.0` → `v1.0.1` upgrade & rollback verified | Live ephemeral-port SQLite WAL upgrade with `SOVAEYE_BOOTSTRAP_TOKEN` removed + rollback to `v1.0.0` | **PASS** |
| 13 | Live browser security & rendering QA | Headless Chromium verification of `http://localhost:3000`: headers, clean storage, zero console errors, desktop & mobile views | **PASS** |

---

## 3. Governance & Honest Disclosure Gates

| # | Gate | Disposition |
|---|---|---|
| 14 | Product owner attribution preserved (`Mohammad Hossein Sokhanfar`) | **Verified** across `package.json`, `CHANGELOG.md`, release summary, and docs. |
| 15 | Deployment classification preserved (`Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`) | **Verified** — no "Production-Ready" or certification overclaims. |
| 16 | External commercial vendor validation status disclosed (`0/11`) | **Verified** across `INDEPENDENT_SECURITY_ASSURANCE.md`, `RESIDUAL_RISK_REGISTER.md`, and `RELEASE_NOTES_v1.0.1.md`. |
| 17 | External signing & publication status disclosed | **Verified** — `v1.0.1` RC is explicitly marked **local, unsigned, and unpublished**; no Git tags pushed. |
| 18 | Distinction between internal assurance and third-party penetration test documented | **Verified** in `INDEPENDENT_SECURITY_ASSURANCE.md` and `RESIDUAL_RISK_REGISTER.md` (`RR-006`). |

---

## 4. Operator Pre-Deployment Security Checklist (For Pilot Installs)

Before promoting `SoVaEye v1.0.1` RC into a customer pilot environment, operators must:

- [ ] Verify SHA-256 checksums of `sovaeye-1.0.1.tar.gz` and `sovaeye-1.0.1.cdx.json` against `release/v1.0.1-rc1/SHA256SUMS.txt`.
- [ ] Run under a dedicated unprivileged `sovaeye` OS account with `0700` on `data/` and `0600` on `.env` and SQLite files.
- [ ] Configure a TLS 1.2+ reverse proxy (Nginx/Envoy/ALB), block direct external access to port `3000`, set `SOVAEYE_TRUST_PROXY=loopback` (or exact proxy IP/CIDR), and set explicit `SOVAEYE_ALLOWED_ORIGINS`.
- [ ] Generate a strong 32+ byte `SOVAEYE_PROVIDER_SECRET_KEY` and store it outside the backup volume.
- [ ] Complete First-Run Super Admin bootstrap, then **remove `SOVAEYE_BOOTSTRAP_TOKEN`** from `.env` and restart SoVaEye to confirm clean steady-state startup.
- [ ] Enable scheduled local backups and encrypted off-site S3 DR replication with SSE-KMS and least-privilege credentials.
- [ ] Perform read-only staging validation for any commercial vendor integration before relying on live operational alerts.
