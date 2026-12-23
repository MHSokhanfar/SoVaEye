# SoVaEye v1.0.1 — Stage 10F Pre-Publication Approval Package

**Product:** SoVaEye Enterprise (`v1.0.1`)  
**Author / Maintainer:** Mohammad Hossein Sokhanfar (`mhusokhanfar@gmail.com`)  
**License:** MIT (`LICENSE`, `THIRD_PARTY_NOTICES.md`)  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Stage 10E Baseline Verified:** `release/v1.0.1-rc3/sovaeye-1.0.1.tar.gz` (`SHA-256: 85a61584d9d123d323844fd1b8e1dfa6eeae8150204766620836b2493afa6802`, `774` inner files)  
**Sanitized Pre-Launch Staged Candidate:** `release/v1.0.1-rc4/sovaeye-1.0.1.tar.gz` (`SHA-256: f7df5179edbb0f6bcc515df96ec458c940dac7560e10855743f2ed230d49f064`, `782` inner files, zero local `metadata.json`)

---

## Formal Stage 10F Verdict

> ### **`GitHub Public Launch Ready with Documented Limitations`**

### Explicit Publication State Separation Matrix (Never Conflated)

| Lifecycle State | Current Verified Status | Evidence / Notes |
| :--- | :--- | :--- |
| **1. Locally prepared** | **YES (COMPLETE)** | All code, tests (`649/649`), hygiene checks, community templates, CI/CD workflows, launch docs, and release candidates (`rc2`, `rc3`, `rc4`) are verified locally. |
| **2. Git repository initialized** | **NO (`NOT EXECUTED`)** | Workspace currently contains **no `.git/` directory**; clean initialization procedure is staged in Section 12 below. |
| **3. Remote configured** | **NO (`NOT EXECUTED`)** | No Git remote exists. |
| **4. GitHub repository created** | **NO (`NOT EXECUTED`)** | Awaiting explicit maintainer authorization. |
| **5. Publicly published** | **NO (`NOT EXECUTED`)** | Zero commits pushed; repository is not live on GitHub. |
| **6. Release published** | **NO (`NOT EXECUTED`)** | No Git tags pushed and no GitHub Release created. |
| **7. Release signed** | **NO (`UNSIGNED`)** | No maintainer GPG/Cosign private key is present in this environment; no fabricated or temporary keys were created. |
| **8. GitHub Actions validated** | **NO (`LOCAL ONLY`)** | Workflow YAML syntax, SHA pinning, secret scan, tests, build, SBOM, and audit were validated **locally**. Execution on real GitHub-hosted runners awaits push to GitHub. |

---

## 1. Repository Readiness Report

- **Workspace Layout Verified:** All required open-source root files are present and verified: `README.md`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `ROADMAP.md`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`, `.env.example`, `.gitignore`, `.gitattributes`, `.github/ISSUE_TEMPLATE/`, `.github/pull_request_template.md`, `.github/CODEOWNERS`, `.github/dependabot.yml`, `.github/labels.yml`, `.github/workflows/`, `docs/`, `src/`, `scripts/`, `public/`, `splunk/`, and `SoVaEye/`.
- **Workspace Size:** `111 MB` total excluding `node_modules/` (`release/` = `46 MB` ignored by `.gitignore`, `src/` = `12 MB`, `dist/` = `4.1 MB` ignored, `docs/` = `3.5 MB`, `scripts/` = `96 KB`, `.github/` = `18 KB`, `public/` = `5 KB`). Clean Git initial commit size (with `.gitignore` enforced) is compact (~`16–20 MB`).
- **Excluded Non-Public Artifacts (`.gitignore`):** `node_modules/`, `dist/`, `build/`, `release/`, `data/`, `*.sqlite*`, `*.db*`, `.env*` (except `.env.example`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.map`, `.playwright-cli/`, `metadata.json`, `*.log`, `*.tar.gz`, `*.tgz`, `tmp/`.
- **Hygiene Verifier (`npm run release:manifest`):** **PASS** (`68` checked files, `20` dist artifacts, `0` errors, `0` warnings).

---

## 2. Final Security Audit Report

### Controls Verified Prior to Publication
- **Authentication & IAM:** Salted `scrypt-v1` password hashing, `HttpOnly` sessions, `Origin` + `X-CSRF-Token` enforcement on all mutating cookie routes (including legacy logout `SEC-10C-003`), progressive lockout, 83 RBAC permissions across 7 roles.
- **Reverse Proxy & Transport:** Conditional `Strict-Transport-Security` gated strictly on direct TLS or verified `SOVAEYE_TRUST_PROXY` with right-to-left hop parsing (`SEC-10B-001`, `SEC-10C-001`, `SEC-10C-002`).
- **Bootstrap Lifecycle:** `SOVAEYE_BOOTSTRAP_TOKEN` safely removable after first-run Super Admin onboarding while uninitialized DBs fail closed (`SEC-10B-002`).
- **Export & Findings Hardening:** `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on all report/findings/audit exports (`SEC-10E-001`), OWASP CSV formula-injection neutralization (`SEC-10E-002`), automatic secret redaction on SQLite v18 triage notes (`SEC-10E-003`).
- **Stage 10F Pre-Publication Remediations Implemented:**
  1. **Excluded local `metadata.json` from public release tarballs & Git:** Removed `metadata.json` from `RELEASE_INCLUDED_ROOT_FILES` in `src/ops/releaseEngineering.ts` and added `metadata.json` to `.gitignore` (while keeping workspace runtime intact).
  2. **Sanitized container path in docs:** Replaced the absolute container workspace path reference in `docs/STAGE_8OC_PHASE_E2_3_CIM_PROFILE_MANAGEMENT.md:218`.
  3. **Fixed Day-1 GitHub Actions CI false-positive failure:** Upgraded `.github/workflows/ci.yml` secret-leak step so synthetic simulation fixtures, UI placeholders, and Python redaction unit tests do not trigger false failures while real private keys/tokens still fail CI.
  4. **Added `.gitattributes`, `.github/CODEOWNERS`, `.github/dependabot.yml`, and hardened `.gitignore`** against key material (`*.pem`, `*.key`, `*.p12`, `*.pfx`), local DBs (`*.db*`, `*.sqlite*`), and sourcemaps (`*.map`).

### Honest Security Limitations
- No independent third-party penetration test or compliance certification has been conducted.
- Single-node Node.js + embedded SQLite WAL only (no multi-node HA, clustering, or PostgreSQL).

---

## 3. Secret & Sensitive Data Scan Report

| Inspection Target | Result | Verified Findings / Disposition |
| :--- | :--- | :--- |
| **Private Keys / Certificates** | **CLEAN** | `0` real private keys, `.pem`, `.key`, `.p12`, or `.pfx` files. Only matches were UI placeholder (`ConnectionProfilesTab.tsx:523`) and synthetic simulation generator (`simulationManager.ts:471`). |
| **API Keys / Tokens / Passwords** | **CLEAN** | `0` real credentials. `GEMINI_API_KEY="MY_GEMINI_API_KEY"` in `.env.example` is a placeholder; synthetic `AKIASIM...` and `AKIA...EXAMPLE` strings exist solely in offline simulation and unit-test redaction fixtures. |
| **Local Runtime Databases / `.env`** | **EXCLUDED** | `./data/sovaeye.sqlite*` exists in local dev workspace only; excluded by `.gitignore` and absent from all release tarballs (`rc2`, `rc3`, `rc4`). No `.env` or `.env.production` exists. |
| **Source Maps / Logs / Temp Files** | **CLEAN** | `0` `.map` files, `0` `.log` files, `.playwright-cli/` absent. |
| **Workspace / Container Artifacts** | **REMEDIATED** | `metadata.json` ignored in `.gitignore`; `metadata.json` excluded from `rc4` tarball (`RC4_NO_METADATA_JSON=OK`); container workspace paths removed from docs. |
| **Customer IDs / Private IPs** | **CLEAN** | `0` customer identifiers or sensitive internal IP disclosures in public docs, config, or source. |
| **Maintainer Contact Attribution** | **INTENTIONAL** | `mhusokhanfar@gmail.com` appears intentionally in `SECURITY.md` and `CODE_OF_CONDUCT.md` as maintainer disclosure contact for **Mohammad Hossein Sokhanfar**. |

---

## 4. License Compliance Report

- **Project License:** **MIT License** (`LICENSE`, Copyright (c) 2026 Mohammad Hossein Sokhanfar), consistently represented in `package.json`, `README.md`, `THIRD_PARTY_NOTICES.md`, `docs/release/sovaeye-1.0.1.cdx.json`, and release summaries.
- **Third-Party Dependency License Inventory (`261` SBOM components):**
  - Permissive licenses: `MIT` (`207`), `ISC` (`16`), `BSD-3-Clause` (`15`), `Apache-2.0` (`11`), `0BSD` (`2`), `BSD-2-Clause` (`1`), `PSF-2.0` (`1`), `CC-BY-4.0` (`1`), `BlueOak-1.0.0` (`1`), `Unlicense` (`1`), `(MIT AND Zlib)` (`1`), `MIT AND ISC AND BSD-3-Clause` (`1`).
  - Dual / Weak-Copyleft notices documented transparently: `jszip@3.10.2` (`(MIT OR GPL-3.0-or-later)` — consumed under MIT), `lightningcss@1.33.0` + `lightningcss-linux-x64-gnu@1.33.0` (`MPL-2.0`, build-time CSS toolchain via Tailwind/Vite).
  - Undeclared licenses: **`0`**.
- **Policies Verified:** `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, and `THIRD_PARTY_NOTICES.md` preserve all upstream copyright ownership cleanly.

---

## 5. Git History Review

- **Current State:** **No `.git/` directory exists in this workspace** (`GIT_REPO=NO`). There is no prior Git commit history, branch history, or tag history to leak secrets or require history rewriting.
- **Implication:** Initializing a fresh Git repository (`git init -b main`) with the hardened `.gitignore` and `.gitattributes` already in place ensures the initial commit history starts completely clean with zero historical secrets, local SQLite databases, release archives, or local workspace files.

---

## 6. Release Artifact Integrity & Historical Traceability Report

All historical release candidates remain separately traceable and untouched:

| Release / Candidate | Local Disk Status | Archive SHA-256 | SBOM SHA-256 | Inner Files | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`v1.0.0`** (Stage 9M) | Archived / recorded in `docs/security/INDEPENDENT_SECURITY_ASSURANCE.md` & `docs/acceptance/` (tarball not present in workspace `release/`) | `d0b2d6ee621d6a2a635ada90e22ab16b5f15facd6732d7dccb9c6f2fae8fe68c` | `b706661a6d4420c5357cf8f93ed3fe8b0637db4c97e44bec76395e450328c2de` | `724` | Historical pilot baseline; recorded digests preserved. |
| **`v1.0.1-rc1`** (Stage 10C) | Archived / recorded in `docs/security/` (tarball not present in workspace `release/`) | Recorded in Stage 10C assurance trail | Recorded in Stage 10C assurance trail | — | Superseded by `rc2`/`rc3`/`rc4`; historical docs preserved. |
| **`v1.0.1-rc2`** (Stage 10D) | **Present on disk — Verified `OK`** (`release/v1.0.1-rc2/`) | `972ea9d8ca1051df1447b2d4abc42cb92538ace8b82299d1043acc9f455e4920` | `a8c001bc1167cb7ac8b43a567d7538661c609d0cd9b790cfe07c224807f8d4df` | `756` | Untouched Stage 10D pilot acceptance candidate. |
| **`v1.0.1-rc3`** (Stage 10E) | **Present on disk — Verified `OK`** (`release/v1.0.1-rc3/`) | `85a61584d9d123d323844fd1b8e1dfa6eeae8150204766620836b2493afa6802` | `436b3b177d1ac5050d5e98c6469e2e38c49fc50e8310c934f8ee6230cf05bccc` | `774` | Untouched Stage 10E open-source RC (note: included `metadata.json`). |
| **`v1.0.1-rc4`** (Stage 10F — **Recommended for Public Release**) | **Present on disk — Verified `OK`** (`release/v1.0.1-rc4/`) | `f7df5179edbb0f6bcc515df96ec458c940dac7560e10855743f2ed230d49f064` | `06b0c702979dcb474daf101015f3f2864682e79fbf8e4e5e824d8be797d27153` | `782` | Cleanest launch archive: `metadata.json` excluded, all root community/policy files & Stage 10F launch/signing docs included. |

---

## 7. SBOM & Supply-Chain Verification

- **Format:** CycloneDX `1.5` JSON (`docs/release/sovaeye-1.0.1.cdx.json` and embedded inside `release/v1.0.1-rc4/sovaeye-1.0.1.cdx.json`).
- **Component Coverage:** `261` total components (`18` direct runtime, `9` direct dev, `234` transitive), `258` with SHA-512 lockfile digests, `377` dependency edges, `0` undeclared licenses.
- **Vulnerability Audit:** `bun audit --audit-level=high` → **`0` vulnerabilities found across `334` resolved packages**.

---

## 8. CI/CD Validation Report

- **Workflows Audited:** `.github/workflows/ci.yml` and `.github/workflows/release-verification.yml` (plus `.github/dependabot.yml`, `.github/labels.yml`, `.github/ISSUE_TEMPLATE/*.yml`).
- **Hardening Verified:**
  - All 7 YAML files parsed cleanly with `js-yaml`.
  - Every third-party Action (`actions/checkout`, `actions/setup-node`, `actions/upload-artifact`) is pinned to an immutable 40-character commit SHA.
  - Least-privilege `permissions: contents: read` at both workflow and job scopes.
  - `persist-credentials: false` on every checkout; zero `pull_request_target` triggers; zero `${{ secrets.* }}` references (safe for untrusted fork PRs).
  - Zero automatic public release publishing or signing.
- **Local Execution Evidence:** Executed `tsc --noEmit` (`0` errors), full test suite (`649/649 PASS`), `vite build` (`PASS`), `npm run release:manifest` (`PASS`, `0` violations), CycloneDX SBOM generation (`PASS`), CI Node.js secret-leak check (`0` leaks), and `bun audit` (`0` vulnerabilities).
- **GitHub-Hosted Validation Status:** **`NOT EXECUTED`** — must be verified on real GitHub runners after pushing to a private GitHub repository before switching visibility to public.

---

## 9. GitHub Repository Configuration Checklist

Complete file-vs-UI checklist maintained in [`docs/launch/GITHUB_REPOSITORY_CONFIG_PLAN.md`](./GITHUB_REPOSITORY_CONFIG_PLAN.md).

**Mandatory Pre-Branch-Protection Edit:** Replace `@REPLACE_WITH_MAINTAINER_GITHUB_HANDLE` in `.github/CODEOWNERS` with the maintainer's real GitHub username before enabling Code Owner review requirements.

---

## 10. Public Release Notes

Staged at [`docs/launch/GITHUB_RELEASE_v1.0.1.md`](./GITHUB_RELEASE_v1.0.1.md).

---

## 11. Public Release Announcements

Staged at [`docs/launch/PUBLIC_ANNOUNCEMENTS.md`](./PUBLIC_ANNOUNCEMENTS.md) (GitHub Discussions launch post, README launch introduction, short LinkedIn post, community feedback invitation, and contribution invitation).

---

## 12. Exact Publication Procedure (Execute ONLY After Explicit Maintainer Authorization)

### Phase A — Clean Local Git Initialization & Dry-Run Audit (Local Only)
```bash
# 1. Replace placeholder handle in .github/CODEOWNERS with your real GitHub username
# 2. Initialize Git cleanly on 'main'
git init -b main

# 3. Preview EVERY file that will be tracked before staging/committing
git status --ignored
git add -n . | grep -E '\.env($|\.)|\.sqlite|\.db$|metadata\.json|release/' && echo "STOP: UNWANTED FILE" || echo "CLEAN_STAGE_LIST=OK"

# 4. Stage and create clean initial commit
git add .
git commit -m "feat: initial open-source release of SoVaEye v1.0.1"
```

### Phase B — Private GitHub Staging & CI Validation (Requires Maintainer Authorization)
1. Create a **Private** GitHub repository first (e.g., `github.com/<owner>/sovaeye`) — do **not** make it public until CI passes.
2. Add remote and push `main`:
   ```bash
   git remote add origin git@github.com:<owner>/sovaeye.git
   git push -u origin main
   ```
3. Wait for `.github/workflows/ci.yml` to run on GitHub-hosted runners and verify a green pass.
4. Manually trigger `.github/workflows/release-verification.yml` (`workflow_dispatch`, `candidate_id=v1.0.1-rc4`) and verify reproducible build + checksum pass on GitHub Actions.
5. Apply all 13 GitHub repository settings in [`docs/launch/GITHUB_REPOSITORY_CONFIG_PLAN.md`](./GITHUB_REPOSITORY_CONFIG_PLAN.md) (branch protection, required CI check, Private Vulnerability Reporting, Dependabot, Discussions categories, 25 labels, milestones, `v*` tag ruleset).

### Phase C — Offline Release Signing (Recommended Before Public Release)
On an offline/hardware-key maintainer workstation (see [`docs/release/SIGNING_AND_VERIFICATION_GUIDE.md`](../release/SIGNING_AND_VERIFICATION_GUIDE.md)):
```bash
./scripts/sign-release.sh sign-gpg release/v1.0.1-rc4 <MAINTAINER_GPG_KEY_FINGERPRINT>
./scripts/sign-release.sh verify-gpg release/v1.0.1-rc4
```
*(Or disclose explicitly in the GitHub Release notes that `v1.0.1` is published with SHA-256 checksums only while offline GPG/Cosign signing is pending.)*

### Phase D — Switch to Public, Tag & Publish `v1.0.1` (Irreversible Public Actions)
1. Enable **Secret scanning** and **Push protection** in GitHub Settings → Code security, then switch repository visibility from **Private** to **Public**.
2. Create and push the annotated (or GPG-signed `-s`) release tag:
   ```bash
   git tag -a v1.0.1 -m "SoVaEye v1.0.1"
   git push origin v1.0.1
   ```
3. Publish GitHub Release `v1.0.1` using [`docs/launch/GITHUB_RELEASE_v1.0.1.md`](./GITHUB_RELEASE_v1.0.1.md), attaching:
   - `release/v1.0.1-rc4/sovaeye-1.0.1.tar.gz`
   - `release/v1.0.1-rc4/sovaeye-1.0.1.cdx.json`
   - `release/v1.0.1-rc4/SHA256SUMS.txt`
   - Detached `.asc` / `.sig`+`.pem` signatures (if signed offline)
4. Post announcements from [`docs/launch/PUBLIC_ANNOUNCEMENTS.md`](./PUBLIC_ANNOUNCEMENTS.md) after replacing `<GITHUB_REPO_URL>`.

---

## 13. Rollback & Incident Response Procedure

| Incident Scenario | Immediate Containment | Recovery & Communication |
| :--- | :--- | :--- |
| **Accidental Secret / Sensitive File Pushed** | Immediately revoke/rotate any exposed credential (treat as permanently compromised once public). Do not assume force-push erases clones or caches. | Remove sensitive file via new commit (or rewrite history only with explicit maintainer decision), enable Push Protection, and publish a transparent note if impact warrants. |
| **Corrupted Release Artifact or Bad Tag** | Mark the GitHub Release as draft/prerelease or delete the broken release asset immediately. Never silently reuse the same version number (`v1.0.1`) with altered artifacts. | Cut a fresh patch release (`v1.0.2`) with new verified SHA-256 digests and document the superseding release clearly in `CHANGELOG.md`. |
| **CI Failure After Push to Private Staging** | Keep repository **Private**; do not tag or publish until `.github/workflows/ci.yml` passes cleanly on GitHub runners. | Fix on a branch via PR, re-run CI locally and on GitHub, then resume Phase B. |
| **Compromised Release Signing Key** | Immediately publish the offline GPG revocation certificate (`docs/release/SIGNING_AND_VERIFICATION_GUIDE.md`). | Open a GitHub Security Advisory, generate a new hardware-backed keypair, re-verify clean deterministic builds, and re-sign affected releases. |
| **Post-Launch Critical Vulnerability (`P0`)** | Coordinate privately via GitHub Security Advisories (`SECURITY.md`); avoid discussing exploit details in public issues. | Develop fix + regression test on private advisory fork, publish patched release (`v1.0.2`), updated CycloneDX SBOM, and coordinated Security Advisory. |

---

## Explicit Maintainer Authorization Checklist (Required Before Any External Action)

No action below has been executed. Explicit maintainer approval is required for **every** item:

- [ ] **Auth-1:** Update `.github/CODEOWNERS` with the maintainer's real GitHub handle.
- [ ] **Auth-2:** Initialize local Git repository (`git init -b main`) and create the initial commit.
- [ ] **Auth-3:** Create the GitHub repository (initially **Private** for CI verification).
- [ ] **Auth-4:** Configure Git remote and push `main` to GitHub.
- [ ] **Auth-5:** Verify `.github/workflows/ci.yml` and `release-verification.yml` on GitHub-hosted runners.
- [ ] **Auth-6:** Apply GitHub repository UI settings (branch protection, Private Vulnerability Reporting, Dependabot, Secret Scanning, Discussions, 25 labels, `v*` tag ruleset).
- [ ] **Auth-7:** Decide signing status for `v1.0.1` (offline GPG/Cosign signing by maintainer vs. explicit unsigned SHA-256 disclosure).
- [ ] **Auth-8:** Switch GitHub repository visibility to **Public**.
- [ ] **Auth-9:** Push release tag `v1.0.1` and publish the public GitHub Release with verified `v1.0.1-rc4` (or `v1.0.1-rc3`) artifacts.
- [ ] **Auth-10:** Publish community launch announcements (GitHub Discussions, LinkedIn).
