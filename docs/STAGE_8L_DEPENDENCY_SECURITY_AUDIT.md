# Stage 8L — Dependency & Software Supply Chain Security Audit

**Audit Date:** Stage 8L Validation Cycle  
**Authoritative Package Manager:** Bun `1.4.5`  
**Authoritative Lockfile:** `bun.lock` (`85,129` bytes, `374` `sha512-...` package integrity entries)  
**Runtime Context:** Node.js `v22.23.5`, npm `10.9.9`  
**CVE / Advisory Count (Production & Full Tree):** **0 vulnerabilities** (`bun audit` and `bun audit --prod` both returned `{}`)

---

## 1. Lockfile & Package Manager Authority

Before running any security tooling, the workspace lockfiles were inspected:

- **`bun.lock`**: Present (`85,129` bytes). Authoritative lockfile governing installed packages under `node_modules/`.
- **`package-lock.json` / `yarn.lock` / `pnpm-lock.yaml`**: Absent.
- **Why `npm audit --omit=dev` fails:** Running `npm audit --omit=dev` exits with `ENOLOCK` because this repository uses Bun (`bun.lock`) rather than npm (`package-lock.json`).
- **Supply-Chain Integrity Rule Applied:** No synthetic `package-lock.json` was generated, `bun.lock` was not overwritten, and zero blind upgrades (`npm audit fix`, `--force`, or major bumps) were executed. All dependency security checks were executed directly against the authoritative `bun.lock` and installed `node_modules` tree.

---

## 2. Vulnerability Scan Results

| Command | Scope | Packages Audited | Critical | High | Moderate | Low | Result |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `bun audit --json` | All dependencies (runtime + dev) | 334 | 0 | 0 | 0 | 0 | **0 advisories (`{}`)** |
| `bun audit --prod --json` | Production runtime dependencies only | 262 | 0 | 0 | 0 | 0 | **0 advisories (`{}`)** |
| Compromised / Malicious Package Check | Installed `node_modules` & `bun.lock` | 334 | — | — | — | — | **0 known malicious packages** |

---

## 3. Supply-Chain Hygiene & Maintenance Findings (Non-CVE)

While **0 CVEs** were reported against the locked dependency tree, manual inspection of `package.json`, `bun.lock`, install lifecycle scripts, transitive dependency age, and licenses identified **5 concrete hygiene findings** for controlled remediation:

### DEP-HYGIENE-01 — Unused Direct Production Dependencies (`Low`)
- **Packages:** `motion@12.43.0` (latest `15.0.1`) and `dotenv@17.4.2` (latest `18.0.10`)
- **Evidence:** Static import search across `src/`, `server.ts`, and `vite.config.ts` confirmed **0** imports of `motion` or `dotenv`.
- **Risk:** Unnecessary attack surface and bundle/install footprint in production deployments.
- **Recommended Remediation:** Remove unused `motion` and `dotenv` in a dedicated maintenance PR after confirming no external deployment wrapper relies on them.

### DEP-HYGIENE-02 — Compile-Time `@types/*` and Dev Build Tooling Listed in `dependencies` (`Low`)
- **Packages in `dependencies`:**
  - TypeScript type packages: `@types/js-yaml@4.0.9`, `@types/pdfkit@0.17.7`, `@types/ssh2@1.15.6`
  - Frontend build/dev plugins: `vite@8.3.8`, `@vitejs/plugin-react@6.3.0`, `@tailwindcss/vite@4.3.5` (Note: `server.ts` dynamically imports `vite` in dev mode only; production builds serve static `dist/`).
- **Risk:** Expands production container install tree (`bun install --production`) with build-time tooling and type definitions.
- **Recommended Remediation:** Move `@types/*` packages to `devDependencies`. Guard `vite` dynamic import cleanly so production containers install runtime-only dependencies.

### DEP-HYGIENE-03 — Install Lifecycle Scripts & Optional Native Addon (`Informational / Review`)
The following packages declare lifecycle scripts in `node_modules`:
- **`ssh2@1.17.0` (`install: node install.js`)**: Attempts optional build of `cpu-features@0.0.10` (`node-gyp rebuild`); safely falls back to pure-JavaScript crypto if native build tools are unavailable. Required for real host-key-pinned SSH transport.
- **`protobufjs@7.6.6` (`postinstall`, transitive via `@google/genai@3.6.1`)**: Runs dependency post-install check.
- **`esbuild@0.25.12` (`postinstall`, dev/build dependency)**: Validates platform binary.
- **`prepare` scripts (not executed on registry tarball installs):** `@google/genai`, `google-auth-library`, `gaxios`, `gcp-metadata`, `google-logging-utils`, `lightningcss`, `enhanced-resolve`, `mime`, `recharts`, `web-streams-polyfill`.
- **Recommended Remediation:** In hardened CI/CD and production container builds, pin `bun.lock` (`bun install --frozen-lockfile`), review install scripts on any dependency bump, and consider `--ignore-scripts` for runtime images (pure-JS `ssh2` fallback works without `cpu-features`).

### DEP-HYGIENE-04 — Legacy / Low-Activity Transitive Dependencies (`Low`)
- **`jszip@3.10.2`** brings older transitive packages (`lie`, `setimmediate`, `readable-stream@2.x`). Zero current CVEs, but low upstream release cadence.
- **`ssh2@1.17.0`** brings `asn1` and `bcrypt-pbkdf` (audited stable cryptography helpers).
- **`express@4.22.3`**: Actively maintained v4 LTS branch; `express@5.3.0` is a breaking major release and was **deliberately NOT upgraded** during Stage 8L validation.

### DEP-HYGIENE-05 — License Compatibility Audit (`Pass`)
All **249** top-level `node_modules` packages carry permissive or dual-permissive licenses suitable for enterprise deployment:
- `MIT`: 193
- `ISC`: 16
- `BSD-3-Clause`: 15
- `Apache-2.0`: 11
- `MPL-2.0`: 2
- `BSD-2-Clause`: 1
- `0BSD`: 1
- `BlueOak-1.0.0`: 1
- `Unlicense`: 1
- `PSF-2.0`: 1 (`argparse@3.0.4`)
- `CC-BY-4.0`: 1 (`caniuse-lite`, dev/browserslist data)
- Dual `(MIT OR GPL-3.0-or-later)`: `jszip@3.10.2` (MIT license election compatible)
- **Zero** GPL-only, AGPL, or proprietary-restricted runtime dependencies detected.

---

## 4. Outdated Package Assessment (Documented Only — No Blind Upgrades)

| Package | Current Locked | Latest Available | Change Type | Stage 8L Action |
| --- | --- | --- | --- | --- |
| `@google/genai` | `3.6.1` | `3.7.0` | Minor | Deferred to scheduled patch window |
| `@vitejs/plugin-react` | `6.3.0` | `6.3.1` | Patch | Deferred to scheduled patch window |
| `recharts` | `3.11.1` | `3.11.3` | Patch | Deferred to scheduled patch window |
| `vite` | `8.3.8` | `8.4.1` | Minor | Deferred to scheduled patch window |
| `@types/node` | `22.20.6` | `22.20.7` | Patch (dev) | Deferred to scheduled patch window |
| `@types/react` | `19.3.1` | `19.3.3` | Patch (dev) | Deferred to scheduled patch window |
| `autoprefixer` | `10.7.0` | `10.7.1` | Patch (dev) | Deferred to scheduled patch window |
| `express` | `4.22.3` | `5.3.0` | Breaking Major | Intentionally held on v4 LTS |
| `lucide-react` | `0.546.0` | `1.87.0` | Breaking Major | Intentionally held; test UI icons before upgrade |
| `dotenv` | `17.4.2` | `18.0.10` | Unused / Major | Scheduled for removal (`DEP-HYGIENE-01`) |
| `motion` | `12.43.0` | `15.0.1` | Unused / Major | Scheduled for removal (`DEP-HYGIENE-01`) |

---

## 5. Supply Chain Controls Verification

- `bun.lock` preserved untouched with SHA-512 integrity hashes across all 374 lockfile entries.
- Zero hardcoded API keys, credentials, or tokens in `package.json`, `bun.lock`, or source files.
- Recommended CI gate: run `bun install --frozen-lockfile && bun audit --prod` on every pull request and fail builds on any High/Critical CVE.
