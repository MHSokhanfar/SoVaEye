# SoVaEye Repository Hygiene & Release Classification Report

**Product:** SoVaEye (`v1.0.0`)  
**Owner & Developer:** Mohammad Hossein Sokhanfar  
**Audit Scope:** Full repository inventory, cleanup of non-release artifacts, attribution verification, and release-packaging hygiene.

---

## 1. Repository File Classification Matrix

All files in the SoVaEye repository are classified across the following eight operational categories:

| Category | Paths / Patterns | Release Status | Notes |
| :--- | :--- | :--- | :--- |
| **1. Production Runtime & Build Source** | `server.ts`, `index.html`, `vite.config.ts`, `tsconfig.json`, `package.json`, `bun.lock`, `src/**` (excluding `*.test.ts`), `public/favicon.svg`, `public/brand/**` | **Included in Release** | Core TypeScript/React application, Express API, SQLite schema, and official SoVaEye brand assets. |
| **2. Product User & Administrator Documentation** | `README.md`, `CHANGELOG.md`, `docs/GETTING_STARTED.md`, `docs/INSTALLATION.md`, `docs/CONFIGURATION.md`, `docs/ADMINISTRATION_GUIDE.md`, `docs/USER_GUIDE.md`, `docs/SECURITY_OVERVIEW.md`, `docs/TROUBLESHOOTING.md`, `docs/UPGRADE_GUIDE.md`, `docs/RELEASE_NOTES.md`, `docs/BRAND_GUIDELINES.md`, `docs/REPOSITORY_HYGIENE_REPORT.md`, `docs/architecture/**`, `docs/screenshots/**`, `docs/security/**` | **Included in Release** | Productized documentation written for administrators, analysts, and security reviewers. |
| **3. Licensing & Legal Attribution** | `LICENSE`, `THIRD_PARTY_NOTICES.md` | **Included in Release** | MIT License (Mohammad Hossein Sokhanfar) and complete open-source third-party dependency license inventory. |
| **4. Operational Templates & Tooling** | `.env.example`, `scripts/**`, `splunk/TA_SoVaEye_CIM/**` (excluding `local/` & `package/dist/`), `python_cli/**` | **Included in Release** | Zero-secret configuration template, CLI bootstrap, release hygiene manifest verifier, and Splunk CIM add-on sources. |
| **5. Automated Tests & Synthetic Fixtures** | `src/**/*.test.ts`, `src/simulation/fixtures/**` | **Kept in Source Repo; Excluded from Runtime Package (`.npmignore`)** | Preserved in source repository for CI and regression verification (`629+` tests); excluded from runtime-only package archives. |
| **6. Build Output & Local Release Manifests** | `dist/`, `release/` | **Generated at Build Time (`.gitignore`)** | Reproducibly generated via `npm run build` and `npm run release:manifest -- --write`. |
| **7. Runtime Data, Secrets & Logs** | `.env`, `.env.local`, `.env.production`, `data/`, `*.sqlite*`, `*.log` | **Strictly Excluded (`.gitignore` & `.npmignore`)** | Runtime databases, backups, and secret material are never committed or shipped in release bundles. |
| **8. Temporary / Obsolete Artifacts** | temporary scratch assets, `.playwright-cli/`, `tmp/`, `.DS_Store`, `.vscode/`, `.idea/` | **Removed / Ignored** | Temporary scratch files removed from repository; tooling scratch folders excluded in `.gitignore` and `.npmignore`. |

---

## 2. Hygiene Actions Performed

1. **Removed Unreferenced Temporary Artifacts:**
   - Deleted 3 unreferenced temporary paste files from `public/assets/` so Vite never copies non-product files into `dist/`.
2. **Removed Non-Product Branding & Outdated Identifiers:**
   - Updated `package.json` from placeholder `react-example` (`0.0.0`) to `sovaeye-enterprise` (`1.0.0`), `author: "Mohammad Hossein Sokhanfar"`, `license: "MIT"`, and Node `>=22.0.0` engine requirement.
   - Replaced the generic build `'User-Agent'` in `src/ai/providerRuntime.ts` with `'User-Agent': 'SoVaEye/1.0.0'`.
   - Replaced all user-facing internal development stage/phase references (`Stage 7A`, `Stage 8A`, `Stage 8O-A`, `Stage 8O-C Phase D`, `Stage 8P`, `Stage 9A`, `Stage 9G`, `Stage 9K`) across UI components and `.env.example` comments with clean product terminology.
3. **Added Legal, Release & Packaging Controls:**
   - Added `LICENSE` (MIT), `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, and `.npmignore`.
   - Hardened `.gitignore` to block `.playwright-cli/`, `release/`, archives, and IDE folders while keeping `.env.example` tracked.
   - Added `scripts/prepare-release-manifest.ts` (`npm run release:manifest`) to validate required files, verify absence of forbidden paths/secrets, and compute real SHA-256 checksums for built artifacts without fabricating cryptographic signatures or external provenance.

---

## 3. Automated Hygiene Verification

Run the release hygiene check after building (`npm run build`):

```bash
npm run release:manifest
```

To also emit a local unsigned checksum manifest into `release/` (git-ignored):

```bash
npm run release:manifest -- --write
```
