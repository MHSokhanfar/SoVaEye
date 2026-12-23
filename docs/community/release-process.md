# Reproducible Release & Supply-Chain Process

SoVaEye follows a transparent, reproducible, audit-friendly release engineering workflow. **Historical release artifacts (`v1.0.0`, `v1.0.1-rc1`, `v1.0.1-rc2`) are never overwritten or silently replaced.**

---

## 1. Mandatory Release Artifact Bundle

Every release or release candidate is generated into a distinct directory (`release/<candidate-id>/`) containing:

1. **Reproducible Source & Built Archive (`sovaeye-<version>.tar.gz`):** Deterministic sorted tar with `--numeric-owner --owner=0 --group=0` and `GZIP=-n`, excluding `.env`, `data/`, `node_modules/`, `.playwright-cli/`, and private test secrets.
2. **CycloneDX 1.5 SBOM (`sovaeye-<version>.cdx.json`):** Generated and validated from resolved lockfile dependencies (`npm run release:sbom`).
3. **Inner & Top-Level SHA-256 Checksum Manifests (`SHA256SUMS.txt`):** Covering every file inside the archive and both top-level release artifacts.
4. **Release Build Metadata (`sovaeye-<version>-release-summary.json`):** Exact byte sizes, SHA-256 digests, component count, inner file count, signature status, and extraction verification status.
5. **Accompanying Documentation:** Updated `CHANGELOG.md`, `ROADMAP.md`, known limitations, supported platform matrix, dependency audit result, and test pass counts.

---

## 2. Local Release Candidate Build Steps

```bash
# 1. Verify TypeScript, full automated tests, and dependency audit
npm run lint
./node_modules/.bin/tsx --test $(find src -name '*.test.ts' | sort)
bun audit

# 2. Build production bundle and verify repository hygiene
npm run build
npm run release:manifest

# 3. Package into a DISTINCT candidate directory (never overwrite prior RCs)
./node_modules/.bin/tsx scripts/build-release-package.ts --out-dir release/v1.0.1-rc3

# 4. Verify checksums independently
(cd release/v1.0.1-rc3 && sha256sum -c SHA256SUMS.txt)
```

---

## 3. Cryptographic Signing Evaluation (GPG & Sigstore/Cosign)

A signing helper script (`scripts/sign-release.sh`) and verification guide (`docs/release/SIGNING_AND_VERIFICATION_GUIDE.md`) are prepared in the repository supporting:
- **Detached OpenPGP/GPG Signatures:** `gpg --armor --detach-sign release/<rc>/SHA256SUMS.txt` (ideal for air-gapped enterprise verification with pinned maintainer public key).
- **Sigstore Cosign Blob Signing:** Keyless OIDC or hardware-backed key signing of `SHA256SUMS.txt` and `sovaeye-<version>.cdx.json` for GitHub Releases transparency logs.

> **Publication Guardrail:** Signatures, Git tags, and external GitHub Releases are **only** created by an authorized maintainer after explicit release sign-off — never automatically from untrusted pull requests or unapproved branches.
