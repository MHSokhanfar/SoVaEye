# Release Signing & Verification Guide

> **Current Signing Status:** All locally staged release candidates (`release/v1.0.1-rc2/`, `release/v1.0.1-rc3/`, and `release/v1.0.1-rc4/`) are **UNSIGNED** and **UNPUBLISHED**. No maintainer GPG private key or Sigstore OIDC identity is available in the build environment, and no temporary or fabricated keys were generated. Official detached signatures must be produced offline by the maintainer prior to external publication.

---

## 1. Signing Evaluation: OpenPGP (GPG) vs. Sigstore Cosign

| Criterion | Detached OpenPGP / GPG (`.asc`) | Sigstore Cosign (`sign-blob`) |
| :--- | :--- | :--- |
| **Best Fit** | Air-gapped enterprise verification using a pinned maintainer public key | Public GitHub Releases with Rekor transparency log verification |
| **Private Key Custody** | Hardware token (YubiKey / Nitrokey OpenPGP card) or offline air-gapped workstation | Keyless OIDC bound to maintainer GitHub identity (or hardware-backed Cosign key) |
| **Repository Helper** | `scripts/sign-release.sh sign-gpg` / `verify-gpg` | `scripts/sign-release.sh sign-cosign` / `verify-cosign` |

---

## 2. Key Ownership & Private Key Protection

1. **Key Ownership:** Release signing keys are owned and controlled exclusively by **Mohammad Hossein Sokhanfar** (`@MHSokhanfar`). Publish the key fingerprint in `SECURITY.md` and release notes once created.
2. **Primary / Subkey Separation (GPG):** Keep the primary certification key offline (`Ed25519` or `RSA-4096`) and store a time-bounded signing subkey (`[S]`, 1–2 year validity) on a hardware token.
3. **Strict Prohibition:** Never commit private keys, GPG keyrings, passphrases, or `.pem` private keys to Git (excluded in `.gitignore` and `.npmignore` and blocked by CI secret checks). Never store long-lived release signing keys in untrusted CI runners.

---

## 3. Release Checksum Verification (Always Available)

```bash
cd release/v1.0.1-rc4
sha256sum -c SHA256SUMS.txt

mkdir -p /tmp/sovaeye-verify
tar -xzf sovaeye-1.0.1.tar.gz -C /tmp/sovaeye-verify
(cd /tmp/sovaeye-verify/sovaeye-1.0.1 && sha256sum -c SHA256SUMS.txt)
```

---

## 4. Signature Generation (Maintainer Procedure)

`scripts/sign-release.sh` signs `SHA256SUMS.txt`, `sovaeye-*.tar.gz`, and `sovaeye-*.cdx.json` inside `<release-dir>`.

### Option A — Detached GPG Signatures

```bash
./scripts/sign-release.sh sign-gpg release/v1.0.1-rc4 <MAINTAINER_GPG_KEY_FINGERPRINT>
```

Verify:

```bash
./scripts/sign-release.sh verify-gpg release/v1.0.1-rc4
```

### Option B — Sigstore Cosign Blob Signatures

```bash
./scripts/sign-release.sh sign-cosign release/v1.0.1-rc4
```

Verify:

```bash
./scripts/sign-release.sh verify-cosign \
  release/v1.0.1-rc4 \
  "<maintainer-oidc-identity>" \
  "https://github.com/login/oauth"
```

---

## 5. Key Rotation & Revocation Policy

- **Scheduled Rotation:** Rotate GPG signing subkeys every **12–24 months** before expiration; publish updated public keys signed by the offline primary key and retain historical keys for verifying prior releases.
- **Emergency Revocation:** Pre-generate an offline revocation certificate (`gpg --output revocation.asc --gen-revoke <KEY_ID>`) and store it offline. If a key is lost or compromised, publish the revocation to OpenPGP keyservers and `SECURITY.md`, issue a GitHub Security Advisory, and re-sign verified deterministic release artifacts under a fresh keypair.
