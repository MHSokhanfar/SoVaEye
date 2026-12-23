#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# SoVaEye Detached Release Signing & Verification Helper
# Supports GPG (--gpg) and Sigstore Cosign (--cosign).
# NEVER commits, stores, or embeds private signing keys in this repository.
# ==============================================================================

usage() {
  cat <<'EOF'
Usage:
  scripts/sign-release.sh sign-gpg <release-dir> <gpg-key-id>
  scripts/sign-release.sh verify-gpg <release-dir>
  scripts/sign-release.sh sign-cosign <release-dir>
  scripts/sign-release.sh verify-cosign <release-dir> <certificate-identity> <certificate-oidc-issuer>

Targets signed inside <release-dir>:
  - SHA256SUMS.txt
  - sovaeye-*.tar.gz
  - sovaeye-*.cdx.json
EOF
}

if [[ $# -lt 2 ]]; then
  usage
  exit 1
fi

MODE="$1"
RELEASE_DIR="$2"

if [[ ! -d "$RELEASE_DIR" ]]; then
  echo "Error: release directory not found: $RELEASE_DIR" >&2
  exit 1
fi

collect_targets() {
  local dir="$1"
  local targets=()
  [[ -f "$dir/SHA256SUMS.txt" ]] && targets+=("$dir/SHA256SUMS.txt")
  for f in "$dir"/sovaeye-*.tar.gz "$dir"/sovaeye-*.cdx.json; do
    [[ -f "$f" ]] && targets+=("$f")
  done
  if [[ ${#targets[@]} -eq 0 ]]; then
    echo "Error: no release artifacts found in $dir" >&2
    exit 1
  fi
  printf '%s\n' "${targets[@]}"
}

case "$MODE" in
  sign-gpg)
    if [[ $# -lt 3 ]]; then
      echo "Error: missing <gpg-key-id>" >&2
      usage
      exit 1
    fi
    KEY_ID="$3"
    command -v gpg >/dev/null 2>&1 || { echo "Error: gpg is not installed." >&2; exit 1; }
    while IFS= read -r file; do
      gpg --armor --detach-sign --digest-algo SHA256 --local-user "$KEY_ID" --output "${file}.asc" "$file"
      echo "Signed: ${file}.asc"
    done < <(collect_targets "$RELEASE_DIR")
    ;;

  verify-gpg)
    command -v gpg >/dev/null 2>&1 || { echo "Error: gpg is not installed." >&2; exit 1; }
    while IFS= read -r file; do
      sig="${file}.asc"
      [[ -f "$sig" ]] || { echo "Error: missing signature $sig" >&2; exit 1; }
      gpg --verify "$sig" "$file"
    done < <(collect_targets "$RELEASE_DIR")
    (cd "$RELEASE_DIR" && sha256sum -c SHA256SUMS.txt)
    echo "All GPG detached signatures and SHA-256 checksums verified."
    ;;

  sign-cosign)
    command -v cosign >/dev/null 2>&1 || { echo "Error: cosign is not installed." >&2; exit 1; }
    while IFS= read -r file; do
      cosign sign-blob --yes --output-signature "${file}.sig" --output-certificate "${file}.pem" "$file"
      echo "Signed (Cosign): ${file}.sig + ${file}.pem"
    done < <(collect_targets "$RELEASE_DIR")
    ;;

  verify-cosign)
    if [[ $# -lt 4 ]]; then
      echo "Error: missing <certificate-identity> and <certificate-oidc-issuer>" >&2
      usage
      exit 1
    fi
    IDENTITY="$3"
    ISSUER="$4"
    command -v cosign >/dev/null 2>&1 || { echo "Error: cosign is not installed." >&2; exit 1; }
    while IFS= read -r file; do
      cosign verify-blob \
        --signature "${file}.sig" \
        --certificate "${file}.pem" \
        --certificate-identity "$IDENTITY" \
        --certificate-oidc-issuer "$ISSUER" \
        "$file"
    done < <(collect_targets "$RELEASE_DIR")
    (cd "$RELEASE_DIR" && sha256sum -c SHA256SUMS.txt)
    echo "All Cosign signatures and SHA-256 checksums verified."
    ;;

  *)
    usage
    exit 1
    ;;
esac
