# SBOM Generation & Verification Guide

SoVaEye generates a standards-compliant **CycloneDX 1.5 JSON** Software Bill of Materials (SBOM) directly from `package.json`, `bun.lock`, and installed dependency metadata using `scripts/generate-sbom.ts` and `src/ops/releaseEngineering.ts`.

## Generating the SBOM

```bash
npm run release:sbom
```

Default output path:

```text
docs/release/sovaeye-<version>.cdx.json
```

To write to a custom path:

```bash
./node_modules/.bin/tsx scripts/generate-sbom.ts --out /path/to/sovaeye.cdx.json
```

The release packager (`scripts/build-release-package.ts`) also generates, validates, and embeds the CycloneDX 1.5 SBOM inside the release tarball (`sovaeye-<version>/sovaeye-<version>.cdx.json`) and as a sibling file in the release directory.

## Automated Validation Checks

`validateCycloneDxSbom` (`src/ops/releaseEngineering.ts`) verifies:

- `bomFormat === "CycloneDX"` and `specVersion === "1.5"`
- Valid RFC 4122 URN `serialNumber`
- Root component metadata (`name`, `version`, `MIT` license, `pkg:npm/...` Package URL)
- Complete dependency component inventory (`261` components for `v1.0.1`: `18` direct runtime, `9` direct dev, `234` transitive)
- SHA-512 integrity digests extracted from `bun.lock` (`258` hashed components)
- License declaration completeness (`0` undeclared licenses; dual/copyleft notices aligned with `THIRD_PARTY_NOTICES.md`)

## Independent Verification

Verify the SBOM checksum against a release candidate manifest:

```bash
cd release/v1.0.1-rc4
sha256sum -c SHA256SUMS.txt
```

Inspect SBOM metadata directly with Node.js:

```bash
node -e '
const sbom = JSON.parse(require("node:fs").readFileSync("docs/release/sovaeye-1.0.1.cdx.json", "utf8"));
console.log({
  bomFormat: sbom.bomFormat,
  specVersion: sbom.specVersion,
  root: `${sbom.metadata.component.name}@${sbom.metadata.component.version}`,
  components: sbom.components.length
});
'
```
