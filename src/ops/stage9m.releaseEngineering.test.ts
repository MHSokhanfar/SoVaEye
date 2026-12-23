import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  buildNpmPurl,
  collectReleasePackageFiles,
  extractPackageLicense,
  generateCycloneDxSbom,
  parseBunLockIntegrityMap,
  sha256FileHex,
  validateCycloneDxSbom,
  verifyChecksumManifest,
  type RootPackageJson,
} from './releaseEngineering.ts';

const REPO_ROOT = process.cwd();

describe('Stage 9M Release Engineering — SBOM, Packaging & Checksum Integrity', () => {
  it('encodes scoped and unscoped npm Package URLs per purl specification', () => {
    assert.equal(buildNpmPurl('express', '4.21.2'), 'pkg:npm/express@4.21.2');
    assert.equal(buildNpmPurl('@google/genai', '3.6.1'), 'pkg:npm/%40google/genai@3.6.1');
  });

  it('parses real bun.lock SHA-512 integrity hashes without trailing-comma failures', () => {
    const sample = `{
      "lockfileVersion": 2,
      "packages": {
        "express": ["express@4.21.2", "", {}, "sha512-${Buffer.alloc(64, 0xab).toString('base64')}"],
      },
    }`;
    const map = parseBunLockIntegrityMap(sample);
    assert.equal(map.size, 1);
    assert.equal(map.get('express@4.21.2'), 'ab'.repeat(64));
  });

  it('extracts SPDX strings, dual-license expressions, and returns null when undeclared', () => {
    assert.deepEqual(extractPackageLicense({ license: 'MIT' }), {
      label: 'MIT',
      entries: [{ license: { id: 'MIT' } }],
    });
    assert.deepEqual(extractPackageLicense({ license: '(MIT OR GPL-3.0-or-later)' }), {
      label: '(MIT OR GPL-3.0-or-later)',
      entries: [{ expression: '(MIT OR GPL-3.0-or-later)' }],
    });
    assert.equal(extractPackageLicense({}), null);
  });

  it('generates and validates a real CycloneDX 1.5 SBOM covering direct and transitive dependencies', () => {
    const rootPkg = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')
    ) as RootPackageJson;
    const sbom = generateCycloneDxSbom(REPO_ROOT, { timestamp: '2026-12-19T00:00:00.000Z' });
    const validation = validateCycloneDxSbom(sbom, rootPkg);

    assert.equal(validation.valid, true, `Expected valid SBOM, got errors: ${validation.errors.join('; ')}`);
    assert.equal(sbom.bomFormat, 'CycloneDX');
    assert.equal(sbom.specVersion, '1.5');
    assert.equal(sbom.metadata.component.name, 'sovaeye-enterprise');
    assert.equal(sbom.metadata.component.version, rootPkg.version);
    assert.ok(validation.stats.directRuntimeCount >= 18);
    assert.ok(validation.stats.directDevCount >= 9);
    assert.ok(validation.stats.transitiveCount > 50, 'Expected transitive dependencies in SBOM');
    assert.ok(validation.stats.hashedComponentsCount > 50, 'Expected real SHA-512 hashes from bun.lock');
  });

  it('detects missing direct dependencies or broken dependency edges during SBOM validation', () => {
    const rootPkg = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')
    ) as RootPackageJson;
    const sbom = generateCycloneDxSbom(REPO_ROOT);
    const broken = {
      ...sbom,
      dependencies: [
        ...sbom.dependencies,
        { ref: sbom.metadata.component['bom-ref'], dependsOn: ['pkg:npm/nonexistent-pkg@9.9.9'] },
      ],
    };
    const res = validateCycloneDxSbom(broken, rootPkg);
    assert.equal(res.valid, false);
    assert.ok(res.errors.some((e) => e.includes('nonexistent-pkg')));
  });

  it('collects release package files while excluding tests, secrets, runtime DBs, and internal stage docs', () => {
    const files = collectReleasePackageFiles(REPO_ROOT);
    assert.ok(files.includes('package.json'));
    assert.ok(files.includes('LICENSE'));
    assert.ok(files.includes('THIRD_PARTY_NOTICES.md'));
    assert.ok(files.includes('README.md'));
    assert.ok(files.includes('.env.example'));
    assert.ok(files.includes('server.ts'));

    assert.equal(files.some((f) => f.endsWith('.test.ts') || f.endsWith('.test.tsx')), false);
    assert.equal(files.some((f) => f.startsWith('docs/STAGE_')), false);
    assert.equal(files.some((f) => f === '.env' || f.startsWith('data/') || f.endsWith('.sqlite')), false);
    assert.equal(files.some((f) => f.startsWith('node_modules/') || f.startsWith('release/')), false);
  });

  it('verifies valid SHA-256 manifests and rejects tampered files or path traversal', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-sha-test-'));
    try {
      const sampleFile = path.join(tmpDir, 'artifact.txt');
      fs.writeFileSync(sampleFile, 'sovaeye-release-artifact\n', 'utf8');
      const digest = sha256FileHex(sampleFile);

      const ok = verifyChecksumManifest(tmpDir, `${digest}  artifact.txt\n`);
      assert.equal(ok.valid, true);
      assert.equal(ok.checkedCount, 1);

      const tampered = verifyChecksumManifest(tmpDir, `${'0'.repeat(64)}  artifact.txt\n`);
      assert.equal(tampered.valid, false);
      assert.ok(tampered.errors.some((e) => e.includes('SHA-256 mismatch')));

      const traversal = verifyChecksumManifest(tmpDir, `${digest}  ../etc/passwd\n`);
      assert.equal(traversal.valid, false);
      assert.ok(traversal.errors.some((e) => e.includes('unsafe path')));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
