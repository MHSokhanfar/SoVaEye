#!/usr/bin/env node
/**
 * Deterministic Splunk Technology Add-on (TA) Packager for TA_SoVaEye_CIM.
 *
 * Produces a reproducible `.tar.gz` archive + `.sha256` checksum file containing
 * strictly allowlisted Splunk runtime files under `TA_SoVaEye_CIM/`:
 *   - default/app.conf
 *   - default/props.conf
 *   - default/eventtypes.conf
 *   - default/tags.conf
 *   - metadata/default.meta
 *   - README/README.md
 *
 * Explicitly excludes `local/`, `tests/`, `package/`, `.env*`, hidden files,
 * build caches, and any credentials or secrets.
 *
 * Usage:
 *   node splunk/TA_SoVaEye_CIM/package/build-ta-package.mjs
 *   node splunk/TA_SoVaEye_CIM/package/build-ta-package.mjs --out-dir /tmp/ta-out
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const TA_ROOT = path.resolve(__dirname, '..');
const DEFAULT_OUT_DIR = path.join(__dirname, 'dist');

/**
 * Strict sorted allowlist of relative files packaged into TA_SoVaEye_CIM-<version>.tar.gz.
 * Any file outside this list (including `local/`, `tests/`, `package/`, `.env`, etc.) is never bundled.
 */
export const ALLOWED_TA_FILES = Object.freeze([
  'README/README.md',
  'default/app.conf',
  'default/eventtypes.conf',
  'default/props.conf',
  'default/tags.conf',
  'metadata/default.meta',
]);

/**
 * Deterministic archive mtime (UTC) so repeated builds produce byte-for-byte
 * identical `.tar.gz` archives and SHA-256 digests.
 */
const DETERMINISTIC_MTIME_UTC = '2026-01-01T00:00:00Z';

const SECRET_LEAK_PATTERNS = [
  /Authorization\s*:\s*Splunk\s+[0-9a-f-]{12,}/i,
  /-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/i,
  /SOVAEYE_[A-Z0-9_]*SECRET[A-Z0-9_]*\s*=\s*\S+/i,
  /hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/i,
];

function parseAppConfMetadata(appConfText) {
  let currentSection = '';
  let packageId = '';
  let version = '';

  for (const rawLine of appConfText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const sectionMatch = /^\[([^\]]+)\]$/.exec(line);
    if (sectionMatch) {
      currentSection = sectionMatch[1].trim();
      continue;
    }
    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;
    const key = line.slice(0, eqIdx).trim();
    const value = line.slice(eqIdx + 1).trim();

    if (currentSection === 'package' && key === 'id') {
      packageId = value;
    } else if (currentSection === 'launcher' && key === 'version') {
      version = value;
    }
  }

  if (!/^[A-Za-z0-9_]+$/.test(packageId)) {
    throw new Error(`Invalid or missing [package] id in default/app.conf: "${packageId}"`);
  }
  if (!/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(version)) {
    throw new Error(`Invalid or missing [launcher] version in default/app.conf: "${version}"`);
  }

  return { packageId, version };
}

function scanTextForSecrets(relativePath, content) {
  for (const pattern of SECRET_LEAK_PATTERNS) {
    if (pattern.test(content)) {
      throw new Error(
        `Refusing to package TA: potential secret/credential pattern matched in "${relativePath}".`
      );
    }
  }
}

function parseCliArgs(argv) {
  let outDir = DEFAULT_OUT_DIR;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--out-dir') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error('Missing value for --out-dir');
      }
      outDir = path.resolve(next);
      i += 1;
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node splunk/TA_SoVaEye_CIM/package/build-ta-package.mjs [--out-dir <dir>]'
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }
  return { outDir };
}

export function buildTaPackage(options = {}) {
  const outDir = path.resolve(options.outDir ?? DEFAULT_OUT_DIR);
  const appConfPath = path.join(TA_ROOT, 'default/app.conf');
  if (!fs.existsSync(appConfPath)) {
    throw new Error(`Required file not found: ${appConfPath}`);
  }

  const appConfContent = fs.readFileSync(appConfPath, 'utf8');
  const { packageId, version } = parseAppConfMetadata(appConfContent);

  // Guard against accidental local/ overrides inside repository
  const localDir = path.join(TA_ROOT, 'local');
  if (fs.existsSync(localDir)) {
    const localEntries = fs.readdirSync(localDir).filter((name) => !name.startsWith('.'));
    if (localEntries.length > 0) {
      console.warn(
        `[TA_SoVaEye_CIM] Note: local/ directory exists (${localEntries.length} entry/entries) and is strictly excluded from package output.`
      );
    }
  }

  const stagingParent = fs.mkdtempSync(path.join(os.tmpdir(), 'ta-sovaeye-cim-stage-'));
  const stagingAppDir = path.join(stagingParent, packageId);

  try {
    fs.mkdirSync(stagingAppDir, { recursive: true, mode: 0o755 });

    const stagedRelPaths = [];
    for (const relPath of ALLOWED_TA_FILES) {
      const srcPath = path.join(TA_ROOT, relPath);
      if (!fs.existsSync(srcPath) || !fs.statSync(srcPath).isFile()) {
        throw new Error(`Allowlisted TA file missing or not a regular file: ${relPath}`);
      }
      const content = fs.readFileSync(srcPath, 'utf8');
      scanTextForSecrets(relPath, content);

      const destPath = path.join(stagingAppDir, relPath);
      fs.mkdirSync(path.dirname(destPath), { recursive: true, mode: 0o755 });
      fs.writeFileSync(destPath, content, { encoding: 'utf8', mode: 0o644 });
      fs.chmodSync(destPath, 0o644);
      stagedRelPaths.push(`${packageId}/${relPath}`);
    }

    fs.mkdirSync(outDir, { recursive: true });
    const archiveFilename = `${packageId}-${version}.tar.gz`;
    const archivePath = path.join(outDir, archiveFilename);
    const checksumPath = `${archivePath}.sha256`;

    // Build deterministic uncompressed tar buffer via GNU tar, then deterministic gzip (-n omits filename & mtime header)
    const tarBuffer = execFileSync(
      'tar',
      [
        '--format=ustar',
        '--sort=name',
        `--mtime=${DETERMINISTIC_MTIME_UTC}`,
        '--owner=0',
        '--group=0',
        '--numeric-owner',
        '-cf',
        '-',
        '-C',
        stagingParent,
        packageId,
      ],
      { maxBuffer: 16 * 1024 * 1024 }
    );

    const gzBuffer = execFileSync('gzip', ['-n', '-9', '-c'], {
      input: tarBuffer,
      maxBuffer: 16 * 1024 * 1024,
    });

    fs.writeFileSync(archivePath, gzBuffer, { mode: 0o644 });
    const sha256 = createHash('sha256').update(gzBuffer).digest('hex');
    fs.writeFileSync(checksumPath, `${sha256}  ${archiveFilename}\n`, {
      encoding: 'utf8',
      mode: 0o644,
    });

    // Post-build verification: inspect archive entries
    const listing = execFileSync('tar', ['-tzf', archivePath], {
      encoding: 'utf8',
    })
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);

    const fileEntries = listing.filter((entry) => !entry.endsWith('/')).sort();
    const expectedEntries = [...stagedRelPaths].sort();

    if (
      fileEntries.length !== expectedEntries.length ||
      fileEntries.some((entry, idx) => entry !== expectedEntries[idx])
    ) {
      throw new Error(
        `Archive verification failed. Expected [${expectedEntries.join(', ')}], got [${fileEntries.join(', ')}].`
      );
    }

    return {
      packageId,
      version,
      archiveFilename,
      archivePath,
      checksumPath,
      sha256,
      sizeBytes: gzBuffer.length,
      entries: fileEntries,
    };
  } finally {
    fs.rmSync(stagingParent, { recursive: true, force: true });
  }
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectRun) {
  try {
    const { outDir } = parseCliArgs(process.argv.slice(2));
    const result = buildTaPackage({ outDir });
    console.log(
      JSON.stringify(
        {
          status: 'ok',
          packageId: result.packageId,
          version: result.version,
          archivePath: result.archivePath,
          checksumPath: result.checksumPath,
          sha256: result.sha256,
          sizeBytes: result.sizeBytes,
          entries: result.entries,
        },
        null,
        2
      )
    );
  } catch (error) {
    console.error(
      `[TA_SoVaEye_CIM] Packaging failed: ${error instanceof Error ? error.message : String(error)}`
    );
    process.exit(1);
  }
}
