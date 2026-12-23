import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  collectReleasePackageFiles,
  generateCycloneDxSbom,
  sha256FileHex,
  validateCycloneDxSbom,
  verifyChecksumManifest,
  type RootPackageJson,
} from '../src/ops/releaseEngineering.ts';

const ROOT = process.cwd();

function getArgValue(flag: string): string | null {
  const idx = process.argv.indexOf(flag);
  if (idx >= 0 && idx + 1 < process.argv.length) {
    return process.argv[idx + 1];
  }
  return null;
}

function main(): void {
  const rootPkg = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')
  ) as RootPackageJson;

  const distDir = path.join(ROOT, 'dist');
  if (!fs.existsSync(distDir) || !fs.existsSync(path.join(distDir, 'index.html'))) {
    console.error('Missing production build output in dist/. Run `npm run build` first.');
    process.exit(1);
  }

  const version = rootPkg.version;
  const packageFolderName = `sovaeye-${version}`;
  const outDirArg = getArgValue('--out-dir');
  const releaseDir = outDirArg ? path.resolve(ROOT, outDirArg) : path.join(ROOT, 'release');
  const relReleaseDir = path.relative(ROOT, releaseDir).replace(/\\/g, '/') || 'release';
  fs.mkdirSync(releaseDir, { recursive: true });
  const stageDir = path.join(releaseDir, packageFolderName);
  const tarballPath = path.join(releaseDir, `${packageFolderName}.tar.gz`);
  const sbomFilename = `${packageFolderName}.cdx.json`;

  // Clean previous local release staging directory
  fs.rmSync(stageDir, { recursive: true, force: true });
  fs.mkdirSync(stageDir, { recursive: true });

  // 1. Collect deterministic release files (excluding tests, secrets, runtime data, internal stage reports)
  const relFiles = collectReleasePackageFiles(ROOT);
  for (const rel of relFiles) {
    const srcAbs = path.join(ROOT, rel);
    const destAbs = path.join(stageDir, rel);
    fs.mkdirSync(path.dirname(destAbs), { recursive: true });
    fs.copyFileSync(srcAbs, destAbs);
  }

  // 2. Generate and embed verified CycloneDX 1.5 SBOM
  const sbom = generateCycloneDxSbom(ROOT);
  const sbomValidation = validateCycloneDxSbom(sbom, rootPkg);
  if (!sbomValidation.valid) {
    console.error('SBOM validation failed:', sbomValidation.errors);
    process.exit(1);
  }
  const sbomJson = `${JSON.stringify(sbom, null, 2)}\n`;
  const sbomInStage = path.join(stageDir, sbomFilename);
  const sbomInRelease = path.join(releaseDir, sbomFilename);
  fs.writeFileSync(sbomInStage, sbomJson, 'utf8');
  fs.writeFileSync(sbomInRelease, sbomJson, 'utf8');

  // 3. Generate inner SHA256SUMS.txt covering every file inside the release package
  const stagedFiles = [...relFiles, sbomFilename].sort();
  const innerChecksumLines = stagedFiles.map((rel) => {
    const hash = sha256FileHex(path.join(stageDir, rel));
    return `${hash}  ${rel}`;
  });
  const innerChecksumsText = `${innerChecksumLines.join('\n')}\n`;
  fs.writeFileSync(path.join(stageDir, 'SHA256SUMS.txt'), innerChecksumsText, 'utf8');

  // Verify inner checksums before archiving
  const innerCheck = verifyChecksumManifest(stageDir, innerChecksumsText);
  if (!innerCheck.valid) {
    console.error('Inner release package checksum verification failed:', innerCheck.errors);
    process.exit(1);
  }

  // 4. Create reproducible gzipped tarball (sorted order, normalized ownership & gzip header)
  const fileListPath = path.join(releaseDir, '.tar-files.tmp');
  const archiveEntries = [...stagedFiles, 'SHA256SUMS.txt']
    .sort()
    .map((rel) => `${packageFolderName}/${rel}`);
  fs.writeFileSync(fileListPath, `${archiveEntries.join('\n')}\n`, 'utf8');
  try {
    execFileSync(
      'tar',
      [
        '--numeric-owner',
        '--owner=0',
        '--group=0',
        '-czf',
        tarballPath,
        '-C',
        releaseDir,
        '-T',
        fileListPath,
      ],
      { stdio: 'pipe', env: { ...process.env, GZIP: '-n' } }
    );
  } finally {
    fs.rmSync(fileListPath, { force: true });
  }

  // 5. Generate top-level release artifact checksums
  const tarballSha256 = sha256FileHex(tarballPath);
  const sbomSha256 = sha256FileHex(sbomInRelease);
  const tarballBytes = fs.statSync(tarballPath).size;
  const sbomBytes = fs.statSync(sbomInRelease).size;

  const topChecksumsText = [
    `${tarballSha256}  ${packageFolderName}.tar.gz`,
    `${sbomSha256}  ${sbomFilename}`,
  ].join('\n') + '\n';
  fs.writeFileSync(path.join(releaseDir, 'SHA256SUMS.txt'), topChecksumsText, 'utf8');

  // 6. Independent end-to-end extraction and verification in isolated temporary directory
  const tmpVerifyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-release-verify-'));
  try {
    const topVerify = verifyChecksumManifest(releaseDir, topChecksumsText);
    if (!topVerify.valid) {
      throw new Error(`Top-level checksum check failed: ${topVerify.errors.join('; ')}`);
    }
    execFileSync('tar', ['-xzf', tarballPath, '-C', tmpVerifyDir], { stdio: 'pipe' });
    const extractedRoot = path.join(tmpVerifyDir, packageFolderName);
    const extractedManifest = fs.readFileSync(path.join(extractedRoot, 'SHA256SUMS.txt'), 'utf8');
    const extractedCheck = verifyChecksumManifest(extractedRoot, extractedManifest);
    if (!extractedCheck.valid) {
      throw new Error(`Extracted archive checksum check failed: ${extractedCheck.errors.join('; ')}`);
    }

    // Verify excluded artifacts did not leak into tarball
    const forbiddenChecks = ['.env', 'data', 'node_modules', '.playwright-cli'];
    for (const forbidden of forbiddenChecks) {
      if (fs.existsSync(path.join(extractedRoot, forbidden))) {
        throw new Error(`Forbidden artifact found in extracted archive: ${forbidden}`);
      }
    }
  } finally {
    fs.rmSync(tmpVerifyDir, { recursive: true, force: true });
  }

  const summary = {
    product: 'SoVaEye',
    version,
    author: typeof rootPkg.author === 'string' ? rootPkg.author : 'Mohammad Hossein Sokhanfar',
    deploymentClassification: 'Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL',
    signatureStatus: 'unsigned-local-release-package',
    publishedExternally: false,
    artifacts: {
      tarball: {
        path: `${relReleaseDir}/${packageFolderName}.tar.gz`,
        bytes: tarballBytes,
        sha256: tarballSha256,
      },
      sbom: {
        path: `${relReleaseDir}/${sbomFilename}`,
        bytes: sbomBytes,
        sha256: sbomSha256,
        components: sbomValidation.stats.totalComponents,
      },
      checksums: {
        path: `${relReleaseDir}/SHA256SUMS.txt`,
        innerVerifiedFiles: innerCheck.checkedCount,
      },
    },
    extractionVerification: 'passed',
  };

  fs.writeFileSync(
    path.join(releaseDir, `${packageFolderName}-release-summary.json`),
    `${JSON.stringify(summary, null, 2)}\n`,
    'utf8'
  );
  console.log(JSON.stringify(summary, null, 2));
}

main();
