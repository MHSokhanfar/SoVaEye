import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

interface ChecksumEntry {
  readonly path: string;
  readonly bytes: number;
  readonly sha256: string;
}

interface HygieneViolation {
  readonly severity: 'error' | 'warning';
  readonly rule: string;
  readonly path: string;
  readonly detail: string;
}

const ROOT = process.cwd();

const REQUIRED_RELEASE_FILES = [
  'package.json',
  'LICENSE',
  'THIRD_PARTY_NOTICES.md',
  'README.md',
  'CHANGELOG.md',
  '.env.example',
  'index.html',
  'server.ts',
  'public/favicon.svg',
  'public/brand/sovaeye-mark.svg',
  'public/brand/sovaeye-logo-light.svg',
  'public/brand/sovaeye-logo-dark.svg',
  'docs/BRAND_GUIDELINES.md',
  'docs/GETTING_STARTED.md',
  'docs/INSTALLATION.md',
  'docs/CONFIGURATION.md',
  'docs/ADMINISTRATION_GUIDE.md',
  'docs/USER_GUIDE.md',
  'docs/SECURITY_OVERVIEW.md',
  'docs/TROUBLESHOOTING.md',
  'docs/UPGRADE_GUIDE.md',
  'docs/RELEASE_NOTES.md',
  'docs/REPOSITORY_HYGIENE_REPORT.md',
  'docs/architecture/PRODUCT_ARCHITECTURE.md',
  'docs/delivery/CUSTOMER_DEPLOYMENT_GUIDE.md',
  'docs/delivery/PRE_INSTALLATION_CHECKLIST.md',
  'docs/delivery/SECURE_INSTALLATION_CHECKLIST.md',
  'docs/delivery/POST_INSTALLATION_VERIFICATION.md',
  'docs/delivery/BACKUP_RESTORE_VALIDATION.md',
  'docs/delivery/UPGRADE_AND_ROLLBACK_PROCEDURE.md',
  'docs/delivery/INCIDENT_AND_TROUBLESHOOTING_GUIDE.md',
  'docs/delivery/KNOWN_LIMITATIONS_AND_RESIDUAL_RISKS.md',
  'docs/delivery/ADMINISTRATOR_HANDOVER_CHECKLIST.md',
  'CONTRIBUTING.md',
  'SECURITY.md',
  'CODE_OF_CONDUCT.md',
  'SUPPORT.md',
  'ROADMAP.md',
  '.github/workflows/ci.yml',
  '.github/workflows/release-verification.yml',
  'docs/community/release-process.md',
  'docs/community/open-source-readiness-report.md',
  'docs/release/SBOM_GENERATION_AND_VERIFICATION.md',
  'docs/release/SIGNING_AND_VERIFICATION_GUIDE.md',
  'scripts/generate-sbom.ts',
  'scripts/build-release-package.ts',
  'scripts/sign-release.sh',
] as const;

const FORBIDDEN_RELEASE_PATHS = [
  '.env',
  '.env.local',
  '.env.production',
  '.playwright-cli',
] as const;

const SECRET_PATTERNS: ReadonlyArray<{ readonly name: string; readonly regex: RegExp }> = [
  {
    name: 'Private Key Block',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{32,}/,
  },
  { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'GitHub PAT', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/ },
  { name: 'Slack Bot/User Token', regex: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/ },
  { name: 'OpenAI Secret Key', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/ },
];

const TEXT_SCAN_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.mjs',
  '.cjs',
  '.json',
  '.md',
  '.yml',
  '.yaml',
  '.html',
  '.css',
  '.svg',
  '.sh',
  '.py',
]);

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'data',
  'release',
  '.playwright-cli',
  'coverage',
]);

function sha256File(absPath: string): ChecksumEntry {
  const data = fs.readFileSync(absPath);
  const hash = crypto.createHash('sha256').update(data).digest('hex');
  return {
    path: path.relative(ROOT, absPath).replace(/\\/g, '/'),
    bytes: data.byteLength,
    sha256: hash,
  };
}

function walkFiles(dir: string, out: string[], skipSet: ReadonlySet<string>): void {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (skipSet.has(entry.name)) continue;
      walkFiles(abs, out, skipSet);
    } else if (entry.isFile()) {
      out.push(abs);
    }
  }
}

function main(): void {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as {
    name: string;
    version: string;
    author?: string;
    license?: string;
  };

  const violations: HygieneViolation[] = [];

  const requiredFiles: readonly string[] = [
    ...REQUIRED_RELEASE_FILES,
    `docs/release/sovaeye-${pkg.version}.cdx.json`,
  ];

  for (const rel of requiredFiles) {
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) {
      violations.push({
        severity: 'error',
        rule: 'required-file-missing',
        path: rel,
        detail: 'Required release or documentation file is missing.',
      });
    }
  }

  for (const rel of FORBIDDEN_RELEASE_PATHS) {
    const abs = path.join(ROOT, rel);
    if (fs.existsSync(abs)) {
      violations.push({
        severity: 'error',
        rule: 'forbidden-artifact-present',
        path: rel,
        detail: 'Temporary, secret, or non-release path exists in workspace.',
      });
    }
  }

  // Scan tracked source & documentation files for accidental secrets
  const scanFiles: string[] = [];
  walkFiles(ROOT, scanFiles, SKIP_DIRS);
  for (const abs of scanFiles) {
    const rel = path.relative(ROOT, abs).replace(/\\/g, '/');
    if (rel === 'scripts/prepare-release-manifest.ts') continue;
    if (rel.endsWith('.test.ts') || rel.endsWith('.test.tsx')) continue;
    if (/(?:^|\/)tests\/test_[^/]+\.py$/.test(rel)) continue;
    if (rel.startsWith('src/infrastructure/simulation/')) continue;
    const ext = path.extname(abs).toLowerCase();
    if (!TEXT_SCAN_EXTENSIONS.has(ext)) continue;
    const stat = fs.statSync(abs);
    if (stat.size > 2 * 1024 * 1024) continue;
    const content = fs.readFileSync(abs, 'utf8');
    for (const pattern of SECRET_PATTERNS) {
      if (pattern.regex.test(content)) {
        violations.push({
          severity: 'error',
          rule: 'potential-secret-detected',
          path: rel,
          detail: `Matched secret pattern: ${pattern.name}`,
        });
      }
    }
  }

  // Verify dist/ build output exists and compute real SHA-256 checksums
  const distDir = path.join(ROOT, 'dist');
  const distFiles: string[] = [];
  if (fs.existsSync(distDir)) {
    walkFiles(distDir, distFiles, new Set());
    distFiles.sort();
  } else {
    violations.push({
      severity: 'warning',
      rule: 'dist-not-built',
      path: 'dist/',
      detail: 'Run `npm run build` prior to generating distribution checksums.',
    });
  }

  const checksums: ChecksumEntry[] = [];
  for (const rel of requiredFiles) {
    const abs = path.join(ROOT, rel);
    if (fs.existsSync(abs)) {
      checksums.push(sha256File(abs));
    }
  }
  for (const abs of distFiles) {
    checksums.push(sha256File(abs));
  }

  const manifest = {
    product: 'SoVaEye',
    packageName: pkg.name,
    version: pkg.version,
    author: pkg.author ?? 'Mohammad Hossein Sokhanfar',
    license: pkg.license ?? 'MIT',
    deploymentClassification: 'Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL',
    externalVendorValidation: '0/11',
    generatedAt: new Date().toISOString(),
    releasePublishedExternally: false,
    signatureStatus: 'unsigned-local-checksum-manifest',
    fileCount: checksums.length,
    hygieneStatus: violations.some((v) => v.severity === 'error') ? 'failed' : 'passed',
    violations,
    checksums,
  };

  const writeManifest = process.argv.includes('--write');
  if (writeManifest) {
    const outDir = path.join(ROOT, 'release');
    fs.mkdirSync(outDir, { recursive: true });
    const manifestPath = path.join(outDir, `sovaeye-${pkg.version}-manifest.json`);
    fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    const shaLines = checksums.map((c) => `${c.sha256}  ${c.path}`).join('\n');
    fs.writeFileSync(path.join(outDir, `sovaeye-${pkg.version}-SHA256SUMS.txt`), `${shaLines}\n`, 'utf8');
    console.log(`Wrote local release manifest to ${path.relative(ROOT, manifestPath)}`);
  }

  console.log(
    JSON.stringify(
      {
        product: manifest.product,
        version: manifest.version,
        author: manifest.author,
        hygieneStatus: manifest.hygieneStatus,
        checkedFiles: checksums.length,
        distArtifacts: distFiles.length,
        errorCount: violations.filter((v) => v.severity === 'error').length,
        warningCount: violations.filter((v) => v.severity === 'warning').length,
        violations,
      },
      null,
      2
    )
  );

  if (manifest.hygieneStatus === 'failed') {
    process.exitCode = 1;
  }
}

main();
