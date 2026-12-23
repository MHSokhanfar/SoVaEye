import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface RootPackageJson {
  readonly name: string;
  readonly version: string;
  readonly description?: string;
  readonly author?: string | { readonly name: string };
  readonly license?: string;
  readonly dependencies?: Record<string, string>;
  readonly devDependencies?: Record<string, string>;
}

export interface CycloneDxLicenseEntry {
  readonly license?: { readonly id?: string; readonly name?: string };
  readonly expression?: string;
}

export interface CycloneDxComponent {
  readonly type: 'application' | 'library';
  readonly 'bom-ref': string;
  readonly group?: string;
  readonly name: string;
  readonly version: string;
  readonly description?: string;
  readonly scope: 'required' | 'optional';
  readonly purl: string;
  readonly licenses?: readonly CycloneDxLicenseEntry[];
  readonly hashes?: ReadonlyArray<{ readonly alg: 'SHA-512' | 'SHA-256'; readonly content: string }>;
  readonly externalReferences?: ReadonlyArray<{
    readonly type: 'website' | 'vcs';
    readonly url: string;
  }>;
  readonly properties?: ReadonlyArray<{ readonly name: string; readonly value: string }>;
}

export interface CycloneDxDependencyNode {
  readonly ref: string;
  readonly dependsOn: readonly string[];
}

export interface CycloneDxBom {
  readonly bomFormat: 'CycloneDX';
  readonly specVersion: '1.5';
  readonly serialNumber: string;
  readonly version: number;
  readonly metadata: {
    readonly timestamp: string;
    readonly tools: {
      readonly components: ReadonlyArray<{
        readonly type: 'application';
        readonly name: string;
        readonly version: string;
        readonly author: string;
      }>;
    };
    readonly authors: ReadonlyArray<{ readonly name: string }>;
    readonly component: {
      readonly type: 'application';
      readonly 'bom-ref': string;
      readonly name: string;
      readonly version: string;
      readonly description?: string;
      readonly purl: string;
      readonly licenses: readonly CycloneDxLicenseEntry[];
    };
    readonly properties: ReadonlyArray<{ readonly name: string; readonly value: string }>;
  };
  readonly components: readonly CycloneDxComponent[];
  readonly dependencies: readonly CycloneDxDependencyNode[];
}

export interface SbomValidationSummary {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly warnings: readonly string[];
  readonly stats: {
    readonly totalComponents: number;
    readonly directRuntimeCount: number;
    readonly directDevCount: number;
    readonly transitiveCount: number;
    readonly hashedComponentsCount: number;
    readonly dependencyEdgesCount: number;
    readonly licenseHistogram: Record<string, number>;
    readonly dualOrCopyleftPackages: ReadonlyArray<{
      readonly name: string;
      readonly version: string;
      readonly license: string;
    }>;
    readonly undeclaredLicensePackages: readonly string[];
  };
}

export interface ChecksumVerificationResult {
  readonly valid: boolean;
  readonly checkedCount: number;
  readonly errors: readonly string[];
}

/**
 * Builds a canonical Package URL (purl) for an npm package.
 */
export function buildNpmPurl(name: string, version: string): string {
  const encodedName = name.startsWith('@')
    ? `%40${name.slice(1).split('/').map(encodeURIComponent).join('/')}`
    : encodeURIComponent(name);
  return `pkg:npm/${encodedName}@${encodeURIComponent(version)}`;
}

/**
 * Parses a bun.lock JSONC file and returns a map of "name@version" -> hex SHA-512 hash.
 * Uses a string-aware trailing-comma stripper rather than unsafe evaluation.
 */
export function parseBunLockIntegrityMap(bunLockContent: string): Map<string, string> {
  const cleaned = stripJsonTrailingCommas(bunLockContent);
  const parsed = JSON.parse(cleaned) as {
    packages?: Record<string, readonly unknown[]>;
  };

  const result = new Map<string, string>();
  const packages = parsed.packages ?? {};
  for (const tuple of Object.values(packages)) {
    if (!Array.isArray(tuple) || tuple.length < 4) continue;
    const descriptor = tuple[0];
    const integrity = tuple[3];
    if (typeof descriptor !== 'string' || typeof integrity !== 'string') continue;
    if (!integrity.startsWith('sha512-')) continue;
    const rawHex = Buffer.from(integrity.slice('sha512-'.length), 'base64').toString('hex');
    if (rawHex.length === 128) {
      result.set(descriptor, rawHex);
    }
  }
  return result;
}

function stripJsonTrailingCommas(input: string): string {
  let out = '';
  let inString = false;
  let escaped = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === ',') {
      let j = i + 1;
      while (j < input.length && /\s/.test(input[j])) j++;
      if (input[j] === '}' || input[j] === ']') {
        continue;
      }
    }

    out += ch;
  }
  return out;
}

/**
 * Extracts a normalized license representation directly from package.json metadata.
 * Never fabricates licenses; returns null if undeclared.
 */
export function extractPackageLicense(pkg: Record<string, unknown>): {
  readonly label: string;
  readonly entries: readonly CycloneDxLicenseEntry[];
} | null {
  const rawLicense = pkg.license;
  if (typeof rawLicense === 'string' && rawLicense.trim().length > 0) {
    const clean = rawLicense.trim();
    if (clean.startsWith('(') || /\s+(?:OR|AND)\s+/.test(clean)) {
      return { label: clean, entries: [{ expression: clean }] };
    }
    return { label: clean, entries: [{ license: { id: clean } }] };
  }

  if (rawLicense && typeof rawLicense === 'object' && 'type' in rawLicense) {
    const typeVal = (rawLicense as { type?: unknown }).type;
    if (typeof typeVal === 'string' && typeVal.trim().length > 0) {
      const clean = typeVal.trim();
      return { label: clean, entries: [{ license: { id: clean } }] };
    }
  }

  if (Array.isArray(pkg.licenses)) {
    const types = pkg.licenses
      .map((entry) =>
        entry && typeof entry === 'object' && 'type' in entry
          ? String((entry as { type?: unknown }).type ?? '').trim()
          : ''
      )
      .filter(Boolean);
    if (types.length > 0) {
      const expr = types.length === 1 ? types[0] : `(${types.join(' OR ')})`;
      return {
        label: expr,
        entries: types.length === 1 ? [{ license: { id: types[0] } }] : [{ expression: expr }],
      };
    }
  }

  return null;
}

function resolveInstalledPackageDir(
  fromDir: string,
  pkgName: string,
  rootNodeModulesDir: string
): string | null {
  let cursor = fromDir;
  const rootParent = path.dirname(rootNodeModulesDir);

  while (true) {
    const candidate = path.join(cursor, 'node_modules', pkgName, 'package.json');
    if (fs.existsSync(candidate)) {
      return path.dirname(candidate);
    }
    const parent = path.dirname(cursor);
    if (cursor === rootParent || parent === cursor) break;
    cursor = parent;
  }

  const rootCandidate = path.join(rootNodeModulesDir, pkgName, 'package.json');
  if (fs.existsSync(rootCandidate)) {
    return path.dirname(rootCandidate);
  }
  return null;
}

function normalizeRepoUrl(raw: unknown): string | null {
  if (typeof raw === 'string' && raw.trim()) {
    const cleaned = raw.trim().replace(/^git\+/, '').replace(/\.git$/, '');
    if (cleaned.startsWith('https://') || cleaned.startsWith('http://')) return cleaned;
    if (cleaned.startsWith('github:')) return `https://github.com/${cleaned.slice(7)}`;
    return null;
  }
  if (raw && typeof raw === 'object' && 'url' in raw) {
    return normalizeRepoUrl((raw as { url?: unknown }).url);
  }
  return null;
}

/**
 * Generates a deterministic CycloneDX 1.5 JSON SBOM directly from root package.json,
 * installed node_modules/, and bun.lock integrity hashes (when present).
 */
export function generateCycloneDxSbom(
  rootDir: string,
  options?: { readonly timestamp?: string }
): CycloneDxBom {
  const rootPkgPath = path.join(rootDir, 'package.json');
  const rootPkg = JSON.parse(fs.readFileSync(rootPkgPath, 'utf8')) as RootPackageJson;
  const rootNodeModulesDir = path.join(rootDir, 'node_modules');

  const bunLockPath = path.join(rootDir, 'bun.lock');
  const integrityMap = fs.existsSync(bunLockPath)
    ? parseBunLockIntegrityMap(fs.readFileSync(bunLockPath, 'utf8'))
    : new Map<string, string>();

  const directRuntimeNames = Object.keys(rootPkg.dependencies ?? {}).sort();
  const directDevNames = Object.keys(rootPkg.devDependencies ?? {}).sort();

  const componentsByRef = new Map<string, CycloneDxComponent>();
  const dependencyEdges = new Map<string, Set<string>>();
  const runtimeReachable = new Set<string>();
  const directRuntimeRefs = new Set<string>();
  const directDevRefs = new Set<string>();

  const visitQueue: Array<{
    readonly pkgDir: string;
    readonly isRuntimePath: boolean;
    readonly relation: 'direct-runtime' | 'direct-dev' | 'transitive';
  }> = [];
  const visitedDirModes = new Set<string>();

  const enqueueResolved = (
    fromDir: string,
    depName: string,
    isRuntimePath: boolean,
    relation: 'direct-runtime' | 'direct-dev' | 'transitive'
  ): string | null => {
    const pkgDir = resolveInstalledPackageDir(fromDir, depName, rootNodeModulesDir);
    if (!pkgDir) return null;
    const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8')) as Record<
      string,
      unknown
    >;
    const name = String(pkgJson.name ?? depName);
    const version = String(pkgJson.version ?? '0.0.0');
    const bomRef = buildNpmPurl(name, version);

    if (isRuntimePath) runtimeReachable.add(bomRef);
    if (relation === 'direct-runtime') directRuntimeRefs.add(bomRef);
    if (relation === 'direct-dev') directDevRefs.add(bomRef);

    const visitKey = `${pkgDir}::${isRuntimePath ? 'rt' : 'dev'}`;
    if (!visitedDirModes.has(visitKey)) {
      visitedDirModes.add(visitKey);
      visitQueue.push({ pkgDir, isRuntimePath, relation });
    }
    return bomRef;
  };

  const rootRef = buildNpmPurl(rootPkg.name, rootPkg.version);
  const rootDependsOn = new Set<string>();

  for (const name of directRuntimeNames) {
    const ref = enqueueResolved(rootDir, name, true, 'direct-runtime');
    if (ref) rootDependsOn.add(ref);
  }
  for (const name of directDevNames) {
    const ref = enqueueResolved(rootDir, name, false, 'direct-dev');
    if (ref) rootDependsOn.add(ref);
  }
  dependencyEdges.set(rootRef, rootDependsOn);

  while (visitQueue.length > 0) {
    const current = visitQueue.shift()!;
    const pkgJson = JSON.parse(
      fs.readFileSync(path.join(current.pkgDir, 'package.json'), 'utf8')
    ) as Record<string, unknown>;
    const name = String(pkgJson.name ?? path.basename(current.pkgDir));
    const version = String(pkgJson.version ?? '0.0.0');
    const bomRef = buildNpmPurl(name, version);

    if (!componentsByRef.has(bomRef)) {
      const slashIdx = name.startsWith('@') ? name.indexOf('/') : -1;
      const group = slashIdx > 0 ? name.slice(0, slashIdx) : undefined;
      const shortName = slashIdx > 0 ? name.slice(slashIdx + 1) : name;
      const licenseInfo = extractPackageLicense(pkgJson);
      const sha512 = integrityMap.get(`${name}@${version}`);

      const externalReferences: Array<{ type: 'website' | 'vcs'; url: string }> = [];
      if (typeof pkgJson.homepage === 'string' && pkgJson.homepage.startsWith('http')) {
        externalReferences.push({ type: 'website', url: pkgJson.homepage });
      }
      const vcsUrl = normalizeRepoUrl(pkgJson.repository);
      if (vcsUrl) {
        externalReferences.push({ type: 'vcs', url: vcsUrl });
      }

      componentsByRef.set(bomRef, {
        type: 'library',
        'bom-ref': bomRef,
        ...(group ? { group } : {}),
        name: shortName,
        version,
        ...(typeof pkgJson.description === 'string' && pkgJson.description.trim()
          ? { description: pkgJson.description.trim() }
          : {}),
        scope: 'required',
        purl: bomRef,
        ...(licenseInfo ? { licenses: licenseInfo.entries } : {}),
        ...(sha512 ? { hashes: [{ alg: 'SHA-512', content: sha512 }] } : {}),
        ...(externalReferences.length > 0 ? { externalReferences } : {}),
      });
    }

    const childRefs = dependencyEdges.get(bomRef) ?? new Set<string>();
    const deps = (pkgJson.dependencies ?? {}) as Record<string, string>;
    const optDeps = (pkgJson.optionalDependencies ?? {}) as Record<string, string>;
    const combinedDepNames = Array.from(new Set([...Object.keys(deps), ...Object.keys(optDeps)])).sort();

    for (const childName of combinedDepNames) {
      const childRef = enqueueResolved(
        current.pkgDir,
        childName,
        current.isRuntimePath,
        'transitive'
      );
      if (childRef && childRef !== bomRef) {
        childRefs.add(childRef);
      }
    }
    dependencyEdges.set(bomRef, childRefs);
  }

  // Finalize scopes & deterministic properties
  const sortedComponents: CycloneDxComponent[] = Array.from(componentsByRef.values())
    .sort((a, b) => a['bom-ref'].localeCompare(b['bom-ref']))
    .map((comp) => {
      const ref = comp['bom-ref'];
      const isRuntime = runtimeReachable.has(ref);
      const relation = directRuntimeRefs.has(ref)
        ? 'direct-runtime'
        : directDevRefs.has(ref)
          ? 'direct-dev'
          : isRuntime
            ? 'transitive-runtime'
            : 'transitive-dev';
      return {
        ...comp,
        scope: isRuntime ? 'required' : 'optional',
        properties: [
          { name: 'sovaeye:dependencyRelation', value: relation },
          { name: 'sovaeye:fullPackageName', value: comp.group ? `${comp.group}/${comp.name}` : comp.name },
        ],
      };
    });

  const sortedDependencies: CycloneDxDependencyNode[] = Array.from(dependencyEdges.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([ref, deps]) => ({
      ref,
      dependsOn: Array.from(deps).sort(),
    }));

  // Deterministic serialNumber derived from root package + exact component list
  const seedHash = crypto
    .createHash('sha256')
    .update(`${rootRef}\n${sortedComponents.map((c) => c['bom-ref']).join('\n')}`)
    .digest();
  const uuidBytes = Buffer.from(seedHash.subarray(0, 16));
  uuidBytes[6] = (uuidBytes[6] & 0x0f) | 0x40;
  uuidBytes[8] = (uuidBytes[8] & 0x3f) | 0x80;
  const hex = uuidBytes.toString('hex');
  const serialNumber = `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;

  const authorName =
    typeof rootPkg.author === 'string'
      ? rootPkg.author
      : rootPkg.author?.name ?? 'Mohammad Hossein Sokhanfar';

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber,
    version: 1,
    metadata: {
      timestamp: options?.timestamp ?? new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'sovaeye-sbom-generator',
            version: rootPkg.version,
            author: authorName,
          },
        ],
      },
      authors: [{ name: authorName }],
      component: {
        type: 'application',
        'bom-ref': rootRef,
        name: rootPkg.name,
        version: rootPkg.version,
        description: rootPkg.description,
        purl: rootRef,
        licenses: rootPkg.license ? [{ license: { id: rootPkg.license } }] : [],
      },
      properties: [
        {
          name: 'sovaeye:deploymentClassification',
          value: 'Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL',
        },
        { name: 'sovaeye:externalVendorValidation', value: '0/11' },
        { name: 'sovaeye:sourceLockfile', value: fs.existsSync(bunLockPath) ? 'bun.lock' : 'node_modules' },
      ],
    },
    components: sortedComponents,
    dependencies: sortedDependencies,
  };
}

/**
 * Validates a CycloneDX 1.5 SBOM for structural integrity, referential consistency,
 * direct-dependency coverage, and license posture.
 */
export function validateCycloneDxSbom(
  sbom: CycloneDxBom,
  rootPkg: RootPackageJson
): SbomValidationSummary {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (sbom.bomFormat !== 'CycloneDX') {
    errors.push(`Invalid bomFormat: expected "CycloneDX", got "${String(sbom.bomFormat)}".`);
  }
  if (sbom.specVersion !== '1.5') {
    errors.push(`Invalid specVersion: expected "1.5", got "${String(sbom.specVersion)}".`);
  }
  if (!/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(sbom.serialNumber)) {
    errors.push(`Invalid serialNumber UUID format: "${sbom.serialNumber}".`);
  }
  if (sbom.metadata?.component?.name !== rootPkg.name || sbom.metadata?.component?.version !== rootPkg.version) {
    errors.push(
      `Root component mismatch: expected ${rootPkg.name}@${rootPkg.version}, got ${sbom.metadata?.component?.name}@${sbom.metadata?.component?.version}.`
    );
  }

  const knownRefs = new Set<string>([sbom.metadata.component['bom-ref']]);
  const componentFullNames = new Set<string>();
  const licenseHistogram: Record<string, number> = {};
  const dualOrCopyleftPackages: Array<{ name: string; version: string; license: string }> = [];
  const undeclaredLicensePackages: string[] = [];

  let directRuntimeCount = 0;
  let directDevCount = 0;
  let transitiveCount = 0;
  let hashedComponentsCount = 0;

  for (const comp of sbom.components) {
    if (knownRefs.has(comp['bom-ref'])) {
      errors.push(`Duplicate component bom-ref: ${comp['bom-ref']}`);
    }
    knownRefs.add(comp['bom-ref']);

    const fullName = comp.group ? `${comp.group}/${comp.name}` : comp.name;
    componentFullNames.add(fullName);

    if (!comp.purl || !comp.purl.startsWith('pkg:npm/')) {
      errors.push(`Component ${fullName}@${comp.version} is missing a valid pkg:npm purl.`);
    }
    if (!comp.version) {
      errors.push(`Component ${fullName} is missing version.`);
    }

    const relation = comp.properties?.find((p) => p.name === 'sovaeye:dependencyRelation')?.value;
    if (relation === 'direct-runtime') directRuntimeCount++;
    else if (relation === 'direct-dev') directDevCount++;
    else transitiveCount++;

    if (comp.hashes && comp.hashes.length > 0) {
      hashedComponentsCount++;
    }

    const firstLic = comp.licenses?.[0];
    const licLabel = firstLic?.expression ?? firstLic?.license?.id ?? firstLic?.license?.name ?? 'NOASSERTION';
    licenseHistogram[licLabel] = (licenseHistogram[licLabel] ?? 0) + 1;

    if (licLabel === 'NOASSERTION') {
      undeclaredLicensePackages.push(`${fullName}@${comp.version}`);
    } else if (/\b(?:GPL|AGPL|LGPL|MPL|EPL|CDDL|CPOL)\b/i.test(licLabel)) {
      dualOrCopyleftPackages.push({ name: fullName, version: comp.version, license: licLabel });
    }
  }

  // Verify every direct dependency from package.json appears in SBOM
  const expectedDirectNames = [
    ...Object.keys(rootPkg.dependencies ?? {}),
    ...Object.keys(rootPkg.devDependencies ?? {}),
  ];
  for (const depName of expectedDirectNames) {
    if (!componentFullNames.has(depName)) {
      errors.push(`Direct package.json dependency missing from SBOM components: ${depName}`);
    }
  }

  // Verify dependency graph referential integrity
  let dependencyEdgesCount = 0;
  for (const node of sbom.dependencies) {
    if (!knownRefs.has(node.ref)) {
      errors.push(`Dependency graph references unknown node ref: ${node.ref}`);
    }
    for (const target of node.dependsOn) {
      dependencyEdgesCount++;
      if (!knownRefs.has(target)) {
        errors.push(`Dependency edge ${node.ref} -> ${target} references unknown component.`);
      }
    }
  }

  if (undeclaredLicensePackages.length > 0) {
    warnings.push(
      `${undeclaredLicensePackages.length} transitive package(s) did not declare a license field in package.json (recorded honestly as NOASSERTION).`
    );
  }
  if (dualOrCopyleftPackages.length > 0) {
    warnings.push(
      `${dualOrCopyleftPackages.length} package(s) include copyleft or dual-license expressions requiring notice review (${dualOrCopyleftPackages.map((p) => `${p.name}:${p.license}`).join(', ')}).`
    );
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    stats: {
      totalComponents: sbom.components.length,
      directRuntimeCount,
      directDevCount,
      transitiveCount,
      hashedComponentsCount,
      dependencyEdgesCount,
      licenseHistogram,
      dualOrCopyleftPackages,
      undeclaredLicensePackages,
    },
  };
}

/**
 * Computes SHA-256 hex digest of a file.
 */
export function sha256FileHex(absPath: string): string {
  return crypto.createHash('sha256').update(fs.readFileSync(absPath)).digest('hex');
}

/**
 * Verifies a standard SHA256SUMS.txt manifest against files on disk under baseDir.
 * Rejects path traversal and missing/mismatched checksums.
 */
export function verifyChecksumManifest(
  baseDir: string,
  manifestText: string
): ChecksumVerificationResult {
  const errors: string[] = [];
  const lines = manifestText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));

  const resolvedBase = path.resolve(baseDir);
  let checkedCount = 0;

  for (const line of lines) {
    const match = /^([a-f0-9]{64})\s+\*?(.+)$/.exec(line);
    if (!match) {
      errors.push(`Malformed checksum line: "${line}"`);
      continue;
    }
    const [, expectedHash, relPath] = match;
    if (path.isAbsolute(relPath) || relPath.includes('..')) {
      errors.push(`Rejected unsafe path in checksum manifest: "${relPath}"`);
      continue;
    }
    const targetPath = path.resolve(resolvedBase, relPath);
    if (!targetPath.startsWith(`${resolvedBase}${path.sep}`)) {
      errors.push(`Path escaped verification root: "${relPath}"`);
      continue;
    }
    if (!fs.existsSync(targetPath)) {
      errors.push(`Missing file referenced in checksum manifest: "${relPath}"`);
      continue;
    }
    const actualHash = sha256FileHex(targetPath);
    checkedCount++;
    if (actualHash !== expectedHash) {
      errors.push(`SHA-256 mismatch for "${relPath}": expected ${expectedHash}, got ${actualHash}`);
    }
  }

  if (lines.length === 0) {
    errors.push('Checksum manifest is empty.');
  }

  return {
    valid: errors.length === 0,
    checkedCount,
    errors,
  };
}

const RELEASE_EXCLUDED_TOP_DIRS = new Set([
  'node_modules',
  '.git',
  'data',
  'release',
  '.playwright-cli',
  'coverage',
  'tmp',
]);

const RELEASE_INCLUDED_ROOT_FILES = new Set([
  'package.json',
  'bun.lock',
  'LICENSE',
  'THIRD_PARTY_NOTICES.md',
  'README.md',
  'CHANGELOG.md',
  'CONTRIBUTING.md',
  'SECURITY.md',
  'CODE_OF_CONDUCT.md',
  'SUPPORT.md',
  'ROADMAP.md',
  '.env.example',
  '.gitattributes',
  '.npmignore',
  'index.html',
  'server.ts',
  'tsconfig.json',
  'vite.config.ts',
]);

const RELEASE_INCLUDED_DIRS = new Set([
  'dist',
  'public',
  'src',
  'scripts',
  'docs',
  'splunk',
  'SoVaEye',
]);

/**
 * Deterministically collects relative paths eligible for the customer-facing
 * reproducible release package, excluding secrets, runtime data, tests,
 * internal development stage reports, and scratch directories.
 */
export function collectReleasePackageFiles(rootDir: string): string[] {
  const results: string[] = [];

  const isExcludedRelativePath = (rel: string): boolean => {
    const normalized = rel.replace(/\\/g, '/');
    const base = path.posix.basename(normalized);
    if (base === '.DS_Store' || base.endsWith('.log') || base.endsWith('.sqlite') || base.endsWith('.sqlite-wal') || base.endsWith('.sqlite-shm')) {
      return true;
    }
    if ((base === '.env' || base.startsWith('.env.')) && base !== '.env.example') {
      return true;
    }
    if (base.endsWith('.test.ts') || base.endsWith('.test.tsx')) {
      return true;
    }
    if (/(?:^|\/)tests\/test_[^/]+\.py$/.test(normalized)) {
      return true;
    }
    if (normalized.startsWith('docs/STAGE_')) {
      return true;
    }
    if (normalized.startsWith('splunk/TA_SoVaEye_CIM/local/') || normalized.startsWith('splunk/TA_SoVaEye_CIM/package/dist/')) {
      return true;
    }
    if (normalized.includes('/__pycache__/') || base.endsWith('.pyc')) {
      return true;
    }
    return false;
  };

  const walk = (absDir: string): void => {
    const entries = fs.readdirSync(absDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    );
    for (const entry of entries) {
      const absPath = path.join(absDir, entry.name);
      const relPath = path.relative(rootDir, absPath).replace(/\\/g, '/');
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (RELEASE_EXCLUDED_TOP_DIRS.has(entry.name) || entry.name === '__pycache__' || entry.name === '.pytest_cache') {
          continue;
        }
        walk(absPath);
      } else if (entry.isFile()) {
        if (!isExcludedRelativePath(relPath)) {
          results.push(relPath);
        }
      }
    }
  };

  const topEntries = fs.readdirSync(rootDir, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name)
  );
  for (const entry of topEntries) {
    if (entry.isSymbolicLink()) continue;
    if (entry.isFile() && RELEASE_INCLUDED_ROOT_FILES.has(entry.name)) {
      results.push(entry.name);
    } else if (entry.isDirectory() && RELEASE_INCLUDED_DIRS.has(entry.name)) {
      walk(path.join(rootDir, entry.name));
    }
  }

  return results.sort();
}
