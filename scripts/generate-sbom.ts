import fs from 'node:fs';
import path from 'node:path';
import {
  generateCycloneDxSbom,
  validateCycloneDxSbom,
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

  const defaultOut = path.join(ROOT, 'docs', 'release', `sovaeye-${rootPkg.version}.cdx.json`);
  const outArg = getArgValue('--out');
  const outPath = outArg ? path.resolve(ROOT, outArg) : defaultOut;

  const sbom = generateCycloneDxSbom(ROOT);
  const validation = validateCycloneDxSbom(sbom, rootPkg);

  if (!validation.valid) {
    console.error('CycloneDX 1.5 SBOM validation FAILED:');
    for (const err of validation.errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(sbom, null, 2)}\n`, 'utf8');

  console.log(
    JSON.stringify(
      {
        status: 'passed',
        format: `${sbom.bomFormat} ${sbom.specVersion}`,
        serialNumber: sbom.serialNumber,
        outputPath: path.relative(ROOT, outPath).replace(/\\/g, '/'),
        stats: validation.stats,
        warnings: validation.warnings,
      },
      null,
      2
    )
  );
}

main();
