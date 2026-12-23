import type {
  AssessmentCollectionError,
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import type { InfrastructureEvidence } from '../../types.ts';
import {
  buildLinuxSectionEvidence,
  parseAndValidateLinuxOfflineBundle,
  parseLinuxFileRecord,
  type LinuxBundleCollectionErrorRecord,
  type LinuxCollectedFileRecord,
  type LinuxDistributionSupportResult,
} from './bundleSchema.ts';

export const LINUX_SSHD_MODULE_ID = 'linux_sshd_hardening';
export const LINUX_SSHD_EVIDENCE_ID = 'linux_sshd_effective_config';

interface ParsedSshdDirective {
  readonly key: string;
  readonly value: string;
  readonly source: string;
  readonly lineNumber: number;
}

export interface ParsedSshdConfig {
  readonly directives: ReadonlyMap<string, ParsedSshdDirective>;
  readonly includes: readonly { pattern: string; source: string; lineNumber: number }[];
  readonly hasMatchBlocks: boolean;
}

export interface ParsedOpenSshVersion {
  readonly major: number;
  readonly minor: number;
  readonly raw: string;
}

const WEAK_CIPHERS = new Set([
  '3des-cbc',
  'aes128-cbc',
  'aes192-cbc',
  'aes256-cbc',
  'arcfour',
  'arcfour128',
  'arcfour256',
  'blowfish-cbc',
  'cast128-cbc',
  'rijndael-cbc@lysator.liu.se',
]);

const WEAK_MACS = new Set([
  'hmac-md5',
  'hmac-md5-96',
  'hmac-md5-etm@openssh.com',
  'hmac-md5-96-etm@openssh.com',
  'hmac-sha1',
  'hmac-sha1-96',
  'hmac-sha1-etm@openssh.com',
  'hmac-sha1-96-etm@openssh.com',
  'hmac-ripemd160',
  'hmac-ripemd160@openssh.com',
  'umac-64@openssh.com',
  'umac-64-etm@openssh.com',
]);

const WEAK_KEX = new Set([
  'diffie-hellman-group1-sha1',
  'diffie-hellman-group14-sha1',
  'diffie-hellman-group-exchange-sha1',
  'ecdh-sha2-nistp256-sha1',
]);

export function parseOpenSshVersion(raw: string): ParsedOpenSshVersion | null {
  const m = /OpenSSH_(\d+)\.(\d+)/i.exec(raw);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), raw: raw.trim() };
}

/**
 * Parses OpenSSH sshd_config content using OpenSSH's FIRST-MATCH-WINS semantics.
 * Stops global directive parsing at the first `Match` block (since Match blocks are conditional).
 */
export function parseSshdConfigLines(
  content: string,
  sourcePath: string,
  intoDirectives: Map<string, ParsedSshdDirective>,
  includes: { pattern: string; source: string; lineNumber: number }[],
  dropInMap?: ReadonlyMap<string, LinuxCollectedFileRecord>,
  visitedSources: Set<string> = new Set()
): { hasMatchBlocks: boolean; missingIncludePatterns: string[] } {
  if (visitedSources.has(sourcePath)) {
    return { hasMatchBlocks: false, missingIncludePatterns: [] };
  }
  visitedSources.add(sourcePath);

  let hasMatchBlocks = false;
  const missingIncludePatterns: string[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Strip inline comments only if preceded by whitespace (conservative)
    const noComment = trimmed.replace(/\s+#.*$/, '').trim();
    if (!noComment) continue;

    const match = /^([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.+)$/.exec(noComment);
    if (!match) continue;

    const key = match[1].toLowerCase();
    const value = match[2].trim().replace(/^"(.*)"$/, '$1');

    if (key === 'match') {
      hasMatchBlocks = true;
      break;
    }

    if (key === 'include') {
      const patterns = value.split(/\s+/).filter(Boolean);
      for (const pattern of patterns) {
        includes.push({ pattern, source: sourcePath, lineNumber: i + 1 });
        if (dropInMap) {
          const matchedDropIns = matchDropInPattern(pattern, dropInMap);
          if (matchedDropIns.length === 0) {
            missingIncludePatterns.push(pattern);
          } else {
            for (const dropFile of matchedDropIns) {
              if (dropFile.readable && typeof dropFile.content === 'string') {
                const sub = parseSshdConfigLines(
                  dropFile.content,
                  dropFile.path,
                  intoDirectives,
                  includes,
                  dropInMap,
                  visitedSources
                );
                if (sub.hasMatchBlocks) hasMatchBlocks = true;
                missingIncludePatterns.push(...sub.missingIncludePatterns);
              } else if (dropFile.exists && !dropFile.readable) {
                missingIncludePatterns.push(dropFile.path);
              }
            }
          }
        }
      }
      continue;
    }

    // OpenSSH first-match-wins: only record if not already set by an earlier directive or Include
    if (!intoDirectives.has(key)) {
      intoDirectives.set(key, {
        key,
        value,
        source: sourcePath,
        lineNumber: i + 1,
      });
    }
  }

  return { hasMatchBlocks, missingIncludePatterns };
}

function matchDropInPattern(
  pattern: string,
  dropInMap: ReadonlyMap<string, LinuxCollectedFileRecord>
): LinuxCollectedFileRecord[] {
  const normalized = pattern.startsWith('/') ? pattern : `/etc/ssh/${pattern}`;
  // Convert basic glob '*' to regex
  const regexStr =
    '^' +
    normalized
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '[^/]*') +
    '$';
  const re = new RegExp(regexStr);
  const matched: LinuxCollectedFileRecord[] = [];
  for (const [path, file] of dropInMap.entries()) {
    if (re.test(path)) {
      matched.push(file);
    }
  }
  return matched.sort((a, b) => a.path.localeCompare(b.path));
}

/**
 * Parses `sshd -T` effective configuration output (key value per line, lowercase keys).
 */
export function parseSshdEffectiveOutput(text: string): ReadonlyMap<string, string> {
  const map = new Map<string, string>();
  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const sp = trimmed.indexOf(' ');
    if (sp <= 0) continue;
    const key = trimmed.slice(0, sp).trim().toLowerCase();
    const val = trimmed.slice(sp + 1).trim();
    if (!map.has(key)) {
      map.set(key, val);
    }
  }
  return map;
}

function parseDurationSeconds(raw: string): number | null {
  const s = raw.trim().toLowerCase();
  if (/^\d+$/.test(s)) return Number(s);
  const m = /^(\d+)([smhdw])$/.exec(s);
  if (!m) return null;
  const n = Number(m[1]);
  const unit = m[2];
  if (unit === 's') return n;
  if (unit === 'm') return n * 60;
  if (unit === 'h') return n * 3600;
  if (unit === 'd') return n * 86400;
  if (unit === 'w') return n * 604800;
  return null;
}

export const linuxSshdHardeningModule: ExecutableAssessmentModule = {
  id: LINUX_SSHD_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateLinuxOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: LINUX_SSHD_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = parsed.bundle.modules.sshd;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_SSHD_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Linux bundle does not contain a modules.sshd evidence section.',
            evidenceId: LINUX_SSHD_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildLinuxSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: LINUX_SSHD_EVIDENCE_ID,
      sectionName: 'sshd',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [LINUX_SSHD_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const sshEv = batch.evidence.find((e) => e.evidenceType === LINUX_SSHD_EVIDENCE_ID);
    if (!sshEv) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_SSHD_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_SSHD_EVIDENCE',
            stage: 'evidence_validation',
            message: 'Validated OpenSSH configuration evidence is required.',
            evidenceId: LINUX_SSHD_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const content = sshEv.content as Record<string, unknown>;
    const section = (content.section ?? {}) as Record<string, unknown>;
    const hasEffective =
      typeof section.effectiveConfigText === 'string' && section.effectiveConfigText.trim().length > 0;
    const mainFile = parseLinuxFileRecord(section.mainConfig);
    const hasMain = Boolean(mainFile && mainFile.readable && typeof mainFile.content === 'string');

    if (!hasEffective && !hasMain) {
      const errors: AssessmentCollectionError[] = [
        {
          code: 'SSHD_CONFIG_UNAVAILABLE',
          stage: 'evidence_validation',
          message:
            'Neither effective `sshd -T` output nor readable `/etc/ssh/sshd_config` content was present in the evidence bundle.',
          evidenceId: LINUX_SSHD_EVIDENCE_ID,
          recoverable: true,
          timestamp: new Date().toISOString(),
        },
      ];
      return {
        valid: true,
        normalizedEvidence: [sshEv],
        missingRequiredEvidenceIds: [],
        errors,
      };
    }

    return {
      valid: true,
      normalizedEvidence: [sshEv],
      missingRequiredEvidenceIds: [],
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const sshEv: InfrastructureEvidence | undefined = validated.normalizedEvidence.find(
      (e) => e.evidenceType === LINUX_SSHD_EVIDENCE_ID
    );
    if (!sshEv) return [];

    const evId = sshEv.evidenceId;
    const evSource = `${sshEv.sourceMetadata?.filename ?? 'offline_bundle'} :: modules.sshd`;
    const content = sshEv.content as Record<string, unknown>;
    const section = (content.section ?? {}) as Record<string, unknown>;
    const distro = content.distroSupport as LinuxDistributionSupportResult | undefined;
    const stale = Boolean(content.stale);
    const ageHours = typeof content.ageHours === 'number' ? content.ageHours : 0;
    const bundleErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as LinuxBundleCollectionErrorRecord[])
      : [];

    const findings: AssessmentControlFindingDraft[] = [];

    // Stale evidence warning
    if (stale) {
      findings.push({
        moduleId: LINUX_SSHD_MODULE_ID,
        controlId: 'LNX-SSH-000-STALE',
        title: 'Offline Evidence Bundle Is Stale',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `The imported Linux offline bundle is ${ageHours} hours old, exceeding the 168-hour freshness window.`,
        riskAndImpact: 'OpenSSH configuration on the host may have changed since collection.',
        remediationGuidance: 'Re-run sovaeye-linux-collector.sh on the target Linux host and re-import a fresh evidence bundle.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // Unsupported distribution note
    if (distro && !distro.supported) {
      findings.push({
        moduleId: LINUX_SSHD_MODULE_ID,
        controlId: 'LNX-SSH-000-DISTRO',
        title: 'Unsupported Linux Distribution or Version Detected',
        severity: 'Informational',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: distro.supportNote,
        riskAndImpact: 'OpenSSH packaging defaults and crypto policies vary across unsupported distributions.',
        remediationGuidance: 'Verify OpenSSH directives manually against vendor documentation or assess on a supported LTS/enterprise Linux release.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    }

    // Parse syntaxCheck
    const syntax =
      section.syntaxCheck && typeof section.syntaxCheck === 'object'
        ? (section.syntaxCheck as Record<string, unknown>)
        : null;
    if (syntax && syntax.valid === false) {
      findings.push({
        moduleId: LINUX_SSHD_MODULE_ID,
        controlId: 'LNX-SSH-001',
        title: 'OpenSSH Daemon Configuration Failed Syntax Validation (sshd -t)',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: sshd -t`,
        technicalExplanation: `sshd -t exited with code ${String(syntax.exitCode ?? 'non-zero')}. Output: ${String(syntax.stderr ?? '(empty)').slice(0, 400)}`,
        riskAndImpact:
          'Invalid sshd_config syntax can prevent OpenSSH from reloading or restarting, risking lockout or unintended fallback behavior.',
        remediationGuidance:
          'Inspect /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/*.conf and resolve syntax errors until `sshd -t` exits 0.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['OpenSSH sshd(8) -t validation'],
      });
    }

    // Parse files & effective config
    const mainFile = parseLinuxFileRecord(section.mainConfig);
    const dropInFiles: LinuxCollectedFileRecord[] = Array.isArray(section.dropInConfigs)
      ? section.dropInConfigs
          .map((d) => parseLinuxFileRecord(d))
          .filter((d): d is LinuxCollectedFileRecord => Boolean(d))
      : [];
    const dropInMap = new Map(dropInFiles.map((d) => [d.path, d]));

    const fileDirectives = new Map<string, ParsedSshdDirective>();
    const includes: { pattern: string; source: string; lineNumber: number }[] = [];
    let hasMatchBlocks = false;
    let missingIncludePatterns: string[] = [];

    if (mainFile?.readable && typeof mainFile.content === 'string') {
      const parsedMain = parseSshdConfigLines(
        mainFile.content,
        mainFile.path,
        fileDirectives,
        includes,
        dropInMap
      );
      hasMatchBlocks = parsedMain.hasMatchBlocks;
      missingIncludePatterns = parsedMain.missingIncludePatterns;
    }

    // Also inspect drop-in files even if main didn't explicitly Include (some distros have Include at top, or main wasn't readable)
    const unreadableDropIns = dropInFiles.filter((d) => d.exists && !d.readable);
    const symlinkRejected =
      Boolean(mainFile?.isSymlink) || dropInFiles.some((d) => d.isSymlink);

    const effectiveText =
      typeof section.effectiveConfigText === 'string' && section.effectiveConfigText.trim().length > 0
        ? section.effectiveConfigText
        : null;
    const effectiveMap = effectiveText ? parseSshdEffectiveOutput(effectiveText) : null;

    if (!effectiveMap && (!mainFile || !mainFile.readable)) {
      const sshdMissingCmd = bundleErrors.some((e) => e.code === 'COMMAND_UNAVAILABLE' && e.item === 'sshd');
      findings.push({
        moduleId: LINUX_SSHD_MODULE_ID,
        controlId: 'LNX-SSH-COLLECTION',
        title: sshdMissingCmd
          ? 'OpenSSH Server Binary Not Installed or Unavailable'
          : 'OpenSSH Configuration Evidence Could Not Be Collected',
        severity: 'Informational',
        resultStatus: sshdMissingCmd ? 'not_applicable' : 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: sshdMissingCmd
          ? 'sshd binary was not found and /etc/ssh/sshd_config was not readable; OpenSSH server does not appear active on this host.'
          : symlinkRejected
            ? 'Collector rejected a symlinked sshd configuration path and effective `sshd -T` output was unavailable.'
            : 'Both `sshd -T` effective output and readable `/etc/ssh/sshd_config` were unavailable in the bundle.',
        riskAndImpact:
          'Without effective or readable sshd configuration evidence, OpenSSH hardening controls cannot be verified and are never marked PASS.',
        remediationGuidance:
          'Run the read-only collector with sufficient permissions to execute `sshd -T` and read `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/*.conf`.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
      return findings;
    }

    const versionInfo =
      typeof section.opensshVersion === 'string' ? parseOpenSshVersion(section.opensshVersion) : null;

    // Missing include fragments check when effective `sshd -T` is absent
    const hasUnresolvedIncludes =
      !effectiveMap && (missingIncludePatterns.length > 0 || unreadableDropIns.length > 0);
    if (hasUnresolvedIncludes) {
      findings.push({
        moduleId: LINUX_SSHD_MODULE_ID,
        controlId: 'LNX-SSH-002',
        title: 'Included sshd_config Drop-In Fragments Missing or Unreadable Without sshd -T',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `sshd_config declares Include directives or drop-in files (${[
          ...missingIncludePatterns,
          ...unreadableDropIns.map((u) => u.path),
        ].join(', ')}) that were not present or readable, and effective \`sshd -T\` output was not collected.`,
        riskAndImpact:
          'Because OpenSSH applies first-match-wins precedence across Include drop-ins, settings in the main file cannot be assumed effective without either `sshd -T` or all included fragments.',
        remediationGuidance:
          'Collect `sshd -T` output (recommended) and all readable `/etc/ssh/sshd_config.d/*.conf` drop-in files.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    }

    if (hasMatchBlocks) {
      findings.push({
        moduleId: LINUX_SSHD_MODULE_ID,
        controlId: 'LNX-SSH-MATCH',
        title: effectiveMap
          ? 'Conditional Match Blocks Present (sshd -T Reflects Collector Context Only)'
          : 'Conditional Match Blocks Present in sshd_config',
        severity: 'Informational',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: effectiveMap
          ? 'One or more `Match` blocks were detected in sshd_config. Although `sshd -T` was collected, default `sshd -T` evaluates only the collector execution context and does not resolve conditional per-user, per-group, or per-address Match overrides.'
          : 'One or more `Match` blocks were detected in sshd_config without effective `sshd -T` per-context inspection. Global directives were evaluated up to the first Match block.',
        riskAndImpact:
          'Conditional Match blocks can relax authentication or forwarding restrictions for specific users, groups, or source addresses.',
        remediationGuidance:
          'Review Match blocks manually and validate effective behavior per context using `sshd -T -C user=...,host=...,addr=...`.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    }

    // Helper to resolve directive with effective vs file conflict detection
    const resolveDirective = (
      key: string
    ): {
      readonly value: string | null;
      readonly source: string;
      readonly conflict: boolean;
      readonly conflictDetail?: string;
      readonly uncertainDueToIncludes: boolean;
    } => {
      const k = key.toLowerCase();
      const effVal = effectiveMap?.get(k) ?? null;
      const fileEntry = fileDirectives.get(k) ?? null;

      if (effVal !== null && fileEntry !== null) {
        const normEff = effVal.toLowerCase();
        const normFile = fileEntry.value.toLowerCase();
        const conflict = normEff !== normFile;
        return {
          value: effVal,
          source: conflict
            ? `${evSource} :: sshd -T (effective='${effVal}') vs ${fileEntry.source}:${fileEntry.lineNumber} (file='${fileEntry.value}')`
            : `${evSource} :: sshd -T & ${fileEntry.source}:${fileEntry.lineNumber}`,
          conflict,
          conflictDetail: conflict
            ? `Effective \`sshd -T\` reports ${key}='${effVal}', which conflicts with parsed file directive '${fileEntry.value}' in ${fileEntry.source}:${fileEntry.lineNumber} (possible override by an uncollected drop-in, CLI flag, or Match/Include precedence).`
            : undefined,
          uncertainDueToIncludes: false,
        };
      }

      if (effVal !== null) {
        return {
          value: effVal,
          source: `${evSource} :: sshd -T`,
          conflict: false,
          uncertainDueToIncludes: false,
        };
      }

      if (fileEntry !== null) {
        return {
          value: fileEntry.value,
          source: `${evSource} :: ${fileEntry.source}:${fileEntry.lineNumber}`,
          conflict: false,
          uncertainDueToIncludes: hasUnresolvedIncludes,
        };
      }

      return {
        value: null,
        source: evSource,
        conflict: false,
        uncertainDueToIncludes: true,
      };
    };

    const requireKeyOnly = context.moduleSettings.requireKeyOnlyAuth !== false;

    // LNX-SSH-003: PermitRootLogin
    {
      const r = resolveDirective('permitrootlogin');
      if (r.conflict) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-003',
          title: 'Conflicting OpenSSH PermitRootLogin Configuration Detected',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: r.source,
          technicalExplanation: r.conflictDetail!,
          riskAndImpact: 'Configuration drift between on-disk files and effective daemon configuration creates ambiguity over whether root SSH login is blocked.',
          remediationGuidance: 'Consolidate PermitRootLogin no into a single authoritative drop-in (e.g., /etc/ssh/sshd_config.d/00-hardening.conf) and verify with `sshd -T`.',
          confidence: 'Low',
          evidenceQuality: 'partial',
        });
      } else if (r.value === null) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-003',
          title: 'OpenSSH PermitRootLogin Setting Not Explicitly Verifiable',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: r.source,
          technicalExplanation: 'PermitRootLogin was neither explicitly set in parsed sshd_config files nor present in `sshd -T` output.',
          riskAndImpact: 'Default PermitRootLogin values vary by distribution and OpenSSH version.',
          remediationGuidance: 'Explicitly set `PermitRootLogin no` and verify via `sshd -T`.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        const val = r.value.toLowerCase();
        if (val === 'no') {
          if (r.uncertainDueToIncludes) {
            findings.push({
              moduleId: LINUX_SSHD_MODULE_ID,
              controlId: 'LNX-SSH-003',
              title: 'OpenSSH PermitRootLogin Cannot Be Confirmed Due to Unresolved Includes',
              severity: 'Informational',
              resultStatus: 'insufficient_evidence',
              evidenceReferences: [evId],
              evidenceSource: r.source,
              technicalExplanation: `File directive sets PermitRootLogin='${val}', but uncollected Include drop-ins may take precedence without \`sshd -T\`.`,
              riskAndImpact: 'An earlier drop-in could re-enable root login.',
              remediationGuidance: 'Collect `sshd -T` output or all Include drop-in files to confirm effective PermitRootLogin.',
              confidence: 'Low',
              evidenceQuality: 'partial',
            });
          } else {
            findings.push({
              moduleId: LINUX_SSHD_MODULE_ID,
              controlId: 'LNX-SSH-003',
              title: 'OpenSSH Direct Root Login Disabled (PermitRootLogin no)',
              severity: 'Informational',
              resultStatus: 'pass',
              evidenceReferences: [evId],
              evidenceSource: r.source,
              technicalExplanation: `Effective PermitRootLogin is set to '${val}'.`,
              riskAndImpact: 'Blocks direct remote authentication as UID 0 over SSH.',
              remediationGuidance: 'Maintain PermitRootLogin no and use named accounts with audited sudo elevation.',
              confidence: 'High',
              evidenceQuality: 'verified',
              benchmarkMapping: ['OpenSSH sshd_config(5): PermitRootLogin'],
            });
          }
        } else if (val === 'prohibit-password' || val === 'without-password' || val === 'forced-commands-only') {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-003',
            title: `OpenSSH Root Login Partially Permitted (PermitRootLogin ${val})`,
            severity: 'Medium',
            resultStatus: 'warning',
            evidenceReferences: [evId],
            evidenceSource: r.source,
            technicalExplanation: `PermitRootLogin is '${val}', blocking password root login but still permitting key-based or forced-command root SSH sessions.`,
            riskAndImpact: 'Direct root SSH access bypasses individual user accountability.',
            remediationGuidance: 'Set `PermitRootLogin no` unless narrowly scoped automated key-only root workflows are formally approved.',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['OpenSSH sshd_config(5): PermitRootLogin'],
          });
        } else {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-003',
            title: `OpenSSH Direct Root Login Enabled (PermitRootLogin ${val})`,
            severity: 'Critical',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: r.source,
            technicalExplanation: `PermitRootLogin is configured as '${val}', allowing direct root SSH authentication.`,
            riskAndImpact: 'Exposes the highest-privilege account directly to remote brute-force and credential stuffing attacks.',
            remediationGuidance: 'Set `PermitRootLogin no` in /etc/ssh/sshd_config (or highest-precedence drop-in), validate with `sshd -t`, and reload sshd.',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['OpenSSH sshd_config(5): PermitRootLogin'],
          });
        }
      }
    }

    // LNX-SSH-004: PermitEmptyPasswords
    {
      const r = resolveDirective('permitemptypasswords');
      if (r.conflict) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-004',
          title: 'Conflicting OpenSSH PermitEmptyPasswords Configuration',
          severity: 'High',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: r.source,
          technicalExplanation: r.conflictDetail!,
          riskAndImpact: 'Conflicting configuration prevents verifying whether empty passwords are rejected.',
          remediationGuidance: 'Explicitly enforce `PermitEmptyPasswords no` and reconcile sshd_config drop-ins.',
          confidence: 'Low',
          evidenceQuality: 'partial',
        });
      } else if (r.value === null) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-004',
          title: 'PermitEmptyPasswords Not Explicitly Verifiable',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: r.source,
          technicalExplanation: 'PermitEmptyPasswords was not observed in `sshd -T` or parsed configuration files.',
          riskAndImpact: 'Cannot verify empty-password prohibition without effective sshd configuration.',
          remediationGuidance: 'Set `PermitEmptyPasswords no` and collect `sshd -T`.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (r.value.toLowerCase() === 'yes') {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-004',
          title: 'OpenSSH Allows Empty Passwords (PermitEmptyPasswords yes)',
          severity: 'Critical',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: r.source,
          technicalExplanation: 'PermitEmptyPasswords is set to `yes`.',
          riskAndImpact: 'Any local account lacking a password can authenticate remotely over SSH without credentials.',
          remediationGuidance: 'Immediately set `PermitEmptyPasswords no`, validate with `sshd -t`, and reload sshd.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['OpenSSH sshd_config(5): PermitEmptyPasswords'],
        });
      } else if (r.value.toLowerCase() === 'no' && !r.uncertainDueToIncludes) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-004',
          title: 'OpenSSH Empty Passwords Prohibited',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: r.source,
          technicalExplanation: 'PermitEmptyPasswords is explicitly disabled (`no`).',
          riskAndImpact: 'Prevents passwordless login on accounts with empty password fields.',
          remediationGuidance: 'Maintain PermitEmptyPasswords no.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-SSH-005: PasswordAuthentication & PubkeyAuthentication
    {
      const pw = resolveDirective('passwordauthentication');
      const pk = resolveDirective('pubkeyauthentication');
      if (pw.conflict) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-005',
          title: 'Conflicting OpenSSH PasswordAuthentication Configuration',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: pw.source,
          technicalExplanation: pw.conflictDetail!,
          riskAndImpact: 'Uncertain whether password-based SSH authentication is disabled.',
          remediationGuidance: 'Reconcile PasswordAuthentication across /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/*.conf.',
          confidence: 'Low',
          evidenceQuality: 'partial',
        });
      } else if (pw.value === null) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-005',
          title: 'OpenSSH PasswordAuthentication Not Verifiable',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: pw.source,
          technicalExplanation: 'PasswordAuthentication was not present in collected evidence.',
          riskAndImpact: 'Unable to determine whether interactive password login is exposed over SSH.',
          remediationGuidance: 'Explicitly configure PasswordAuthentication and collect `sshd -T`.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (pw.value.toLowerCase() === 'yes') {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-005',
          title: 'OpenSSH Password Authentication Enabled',
          severity: requireKeyOnly ? 'High' : 'Medium',
          resultStatus: requireKeyOnly ? 'fail' : 'warning',
          evidenceReferences: [evId],
          evidenceSource: pw.source,
          technicalExplanation: `PasswordAuthentication is '${pw.value}' (PubkeyAuthentication='${pk.value ?? 'unknown'}').`,
          riskAndImpact: 'Permitting SSH password authentication significantly increases exposure to brute-force and credential-stuffing attacks.',
          remediationGuidance: 'Deploy SSH public key or certificate authentication (`PubkeyAuthentication yes`) and set `PasswordAuthentication no`.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['OpenSSH sshd_config(5): PasswordAuthentication'],
        });
      } else if (pw.value.toLowerCase() === 'no' && !pw.uncertainDueToIncludes) {
        const pubkeyDisabled = pk.value !== null && pk.value.toLowerCase() === 'no';
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-005',
          title: pubkeyDisabled
            ? 'OpenSSH Both Password and Pubkey Authentication Disabled'
            : 'OpenSSH Password Authentication Disabled (Key-Based Auth Enforced)',
          severity: pubkeyDisabled ? 'Medium' : 'Informational',
          resultStatus: pubkeyDisabled ? 'warning' : 'pass',
          evidenceReferences: [evId],
          evidenceSource: pw.source,
          technicalExplanation: `PasswordAuthentication is 'no' and PubkeyAuthentication is '${pk.value ?? 'default/yes'}'.`,
          riskAndImpact: pubkeyDisabled
            ? 'Disabling both password and public-key authentication may rely on non-standard auth methods or risk administrative lockout.'
            : 'Eliminates password brute-force exposure over SSH.',
          remediationGuidance: pubkeyDisabled
            ? 'Confirm intended authentication method (e.g., GSSAPI/Kerberos or keyboard-interactive MFA) or enable PubkeyAuthentication yes.'
            : 'Maintain PasswordAuthentication no and PubkeyAuthentication yes.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-SSH-006: MaxAuthTries
    {
      const r = resolveDirective('maxauthtries');
      if (r.value === null) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-006',
          title: 'OpenSSH MaxAuthTries Not Verifiable',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: r.source,
          technicalExplanation: 'MaxAuthTries directive was not present in collected evidence.',
          riskAndImpact: 'Default MaxAuthTries (6) allows more authentication guesses per connection than hardened baselines (<= 4).',
          remediationGuidance: 'Set `MaxAuthTries 4` or lower and verify with `sshd -T`.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        const num = Number(r.value);
        if (!Number.isFinite(num) || num <= 0) {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-006',
            title: 'Invalid OpenSSH MaxAuthTries Value',
            severity: 'Medium',
            resultStatus: 'insufficient_evidence',
            evidenceReferences: [evId],
            evidenceSource: r.source,
            technicalExplanation: `Parsed MaxAuthTries='${r.value}' is not a valid positive integer.`,
            riskAndImpact: 'Unable to verify brute-force attempt throttling per SSH connection.',
            remediationGuidance: 'Configure `MaxAuthTries 4` and verify with `sshd -t`.',
            confidence: 'Low',
            evidenceQuality: 'partial',
          });
        } else if (num > 4) {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-006',
            title: `OpenSSH MaxAuthTries Exceeds Hardened Threshold (${num} > 4)`,
            severity: 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: r.source,
            technicalExplanation: `MaxAuthTries is set to ${num}, exceeding the recommended maximum of 4.`,
            riskAndImpact: 'Allows more authentication attempts per TCP connection before disconnection.',
            remediationGuidance: 'Set `MaxAuthTries 4` (or `3`) in sshd_config and reload sshd.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (!r.uncertainDueToIncludes) {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-006',
            title: `OpenSSH MaxAuthTries Properly Bounded (${num})`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: r.source,
            technicalExplanation: `MaxAuthTries is configured to ${num} (<= 4).`,
            riskAndImpact: 'Limits authentication attempts per SSH connection.',
            remediationGuidance: 'Maintain MaxAuthTries <= 4.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // LNX-SSH-007: LoginGraceTime
    {
      const r = resolveDirective('logingracetime');
      if (r.value !== null) {
        const secs = parseDurationSeconds(r.value);
        if (secs === null) {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-007',
            title: 'Unparseable OpenSSH LoginGraceTime Value',
            severity: 'Informational',
            resultStatus: 'insufficient_evidence',
            evidenceReferences: [evId],
            evidenceSource: r.source,
            technicalExplanation: `LoginGraceTime value '${r.value}' could not be parsed into seconds.`,
            riskAndImpact: 'Unable to verify unauthenticated connection timeout.',
            remediationGuidance: 'Configure `LoginGraceTime 60` (or `60s`) and verify with `sshd -t`.',
            confidence: 'Low',
            evidenceQuality: 'partial',
          });
        } else if (secs === 0 || secs > 60) {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-007',
            title: `OpenSSH LoginGraceTime Too Permissive (${r.value})`,
            severity: 'Low',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: r.source,
            technicalExplanation: `LoginGraceTime resolves to ${secs}s (${secs === 0 ? 'unlimited' : '> 60s'}).`,
            riskAndImpact: 'Long or unlimited unauthenticated SSH login windows increase connection exhaustion and pre-auth exposure.',
            remediationGuidance: 'Set `LoginGraceTime 60` (or lower, e.g., `30s`) in sshd_config.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (!r.uncertainDueToIncludes) {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-007',
            title: `OpenSSH LoginGraceTime Hardened (${secs}s)`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: r.source,
            technicalExplanation: `LoginGraceTime is ${secs}s (1-60s).`,
            riskAndImpact: 'Bounds pre-authentication SSH session duration.',
            remediationGuidance: 'Maintain LoginGraceTime between 15 and 60 seconds.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // LNX-SSH-008: X11Forwarding & AllowTcpForwarding
    {
      const x11 = resolveDirective('x11forwarding');
      const tcp = resolveDirective('allowtcpforwarding');
      if (x11.value !== null) {
        if (x11.value.toLowerCase() === 'yes') {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-008',
            title: 'OpenSSH X11Forwarding Enabled',
            severity: 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: x11.source,
            technicalExplanation: 'X11Forwarding is enabled (`yes`).',
            riskAndImpact: 'X11 forwarding expands server attack surface and can allow compromised hosts to interact with client X11 displays.',
            remediationGuidance: 'Set `X11Forwarding no` unless interactive X11 tunneling is explicitly required.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (x11.value.toLowerCase() === 'no' && !x11.uncertainDueToIncludes) {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-008',
            title: 'OpenSSH X11Forwarding Disabled',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: x11.source,
            technicalExplanation: 'X11Forwarding is set to `no`.',
            riskAndImpact: 'Reduces SSH session attack surface.',
            remediationGuidance: 'Maintain X11Forwarding no.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }

      if (tcp.value !== null) {
        const tv = tcp.value.toLowerCase();
        if (tv === 'yes' || tv === 'all') {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-009',
            title: `OpenSSH TCP Port Forwarding Permitted (AllowTcpForwarding ${tv})`,
            severity: 'Low',
            resultStatus: 'warning',
            evidenceReferences: [evId],
            evidenceSource: tcp.source,
            technicalExplanation: `AllowTcpForwarding is set to '${tv}', allowing SSH users to create port-forwarding tunnels.`,
            riskAndImpact: 'Permits pivoting and bypassing network segmentation through compromised SSH accounts.',
            remediationGuidance: 'Set `AllowTcpForwarding no` (or restrict via Match blocks) unless jump-host tunneling is formally required.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (tv === 'no' && !tcp.uncertainDueToIncludes) {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-009',
            title: 'OpenSSH TCP Port Forwarding Disabled',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: tcp.source,
            technicalExplanation: 'AllowTcpForwarding is disabled (`no`).',
            riskAndImpact: 'Prevents unauthorized SSH port-forwarding tunnels.',
            remediationGuidance: 'Maintain AllowTcpForwarding no.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // LNX-SSH-010: Idle Session Timeout (ClientAliveInterval / ClientAliveCountMax)
    {
      const interval = resolveDirective('clientaliveinterval');
      const countMax = resolveDirective('clientalivecountmax');
      if (interval.value === null) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-010',
          title: 'OpenSSH Idle Timeout (ClientAliveInterval) Not Verifiable',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: interval.source,
          technicalExplanation: 'ClientAliveInterval was not present in collected sshd evidence.',
          riskAndImpact: 'Unable to confirm whether idle SSH sessions are terminated automatically.',
          remediationGuidance: 'Configure `ClientAliveInterval 300` and `ClientAliveCountMax 2` (or stricter) and verify with `sshd -T`.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        const iv = Number(interval.value);
        const cm = countMax.value !== null ? Number(countMax.value) : 3;
        if (!Number.isFinite(iv) || iv <= 0 || iv > 900 || (Number.isFinite(cm) && cm > 3)) {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-010',
            title: 'OpenSSH Idle Session Timeout Not Hardened',
            severity: 'Low',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: interval.source,
            technicalExplanation: `ClientAliveInterval=${interval.value}, ClientAliveCountMax=${countMax.value ?? 'default(3)'}. Idle timeout is disabled (0) or exceeds hardened bounds.`,
            riskAndImpact: 'Unattended authenticated SSH sessions can remain open indefinitely.',
            remediationGuidance: 'Configure `ClientAliveInterval 300` and `ClientAliveCountMax 2` (or 0-3 within policy) and reload sshd.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (!interval.uncertainDueToIncludes) {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-010',
            title: 'OpenSSH Idle Session Timeout Configured',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: interval.source,
            technicalExplanation: `ClientAliveInterval=${iv}s and ClientAliveCountMax=${cm}.`,
            riskAndImpact: 'Automatically terminates unresponsive or idle SSH sessions.',
            remediationGuidance: 'Maintain bounded ClientAliveInterval and ClientAliveCountMax values.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // LNX-SSH-011: Protocol Directive (Version-Aware!)
    {
      const proto = resolveDirective('protocol');
      if (versionInfo && (versionInfo.major > 7 || (versionInfo.major === 7 && versionInfo.minor >= 4))) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-011',
          title: 'SSHv1 Protocol Directive Not Applicable on OpenSSH >= 7.4',
          severity: 'Informational',
          resultStatus: 'not_applicable',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: version (${versionInfo.raw})`,
          technicalExplanation: `Detected ${versionInfo.raw}. OpenSSH removed SSH protocol v1 support in OpenSSH 7.4; the Protocol directive is obsolete on this release.`,
          riskAndImpact: 'SSHv1 cannot be enabled in OpenSSH 7.4+.',
          remediationGuidance: 'No action required for SSHv1 on OpenSSH >= 7.4.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else if (proto.value !== null && proto.value.includes('1')) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-011',
          title: 'Legacy SSH Protocol Version 1 Enabled',
          severity: 'Critical',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: proto.source,
          technicalExplanation: `Protocol directive includes legacy SSHv1 ('${proto.value}').`,
          riskAndImpact: 'SSHv1 has severe cryptographic weaknesses.',
          remediationGuidance: 'Set `Protocol 2` and upgrade OpenSSH to a supported version.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-SSH-012: Cryptographic Algorithms (ONLY evaluated when actual ciphers/macs/kex evidence exists!)
    {
      const ciphers = resolveDirective('ciphers');
      const macs = resolveDirective('macs');
      const kex = resolveDirective('kexalgorithms');

      if (ciphers.value === null && macs.value === null && kex.value === null) {
        findings.push({
          moduleId: LINUX_SSHD_MODULE_ID,
          controlId: 'LNX-SSH-012',
          title: 'OpenSSH Cryptographic Algorithms Not Present in Collected Evidence',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: evSource,
          technicalExplanation:
            'None of Ciphers, MACs, or KexAlgorithms were observed in `sshd -T` or sshd_config files. Crypto posture is not assumed safe without effective algorithm lists.',
          riskAndImpact: 'Legacy CBC ciphers, SHA-1/MD5 MACs, or weak DH KEX algorithms cannot be ruled out without `sshd -T` output.',
          remediationGuidance: 'Collect effective `sshd -T` output to evaluate active Ciphers, MACs, and KexAlgorithms.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        const weakFound: string[] = [];
        if (ciphers.value) {
          for (const c of ciphers.value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) {
            if (WEAK_CIPHERS.has(c)) weakFound.push(`cipher:${c}`);
          }
        }
        if (macs.value) {
          for (const m of macs.value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) {
            if (WEAK_MACS.has(m)) weakFound.push(`mac:${m}`);
          }
        }
        if (kex.value) {
          for (const k of kex.value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) {
            if (WEAK_KEX.has(k)) weakFound.push(`kex:${k}`);
          }
        }

        if (weakFound.length > 0) {
          const verNote = versionInfo
            ? ` (OpenSSH ${versionInfo.major}.${versionInfo.minor})`
            : '';
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-012',
            title: `Weak OpenSSH Cryptographic Algorithms Enabled (${weakFound.length})`,
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: ciphers/macs/kexalgorithms`,
            technicalExplanation: `Effective/configured SSH algorithm lists${verNote} include weak or deprecated algorithms: ${weakFound.join(', ')}.`,
            riskAndImpact: 'CBC-mode ciphers, SHA-1/MD5 MACs, and weak DH group1/group14-sha1 KEX degrade transport confidentiality and integrity.',
            remediationGuidance:
              'Restrict sshd to modern AEAD ciphers (chacha20-poly1305@openssh.com, aes256-gcm@openssh.com, aes128-gcm@openssh.com), ETM SHA-2 MACs, and curve25519/sntrup761 KEX.',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['OpenSSH sshd_config(5): Ciphers, MACs, KexAlgorithms'],
          });
        } else if (ciphers.value && macs.value && kex.value && !ciphers.uncertainDueToIncludes) {
          const verNote = versionInfo
            ? ` on OpenSSH ${versionInfo.major}.${versionInfo.minor}`
            : '';
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-012',
            title: 'OpenSSH Ciphers, MACs, and KEX Algorithms Exclude Legacy Weak Primitives',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: ciphers/macs/kexalgorithms`,
            technicalExplanation: `Evaluated Ciphers, MACs, and KexAlgorithms${verNote} contain no flagged weak CBC, MD5, SHA-1, or weak DH algorithms.`,
            riskAndImpact: 'Maintains strong SSH session transport cryptography.',
            remediationGuidance: 'Continue tracking vendor crypto-policies and OpenSSH cryptographic guidance.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: LINUX_SSHD_MODULE_ID,
            controlId: 'LNX-SSH-012',
            title: 'Partial OpenSSH Cryptographic Algorithm Evidence',
            severity: 'Informational',
            resultStatus: 'insufficient_evidence',
            evidenceReferences: [evId],
            evidenceSource: evSource,
            technicalExplanation: `Only a subset of algorithm lists was present (ciphers=${Boolean(ciphers.value)}, macs=${Boolean(macs.value)}, kex=${Boolean(kex.value)}). No weak entries were found in the subset, but full crypto verification requires \`sshd -T\`.`,
            riskAndImpact: 'Unspecified algorithm lists inherit build-time or system crypto-policy defaults.',
            remediationGuidance: 'Collect full `sshd -T` output to verify Ciphers, MACs, and KexAlgorithms.',
            confidence: 'Low',
            evidenceQuality: 'partial',
          });
        }
      }
    }

    return findings;
  },
};
