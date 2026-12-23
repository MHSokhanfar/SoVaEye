import type {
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
  type LinuxCollectedFileRecord,
} from './bundleSchema.ts';

export const LINUX_SUDOERS_MODULE_ID = 'linux_sudoers_privilege_escalation';
export const LINUX_SUDOERS_EVIDENCE_ID = 'linux_sudoers_policy';

export interface ParsedSudoersRule {
  readonly source: string;
  readonly lineNumber: number;
  readonly principalKind: 'group' | 'user' | 'alias';
  readonly principalRedacted: string;
  readonly hostSpec: string;
  readonly runasSpec: string;
  readonly tags: readonly string[];
  readonly commands: readonly string[];
  readonly rawSanitized: string;
}

export interface ParsedSudoersDefaults {
  readonly source: string;
  readonly lineNumber: number;
  readonly scoped: boolean;
  readonly items: readonly string[];
}

export interface ParsedSudoersDocument {
  readonly defaults: ParsedSudoersDefaults[];
  readonly rules: ParsedSudoersRule[];
  readonly includes: { kind: 'include' | 'includedir'; target: string; source: string; lineNumber: number }[];
  readonly unparseableLines: { source: string; lineNumber: number; reason: string }[];
  readonly cmndAliases: Map<string, string[]>;
}

const RISKY_GTFOBINS_BINARIES = new Set([
  'vim',
  'vi',
  'nano',
  'less',
  'more',
  'man',
  'find',
  'awk',
  'gawk',
  'nawk',
  'perl',
  'python',
  'python2',
  'python3',
  'ruby',
  'node',
  'lua',
  'php',
  'bash',
  'sh',
  'dash',
  'zsh',
  'ksh',
  'csh',
  'env',
  'tar',
  'zip',
  'unzip',
  'tee',
  'cp',
  'mv',
  'chmod',
  'chown',
  'ed',
  'sed',
  'rsync',
  'scp',
  'ssh',
  'ftp',
  'nmap',
  'socat',
  'nc',
  'netcat',
  'gdb',
  'strace',
  'ltrace',
  'docker',
  'podman',
  'systemctl',
  'journalctl',
  'mount',
]);

const DANGEROUS_ENV_KEEP_VARS = new Set([
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'PYTHONPATH',
  'PERL5LIB',
  'RUBYLIB',
  'NODE_OPTIONS',
  'PATH',
  'BASH_ENV',
  'ENV',
  'IFS',
]);

function maskPrincipal(principal: string): { kind: 'group' | 'user' | 'alias'; masked: string } {
  const p = principal.trim();
  if (p.startsWith('%')) {
    return { kind: 'group', masked: p };
  }
  if (/^[A-Z0-9_]+$/.test(p)) {
    return { kind: 'alias', masked: p };
  }
  if (p === 'root') {
    return { kind: 'user', masked: 'root' };
  }
  // Mask raw usernames to avoid leaking unnecessary personal account identifiers
  return {
    kind: 'user',
    masked: p.length <= 2 ? 'user:***' : `user:${p[0]}***${p[p.length - 1]}`,
  };
}

/**
 * Joins backslash-continued logical lines in sudoers files while preserving starting line numbers.
 */
function joinContinuationLines(content: string): { text: string; lineNumber: number }[] {
  const rawLines = content.split(/\r?\n/);
  const logical: { text: string; lineNumber: number }[] = [];
  let buf = '';
  let startLine = 1;

  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i] ?? '';
    if (!buf) startLine = i + 1;
    if (line.endsWith('\\') && !line.trimStart().startsWith('#')) {
      buf += line.slice(0, -1) + ' ';
    } else {
      buf += line;
      logical.push({ text: buf, lineNumber: startLine });
      buf = '';
    }
  }
  if (buf) {
    logical.push({ text: buf, lineNumber: startLine });
  }
  return logical;
}

/**
 * Conservative structural sudoers parser (handles comments, #include/#includedir,
 * Defaults, Aliases, User_Spec rules, tags, and flags ambiguous/unparseable lines).
 */
export function parseSudoersContent(
  content: string,
  sourcePath: string,
  doc: ParsedSudoersDocument
): void {
  const logicalLines = joinContinuationLines(content);

  for (const { text, lineNumber } of logicalLines) {
    const trimmed = text.trim();
    if (!trimmed) continue;

    // Handle #include / @include / #includedir / @includedir before stripping comments
    const incMatch = /^[#@](includedir|include)\s+(.+)$/i.exec(trimmed);
    if (incMatch) {
      doc.includes.push({
        kind: incMatch[1].toLowerCase() as 'include' | 'includedir',
        target: incMatch[2].trim().replace(/^"(.*)"$/, '$1'),
        source: sourcePath,
        lineNumber,
      });
      continue;
    }

    if (trimmed.startsWith('#')) continue;

    // Strip inline comments
    const line = trimmed.replace(/\s+#.*$/, '').trim();
    if (!line) continue;

    // Defaults (global or scoped)
    const defMatch = /^Defaults([:@>!][^\s]+)?\s+(.+)$/.exec(line);
    if (defMatch) {
      const scoped = Boolean(defMatch[1]);
      const rawItems = defMatch[2]
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      doc.defaults.push({
        source: sourcePath,
        lineNumber,
        scoped,
        items: rawItems,
      });
      continue;
    }

    // Aliases
    const aliasMatch = /^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)\s+([A-Z0-9_]+)\s*=\s*(.+)$/.exec(
      line
    );
    if (aliasMatch) {
      if (aliasMatch[1] === 'Cmnd_Alias') {
        const cmds = aliasMatch[3]
          .split(',')
          .map((c) => c.trim())
          .filter(Boolean);
        doc.cmndAliases.set(aliasMatch[2], cmds);
      }
      continue;
    }

    // User specification rule: <principal> <host> = [(<runas>)] [TAGS:] <cmnd_list>
    const ruleMatch = /^([^\s=]+)\s+([^\s=]+)\s*=\s*(.+)$/.exec(line);
    if (!ruleMatch) {
      doc.unparseableLines.push({
        source: sourcePath,
        lineNumber,
        reason: 'Sudoers line did not match a recognized Defaults, Alias, Include, or User_Spec grammar.',
      });
      continue;
    }

    const principalRaw = ruleMatch[1];
    const hostSpec = ruleMatch[2];
    let rhs = ruleMatch[3].trim();

    let runasSpec = '(root)';
    const runasMatch = /^\(([^)]+)\)\s*(.*)$/.exec(rhs);
    if (runasMatch) {
      runasSpec = `(${runasMatch[1].trim()})`;
      rhs = runasMatch[2].trim();
    }

    // Split command list by commas outside parentheses/quotes
    const rawCmdSpecs = rhs
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const tags = new Set<string>();
    const commands: string[] = [];

    for (let spec of rawCmdSpecs) {
      let tagMatched = true;
      while (tagMatched) {
        tagMatched = false;
        const t = /^(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW)\s*:\s*(.*)$/.exec(
          spec
        );
        if (t) {
          tags.add(t[1]);
          spec = t[2].trim();
          tagMatched = true;
        }
      }
      if (spec) commands.push(spec);
    }

    if (commands.length === 0) {
      doc.unparseableLines.push({
        source: sourcePath,
        lineNumber,
        reason: 'Rule had no parseable command specifications after tags.',
      });
      continue;
    }

    const masked = maskPrincipal(principalRaw);
    doc.rules.push({
      source: sourcePath,
      lineNumber,
      principalKind: masked.kind,
      principalRedacted: masked.masked,
      hostSpec,
      runasSpec,
      tags: Array.from(tags),
      commands,
      rawSanitized: `${masked.masked} ${hostSpec}=${runasSpec} ${Array.from(tags).join(':')} ${commands.join(', ')}`.trim(),
    });
  }
}

function isStrictSudoersMode(mode: string | null): boolean {
  if (!mode) return false;
  const normalized = mode.padStart(4, '0');
  return normalized === '0440' || normalized === '0400';
}

function extractBinaryBaseName(commandSpec: string): string | null {
  const cleaned = commandSpec.replace(/^!/, '').trim();
  const firstToken = cleaned.split(/\s+/)[0] ?? '';
  if (!firstToken || firstToken === 'ALL') return null;
  const parts = firstToken.split('/');
  return (parts[parts.length - 1] ?? '').toLowerCase() || null;
}

export const linuxSudoersPrivilegeModule: ExecutableAssessmentModule = {
  id: LINUX_SUDOERS_MODULE_ID,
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
            evidenceId: LINUX_SUDOERS_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = parsed.bundle.modules.sudoers;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_SUDOERS_SECTION',
            stage: 'evidence_collection',
            message: 'Offline Linux bundle does not contain a modules.sudoers evidence section.',
            evidenceId: LINUX_SUDOERS_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildLinuxSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: LINUX_SUDOERS_EVIDENCE_ID,
      sectionName: 'sudoers',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [LINUX_SUDOERS_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = batch.evidence.find((e) => e.evidenceType === LINUX_SUDOERS_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_SUDOERS_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_SUDOERS_EVIDENCE',
            stage: 'evidence_validation',
            message: 'Sudoers policy evidence is required.',
            evidenceId: LINUX_SUDOERS_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    return {
      valid: true,
      normalizedEvidence: [ev],
      missingRequiredEvidenceIds: [],
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const ev: InfrastructureEvidence | undefined = validated.normalizedEvidence.find(
      (e) => e.evidenceType === LINUX_SUDOERS_EVIDENCE_ID
    );
    if (!ev) return [];

    const evId = ev.evidenceId;
    const evSource = `${ev.sourceMetadata?.filename ?? 'offline_bundle'} :: modules.sudoers`;
    const content = ev.content as Record<string, unknown>;
    const section = (content.section ?? {}) as Record<string, unknown>;
    const findings: AssessmentControlFindingDraft[] = [];

    if (Boolean(content.stale)) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-000-STALE',
        title: 'Offline Evidence Bundle Is Stale',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Imported bundle is ${String(content.ageHours ?? 'unknown')} hours old.`,
        riskAndImpact: 'Sudoers rules may have changed since collection.',
        remediationGuidance: 'Collect a fresh offline bundle using sovaeye-linux-collector.sh.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    const mainFile = parseLinuxFileRecord(section.mainFile);
    const dropInFiles: LinuxCollectedFileRecord[] = Array.isArray(section.dropInFiles)
      ? section.dropInFiles
          .map((d) => parseLinuxFileRecord(d))
          .filter((d): d is LinuxCollectedFileRecord => Boolean(d))
      : [];
    const dropInDirReadable = section.dropInDirectoryReadable !== false;

    const syntax =
      section.syntaxCheck && typeof section.syntaxCheck === 'object'
        ? (section.syntaxCheck as Record<string, unknown>)
        : null;

    if (syntax && syntax.valid === false) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-001',
        title: 'Sudoers Syntax Validation Failed (visudo -c)',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: visudo -c`,
        technicalExplanation: `visudo -c exited with code ${String(syntax.exitCode ?? 'non-zero')}: ${String(syntax.output ?? '').slice(0, 400)}`,
        riskAndImpact: 'Malformed sudoers files can break administrative privilege escalation or produce unexpected sudo evaluation.',
        remediationGuidance: 'Inspect and fix sudoers syntax using `visudo` until `visudo -c` passes cleanly.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['sudoers(5): visudo syntax validation'],
      });
    }

    // If /etc/sudoers could not be read at all (e.g. unprivileged collector or symlink)
    if (!mainFile || !mainFile.exists) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-COLLECTION',
        title: '/etc/sudoers Not Present in Evidence Bundle',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: 'No /etc/sudoers file record was found in the collected bundle (sudo may not be installed or file metadata was omitted).',
        riskAndImpact: 'Sudo privilege escalation boundaries could not be assessed.',
        remediationGuidance: 'Verify whether sudo is installed and re-run the collector with read access to /etc/sudoers and /etc/sudoers.d.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
      return findings;
    }

    if (mainFile.isSymlink || !mainFile.readable || typeof mainFile.content !== 'string') {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-COLLECTION',
        title: mainFile.isSymlink
          ? 'Symlink Rejected for /etc/sudoers'
          : 'Insufficient Permissions to Read /etc/sudoers',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: /etc/sudoers`,
        technicalExplanation: mainFile.isSymlink
          ? 'Collector refused to follow a symlink at /etc/sudoers.'
          : 'The collector did not have sufficient read privileges to inspect /etc/sudoers (standard /etc/sudoers mode is 0440 root:root).',
        riskAndImpact: 'Sudoers privilege rules could not be evaluated; missing evidence is never marked PASS.',
        remediationGuidance: 'Run sovaeye-linux-collector.sh with read-only audit privileges able to read /etc/sudoers and /etc/sudoers.d.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
      return findings;
    }

    // LNX-SUDO-002: Ownership & permissions on /etc/sudoers and /etc/sudoers.d/*
    const allFiles: LinuxCollectedFileRecord[] = [mainFile, ...dropInFiles];
    const badPerms: string[] = [];
    let metadataChecked = 0;
    for (const f of allFiles) {
      if (!f.exists || f.isSymlink) continue;
      if (f.ownerUid !== null && f.ownerGid !== null && f.mode !== null) {
        metadataChecked++;
        if (f.ownerUid !== 0 || f.ownerGid !== 0 || !isStrictSudoersMode(f.mode)) {
          badPerms.push(`${f.path} (uid=${f.ownerUid}, gid=${f.ownerGid}, mode=${f.mode})`);
        }
      }
    }
    if (badPerms.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-002',
        title: 'Insecure Ownership or Permissions on Sudoers Files',
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: file metadata`,
        technicalExplanation: `Sudoers files with non-root ownership or overly permissive modes: ${badPerms.join('; ')}.`,
        riskAndImpact: 'Non-root ownership or write permissions on sudoers files can enable trivial local privilege escalation to root.',
        remediationGuidance: 'Set `chown root:root` and `chmod 0440` on /etc/sudoers and all files under /etc/sudoers.d/.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['sudoers(5): file ownership and mode 0440'],
      });
    } else if (metadataChecked > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-002',
        title: 'Sudoers Files Have Strict Root Ownership and Mode (0440/0400)',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: file metadata`,
        technicalExplanation: `Verified root:root ownership and 0440/0400 mode across ${metadataChecked} sudoers file(s).`,
        riskAndImpact: 'Protects sudoers policy files against unauthorized local tampering.',
        remediationGuidance: 'Maintain root:root ownership and 0440 mode on all sudoers files.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // Parse /etc/sudoers and readable drop-in files
    const doc: ParsedSudoersDocument = {
      defaults: [],
      rules: [],
      includes: [],
      unparseableLines: [],
      cmndAliases: new Map(),
    };
    parseSudoersContent(mainFile.content, mainFile.path, doc);

    const unreadableDropIns: string[] = [];
    for (const d of dropInFiles) {
      if (d.exists && d.readable && typeof d.content === 'string') {
        parseSudoersContent(d.content, d.path, doc);
      } else if (d.exists) {
        unreadableDropIns.push(d.path);
      }
    }

    const includesDropInDir = doc.includes.some((i) => i.kind === 'includedir' && i.target.includes('sudoers.d'));
    if ((includesDropInDir && !dropInDirReadable) || unreadableDropIns.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-003',
        title: 'Incomplete Sudoers Drop-In Visibility (/etc/sudoers.d)',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: /etc/sudoers.d`,
        technicalExplanation: !dropInDirReadable
          ? '/etc/sudoers includes /etc/sudoers.d, but the collector could not list or read /etc/sudoers.d.'
          : `Unreadable drop-in files in /etc/sudoers.d: ${unreadableDropIns.join(', ')}.`,
        riskAndImpact: 'Privilege escalation rules frequently reside in /etc/sudoers.d drop-in files.',
        remediationGuidance: 'Re-run the collector with read permissions on /etc/sudoers.d and all drop-in policy files.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    }

    // LNX-SUDO-004: Unparseable or ambiguous rules flagged for manual review (never ignored)
    if (doc.unparseableLines.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-004',
        title: `Ambiguous or Unparseable Sudoers Rules Require Manual Review (${doc.unparseableLines.length})`,
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Conservative parser flagged ${doc.unparseableLines.length} line(s) that could not be unambiguously parsed: ${doc.unparseableLines
          .slice(0, 5)
          .map((u) => `${u.source}:${u.lineNumber}`)
          .join(', ')}.`,
        riskAndImpact: 'Complex or non-standard sudoers grammar may grant unintended privilege escalation if skipped.',
        remediationGuidance: 'Manually review the flagged lines with `visudo -c` and simplify sudoers rules where possible.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    }

    // Expand command aliases conservatively for analysis
    const expandCommands = (cmds: readonly string[]): string[] => {
      const expanded: string[] = [];
      for (const c of cmds) {
        const aliasCmds = doc.cmndAliases.get(c);
        if (aliasCmds) {
          expanded.push(...aliasCmds);
        } else {
          expanded.push(c);
        }
      }
      return expanded;
    };

    // LNX-SUDO-005: NOPASSWD rules & broad ALL rules
    const nonRootRules = doc.rules.filter((r) => r.principalRedacted !== 'root');
    const nopasswdAll: string[] = [];
    const nopasswdScoped: string[] = [];
    const broadAllRules: string[] = [];
    const wildcardRules: string[] = [];
    const unconstrainedRiskyBinaries: string[] = [];
    const argumentConstrainedRiskyBinaries: string[] = [];
    const setenvRules: string[] = [];

    const ALWAYS_INTERACTIVE_OR_UNRESTRICTED = new Set([
      'bash',
      'sh',
      'dash',
      'zsh',
      'ksh',
      'csh',
      'su',
      'sudo',
      'vim',
      'vi',
      'nano',
      'ed',
      'less',
      'more',
      'man',
      'python',
      'python2',
      'python3',
      'perl',
      'ruby',
      'php',
      'lua',
      'node',
      'awk',
      'gawk',
      'env',
      'gdb',
      'strace',
      'docker',
    ]);

    for (const rule of nonRootRules) {
      const cmds = expandCommands(rule.commands);
      const hasNoPasswd = rule.tags.includes('NOPASSWD');
      const hasAllCmd = cmds.some((c) => c === 'ALL');
      const loc = `${rule.source}:${rule.lineNumber} (${rule.principalRedacted})`;

      if (hasNoPasswd && hasAllCmd) {
        nopasswdAll.push(loc);
      } else if (hasNoPasswd) {
        nopasswdScoped.push(`${loc} -> ${cmds.join(', ')}`);
      }

      if (hasAllCmd && !hasNoPasswd && rule.principalKind !== 'group') {
        broadAllRules.push(loc);
      }

      if (rule.tags.includes('SETENV')) {
        setenvRules.push(loc);
      }

      for (const cmd of cmds) {
        if (cmd.startsWith('!')) continue;
        const hasWildcard = cmd.includes('*') || cmd.includes('?');
        if (hasWildcard) {
          wildcardRules.push(`${loc} [${cmd}]`);
        }
        const bin = extractBinaryBaseName(cmd);
        if (bin && RISKY_GTFOBINS_BINARIES.has(bin) && !rule.tags.includes('NOEXEC')) {
          const parts = cmd.trim().split(/\s+/);
          const hasPinnedArgs = parts.length > 1 && !hasWildcard;
          if (!hasPinnedArgs || ALWAYS_INTERACTIVE_OR_UNRESTRICTED.has(bin)) {
            unconstrainedRiskyBinaries.push(`${loc} [${cmd}]`);
          } else {
            argumentConstrainedRiskyBinaries.push(`${loc} [${cmd}]`);
          }
        }
      }
    }

    if (nopasswdAll.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-005',
        title: `Passwordless Unrestricted Root Sudo (NOPASSWD: ALL) Detected (${nopasswdAll.length})`,
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Found ${nopasswdAll.length} rule(s) granting passwordless unrestricted ALL command execution: ${nopasswdAll.join('; ')}.`,
        riskAndImpact: 'Any compromise of an authorized account or process immediately yields silent root access without re-authentication.',
        remediationGuidance: 'Remove `NOPASSWD: ALL` rules and require password/MFA re-authentication or narrowly scoped non-interactive automation commands.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['sudoers(5): NOPASSWD tag'],
      });
    } else if (nopasswdScoped.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-005',
        title: `Scoped NOPASSWD Sudo Rules Detected (${nopasswdScoped.length})`,
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Found ${nopasswdScoped.length} scoped NOPASSWD rule(s): ${nopasswdScoped.slice(0, 5).join('; ')}.`,
        riskAndImpact: 'Scoped NOPASSWD rules reduce authentication friction for compromised accounts if any permitted command allows argument injection or shell escape.',
        remediationGuidance: 'Audit each NOPASSWD command for argument safety, pin exact absolute paths and arguments, or remove NOPASSWD where human interactive use applies.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (dropInDirReadable && unreadableDropIns.length === 0 && doc.unparseableLines.length === 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-005',
        title: 'No Passwordless (NOPASSWD) Sudo Rules Detected',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: 'No non-root NOPASSWD rules were observed across /etc/sudoers and readable /etc/sudoers.d files.',
        riskAndImpact: 'Requires re-authentication before sudo privilege elevation.',
        remediationGuidance: 'Continue prohibiting unnecessary NOPASSWD directives.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // LNX-SUDO-006: Wildcard command specs
    if (wildcardRules.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-006',
        title: `Wildcard Command Specifications in Sudoers (${wildcardRules.length})`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Sudoers rules include shell glob wildcards (* or ?): ${wildcardRules.slice(0, 6).join('; ')}.`,
        riskAndImpact: 'Wildcards in sudoers command arguments or paths frequently enable path traversal or arbitrary flag injection leading to privilege escalation.',
        remediationGuidance: 'Replace wildcard command rules with explicit, pinned command paths and fixed arguments or a root-owned wrapper script.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // LNX-SUDO-007: Unconstrained shell/editor/interpreter binaries vs argument-pinned utilities
    if (unconstrainedRiskyBinaries.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-007',
        title: `Sudoers Grants Unconstrained Shell-Escape / Interpreter Binaries (${unconstrainedRiskyBinaries.length})`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Rules allow execution of interactive editors, interpreters, or unconstrained privilege-escalation-prone utilities without NOEXEC: ${unconstrainedRiskyBinaries.slice(0, 6).join('; ')}.`,
        riskAndImpact: 'Unconstrained editors (vim/less), shells, or interpreters run as root frequently allow escaping into an arbitrary root shell unless restricted by NOEXEC or replaced with sudoedit.',
        remediationGuidance: 'Remove direct sudo access to interactive editors, shells, and interpreters; use `sudoedit` for file editing or narrowly scoped wrapper scripts.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (argumentConstrainedRiskyBinaries.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-007',
        title: `Elevated-Risk Utilities Granted With Pinned Arguments — Manual Review Required (${argumentConstrainedRiskyBinaries.length})`,
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Rules reference utilities with known GTFOBins techniques, but explicit arguments are pinned without wildcards: ${argumentConstrainedRiskyBinaries.slice(0, 6).join('; ')}. Binary name alone does NOT confirm privilege escalation; exploitability depends on exact subcommand, pager behavior (e.g., --no-pager), and target file ownership.`,
        riskAndImpact: 'Even pinned arguments can allow interactive pager escapes (e.g., systemctl status without --no-pager) or archive extraction attacks if not constrained by NOEXEC.',
        remediationGuidance: 'Review each pinned command for pager escapes or flag abuse, add `NOEXEC:` where supported, or use `--no-pager` / root-owned wrapper scripts.',
        confidence: 'Medium',
        evidenceQuality: 'verified',
      });
    }

    // LNX-SUDO-008: Environment preservation risks (!env_reset, dangerous env_keep, SETENV)
    const allDefaultItems = doc.defaults.flatMap((d) => d.items);
    const hasNegatedEnvReset = allDefaultItems.some((i) => /^!env_reset$/i.test(i));
    const hasEnvReset = allDefaultItems.some((i) => /^env_reset$/i.test(i));
    const dangerousEnvKeeps: string[] = [];
    for (const item of allDefaultItems) {
      const m = /^env_keep\s*\+?=\s*"?([^"]+)"?$/i.exec(item);
      if (m) {
        for (const v of m[1].split(/\s+/).filter(Boolean)) {
          if (DANGEROUS_ENV_KEEP_VARS.has(v.toUpperCase())) {
            dangerousEnvKeeps.push(v);
          }
        }
      }
    }

    if (hasNegatedEnvReset || dangerousEnvKeeps.length > 0 || setenvRules.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-008',
        title: 'Dangerous Sudo Environment Variable Preservation Detected',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: [
          hasNegatedEnvReset ? '`Defaults !env_reset` disables environment sanitization.' : '',
          dangerousEnvKeeps.length > 0
            ? `Dangerous env_keep variables preserved: ${Array.from(new Set(dangerousEnvKeeps)).join(', ')}.`
            : '',
          setenvRules.length > 0 ? `Rules grant SETENV: ${setenvRules.join('; ')}.` : '',
        ]
          .filter(Boolean)
          .join(' '),
        riskAndImpact: 'Preserving loader or interpreter variables (LD_PRELOAD, PYTHONPATH, PATH) or granting SETENV permits arbitrary code execution as root.',
        remediationGuidance: 'Enforce `Defaults env_reset`, remove dangerous variables from `env_keep`, and remove `SETENV` tags.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (hasEnvReset) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-008',
        title: 'Sudo Environment Sanitization (env_reset) Enforced',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: '`Defaults env_reset` is enabled with no flagged dangerous env_keep variables or SETENV tags.',
        riskAndImpact: 'Prevents environment-variable injection across sudo privilege boundaries.',
        remediationGuidance: 'Maintain `Defaults env_reset` and `Defaults secure_path`.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // LNX-SUDO-009: Hardening Defaults (use_pty, logfile, secure_path)
    const hasUsePty = allDefaultItems.some((i) => /^use_pty$/i.test(i));
    const hasLogfile = allDefaultItems.some((i) => /^logfile\s*=/i.test(i));
    const hasSecurePath = allDefaultItems.some((i) => /^secure_path\s*=/i.test(i));
    const missingDefaults: string[] = [];
    if (!hasUsePty) missingDefaults.push('use_pty');
    if (!hasLogfile) missingDefaults.push('logfile');
    if (!hasSecurePath) missingDefaults.push('secure_path');

    if (missingDefaults.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-009',
        title: `Recommended Sudo Hardening Defaults Missing (${missingDefaults.join(', ')})`,
        severity: 'Low',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Missing explicit sudo hardening Defaults: ${missingDefaults.join(', ')}.`,
        riskAndImpact: 'Omitting use_pty exposes TTY input injection; omitting logfile reduces auditability; omitting secure_path risks PATH hijacking.',
        remediationGuidance: 'Add `Defaults use_pty`, `Defaults logfile="/var/log/sudo.log"`, and `Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"` via visudo.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-009',
        title: 'Sudo Hardening Defaults (use_pty, logfile, secure_path) Configured',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: 'Verified explicit `Defaults use_pty`, `Defaults logfile=...`, and `Defaults secure_path=...`.',
        riskAndImpact: 'Enforces PTY isolation, dedicated audit logging, and trusted binary search paths.',
        remediationGuidance: 'Maintain these sudo Defaults across all hosts.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // LNX-SUDO-010: Broad non-group ALL rules informational/warning note
    if (broadAllRules.length > 0) {
      findings.push({
        moduleId: LINUX_SUDOERS_MODULE_ID,
        controlId: 'LNX-SUDO-010',
        title: `Individual Non-Root Accounts Granted Unrestricted ALL Sudo (${broadAllRules.length})`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Detected ${broadAllRules.length} direct non-group user rule(s) granting ALL commands: ${broadAllRules.join('; ')}.`,
        riskAndImpact: 'Direct user-level ALL rules are harder to audit and revoke than centrally managed privileged groups.',
        remediationGuidance: 'Manage administrative privilege through dedicated groups (wheel/sudo) or narrowly scoped command roles.',
        confidence: 'Medium',
        evidenceQuality: 'verified',
      });
    }

    return findings;
  },
};
