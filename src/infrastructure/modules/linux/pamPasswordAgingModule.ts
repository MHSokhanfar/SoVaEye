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
  type LinuxDistributionSupportResult,
} from './bundleSchema.ts';

export const LINUX_PAM_MODULE_ID = 'linux_pam_password_account_aging';
export const LINUX_PAM_EVIDENCE_ID = 'linux_pam_login_defs';

export function parseKeyValueConfig(
  content: string,
  separator: 'whitespace' | 'equals'
): ReadonlyMap<string, string> {
  const map = new Map<string, string>();
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const noComment = trimmed.replace(/\s+#.*$/, '').trim();
    if (!noComment) continue;
    if (separator === 'equals') {
      const eq = noComment.indexOf('=');
      if (eq <= 0) continue;
      map.set(noComment.slice(0, eq).trim().toLowerCase(), noComment.slice(eq + 1).trim());
    } else {
      const m = /^([A-Za-z0-9_]+)\s+(.+)$/.exec(noComment);
      if (!m) continue;
      map.set(m[1].toUpperCase(), m[2].trim());
    }
  }
  return map;
}

export interface ParsedPamModuleLine {
  readonly file: string;
  readonly lineNumber: number;
  readonly type: string;
  readonly control: string;
  readonly module: string;
  readonly args: readonly string[];
}

export function parsePamFile(content: string, filePath: string): ParsedPamModuleLine[] {
  const entries: ParsedPamModuleLine[] = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] ?? '').trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('@include')) continue;
    // Match: type control module [args...]
    // Control can be bracketed like [success=1 default=ignore]
    const m = /^(-?(?:auth|account|password|session))\s+(\[[^\]]+\]|[^\s]+)\s+([^\s]+)(?:\s+(.*))?$/.exec(
      trimmed
    );
    if (!m) continue;
    const rawMod = m[3].trim();
    const modName = rawMod.includes('/') ? rawMod.slice(rawMod.lastIndexOf('/') + 1) : rawMod;
    const args = (m[4] ?? '')
      .trim()
      .split(/\s+/)
      .filter(Boolean);
    entries.push({
      file: filePath,
      lineNumber: i + 1,
      type: m[1].replace(/^-/, ''),
      control: m[2],
      module: modName,
      args,
    });
  }
  return entries;
}

function getNumericArg(args: readonly string[], key: string): number | null {
  const prefix = `${key.toLowerCase()}=`;
  for (const a of args) {
    if (a.toLowerCase().startsWith(prefix)) {
      const n = Number(a.slice(prefix.length));
      if (Number.isFinite(n)) return n;
    }
  }
  return null;
}

export const linuxPamPasswordAgingModule: ExecutableAssessmentModule = {
  id: LINUX_PAM_MODULE_ID,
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
            evidenceId: LINUX_PAM_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = parsed.bundle.modules.pam;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_PAM_SECTION',
            stage: 'evidence_collection',
            message: 'Offline Linux bundle does not contain a modules.pam evidence section.',
            evidenceId: LINUX_PAM_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildLinuxSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: LINUX_PAM_EVIDENCE_ID,
      sectionName: 'pam',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [LINUX_PAM_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = batch.evidence.find((e) => e.evidenceType === LINUX_PAM_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_PAM_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_PAM_EVIDENCE',
            stage: 'evidence_validation',
            message: 'PAM and account aging evidence is required.',
            evidenceId: LINUX_PAM_EVIDENCE_ID,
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
      (e) => e.evidenceType === LINUX_PAM_EVIDENCE_ID
    );
    if (!ev) return [];

    const evId = ev.evidenceId;
    const evSource = `${ev.sourceMetadata?.filename ?? 'offline_bundle'} :: modules.pam`;
    const content = ev.content as Record<string, unknown>;
    const section = (content.section ?? {}) as Record<string, unknown>;
    const distro = content.distroSupport as LinuxDistributionSupportResult | undefined;
    const findings: AssessmentControlFindingDraft[] = [];

    if (Boolean(content.stale)) {
      findings.push({
        moduleId: LINUX_PAM_MODULE_ID,
        controlId: 'LNX-PAM-000-STALE',
        title: 'Offline Evidence Bundle Is Stale',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Imported bundle is ${String(content.ageHours ?? 'unknown')} hours old.`,
        riskAndImpact: 'PAM and account aging policies may have changed since collection.',
        remediationGuidance: 'Collect a fresh offline bundle with sovaeye-linux-collector.sh.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    const loginDefsFile = parseLinuxFileRecord(section.loginDefs);
    const useraddFile = parseLinuxFileRecord(section.useraddDefaults);
    const pwqualityFile = parseLinuxFileRecord(section.pwqualityConf);
    const faillockFile = parseLinuxFileRecord(section.faillockConf);
    const pamFiles: LinuxCollectedFileRecord[] = Array.isArray(section.pamFiles)
      ? section.pamFiles
          .map((f) => parseLinuxFileRecord(f))
          .filter((f): f is LinuxCollectedFileRecord => Boolean(f))
      : [];

    const loginDefsMap =
      loginDefsFile?.readable && typeof loginDefsFile.content === 'string'
        ? parseKeyValueConfig(loginDefsFile.content, 'whitespace')
        : null;
    const useraddMap =
      useraddFile?.readable && typeof useraddFile.content === 'string'
        ? parseKeyValueConfig(useraddFile.content, 'equals')
        : null;
    const pwqualityMap =
      pwqualityFile?.readable && typeof pwqualityFile.content === 'string'
        ? parseKeyValueConfig(pwqualityFile.content, 'equals')
        : null;
    const faillockMap =
      faillockFile?.readable && typeof faillockFile.content === 'string'
        ? parseKeyValueConfig(faillockFile.content, 'equals')
        : null;

    // Determine distro-expected PAM stack files
    const expectedPamPaths: readonly string[] =
      distro?.family === 'rhel_family'
        ? ['/etc/pam.d/system-auth', '/etc/pam.d/password-auth']
        : distro?.family === 'debian_family' || distro?.family === 'suse_family'
          ? ['/etc/pam.d/common-password', '/etc/pam.d/common-auth']
          : [];

    const readablePamFiles = pamFiles.filter(
      (f) => f.exists && !f.isSymlink && f.readable && typeof f.content === 'string'
    );
    const pamEntries: ParsedPamModuleLine[] = readablePamFiles.flatMap((f) =>
      parsePamFile(f.content!, f.path)
    );
    const readablePamPathSet = new Set(readablePamFiles.map((f) => f.path));

    // LNX-PAM-001: Distro-specific PAM stack completeness (never infer complete policy from a single file)
    if (!distro || !distro.supported || distro.family === 'unsupported') {
      findings.push({
        moduleId: LINUX_PAM_MODULE_ID,
        controlId: 'LNX-PAM-001',
        title: 'PAM Stack Layout Not Assessed on Unsupported Linux Distribution',
        severity: 'Informational',
        resultStatus: 'not_assessed',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation:
          distro?.supportNote ??
          'Unsupported Linux distribution; distribution-specific PAM file conventions cannot be assumed.',
        riskAndImpact: 'PAM configuration paths vary widely outside Ubuntu/Debian/RHEL-family/SLES.',
        remediationGuidance: 'Review PAM stack files manually according to the target distribution documentation.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else {
      const missingPam = expectedPamPaths.filter((p) => !readablePamPathSet.has(p));
      if (missingPam.length > 0) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-001',
          title: `Missing Expected PAM Stack Files for ${distro.displayName}`,
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/pam.d`,
          technicalExplanation: `Expected PAM files for ${distro.family.replace('_', ' ')} were missing or unreadable: ${missingPam.join(', ')}. Complete password/lockout policy cannot be inferred from a single file.`,
          riskAndImpact: 'Missing PAM stack files prevent verifying whether pwquality, pwhistory, faillock, and strong hashing are actually invoked.',
          remediationGuidance: 'Collect all distribution-specific /etc/pam.d/* authentication and password stack files.',
          confidence: 'Low',
          evidenceQuality: 'partial',
        });
      }
    }

    // LNX-PAM-002: Password Quality (pam_pwquality + pwquality.conf + conflict detection)
    {
      const pwqLines = pamEntries.filter(
        (e) => e.type === 'password' && e.module === 'pam_pwquality.so'
      );
      if (readablePamFiles.length === 0) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-002',
          title: 'Password Complexity (pam_pwquality) Not Verifiable Without PAM Stack Files',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: evSource,
          technicalExplanation: 'No readable PAM stack files were collected; pwquality.conf alone does not confirm pam_pwquality.so is active.',
          riskAndImpact: 'An unreferenced pwquality.conf provides zero password complexity enforcement.',
          remediationGuidance: 'Collect /etc/pam.d/common-password (Debian/Ubuntu/SLES) or system-auth/password-auth (RHEL-family).',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (pwqLines.length === 0) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-002',
          title: 'PAM Password Quality Module (pam_pwquality.so) Not Configured',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/pam.d`,
          technicalExplanation: 'None of the inspected PAM password stacks invoke `pam_pwquality.so`.',
          riskAndImpact: 'Users may set short, dictionary-based, or trivial local passwords.',
          remediationGuidance: 'Install and enable `pam_pwquality.so` in the PAM password stack and configure `/etc/security/pwquality.conf` with `minlen = 14`.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['Linux-PAM: pam_pwquality(8)'],
        });
      } else {
        const pamMinlen = getNumericArg(pwqLines[0].args, 'minlen');
        const confMinlenRaw = pwqualityMap?.get('minlen');
        const confMinlen = confMinlenRaw !== undefined ? Number(confMinlenRaw) : null;
        const effectiveMinlen = pamMinlen ?? (confMinlen !== null && Number.isFinite(confMinlen) ? confMinlen : null);

        if (pamMinlen !== null && confMinlen !== null && Number.isFinite(confMinlen) && pamMinlen !== confMinlen) {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-002',
            title: `Conflicting Password Minimum Length Between PAM Stack (${pamMinlen}) and pwquality.conf (${confMinlen})`,
            severity: 'Medium',
            resultStatus: 'warning',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: ${pwqLines[0].file}:${pwqLines[0].lineNumber} vs /etc/security/pwquality.conf`,
            technicalExplanation: `PAM inline argument minlen=${pamMinlen} overrides /etc/security/pwquality.conf minlen=${confMinlen}.`,
            riskAndImpact: 'Inline PAM overrides can silently weaken centralized pwquality.conf policy.',
            remediationGuidance: 'Remove conflicting inline minlen arguments from PAM files and enforce `minlen = 14` in `/etc/security/pwquality.conf`.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (effectiveMinlen === null) {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-002',
            title: 'pam_pwquality Enabled Without Explicit minlen Policy',
            severity: 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: ${pwqLines[0].file}:${pwqLines[0].lineNumber}`,
            technicalExplanation: 'pam_pwquality.so is configured, but no explicit `minlen` threshold was found in PAM arguments or /etc/security/pwquality.conf (default is only 8/9 characters).',
            riskAndImpact: 'Weak default password length increases offline and online guessing risk.',
            remediationGuidance: 'Set `minlen = 14` and `minclass = 3` (or character credits) in `/etc/security/pwquality.conf`.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (effectiveMinlen < 12) {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-002',
            title: `PAM Password Minimum Length Too Short (minlen=${effectiveMinlen} < 12)`,
            severity: 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: ${pwqLines[0].file}:${pwqLines[0].lineNumber}`,
            technicalExplanation: `Effective pam_pwquality minlen is ${effectiveMinlen}, below the hardened minimum of 12-14 characters.`,
            riskAndImpact: 'Short local passwords are more susceptible to brute-force and offline cracking.',
            remediationGuidance: 'Set `minlen = 14` in `/etc/security/pwquality.conf`.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-002',
            title: `PAM Password Quality Enforced (minlen=${effectiveMinlen})`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: ${pwqLines[0].file}:${pwqLines[0].lineNumber}`,
            technicalExplanation: `pam_pwquality.so is active with effective minlen=${effectiveMinlen}.`,
            riskAndImpact: 'Enforces minimum password length on local password changes.',
            remediationGuidance: 'Maintain pam_pwquality with minlen >= 14.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // LNX-PAM-003: Password History (pam_pwhistory or pam_unix remember)
    if (readablePamFiles.length > 0) {
      const pwhistLines = pamEntries.filter(
        (e) => e.type === 'password' && e.module === 'pam_pwhistory.so'
      );
      const pamUnixPwLines = pamEntries.filter(
        (e) => e.type === 'password' && e.module === 'pam_unix.so'
      );
      const rememberVal =
        (pwhistLines[0] ? getNumericArg(pwhistLines[0].args, 'remember') : null) ??
        (pamUnixPwLines[0] ? getNumericArg(pamUnixPwLines[0].args, 'remember') : null);

      if (rememberVal === null || rememberVal < 5) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-003',
          title:
            rememberVal === null
              ? 'PAM Password Reuse History Not Enforced'
              : `PAM Password History Too Short (remember=${rememberVal} < 5)`,
          severity: 'Low',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/pam.d`,
          technicalExplanation:
            rememberVal === null
              ? 'Neither pam_pwhistory.so nor pam_unix.so sets a `remember=` password history depth.'
              : `Password history is limited to remember=${rememberVal} (recommended >= 5).`,
          riskAndImpact: 'Users can immediately recycle compromised or expired passwords.',
          remediationGuidance: 'Configure `pam_pwhistory.so` with `remember=5` (or higher) in the PAM password stack.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-003',
          title: `PAM Password History Enforced (remember=${rememberVal})`,
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/pam.d`,
          technicalExplanation: `Password reuse prevention is configured with remember=${rememberVal}.`,
          riskAndImpact: 'Prevents immediate reuse of previous passwords.',
          remediationGuidance: 'Maintain password history depth >= 5.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-PAM-004: Password Hashing Algorithm (login.defs ENCRYPT_METHOD vs pam_unix.so)
    {
      const loginEncrypt = loginDefsMap?.get('ENCRYPT_METHOD')?.toUpperCase() ?? null;
      const pamUnixPw = pamEntries.filter((e) => e.type === 'password' && e.module === 'pam_unix.so');
      const pamArgsLower = pamUnixPw.flatMap((e) => e.args.map((a) => a.toLowerCase()));
      const pamHasStrongHash =
        pamArgsLower.includes('yescrypt') ||
        pamArgsLower.includes('sha512') ||
        pamArgsLower.includes('gost_yescrypt');
      const pamHasWeakHash =
        pamArgsLower.includes('md5') ||
        pamArgsLower.includes('bigcrypt') ||
        pamArgsLower.includes('des');

      if (pamHasWeakHash) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-004',
          title: 'Weak Password Hashing Algorithm Configured in pam_unix.so',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: pam_unix.so`,
          technicalExplanation: `pam_unix.so specifies a legacy weak password hash algorithm (md5/des/bigcrypt) in ${pamUnixPw[0]?.file ?? 'PAM stack'}${loginEncrypt ? ` (login.defs ENCRYPT_METHOD=${loginEncrypt})` : ''}.`,
          riskAndImpact: 'Weak password hashes are rapidly cracked offline if /etc/shadow is ever disclosed.',
          remediationGuidance: 'Configure `yescrypt` or `sha512` on `pam_unix.so` and set `ENCRYPT_METHOD YESCRYPT` (or `SHA512`) in `/etc/login.defs`.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else if (loginEncrypt && !['SHA512', 'YESCRYPT'].includes(loginEncrypt)) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-004',
          title: `Weak ENCRYPT_METHOD in /etc/login.defs (${loginEncrypt})`,
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/login.defs`,
          technicalExplanation: `/etc/login.defs sets ENCRYPT_METHOD=${loginEncrypt} instead of YESCRYPT or SHA512.`,
          riskAndImpact: 'New or updated local password hashes may use weak legacy hashing algorithms.',
          remediationGuidance: 'Set `ENCRYPT_METHOD YESCRYPT` or `ENCRYPT_METHOD SHA512` in `/etc/login.defs` and align `pam_unix.so`.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else if (pamHasStrongHash || (loginEncrypt && ['SHA512', 'YESCRYPT'].includes(loginEncrypt))) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-004',
          title: 'Strong Password Hashing Algorithm Configured (SHA-512 / yescrypt)',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/login.defs & pam_unix.so`,
          technicalExplanation: `Strong password hashing verified (login.defs ENCRYPT_METHOD=${loginEncrypt ?? 'not set'}, pam_unix strong flag=${pamHasStrongHash}).`,
          riskAndImpact: 'Protects stored password digests against rapid offline cracking.',
          remediationGuidance: 'Maintain yescrypt or SHA-512 password hashing.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-004',
          title: 'Password Hashing Algorithm Not Explicitly Verifiable',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: evSource,
          technicalExplanation: 'Neither /etc/login.defs ENCRYPT_METHOD nor explicit pam_unix.so hashing arguments were present in collected evidence.',
          riskAndImpact: 'Unable to confirm strong password hashing configuration.',
          remediationGuidance: 'Collect /etc/login.defs and distribution PAM password files.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      }
    }

    // LNX-PAM-005: Account Lockout (pam_faillock + faillock.conf)
    if (readablePamFiles.length > 0) {
      const faillockLines = pamEntries.filter((e) => e.module === 'pam_faillock.so');
      if (faillockLines.length === 0) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-005',
          title: 'PAM Account Lockout (pam_faillock.so) Not Configured',
          severity: 'Medium',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/pam.d`,
          technicalExplanation: 'No `pam_faillock.so` directives were found in the inspected PAM authentication stack.',
          riskAndImpact: 'Local and PAM-backed services lack automated brute-force account lockout protection.',
          remediationGuidance: 'Enable `pam_faillock.so` in the PAM auth/account stack and configure `/etc/security/faillock.conf` (e.g., `deny = 5`, `unlock_time = 900`).',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['Linux-PAM: pam_faillock(8)'],
        });
      } else {
        const inlineDeny = faillockLines
          .map((l) => getNumericArg(l.args, 'deny'))
          .find((v) => v !== null);
        const confDenyRaw = faillockMap?.get('deny');
        const confDeny = confDenyRaw !== undefined ? Number(confDenyRaw) : null;
        const effectiveDeny = inlineDeny ?? (confDeny !== null && Number.isFinite(confDeny) ? confDeny : null);

        if (effectiveDeny === null || effectiveDeny <= 0 || effectiveDeny > 5) {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-005',
            title: `PAM Lockout Threshold Not Hardened (deny=${effectiveDeny ?? 'unset'})`,
            severity: 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: pam_faillock`,
            technicalExplanation: `pam_faillock.so is present, but effective deny threshold is ${effectiveDeny ?? 'not configured'} (expected 1-5).`,
            riskAndImpact: 'Excessive or disabled lockout thresholds weaken brute-force mitigation.',
            remediationGuidance: 'Set `deny = 5` (or lower) and `unlock_time = 900` in `/etc/security/faillock.conf`.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-005',
            title: `PAM Account Lockout Configured (pam_faillock deny=${effectiveDeny})`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: pam_faillock`,
            technicalExplanation: `pam_faillock.so is configured with effective deny=${effectiveDeny}.`,
            riskAndImpact: 'Throttles repeated invalid password authentication attempts.',
            remediationGuidance: 'Maintain pam_faillock with deny <= 5.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // LNX-PAM-ORDER: Verify PAM password and auth stack ordering (prevent sufficient/order bypasses)
    if (readablePamFiles.length > 0) {
      const orderingIssues: string[] = [];
      const nullokFiles: string[] = [];

      for (const file of readablePamFiles) {
        const fileEntries = pamEntries.filter((e) => e.file === file.path);
        const pwEntries = fileEntries.filter((e) => e.type === 'password');
        const authEntries = fileEntries.filter((e) => e.type === 'auth');

        const unixPwIdx = pwEntries.findIndex((e) => e.module === 'pam_unix.so');
        const pwqIdx = pwEntries.findIndex((e) => e.module === 'pam_pwquality.so');
        const pwhistIdx = pwEntries.findIndex((e) => e.module === 'pam_pwhistory.so');

        if (unixPwIdx !== -1 && pwqIdx !== -1 && pwqIdx > unixPwIdx) {
          orderingIssues.push(
            `${file.path}: pam_pwquality.so appears after pam_unix.so in password stack (complexity check may be bypassed)`
          );
        }
        if (unixPwIdx !== -1 && pwhistIdx !== -1 && pwhistIdx > unixPwIdx) {
          orderingIssues.push(
            `${file.path}: pam_pwhistory.so appears after pam_unix.so in password stack (history check may be bypassed)`
          );
        }

        const unixAuthIdx = authEntries.findIndex((e) => e.module === 'pam_unix.so');
        const faillockPreauthIdx = authEntries.findIndex(
          (e) => e.module === 'pam_faillock.so' && e.args.some((a) => a.toLowerCase() === 'preauth')
        );
        if (unixAuthIdx !== -1 && faillockPreauthIdx !== -1 && faillockPreauthIdx > unixAuthIdx) {
          orderingIssues.push(
            `${file.path}: pam_faillock.so preauth appears after pam_unix.so in auth stack (lockout bypassed before authentication)`
          );
        }

        if (
          authEntries.some(
            (e) =>
              e.module === 'pam_unix.so' &&
              e.args.some((a) => a.toLowerCase() === 'nullok' || a.toLowerCase() === 'nullok_secure')
          )
        ) {
          nullokFiles.push(file.path);
        }
      }

      if (orderingIssues.length > 0) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-ORDER',
          title: `PAM Stack Ordering Bypass Detected (${orderingIssues.length})`,
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/pam.d`,
          technicalExplanation: `Detected misordered PAM stack directives: ${orderingIssues.join('; ')}.`,
          riskAndImpact:
            'Incorrect PAM module ordering allows `pam_unix.so` to complete password changes or logins before complexity, history, or lockout modules execute.',
          remediationGuidance:
            'Place `pam_pwquality.so` and `pam_pwhistory.so` before `pam_unix.so` in the password stack, and place `pam_faillock.so preauth` before `pam_unix.so` in the auth stack.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['Linux-PAM System Administrators Guide: Stack Ordering'],
        });
      }

      if (nullokFiles.length > 0) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-NULLOK',
          title: `PAM pam_unix.so Permits Empty Passwords via nullok (${nullokFiles.length} File${nullokFiles.length > 1 ? 's' : ''})`,
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: ${nullokFiles.join(', ')}`,
          technicalExplanation: `Found \`nullok\` argument on \`pam_unix.so\` in ${nullokFiles.join(', ')}.`,
          riskAndImpact:
            'If an account ever lacks a password hash, `nullok` allows PAM authentication with a blank password.',
          remediationGuidance:
            'Remove `nullok` from `pam_unix.so` lines via `pam-auth-update` or `authselect` and confirm zero accounts have empty passwords.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }

      // RHEL-family cross-file consistency check (system-auth vs password-auth)
      if (distro?.family === 'rhel_family') {
        const sysAuth = readablePamFiles.find((f) => f.path.endsWith('/system-auth'));
        const pwAuth = readablePamFiles.find((f) => f.path.endsWith('/password-auth'));
        if (sysAuth && pwAuth) {
          const sysMods = new Set(pamEntries.filter((e) => e.file === sysAuth.path).map((e) => e.module));
          const pwMods = new Set(pamEntries.filter((e) => e.file === pwAuth.path).map((e) => e.module));
          const diffs: string[] = [];
          for (const criticalMod of ['pam_pwquality.so', 'pam_pwhistory.so', 'pam_faillock.so']) {
            if (sysMods.has(criticalMod) !== pwMods.has(criticalMod)) {
              diffs.push(
                `${criticalMod} present in ${sysMods.has(criticalMod) ? 'system-auth' : 'password-auth'} only`
              );
            }
          }
          if (diffs.length > 0) {
            findings.push({
              moduleId: LINUX_PAM_MODULE_ID,
              controlId: 'LNX-PAM-CONSISTENCY',
              title: 'Inconsistent PAM Policy Between system-auth and password-auth',
              severity: 'Medium',
              resultStatus: 'warning',
              evidenceReferences: [evId],
              evidenceSource: `${evSource} :: system-auth vs password-auth`,
              technicalExplanation: `RHEL-family PAM stacks diverge across authentication channels: ${diffs.join('; ')}. Remote services (e.g., sshd) typically use password-auth while local login uses system-auth.`,
              riskAndImpact: 'Hardening applied to only one PAM stack leaves the other authentication channel unprotected.',
              remediationGuidance: 'Synchronize both `/etc/pam.d/system-auth` and `/etc/pam.d/password-auth` using `authselect`.',
              confidence: 'High',
              evidenceQuality: 'verified',
            });
          }
        }
      }
    }

    // LNX-PAM-006: /etc/login.defs Aging Defaults (PASS_MAX_DAYS, PASS_MIN_DAYS, PASS_WARN_AGE)
    if (!loginDefsMap) {
      findings.push({
        moduleId: LINUX_PAM_MODULE_ID,
        controlId: 'LNX-PAM-006',
        title: '/etc/login.defs Missing or Unreadable',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: /etc/login.defs`,
        technicalExplanation: '/etc/login.defs was missing or unreadable in the offline bundle.',
        riskAndImpact: 'Default password aging policy for newly created accounts cannot be verified.',
        remediationGuidance: 'Ensure /etc/login.defs is collected and readable.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
    } else {
      const maxDays = Number(loginDefsMap.get('PASS_MAX_DAYS'));
      const minDays = Number(loginDefsMap.get('PASS_MIN_DAYS'));
      const warnAge = Number(loginDefsMap.get('PASS_WARN_AGE'));
      const issues: string[] = [];
      if (!Number.isFinite(maxDays) || maxDays <= 0 || maxDays > 365) {
        issues.push(`PASS_MAX_DAYS=${loginDefsMap.get('PASS_MAX_DAYS') ?? 'unset'} (expected 1-365)`);
      }
      if (!Number.isFinite(minDays) || minDays < 1) {
        issues.push(`PASS_MIN_DAYS=${loginDefsMap.get('PASS_MIN_DAYS') ?? 'unset'} (expected >= 1)`);
      }
      if (!Number.isFinite(warnAge) || warnAge < 7) {
        issues.push(`PASS_WARN_AGE=${loginDefsMap.get('PASS_WARN_AGE') ?? 'unset'} (expected >= 7)`);
      }

      if (issues.length > 0) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-006',
          title: 'Default Password Aging Policy in /etc/login.defs Non-Compliant',
          severity: 'Medium',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/login.defs`,
          technicalExplanation: `Default aging parameters for new accounts have gaps: ${issues.join('; ')}. (Note: /etc/login.defs governs newly created accounts; existing accounts are assessed separately via accountAgingSummary.)`,
          riskAndImpact: 'New local accounts may be created without expiration bounds or minimum change intervals.',
          remediationGuidance: 'Set `PASS_MAX_DAYS 90` (or <= 365 per policy), `PASS_MIN_DAYS 1`, and `PASS_WARN_AGE 7` in `/etc/login.defs`.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-006',
          title: 'Default Password Aging Policy in /etc/login.defs Hardened',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/login.defs`,
          technicalExplanation: `Verified PASS_MAX_DAYS=${maxDays}, PASS_MIN_DAYS=${minDays}, PASS_WARN_AGE=${warnAge} for new accounts.`,
          riskAndImpact: 'Establishes bounded password lifecycle defaults for newly provisioned accounts.',
          remediationGuidance: 'Maintain compliant password aging defaults in /etc/login.defs.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-PAM-007: Inactive Account Lock (/etc/default/useradd INACTIVE)
    if (useraddMap) {
      const inactiveRaw = useraddMap.get('inactive');
      const inactiveDays = inactiveRaw !== undefined ? Number(inactiveRaw) : NaN;
      if (!Number.isFinite(inactiveDays) || inactiveDays < 0 || inactiveDays > 30) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-007',
          title: `Default Inactive Password Lock Not Bounded (INACTIVE=${inactiveRaw ?? 'unset'})`,
          severity: 'Low',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/default/useradd`,
          technicalExplanation: `/etc/default/useradd sets INACTIVE=${inactiveRaw ?? 'unset'} (expected 0-30 days).`,
          riskAndImpact: 'Expired accounts remain unlocked indefinitely instead of automatically locking after inactivity.',
          remediationGuidance: 'Run `useradd -D -f 30` or set `INACTIVE=30` in `/etc/default/useradd`.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-007',
          title: `Default Inactive Password Lock Configured (INACTIVE=${inactiveDays})`,
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/default/useradd`,
          technicalExplanation: `/etc/default/useradd sets INACTIVE=${inactiveDays} days.`,
          riskAndImpact: 'Automatically locks accounts after password expiration grace window.',
          remediationGuidance: 'Maintain INACTIVE <= 30.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-PAM-008 / 009 / 010: Actual Account Metadata (Strictly separated from policy defaults; ZERO hashes)
    const acctSummary =
      section.accountAgingSummary && typeof section.accountAgingSummary === 'object'
        ? (section.accountAgingSummary as Record<string, unknown>)
        : null;

    if (!acctSummary) {
      findings.push({
        moduleId: LINUX_PAM_MODULE_ID,
        controlId: 'LNX-PAM-008',
        title: 'Existing Account Metadata Summary Not Collected',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: accountAgingSummary`,
        technicalExplanation: 'No metadata-only account aging summary was present in the bundle.',
        riskAndImpact: 'Existing accounts can deviate from /etc/login.defs policy defaults.',
        remediationGuidance: 'Re-run sovaeye-linux-collector.sh to collect metadata-only account aging counts (without collecting password hashes).',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
    } else {
      const uidZero = Number(acctSummary.uidZeroAccountCount);
      if (Number.isFinite(uidZero)) {
        if (uidZero > 1) {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-008',
            title: `Multiple UID 0 Accounts Detected (${uidZero})`,
            severity: 'Critical',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/passwd UID 0 count`,
            technicalExplanation: `Detected ${uidZero} accounts with UID 0 in /etc/passwd (expected exactly 1: root).`,
            riskAndImpact: 'Non-root UID 0 accounts possess full superuser privileges and obscure accountability.',
            remediationGuidance: 'Investigate and remove or reassign non-root UID 0 accounts immediately.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (uidZero === 1) {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-008',
            title: 'UID 0 Uniqueness Verified (Only root Holds UID 0)',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/passwd UID 0 count`,
            technicalExplanation: 'Exactly 1 account holds UID 0.',
            riskAndImpact: 'Prevents shadow root accounts.',
            remediationGuidance: 'Maintain strict UID 0 uniqueness.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }

      const shadowCollected = Boolean(acctSummary.shadowMetadataCollected);
      if (!shadowCollected) {
        findings.push({
          moduleId: LINUX_PAM_MODULE_ID,
          controlId: 'LNX-PAM-009',
          title: 'Account-Level Shadow Aging & Empty Password Metadata Unavailable',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/shadow metadata`,
          technicalExplanation:
            'Collector lacked read access to compute numeric aging/empty-password counts from /etc/shadow (note: password hashes are never collected). Policy defaults in /etc/login.defs do not prove existing accounts comply.',
          riskAndImpact: 'Existing accounts with empty passwords or unbounded password aging cannot be ruled out without shadow metadata counts.',
          remediationGuidance: 'Run sovaeye-linux-collector.sh with read-only audit privileges to compute metadata-only aging counts.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        const emptyPw = Number(acctSummary.emptyPasswordAccountCount ?? 0);
        if (emptyPw > 0) {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-009',
            title: `Local Accounts With Empty Password Field Detected (${emptyPw})`,
            severity: 'Critical',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/shadow empty-password count`,
            technicalExplanation: `Shadow metadata count indicates ${emptyPw} account(s) have an empty password field.`,
            riskAndImpact: 'Accounts with empty passwords can be authenticated without credentials.',
            remediationGuidance: 'Lock (`passwd -l`) or set strong passwords for all accounts with empty password fields.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-009',
            title: 'Zero Accounts With Empty Password Fields',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/shadow empty-password count`,
            technicalExplanation: 'Shadow metadata confirms 0 accounts have an empty password field (no password hashes were collected).',
            riskAndImpact: 'Eliminates passwordless local account login exposure.',
            remediationGuidance: 'Continue preventing empty password entries.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }

        const noMaxAge = Number(acctSummary.activeUsersWithoutMaxAge ?? 0);
        if (noMaxAge > 0) {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-010',
            title: `Existing Password-Enabled Accounts Lack Password Expiration (${noMaxAge})`,
            severity: 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/shadow aging metadata`,
            technicalExplanation: `${noMaxAge} active password-enabled account(s) have unbounded maximum password age (empty, -1, or 99999), even if /etc/login.defs sets defaults for new users.`,
            riskAndImpact: 'Existing accounts are not retrofitted by /etc/login.defs changes and may retain static passwords indefinitely.',
            remediationGuidance: 'Apply password aging to existing accounts using `chage --maxdays 90 <account>` (or enterprise policy value).',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: LINUX_PAM_MODULE_ID,
            controlId: 'LNX-PAM-010',
            title: 'All Active Password-Enabled Accounts Have Bounded Max Age',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/shadow aging metadata`,
            technicalExplanation: 'Zero active password-enabled accounts have unbounded max password age.',
            riskAndImpact: 'Ensures existing local accounts align with password aging policy.',
            remediationGuidance: 'Audit account aging periodically with `chage -l`.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    return findings;
  },
};
