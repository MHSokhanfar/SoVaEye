import type {
  AssessmentCollectionError,
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  ExecutableAssessmentModule,
} from '../types.ts';
import {
  buildLinuxSectionEvidence,
  parseAndValidateLinuxOfflineBundle,
  parseLinuxStatRecord,
  type LinuxDistributionSupportResult,
  type LinuxStatMetadataRecord,
} from './bundleSchema.ts';

export const LINUX_FILESYSTEM_MODULE_ID = 'linux_filesystem_permissions_suid';
export const LINUX_FILESYSTEM_EVIDENCE_ID = 'linux_file_permissions_manifest';

interface SuidEntry {
  readonly path: string;
  readonly mode: string;
  readonly ownerUid: number | null;
  readonly ownerGid: number | null;
}

// Common distribution-baseline SUID/SGID executable basenames (non-exhaustive; unexpected paths still flagged)
const STANDARD_BASELINE_SUID_SGID_NAMES = new Set([
  'sudo',
  'su',
  'passwd',
  'chsh',
  'chfn',
  'newgrp',
  'gpasswd',
  'mount',
  'umount',
  'fusermount',
  'fusermount3',
  'ping',
  'ping6',
  'crontab',
  'at',
  'chage',
  'expiry',
  'unix_chkpwd',
  'pam_extrausers_chkpwd',
  'ssh-keysign',
  'dbus-daemon-launch-helper',
  'polkit-agent-helper-1',
  'pkexec',
  'wall',
  'write',
  'bsd-write',
  'chage',
  'locate',
  'mlocate',
  'plocate',
  'postdrop',
  'postqueue',
  'utempter',
  'pt_chown',
  'ksu',
  'screen',
  'pam_timestamp_check',
  'grub2-set-bootflag',
]);

// High-risk interpreters/editors/utilities that should NEVER carry SUID/SGID bits
const HIGH_RISK_SUID_BINARIES = new Set([
  'bash',
  'sh',
  'dash',
  'zsh',
  'ksh',
  'python',
  'python2',
  'python3',
  'perl',
  'ruby',
  'php',
  'node',
  'lua',
  'awk',
  'gawk',
  'vim',
  'vi',
  'nano',
  'less',
  'more',
  'find',
  'tar',
  'cp',
  'mv',
  'chmod',
  'chown',
  'dd',
  'env',
  'nmap',
  'nc',
  'netcat',
  'socat',
  'curl',
  'wget',
  'tee',
  'docker',
  'gdb',
  'strace',
]);

const STANDARD_SYSTEM_BIN_PREFIXES = [
  '/usr/bin/',
  '/usr/sbin/',
  '/usr/lib/',
  '/usr/libexec/',
  '/bin/',
  '/sbin/',
  '/lib/',
];

function parseOctalMode(modeStr: string | null): number | null {
  if (!modeStr) return null;
  const cleaned = modeStr.trim();
  if (!/^[0-7]{3,4}$/.test(cleaned)) return null;
  return parseInt(cleaned, 8);
}

function getBasename(filePath: string): string {
  const parts = filePath.split('/');
  return (parts[parts.length - 1] ?? '').toLowerCase();
}

export const linuxFilesystemPermissionsSuidModule: ExecutableAssessmentModule = {
  id: LINUX_FILESYSTEM_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(context: AssessmentModuleExecutionContext) {
    const validated = parseAndValidateLinuxOfflineBundle(context.offlineSnapshot);
    if (!validated.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: validated.code,
            stage: 'evidence_collection',
            message: validated.message,
            evidenceId: LINUX_FILESYSTEM_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawFs = validated.bundle.modules.filesystem;
    if (!rawFs || typeof rawFs !== 'object' || Array.isArray(rawFs)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_FILESYSTEM_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Linux bundle does not contain a modules.filesystem evidence section (requires collector schema v1.1.0+).',
            evidenceId: LINUX_FILESYSTEM_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildLinuxSectionEvidence({
      context,
      bundle: validated.bundle,
      evidenceType: LINUX_FILESYSTEM_EVIDENCE_ID,
      sectionName: 'filesystem',
      sectionData: rawFs as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [LINUX_FILESYSTEM_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(batch) {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === LINUX_FILESYSTEM_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_FILESYSTEM_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_REQUIRED_EVIDENCE',
            stage: 'evidence_validation',
            message: 'Required Linux filesystem permissions metadata artifact is missing.',
            evidenceId: LINUX_FILESYSTEM_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const content = ev.content as Record<string, unknown>;
    const section = content.section as Record<string, unknown> | undefined;
    if (!section || typeof section !== 'object') {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_FILESYSTEM_EVIDENCE_ID],
        errors: [
          {
            code: 'MALFORMED_FILESYSTEM_SECTION',
            stage: 'evidence_validation',
            message: 'Filesystem permissions section is malformed.',
            evidenceId: LINUX_FILESYSTEM_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const criticalFiles = Array.isArray(section.criticalFiles)
      ? section.criticalFiles
          .map(parseLinuxStatRecord)
          .filter((r): r is LinuxStatMetadataRecord => r !== null)
      : [];

    const sshHostKeyFiles = Array.isArray(section.sshHostKeyFiles)
      ? section.sshHostKeyFiles
          .map(parseLinuxStatRecord)
          .filter((r): r is LinuxStatMetadataRecord => r !== null)
      : [];

    const rawWw =
      section.worldWritableDirsWithoutSticky &&
      typeof section.worldWritableDirsWithoutSticky === 'object'
        ? (section.worldWritableDirsWithoutSticky as Record<string, unknown>)
        : null;

    const rawSuid =
      section.suidSgidInventory && typeof section.suidSgidInventory === 'object'
        ? (section.suidSgidInventory as Record<string, unknown>)
        : null;

    const suidEntries: SuidEntry[] = Array.isArray(rawSuid?.entries)
      ? rawSuid.entries
          .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
          .map((e) => ({
            path: String(e.path ?? '').trim(),
            mode: String(e.mode ?? '').trim(),
            ownerUid: typeof e.ownerUid === 'number' ? e.ownerUid : null,
            ownerGid: typeof e.ownerGid === 'number' ? e.ownerGid : null,
          }))
          .filter((e) => e.path.length > 0)
      : [];

    const normalizedContent = {
      ...content,
      normalizedFilesystem: {
        criticalFiles,
        sshHostKeyFiles,
        worldWritableDirsWithoutSticky: {
          collected: Boolean(rawWw?.collected),
          truncated: Boolean(rawWw?.truncated),
          paths: Array.isArray(rawWw?.paths)
            ? rawWw.paths.map((p) => String(p ?? '').trim()).filter(Boolean)
            : [],
        },
        suidSgidInventory: {
          collected: Boolean(rawSuid?.collected),
          truncated: Boolean(rawSuid?.truncated),
          entries: suidEntries,
        },
      },
    };

    return {
      valid: true,
      normalizedEvidence: [{ ...ev, content: normalizedContent }],
      missingRequiredEvidenceIds: [],
      errors,
    };
  },

  async evaluateSecurityChecks(validated) {
    const ev = validated.normalizedEvidence[0];
    const evId = ev.evidenceId;
    const evSource = `${ev.sourceMetadata?.filename ?? 'offline-bundle'} :: modules.filesystem`;
    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const distro = content.distroSupport as LinuxDistributionSupportResult;

    const fsData = content.normalizedFilesystem as {
      criticalFiles: LinuxStatMetadataRecord[];
      sshHostKeyFiles: LinuxStatMetadataRecord[];
      worldWritableDirsWithoutSticky: {
        collected: boolean;
        truncated: boolean;
        paths: string[];
      };
      suidSgidInventory: {
        collected: boolean;
        truncated: boolean;
        entries: SuidEntry[];
      };
    };

    const findings: AssessmentControlFindingDraft[] = [];

    if (stale) {
      findings.push({
        moduleId: LINUX_FILESYSTEM_MODULE_ID,
        controlId: 'LNX-FS-000',
        title: 'Offline Filesystem Permissions Bundle Is Stale',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Evidence bundle was collected ${ageHours} hours ago, exceeding the 168-hour freshness threshold.`,
        riskAndImpact: 'File modes or SUID binaries may have changed since collection.',
        remediationGuidance: 'Re-run sovaeye-linux-collector.sh for a current filesystem metadata snapshot.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    }

    const fileMap = new Map<string, LinuxStatMetadataRecord>();
    for (const f of fsData.criticalFiles) {
      fileMap.set(f.path, f);
    }

    // LNX-FS-001: /etc/passwd and /etc/group Ownership & Permissions
    {
      const targets = ['/etc/passwd', '/etc/group', '/etc/passwd-', '/etc/group-'];
      const violations: string[] = [];
      let evaluatedCount = 0;

      for (const t of targets) {
        const rec = fileMap.get(t);
        if (!rec || !rec.exists) continue;
        evaluatedCount++;
        if (rec.isSymlink) {
          violations.push(`${t} is a symlink`);
          continue;
        }
        const modeVal = parseOctalMode(rec.mode);
        if (rec.ownerUid !== 0 || rec.ownerGid !== 0) {
          violations.push(`${t} owner=${rec.ownerUid}:${rec.ownerGid} (expected 0:0)`);
        }
        if (modeVal === null || (modeVal & 0o133) !== 0) {
          violations.push(`${t} mode=${rec.mode ?? 'unknown'} (expected <=0644, no group/world write or exec)`);
        }
      }

      if (evaluatedCount === 0) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-001',
          title: 'Account Database File Metadata (/etc/passwd, /etc/group) Missing',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: criticalFiles`,
          technicalExplanation: 'No stat metadata was provided for /etc/passwd or /etc/group.',
          riskAndImpact: 'Cannot verify whether core user/group database files are protected against tampering.',
          remediationGuidance: 'Ensure collector stat metadata for /etc/passwd and /etc/group is present.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (violations.length > 0) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-001',
          title: 'Insecure Ownership or Permissions on /etc/passwd or /etc/group',
          severity: 'Critical',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/passwd, /etc/group`,
          technicalExplanation: `Detected permission/ownership violations: ${violations.join('; ')}.`,
          riskAndImpact: 'Non-root write access to /etc/passwd or /etc/group enables trivial local privilege escalation to UID 0.',
          remediationGuidance: 'Run `chown root:root /etc/passwd /etc/group` and `chmod 0644 /etc/passwd /etc/group`.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: System File Permissions'],
        });
      } else {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-001',
          title: '/etc/passwd and /etc/group Ownership and Permissions Hardened',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/passwd, /etc/group`,
          technicalExplanation: `Verified ${evaluatedCount} account metadata file(s) owned by root:root with mode <= 0644.`,
          riskAndImpact: 'Prevents non-root users from modifying system account definitions.',
          remediationGuidance: 'Maintain root:root 0644 permissions on /etc/passwd and /etc/group.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-FS-002: /etc/shadow and /etc/gshadow Metadata-Only Protection Check
    {
      const shadowTargets = ['/etc/shadow', '/etc/gshadow', '/etc/shadow-', '/etc/gshadow-'];
      const violations: string[] = [];
      let evaluatedCount = 0;
      const allowShadowGroup = distro.family === 'debian_family' || distro.family === 'suse_family';

      for (const t of shadowTargets) {
        const rec = fileMap.get(t);
        if (!rec || !rec.exists) continue;
        evaluatedCount++;
        if (rec.isSymlink) {
          violations.push(`${t} is a symlink`);
          continue;
        }
        const modeVal = parseOctalMode(rec.mode);
        const groupOk =
          rec.ownerGid === 0 ||
          (allowShadowGroup && (rec.groupName === 'shadow' || rec.ownerGid === 42));
        if (rec.ownerUid !== 0 || !groupOk) {
          violations.push(
            `${t} owner=${rec.ownerUid}:${rec.ownerGid}(${rec.groupName ?? '?'}) (expected root:root${allowShadowGroup ? ' or root:shadow' : ''})`
          );
        }
        if (modeVal === null) {
          violations.push(`${t} mode unreadable`);
        } else {
          // World bits MUST be 0; group write/exec MUST be 0; on RHEL group read MUST also be 0 (0000 or 0400)
          const worldBits = modeVal & 0o007;
          const groupWriteExec = modeVal & 0o030;
          const groupRead = modeVal & 0o040;
          if (worldBits !== 0 || groupWriteExec !== 0 || (!allowShadowGroup && groupRead !== 0)) {
            violations.push(
              `${t} mode=${rec.mode} (expected ${allowShadowGroup ? '<=0640 with 0 world bits' : '0000 or 0400 on RHEL-family'})`
            );
          }
        }
      }

      if (evaluatedCount === 0) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-002',
          title: 'Shadow File Metadata (/etc/shadow, /etc/gshadow) Missing',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: criticalFiles`,
          technicalExplanation: 'No metadata-only stat records were present for /etc/shadow or /etc/gshadow.',
          riskAndImpact: 'Cannot confirm whether password hash storage files are shielded from unprivileged reads.',
          remediationGuidance: 'Collect metadata-only `stat` records for /etc/shadow and /etc/gshadow (never read file contents).',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (violations.length > 0) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-002',
          title: 'Insecure Permissions or Ownership on /etc/shadow or /etc/gshadow',
          severity: 'Critical',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/shadow, /etc/gshadow (stat only)`,
          technicalExplanation: `Metadata-only inspection detected shadow permission violations: ${violations.join('; ')}.`,
          riskAndImpact: 'Readable or writable /etc/shadow exposes local password hashes to offline cracking or direct credential takeover.',
          remediationGuidance:
            allowShadowGroup
              ? 'Set `chown root:shadow /etc/shadow /etc/gshadow` and `chmod 0640 /etc/shadow /etc/gshadow` (or `root:root 0600`).'
              : 'Set `chown root:root /etc/shadow /etc/gshadow` and `chmod 0000 /etc/shadow /etc/gshadow`.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Ensure permissions on /etc/shadow are configured'],
        });
      } else {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-002',
          title: '/etc/shadow and /etc/gshadow Permissions Hardened (Metadata-Only Check)',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/shadow, /etc/gshadow (stat only)`,
          technicalExplanation: `Verified ${evaluatedCount} shadow file(s) via metadata-only stat (zero hash material collected); no world access or unsafe write bits present.`,
          riskAndImpact: 'Protects local password hashes from unauthorized disclosure or modification.',
          remediationGuidance: 'Preserve strict shadow file permissions.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-FS-003: Cron Configuration Ownership & Permissions
    {
      const cronPaths = [
        '/etc/crontab',
        '/etc/cron.hourly',
        '/etc/cron.daily',
        '/etc/cron.weekly',
        '/etc/cron.monthly',
        '/etc/cron.d',
      ];
      const violations: string[] = [];
      let evaluatedCount = 0;

      for (const cp of cronPaths) {
        const rec = fileMap.get(cp);
        if (!rec || !rec.exists) continue;
        evaluatedCount++;
        const modeVal = parseOctalMode(rec.mode);
        if (rec.ownerUid !== 0 || rec.ownerGid !== 0) {
          violations.push(`${cp} owner=${rec.ownerUid}:${rec.ownerGid} (expected 0:0)`);
        }
        // Group/other permissions on cron directories and /etc/crontab must not grant write (or ideally any access: 0600/0700)
        if (modeVal === null || (modeVal & 0o022) !== 0) {
          violations.push(`${cp} mode=${rec.mode ?? 'unknown'} (group/world writable)`);
        } else if ((modeVal & 0o077) !== 0) {
          violations.push(`${cp} mode=${rec.mode} (readable by non-root; CIS recommends 0600/0700)`);
        }
      }

      if (evaluatedCount === 0) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-003',
          title: 'Cron Directory & Crontab Metadata Not Present',
          severity: 'Informational',
          resultStatus: 'not_applicable',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: cron`,
          technicalExplanation: 'No /etc/crontab or /etc/cron.* paths were present on this host.',
          riskAndImpact: 'Classic cron directories are absent (host may rely exclusively on systemd timers).',
          remediationGuidance: 'No action required if cron daemon is not installed.',
          confidence: 'Medium',
          evidenceQuality: 'verified',
        });
      } else if (violations.some((v) => v.includes('writable') || v.includes('owner='))) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-003',
          title: 'System Cron Files/Directories Writable or Owned by Non-Root',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/cron*`,
          technicalExplanation: `Cron permission violations detected: ${violations.join('; ')}.`,
          riskAndImpact: 'Unprivileged users who can write to /etc/crontab or /etc/cron.* can achieve scheduled root code execution.',
          remediationGuidance: 'Set `chown root:root` and `chmod 0600 /etc/crontab` and `chmod 0700 /etc/cron.{hourly,daily,weekly,monthly,d}`.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Configure cron permissions'],
        });
      } else if (violations.length > 0) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-003',
          title: 'System Cron Paths Readable by Non-Root Users',
          severity: 'Low',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/cron*`,
          technicalExplanation: `Cron paths are root-owned and not group/world writable, but allow non-root read access: ${violations.join('; ')}.`,
          riskAndImpact: 'Exposes scheduled administrative job paths and timing to local unprivileged users.',
          remediationGuidance: 'Restrict `/etc/crontab` to `0600` and `/etc/cron.{hourly,daily,weekly,monthly,d}` to `0700`.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-003',
          title: 'System Cron Files and Directories Strictly Hardened',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/cron*`,
          technicalExplanation: `All ${evaluatedCount} present cron paths are owned by root:root with strict 0600/0700 permissions.`,
          riskAndImpact: 'Protects scheduled system jobs against local tampering and disclosure.',
          remediationGuidance: 'Maintain strict root-only cron permissions.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-FS-004: SSH Private & Public Host Key Permissions (Metadata-Only!)
    {
      const privateKeys = fsData.sshHostKeyFiles.filter(
        (f) => f.exists && !f.path.endsWith('.pub')
      );
      const publicKeys = fsData.sshHostKeyFiles.filter(
        (f) => f.exists && f.path.endsWith('.pub')
      );

      if (privateKeys.length === 0 && publicKeys.length === 0) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-004',
          title: 'SSH Host Key Metadata Not Present in Bundle',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/ssh/ssh_host_*_key`,
          technicalExplanation: 'No SSH host key stat records were collected from /etc/ssh.',
          riskAndImpact: 'Cannot verify whether SSH private host keys are protected against local disclosure.',
          remediationGuidance: 'Ensure /etc/ssh host key stat metadata is included in the offline bundle (metadata only, never key contents).',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        const keyViolations: string[] = [];
        for (const pk of privateKeys) {
          if (pk.isSymlink) {
            keyViolations.push(`${pk.path} is a symlink`);
            continue;
          }
          const m = parseOctalMode(pk.mode);
          const isSshKeysGroup = pk.groupName === 'ssh_keys';
          if (pk.ownerUid !== 0 || (pk.ownerGid !== 0 && !isSshKeysGroup)) {
            keyViolations.push(`${pk.path} owner=${pk.ownerUid}:${pk.ownerGid}(${pk.groupName ?? '?'})`);
          }
          if (m === null) {
            keyViolations.push(`${pk.path} mode unknown`);
          } else {
            const worldBits = m & 0o007;
            const groupWriteExec = m & 0o030;
            const groupRead = m & 0o040;
            if (worldBits !== 0 || groupWriteExec !== 0 || (!isSshKeysGroup && groupRead !== 0)) {
              keyViolations.push(`${pk.path} mode=${pk.mode} (expected 0600 root:root or 0640 root:ssh_keys)`);
            }
          }
        }
        for (const pub of publicKeys) {
          const m = parseOctalMode(pub.mode);
          if (pub.ownerUid !== 0 || pub.ownerGid !== 0 || m === null || (m & 0o133) !== 0) {
            keyViolations.push(`${pub.path} public key owner=${pub.ownerUid}:${pub.ownerGid} mode=${pub.mode ?? 'unknown'}`);
          }
        }

        if (keyViolations.length > 0) {
          findings.push({
            moduleId: LINUX_FILESYSTEM_MODULE_ID,
            controlId: 'LNX-FS-004',
            title: 'Overly Permissive SSH Host Key Permissions Detected',
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/ssh/ssh_host_*_key (stat only)`,
            technicalExplanation: `Metadata-only check detected SSH host key violations: ${keyViolations.join('; ')}.`,
            riskAndImpact: 'Readable SSH private host keys allow local users to impersonate the SSH server in man-in-the-middle attacks.',
            remediationGuidance: 'Set `chown root:root` and `chmod 0600 /etc/ssh/ssh_host_*_key` (or `root:ssh_keys 0640` on RHEL) and `0644` on `.pub` files.',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['CIS Linux Benchmark: Ensure permissions on SSH private host key files are configured'],
          });
        } else {
          findings.push({
            moduleId: LINUX_FILESYSTEM_MODULE_ID,
            controlId: 'LNX-FS-004',
            title: `SSH Host Key Permissions Properly Restricted (${privateKeys.length} Private, ${publicKeys.length} Public)`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/ssh/ssh_host_*_key (stat only)`,
            technicalExplanation: 'All collected SSH private and public host keys satisfy strict ownership and permission boundaries (stat metadata only; key contents are never read).',
            riskAndImpact: 'Protects host cryptographic identity against local theft.',
            remediationGuidance: 'Maintain 0600 permissions on SSH private host keys.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // LNX-FS-005: World-Writable Directories Lacking Sticky Bit
    {
      const ww = fsData.worldWritableDirsWithoutSticky;
      if (!ww.collected) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-005',
          title: 'World-Writable Directory Audit Was Not Collected',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: worldWritableDirsWithoutSticky`,
          technicalExplanation: 'Collector did not execute the bounded world-writable directory check.',
          riskAndImpact: 'Cannot confirm whether world-writable directories enforce the sticky bit (+t).',
          remediationGuidance: 'Re-run sovaeye-linux-collector.sh with `find` available.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (ww.paths.length > 0) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-005',
          title: `World-Writable Directories Without Sticky Bit Found (${ww.paths.length}${ww.truncated ? '+' : ''})`,
          severity: 'Medium',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: worldWritableDirsWithoutSticky`,
          technicalExplanation: `Found world-writable local directories missing the sticky bit (+t): ${ww.paths.slice(0, 15).join(', ')}${ww.truncated ? ' (list truncated at collector cap)' : ''}.`,
          riskAndImpact: 'Without the sticky bit, any local user can rename or delete files owned by other users inside these directories, enabling symlink/file-swap attacks.',
          remediationGuidance: 'Apply `chmod +t <directory>` or remove unnecessary world-write (`chmod o-w <directory>`) permissions.',
          confidence: 'High',
          evidenceQuality: ww.truncated ? 'partial' : 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Ensure sticky bit is set on all world-writable directories'],
        });
      } else {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-005',
          title: 'No World-Writable Directories Without Sticky Bit Detected',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: worldWritableDirsWithoutSticky`,
          technicalExplanation: 'Bounded local filesystem scan found zero world-writable directories lacking the sticky bit (+t).',
          riskAndImpact: 'Prevents unauthorized file deletion or replacement inside shared directories.',
          remediationGuidance: 'Continue enforcing sticky bits on shared directories such as /tmp and /var/tmp.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-FS-006: SUID / SGID Binary Audit
    {
      const suid = fsData.suidSgidInventory;
      if (!suid.collected) {
        findings.push({
          moduleId: LINUX_FILESYSTEM_MODULE_ID,
          controlId: 'LNX-FS-006',
          title: 'SUID / SGID Binary Inventory Was Not Collected',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: suidSgidInventory`,
          technicalExplanation: 'Bounded SUID/SGID binary scan was not present in the evidence bundle.',
          riskAndImpact: 'Cannot detect unexpected or high-risk setuid/setgid executables.',
          remediationGuidance: 'Re-run sovaeye-linux-collector.sh to collect the bounded SUID/SGID manifest.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        const highRisk: SuidEntry[] = [];
        const nonBaseline: SuidEntry[] = [];

        for (const entry of suid.entries) {
          const base = getBasename(entry.path);
          const inStandardPrefix = STANDARD_SYSTEM_BIN_PREFIXES.some((p) =>
            entry.path.startsWith(p)
          );
          const inSuspiciousLocation =
            entry.path.startsWith('/tmp/') ||
            entry.path.startsWith('/var/tmp/') ||
            entry.path.startsWith('/home/') ||
            entry.path.startsWith('/dev/shm/');

          if (HIGH_RISK_SUID_BINARIES.has(base) || inSuspiciousLocation) {
            highRisk.push(entry);
          } else if (!STANDARD_BASELINE_SUID_SGID_NAMES.has(base) || !inStandardPrefix) {
            nonBaseline.push(entry);
          }
        }

        if (highRisk.length > 0) {
          findings.push({
            moduleId: LINUX_FILESYSTEM_MODULE_ID,
            controlId: 'LNX-FS-006',
            title: `High-Risk SUID/SGID Binaries Detected (${highRisk.length})`,
            severity: 'Critical',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: suidSgidInventory`,
            technicalExplanation: `Detected high-risk setuid/setgid executables (interpreters, editors, utilities, or writable-path binaries): ${highRisk
              .slice(0, 12)
              .map((e) => `${e.path} (mode=${e.mode}, uid=${e.ownerUid ?? '?'})`)
              .join(', ')}.`,
            riskAndImpact: 'SUID-root shells, interpreters, or file utilities provide immediate local privilege escalation to root.',
            remediationGuidance: 'Immediately audit and remove setuid/setgid bits (`chmod u-s,g-s <path>`) or remove unauthorized binaries.',
            confidence: 'High',
            evidenceQuality: suid.truncated ? 'partial' : 'verified',
            benchmarkMapping: ['CIS Linux Benchmark: Audit SUID/SGID executables'],
          });
        } else if (nonBaseline.length > 0 || suid.truncated) {
          findings.push({
            moduleId: LINUX_FILESYSTEM_MODULE_ID,
            controlId: 'LNX-FS-006',
            title:
              nonBaseline.length > 0
                ? `Non-Baseline SUID/SGID Executables Require Review (${nonBaseline.length})`
                : 'SUID/SGID Inventory Truncated at Collector Cap',
            severity: 'Medium',
            resultStatus: 'warning',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: suidSgidInventory`,
            technicalExplanation:
              nonBaseline.length > 0
                ? `Found ${nonBaseline.length} SUID/SGID binary(ies) outside standard distro baseline paths/names: ${nonBaseline
                    .slice(0, 12)
                    .map((e) => `${e.path} (${e.mode})`)
                    .join(', ')}.${suid.truncated ? ' Note: Inventory hit the 150-entry safety cap and is truncated.' : ''}`
                : 'SUID/SGID scan hit the 150-entry collector safety cap; full local binary coverage could not be confirmed.',
            riskAndImpact: 'Unexpected setuid/setgid binaries expand local privilege escalation attack surface.',
            remediationGuidance: 'Verify package ownership (`dpkg -S` / `rpm -qf`) and strip unnecessary SUID/SGID bits.',
            confidence: 'Medium',
            evidenceQuality: suid.truncated ? 'partial' : 'verified',
            benchmarkMapping: ['CIS Linux Benchmark: Audit SUID/SGID executables'],
          });
        } else {
          findings.push({
            moduleId: LINUX_FILESYSTEM_MODULE_ID,
            controlId: 'LNX-FS-006',
            title: `SUID/SGID Inventory Matches Expected Distribution Baseline (${suid.entries.length} Binaries)`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: suidSgidInventory`,
            technicalExplanation: `Reviewed ${suid.entries.length} SUID/SGID executable(s) across standard local paths; zero high-risk or non-baseline entries found.`,
            riskAndImpact: 'Minimizes local privilege escalation opportunities via setuid/setgid binaries.',
            remediationGuidance: 'Maintain a documented baseline of authorized SUID/SGID executables.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    return findings;
  },
};
