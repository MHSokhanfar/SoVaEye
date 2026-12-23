import type {
  AssessmentCollectionError,
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  buildWindowsSectionEvidence,
  parseAndValidateWindowsOfflineBundle,
  type ValidatedWindowsBundleEnvelope,
} from './bundleSchema.ts';

export const WIN_SVC_MODULE_ID = 'win_service_permissions_unquoted_paths';
export const WIN_SVC_EVIDENCE_ID = 'win_services_inventory';

export interface NormalizedCandidateDirAcl {
  readonly path: string;
  readonly exists: boolean | null;
  readonly aclCollected: boolean;
  readonly nonPrivilegedWritePrincipals: readonly string[];
  readonly error?: string;
}

export interface NormalizedServiceRecord {
  readonly name: string;
  readonly displayName: string;
  readonly pathName: string;
  readonly startMode: string;
  readonly state: string;
  readonly startName: string;
  readonly serviceType: string;
  readonly binaryPathResolved: string | null;
  readonly binaryExists: boolean | null;
  readonly binaryAclCollected: boolean;
  readonly binaryNonPrivilegedWritePrincipals: readonly string[];
  readonly parentDirAclCollected: boolean;
  readonly parentDirNonPrivilegedWritePrincipals: readonly string[];
  readonly candidateDirAcls: readonly NormalizedCandidateDirAcl[];
  readonly scmAclCollected: boolean;
  readonly scmNonPrivilegedModifyPrincipals: readonly string[];
}

export interface NormalizedServicesSection {
  readonly status: string;
  readonly servicesQuerySucceeded: boolean;
  readonly totalServicesCount: number;
  readonly inspectedServicesCount: number;
  readonly servicesTruncated: boolean;
  readonly scmAclsSupported: boolean;
  readonly services: readonly NormalizedServiceRecord[];
}

export interface UnquotedPathAnalysis {
  readonly isUnquotedWithSpaces: boolean;
  readonly isAmbiguous: boolean;
  readonly executablePath: string | null;
  readonly candidateDirectories: readonly string[];
}

function asStr(v: unknown, fallback = '', maxLen = 260): string {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : fallback;
}

function asNullableStr(v: unknown, maxLen = 260): string | null {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : null;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asStringList(v: unknown, maxItems = 20, maxLen = 128): string[] {
  if (!Array.isArray(v)) return [];
  return v
    .slice(0, maxItems)
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .map((item) => item.trim().slice(0, maxLen));
}

function normalizeServicesSection(raw: Record<string, unknown>): NormalizedServicesSection {
  const rawSvcs = Array.isArray(raw.services) ? raw.services : [];
  const services: NormalizedServiceRecord[] = rawSvcs
    .slice(0, 200)
    .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object'))
    .map((s) => {
      const rawCands = Array.isArray(s.candidateDirAcls) ? s.candidateDirAcls : [];
      const candidateDirAcls: NormalizedCandidateDirAcl[] = rawCands
        .slice(0, 12)
        .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === 'object'))
        .map((c) => ({
          path: asStr(c.path, '', 260),
          exists: asNullableBool(c.exists),
          aclCollected: Boolean(c.aclCollected),
          nonPrivilegedWritePrincipals: asStringList(c.nonPrivilegedWritePrincipals),
          ...(typeof c.error === 'string' && c.error.trim()
            ? { error: c.error.trim().slice(0, 160) }
            : {}),
        }))
        .filter((c) => Boolean(c.path));

      return {
        name: asStr(s.name, 'unknown_service', 128),
        displayName: asStr(s.displayName, asStr(s.name, 'Unknown Service', 128), 160),
        pathName: asStr(s.pathName, '', 512),
        startMode: asStr(s.startMode, 'Unknown', 32),
        state: asStr(s.state, 'Unknown', 32),
        startName: asStr(s.startName, 'Unknown', 128),
        serviceType: asStr(s.serviceType, 'Unknown', 64),
        binaryPathResolved: asNullableStr(s.binaryPathResolved, 260),
        binaryExists: asNullableBool(s.binaryExists),
        binaryAclCollected: Boolean(s.binaryAclCollected),
        binaryNonPrivilegedWritePrincipals: asStringList(s.binaryNonPrivilegedWritePrincipals),
        parentDirAclCollected: Boolean(s.parentDirAclCollected),
        parentDirNonPrivilegedWritePrincipals: asStringList(s.parentDirNonPrivilegedWritePrincipals),
        candidateDirAcls,
        scmAclCollected: Boolean(s.scmAclCollected),
        scmNonPrivilegedModifyPrincipals: asStringList(s.scmNonPrivilegedModifyPrincipals),
      };
    });

  return {
    status: asStr(raw.status, 'ok', 32),
    servicesQuerySucceeded: Boolean(raw.servicesQuerySucceeded),
    totalServicesCount: asNullableInt(raw.totalServicesCount) ?? services.length,
    inspectedServicesCount: asNullableInt(raw.inspectedServicesCount) ?? services.length,
    servicesTruncated: Boolean(raw.servicesTruncated),
    scmAclsSupported: Boolean(raw.scmAclsSupported),
    services,
  };
}

/**
 * Deterministic static parser for Windows CreateProcess unquoted service path ambiguity (CWE-428).
 * Distinguishes quoted paths, space-free paths, and genuinely ambiguous unquoted paths with spaces,
 * deriving the exact candidate parent directories where Windows would probe `<prefix>.exe`.
 */
export function analyzeUnquotedServicePath(rawPathName: string): UnquotedPathAnalysis {
  const trimmed = rawPathName.trim();
  if (!trimmed) {
    return {
      isUnquotedWithSpaces: false,
      isAmbiguous: false,
      executablePath: null,
      candidateDirectories: [],
    };
  }

  // Quoted executable path: "C:\Program Files\App\svc.exe" --arg -> NOT unquoted
  if (trimmed.startsWith('"')) {
    const endQuote = trimmed.indexOf('"', 1);
    const exe = endQuote > 1 ? trimmed.slice(1, endQuote).trim() : null;
    return {
      isUnquotedWithSpaces: false,
      isAmbiguous: false,
      executablePath: exe,
      candidateDirectories: [],
    };
  }

  // Match executable ending with .exe/.bat/.cmd/.com/.sys before any arguments
  const exeMatch = /^([a-zA-Z]:\\[^\r\n"]+?\.exe|\\\\[^\r\n"]+?\.exe|%[^%]+%\\[^\r\n"]+?\.exe)(?:\s|$)/i.exec(
    trimmed
  );
  const exePath = exeMatch ? exeMatch[1].trim() : trimmed.split(/\s+/)[0] ?? null;

  if (!exePath || !exePath.includes(' ')) {
    return {
      isUnquotedWithSpaces: false,
      isAmbiguous: false,
      executablePath: exePath,
      candidateDirectories: [],
    };
  }

  // Derive every candidate directory containing a space in the unquoted executable path.
  // Example: C:\Program Files\Acme Corp\Agent\svc.exe
  // Windows CreateProcess probes:
  //   1. C:\Program.exe                          -> parent dir: C:\
  //   2. C:\Program Files\Acme.exe               -> parent dir: C:\Program Files\
  //   3. C:\Program Files\Acme Corp\Agent\svc.exe
  const candidateDirs = new Set<string>();
  for (let i = 0; i < exePath.length; i += 1) {
    if (exePath[i] === ' ') {
      const prefix = exePath.slice(0, i);
      const lastSlash = prefix.lastIndexOf('\\');
      if (lastSlash >= 2) {
        const dir = prefix.slice(0, lastSlash + 1);
        candidateDirs.add(dir);
      }
    }
  }

  const candidateList = Array.from(candidateDirs);
  return {
    isUnquotedWithSpaces: true,
    isAmbiguous: candidateList.length > 0,
    executablePath: exePath,
    candidateDirectories: candidateList,
  };
}

export function isPrivilegedServiceIdentity(startName: string): {
  readonly privileged: boolean;
  readonly tier: 'system' | 'service_builtin' | 'admin_or_custom' | 'standard';
} {
  const norm = startName.trim().toLowerCase();
  if (
    norm === 'localsystem' ||
    norm === 'nt authority\\system' ||
    norm === 'system' ||
    norm === '.\\localsystem'
  ) {
    return { privileged: true, tier: 'system' };
  }
  if (
    norm === 'nt authority\\localservice' ||
    norm === 'nt authority\\networkservice' ||
    norm === 'localservice' ||
    norm === 'networkservice'
  ) {
    return { privileged: true, tier: 'service_builtin' };
  }
  if (norm.includes('admin') || norm.endsWith('\\administrator')) {
    return { privileged: true, tier: 'admin_or_custom' };
  }
  return { privileged: false, tier: 'standard' };
}

function isUnderSystemRoot(exePath: string | null): boolean {
  if (!exePath) return false;
  const norm = exePath.trim().toLowerCase();
  return (
    norm.startsWith('c:\\windows\\') ||
    norm.startsWith('%systemroot%\\') ||
    norm.startsWith('%windir%\\') ||
    norm.startsWith('\\systemroot\\')
  );
}

function normalizeWinPathForMatch(p: string): string {
  const cleaned = p.trim().toLowerCase().replace(/\//g, '\\');
  return cleaned.endsWith('\\') ? cleaned : `${cleaned}\\`;
}

export const windowsServicePermissionsUnquotedPathsModule: ExecutableAssessmentModule = {
  id: WIN_SVC_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateWindowsOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: WIN_SVC_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.services;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_SERVICES_SECTION',
            stage: 'evidence_collection',
            message:
              'Windows offline evidence bundle does not contain a modules.services section (requires collector v1.1.0+).',
            evidenceId: WIN_SVC_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildWindowsSectionEvidence({
      context,
      bundle,
      evidenceType: WIN_SVC_EVIDENCE_ID,
      sectionName: 'services',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [WIN_SVC_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === WIN_SVC_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_SVC_EVIDENCE_ID],
        errors,
      };
    }
    return {
      valid: true,
      normalizedEvidence: [ev],
      missingRequiredEvidenceIds: [],
      errors,
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch
  ): Promise<AssessmentControlFindingDraft[]> {
    const ev = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_SVC_EVIDENCE_ID);
    if (!ev) return [];

    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const host = (content.host ?? {}) as { hostnameIdentifier?: string };
    const bundleErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as Array<{ code?: string; item?: string; message?: string }>)
      : [];
    const section = normalizeServicesSection(content.section as Record<string, unknown>);

    const evId = ev.evidenceId;
    const evSource = `${String(ev.sourceMetadata?.filename ?? 'windows-bundle.json')} :: modules.services`;
    const findings: AssessmentControlFindingDraft[] = [];

    // WIN-SVC-000: Stale bundle warning
    if (stale) {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-000',
        title: `Offline Windows Evidence Bundle Is Stale (${ageHours}h Old)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: collectedAt`,
        technicalExplanation: `The Windows evidence bundle for '${host.hostnameIdentifier ?? 'unknown'}' was collected at ${ev.collectedAt} (${ageHours} hours ago, exceeding the 168-hour freshness threshold).`,
        riskAndImpact: 'Installed Windows services or filesystem ACLs may have changed since capture.',
        remediationGuidance: 'Re-run collectors/windows/sovaeye-windows-collector.ps1 to capture fresh service inventory and ACLs.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    }

    // If Win32_Service query failed or returned empty
    const queryFailed = bundleErrors.some((e) => e.code === 'SERVICES_QUERY_FAILED');
    if (!section.servicesQuerySucceeded || section.services.length === 0) {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-001',
        title: queryFailed
          ? 'Windows Service Inventory Collection Failed'
          : 'Windows Service Inventory Missing or Empty',
        severity: 'Informational',
        resultStatus: queryFailed ? 'collection_error' : 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: services`,
        technicalExplanation:
          'Win32_Service inventory was unavailable or empty in modules.services. Missing evidence is NEVER treated as PASS.',
        riskAndImpact: 'Unquoted service paths and weak service binary ACLs could not be assessed.',
        remediationGuidance: 'Run collectors/windows/sovaeye-windows-collector.ps1 with read access to Win32_Service and filesystem ACLs.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
      return findings;
    }

    const truncNote = section.servicesTruncated
      ? ` Note: Service inventory was bounded to ${section.inspectedServicesCount} of ${section.totalServicesCount} services at the collector cap.`
      : '';

    // -------------------------------------------------------------------------
    // WIN-SVC-001: Unquoted Service Paths — Strict Exploitability Triage
    // Never reports High/Critical solely because a path is unquoted!
    // -------------------------------------------------------------------------
    const exploitableUnquoted: Array<{ label: string; isCritical: boolean }> = [];
    const incompleteAclUnquoted: string[] = [];
    const nonExploitableHygieneUnquoted: string[] = [];

    for (const svc of section.services) {
      const analysis = analyzeUnquotedServicePath(svc.pathName);
      if (!analysis.isUnquotedWithSpaces || !analysis.isAmbiguous) continue;

      const priv = isPrivilegedServiceIdentity(svc.startName);
      const aclByDir = new Map<string, NormalizedCandidateDirAcl>();
      for (const c of svc.candidateDirAcls) {
        aclByDir.set(normalizeWinPathForMatch(c.path), c);
      }

      const writableDirs: string[] = [];
      const uncollectedDirs: string[] = [];

      for (const candDir of analysis.candidateDirectories) {
        const matchedAcl = aclByDir.get(normalizeWinPathForMatch(candDir));
        if (!matchedAcl || !matchedAcl.aclCollected) {
          uncollectedDirs.push(candDir);
        } else if (matchedAcl.nonPrivilegedWritePrincipals.length > 0) {
          writableDirs.push(
            `${matchedAcl.path} [WritableBy=${matchedAcl.nonPrivilegedWritePrincipals.join(',')}]`
          );
        }
      }

      if (writableDirs.length > 0) {
        const isAutoOrRunning =
          svc.startMode.toLowerCase() === 'auto' || svc.state.toLowerCase() === 'running';
        const isCritical = priv.tier === 'system' && isAutoOrRunning;
        exploitableUnquoted.push({
          isCritical,
          label: `${svc.name} (Account=${svc.startName}, StartMode=${svc.startMode}, Path=${svc.pathName}, WritableCandidates=${writableDirs.join(' | ')})`,
        });
      } else if (uncollectedDirs.length > 0) {
        incompleteAclUnquoted.push(
          `${svc.name} (Account=${svc.startName}, Path=${svc.pathName}, MissingCandidateDirACLs=[${uncollectedDirs.join(', ')}])`
        );
      } else {
        nonExploitableHygieneUnquoted.push(
          `${svc.name} (Account=${svc.startName}, Path=${svc.pathName}; verified non-writable candidate dirs: ${analysis.candidateDirectories.join(', ')})`
        );
      }
    }

    if (exploitableUnquoted.length > 0) {
      const hasCritical = exploitableUnquoted.some((x) => x.isCritical);
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-001',
        title: 'Exploitable Unquoted Service Path With Non-Privileged Writable Candidate Directory',
        severity: hasCritical ? 'Critical' : 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: unquoted_paths`,
        technicalExplanation: `Identified ${exploitableUnquoted.length} unquoted service path(s) containing spaces where at least one ambiguous candidate prefix directory is writable by non-privileged principals: ${exploitableUnquoted
          .slice(0, 5)
          .map((x) => x.label)
          .join('; ')}.${nonExploitableHygieneUnquoted.length > 0 ? ` Additionally, ${nonExploitableHygieneUnquoted.length} unquoted path(s) had non-writable candidate directories.` : ''}${truncNote} Limitation: Read-only ACL analysis identifies writable candidate paths without attempting binary planting or live exploitation.`,
        riskAndImpact:
          'A standard local user can plant an executable at a writable space-delimited candidate path, causing the Service Control Manager to execute arbitrary code under the service account identity upon service start/restart.',
        remediationGuidance:
          'Enclose the service ImagePath in double quotes in HKLM\\SYSTEM\\CurrentControlSet\\Services\\<ServiceName>\\ImagePath AND remove non-privileged Write/Modify/CreateFiles permissions from all parent directories.',
        confidence: 'High',
        evidenceQuality: section.servicesTruncated ? 'partial' : 'verified',
        benchmarkMapping: ['CWE-428: Unquoted Search Path or Element', 'MITRE ATT&CK T1574.009'],
      });
    } else if (incompleteAclUnquoted.length > 0) {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-001',
        title: 'Unquoted Service Path(s) Detected — Incomplete Candidate Directory ACL Evidence',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: unquoted_paths`,
        technicalExplanation: `Found ${incompleteAclUnquoted.length} unquoted service path(s) with spaces, but candidate parent directory ACLs were incomplete or not collected: ${incompleteAclUnquoted.slice(0, 5).join('; ')}. SoVaEye refuses to inflate unquoted paths into High/Critical exploitability without verified writable directory ACLs, and never treats incomplete ACLs as PASS.${truncNote}`,
        riskAndImpact:
          'Exploitability depends on whether standard users can write to an intermediate space-delimited directory; without complete ACL evidence, privilege escalation risk remains unverified.',
        remediationGuidance:
          'Re-run collectors/windows/sovaeye-windows-collector.ps1 with read access to all candidate directory ACLs, and quote the service ImagePath as defense-in-depth.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        benchmarkMapping: ['CWE-428: Unquoted Search Path or Element'],
      });
    } else if (nonExploitableHygieneUnquoted.length > 0) {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-001',
        title: 'Unquoted Service Path(s) Present — No Non-Privileged Writable Candidate Directory Verified (Hygiene)',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: unquoted_paths`,
        technicalExplanation: `Found ${nonExploitableHygieneUnquoted.length} unquoted service path(s) with spaces, but verified ACLs on ALL candidate prefix directories show NO non-privileged write permissions: ${nonExploitableHygieneUnquoted.slice(0, 5).join('; ')}. This is a defense-in-depth hardening item rather than a confirmed privilege escalation vulnerability.${truncNote}`,
        riskAndImpact:
          'Not immediately exploitable by non-privileged users under current directory ACLs, though future ACL drift on a parent folder could expose CWE-428.',
        remediationGuidance:
          'Quote the affected service ImagePath values during standard maintenance to harden against future directory ACL drift.',
        confidence: 'High',
        evidenceQuality: section.servicesTruncated ? 'partial' : 'verified',
        benchmarkMapping: ['CWE-428: Unquoted Search Path or Element'],
      });
    } else {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-001',
        title: 'No Ambiguous Unquoted Service Paths With Spaces Detected',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: unquoted_paths`,
        technicalExplanation: `Inspected ${section.services.length} service definition(s); zero ambiguous unquoted service executable paths containing spaces were found.${truncNote}`,
        riskAndImpact: 'No CWE-428 unquoted service path exposure detected in inspected services.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: section.servicesTruncated ? 'partial' : 'verified',
        benchmarkMapping: ['CWE-428: Unquoted Search Path or Element'],
      });
    }

    // -------------------------------------------------------------------------
    // WIN-SVC-002: Weak Service Executable & Binary Parent Directory ACLs
    // -------------------------------------------------------------------------
    const weakBinaryPrivileged: string[] = [];
    const weakBinaryStandard: string[] = [];
    let anyAclCollected = false;
    let missingAclCount = 0;

    for (const svc of section.services) {
      if (svc.binaryAclCollected || svc.parentDirAclCollected) {
        anyAclCollected = true;
      } else if (svc.binaryPathResolved) {
        missingAclCount += 1;
      }

      const weakReasons: string[] = [];
      if (svc.binaryAclCollected && svc.binaryNonPrivilegedWritePrincipals.length > 0) {
        weakReasons.push(
          `BinaryWritableBy=[${svc.binaryNonPrivilegedWritePrincipals.join(',')}]`
        );
      }
      if (svc.parentDirAclCollected && svc.parentDirNonPrivilegedWritePrincipals.length > 0) {
        weakReasons.push(
          `ParentDirWritableBy=[${svc.parentDirNonPrivilegedWritePrincipals.join(',')}]`
        );
      }

      if (weakReasons.length > 0) {
        const priv = isPrivilegedServiceIdentity(svc.startName);
        const label = `${svc.name} (Account=${svc.startName}, Binary=${svc.binaryPathResolved ?? svc.pathName}, ${weakReasons.join('; ')})`;
        if (priv.privileged) weakBinaryPrivileged.push(label);
        else weakBinaryStandard.push(label);
      }
    }

    if (!anyAclCollected) {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-002',
        title: 'Service Executable & Parent Directory ACLs Not Collected',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: binary_acls`,
        technicalExplanation:
          'No service binary or parent directory ACL metadata was collected across inspected services. Missing ACL evidence is NEVER treated as PASS.',
        riskAndImpact: 'Non-privileged write permissions on service executables could allow local privilege escalation.',
        remediationGuidance: 'Re-run collectors/windows/sovaeye-windows-collector.ps1 with read-only filesystem ACL access.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else if (weakBinaryPrivileged.length > 0 || weakBinaryStandard.length > 0) {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-002',
        title:
          weakBinaryPrivileged.length > 0
            ? 'Privileged Service Binary or Parent Directory Writable by Non-Privileged Principals'
            : 'Service Binary or Parent Directory Writable by Non-Privileged Principals',
        severity: weakBinaryPrivileged.length > 0 ? 'Critical' : 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: binary_acls`,
        technicalExplanation: `Detected writable service binary/directory ACLs: ${[...weakBinaryPrivileged, ...weakBinaryStandard].slice(0, 6).join('; ')}.${missingAclCount > 0 ? ` (${missingAclCount} additional service(s) lacked binary ACL telemetry.)` : ''}${truncNote} Limitation: Read-only ACL inspection only; no binary replacement or exploitation was attempted.`,
        riskAndImpact:
          'Non-privileged users who can modify a service executable or plant DLLs in its writable parent directory can execute arbitrary code as the service account (often NT AUTHORITY\\SYSTEM).',
        remediationGuidance:
          'Restrict Write, Modify, FullControl, ChangePermissions, and TakeOwnership on service binaries and installation directories to Administrators, SYSTEM, and TrustedInstaller only.',
        confidence: 'High',
        evidenceQuality: missingAclCount > 0 || section.servicesTruncated ? 'partial' : 'verified',
        benchmarkMapping: ['MITRE ATT&CK T1574.010: Services File Permissions Weakness'],
      });
    } else if (missingAclCount > Math.floor(section.services.length / 2)) {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-002',
        title: 'Service Binary ACL Collection Incomplete Across Majority of Inspected Services',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: binary_acls`,
        technicalExplanation: `Binary/parent directory ACLs were missing for ${missingAclCount} of ${section.services.length} inspected services (likely due to insufficient permissions or inaccessible paths). Incomplete ACL coverage is not treated as PASS.`,
        riskAndImpact: 'Uninspected service binaries may still grant non-privileged write access.',
        remediationGuidance: 'Re-run collector from an elevated read-only Administrator session.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    } else {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-002',
        title: 'No Non-Privileged Write Permissions Detected on Inspected Service Binaries',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: binary_acls`,
        technicalExplanation: `Inspected binary and parent directory ACLs across ${section.services.length - missingAclCount} of ${section.services.length} services with zero non-privileged write principals detected.${truncNote}`,
        riskAndImpact: 'Inspected service executables are protected against modification by standard users.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: missingAclCount > 0 || section.servicesTruncated ? 'partial' : 'verified',
        benchmarkMapping: ['MITRE ATT&CK T1574.010'],
      });
    }

    // -------------------------------------------------------------------------
    // WIN-SVC-003: Weak SCM Service Configuration ACLs (if collected)
    // -------------------------------------------------------------------------
    const scmCollectedSvcs = section.services.filter((s) => s.scmAclCollected);
    const weakScmSvcs = scmCollectedSvcs.filter(
      (s) => s.scmNonPrivilegedModifyPrincipals.length > 0
    );

    if (weakScmSvcs.length > 0) {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-003',
        title: 'Windows Service SCM Configuration Modifiable by Non-Privileged Principals',
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: scm_acls`,
        technicalExplanation: `Found ${weakScmSvcs.length} service(s) granting non-privileged principals modify/DACL rights in the Service Control Manager: ${weakScmSvcs
          .slice(0, 5)
          .map(
            (s) =>
              `${s.name} (Account=${s.startName}, Principals=[${s.scmNonPrivilegedModifyPrincipals.join(',')}])`
          )
          .join('; ')}.`,
        riskAndImpact:
          'Users with SERVICE_CHANGE_CONFIG, WRITE_DAC, or GENERIC_WRITE on a privileged service can redirect its binary path and escalate to SYSTEM.',
        remediationGuidance:
          'Harden service SDDL descriptors using sc.exe sdset (during an authorized change window) so only SYSTEM and Administrators hold modification rights.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['MITRE ATT&CK T1574.011: Services Registry/SCM Permissions Weakness'],
      });
    } else if (!section.scmAclsSupported || scmCollectedSvcs.length === 0) {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-003',
        title: 'SCM Service Object Security Descriptors Not Collected',
        severity: 'Informational',
        resultStatus: 'not_assessed',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: scm_acls`,
        technicalExplanation:
          'Service Control Manager (SCM) SDDL descriptors were not collected in this offline bundle (requires elevated sc.exe sdshow inspection). Uncollected SCM ACLs are explicitly marked not_assessed rather than PASS.',
        riskAndImpact: 'Weak service SCM permissions would not be detected without SDDL collection.',
        remediationGuidance: 'Run collectors/windows/sovaeye-windows-collector.ps1 as Administrator to include read-only SCM SDDL inspection.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-003',
        title: 'No Non-Privileged Modification Rights Detected in Inspected SCM Service ACLs',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: scm_acls`,
        technicalExplanation: `Inspected SCM SDDL descriptors for ${scmCollectedSvcs.length} service(s); none granted non-privileged principals change-config, write-DAC, or full-control permissions.${truncNote}`,
        riskAndImpact: 'Inspected SCM service definitions are protected against unauthorized reconfiguration.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: section.servicesTruncated ? 'partial' : 'verified',
      });
    }

    // -------------------------------------------------------------------------
    // WIN-SVC-004: Custom / Third-Party Services Running as LocalSystem (Least Privilege Hygiene)
    // -------------------------------------------------------------------------
    const customLocalSystem = section.services.filter((svc) => {
      const priv = isPrivilegedServiceIdentity(svc.startName);
      if (priv.tier !== 'system') return false;
      const exe = svc.binaryPathResolved ?? analyzeUnquotedServicePath(svc.pathName).executablePath;
      return Boolean(exe) && !isUnderSystemRoot(exe);
    });

    if (customLocalSystem.length > 0) {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-004',
        title: `Custom Non-Windows Services Running Under LocalSystem (${customLocalSystem.length})`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: startName`,
        technicalExplanation: `Observed ${customLocalSystem.length} non-SystemRoot service(s) configured to run as LocalSystem: ${customLocalSystem
          .slice(0, 6)
          .map((s) => `${s.name} (${s.binaryPathResolved ?? s.pathName})`)
          .join('; ')}.${truncNote} Running third-party application services as LocalSystem is a defense-in-depth least-privilege review item.`,
        riskAndImpact:
          'Any vulnerability in a third-party service running as LocalSystem grants full host SYSTEM privileges immediately.',
        remediationGuidance:
          'Where supported by the vendor, migrate custom/third-party services from LocalSystem to Virtual Service Accounts (NT SERVICE\\<Name>), gMSAs, or least-privileged LocalService/NetworkService accounts.',
        confidence: 'High',
        evidenceQuality: section.servicesTruncated ? 'partial' : 'verified',
        benchmarkMapping: ['Microsoft Least Privilege Service Account Guidance'],
      });
    } else {
      findings.push({
        moduleId: WIN_SVC_MODULE_ID,
        controlId: 'WIN-SVC-004',
        title: 'No Custom Non-SystemRoot LocalSystem Services Identified',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: startName`,
        technicalExplanation: `Zero third-party/non-SystemRoot services running under LocalSystem were found among ${section.services.length} inspected services.${truncNote}`,
        riskAndImpact: 'Least-privilege service account isolation looks clean across inspected services.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: section.servicesTruncated ? 'partial' : 'verified',
      });
    }

    return findings;
  },
};
