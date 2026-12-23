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

export const WIN_AUDIT_MODULE_ID = 'win_audit_logging_policy';
export const WIN_AUDIT_EVIDENCE_ID = 'win_auditpol_subcategories';

export interface NormalizedAuditSubcategory {
  readonly category: string;
  readonly subcategory: string;
  readonly subcategoryGuid: string;
  readonly inclusionSetting: string;
}

export interface NormalizedEventLogChannel {
  readonly logName: string;
  readonly collected: boolean;
  readonly isEnabled: boolean | null;
  readonly maximumSizeBytes: number | null;
  readonly logMode: string;
}

export interface NormalizedAuditSection {
  readonly status: string;
  readonly auditpolCollected: boolean;
  readonly auditpolTruncated: boolean;
  readonly forceSubcategoryOverride: number | null; // SCENoApplyLegacyAuditPolicy
  readonly processCreationIncludeCmdLine: number | null;
  readonly subcategories: readonly NormalizedAuditSubcategory[];
  readonly eventLogs: readonly NormalizedEventLogChannel[];
}

interface SubcategoryRequirement {
  readonly label: string;
  readonly guid: string;
  readonly nameMatch: string;
  readonly requireSuccess: boolean;
  readonly requireFailure: boolean;
}

const AUTH_LOGON_REQUIREMENTS: readonly SubcategoryRequirement[] = [
  {
    label: 'Credential Validation',
    guid: '{0cce923f-69ae-11d9-bed3-505054503030}',
    nameMatch: 'credential validation',
    requireSuccess: true,
    requireFailure: true,
  },
  {
    label: 'Logon',
    guid: '{0cce9215-69ae-11d9-bed3-505054503030}',
    nameMatch: 'logon',
    requireSuccess: true,
    requireFailure: true,
  },
  {
    label: 'Logoff',
    guid: '{0cce9216-69ae-11d9-bed3-505054503030}',
    nameMatch: 'logoff',
    requireSuccess: true,
    requireFailure: false,
  },
  {
    label: 'Account Lockout',
    guid: '{0cce9217-69ae-11d9-bed3-505054503030}',
    nameMatch: 'account lockout',
    requireSuccess: false,
    requireFailure: true,
  },
  {
    label: 'Special Logon',
    guid: '{0cce921b-69ae-11d9-bed3-505054503030}',
    nameMatch: 'special logon',
    requireSuccess: true,
    requireFailure: false,
  },
];

const CORE_SYSTEM_POLICY_REQUIREMENTS: readonly SubcategoryRequirement[] = [
  {
    label: 'User Account Management',
    guid: '{0cce9235-69ae-11d9-bed3-505054503030}',
    nameMatch: 'user account management',
    requireSuccess: true,
    requireFailure: true,
  },
  {
    label: 'Security Group Management',
    guid: '{0cce9237-69ae-11d9-bed3-505054503030}',
    nameMatch: 'security group management',
    requireSuccess: true,
    requireFailure: false,
  },
  {
    label: 'Audit Policy Change',
    guid: '{0cce922f-69ae-11d9-bed3-505054503030}',
    nameMatch: 'audit policy change',
    requireSuccess: true,
    requireFailure: true,
  },
  {
    label: 'Authentication Policy Change',
    guid: '{0cce9230-69ae-11d9-bed3-505054503030}',
    nameMatch: 'authentication policy change',
    requireSuccess: true,
    requireFailure: false,
  },
  {
    label: 'Sensitive Privilege Use',
    guid: '{0cce9228-69ae-11d9-bed3-505054503030}',
    nameMatch: 'sensitive privilege use',
    requireSuccess: true,
    requireFailure: true,
  },
  {
    label: 'Process Creation',
    guid: '{0cce922b-69ae-11d9-bed3-505054503030}',
    nameMatch: 'process creation',
    requireSuccess: true,
    requireFailure: false,
  },
  {
    label: 'Security State Change',
    guid: '{0cce9210-69ae-11d9-bed3-505054503030}',
    nameMatch: 'security state change',
    requireSuccess: true,
    requireFailure: false,
  },
  {
    label: 'Security System Extension',
    guid: '{0cce9211-69ae-11d9-bed3-505054503030}',
    nameMatch: 'security system extension',
    requireSuccess: true,
    requireFailure: false,
  },
];

function asStr(v: unknown, fallback = '', maxLen = 128): string {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : fallback;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function normalizeAuditSection(raw: Record<string, unknown>): NormalizedAuditSection {
  const rawSubs = Array.isArray(raw.subcategories) ? raw.subcategories : [];
  const subcategories: NormalizedAuditSubcategory[] = rawSubs
    .slice(0, 150)
    .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object'))
    .map((s) => ({
      category: asStr(s.category, 'Unknown', 80),
      subcategory: asStr(s.subcategory, '', 96),
      subcategoryGuid: asStr(s.subcategoryGuid, '', 64).toLowerCase(),
      inclusionSetting: asStr(s.inclusionSetting, '', 64),
    }))
    .filter((s) => Boolean(s.subcategory || s.subcategoryGuid));

  const rawLogs = Array.isArray(raw.eventLogs) ? raw.eventLogs : [];
  const eventLogs: NormalizedEventLogChannel[] = rawLogs
    .slice(0, 16)
    .filter((l): l is Record<string, unknown> => Boolean(l && typeof l === 'object'))
    .map((l) => ({
      logName: asStr(l.logName, 'Unknown', 64),
      collected: Boolean(l.collected),
      isEnabled: asNullableBool(l.isEnabled),
      maximumSizeBytes: asNullableInt(l.maximumSizeBytes),
      logMode: asStr(l.logMode, 'Unknown', 48),
    }));

  return {
    status: asStr(raw.status, 'ok', 32),
    auditpolCollected: Boolean(raw.auditpolCollected),
    auditpolTruncated: Boolean(raw.auditpolTruncated),
    forceSubcategoryOverride: asNullableInt(raw.forceSubcategoryOverride),
    processCreationIncludeCmdLine: asNullableInt(raw.processCreationIncludeCmdLine),
    subcategories,
    eventLogs,
  };
}

function findSubcategory(
  subcategories: readonly NormalizedAuditSubcategory[],
  req: SubcategoryRequirement
): NormalizedAuditSubcategory | undefined {
  return subcategories.find(
    (s) =>
      (s.subcategoryGuid && s.subcategoryGuid === req.guid) ||
      s.subcategory.toLowerCase() === req.nameMatch
  );
}

function evaluateInclusion(
  inclusionSetting: string,
  req: SubcategoryRequirement
): 'compliant' | 'partial' | 'disabled' | 'unknown' {
  const norm = inclusionSetting.trim().toLowerCase();
  if (!norm) return 'unknown';
  if (norm === 'no auditing' || norm === 'none') return 'disabled';
  const hasSuccess = norm.includes('success');
  const hasFailure = norm.includes('failure');
  if (!hasSuccess && !hasFailure) return 'unknown';

  const meetsSuccess = !req.requireSuccess || hasSuccess;
  const meetsFailure = !req.requireFailure || hasFailure;
  if (meetsSuccess && meetsFailure) return 'compliant';
  return 'partial';
}

export const windowsAuditLoggingPolicyModule: ExecutableAssessmentModule = {
  id: WIN_AUDIT_MODULE_ID,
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
            evidenceId: WIN_AUDIT_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.audit;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AUDIT_SECTION',
            stage: 'evidence_collection',
            message:
              'Windows offline evidence bundle does not contain a modules.audit section (requires collector v1.1.0+).',
            evidenceId: WIN_AUDIT_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildWindowsSectionEvidence({
      context,
      bundle,
      evidenceType: WIN_AUDIT_EVIDENCE_ID,
      sectionName: 'audit',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [WIN_AUDIT_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === WIN_AUDIT_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_AUDIT_EVIDENCE_ID],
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
    const ev = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_AUDIT_EVIDENCE_ID);
    if (!ev) return [];

    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const host = (content.host ?? {}) as { hostnameIdentifier?: string; isElevatedAdmin?: boolean };
    const bundleErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as Array<{ code?: string; item?: string; message?: string }>)
      : [];
    const section = normalizeAuditSection(content.section as Record<string, unknown>);

    const evId = ev.evidenceId;
    const evSource = `${String(ev.sourceMetadata?.filename ?? 'windows-bundle.json')} :: modules.audit`;
    const findings: AssessmentControlFindingDraft[] = [];

    // WIN-AUDIT-000: Stale bundle check
    if (stale) {
      findings.push({
        moduleId: WIN_AUDIT_MODULE_ID,
        controlId: 'WIN-AUDIT-000',
        title: `Offline Windows Evidence Bundle Is Stale (${ageHours}h Old)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: collectedAt`,
        technicalExplanation: `The Windows evidence bundle for '${host.hostnameIdentifier ?? 'unknown'}' was collected at ${ev.collectedAt} (${ageHours} hours ago, exceeding the 168-hour freshness threshold).`,
        riskAndImpact: 'Audit subcategories or event log channel retention settings may have drifted since collection.',
        remediationGuidance: 'Re-run collectors/windows/sovaeye-windows-collector.ps1 with read-only Administrator access.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    }

    // WIN-AUDIT-001: Auditpol collection integrity & SCENoApplyLegacyAuditPolicy conflict detection
    const privRequired = bundleErrors.some((e) => e.code === 'PRIVILEGE_REQUIRED');
    const auditpolFailed = bundleErrors.some(
      (e) => e.code === 'AUDITPOL_FAILED' || e.code === 'AUDITPOL_ERROR'
    );

    if (!section.auditpolCollected || section.subcategories.length === 0) {
      findings.push({
        moduleId: WIN_AUDIT_MODULE_ID,
        controlId: 'WIN-AUDIT-001',
        title: privRequired
          ? 'Advanced Audit Policy Not Collected (Administrator Privilege Required)'
          : 'Advanced Audit Policy Subcategory Evidence Unavailable',
        severity: 'Informational',
        resultStatus: privRequired || auditpolFailed ? 'collection_error' : 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: auditpol`,
        technicalExplanation: privRequired
          ? 'auditpol /get /category:* requires elevated Administrator privileges. Non-admin collection cannot inspect advanced audit subcategories; missing evidence is NEVER treated as PASS.'
          : 'Advanced audit policy subcategory rows were missing or empty in modules.audit.subcategories. Missing evidence is NEVER treated as PASS.',
        riskAndImpact: 'Audit logging blind spots across authentication, privilege use, and process creation cannot be detected without auditpol evidence.',
        remediationGuidance:
          'Re-run collectors/windows/sovaeye-windows-collector.ps1 from an elevated read-only Administrator session.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else if (section.forceSubcategoryOverride === 0) {
      findings.push({
        moduleId: WIN_AUDIT_MODULE_ID,
        controlId: 'WIN-AUDIT-001',
        title: 'Legacy Audit Policy Override Enabled (Potential Conflict With Advanced Subcategories)',
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: forceSubcategoryOverride`,
        technicalExplanation:
          'SCENoApplyLegacyAuditPolicy is explicitly set to 0. Legacy basic audit policies may override or conflict with Advanced Audit Policy subcategories evaluated below.',
        riskAndImpact:
          'Legacy audit policy overrides can silently suppress granular subcategory logging during Group Policy refresh.',
        remediationGuidance:
          'Enable "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" (SCENoApplyLegacyAuditPolicy=1).',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.2.1'],
      });
    } else if (section.forceSubcategoryOverride === null) {
      findings.push({
        moduleId: WIN_AUDIT_MODULE_ID,
        controlId: 'WIN-AUDIT-001',
        title: 'Advanced Audit Policy Collected (SCENoApplyLegacyAuditPolicy Not Explicitly Configured)',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: forceSubcategoryOverride`,
        technicalExplanation: `Collected ${section.subcategories.length} audit subcategories via auditpol, but SCENoApplyLegacyAuditPolicy is unset in HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa. Explicit enforcement is recommended to prevent legacy GPO conflict.`,
        riskAndImpact: 'If legacy audit GPOs exist in the domain, subcategory settings could be overridden.',
        remediationGuidance: 'Explicitly set SCENoApplyLegacyAuditPolicy=1 via Group Policy.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.2.1'],
      });
    } else {
      findings.push({
        moduleId: WIN_AUDIT_MODULE_ID,
        controlId: 'WIN-AUDIT-001',
        title: 'Advanced Audit Policy Subcategory Override Enforced',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: forceSubcategoryOverride`,
        technicalExplanation: `Collected ${section.subcategories.length} advanced audit subcategories with SCENoApplyLegacyAuditPolicy=1 (advanced subcategory precedence enforced).${section.auditpolTruncated ? ' Note: Subcategory list was truncated at collector cap.' : ''}`,
        riskAndImpact: 'Legacy audit categories will not silently overwrite advanced audit subcategories.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: section.auditpolTruncated ? 'partial' : 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.2.1'],
      });
    }

    // WIN-AUDIT-002: Authentication, Account Logon & Logon/Logoff Subcategories
    if (section.auditpolCollected && section.subcategories.length > 0) {
      const disabledAuth: string[] = [];
      const partialAuth: string[] = [];
      const missingAuth: string[] = [];

      for (const req of AUTH_LOGON_REQUIREMENTS) {
        const sub = findSubcategory(section.subcategories, req);
        if (!sub) {
          missingAuth.push(req.label);
          continue;
        }
        const st = evaluateInclusion(sub.inclusionSetting, req);
        if (st === 'disabled') disabledAuth.push(`${req.label} (${sub.inclusionSetting})`);
        else if (st === 'partial') partialAuth.push(`${req.label} (${sub.inclusionSetting})`);
        else if (st === 'unknown') missingAuth.push(`${req.label} (unparsed: ${sub.inclusionSetting})`);
      }

      if (missingAuth.length === AUTH_LOGON_REQUIREMENTS.length) {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-002',
          title: 'Account Logon & Logon/Logoff Audit Subcategories Missing From Export',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: subcategories[auth_logon]`,
          technicalExplanation: `None of the required authentication/logon subcategories (${missingAuth.join(', ')}) were present in the auditpol export. Missing subcategories are NEVER treated as PASS.`,
          riskAndImpact: 'Cannot verify whether failed logons, brute-force attempts, or privileged logons are audited.',
          remediationGuidance: 'Verify auditpol CSV output completeness and re-collect on an English/GUID-enabled host.',
          confidence: 'High',
          evidenceQuality: 'partial',
        });
      } else if (disabledAuth.length > 0) {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-002',
          title: 'Critical Authentication & Logon Audit Subcategories Disabled',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: subcategories[auth_logon]`,
          technicalExplanation: `Disabled subcategories: ${disabledAuth.join(', ')}.${partialAuth.length > 0 ? ` Partially configured: ${partialAuth.join(', ')}.` : ''}${missingAuth.length > 0 ? ` Missing from export: ${missingAuth.join(', ')}.` : ''} Note: Local audit configuration does not prove events are forwarded to a SIEM.`,
          riskAndImpact:
            'Disabled logon and credential validation auditing creates severe forensic blind spots for password spraying, lateral movement, and account compromise.',
          remediationGuidance:
            'Configure Advanced Audit Policy via Group Policy to audit Success and Failure for Credential Validation and Logon, Success for Logoff/Special Logon, and Failure for Account Lockout.',
          confidence: 'High',
          evidenceQuality: missingAuth.length > 0 ? 'partial' : 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 17.1 / 17.5'],
        });
      } else if (partialAuth.length > 0 || missingAuth.length > 0) {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-002',
          title: 'Authentication & Logon Audit Policy Partially Configured',
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: subcategories[auth_logon]`,
          technicalExplanation: `Audit logging is partially configured for authentication/logon events.${partialAuth.length > 0 ? ` Partial (missing Success or Failure): ${partialAuth.join(', ')}.` : ''}${missingAuth.length > 0 ? ` Not found in export: ${missingAuth.join(', ')}.` : ''} Note: Local policy alone does not confirm centralized SIEM ingestion.`,
          riskAndImpact:
            'Missing Failure or Success auditing leaves gaps in detecting either brute-force failures or successful unauthorized access.',
          remediationGuidance:
            'Enable full Success and Failure auditing for Credential Validation and Logon, and verify all baseline subcategories via auditpol /get /category:*.',
          confidence: 'High',
          evidenceQuality: missingAuth.length > 0 ? 'partial' : 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 17.1 / 17.5'],
        });
      } else {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-002',
          title: 'Authentication & Logon Audit Subcategories Enabled',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: subcategories[auth_logon]`,
          technicalExplanation:
            'Credential Validation, Logon, Logoff, Account Lockout, and Special Logon subcategories meet local Success/Failure baseline requirements. Limitation: Local audit policy does NOT prove events are reaching a SIEM or being retained centrally.',
          riskAndImpact: 'Core local authentication audit generation is configured.',
          remediationGuidance: 'Verify event forwarding/SIEM ingestion separately.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 17.1 / 17.5'],
        });
      }

      // WIN-AUDIT-003: Account Management, Policy Change, Privilege Use, System & Process Creation
      const disabledCore: string[] = [];
      const partialCore: string[] = [];
      const missingCore: string[] = [];

      for (const req of CORE_SYSTEM_POLICY_REQUIREMENTS) {
        const sub = findSubcategory(section.subcategories, req);
        if (!sub) {
          missingCore.push(req.label);
          continue;
        }
        const st = evaluateInclusion(sub.inclusionSetting, req);
        if (st === 'disabled') disabledCore.push(`${req.label} (${sub.inclusionSetting})`);
        else if (st === 'partial') partialCore.push(`${req.label} (${sub.inclusionSetting})`);
        else if (st === 'unknown') missingCore.push(`${req.label} (unparsed: ${sub.inclusionSetting})`);
      }

      const cmdLineDisabled = section.processCreationIncludeCmdLine !== 1;

      if (missingCore.length === CORE_SYSTEM_POLICY_REQUIREMENTS.length) {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-003',
          title: 'Account Management, Policy Change, Privilege Use & System Audit Subcategories Missing',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: subcategories[core_system]`,
          technicalExplanation:
            'Required Account Management, Policy Change, Privilege Use, System, and Process Creation subcategories were absent from auditpol output.',
          riskAndImpact: 'Cannot verify detection visibility for privilege escalation, persistence, or audit tampering.',
          remediationGuidance: 'Verify auditpol collection output and re-run collector as Administrator.',
          confidence: 'High',
          evidenceQuality: 'partial',
        });
      } else if (disabledCore.length > 0) {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-003',
          title: 'Key Account Management, Policy Change, Privilege Use, or Process Creation Auditing Disabled',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: subcategories[core_system]`,
          technicalExplanation: `Disabled subcategories: ${disabledCore.join(', ')}.${partialCore.length > 0 ? ` Partial: ${partialCore.join(', ')}.` : ''}${cmdLineDisabled ? ` ProcessCreationIncludeCmdLine_Enabled=${String(section.processCreationIncludeCmdLine)} (command-line arguments not included in Event ID 4688).` : ''}${missingCore.length > 0 ? ` Missing: ${missingCore.join(', ')}.` : ''} Note: Local audit policy does not confirm SIEM forwarding.`,
          riskAndImpact:
            'Disabling account management, audit policy change, privilege use, or process creation logging hinders detection of persistence, privilege escalation, and defense evasion.',
          remediationGuidance:
            'Enable Advanced Audit Policy subcategories for User/Group Management, Audit/Authentication Policy Change, Sensitive Privilege Use, System State/Extension, and Process Creation with ProcessCreationIncludeCmdLine_Enabled=1.',
          confidence: 'High',
          evidenceQuality: missingCore.length > 0 ? 'partial' : 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 17.2 / 17.3 / 17.7 / 17.8 / 17.9'],
        });
      } else if (partialCore.length > 0 || missingCore.length > 0 || cmdLineDisabled) {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-003',
          title: 'Core Security Audit Subcategories Partially Configured or Process Command-Line Logging Disabled',
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: subcategories[core_system]`,
          technicalExplanation: `${partialCore.length > 0 ? `Partially configured subcategories: ${partialCore.join(', ')}. ` : ''}${cmdLineDisabled ? `ProcessCreationIncludeCmdLine_Enabled is ${String(section.processCreationIncludeCmdLine)} (expected 1 for Event ID 4688 command-line visibility). ` : ''}${missingCore.length > 0 ? `Missing subcategories: ${missingCore.join(', ')}. ` : ''}Note: Local settings do not prove downstream SIEM ingestion.`,
          riskAndImpact:
            'Partial auditing or omitting command-line arguments from Event ID 4688 reduces investigative fidelity during incident response.',
          remediationGuidance:
            'Configure Success/Failure auditing for all baseline subcategories and enable "Include command line in process creation events" (ProcessCreationIncludeCmdLine_Enabled=1).',
          confidence: 'High',
          evidenceQuality: missingCore.length > 0 ? 'partial' : 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 17.3 / 18.9.3'],
        });
      } else {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-003',
          title: 'Account Management, Policy Change, Privilege Use, System & Process Command-Line Auditing Enabled',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: subcategories[core_system]`,
          technicalExplanation:
            'All baseline Account Management, Policy Change, Privilege Use, System, and Process Creation subcategories are enabled, and ProcessCreationIncludeCmdLine_Enabled=1. Limitation: Local host policy does NOT verify central SIEM delivery or long-term retention.',
          riskAndImpact: 'Core local security event generation is configured per baseline.',
          remediationGuidance: 'Verify log forwarding and SIEM alerting separately.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 17.2–17.9'],
        });
      }
    }

    // WIN-AUDIT-004: Event Log Channel Enablement & Maximum Size Retention
    const collectedLogs = section.eventLogs.filter((l) => l.collected);
    if (collectedLogs.length === 0) {
      findings.push({
        moduleId: WIN_AUDIT_MODULE_ID,
        controlId: 'WIN-AUDIT-004',
        title: 'Windows Event Log Channel Configuration Unavailable',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: eventLogs`,
        technicalExplanation:
          'Event log channel metadata (Security, System, Application max size and enabled state) was not collected. Missing evidence is NEVER treated as PASS.',
        riskAndImpact: 'Undersized or disabled event logs can rapidly overwrite security evidence.',
        remediationGuidance: 'Re-run collector with read access to Windows Event Log metadata.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else {
      const disabledChannels: string[] = [];
      const undersizedChannels: string[] = [];
      const summaryParts: string[] = [];

      for (const ch of collectedLogs) {
        const sizeMb =
          ch.maximumSizeBytes !== null ? Math.round((ch.maximumSizeBytes / (1024 * 1024)) * 10) / 10 : null;
        summaryParts.push(`${ch.logName}(Enabled=${String(ch.isEnabled)}, Max=${sizeMb ?? 'unknown'}MB)`);
        if (ch.isEnabled === false) {
          disabledChannels.push(ch.logName);
        }
        const minBytes =
          ch.logName.toLowerCase() === 'security' ? 192 * 1024 * 1024 : 32 * 1024 * 1024;
        if (ch.maximumSizeBytes !== null && ch.maximumSizeBytes < minBytes) {
          undersizedChannels.push(
            `${ch.logName}=${sizeMb}MB (baseline >= ${Math.round(minBytes / (1024 * 1024))}MB)`
          );
        }
      }

      if (disabledChannels.length > 0) {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-004',
          title: 'Core Windows Event Log Channel Disabled',
          severity: 'Critical',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: eventLogs`,
          technicalExplanation: `Core event log channel(s) disabled: ${disabledChannels.join(', ')}. Observed channels: ${summaryParts.join('; ')}.`,
          riskAndImpact: 'Disabled event log channels discard security and system telemetry completely.',
          remediationGuidance: 'Enable Security, System, and Application event log channels and size Security >= 196608 KB and System/Application >= 32768 KB.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.10.26'],
        });
      } else if (undersizedChannels.length > 0) {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-004',
          title: 'Windows Event Log Maximum Size Below Recommended Retention Baseline',
          severity: 'Low',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: eventLogs`,
          technicalExplanation: `Event log channel(s) below CIS size guidance: ${undersizedChannels.join('; ')}. Observed: ${summaryParts.join('; ')}. Limitation: Local channel sizing does not verify external SIEM forwarding or central retention.`,
          riskAndImpact: 'Small circular event logs roll over rapidly under normal activity, erasing forensic evidence before investigation.',
          remediationGuidance:
            'Increase Security log max size to at least 196608 KB (192 MB) and System/Application logs to at least 32768 KB (32 MB) via Group Policy.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.10.26'],
        });
      } else {
        findings.push({
          moduleId: WIN_AUDIT_MODULE_ID,
          controlId: 'WIN-AUDIT-004',
          title: 'Windows Event Log Channels Enabled With Compliant Local Retention Sizing',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: eventLogs`,
          technicalExplanation: `Observed channels meet local sizing and enablement baselines: ${summaryParts.join('; ')}. Limitation: Local event log configuration does NOT verify that events reach a SIEM or external archive.`,
          riskAndImpact: 'Local event log channels are enabled and sized to resist rapid rollover.',
          remediationGuidance: 'Verify central SIEM forwarding and retention independently.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.10.26'],
        });
      }
    }

    return findings;
  },
};
