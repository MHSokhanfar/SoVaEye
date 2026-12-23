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

export const WIN_FIREWALL_MODULE_ID = 'win_firewall_profile_posture';
export const WIN_FIREWALL_EVIDENCE_ID = 'win_firewall_profiles';

const EXPECTED_PROFILES = ['Domain', 'Private', 'Public'] as const;

const ADMIN_AND_SENSITIVE_PORTS = new Set([
  22, // SSH
  23, // Telnet
  135, // RPC Endpoint Mapper
  139, // NetBIOS
  445, // SMB
  1433, // MSSQL
  3306, // MySQL
  3389, // RDP
  5432, // PostgreSQL
  5985, // WinRM HTTP
  5986, // WinRM HTTPS
]);

interface NormalizedFirewallProfile {
  readonly name: string;
  readonly enabled: string;
  readonly defaultInboundAction: string;
  readonly defaultOutboundAction: string;
  readonly logBlocked: string;
  readonly logAllowed: string;
  readonly logMaxSizeKilobytes: number | null;
  readonly policyStore: string;
}

interface NormalizedFirewallRule {
  readonly name: string;
  readonly displayName: string;
  readonly profile: string;
  readonly policyStoreSource: string;
  readonly protocol: string;
  readonly localPort: string;
  readonly remoteAddress: string;
}

interface NormalizedFirewallSection {
  readonly status: string;
  readonly service: { readonly present: boolean; readonly status: string; readonly startMode: string };
  readonly netSecurityAvailable: boolean;
  readonly effectiveProfiles: readonly NormalizedFirewallProfile[];
  readonly localProfiles: readonly NormalizedFirewallProfile[];
  readonly enabledInboundAllowRules: readonly NormalizedFirewallRule[];
  readonly inboundRulesTruncated: boolean;
}

function asStr(v: unknown, fallback = '', maxLen = 128): string {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : fallback;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function normalizeProfileList(rawList: unknown, defaultStore: string): NormalizedFirewallProfile[] {
  if (!Array.isArray(rawList)) return [];
  return rawList
    .slice(0, 12)
    .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === 'object'))
    .map((p) => ({
      name: asStr(p.name, 'Unknown', 32),
      enabled:
        typeof p.enabled === 'boolean'
          ? p.enabled
            ? 'True'
            : 'False'
          : asStr(p.enabled, 'NotConfigured', 32),
      defaultInboundAction: asStr(p.defaultInboundAction, 'NotConfigured', 32),
      defaultOutboundAction: asStr(p.defaultOutboundAction, 'NotConfigured', 32),
      logBlocked:
        typeof p.logBlocked === 'boolean'
          ? p.logBlocked
            ? 'True'
            : 'False'
          : asStr(p.logBlocked, 'NotConfigured', 32),
      logAllowed:
        typeof p.logAllowed === 'boolean'
          ? p.logAllowed
            ? 'True'
            : 'False'
          : asStr(p.logAllowed, 'NotConfigured', 32),
      logMaxSizeKilobytes: asNullableInt(p.logMaxSizeKilobytes),
      policyStore: asStr(p.policyStore, defaultStore, 32),
    }));
}

function normalizeFirewallSection(raw: Record<string, unknown>): NormalizedFirewallSection {
  const svc =
    raw.service && typeof raw.service === 'object' && !Array.isArray(raw.service)
      ? (raw.service as Record<string, unknown>)
      : {};

  const rawRules = Array.isArray(raw.enabledInboundAllowRules) ? raw.enabledInboundAllowRules : [];
  const rules: NormalizedFirewallRule[] = rawRules
    .slice(0, 100)
    .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object'))
    .map((r) => ({
      name: asStr(r.name, 'unnamed_rule', 128),
      displayName: asStr(r.displayName, asStr(r.name, 'Unnamed Rule', 128), 128),
      profile: asStr(r.profile, 'Any', 64),
      policyStoreSource: asStr(r.policyStoreSource, 'Unknown', 48),
      protocol: asStr(r.protocol, 'Any', 24),
      localPort: asStr(r.localPort, 'Any', 128),
      remoteAddress: asStr(r.remoteAddress, 'Any', 160),
    }));

  return {
    status: asStr(raw.status, 'ok', 32),
    service: {
      present: Boolean(svc.present),
      status: asStr(svc.status, 'Unknown', 32),
      startMode: asStr(svc.startMode, 'Unknown', 32),
    },
    netSecurityAvailable: Boolean(raw.netSecurityAvailable),
    effectiveProfiles: normalizeProfileList(raw.effectiveProfiles, 'ActiveStore'),
    localProfiles: normalizeProfileList(raw.localProfiles, 'PersistentStore'),
    enabledInboundAllowRules: rules,
    inboundRulesTruncated: Boolean(raw.inboundRulesTruncated),
  };
}

function isBroadRemoteAddress(remoteAddress: string): boolean {
  const tokens = remoteAddress
    .split(',')
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  if (tokens.length === 0) return true;
  return tokens.some(
    (t) =>
      t === 'any' ||
      t === '*' ||
      t === '0.0.0.0/0' ||
      t === '0.0.0.0-255.255.255.255' ||
      t === '::/0' ||
      t === 'internet'
  );
}

function parseMatchedAdminPorts(localPort: string): { isAnyPort: boolean; adminPorts: number[] } {
  const tokens = localPort
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);
  if (tokens.length === 0) {
    return { isAnyPort: true, adminPorts: [] };
  }
  const adminPorts = new Set<number>();
  let isAnyPort = false;

  for (const tok of tokens) {
    const low = tok.toLowerCase();
    if (low === 'any' || low === '*' || low === '0-65535' || low === '1-65535') {
      isAnyPort = true;
      continue;
    }
    const rangeMatch = /^(\d{1,5})-(\d{1,5})$/.exec(tok);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      if (start <= end) {
        if (end - start >= 10000) {
          isAnyPort = true;
        }
        for (const p of ADMIN_AND_SENSITIVE_PORTS) {
          if (p >= start && p <= end) adminPorts.add(p);
        }
      }
      continue;
    }
    if (/^\d{1,5}$/.test(tok)) {
      const p = Number(tok);
      if (ADMIN_AND_SENSITIVE_PORTS.has(p)) {
        adminPorts.add(p);
      }
    }
  }
  return { isAnyPort, adminPorts: Array.from(adminPorts).sort((a, b) => a - b) };
}

export const windowsFirewallProfilePostureModule: ExecutableAssessmentModule = {
  id: WIN_FIREWALL_MODULE_ID,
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
            evidenceId: WIN_FIREWALL_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.firewall;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_FIREWALL_SECTION',
            stage: 'evidence_collection',
            message: 'Windows offline evidence bundle does not contain a modules.firewall section.',
            evidenceId: WIN_FIREWALL_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildWindowsSectionEvidence({
      context,
      bundle,
      evidenceType: WIN_FIREWALL_EVIDENCE_ID,
      sectionName: 'firewall',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [WIN_FIREWALL_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === WIN_FIREWALL_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_FIREWALL_EVIDENCE_ID],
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
    const ev = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_FIREWALL_EVIDENCE_ID);
    if (!ev) return [];

    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const host = (content.host ?? {}) as { hostnameIdentifier?: string; partOfDomain?: boolean };
    const bundleErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as Array<{ code?: string; item?: string; message?: string }>)
      : [];
    const section = normalizeFirewallSection(content.section as Record<string, unknown>);

    const evId = ev.evidenceId;
    const evSource = `${String(ev.sourceMetadata?.filename ?? 'windows-bundle.json')} :: modules.firewall`;
    const findings: AssessmentControlFindingDraft[] = [];

    // WIN-FW-000: Stale bundle check
    if (stale) {
      findings.push({
        moduleId: WIN_FIREWALL_MODULE_ID,
        controlId: 'WIN-FW-000',
        title: `Offline Windows Evidence Bundle Is Stale (${ageHours}h Old)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: collectedAt`,
        technicalExplanation: `The Windows evidence bundle for '${host.hostnameIdentifier ?? 'unknown'}' was collected at ${ev.collectedAt} (${ageHours} hours ago, exceeding the 168-hour freshness threshold).`,
        riskAndImpact:
          'Active firewall profile enforcement and inbound allow rules may have changed since the offline snapshot was exported.',
        remediationGuidance:
          'Re-run collectors/windows/sovaeye-windows-collector.ps1 to capture a fresh read-only firewall snapshot.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    }

    // WIN-FW-001: MpsSvc service state & NetSecurity cmdlet availability
    const svcStatusLower = section.service.status.toLowerCase();
    const svcRunning = section.service.present && svcStatusLower === 'running';

    if (!section.service.present || !svcRunning) {
      findings.push({
        moduleId: WIN_FIREWALL_MODULE_ID,
        controlId: 'WIN-FW-001',
        title: 'Windows Defender Firewall Service (MpsSvc) Not Running',
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: service`,
        technicalExplanation: section.service.present
          ? `Windows Defender Firewall service (MpsSvc) is '${section.service.status}' (StartMode: '${section.service.startMode}'). Host-based packet filtering is inactive unless an audited third-party host firewall manages traffic.`
          : 'Windows Defender Firewall service (MpsSvc) was not found on the host.',
        riskAndImpact:
          'Without an active host firewall service, listening Windows services and administrative ports are exposed to lateral movement from adjacent network hosts.',
        remediationGuidance:
          'Set MpsSvc startup type to Automatic and start the service, or verify and document an approved third-party host firewall.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 9.x'],
      });
    } else if (!section.netSecurityAvailable) {
      findings.push({
        moduleId: WIN_FIREWALL_MODULE_ID,
        controlId: 'WIN-FW-001',
        title: 'NetSecurity Cmdlets Unavailable — Firewall Policy Not Verified',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: netSecurityAvailable`,
        technicalExplanation:
          'MpsSvc is running, but the NetSecurity PowerShell module (Get-NetFirewallProfile / Get-NetFirewallRule) was unavailable during collection. Missing telemetry is NEVER treated as PASS.',
        riskAndImpact: 'Firewall profile enforcement and inbound allow rules could not be assessed.',
        remediationGuidance:
          'Re-run the collector on a Windows host with the standard NetSecurity PowerShell module accessible.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
      return findings;
    } else {
      findings.push({
        moduleId: WIN_FIREWALL_MODULE_ID,
        controlId: 'WIN-FW-001',
        title: 'Windows Defender Firewall Service (MpsSvc) Running',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: service`,
        technicalExplanation: `MpsSvc is Running (StartMode: ${section.service.startMode}) and NetSecurity cmdlets were available for policy inspection.`,
        riskAndImpact: 'No immediate service-availability deficiency detected.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // WIN-FW-002: Effective Domain, Private & Public firewall profiles & default inbound policy
    const activeStoreFailed = bundleErrors.some((e) => e.code === 'FW_ACTIVE_STORE_FAILED');
    if (section.effectiveProfiles.length === 0) {
      findings.push({
        moduleId: WIN_FIREWALL_MODULE_ID,
        controlId: 'WIN-FW-002',
        title: activeStoreFailed
          ? 'ActiveStore Firewall Profile Collection Failed'
          : 'Effective Firewall Profiles Missing from Evidence',
        severity: 'Informational',
        resultStatus: activeStoreFailed ? 'collection_error' : 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: effectiveProfiles`,
        technicalExplanation: activeStoreFailed
          ? 'Get-NetFirewallProfile -PolicyStore ActiveStore failed during collection. Profile enforcement is NOT treated as PASS.'
          : 'No effective firewall profiles were present in modules.firewall.effectiveProfiles.',
        riskAndImpact: 'Cannot verify whether Domain, Private, and Public profiles block unsolicited inbound traffic.',
        remediationGuidance:
          'Verify collector permissions and re-run sovaeye-windows-collector.ps1 to capture ActiveStore firewall profiles.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else {
      const byName = new Map<string, NormalizedFirewallProfile>();
      for (const p of section.effectiveProfiles) {
        byName.set(p.name.toLowerCase(), p);
      }
      const localByName = new Map<string, NormalizedFirewallProfile>();
      for (const p of section.localProfiles) {
        localByName.set(p.name.toLowerCase(), p);
      }

      const missingProfiles: string[] = [];
      const disabledProfiles: string[] = [];
      const allowInboundProfiles: string[] = [];
      const unconfiguredProfiles: string[] = [];
      const gpoDivergenceNotes: string[] = [];

      for (const expected of EXPECTED_PROFILES) {
        const key = expected.toLowerCase();
        const eff = byName.get(key);
        if (!eff) {
          missingProfiles.push(expected);
          continue;
        }
        const enLow = eff.enabled.toLowerCase();
        const inLow = eff.defaultInboundAction.toLowerCase();

        if (enLow === 'false') {
          disabledProfiles.push(expected);
        } else if (enLow !== 'true') {
          unconfiguredProfiles.push(`${expected}(Enabled=${eff.enabled})`);
        }

        if (inLow === 'allow') {
          allowInboundProfiles.push(expected);
        } else if (inLow !== 'block' && inLow !== 'blockalways') {
          unconfiguredProfiles.push(`${expected}(DefaultInboundAction=${eff.defaultInboundAction})`);
        }

        const loc = localByName.get(key);
        if (
          loc &&
          (loc.enabled.toLowerCase() !== enLow ||
            loc.defaultInboundAction.toLowerCase() !== inLow)
        ) {
          gpoDivergenceNotes.push(
            `${expected}: ActiveStore(Enabled=${eff.enabled}, Inbound=${eff.defaultInboundAction}) differs from PersistentStore(Enabled=${loc.enabled}, Inbound=${loc.defaultInboundAction})`
          );
        }
      }

      // Contradictory evidence check: MpsSvc stopped while ActiveStore reports all profiles enabled
      if (!svcRunning && disabledProfiles.length === 0 && missingProfiles.length === 0) {
        findings.push({
          moduleId: WIN_FIREWALL_MODULE_ID,
          controlId: 'WIN-FW-002',
          title: 'Conflicting Firewall Evidence: Profiles Report Enabled While MpsSvc Is Stopped',
          severity: 'High',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: effectiveProfiles`,
          technicalExplanation:
            'ActiveStore profiles report Enabled=True, but MpsSvc is not running. Active packet filtering cannot be assumed while the firewall service is stopped.',
          riskAndImpact: 'Conflicting service and profile telemetry masks whether inbound traffic is actually blocked.',
          remediationGuidance:
            'Inspect MpsSvc runtime state directly on the host and ensure Windows Defender Firewall is active across all profiles.',
          confidence: 'Medium',
          evidenceQuality: 'partial',
        });
      } else if (disabledProfiles.length > 0 || allowInboundProfiles.length > 0) {
        const issues: string[] = [];
        if (disabledProfiles.length > 0) {
          issues.push(`Disabled profile(s): ${disabledProfiles.join(', ')}`);
        }
        if (allowInboundProfiles.length > 0) {
          issues.push(`DefaultInboundAction=Allow on: ${allowInboundProfiles.join(', ')}`);
        }
        if (missingProfiles.length > 0) {
          issues.push(`Missing profile(s): ${missingProfiles.join(', ')}`);
        }
        const gpoNote =
          gpoDivergenceNotes.length > 0
            ? ` Policy store divergence (ActiveStore vs local PersistentStore): ${gpoDivergenceNotes.join('; ')}.`
            : '';

        findings.push({
          moduleId: WIN_FIREWALL_MODULE_ID,
          controlId: 'WIN-FW-002',
          title: 'Windows Firewall Profile Disabled or Default Inbound Traffic Allowed',
          severity:
            disabledProfiles.length > 0 || allowInboundProfiles.includes('Public')
              ? 'Critical'
              : 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: effectiveProfiles`,
          technicalExplanation: `Effective ActiveStore firewall posture is non-compliant: ${issues.join('; ')}.${gpoNote} Note: local host firewall posture alone does not confirm external perimeter reachability.`,
          riskAndImpact:
            'Disabled profiles or DefaultInboundAction=Allow expose local services to unsolicited inbound connections on matching network interfaces.',
          remediationGuidance:
            'Enable Windows Defender Firewall and set DefaultInboundAction=Block across Domain, Private, and Public profiles via Group Policy or Set-NetFirewallProfile.',
          confidence: 'High',
          evidenceQuality: missingProfiles.length > 0 ? 'partial' : 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 9.1–9.3'],
        });
      } else if (missingProfiles.length > 0 || unconfiguredProfiles.length > 0) {
        findings.push({
          moduleId: WIN_FIREWALL_MODULE_ID,
          controlId: 'WIN-FW-002',
          title: 'Incomplete or Indeterminate Firewall Profile State',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: effectiveProfiles`,
          technicalExplanation: `Cannot verify full three-profile enforcement. Missing: [${missingProfiles.join(', ') || 'none'}]; Indeterminate/NotConfigured: [${unconfiguredProfiles.join(', ') || 'none'}].`,
          riskAndImpact: 'Unverified profiles cannot be assumed to block inbound traffic.',
          remediationGuidance:
            'Explicitly configure Enabled=True and DefaultInboundAction=Block for Domain, Private, and Public profiles and re-collect evidence.',
          confidence: 'Medium',
          evidenceQuality: 'partial',
        });
      } else {
        const gpoNote =
          gpoDivergenceNotes.length > 0
            ? ` ActiveStore overrides local PersistentStore (likely Group Policy): ${gpoDivergenceNotes.join('; ')}.`
            : host.partOfDomain
              ? ' ActiveStore and local PersistentStore align on this domain-joined host.'
              : '';
        findings.push({
          moduleId: WIN_FIREWALL_MODULE_ID,
          controlId: 'WIN-FW-002',
          title: 'All Windows Firewall Profiles Enabled with Default Inbound Block',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: effectiveProfiles`,
          technicalExplanation: `Domain, Private, and Public effective (ActiveStore) profiles are all Enabled=True with DefaultInboundAction=Block.${gpoNote}`,
          riskAndImpact: 'Baseline host-level default-deny inbound posture is enforced across all profiles.',
          remediationGuidance: 'No action required.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 9.1–9.3'],
        });
      }

      // WIN-FW-003: Dropped-packet firewall logging across profiles
      const profilesWithoutDropLogging: string[] = [];
      const profilesWithSmallLogSize: string[] = [];
      for (const expected of EXPECTED_PROFILES) {
        const eff = byName.get(expected.toLowerCase());
        if (!eff) continue;
        if (eff.logBlocked.toLowerCase() !== 'true') {
          profilesWithoutDropLogging.push(`${expected}(LogBlocked=${eff.logBlocked})`);
        } else if (eff.logMaxSizeKilobytes !== null && eff.logMaxSizeKilobytes < 4096) {
          profilesWithSmallLogSize.push(`${expected}(${eff.logMaxSizeKilobytes} KB)`);
        }
      }

      if (missingProfiles.length === EXPECTED_PROFILES.length) {
        findings.push({
          moduleId: WIN_FIREWALL_MODULE_ID,
          controlId: 'WIN-FW-003',
          title: 'Firewall Dropped-Packet Logging Not Assessed',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: effectiveProfiles`,
          technicalExplanation:
            'No standard firewall profiles were available to evaluate dropped-packet logging.',
          riskAndImpact: 'Cannot confirm visibility into dropped inbound packets.',
          remediationGuidance: 'Re-collect ActiveStore firewall profile metadata.',
          confidence: 'Low',
          evidenceQuality: 'partial',
        });
      } else if (profilesWithoutDropLogging.length > 0) {
        findings.push({
          moduleId: WIN_FIREWALL_MODULE_ID,
          controlId: 'WIN-FW-003',
          title: 'Dropped-Packet Firewall Logging Disabled on One or More Profiles',
          severity: 'Low',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: effectiveProfiles`,
          technicalExplanation: `Dropped-packet logging (LogBlocked) is not enabled on: ${profilesWithoutDropLogging.join(', ')}.`,
          riskAndImpact:
            'Without dropped-packet logging, blocked reconnaissance scans and unauthorized lateral connection attempts leave no local firewall audit trail.',
          remediationGuidance:
            'Enable dropped-packet logging (LogBlocked=True, LogMaxSizeKilobytes >= 16384) on Domain, Private, and Public profiles.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 9.1.7 / 9.2.7 / 9.3.7'],
        });
      } else {
        findings.push({
          moduleId: WIN_FIREWALL_MODULE_ID,
          controlId: 'WIN-FW-003',
          title: 'Dropped-Packet Firewall Logging Enabled',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: effectiveProfiles`,
          technicalExplanation: `LogBlocked=True is configured across present effective firewall profiles.${profilesWithSmallLogSize.length > 0 ? ` Consider increasing LogMaxSizeKilobytes (>= 16384 KB) on: ${profilesWithSmallLogSize.join(', ')}.` : ''}`,
          riskAndImpact: 'Blocked inbound connection attempts are recorded locally.',
          remediationGuidance:
            profilesWithSmallLogSize.length > 0
              ? 'Increase LogMaxSizeKilobytes to at least 16384 KB per CIS guidance.'
              : 'No action required.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // WIN-FW-004: Broad enabled inbound Allow rules
    const rulesQueryFailed = bundleErrors.some((e) => e.code === 'FW_RULES_QUERY_FAILED');
    if (rulesQueryFailed && section.enabledInboundAllowRules.length === 0) {
      findings.push({
        moduleId: WIN_FIREWALL_MODULE_ID,
        controlId: 'WIN-FW-004',
        title: 'Enabled Inbound Firewall Rules Could Not Be Collected',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: enabledInboundAllowRules`,
        technicalExplanation:
          'Get-NetFirewallRule failed during collection. Broad inbound allow rules could not be evaluated and are NOT treated as PASS.',
        riskAndImpact: 'Permissive inbound allow rules permitting Any remote address could go undetected.',
        remediationGuidance: 'Verify collector permissions and re-collect firewall rules.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else {
      const highRiskRules: string[] = [];
      const mediumBroadRules: string[] = [];

      for (const rule of section.enabledInboundAllowRules) {
        if (!isBroadRemoteAddress(rule.remoteAddress)) continue;
        const portCheck = parseMatchedAdminPorts(rule.localPort);
        const label = `${rule.displayName} [Profile=${rule.profile}, Proto=${rule.protocol}, Port=${rule.localPort}, Remote=${rule.remoteAddress}]`;
        if (portCheck.isAnyPort || portCheck.adminPorts.length > 0) {
          highRiskRules.push(label);
        } else if (
          rule.profile.toLowerCase().includes('public') ||
          rule.profile.toLowerCase() === 'any'
        ) {
          mediumBroadRules.push(label);
        }
      }

      const truncNote = section.inboundRulesTruncated
        ? ' Note: enabledInboundAllowRules was truncated at the collector cap (80 rules); review full host rulebase for additional permissive rules.'
        : '';

      if (highRiskRules.length > 0) {
        findings.push({
          moduleId: WIN_FIREWALL_MODULE_ID,
          controlId: 'WIN-FW-004',
          title:
            'Overly Broad Inbound Allow Rules Permitting Any Remote Address to Any or Administrative Ports',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: enabledInboundAllowRules`,
          technicalExplanation: `Found ${highRiskRules.length} enabled inbound Allow rule(s) allowing unrestricted remote addresses (Any/0.0.0.0/0) to Any port or sensitive administrative ports (RDP/SMB/WinRM/RPC/DB): ${highRiskRules.slice(0, 6).join('; ')}${highRiskRules.length > 6 ? ` (+${highRiskRules.length - 6} more)` : ''}.${truncNote} Note: Host firewall rules alone do not confirm external network exposure; perimeter firewalls and cloud NSGs are outside local host scope.`,
          riskAndImpact:
            'Unscoped Any-source allow rules on administrative ports widen lateral movement and credential brute-force attack surface within reachable networks.',
          remediationGuidance:
            'Restrict RemoteAddress on administrative and broad inbound rules to authorized management subnets or jump-host IPs, and disable unused inbound allow rules.',
          confidence: 'High',
          evidenceQuality: section.inboundRulesTruncated ? 'partial' : 'verified',
        });
      } else if (mediumBroadRules.length > 0) {
        findings.push({
          moduleId: WIN_FIREWALL_MODULE_ID,
          controlId: 'WIN-FW-004',
          title: 'Inbound Allow Rules Accepting Any Remote Address on Public/Any Profile',
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: enabledInboundAllowRules`,
          technicalExplanation: `Found ${mediumBroadRules.length} enabled inbound Allow rule(s) on Public/Any profiles accepting Any remote address (non-admin ports): ${mediumBroadRules.slice(0, 5).join('; ')}.${truncNote} Note: Host firewall rules alone do not confirm external network exposure.`,
          riskAndImpact:
            'Permitting Any remote address on Public or Any profiles may expose local application listeners on untrusted network segments.',
          remediationGuidance:
            'Review each rule and scope Profile and RemoteAddress to the minimum required network segments.',
          confidence: 'Medium',
          evidenceQuality: section.inboundRulesTruncated ? 'partial' : 'verified',
        });
      } else {
        findings.push({
          moduleId: WIN_FIREWALL_MODULE_ID,
          controlId: 'WIN-FW-004',
          title: 'No Broad Any-Source Administrative Inbound Allow Rules Detected',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: enabledInboundAllowRules`,
          technicalExplanation: `Inspected ${section.enabledInboundAllowRules.length} enabled inbound Allow rule(s); none permit Any remote address to Any port or sensitive administrative ports.${truncNote} Note: Host firewall inspection does not replace perimeter firewall or cloud NSG review.`,
          riskAndImpact: 'No overly permissive Any-source administrative allow rules were identified in collected evidence.',
          remediationGuidance: 'No action required.',
          confidence: 'High',
          evidenceQuality: section.inboundRulesTruncated ? 'partial' : 'verified',
        });
      }
    }

    return findings;
  },
};
