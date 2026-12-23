import type {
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
import { isBroadRemoteAddress } from './winrmRemotingHardeningModule.ts';

export const WIN_RDP_MODULE_ID = 'win_rdp_network_level_auth';
export const WIN_RDP_EVIDENCE_ID = 'win_rdp_policy';

export interface NormalizedRdpFirewallRule {
  readonly name: string;
  readonly displayName: string;
  readonly enabled: boolean;
  readonly direction: string;
  readonly action: string;
  readonly profile: string;
  readonly protocol: string;
  readonly localPort: string;
  readonly remoteAddress: string;
  readonly ipVersion: string;
  readonly policyStoreSource: string;
}

export interface NormalizedRdpEvidence {
  readonly status: string;
  readonly rdpFeatureSupported: boolean | null;
  readonly editionRdpSupportNote: string | null;
  readonly service: {
    readonly present: boolean;
    readonly status: string;
    readonly startMode: string;
    readonly umRdpServiceStatus: string | null;
  };
  readonly terminalServerRegistry: {
    readonly fDenyTSConnections: number | null;
    readonly fSingleSessionPerUser: number | null;
  };
  readonly rdpTcpRegistry: {
    readonly userAuthentication: number | null;
    readonly securityLayer: number | null;
    readonly minEncryptionLevel: number | null;
    readonly portNumber: number | null;
    readonly fDisableClip: number | null;
    readonly fDisableCdm: number | null;
  };
  readonly groupPolicyRegistry: {
    readonly fDenyTSConnections: number | null;
    readonly userAuthentication: number | null;
    readonly securityLayer: number | null;
    readonly minEncryptionLevel: number | null;
    readonly fDisableClip: number | null;
    readonly fDisableCdm: number | null;
    readonly maxIdleTimeMs: number | null;
    readonly maxDisconnectionTimeMs: number | null;
  };
  readonly firewallRulesCollected: boolean;
  readonly firewallRules: readonly NormalizedRdpFirewallRule[];
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableStr(v: unknown, maxLen = 160): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asStr(v: unknown, fallback = 'Unknown', maxLen = 128): string {
  return asNullableStr(v, maxLen) ?? fallback;
}

export function normalizeRdpEvidence(rawSection: Record<string, unknown>): NormalizedRdpEvidence {
  const svc = asRecord(rawSection.service);
  const ts = asRecord(rawSection.terminalServerRegistry);
  const tcp = asRecord(rawSection.rdpTcpRegistry);
  const gp = asRecord(rawSection.groupPolicyRegistry);
  const rawFw = Array.isArray(rawSection.firewallRules) ? rawSection.firewallRules : [];

  const firewallRules: NormalizedRdpFirewallRule[] = rawFw
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 40)
    .map((item) => {
      const r = item as Record<string, unknown>;
      return {
        name: asStr(r.name, 'UnnamedRule', 128),
        displayName: asStr(r.displayName ?? r.name, 'UnnamedRule', 160),
        enabled: r.enabled === undefined ? true : Boolean(r.enabled),
        direction: asStr(r.direction, 'Inbound', 24),
        action: asStr(r.action, 'Allow', 24),
        profile: asStr(r.profile, 'Any', 64),
        protocol: asStr(r.protocol, 'TCP', 16),
        localPort: asStr(r.localPort, '3389', 64),
        remoteAddress: asStr(r.remoteAddress, 'Any', 160),
        ipVersion: asStr(r.ipVersion, 'IPv4/IPv6', 24),
        policyStoreSource: asStr(r.policyStoreSource, 'Local', 48),
      };
    });

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    rdpFeatureSupported: asNullableBool(rawSection.rdpFeatureSupported),
    editionRdpSupportNote: asNullableStr(rawSection.editionRdpSupportNote, 240),
    service: {
      present: Boolean(svc.present),
      status: asStr(svc.status, 'Unknown', 32),
      startMode: asStr(svc.startMode, 'Unknown', 32),
      umRdpServiceStatus: asNullableStr(svc.umRdpServiceStatus, 32),
    },
    terminalServerRegistry: {
      fDenyTSConnections: asNullableInt(ts.fDenyTSConnections),
      fSingleSessionPerUser: asNullableInt(ts.fSingleSessionPerUser),
    },
    rdpTcpRegistry: {
      userAuthentication: asNullableInt(tcp.userAuthentication),
      securityLayer: asNullableInt(tcp.securityLayer),
      minEncryptionLevel: asNullableInt(tcp.minEncryptionLevel),
      portNumber: asNullableInt(tcp.portNumber),
      fDisableClip: asNullableInt(tcp.fDisableClip),
      fDisableCdm: asNullableInt(tcp.fDisableCdm),
    },
    groupPolicyRegistry: {
      fDenyTSConnections: asNullableInt(gp.fDenyTSConnections),
      userAuthentication: asNullableInt(gp.userAuthentication),
      securityLayer: asNullableInt(gp.securityLayer),
      minEncryptionLevel: asNullableInt(gp.minEncryptionLevel),
      fDisableClip: asNullableInt(gp.fDisableClip),
      fDisableCdm: asNullableInt(gp.fDisableCdm),
      maxIdleTimeMs: asNullableInt(gp.maxIdleTimeMs),
      maxDisconnectionTimeMs: asNullableInt(gp.maxDisconnectionTimeMs),
    },
    firewallRulesCollected: Boolean(rawSection.firewallRulesCollected),
    firewallRules,
  };
}

function isRdpHostUnsupportedEdition(editionId: string, caption: string): boolean {
  const combined = `${editionId} ${caption}`.toLowerCase();
  return (
    /\bcore\b/.test(editionId.toLowerCase()) ||
    combined.includes('windows 10 home') ||
    combined.includes('windows 11 home') ||
    combined.includes('corecountryspecific') ||
    combined.includes('coresinglelanguage') ||
    combined.includes('nano server')
  );
}

export const windowsRdpNetworkLevelAuthModule: ExecutableAssessmentModule = {
  id: WIN_RDP_MODULE_ID,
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
            evidenceId: WIN_RDP_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.rdp;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_RDP_SECTION',
            stage: 'evidence_collection',
            message:
              'Windows offline evidence bundle does not contain a modules.rdp section (requires collector v1.2.0+).',
            evidenceId: WIN_RDP_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildWindowsSectionEvidence({
      context,
      bundle,
      evidenceType: WIN_RDP_EVIDENCE_ID,
      sectionName: 'rdp',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [WIN_RDP_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === WIN_RDP_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_RDP_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeRdpEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedRdp: normalized,
          },
        },
      ],
      missingRequiredEvidenceIds: [],
      errors: collected.errors,
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const ev = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_RDP_EVIDENCE_ID);
    if (!ev) return [];

    const content = asRecord(ev.content);
    const host = asRecord(content.host);
    const versionSupport = asRecord(content.versionSupport);
    const rdp = content.normalizedRdp as NormalizedRdpEvidence;

    const filename = String(ev.sourceMetadata?.filename || 'windows-bundle.json');
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours || 0);
    const collectedAtIso = String(ev.collectedAt);
    const editionId = String(host.editionId || '');
    const caption = String(host.caption || '');
    const lifecycle = String(versionSupport.lifecycle || 'supported');
    const osSupported = versionSupport.supported !== false;
    const sectionErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as Array<{ code?: string; message?: string; item?: string }>)
      : [];

    const findings: AssessmentControlFindingDraft[] = [];
    const pushFinding = (draft: {
      controlId: string;
      title: string;
      severity: AssessmentControlFindingDraft['severity'];
      confidence: 'high' | 'medium' | 'low';
      resultStatus: AssessmentControlFindingDraft['resultStatus'];
      evidenceQuality: 'verified' | 'partial' | 'missing' | 'stale';
      description: string;
      technicalExplanation: string;
      remediation: string;
      evidenceReferences?: readonly string[];
      evidenceSource: string;
      category?: string;
    }) => {
      const confMap = { high: 'High', medium: 'Medium', low: 'Low' } as const;
      findings.push({
        moduleId: WIN_RDP_MODULE_ID,
        controlId: draft.controlId,
        title: draft.title,
        severity: draft.severity,
        resultStatus: draft.resultStatus,
        evidenceReferences: [ev.evidenceId],
        evidenceSource: draft.evidenceSource,
        evidenceTimestamp: collectedAtIso,
        technicalExplanation: `${draft.description} ${draft.technicalExplanation}`,
        riskAndImpact: draft.technicalExplanation,
        remediationGuidance: draft.remediation,
        confidence: confMap[draft.confidence],
        evidenceQuality: draft.evidenceQuality === 'stale' ? 'partial' : draft.evidenceQuality,
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark — Remote Desktop Services (NLA/TLS)'],
      });
    };

    const hasAnyCoreEvidence =
      rdp.service.present ||
      rdp.service.status !== 'Unknown' ||
      rdp.terminalServerRegistry.fDenyTSConnections !== null ||
      rdp.groupPolicyRegistry.fDenyTSConnections !== null ||
      rdp.rdpTcpRegistry.userAuthentication !== null ||
      rdp.groupPolicyRegistry.userAuthentication !== null ||
      rdp.rdpFeatureSupported !== null;

    // WIN-RDP-000: Missing/invalid evidence or bundle staleness
    if (!hasAnyCoreEvidence || rdp.status === 'unavailable') {
      pushFinding({
        controlId: 'WIN-RDP-000',
        title: 'Remote Desktop Configuration Evidence Unavailable or Uncollected',
        severity: 'Medium',
        confidence: 'high',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        evidenceQuality: 'missing',
        description:
          'Terminal Services registry, Group Policy, service state, and firewall evidence were unavailable in modules.rdp.',
        technicalExplanation:
          sectionErrors.length > 0
            ? `Collector recorded ${sectionErrors.length} RDP collection error(s): ${sectionErrors
                .slice(0, 3)
                .map((e) => `${e.code || 'ERROR'}: ${e.message || e.item || 'query failed'}`)
                .join('; ')}. Missing evidence never evaluates as PASS.`
            : 'modules.rdp contained no verified Terminal Services settings. Collect evidence with collectors/windows/sovaeye-windows-collector.ps1 v1.2.0+.',
        remediation:
          'Re-run the read-only Windows collector on the target host and re-upload the offline evidence bundle.',
        evidenceSource: `${filename} :: modules.rdp`,
      });
      return findings;
    }

    if (rdp.status === 'error' || sectionErrors.length > 0) {
      pushFinding({
        controlId: 'WIN-RDP-000',
        title: 'Remote Desktop Evidence Collection Encountered Errors',
        severity: 'Medium',
        confidence: 'high',
        resultStatus: 'collection_error',
        evidenceQuality: 'partial',
        description: `Collector reported status='${rdp.status}' with ${sectionErrors.length} RDP collection error(s).`,
        technicalExplanation:
          sectionErrors.length > 0
            ? `Errors: ${sectionErrors
                .slice(0, 3)
                .map((e) => `${e.code || 'ERROR'}: ${e.message || e.item || 'query failed'}`)
                .join('; ')}. Missing controls are reported as insufficient_evidence and never PASS.`
            : 'Partial RDP evidence prevents verifying all controls.',
        remediation: 'Re-run collectors/windows/sovaeye-windows-collector.ps1 with Administrator privileges.',
        evidenceSource: `${filename} :: modules.rdp`,
      });
    } else if (stale) {
      pushFinding({
        controlId: 'WIN-RDP-000',
        title: 'Windows Evidence Bundle Exceeds Recommended Freshness Window',
        severity: 'Low',
        confidence: 'high',
        resultStatus: 'warning',
        evidenceQuality: 'stale',
        description: `Offline bundle is ${ageHours} hours old (collectedAt: ${collectedAtIso}), exceeding the 168-hour freshness window.`,
        technicalExplanation:
          'RDP policy, NLA enforcement, and local firewall rules may have changed since the bundle was collected.',
        remediation: 'Collect a fresh read-only Windows offline evidence bundle and re-run.',
        evidenceSource: `${filename} :: collectedAt`,
      });
    }

    const rdpUnsupportedEdition =
      rdp.rdpFeatureSupported === false || isRdpHostUnsupportedEdition(editionId, caption);

    // Effective policy-precedence values (Group Policy overrides local Terminal Server/RDP-Tcp keys)
    const effDeny =
      rdp.groupPolicyRegistry.fDenyTSConnections ?? rdp.terminalServerRegistry.fDenyTSConnections;
    const effNla =
      rdp.groupPolicyRegistry.userAuthentication ?? rdp.rdpTcpRegistry.userAuthentication;
    const effSecurityLayer =
      rdp.groupPolicyRegistry.securityLayer ?? rdp.rdpTcpRegistry.securityLayer;
    const effMinEnc =
      rdp.groupPolicyRegistry.minEncryptionLevel ?? rdp.rdpTcpRegistry.minEncryptionLevel;
    const rdpPort = rdp.rdpTcpRegistry.portNumber ?? 3389;

    const rdpExplicitlyDisabled = effDeny === 1 || rdpUnsupportedEdition;
    const rdpExplicitlyEnabled = effDeny === 0 && !rdpUnsupportedEdition;

    // WIN-RDP-001: Remote Desktop enabled/disabled state
    if (rdpUnsupportedEdition) {
      pushFinding({
        controlId: 'WIN-RDP-001',
        title: 'Remote Desktop Host Role Unsupported on Detected Windows Edition',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'not_applicable',
        evidenceQuality: 'verified',
        description: `Detected edition (${caption || editionId || 'Unknown'}) does not support Remote Desktop Host connections.${
          rdp.editionRdpSupportNote ? ` ${rdp.editionRdpSupportNote}` : ''
        }`,
        technicalExplanation:
          'Windows Home and Nano Server editions do not provide incoming Remote Desktop Host functionality.',
        remediation: 'No RDP host hardening action required on editions without RDP Host support.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpFeatureSupported`,
        category: 'Remote Access Security',
      });
    } else if (effDeny === null) {
      pushFinding({
        controlId: 'WIN-RDP-001',
        title: 'Remote Desktop Enabled/Disabled State (fDenyTSConnections) Uncollected',
        severity: 'Medium',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description:
          'fDenyTSConnections was not present in either Group Policy or Terminal Server registry evidence.',
        technicalExplanation:
          'Cannot determine whether Remote Desktop connections are enabled or disabled. Missing evidence is never treated as PASS.',
        remediation:
          'Verify read access to HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\fDenyTSConnections and re-collect.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.terminalServerRegistry.fDenyTSConnections`,
        category: 'Remote Access Security',
      });
    } else if (effDeny === 1) {
      pushFinding({
        controlId: 'WIN-RDP-001',
        title: 'Remote Desktop Connections Disabled (fDenyTSConnections=1)',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `Remote Desktop connections are explicitly denied (effective fDenyTSConnections=1, source=${
          rdp.groupPolicyRegistry.fDenyTSConnections !== null ? 'GroupPolicy' : 'LocalRegistry'
        }).`,
        technicalExplanation:
          'Disabling incoming Remote Desktop connections eliminates host-level RDP remote access attack surface.',
        remediation: 'No action required unless Remote Desktop access is intentionally required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.terminalServerRegistry.fDenyTSConnections`,
        category: 'Remote Access Security',
      });
    } else {
      pushFinding({
        controlId: 'WIN-RDP-001',
        title: `Remote Desktop Connections Enabled (fDenyTSConnections=0, Port ${rdpPort})`,
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `Remote Desktop is enabled locally (effective fDenyTSConnections=0, configured port=${rdpPort}).`,
        technicalExplanation:
          'Local configuration permits Remote Desktop connections, so NLA, TLS SecurityLayer, High/FIPS encryption, and scoped firewall controls must be strictly enforced. Note: local RDP enablement alone does not prove external network reachability.',
        remediation:
          'Confirm RDP is authorized on this host; otherwise set fDenyTSConnections=1 via Group Policy.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.terminalServerRegistry.fDenyTSConnections`,
        category: 'Remote Access Security',
      });
    }

    // WIN-RDP-002: Network Level Authentication (NLA) requirement
    if (rdpExplicitlyDisabled) {
      pushFinding({
        controlId: 'WIN-RDP-002',
        title: 'RDP Network Level Authentication (NLA) Not Applicable While RDP Is Disabled',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'not_applicable',
        evidenceQuality: 'verified',
        description: `Remote Desktop is disabled or unsupported on this host; NLA enforcement is classified as not applicable (observed UserAuthentication=${effNla === null ? 'Unset' : String(effNla)}).`,
        technicalExplanation:
          'When Remote Desktop is confirmed disabled (fDenyTSConnections=1) or unsupported by the OS edition, NLA is not an active exposure and is reported as not_applicable rather than a security failure. If RDP is ever enabled in the future, UserAuthentication=1 should be enforced via Group Policy.',
        remediation:
          effNla === 0
            ? 'For defense-in-depth, pre-configure Group Policy UserAuthentication=1 so NLA is enforced if RDP is later enabled.'
            : 'No action required while RDP remains disabled.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.userAuthentication`,
        category: 'Authentication Hardening',
      });
    } else if (effNla === null) {
      pushFinding({
        controlId: 'WIN-RDP-002',
        title: 'RDP Network Level Authentication (UserAuthentication) Evidence Missing',
        severity: 'High',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description:
          'UserAuthentication (NLA) configuration was missing while Remote Desktop is enabled (or its enablement is unknown).',
        technicalExplanation:
          'Missing NLA evidence can never be evaluated as PASS because disabling NLA exposes pre-authentication RDP attack surface.',
        remediation:
          'Verify RDP-Tcp\\UserAuthentication and Terminal Services Group Policy UserAuthentication=1 and re-collect evidence.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.userAuthentication`,
        category: 'Authentication Hardening',
      });
    } else if (effNla === 0) {
      pushFinding({
        controlId: 'WIN-RDP-002',
        title: 'RDP Network Level Authentication (NLA) Is Explicitly Disabled',
        severity: 'High',
        confidence: 'high',
        resultStatus: 'fail',
        evidenceQuality: 'verified',
        description: `Remote Desktop is enabled with effective UserAuthentication=0 (source=${
          rdp.groupPolicyRegistry.userAuthentication !== null ? 'GroupPolicy' : 'RDP-Tcp Registry'
        }).`,
        technicalExplanation:
          'Without NLA, unauthenticated clients can establish full RDP protocol sessions and reach the Windows logon UI prior to authentication, increasing exposure to pre-auth vulnerabilities and credential brute-forcing.',
        remediation:
          'Enable Network Level Authentication via Group Policy ("Require user authentication for remote connections by using Network Level Authentication", UserAuthentication=1).',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.userAuthentication`,
        category: 'Authentication Hardening',
      });
    } else {
      pushFinding({
        controlId: 'WIN-RDP-002',
        title: 'RDP Network Level Authentication (NLA) Configured as Required',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `Effective UserAuthentication=1 is configured (source=${
          rdp.groupPolicyRegistry.userAuthentication !== null ? 'GroupPolicy' : 'RDP-Tcp Registry'
        }).`,
        technicalExplanation:
          'Host policy requires Network Level Authentication before establishing full RDP sessions. Limitation: offline registry/policy evidence confirms configured NLA policy only; it does not execute a live RDP handshake or prove runtime CredSSP/NLA negotiation.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.userAuthentication`,
        category: 'Authentication Hardening',
      });
    }

    // WIN-RDP-003: RDP SecurityLayer configuration (0=RDP, 1=Negotiate, 2=SSL/TLS)
    if (rdpExplicitlyDisabled) {
      pushFinding({
        controlId: 'WIN-RDP-003',
        title: 'RDP Security Layer Check Not Applicable While RDP Is Disabled',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'not_applicable',
        evidenceQuality: 'verified',
        description: `Remote Desktop is disabled/unsupported (observed SecurityLayer=${effSecurityLayer === null ? 'Unset' : String(effSecurityLayer)}).`,
        technicalExplanation: 'RDP SecurityLayer enforcement applies when Remote Desktop is enabled.',
        remediation: 'No action required while RDP remains disabled.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.securityLayer`,
        category: 'Transport Encryption',
      });
    } else if (effSecurityLayer === null) {
      pushFinding({
        controlId: 'WIN-RDP-003',
        title: 'RDP SecurityLayer Configuration Missing',
        severity: 'Medium',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: 'RDP SecurityLayer registry/policy value was not collected.',
        technicalExplanation:
          'Cannot verify whether TLS (SecurityLayer=2) is mandated for RDP connections.',
        remediation:
          'Configure SecurityLayer=2 (SSL/TLS) via Terminal Services Group Policy and re-collect evidence.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.securityLayer`,
        category: 'Transport Encryption',
      });
    } else if (effSecurityLayer === 0) {
      pushFinding({
        controlId: 'WIN-RDP-003',
        title: 'RDP Configured with Legacy RDP Security Layer (SecurityLayer=0)',
        severity: 'High',
        confidence: 'high',
        resultStatus: 'fail',
        evidenceQuality: 'verified',
        description:
          'Effective SecurityLayer=0 forces legacy native RDP encryption instead of TLS server authentication.',
        technicalExplanation:
          'Native RDP Security Layer lacks TLS certificate-based server authentication and is vulnerable to man-in-the-middle attacks.',
        remediation:
          'Set "Require use of specific security layer for remote (RDP) connections" to SSL/TLS (SecurityLayer=2).',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.securityLayer`,
        category: 'Transport Encryption',
      });
    } else if (effSecurityLayer === 1) {
      pushFinding({
        controlId: 'WIN-RDP-003',
        title: 'RDP SecurityLayer Set to Negotiate (1) Rather Than Mandatory TLS (2)',
        severity: 'Medium',
        confidence: 'high',
        resultStatus: 'warning',
        evidenceQuality: 'verified',
        description:
          'Effective SecurityLayer=1 (Negotiate) permits fallback to legacy RDP Security Layer if TLS is not negotiated.',
        technicalExplanation:
          'Enterprise baselines (CIS/Microsoft) recommend explicitly mandating TLS (SecurityLayer=2) to prevent downgrade to legacy RDP encryption.',
        remediation: 'Set Terminal Services SecurityLayer=2 (SSL/TLS) via Group Policy.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.securityLayer`,
        category: 'Transport Encryption',
      });
    } else if (effSecurityLayer === 2) {
      pushFinding({
        controlId: 'WIN-RDP-003',
        title: 'RDP Mandates TLS Security Layer (SecurityLayer=2)',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: 'Effective SecurityLayer=2 enforces SSL/TLS transport for Remote Desktop.',
        technicalExplanation:
          'TLS security layer is required by host configuration. Note: offline policy inspection does not perform a live TLS handshake test.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.securityLayer`,
        category: 'Transport Encryption',
      });
    } else {
      pushFinding({
        controlId: 'WIN-RDP-003',
        title: `Unrecognized RDP SecurityLayer Value (${effSecurityLayer})`,
        severity: 'Medium',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: `Collected SecurityLayer value (${effSecurityLayer}) is outside expected Windows values (0, 1, 2).`,
        technicalExplanation: 'Unexpected registry values cannot be assumed secure.',
        remediation: 'Set SecurityLayer=2 (SSL/TLS) explicitly via Group Policy.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.securityLayer`,
        category: 'Transport Encryption',
      });
    }

    // WIN-RDP-004: Minimum encryption level (1=Low, 2=Client Compatible, 3=High, 4=FIPS)
    if (rdpExplicitlyDisabled) {
      pushFinding({
        controlId: 'WIN-RDP-004',
        title: 'RDP Minimum Encryption Level Not Applicable While RDP Is Disabled',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'not_applicable',
        evidenceQuality: 'verified',
        description: `Remote Desktop is disabled/unsupported (observed MinEncryptionLevel=${effMinEnc === null ? 'Unset' : String(effMinEnc)}).`,
        technicalExplanation: 'MinEncryptionLevel applies when Remote Desktop is enabled.',
        remediation: 'No action required while RDP remains disabled.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.minEncryptionLevel`,
        category: 'Transport Encryption',
      });
    } else if (effMinEnc === null) {
      pushFinding({
        controlId: 'WIN-RDP-004',
        title: 'RDP Minimum Encryption Level (MinEncryptionLevel) Missing',
        severity: 'Medium',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: 'MinEncryptionLevel registry/policy value was not collected.',
        technicalExplanation: 'Missing encryption level evidence cannot be marked as PASS.',
        remediation:
          'Configure "Set client connection encryption level" to High (3) or FIPS Compliant (4) via Group Policy.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.minEncryptionLevel`,
        category: 'Transport Encryption',
      });
    } else if (effMinEnc <= 1) {
      pushFinding({
        controlId: 'WIN-RDP-004',
        title: `RDP Minimum Encryption Level Too Weak (MinEncryptionLevel=${effMinEnc} / Low)`,
        severity: 'High',
        confidence: 'high',
        resultStatus: 'fail',
        evidenceQuality: 'verified',
        description: `Effective MinEncryptionLevel=${effMinEnc} permits weak 56-bit client-to-server-only encryption.`,
        technicalExplanation:
          'Low RDP encryption level fails modern confidentiality baselines for administrative sessions.',
        remediation: 'Set MinEncryptionLevel=3 (High) or 4 (FIPS Compliant) via Group Policy.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.minEncryptionLevel`,
        category: 'Transport Encryption',
      });
    } else if (effMinEnc === 2) {
      pushFinding({
        controlId: 'WIN-RDP-004',
        title: 'RDP Minimum Encryption Level Set to Client Compatible (2) Instead of High (3)',
        severity: 'Medium',
        confidence: 'high',
        resultStatus: 'warning',
        evidenceQuality: 'verified',
        description:
          'Effective MinEncryptionLevel=2 (Client Compatible) negotiates down to weaker client cipher capabilities instead of enforcing High (128-bit) or FIPS encryption.',
        technicalExplanation:
          'CIS and Microsoft Security Baselines recommend MinEncryptionLevel=3 (High) or 4 (FIPS Compliant).',
        remediation: 'Set MinEncryptionLevel=3 (High) or 4 (FIPS Compliant) via Group Policy.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.minEncryptionLevel`,
        category: 'Transport Encryption',
      });
    } else {
      pushFinding({
        controlId: 'WIN-RDP-004',
        title: `RDP Enforces ${effMinEnc === 4 ? 'FIPS Compliant (4)' : 'High (3)'} Minimum Encryption Level`,
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `Effective MinEncryptionLevel=${effMinEnc} meets enterprise encryption baselines.`,
        technicalExplanation:
          'Host configuration requires High (128-bit) or FIPS-compliant encryption for RDP sessions.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.rdpTcpRegistry.minEncryptionLevel`,
        category: 'Transport Encryption',
      });
    }

    // WIN-RDP-005: Local RDP firewall rule posture (IPv4 & IPv6 profile applicability)
    const rdpInboundAllow = rdp.firewallRules.filter(
      (r) =>
        r.enabled &&
        r.direction.toLowerCase() === 'inbound' &&
        r.action.toLowerCase() === 'allow'
    );
    if (!rdp.firewallRulesCollected) {
      pushFinding({
        controlId: 'WIN-RDP-005',
        title: 'RDP Local Firewall Rule Metadata Uncollected',
        severity: 'Low',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: `Local Windows Firewall rules for RDP port ${rdpPort} were not collected.`,
        technicalExplanation:
          'Unable to evaluate IPv4/IPv6 profile applicability or source address scoping for host-local RDP firewall rules.',
        remediation: 'Ensure NetSecurity firewall inspection succeeds when collecting the offline bundle.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.firewallRules`,
        category: 'Host Network Security',
      });
    } else {
      const publicBroad = rdpInboundAllow.filter(
        (r) => r.profile.toLowerCase().includes('public') && isBroadRemoteAddress(r.remoteAddress)
      );
      const anyBroad = rdpInboundAllow.filter((r) => isBroadRemoteAddress(r.remoteAddress));

      if (rdpExplicitlyDisabled && rdpInboundAllow.length > 0) {
        pushFinding({
          controlId: 'WIN-RDP-005',
          title: 'Stale Local Firewall Inbound Allow Rules Remain Enabled While RDP Is Disabled',
          severity: 'Low',
          confidence: 'high',
          resultStatus: 'warning',
          evidenceQuality: 'verified',
          description: `Found ${rdpInboundAllow.length} enabled local firewall inbound Allow rule(s) for RDP port ${rdpPort} even though RDP is disabled.`,
          technicalExplanation:
            'Leaving inbound RDP firewall rules enabled while RDP is disabled increases risk if RDP is later turned on accidentally. Note: local firewall rules alone do not prove external reachability.',
          remediation: 'Disable unused Remote Desktop inbound firewall rules.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.rdp.firewallRules`,
          category: 'Host Network Security',
        });
      } else if (publicBroad.length > 0) {
        pushFinding({
          controlId: 'WIN-RDP-005',
          title: 'Local Firewall Allows Unrestricted RDP Inbound Traffic on Public Profile',
          severity: 'High',
          confidence: 'high',
          resultStatus: 'fail',
          evidenceQuality: 'verified',
          description: `Found ${publicBroad.length} enabled local firewall rule(s) permitting Any remote address to RDP port ${rdpPort} on the Public profile (${publicBroad
            .slice(0, 4)
            .map((r) => `${r.displayName} [${r.protocol}/${r.ipVersion}]`)
            .join('; ')}).`,
          technicalExplanation:
            'Allowing unrestricted RDP on the Public profile across IPv4/IPv6 exposes Remote Desktop on untrusted networks. Note: host-local firewall rules do not prove external internet reachability or substitute for perimeter firewall/NSG verification.',
          remediation:
            'Disable RDP inbound rules on the Public profile and restrict Domain/Private rules to explicit bastion/management subnets.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.rdp.firewallRules`,
          category: 'Host Network Security',
        });
      } else if (anyBroad.length > 0) {
        pushFinding({
          controlId: 'WIN-RDP-005',
          title: 'Local Firewall Permits Broad (Any) Remote Addresses for RDP',
          severity: 'Medium',
          confidence: 'high',
          resultStatus: 'warning',
          evidenceQuality: 'verified',
          description: `Found ${anyBroad.length} enabled local RDP inbound Allow rule(s) with RemoteAddress=Any across profiles (${anyBroad
            .slice(0, 4)
            .map((r) => `${r.displayName} [profile=${r.profile}, ${r.protocol}/${r.ipVersion}]`)
            .join('; ')}).`,
          technicalExplanation:
            'Broad Any-source local RDP allow rules facilitate internal lateral movement. Note: local host firewall configuration does not independently confirm external network reachability or perimeter filtering.',
          remediation:
            'Restrict Remote Desktop inbound firewall rules to explicit management/bastion IP ranges across both IPv4 and IPv6.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.rdp.firewallRules`,
          category: 'Host Network Security',
        });
      } else {
        pushFinding({
          controlId: 'WIN-RDP-005',
          title:
            rdpInboundAllow.length === 0
              ? 'No Enabled Local Firewall Inbound Allow Rules for RDP'
              : 'Local RDP Firewall Rules Scoped to Explicit Remote Addresses',
          severity: 'Informational',
          confidence: 'high',
          resultStatus: 'pass',
          evidenceQuality: 'verified',
          description:
            rdpInboundAllow.length === 0
              ? `No enabled local inbound Allow firewall rules targeting RDP port ${rdpPort} were found.`
              : `All ${rdpInboundAllow.length} enabled local RDP inbound Allow rule(s) restrict remote addresses (${rdpInboundAllow
                  .slice(0, 4)
                  .map((r) => `${r.profile}:${r.localPort}<-${r.remoteAddress} (${r.ipVersion})`)
                  .join(', ')}).`,
          technicalExplanation:
            'Local Windows Firewall rules do not permit unrestricted Any-source RDP access. Reminder: host firewall state does not replace perimeter firewall or cloud NSG auditing.',
          remediation: 'No action required.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.rdp.firewallRules`,
          category: 'Host Network Security',
        });
      }
    }

    // WIN-RDP-006: Group Policy vs local registry configuration conflicts
    const conflicts: string[] = [];
    const checkIntConflict = (label: string, gpVal: number | null, localVal: number | null) => {
      if (gpVal !== null && localVal !== null && gpVal !== localVal) {
        conflicts.push(`${label} (GroupPolicy=${gpVal} vs LocalRegistry=${localVal})`);
      }
    };
    checkIntConflict(
      'fDenyTSConnections',
      rdp.groupPolicyRegistry.fDenyTSConnections,
      rdp.terminalServerRegistry.fDenyTSConnections
    );
    checkIntConflict(
      'UserAuthentication',
      rdp.groupPolicyRegistry.userAuthentication,
      rdp.rdpTcpRegistry.userAuthentication
    );
    checkIntConflict(
      'SecurityLayer',
      rdp.groupPolicyRegistry.securityLayer,
      rdp.rdpTcpRegistry.securityLayer
    );
    checkIntConflict(
      'MinEncryptionLevel',
      rdp.groupPolicyRegistry.minEncryptionLevel,
      rdp.rdpTcpRegistry.minEncryptionLevel
    );

    if (conflicts.length > 0) {
      pushFinding({
        controlId: 'WIN-RDP-006',
        title: 'Conflicts Detected Between RDP Group Policy and Local Registry Settings',
        severity: 'Medium',
        confidence: 'high',
        resultStatus: 'warning',
        evidenceQuality: 'verified',
        description: `Detected ${conflicts.length} policy-vs-local registry conflict(s): ${conflicts.join('; ')}.`,
        technicalExplanation:
          'Terminal Services Group Policy keys override local RDP-Tcp / Terminal Server registry values. Conflicting values indicate local configuration drift or out-of-band changes that could resurface if GPO is unlinked.',
        remediation:
          'Align local Terminal Server / RDP-Tcp registry defaults with corporate Group Policy baselines.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.groupPolicyRegistry`,
        category: 'Configuration Integrity',
      });
    } else {
      pushFinding({
        controlId: 'WIN-RDP-006',
        title: 'No RDP Group Policy vs. Local Registry Conflicts Detected',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description:
          'Collected Terminal Services Group Policy settings and local RDP-Tcp/Terminal Server registry values are consistent.',
        technicalExplanation: 'Zero contradictions were found between policy and local RDP keys.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.groupPolicyRegistry`,
        category: 'Configuration Integrity',
      });
    }

    // WIN-RDP-007: Remote Desktop Services (TermService) state & startup posture
    const svcStatusLower = rdp.service.status.toLowerCase();
    const svcStartLower = rdp.service.startMode.toLowerCase();
    if (!rdp.service.present && rdp.service.status === 'Unknown') {
      pushFinding({
        controlId: 'WIN-RDP-007',
        title: 'Remote Desktop Services (TermService) State Uncollected',
        severity: 'Low',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: 'TermService status and startup configuration were missing from modules.rdp.',
        technicalExplanation: 'Unable to confirm whether Remote Desktop Services is running or disabled.',
        remediation: 'Ensure Win32_Service inspection for TermService succeeds in the collector.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.service`,
        category: 'Remote Access Security',
      });
    } else if (rdpExplicitlyDisabled && svcStatusLower === 'running' && svcStartLower === 'auto') {
      pushFinding({
        controlId: 'WIN-RDP-007',
        title: 'TermService Set to Automatic and Running While RDP Is Disabled',
        severity: 'Low',
        confidence: 'high',
        resultStatus: 'warning',
        evidenceQuality: 'verified',
        description: `TermService is Running (StartMode=Auto) even though RDP connections are denied (fDenyTSConnections=1).`,
        technicalExplanation:
          'While fDenyTSConnections=1 blocks incoming RDP sessions, keeping TermService set to Automatic keeps the service process resident unnecessarily when RDP is unused.',
        remediation:
          'Set TermService startup mode to Manual or Disabled on hosts where RDP is permanently prohibited (verify no local dependencies such as Fast User Switching require it).',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.service`,
        category: 'Remote Access Security',
      });
    } else if (rdpExplicitlyEnabled && svcStatusLower !== 'running') {
      pushFinding({
        controlId: 'WIN-RDP-007',
        title: `RDP Enabled in Policy/Registry but TermService Is ${rdp.service.status}`,
        severity: 'Low',
        confidence: 'high',
        resultStatus: 'warning',
        evidenceQuality: 'verified',
        description: `fDenyTSConnections=0 allows RDP, but TermService status is ${rdp.service.status} (StartMode=${rdp.service.startMode}).`,
        technicalExplanation:
          'Registry permits RDP connections even though TermService is not currently running; starting TermService will activate RDP.',
        remediation:
          'If RDP is not needed, set fDenyTSConnections=1 so enabling the service does not expose RDP.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.service`,
        category: 'Remote Access Security',
      });
    } else {
      pushFinding({
        controlId: 'WIN-RDP-007',
        title: `TermService Posture Consistent (${rdp.service.status}, StartMode=${rdp.service.startMode})`,
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `TermService is ${rdp.service.status} (StartMode=${rdp.service.startMode}, UmRdpService=${rdp.service.umRdpServiceStatus ?? 'Unknown'}).`,
        technicalExplanation:
          'Remote Desktop Services runtime state aligns with the configured fDenyTSConnections posture.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.rdp.service`,
        category: 'Remote Access Security',
      });
    }

    // WIN-RDP-008: Platform / OS edition & feature support verification
    if (rdpUnsupportedEdition) {
      pushFinding({
        controlId: 'WIN-RDP-008',
        title: 'Windows Edition Does Not Support Remote Desktop Host',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'not_applicable',
        evidenceQuality: 'verified',
        description: `Host edition (${caption || editionId || 'Unknown'}) lacks Remote Desktop Host feature support.`,
        technicalExplanation:
          'RDP host hardening controls are not applicable on Windows editions without incoming RDP server support.',
        remediation: 'No action required for RDP host hardening on unsupported editions.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: host.editionId`,
        category: 'Platform Support',
      });
    } else if (!osSupported || lifecycle === 'eol' || lifecycle === 'unsupported') {
      pushFinding({
        controlId: 'WIN-RDP-008',
        title: `RDP Assessed on ${lifecycle === 'eol' ? 'End-of-Life (EOL)' : 'Unsupported'} Windows Build`,
        severity: lifecycle === 'eol' ? 'High' : 'Medium',
        confidence: 'high',
        resultStatus: lifecycle === 'eol' ? 'fail' : 'warning',
        evidenceQuality: 'verified',
        description: `Target OS (${caption || 'Unknown'}, build=${String(host.buildNumber ?? 'unknown')}) has lifecycle state '${lifecycle}'.`,
        technicalExplanation:
          lifecycle === 'eol'
            ? 'End-of-life Windows releases no longer receive RDP/CredSSP/TLS security patches, exposing Remote Desktop Services even when NLA is configured.'
            : 'Target Windows build is outside the verified SoVaEye Windows edition/build matrix; verify RDP/TLS feature behavior manually.',
        remediation:
          'Upgrade EOL hosts to a supported Windows Server 2019/2022/2025 or Windows 11 release and enforce NLA + TLS.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: host.buildNumber`,
        category: 'Platform Support',
      });
    } else {
      pushFinding({
        controlId: 'WIN-RDP-008',
        title: 'Supported Windows Edition for Remote Desktop Services Assessment',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `Host OS (${caption || editionId || 'Windows'}, build=${String(host.buildNumber ?? 'unknown')}) supports Remote Desktop Services controls and is within a recognized lifecycle tier (${lifecycle}).`,
        technicalExplanation:
          'Platform edition and build metadata support standard Terminal Services NLA, TLS SecurityLayer, and MinEncryptionLevel controls.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: host`,
        category: 'Platform Support',
      });
    }

    return findings;
  },
};
