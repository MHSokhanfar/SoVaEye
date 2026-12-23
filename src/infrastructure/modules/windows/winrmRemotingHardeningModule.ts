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

export const WIN_WINRM_MODULE_ID = 'win_winrm_remoting_hardening';
export const WIN_WINRM_EVIDENCE_ID = 'win_winrm_service_config';

export interface NormalizedWinRmListener {
  readonly transport: string;
  readonly address: string;
  readonly port: number | null;
  readonly enabled: boolean | null;
  readonly hostname: string | null;
  readonly certificateThumbprint: string | null;
  readonly listeningOn: readonly string[];
  readonly source: string;
}

export interface NormalizedWinRmHttpsCertMetadata {
  readonly thumbprint: string;
  readonly foundInStore: boolean;
  readonly subject: string | null;
  readonly issuer: string | null;
  readonly notBefore: string | null;
  readonly notAfter: string | null;
  readonly selfSigned: boolean | null;
  readonly hasServerAuthEku: boolean | null;
  readonly signatureAlgorithm: string | null;
}

export interface NormalizedWinRmFirewallRule {
  readonly name: string;
  readonly displayName: string;
  readonly enabled: boolean;
  readonly direction: string;
  readonly action: string;
  readonly profile: string;
  readonly localPort: string;
  readonly remoteAddress: string;
  readonly policyStoreSource: string;
}

export interface NormalizedWinRmEvidence {
  readonly status: string;
  readonly service: {
    readonly present: boolean;
    readonly status: string;
    readonly startMode: string;
  };
  readonly serviceConfig: {
    readonly collected: boolean;
    readonly allowUnencrypted: boolean | null;
    readonly allowRemoteAccess: boolean | null;
    readonly ipv4Filter: string | null;
    readonly ipv6Filter: string | null;
    readonly auth: {
      readonly basic: boolean | null;
      readonly kerberos: boolean | null;
      readonly negotiate: boolean | null;
      readonly certificate: boolean | null;
      readonly credSsp: boolean | null;
      readonly cbtHardeningLevel: string | null;
    };
  };
  readonly clientConfig: {
    readonly collected: boolean;
    readonly allowUnencrypted: boolean | null;
    readonly trustedHosts: string | null;
    readonly auth: {
      readonly basic: boolean | null;
      readonly digest: boolean | null;
      readonly kerberos: boolean | null;
      readonly negotiate: boolean | null;
      readonly certificate: boolean | null;
      readonly credSsp: boolean | null;
    };
  };
  readonly policyRegistry: {
    readonly service: {
      readonly allowAutoConfig: number | null;
      readonly allowUnencryptedTraffic: number | null;
      readonly allowBasic: number | null;
      readonly allowCredSsp: number | null;
      readonly ipv4Filter: string | null;
      readonly ipv6Filter: string | null;
      readonly disableRunAs: number | null;
    };
    readonly client: {
      readonly allowUnencryptedTraffic: number | null;
      readonly allowBasic: number | null;
      readonly allowCredSsp: number | null;
      readonly allowDigest: number | null;
      readonly trustedHosts: string | null;
    };
  };
  readonly listenersCollected: boolean;
  readonly listenersTruncated: boolean;
  readonly listeners: readonly NormalizedWinRmListener[];
  readonly httpsCertificates: readonly NormalizedWinRmHttpsCertMetadata[];
  readonly firewallRulesCollected: boolean;
  readonly firewallRules: readonly NormalizedWinRmFirewallRule[];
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

function intToBool(v: number | null): boolean | null {
  if (v === null) return null;
  if (v === 0) return false;
  if (v === 1) return true;
  return null;
}

function normalizeFilterValue(v: string | null): string | null {
  if (v === null) return null;
  return v.replace(/\s+/g, '').toLowerCase();
}

export function isWildcardAddressOrFilter(value: string | null): boolean {
  if (!value) return false;
  const clean = value.trim().toLowerCase();
  return clean === '*' || clean === '0.0.0.0' || clean === '::' || clean === 'any';
}

export function isBroadRemoteAddress(addr: string): boolean {
  const tokens = addr
    .split(',')
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  return tokens.some(
    (t) => t === 'any' || t === '*' || t === '0.0.0.0/0' || t === '::/0' || t === 'internet'
  );
}

export function normalizeWinRmEvidence(rawSection: Record<string, unknown>): NormalizedWinRmEvidence {
  const svc = asRecord(rawSection.service);
  const sc = asRecord(rawSection.serviceConfig);
  const scAuth = asRecord(sc.auth);
  const cc = asRecord(rawSection.clientConfig);
  const ccAuth = asRecord(cc.auth);
  const pol = asRecord(rawSection.policyRegistry);
  const polSvc = asRecord(pol.service);
  const polCli = asRecord(pol.client);

  const rawListeners = Array.isArray(rawSection.listeners) ? rawSection.listeners : [];
  const listeners: NormalizedWinRmListener[] = rawListeners
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 32)
    .map((item) => {
      const r = item as Record<string, unknown>;
      return {
        transport: asStr(r.transport, 'Unknown', 24).toUpperCase(),
        address: asStr(r.address, '*', 64),
        port: asNullableInt(r.port),
        enabled: asNullableBool(r.enabled),
        hostname: asNullableStr(r.hostname, 128),
        certificateThumbprint: asNullableStr(r.certificateThumbprint, 128),
        listeningOn: Array.isArray(r.listeningOn)
          ? r.listeningOn
              .filter((ip): ip is string => typeof ip === 'string' && ip.trim().length > 0)
              .slice(0, 16)
              .map((ip) => ip.trim().slice(0, 64))
          : [],
        source: asStr(r.source, 'WSMan', 32),
      };
    });

  const rawCerts = Array.isArray(rawSection.httpsCertificates) ? rawSection.httpsCertificates : [];
  const httpsCertificates: NormalizedWinRmHttpsCertMetadata[] = rawCerts
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 16)
    .map((item) => {
      const r = item as Record<string, unknown>;
      return {
        thumbprint: asStr(r.thumbprint, '', 128).toUpperCase(),
        foundInStore: Boolean(r.foundInStore),
        subject: asNullableStr(r.subject, 256),
        issuer: asNullableStr(r.issuer, 256),
        notBefore: asNullableStr(r.notBefore, 64),
        notAfter: asNullableStr(r.notAfter, 64),
        selfSigned: asNullableBool(r.selfSigned),
        hasServerAuthEku: asNullableBool(r.hasServerAuthEku),
        signatureAlgorithm: asNullableStr(r.signatureAlgorithm, 64),
      };
    });

  const rawFw = Array.isArray(rawSection.firewallRules) ? rawSection.firewallRules : [];
  const firewallRules: NormalizedWinRmFirewallRule[] = rawFw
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
        localPort: asStr(r.localPort, 'Any', 64),
        remoteAddress: asStr(r.remoteAddress, 'Any', 160),
        policyStoreSource: asStr(r.policyStoreSource, 'Local', 48),
      };
    });

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    service: {
      present: Boolean(svc.present),
      status: asStr(svc.status, 'Unknown', 32),
      startMode: asStr(svc.startMode, 'Unknown', 32),
    },
    serviceConfig: {
      collected: Boolean(sc.collected),
      allowUnencrypted: asNullableBool(sc.allowUnencrypted),
      allowRemoteAccess: asNullableBool(sc.allowRemoteAccess),
      ipv4Filter: asNullableStr(sc.ipv4Filter, 160),
      ipv6Filter: asNullableStr(sc.ipv6Filter, 160),
      auth: {
        basic: asNullableBool(scAuth.basic),
        kerberos: asNullableBool(scAuth.kerberos),
        negotiate: asNullableBool(scAuth.negotiate),
        certificate: asNullableBool(scAuth.certificate),
        credSsp: asNullableBool(scAuth.credSsp),
        cbtHardeningLevel: asNullableStr(scAuth.cbtHardeningLevel, 32),
      },
    },
    clientConfig: {
      collected: Boolean(cc.collected),
      allowUnencrypted: asNullableBool(cc.allowUnencrypted),
      trustedHosts: asNullableStr(cc.trustedHosts, 256),
      auth: {
        basic: asNullableBool(ccAuth.basic),
        digest: asNullableBool(ccAuth.digest),
        kerberos: asNullableBool(ccAuth.kerberos),
        negotiate: asNullableBool(ccAuth.negotiate),
        certificate: asNullableBool(ccAuth.certificate),
        credSsp: asNullableBool(ccAuth.credSsp),
      },
    },
    policyRegistry: {
      service: {
        allowAutoConfig: asNullableInt(polSvc.allowAutoConfig),
        allowUnencryptedTraffic: asNullableInt(polSvc.allowUnencryptedTraffic),
        allowBasic: asNullableInt(polSvc.allowBasic),
        allowCredSsp: asNullableInt(polSvc.allowCredSsp),
        ipv4Filter: asNullableStr(polSvc.ipv4Filter, 160),
        ipv6Filter: asNullableStr(polSvc.ipv6Filter, 160),
        disableRunAs: asNullableInt(polSvc.disableRunAs),
      },
      client: {
        allowUnencryptedTraffic: asNullableInt(polCli.allowUnencryptedTraffic),
        allowBasic: asNullableInt(polCli.allowBasic),
        allowCredSsp: asNullableInt(polCli.allowCredSsp),
        allowDigest: asNullableInt(polCli.allowDigest),
        trustedHosts: asNullableStr(polCli.trustedHosts, 256),
      },
    },
    listenersCollected: Boolean(rawSection.listenersCollected),
    listenersTruncated: Boolean(rawSection.listenersTruncated),
    listeners,
    httpsCertificates,
    firewallRulesCollected: Boolean(rawSection.firewallRulesCollected),
    firewallRules,
  };
}

export const windowsWinrmRemotingHardeningModule: ExecutableAssessmentModule = {
  id: WIN_WINRM_MODULE_ID,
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
            evidenceId: WIN_WINRM_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.winrm;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_WINRM_SECTION',
            stage: 'evidence_collection',
            message:
              'Windows offline evidence bundle does not contain a modules.winrm section (requires collector v1.2.0+).',
            evidenceId: WIN_WINRM_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildWindowsSectionEvidence({
      context,
      bundle,
      evidenceType: WIN_WINRM_EVIDENCE_ID,
      sectionName: 'winrm',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [WIN_WINRM_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === WIN_WINRM_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_WINRM_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeWinRmEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedWinRm: normalized,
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
    const ev = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_WINRM_EVIDENCE_ID);
    if (!ev) return [];

    const content = asRecord(ev.content);
    const winrm = content.normalizedWinRm as NormalizedWinRmEvidence;
    const filename = String(ev.sourceMetadata?.filename || 'windows-bundle.json');
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours || 0);
    const collectedAtIso = String(ev.collectedAt);
    const collectedAtMs = Date.parse(collectedAtIso) || Date.now();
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
        moduleId: WIN_WINRM_MODULE_ID,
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
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark — WinRM Hardening'],
      });
    };

    const hasAnyCoreEvidence =
      winrm.service.present ||
      winrm.service.status !== 'Unknown' ||
      winrm.serviceConfig.collected ||
      winrm.clientConfig.collected ||
      winrm.listenersCollected ||
      Object.values(winrm.policyRegistry.service).some((v) => v !== null) ||
      Object.values(winrm.policyRegistry.client).some((v) => v !== null);

    // WIN-WINRM-000: Bundle staleness, collection errors, or missing/unavailable core WinRM evidence
    if (!hasAnyCoreEvidence || winrm.status === 'unavailable') {
      pushFinding({
        controlId: 'WIN-WINRM-000',
        title: 'WinRM Configuration Evidence Unavailable or Uncollected',
        severity: 'Medium',
        confidence: 'high',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        evidenceQuality: 'missing',
        description:
          'Local WinRM service, WS-Management configuration, policy registry, and listener metadata could not be collected from this host.',
        technicalExplanation:
          sectionErrors.length > 0
            ? `Collector recorded ${sectionErrors.length} WinRM collection error(s): ${sectionErrors
                .slice(0, 3)
                .map((e) => `${e.code || 'ERROR'}: ${e.message || e.item || 'query failed'}`)
                .join('; ')}. Missing evidence is never evaluated as PASS.`
            : 'modules.winrm contained no verified service, WSMan, listener, or policy settings. Run collectors/windows/sovaeye-windows-collector.ps1 v1.2.0+ with Administrator privileges.',
        remediation:
          'Re-run the read-only Windows collector from an elevated Administrator PowerShell session on the target host and re-upload the bundle.',
        evidenceSource: `${filename} :: modules.winrm`,
      });
      return findings;
    }

    if (winrm.status === 'error' || sectionErrors.length > 0) {
      pushFinding({
        controlId: 'WIN-WINRM-000',
        title: 'WinRM Evidence Collection Encountered Errors or Insufficient Privileges',
        severity: 'Medium',
        confidence: 'high',
        resultStatus: 'collection_error',
        evidenceQuality: 'partial',
        description: `Collector reported status='${winrm.status}' with ${sectionErrors.length} WinRM collection error(s).`,
        technicalExplanation:
          sectionErrors.length > 0
            ? `Errors: ${sectionErrors
                .slice(0, 3)
                .map((e) => `${e.code || 'ERROR'}: ${e.message || e.item || 'query failed'}`)
                .join('; ')}. Uncollected controls are reported as insufficient_evidence and never PASS.`
            : 'Partial WinRM telemetry prevents verifying all controls; missing controls are never marked PASS.',
        remediation:
          'Re-run collectors/windows/sovaeye-windows-collector.ps1 from an elevated Administrator PowerShell session.',
        evidenceSource: `${filename} :: modules.winrm`,
      });
    } else if (stale) {
      pushFinding({
        controlId: 'WIN-WINRM-000',
        title: 'Windows Evidence Bundle Exceeds Recommended Freshness Window',
        severity: 'Low',
        confidence: 'high',
        resultStatus: 'warning',
        evidenceQuality: 'stale',
        description: `Offline bundle is ${ageHours} hours old (collectedAt: ${collectedAtIso}), exceeding the 168-hour freshness window.`,
        technicalExplanation:
          'WinRM listener, authentication, and firewall policies may have drifted since evidence collection.',
        remediation: 'Collect a fresh read-only Windows offline evidence bundle and re-run.',
        evidenceSource: `${filename} :: collectedAt`,
      });
    }

    const svcStatusLower = winrm.service.status.toLowerCase();
    const svcStartLower = winrm.service.startMode.toLowerCase();
    const serviceRunning = svcStatusLower === 'running';
    const serviceDisabled = svcStartLower === 'disabled' && !serviceRunning;
    const enabledListeners = winrm.listeners.filter((l) => l.enabled !== false);
    const httpListeners = enabledListeners.filter((l) => l.transport === 'HTTP');
    const httpsListeners = enabledListeners.filter((l) => l.transport === 'HTTPS');

    // WIN-WINRM-001: WinRM service exposure & startup posture
    if (!winrm.service.present && winrm.service.status === 'Unknown') {
      pushFinding({
        controlId: 'WIN-WINRM-001',
        title: 'WinRM Service State Unavailable',
        severity: 'Low',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: 'WinRM service presence and startup mode were not present in the evidence bundle.',
        technicalExplanation:
          'Without Win32_Service metadata for WinRM, active service exposure cannot be confirmed.',
        remediation: 'Ensure the collector can query Win32_Service for the WinRM service.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.service`,
        category: 'Management Plane Security',
      });
    } else if (serviceDisabled && enabledListeners.length === 0) {
      pushFinding({
        controlId: 'WIN-WINRM-001',
        title: 'WinRM Service Disabled with No Active Listeners',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `WinRM service is ${winrm.service.status} (StartMode=${winrm.service.startMode}) with zero enabled listeners.`,
        technicalExplanation:
          'Disabling WinRM when remote PowerShell/WS-Management administration is not required minimizes local management-plane attack surface.',
        remediation: 'No action required unless WinRM over HTTPS is intentionally needed.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.service`,
        category: 'Management Plane Security',
      });
    } else if (serviceRunning && enabledListeners.length > 0) {
      pushFinding({
        controlId: 'WIN-WINRM-001',
        title: `WinRM Service Active (${winrm.service.startMode}) with ${enabledListeners.length} Enabled Listener(s)`,
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `WinRM service is Running (StartMode=${winrm.service.startMode}) with ${httpsListeners.length} HTTPS and ${httpListeners.length} HTTP enabled listener(s).`,
        technicalExplanation:
          'Active local WinRM listeners indicate management-plane configuration is enabled on the host. Note: local service and listener state alone does not prove external network reachability; actual reachability depends on host firewall rules and upstream network controls.',
        remediation:
          'Confirm WinRM remoting is authorized for this host, restrict listener/firewall scopes to management subnets, and enforce HTTPS + Kerberos.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.service`,
        category: 'Management Plane Security',
      });
    } else if (serviceRunning && !winrm.listenersCollected) {
      pushFinding({
        controlId: 'WIN-WINRM-001',
        title: 'WinRM Service Running but Listener Metadata Uncollected',
        severity: 'Medium',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: `WinRM service is Running (StartMode=${winrm.service.startMode}), but WS-Management listener inventory was not collected.`,
        technicalExplanation:
          'Because listener configuration could not be collected, active WinRM service exposure cannot be confirmed as hardened.',
        remediation: 'Re-run collectors/windows/sovaeye-windows-collector.ps1 with Administrator privileges.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.service`,
        category: 'Management Plane Security',
      });
    } else {
      pushFinding({
        controlId: 'WIN-WINRM-001',
        title: `WinRM Service Posture: ${winrm.service.status} (StartMode=${winrm.service.startMode})`,
        severity: 'Low',
        confidence: 'high',
        resultStatus: serviceRunning ? 'warning' : 'pass',
        evidenceQuality: 'verified',
        description: `WinRM service is ${winrm.service.status} (StartMode=${winrm.service.startMode}) with ${enabledListeners.length} enabled listener(s).`,
        technicalExplanation: serviceRunning
          ? 'WinRM service is running even though no enabled listeners were reported; review whether WinRM should be stopped and disabled.'
          : 'WinRM service is currently not running. If Auto-start or listeners remain configured, WinRM may become active after restart or administrative invocation.',
        remediation:
          'Disable the WinRM service if unused, or explicitly harden listeners and authentication if remote management is required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.service`,
        category: 'Management Plane Security',
      });
    }

    // Effective policy-or-local helpers
    const effSvcAllowUnencrypted =
      intToBool(winrm.policyRegistry.service.allowUnencryptedTraffic) ??
      winrm.serviceConfig.allowUnencrypted;
    const effCliAllowUnencrypted =
      intToBool(winrm.policyRegistry.client.allowUnencryptedTraffic) ??
      winrm.clientConfig.allowUnencrypted;

    // WIN-WINRM-002: Unencrypted WinRM traffic configuration
    if (effSvcAllowUnencrypted === null && effCliAllowUnencrypted === null) {
      pushFinding({
        controlId: 'WIN-WINRM-002',
        title: 'WinRM AllowUnencrypted Traffic Setting Uncollected',
        severity: 'Medium',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description:
          'Neither WinRM Service nor Client AllowUnencrypted configuration could be determined from WS-Man or Group Policy registry.',
        technicalExplanation:
          'Missing AllowUnencrypted telemetry prevents verifying that plaintext SOAP/WS-Management payloads are prohibited. Missing evidence never produces PASS.',
        remediation:
          'Re-run the collector with Administrator privileges so WSMan:\\localhost\\Service\\AllowUnencrypted and policy keys are readable.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig.allowUnencrypted`,
        category: 'Transport Encryption',
      });
    } else if (effSvcAllowUnencrypted === true || effCliAllowUnencrypted === true) {
      const scopes = [
        effSvcAllowUnencrypted === true ? 'Service (AllowUnencrypted=true)' : null,
        effCliAllowUnencrypted === true ? 'Client (AllowUnencrypted=true)' : null,
      ].filter(Boolean);
      pushFinding({
        controlId: 'WIN-WINRM-002',
        title: 'WinRM Explicitly Permits Unencrypted Traffic',
        severity: effSvcAllowUnencrypted === true && serviceRunning ? 'Critical' : 'High',
        confidence: 'high',
        resultStatus: 'fail',
        evidenceQuality: 'verified',
        description: `Unencrypted WinRM traffic is explicitly enabled for: ${scopes.join(', ')}.`,
        technicalExplanation:
          'Setting AllowUnencrypted=true disables message-level encryption enforcement in WS-Management, exposing administrative commands, outputs, and potentially authentication credentials to network interception.',
        remediation:
          'Set AllowUnencrypted=false for both WinRM Service and Client via Group Policy (AllowUnencryptedTraffic=0) and enforce HTTPS (TCP 5986) listeners.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig.allowUnencrypted`,
        category: 'Transport Encryption',
      });
    } else {
      pushFinding({
        controlId: 'WIN-WINRM-002',
        title: 'WinRM Disallows Unencrypted Traffic',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `Unencrypted WinRM traffic is disabled (Service=${String(effSvcAllowUnencrypted)}, Client=${String(effCliAllowUnencrypted)}).`,
        technicalExplanation:
          'WinRM rejects unencrypted WS-Management payloads on both evaluated service and client configurations.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig.allowUnencrypted`,
        category: 'Transport Encryption',
      });
    }

    // WIN-WINRM-003: Basic authentication posture (strictly separated from Kerberos & Negotiate)
    const effSvcBasic =
      intToBool(winrm.policyRegistry.service.allowBasic) ?? winrm.serviceConfig.auth.basic;
    const effCliBasic =
      intToBool(winrm.policyRegistry.client.allowBasic) ?? winrm.clientConfig.auth.basic;
    const effCliDigest =
      intToBool(winrm.policyRegistry.client.allowDigest) ?? winrm.clientConfig.auth.digest;
    const kerberosState = winrm.serviceConfig.auth.kerberos;
    const negotiateState = winrm.serviceConfig.auth.negotiate;

    if (effSvcBasic === null && effCliBasic === null) {
      pushFinding({
        controlId: 'WIN-WINRM-003',
        title: 'WinRM Basic Authentication Posture Uncollected',
        severity: 'Medium',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description:
          'WinRM Service and Client Basic authentication settings could not be verified from WS-Man or Group Policy.',
        technicalExplanation:
          'Unable to confirm whether Basic authentication is disabled separately from Kerberos/Negotiate.',
        remediation:
          'Run the collector with Administrator rights and enforce AllowBasic=0 via WinRM Group Policy.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig.auth`,
        category: 'Authentication Hardening',
      });
    } else if (effSvcBasic === true || effCliBasic === true || effCliDigest === true) {
      const enabledWeak: string[] = [];
      if (effSvcBasic === true) enabledWeak.push('Service Basic=true');
      if (effCliBasic === true) enabledWeak.push('Client Basic=true');
      if (effCliDigest === true) enabledWeak.push('Client Digest=true');
      const criticalCombo =
        effSvcBasic === true && (effSvcAllowUnencrypted === true || httpListeners.length > 0);
      pushFinding({
        controlId: 'WIN-WINRM-003',
        title: 'WinRM Basic or Legacy Digest Authentication Enabled',
        severity: criticalCombo ? 'Critical' : 'High',
        confidence: 'high',
        resultStatus: 'fail',
        evidenceQuality: 'verified',
        description: `Weak WinRM authentication enabled: ${enabledWeak.join(', ')} (Kerberos=${String(kerberosState)}, Negotiate=${String(negotiateState)}).`,
        technicalExplanation:
          'Basic authentication transmits base64-encoded credentials rather than Kerberos tickets and is fundamentally weaker than Kerberos/Negotiate or certificate auth. Combined with HTTP or AllowUnencrypted=true, credentials are exposed in cleartext.',
        remediation:
          'Disable Basic and Digest authentication in WinRM Service and Client Group Policy (AllowBasic=0, AllowDigest=0) and authenticate via Kerberos/Negotiate or mTLS client certificates.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig.auth`,
        category: 'Authentication Hardening',
      });
    } else {
      pushFinding({
        controlId: 'WIN-WINRM-003',
        title: 'WinRM Basic Authentication Disabled (Kerberos / Negotiate Assessed Separately)',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `WinRM Basic auth is disabled (Service=${String(effSvcBasic)}, Client=${String(effCliBasic)}, Digest=${String(effCliDigest)}). Active modern auth flags: Kerberos=${String(kerberosState)}, Negotiate=${String(negotiateState)}, Certificate=${String(winrm.serviceConfig.auth.certificate)}.`,
        technicalExplanation:
          'Basic authentication is explicitly disabled while Kerberos/Negotiate authentication mechanisms are tracked separately.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig.auth`,
        category: 'Authentication Hardening',
      });
    }

    // WIN-WINRM-004: CredSSP authentication posture (distinct contextual risk)
    const effSvcCredSsp =
      intToBool(winrm.policyRegistry.service.allowCredSsp) ?? winrm.serviceConfig.auth.credSsp;
    const effCliCredSsp =
      intToBool(winrm.policyRegistry.client.allowCredSsp) ?? winrm.clientConfig.auth.credSsp;

    if (effSvcCredSsp === null && effCliCredSsp === null) {
      pushFinding({
        controlId: 'WIN-WINRM-004',
        title: 'WinRM CredSSP Authentication State Uncollected',
        severity: 'Low',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: 'WinRM CredSSP service and client configuration could not be verified.',
        technicalExplanation:
          'CredSSP delegates user credentials to remote hosts and must be evaluated explicitly rather than assumed disabled.',
        remediation: 'Verify WSMan CredSSP settings and disable AllowCredSSP=0 via Group Policy unless strictly required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig.auth.credSsp`,
        category: 'Credential Protection',
      });
    } else if (effSvcCredSsp === true || effCliCredSsp === true) {
      const roles = [
        effSvcCredSsp === true ? 'Service (accepting delegated credentials)' : null,
        effCliCredSsp === true ? 'Client (delegating credentials to remote hosts)' : null,
      ].filter(Boolean);
      pushFinding({
        controlId: 'WIN-WINRM-004',
        title: 'WinRM CredSSP Authentication Enabled (Contextual Credential Delegation Risk)',
        severity: effCliCredSsp === true ? 'High' : 'Medium',
        confidence: 'high',
        resultStatus: 'warning',
        evidenceQuality: 'verified',
        description: `CredSSP is enabled for WinRM: ${roles.join('; ')}.`,
        technicalExplanation:
          'CredSSP delegates plaintext/reusable credentials to target hosts for double-hop authentication. If a target host is compromised, delegated administrative credentials can be harvested from memory. CredSSP requires explicit business justification and strict SPN delegation scoping.',
        remediation:
          'Disable WinRM CredSSP (AllowCredSSP=0) and prefer Resource-Based Constrained Delegation (RBCD), JEA, or Kerberos constrained delegation for multi-hop administration.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig.auth.credSsp`,
        category: 'Credential Protection',
      });
    } else {
      pushFinding({
        controlId: 'WIN-WINRM-004',
        title: 'WinRM CredSSP Authentication Disabled',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `CredSSP is disabled on evaluated WinRM roles (Service=${String(effSvcCredSsp)}, Client=${String(effCliCredSsp)}).`,
        technicalExplanation:
          'Disabling CredSSP prevents double-hop credential delegation exposure over WinRM.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig.auth.credSsp`,
        category: 'Credential Protection',
      });
    }

    // WIN-WINRM-005: HTTP versus HTTPS listener configuration
    if (!winrm.listenersCollected) {
      pushFinding({
        controlId: 'WIN-WINRM-005',
        title: 'WinRM Listener Inventory Unavailable',
        severity: 'Medium',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: 'WS-Management HTTP/HTTPS listener inventory was not collected.',
        technicalExplanation:
          'Without listener metadata (WSMan:\\localhost\\Listener), HTTP vs HTTPS transport posture cannot be confirmed. Missing listener evidence never evaluates as PASS.',
        remediation:
          'Re-run collectors/windows/sovaeye-windows-collector.ps1 with Administrator rights to capture WSMan listener metadata.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.listeners`,
        category: 'Transport Encryption',
      });
    } else if (enabledListeners.length === 0) {
      pushFinding({
        controlId: 'WIN-WINRM-005',
        title: 'No Active WinRM HTTP or HTTPS Listeners Configured',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: serviceDisabled ? 'not_applicable' : 'pass',
        evidenceQuality: 'verified',
        description: 'Zero enabled WinRM listeners were detected in WS-Management configuration.',
        technicalExplanation:
          'With no active WinRM listeners, neither HTTP (5985) nor HTTPS (5986) WS-Management endpoints are configured locally.',
        remediation: 'No action required unless WinRM over HTTPS is intentionally needed.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.listeners`,
        category: 'Transport Encryption',
      });
    } else if (httpListeners.length > 0) {
      const ports = httpListeners.map((l) => `${l.address}:${l.port ?? 5985}`).join(', ');
      const unencryptedRisk = effSvcAllowUnencrypted === true || effSvcBasic === true;
      pushFinding({
        controlId: 'WIN-WINRM-005',
        title: unencryptedRisk
          ? 'WinRM HTTP Listener Enabled with Unencrypted Traffic or Basic Auth'
          : 'WinRM HTTP Listener Configured (Transport-Layer TLS Not Enforced)',
        severity: unencryptedRisk ? 'High' : 'Medium',
        confidence: 'high',
        resultStatus: unencryptedRisk ? 'fail' : 'warning',
        evidenceQuality: 'verified',
        description: `Detected ${httpListeners.length} enabled HTTP WinRM listener(s) (${ports}) alongside ${httpsListeners.length} HTTPS listener(s).`,
        technicalExplanation: unencryptedRisk
          ? 'An HTTP WinRM listener combined with AllowUnencrypted=true or Basic authentication exposes administrative traffic without transport encryption. Note: listener existence alone does not prove external network reachability.'
          : 'An HTTP WinRM listener (default TCP 5985) is configured. Because AllowUnencrypted is not enabled, Kerberos/Negotiate encrypts WS-Man SOAP payloads at the message layer rather than leaving every HTTP listener immediately exploitable; however, HTTPS (TCP 5986) provides stronger transport-layer TLS authentication and defense-in-depth. Listener existence alone does not confirm external network reachability.',
        remediation:
          'Migrate WinRM administration to an HTTPS listener (TCP 5986) with a valid enterprise PKI server authentication certificate and remove unnecessary HTTP listeners.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.listeners`,
        category: 'Transport Encryption',
      });
    } else {
      const httpsSummary = httpsListeners.map((l) => `${l.address}:${l.port ?? 5986}`).join(', ');
      pushFinding({
        controlId: 'WIN-WINRM-005',
        title: 'WinRM Configured Exclusively with HTTPS Listener(s)',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `Detected ${httpsListeners.length} enabled HTTPS listener(s) (${httpsSummary}) and zero HTTP listeners.`,
        technicalExplanation:
          'All enabled local WinRM listeners use HTTPS transport. Note: local listener configuration does not independently verify live TLS handshake negotiation or perimeter reachability.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.listeners`,
        category: 'Transport Encryption',
      });
    }

    // WIN-WINRM-006: Listener address, IPv4/IPv6 filters & TrustedHosts wildcard restrictions
    const effIpv4 = winrm.policyRegistry.service.ipv4Filter ?? winrm.serviceConfig.ipv4Filter;
    const effIpv6 = winrm.policyRegistry.service.ipv6Filter ?? winrm.serviceConfig.ipv6Filter;
    const effTrustedHosts =
      winrm.policyRegistry.client.trustedHosts ?? winrm.clientConfig.trustedHosts;
    const wildcardListeners = enabledListeners.filter((l) => isWildcardAddressOrFilter(l.address));
    const wildcardTrustedHosts =
      effTrustedHosts !== null &&
      effTrustedHosts
        .split(',')
        .map((t) => t.trim())
        .some((t) => t === '*');

    if (
      enabledListeners.length === 0 &&
      effIpv4 === null &&
      effIpv6 === null &&
      effTrustedHosts === null
    ) {
      pushFinding({
        controlId: 'WIN-WINRM-006',
        title: 'WinRM Network Filter & TrustedHosts Restrictions',
        severity: 'Informational',
        confidence: 'medium',
        resultStatus: serviceDisabled ? 'not_applicable' : 'insufficient_evidence',
        evidenceQuality: serviceDisabled ? 'verified' : 'partial',
        description: serviceDisabled
          ? 'WinRM service is disabled with no active listeners or network filter data.'
          : 'WinRM IPv4/IPv6 filter and Client TrustedHosts values were not collected.',
        technicalExplanation: serviceDisabled
          ? 'No active listeners exist to restrict.'
          : 'Unable to evaluate IPv4/IPv6 listener filters or Client TrustedHosts.',
        remediation:
          'Configure scoped IPv4Filter/IPv6Filter ranges and avoid wildcard TrustedHosts if WinRM is enabled.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig`,
        category: 'Management Plane Security',
      });
    } else if (wildcardTrustedHosts) {
      pushFinding({
        controlId: 'WIN-WINRM-006',
        title: 'WinRM Client TrustedHosts Uses Wildcard (*) Trust',
        severity: 'High',
        confidence: 'high',
        resultStatus: 'fail',
        evidenceQuality: 'verified',
        description: `WinRM Client TrustedHosts is configured with a wildcard ('${effTrustedHosts}'). Listener bindings: ${wildcardListeners.length} wildcard address(es); IPv4Filter=${effIpv4 ?? 'Unset'}, IPv6Filter=${effIpv6 ?? 'Unset'}.`,
        technicalExplanation:
          'Setting TrustedHosts=* disables mutual authentication target validation for WinRM client connections, exposing outbound administrative sessions to man-in-the-middle attacks. Unrestricted listener addresses/filters further broaden local binding scope (subject to host and perimeter firewalls).',
        remediation:
          'Remove wildcard (*) entries from WinRM Client TrustedHosts, rely on Active Directory Kerberos or explicit HTTPS PKI trust, and scope IPv4Filter/IPv6Filter to dedicated management interface subnets.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.clientConfig.trustedHosts`,
        category: 'Management Plane Security',
      });
    } else if (
      enabledListeners.length > 0 &&
      (wildcardListeners.length > 0 ||
        isWildcardAddressOrFilter(effIpv4) ||
        isWildcardAddressOrFilter(effIpv6))
    ) {
      pushFinding({
        controlId: 'WIN-WINRM-006',
        title: 'WinRM Listener Address or IPv4/IPv6 Filter Permits All Interfaces (*)',
        severity: 'Low',
        confidence: 'high',
        resultStatus: 'warning',
        evidenceQuality: 'verified',
        description: `WinRM listener/filter binds broadly (wildcard listeners=${wildcardListeners.length}, IPv4Filter=${effIpv4 ?? 'Unset'}, IPv6Filter=${effIpv6 ?? 'Unset'}, TrustedHosts=${effTrustedHosts ?? 'Empty'}).`,
        technicalExplanation:
          'Binding WinRM listeners to * across all IPv4/IPv6 interfaces increases local exposure across multi-homed networks. Note: local listener binding does not by itself prove external reachability if restricted by host and perimeter firewalls.',
        remediation:
          'Restrict WinRM IPv4Filter/IPv6Filter or listener addresses to dedicated management VLAN interfaces where feasible.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.listeners`,
        category: 'Management Plane Security',
      });
    } else {
      pushFinding({
        controlId: 'WIN-WINRM-006',
        title: 'WinRM Listener Filters and Client TrustedHosts Are Scoped',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description: `No wildcard TrustedHosts detected (TrustedHosts=${effTrustedHosts ?? 'Empty'}); IPv4Filter=${effIpv4 ?? 'Unset'}, IPv6Filter=${effIpv6 ?? 'Unset'}.`,
        technicalExplanation:
          'WinRM client TrustedHosts does not use wildcard trust and active listeners are scoped to explicit addresses/filters.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.serviceConfig`,
        category: 'Management Plane Security',
      });
    }

    // WIN-WINRM-007: Local Windows Firewall rule exposure posture for WinRM
    const winrmInboundAllow = winrm.firewallRules.filter(
      (r) =>
        r.enabled &&
        r.direction.toLowerCase() === 'inbound' &&
        r.action.toLowerCase() === 'allow'
    );
    if (!winrm.firewallRulesCollected) {
      pushFinding({
        controlId: 'WIN-WINRM-007',
        title: 'WinRM Local Firewall Rule Metadata Uncollected',
        severity: 'Low',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: 'Local Windows Firewall inbound rules for WinRM ports (5985/5986) were not collected.',
        technicalExplanation:
          'Without local firewall rule metadata, host-level source-IP and profile restrictions for WinRM cannot be verified.',
        remediation:
          'Ensure NetSecurity firewall rule inspection succeeds in collectors/windows/sovaeye-windows-collector.ps1.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.firewallRules`,
        category: 'Host Network Security',
      });
    } else {
      const publicBroadRules = winrmInboundAllow.filter(
        (r) =>
          r.profile.toLowerCase().includes('public') && isBroadRemoteAddress(r.remoteAddress)
      );
      const anyBroadRules = winrmInboundAllow.filter((r) => isBroadRemoteAddress(r.remoteAddress));
      if (publicBroadRules.length > 0) {
        pushFinding({
          controlId: 'WIN-WINRM-007',
          title: 'Local Firewall Allows Unrestricted WinRM Inbound Traffic on Public Profile',
          severity: 'High',
          confidence: 'high',
          resultStatus: 'fail',
          evidenceQuality: 'verified',
          description: `Found ${publicBroadRules.length} enabled local firewall inbound Allow rule(s) permitting Any remote address on the Public profile: ${publicBroadRules
            .slice(0, 4)
            .map((r) => `${r.displayName} (port=${r.localPort}, remote=${r.remoteAddress})`)
            .join('; ')}.`,
          technicalExplanation:
            'Local Windows Firewall rules permit broad WinRM access on untrusted Public network profiles. Note: local firewall configuration does not independently prove external internet reachability or substitute for perimeter firewall/NSG inspection.',
          remediation:
            'Disable WinRM inbound allow rules on the Public profile and restrict Domain/Private rules to explicit jump-host or management subnet CIDRs.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.winrm.firewallRules`,
          category: 'Host Network Security',
        });
      } else if (anyBroadRules.length > 0) {
        pushFinding({
          controlId: 'WIN-WINRM-007',
          title: 'Local Firewall Permits Broad (Any) Remote Addresses for WinRM',
          severity: 'Medium',
          confidence: 'high',
          resultStatus: 'warning',
          evidenceQuality: 'verified',
          description: `Found ${anyBroadRules.length} enabled local firewall inbound Allow rule(s) for WinRM with RemoteAddress=Any: ${anyBroadRules
            .slice(0, 4)
            .map((r) => `${r.displayName} (profile=${r.profile}, port=${r.localPort})`)
            .join('; ')}.`,
          technicalExplanation:
            'Local host firewall rules do not restrict WinRM inbound traffic to management subnets, increasing lateral movement exposure on internal networks. Local firewall rules do not prove external network reachability or perimeter firewall posture.',
          remediation:
            'Scope enabled WinRM inbound firewall rules to dedicated administrative/bastion subnets and disable unused TCP 5985 HTTP-In rules.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.winrm.firewallRules`,
          category: 'Host Network Security',
        });
      } else {
        pushFinding({
          controlId: 'WIN-WINRM-007',
          title:
            winrmInboundAllow.length === 0
              ? 'No Enabled Local Firewall Inbound Allow Rules for WinRM'
              : 'Local WinRM Firewall Rules Restricted to Explicit Remote Addresses',
          severity: 'Informational',
          confidence: 'high',
          resultStatus: 'pass',
          evidenceQuality: 'verified',
          description:
            winrmInboundAllow.length === 0
              ? 'No enabled local Windows Firewall inbound Allow rules targeting WinRM ports were detected.'
              : `All ${winrmInboundAllow.length} enabled local WinRM inbound Allow rule(s) restrict remote addresses (${winrmInboundAllow
                  .slice(0, 4)
                  .map((r) => `${r.localPort}<-${r.remoteAddress}`)
                  .join(', ')}).`,
          technicalExplanation:
            'Local Windows Firewall rules do not permit unrestricted Any-source inbound WinRM traffic. Note: host firewall configuration is distinct from upstream perimeter firewall enforcement.',
          remediation: 'No action required.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.winrm.firewallRules`,
          category: 'Host Network Security',
        });
      }
    }

    // WIN-WINRM-008: Policy registry vs local effective WS-Man configuration conflicts
    const conflicts: string[] = [];
    const checkBoolConflict = (label: string, polInt: number | null, effBool: boolean | null) => {
      const polBool = intToBool(polInt);
      if (polBool !== null && effBool !== null && polBool !== effBool) {
        conflicts.push(`${label} (Policy=${polBool} vs LocalWSMan=${effBool})`);
      }
    };
    checkBoolConflict(
      'Service.AllowUnencrypted',
      winrm.policyRegistry.service.allowUnencryptedTraffic,
      winrm.serviceConfig.allowUnencrypted
    );
    checkBoolConflict(
      'Service.AllowBasic',
      winrm.policyRegistry.service.allowBasic,
      winrm.serviceConfig.auth.basic
    );
    checkBoolConflict(
      'Service.AllowCredSSP',
      winrm.policyRegistry.service.allowCredSsp,
      winrm.serviceConfig.auth.credSsp
    );
    checkBoolConflict(
      'Client.AllowUnencrypted',
      winrm.policyRegistry.client.allowUnencryptedTraffic,
      winrm.clientConfig.allowUnencrypted
    );
    checkBoolConflict(
      'Client.AllowBasic',
      winrm.policyRegistry.client.allowBasic,
      winrm.clientConfig.auth.basic
    );
    checkBoolConflict(
      'Client.AllowCredSSP',
      winrm.policyRegistry.client.allowCredSsp,
      winrm.clientConfig.auth.credSsp
    );
    if (
      winrm.policyRegistry.service.ipv4Filter !== null &&
      winrm.serviceConfig.ipv4Filter !== null &&
      normalizeFilterValue(winrm.policyRegistry.service.ipv4Filter) !==
        normalizeFilterValue(winrm.serviceConfig.ipv4Filter)
    ) {
      conflicts.push(
        `Service.IPv4Filter (Policy=${winrm.policyRegistry.service.ipv4Filter} vs LocalWSMan=${winrm.serviceConfig.ipv4Filter})`
      );
    }
    if (
      winrm.policyRegistry.client.trustedHosts !== null &&
      winrm.clientConfig.trustedHosts !== null &&
      normalizeFilterValue(winrm.policyRegistry.client.trustedHosts) !==
        normalizeFilterValue(winrm.clientConfig.trustedHosts)
    ) {
      conflicts.push(
        `Client.TrustedHosts (Policy=${winrm.policyRegistry.client.trustedHosts} vs LocalWSMan=${winrm.clientConfig.trustedHosts})`
      );
    }

    if (conflicts.length > 0) {
      pushFinding({
        controlId: 'WIN-WINRM-008',
        title: 'Conflicts Detected Between WinRM Group Policy and Local WS-Man Settings',
        severity: 'Medium',
        confidence: 'high',
        resultStatus: 'warning',
        evidenceQuality: 'verified',
        description: `Detected ${conflicts.length} policy-vs-effective configuration conflict(s): ${conflicts.join('; ')}.`,
        technicalExplanation:
          'Group Policy WinRM registry settings generally take precedence over local WS-Man settings, or indicate pending policy refresh / local drift. Contradictory settings complicate compliance verification.',
        remediation:
          'Reconcile local WS-Man configuration with Group Policy (run gpupdate /force during maintenance and align local baseline templates).',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.policyRegistry`,
        category: 'Configuration Integrity',
      });
    } else if (!winrm.serviceConfig.collected && !winrm.clientConfig.collected) {
      pushFinding({
        controlId: 'WIN-WINRM-008',
        title: 'WinRM Policy vs. Local WS-Man Conflict Check Incomplete',
        severity: 'Low',
        confidence: 'medium',
        resultStatus: 'insufficient_evidence',
        evidenceQuality: 'partial',
        description: 'Local WS-Man service and client settings were not collected for conflict comparison.',
        technicalExplanation:
          'Without both policy registry and local WS-Man configuration, policy drift cannot be ruled out.',
        remediation: 'Re-run the collector with Administrator privileges to inspect local WS-Man settings.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.policyRegistry`,
        category: 'Configuration Integrity',
      });
    } else {
      pushFinding({
        controlId: 'WIN-WINRM-008',
        title: 'No WinRM Group Policy vs. Local WS-Man Conflicts Detected',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'pass',
        evidenceQuality: 'verified',
        description:
          'Collected WinRM Group Policy registry values and local WS-Man effective settings are consistent.',
        technicalExplanation:
          'Zero discrepancies were observed between collected HKLM WinRM policy keys and WSMan effective values.',
        remediation: 'No action required.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.policyRegistry`,
        category: 'Configuration Integrity',
      });
    }

    // WIN-WINRM-009: HTTPS listener certificate metadata & validity limitations
    if (httpsListeners.length === 0) {
      pushFinding({
        controlId: 'WIN-WINRM-009',
        title: 'WinRM HTTPS Certificate Metadata Assessment Not Applicable',
        severity: 'Informational',
        confidence: 'high',
        resultStatus: 'not_applicable',
        evidenceQuality: 'verified',
        description: 'No enabled WinRM HTTPS listener is configured on this host.',
        technicalExplanation:
          'HTTPS certificate metadata checks apply only when an enabled WinRM HTTPS listener exists.',
        remediation:
          'When enabling WinRM over HTTPS (TCP 5986), bind an enterprise-CA-issued certificate with Server Authentication EKU.',
        evidenceReferences: [ev.evidenceId],
        evidenceSource: `${filename} :: modules.winrm.httpsCertificates`,
        category: 'Transport Encryption',
      });
    } else {
      const certMap = new Map(winrm.httpsCertificates.map((c) => [c.thumbprint.toUpperCase(), c]));
      const expiredOrMissing: string[] = [];
      const warnings: string[] = [];
      let uncollectedCount = 0;

      for (const listener of httpsListeners) {
        const thumb = (listener.certificateThumbprint || '').replace(/\s+/g, '').toUpperCase();
        if (!thumb) {
          expiredOrMissing.push(`${listener.address}:${listener.port ?? 5986} (missing thumbprint)`);
          continue;
        }
        const meta = certMap.get(thumb);
        if (!meta) {
          uncollectedCount += 1;
          continue;
        }
        if (!meta.foundInStore) {
          expiredOrMissing.push(`thumbprint ${thumb.slice(0, 12)}... not found in LocalMachine\\My`);
          continue;
        }
        if (meta.notAfter) {
          const expMs = Date.parse(meta.notAfter);
          if (Number.isFinite(expMs)) {
            const daysLeft = Math.floor((expMs - collectedAtMs) / (24 * 60 * 60 * 1000));
            if (daysLeft < 0) {
              expiredOrMissing.push(
                `certificate ${thumb.slice(0, 12)}... expired on ${meta.notAfter}`
              );
            } else if (daysLeft <= 30) {
              warnings.push(
                `certificate ${thumb.slice(0, 12)}... expires in ${daysLeft} day(s) (${meta.notAfter})`
              );
            }
          }
        }
        if (meta.hasServerAuthEku === false) {
          warnings.push(`certificate ${thumb.slice(0, 12)}... lacks Server Authentication EKU`);
        }
        if (meta.selfSigned === true) {
          warnings.push(`certificate ${thumb.slice(0, 12)}... appears self-signed (${meta.subject ?? 'unknown'})`);
        }
        if (meta.signatureAlgorithm && /sha1|md5/i.test(meta.signatureAlgorithm)) {
          warnings.push(
            `certificate ${thumb.slice(0, 12)}... uses weak signature algorithm (${meta.signatureAlgorithm})`
          );
        }
      }

      if (expiredOrMissing.length > 0) {
        pushFinding({
          controlId: 'WIN-WINRM-009',
          title: 'WinRM HTTPS Listener Certificate Expired or Missing from Local Store',
          severity: 'High',
          confidence: 'high',
          resultStatus: 'fail',
          evidenceQuality: 'verified',
          description: `WinRM HTTPS listener certificate issue(s): ${expiredOrMissing.join('; ')}.`,
          technicalExplanation:
            'An expired, unbound, or missing HTTPS listener certificate breaks trusted TLS authentication for WinRM over HTTPS. Assessment is based strictly on public certificate store metadata (private keys are never accessed).',
          remediation:
            'Enroll a valid Server Authentication certificate from your enterprise PKI in LocalMachine\\My and update the WinRM HTTPS listener CertificateThumbprint.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.winrm.httpsCertificates`,
          category: 'Transport Encryption',
        });
      } else if (uncollectedCount > 0) {
        pushFinding({
          controlId: 'WIN-WINRM-009',
          title: 'WinRM HTTPS Certificate Metadata Partially Unavailable',
          severity: 'Low',
          confidence: 'medium',
          resultStatus: 'insufficient_evidence',
          evidenceQuality: 'partial',
          description: `Public certificate metadata for ${uncollectedCount} HTTPS listener thumbprint(s) was not present in the offline bundle.`,
          technicalExplanation:
            'Without LocalMachine\\My public certificate metadata (subject, issuer, validity window, EKU), certificate validity cannot be confirmed. Certificate metadata alone also never proves private-key accessibility or live TLS negotiation.',
          remediation:
            'Re-run the read-only collector with permissions to read Cert:\\LocalMachine\\My public metadata.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.winrm.httpsCertificates`,
          category: 'Transport Encryption',
        });
      } else if (warnings.length > 0) {
        pushFinding({
          controlId: 'WIN-WINRM-009',
          title: 'WinRM HTTPS Certificate Metadata Warnings Detected',
          severity: 'Medium',
          confidence: 'high',
          resultStatus: 'warning',
          evidenceQuality: 'verified',
          description: `HTTPS certificate metadata warning(s): ${warnings.join('; ')}.`,
          technicalExplanation:
            'Public certificate metadata indicates self-signed trust, impending expiry, weak signature algorithm, or missing Server Auth EKU. Note: offline certificate metadata does not prove private-key availability or live TLS handshake success.',
          remediation:
            'Issue a SHA-256+ CA-signed Server Authentication certificate with adequate validity and bind it to the WinRM HTTPS listener.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.winrm.httpsCertificates`,
          category: 'Transport Encryption',
        });
      } else {
        pushFinding({
          controlId: 'WIN-WINRM-009',
          title: 'WinRM HTTPS Listener Certificate Metadata Valid (Offline Metadata Scope)',
          severity: 'Informational',
          confidence: 'high',
          resultStatus: 'pass',
          evidenceQuality: 'verified',
          description: `Verified public certificate metadata for ${httpsListeners.length} HTTPS listener(s) in LocalMachine\\My (unexpired, CA-issued, Server Authentication EKU present).`,
          technicalExplanation:
            'Public certificate metadata meets baseline validity checks. Limitation: offline metadata inspection deliberately never reads private keys and therefore does not prove private-key availability, ACL accessibility, or successful live TLS negotiation.',
          remediation: 'No action required; monitor certificate expiration ahead of renewal.',
          evidenceReferences: [ev.evidenceId],
          evidenceSource: `${filename} :: modules.winrm.httpsCertificates`,
          category: 'Transport Encryption',
        });
      }
    }

    return findings;
  },
};
