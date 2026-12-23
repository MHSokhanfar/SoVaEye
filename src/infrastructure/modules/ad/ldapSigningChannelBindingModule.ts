import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  buildAdSectionEvidence,
  parseAndValidateAdOfflineBundle,
  type AdBundleDomainControllerMetadata,
  type AdBundleDomainMetadata,
  type AdBundleExecutionContextMetadata,
  type AdBundleScopeMetadata,
  type AdEnvironmentSupportResult,
  type ValidatedAdBundleEnvelope,
} from './bundleSchema.ts';

export const AD_LDAP_HARDENING_MODULE_ID = 'ad_ldap_signing_channel_binding';
export const AD_LDAP_HARDENING_EVIDENCE_ID = 'ad_dc_ldap_settings';

export interface NormalizedLdapsCertMetadata {
  readonly thumbprint: string;
  readonly subject: string | null;
  readonly issuer: string | null;
  readonly notBefore: string | null;
  readonly notAfter: string | null;
  readonly selfSigned: boolean | null;
  readonly hasServerAuthEku: boolean | null;
  readonly signatureAlgorithm: string | null;
}

export interface NormalizedAdLdapHardeningEvidence {
  readonly status: string;
  readonly executedOnDc: boolean;
  readonly ntdsRegistry: {
    readonly collected: boolean;
    readonly ldapServerIntegrity: number | null;
    readonly ldapEnforceChannelBinding: number | null;
  };
  readonly gpoDomainControllerPolicy: {
    readonly collected: boolean;
    readonly ldapServerIntegrity: number | null;
    readonly ldapEnforceChannelBinding: number | null;
  };
  readonly dsHeuristics: string | null;
  readonly anonymousLdapAllowed: boolean | null;
  readonly ldapsCertificates: readonly NormalizedLdapsCertMetadata[];
  readonly ldapAuditDiagnostics: {
    readonly collected: boolean;
    readonly ldapInterfaceEvents: number | null;
    readonly fieldEngineering: number | null;
  };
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

function asNullableStr(v: unknown, maxLen = 200): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asStr(v: unknown, fallback = 'Unknown', maxLen = 128): string {
  return asNullableStr(v, maxLen) ?? fallback;
}

export function normalizeAdLdapHardeningEvidence(
  rawSection: Record<string, unknown>
): NormalizedAdLdapHardeningEvidence {
  const ntds = asRecord(rawSection.ntdsRegistry);
  const gpo = asRecord(rawSection.gpoDomainControllerPolicy);
  const diag = asRecord(rawSection.ldapAuditDiagnostics);
  const rawCerts = Array.isArray(rawSection.ldapsCertificates) ? rawSection.ldapsCertificates : [];

  const ldapsCertificates: NormalizedLdapsCertMetadata[] = rawCerts
    .filter((c) => c && typeof c === 'object' && !Array.isArray(c))
    .slice(0, 20)
    .map((c) => {
      const r = c as Record<string, unknown>;
      return {
        thumbprint: asStr(r.thumbprint, '', 128).toUpperCase(),
        subject: asNullableStr(r.subject, 256),
        issuer: asNullableStr(r.issuer, 256),
        notBefore: asNullableStr(r.notBefore, 64),
        notAfter: asNullableStr(r.notAfter, 64),
        selfSigned: asNullableBool(r.selfSigned),
        hasServerAuthEku: asNullableBool(r.hasServerAuthEku),
        signatureAlgorithm: asNullableStr(r.signatureAlgorithm, 64),
      };
    });

  const dsHeuristics = asNullableStr(rawSection.dsHeuristics, 64);
  let anonymousLdapAllowed = asNullableBool(rawSection.anonymousLdapAllowed);
  if (anonymousLdapAllowed === null && dsHeuristics !== null) {
    anonymousLdapAllowed = dsHeuristics.length >= 7 && dsHeuristics[6] === '2';
  }

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    executedOnDc: Boolean(rawSection.executedOnDc),
    ntdsRegistry: {
      collected: Boolean(ntds.collected),
      ldapServerIntegrity: asNullableInt(ntds.ldapServerIntegrity),
      ldapEnforceChannelBinding: asNullableInt(ntds.ldapEnforceChannelBinding),
    },
    gpoDomainControllerPolicy: {
      collected: Boolean(gpo.collected),
      ldapServerIntegrity: asNullableInt(gpo.ldapServerIntegrity),
      ldapEnforceChannelBinding: asNullableInt(gpo.ldapEnforceChannelBinding),
    },
    dsHeuristics,
    anonymousLdapAllowed,
    ldapsCertificates,
    ldapAuditDiagnostics: {
      collected: Boolean(diag.collected),
      ldapInterfaceEvents: asNullableInt(diag.ldapInterfaceEvents),
      fieldEngineering: asNullableInt(diag.fieldEngineering),
    },
  };
}

export const adLdapSigningChannelBindingModule: ExecutableAssessmentModule = {
  id: AD_LDAP_HARDENING_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateAdOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: AD_LDAP_HARDENING_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedAdBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.ldapHardening;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AD_LDAP_HARDENING_SECTION',
            stage: 'evidence_collection',
            message:
              'Active Directory offline evidence bundle does not contain a modules.ldapHardening section.',
            evidenceId: AD_LDAP_HARDENING_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildAdSectionEvidence({
      context,
      bundle,
      evidenceType: AD_LDAP_HARDENING_EVIDENCE_ID,
      sectionName: 'ldapHardening',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [AD_LDAP_HARDENING_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === AD_LDAP_HARDENING_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [AD_LDAP_HARDENING_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeAdLdapHardeningEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedLdapHardening: normalized,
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
    const ev = validated.normalizedEvidence.find(
      (e) => e.evidenceType === AD_LDAP_HARDENING_EVIDENCE_ID
    );
    if (!ev) return [];

    const content = asRecord(ev.content);
    const data = content.normalizedLdapHardening as NormalizedAdLdapHardeningEvidence;
    const scope = content.scope as AdBundleScopeMetadata | undefined;
    const execCtx = content.executionContext as AdBundleExecutionContextMetadata | undefined;
    const domain = content.domain as AdBundleDomainMetadata | undefined;
    const dc = content.domainController as AdBundleDomainControllerMetadata | undefined;
    const envSupport = content.environmentSupport as AdEnvironmentSupportResult | undefined;
    const filename = String(ev.sourceMetadata?.filename || 'ad-bundle.json');
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours || 0);
    const collectedAtIso = String(ev.collectedAt);
    const collectedAtMs = Date.parse(collectedAtIso) || Date.now();
    const sectionErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as Array<{ code?: string; message?: string; item?: string }>)
      : [];

    const findings: AssessmentControlFindingDraft[] = [];
    const push = (draft: {
      controlId: string;
      title: string;
      severity: AssessmentControlFindingDraft['severity'];
      resultStatus: AssessmentControlFindingDraft['resultStatus'];
      confidence: AssessmentControlFindingDraft['confidence'];
      evidenceQuality: AssessmentControlFindingDraft['evidenceQuality'];
      evidenceSource: string;
      technicalExplanation: string;
      riskAndImpact: string;
      remediationGuidance: string;
    }) => {
      findings.push({
        moduleId: AD_LDAP_HARDENING_MODULE_ID,
        controlId: draft.controlId,
        title: draft.title,
        severity: draft.severity,
        resultStatus: draft.resultStatus,
        evidenceReferences: [ev.evidenceId],
        evidenceSource: draft.evidenceSource,
        evidenceTimestamp: collectedAtIso,
        technicalExplanation: draft.technicalExplanation,
        riskAndImpact: draft.riskAndImpact,
        remediationGuidance: draft.remediationGuidance,
        confidence: draft.confidence,
        evidenceQuality: draft.evidenceQuality,
        benchmarkMapping: [
          'Microsoft ADV190023 / 2020 LDAP Channel Binding and LDAP Signing Requirements',
          'CIS Microsoft Windows Server Domain Controller Benchmark',
        ],
      });
    };

    const totalDcs = domain?.totalDomainControllers ?? scope?.totalDomainControllersInDomain;
    const dcCoverageNote = `Scope boundary: DC-local registry and LDAPS certificate telemetry applies ONLY to Domain Controller '${dc?.hostnameIdentifier || scope?.queriedDomainController || 'unknown'}'${
      totalDcs && totalDcs > 1
        ? ` (1 of ${totalDcs} Domain Controllers in domain ${domain?.dnsRoot || 'unknown'})`
        : ` in domain ${domain?.dnsRoot || 'unknown'}`
    }; this single-DC snapshot never proves forest-wide or multi-DC compliance, and never executes live LDAP/LDAPS probing or NTLM relay tests.`;

    const hasAnyEvidence =
      data.ntdsRegistry.collected ||
      data.gpoDomainControllerPolicy.collected ||
      data.dsHeuristics !== null ||
      data.anonymousLdapAllowed !== null ||
      data.ldapsCertificates.length > 0;

    // AD-LDAP-000: Non-DC execution / missing evidence / collection errors / staleness
    if (!hasAnyEvidence || data.status === 'unavailable') {
      push({
        controlId: 'AD-LDAP-000',
        title: 'Domain Controller LDAP Signing & Channel Binding Evidence Unavailable',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'missing',
        evidenceSource: `${filename} :: modules.ldapHardening`,
        technicalExplanation:
          !data.executedOnDc && !execCtx?.executedOnDomainController
            ? `Collector did not execute on a Domain Controller (executedOnDomainController=false), so local NTDS registry parameters and DC LDAPS store certificates could not be read. Missing DC evidence never evaluates as PASS. ${dcCoverageNote}`
            : `No LDAP signing, channel binding, dsHeuristics, or LDAPS certificate metadata was collected (status='${data.status}', errors=${sectionErrors.length}). Missing evidence never evaluates as PASS. ${dcCoverageNote}`,
        riskAndImpact:
          'Without DC-local NTDS parameters and directory dsHeuristics telemetry, exposure to unsigned LDAP and NTLM-to-LDAP relay attacks cannot be evaluated.',
        remediationGuidance:
          'Run collectors/ad/sovaeye-ad-collector.ps1 directly on each target Domain Controller with read access to HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters and Cert:\\LocalMachine\\My.',
      });
      return findings;
    }

    if (!data.executedOnDc || !data.ntdsRegistry.collected) {
      push({
        controlId: 'AD-LDAP-000',
        title: 'Collector Executed Outside Domain Controller — Local NTDS Registry Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.ldapHardening.ntdsRegistry`,
        technicalExplanation: `Local DC NTDS registry settings were not collected (executedOnDc=${String(data.executedOnDc)}, ntdsRegistry.collected=${String(data.ntdsRegistry.collected)}). Only directory-level / GPO fields present in the bundle can be assessed; uncollected DC-local controls are marked insufficient_evidence and never PASS. ${dcCoverageNote}`,
        riskAndImpact:
          'GPO intent alone does not guarantee effective local enforcement on every Domain Controller without verifying each DC NTDS registry.',
        remediationGuidance:
          'Execute collectors/ad/sovaeye-ad-collector.ps1 directly on each Domain Controller to collect local NTDS registry and LDAPS store certificate metadata.',
      });
    } else if (data.status === 'error' || sectionErrors.length > 0) {
      push({
        controlId: 'AD-LDAP-000',
        title: 'DC LDAP Hardening Collection Encountered Partial Errors',
        severity: 'Medium',
        resultStatus: 'collection_error',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.ldapHardening`,
        technicalExplanation: `Collector recorded ${sectionErrors.length} error(s) in ldapHardening: ${sectionErrors
          .slice(0, 3)
          .map((e) => `${e.code || 'ERROR'}: ${e.message || e.item || 'failed'}`)
          .join('; ')}. ${dcCoverageNote}`,
        riskAndImpact: 'Partial collection may leave individual LDAP hardening controls unverified.',
        remediationGuidance: 'Verify elevated local read access on the Domain Controller and re-run the collector.',
      });
    } else if (stale) {
      push({
        controlId: 'AD-LDAP-000',
        title: 'DC LDAP Evidence Bundle Exceeds 7-Day Freshness Window',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: collectedAt`,
        technicalExplanation: `Offline AD bundle is ${ageHours} hours old (collectedAt=${collectedAtIso}). ${dcCoverageNote}`,
        riskAndImpact: 'DC LDAP parameters or LDAPS certificates may have changed or expired since collection.',
        remediationGuidance: 'Collect a fresh read-only AD evidence bundle from the Domain Controller.',
      });
    }

    // AD-LDAP-001: LDAP Signing (LDAPServerIntegrity)
    const signingVal = data.ntdsRegistry.collected
      ? data.ntdsRegistry.ldapServerIntegrity
      : null;
    if (signingVal === null) {
      push({
        controlId: 'AD-LDAP-001',
        title: 'DC Local LDAP Signing (LDAPServerIntegrity) Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.ldapHardening.ntdsRegistry.ldapServerIntegrity`,
        technicalExplanation: `Local NTDS LDAPServerIntegrity registry value was not collected for DC '${dc?.hostnameIdentifier || 'unknown'}' (GPO value=${data.gpoDomainControllerPolicy.ldapServerIntegrity ?? 'uncollected'}). Missing local DC registry evidence never evaluates as PASS. ${dcCoverageNote}`,
        riskAndImpact:
          'Without verifying LDAPServerIntegrity=2 on the Domain Controller, unsigned simple/SASL LDAP binds and LDAP relay attacks cannot be ruled out.',
        remediationGuidance:
          'Set "Domain controller: LDAP server signing requirements" to "Require signing" (LDAPServerIntegrity=2) via Default Domain Controllers Policy and collect evidence directly on each DC.',
      });
    } else if (signingVal === 2) {
      push({
        controlId: 'AD-LDAP-001',
        title: 'Domain Controller Requires LDAP Signing (LDAPServerIntegrity = 2)',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.ldapHardening.ntdsRegistry.ldapServerIntegrity`,
        technicalExplanation: `Local NTDS parameter LDAPServerIntegrity=2 (Require signing) is enforced on DC '${dc?.hostnameIdentifier || 'unknown'}'. ${dcCoverageNote}`,
        riskAndImpact:
          'Requiring LDAP signing blocks unsigned LDAP binds and helps defend against NTLM-to-LDAP relay over TCP 389.',
        remediationGuidance: 'No action required on this DC; verify all other Domain Controllers in the domain.',
      });
    } else {
      push({
        controlId: 'AD-LDAP-001',
        title: `Domain Controller Does Not Require LDAP Signing (LDAPServerIntegrity = ${signingVal})`,
        severity: signingVal === 0 ? 'Critical' : 'High',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.ldapHardening.ntdsRegistry.ldapServerIntegrity`,
        technicalExplanation: `Local NTDS parameter LDAPServerIntegrity is ${signingVal} (${signingVal === 1 ? 'Negotiate signing (not mandatory)' : 'None'}). Mandatory signing requires LDAPServerIntegrity=2. ${dcCoverageNote}`,
        riskAndImpact:
          'Permitting unsigned LDAP connections allows attackers to relay NTLM authentication to LDAP on port 389 to modify AD objects, add RBCD descriptors, or elevate privileges.',
        remediationGuidance:
          'Audit Event ID 2889 for legacy unsigned LDAP clients, remediate them, and enforce "Domain controller: LDAP server signing requirements = Require signing" (LDAPServerIntegrity=2).',
      });
    }

    // AD-LDAP-002: LDAP Channel Binding (LdapEnforceChannelBinding)
    const cbtVal = data.ntdsRegistry.collected
      ? data.ntdsRegistry.ldapEnforceChannelBinding
      : null;
    if (cbtVal === null) {
      push({
        controlId: 'AD-LDAP-002',
        title: 'DC Local LDAP Channel Binding (LdapEnforceChannelBinding) Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.ldapHardening.ntdsRegistry.ldapEnforceChannelBinding`,
        technicalExplanation: `Local NTDS LdapEnforceChannelBinding registry value was not collected for DC '${dc?.hostnameIdentifier || 'unknown'}' (GPO value=${data.gpoDomainControllerPolicy.ldapEnforceChannelBinding ?? 'uncollected'}). Missing evidence never evaluates as PASS. ${dcCoverageNote}`,
        riskAndImpact:
          'Without verifying LdapEnforceChannelBinding=2, NTLM relay over LDAPS (TCP 636) cannot be ruled out.',
        remediationGuidance:
          'Configure LdapEnforceChannelBinding=2 (Always) on all Domain Controllers per Microsoft ADV190023.',
      });
    } else if (cbtVal === 2) {
      push({
        controlId: 'AD-LDAP-002',
        title: 'Domain Controller Enforces LDAP Channel Binding Always (LdapEnforceChannelBinding = 2)',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.ldapHardening.ntdsRegistry.ldapEnforceChannelBinding`,
        technicalExplanation: `Local NTDS parameter LdapEnforceChannelBinding=2 (Always) is enforced on DC '${dc?.hostnameIdentifier || 'unknown'}'. ${dcCoverageNote}`,
        riskAndImpact:
          'Mandatory LDAP channel binding binds NTLM authentication to the outer TLS session, mitigating NTLM relay to LDAPS.',
        remediationGuidance: 'No action required on this DC; verify all remaining Domain Controllers.',
      });
    } else if (cbtVal === 1) {
      push({
        controlId: 'AD-LDAP-002',
        title: 'Domain Controller LDAP Channel Binding Set to "When Supported" (LdapEnforceChannelBinding = 1)',
        severity: 'Medium',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.ldapHardening.ntdsRegistry.ldapEnforceChannelBinding`,
        technicalExplanation: `Local NTDS parameter LdapEnforceChannelBinding is 1 ("When supported"). Clients that omit channel binding tokens (CBT) are still permitted over LDAPS. ${dcCoverageNote}`,
        riskAndImpact:
          'Attackers relaying NTLM credentials from clients or protocols that omit CBT can still relay to LDAPS unless LdapEnforceChannelBinding=2 is enforced.',
        remediationGuidance:
          'Monitor Event ID 3039 for clients failing CBT validation, remediate legacy clients, and raise LdapEnforceChannelBinding to 2 (Always).',
      });
    } else {
      push({
        controlId: 'AD-LDAP-002',
        title: `Domain Controller LDAP Channel Binding Disabled (LdapEnforceChannelBinding = ${cbtVal})`,
        severity: 'High',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.ldapHardening.ntdsRegistry.ldapEnforceChannelBinding`,
        technicalExplanation: `Local NTDS parameter LdapEnforceChannelBinding is ${cbtVal} (Never). Channel binding tokens are not verified on LDAPS connections. ${dcCoverageNote}`,
        riskAndImpact:
          'Disabling LDAP channel binding leaves LDAPS (TCP 636) vulnerable to NTLM relay attacks even when LDAP signing is enforced on TCP 389.',
        remediationGuidance:
          'Deploy LdapEnforceChannelBinding=1 to audit Event ID 3039, then enforce LdapEnforceChannelBinding=2 (Always) across all Domain Controllers.',
      });
    }

    // AD-LDAP-003: Anonymous LDAP bind restriction (dsHeuristics 7th char != '2')
    if (data.anonymousLdapAllowed === null && data.dsHeuristics === null) {
      push({
        controlId: 'AD-LDAP-003',
        title: 'Directory Service dsHeuristics / Anonymous LDAP Setting Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.ldapHardening.dsHeuristics`,
        technicalExplanation: `CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration dsHeuristics attribute was not collected. Missing evidence never evaluates as PASS. ${dcCoverageNote}`,
        riskAndImpact: 'Cannot verify whether anonymous LDAP directory queries are prohibited.',
        remediationGuidance: 'Ensure collector has read access to the Configuration partition Directory Service object.',
      });
    } else if (data.anonymousLdapAllowed === true) {
      push({
        controlId: 'AD-LDAP-003',
        title: 'Anonymous LDAP Directory Operations Permitted (dsHeuristics 7th Character = 2)',
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.ldapHardening.dsHeuristics`,
        technicalExplanation: `Configuration partition dsHeuristics='${data.dsHeuristics ?? '2'}' has the 7th character set to '2', explicitly enabling anonymous LDAP read operations beyond RootDSE. ${dcCoverageNote}`,
        riskAndImpact:
          'Permitting anonymous LDAP binds allows unauthenticated network users to enumerate Active Directory accounts, groups, and topology.',
        remediationGuidance:
          'Clear the 7th character of dsHeuristics (set to 0) on CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration and verify anonymous binds are rejected.',
      });
    } else {
      push({
        controlId: 'AD-LDAP-003',
        title: 'Anonymous LDAP Directory Operations Disabled (dsHeuristics Verified)',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.ldapHardening.dsHeuristics`,
        technicalExplanation: `Directory Service dsHeuristics='${data.dsHeuristics ?? '(unset/default)'}' does not enable anonymous LDAP operations (anonymousLdapAllowed=false). ${dcCoverageNote}`,
        riskAndImpact: 'Blocking anonymous LDAP operations restricts directory reconnaissance to authenticated principals.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-LDAP-004: LDAPS Public Certificate Metadata Validation (explicitly notes offline public metadata only)
    if (!data.executedOnDc) {
      push({
        controlId: 'AD-LDAP-004',
        title: 'DC LDAPS Certificate Store Metadata Uncollected (Non-DC Execution)',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.ldapHardening.ldapsCertificates`,
        technicalExplanation: `Local DC certificate store (Cert:\\LocalMachine\\My) was not inspected because collector did not run on a Domain Controller. ${dcCoverageNote}`,
        riskAndImpact: 'Cannot verify whether a valid non-expired Server Authentication certificate is available for LDAPS.',
        remediationGuidance: 'Run the collector directly on each Domain Controller to inspect public LDAPS certificate metadata.',
      });
    } else if (data.ldapsCertificates.length === 0) {
      push({
        controlId: 'AD-LDAP-004',
        title: 'No Server Authentication LDAPS Certificate Found in DC LocalMachine\\My Store',
        severity: 'High',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.ldapHardening.ldapsCertificates`,
        technicalExplanation: `Zero certificates with Server Authentication EKU (1.3.6.1.5.5.7.3.1) were found in Cert:\\LocalMachine\\My on DC '${dc?.hostnameIdentifier || 'unknown'}'. Note: offline metadata inspection checks public certificate store entries only (zero private keys collected) and does not perform a live TCP 636 handshake. ${dcCoverageNote}`,
        riskAndImpact:
          'Without a valid LDAPS server certificate, Domain Controllers cannot serve LDAPS (TCP 636) or StartTLS, forcing clients onto plaintext LDAP.',
        remediationGuidance:
          'Enroll a Domain Controller Authentication / Kerberos Authentication certificate from an enterprise CA into LocalMachine\\My and verify LDAPS service binding.',
      });
    } else {
      const validCerts = data.ldapsCertificates.filter((c) => {
        const expMs = c.notAfter ? Date.parse(c.notAfter) : NaN;
        const notExpired = !Number.isNaN(expMs) && expMs > collectedAtMs;
        const weakSig = Boolean(c.signatureAlgorithm && /sha1|md5/i.test(c.signatureAlgorithm));
        return notExpired && c.hasServerAuthEku !== false && !weakSig;
      });
      const expiredCerts = data.ldapsCertificates.filter((c) => {
        const expMs = c.notAfter ? Date.parse(c.notAfter) : NaN;
        return !Number.isNaN(expMs) && expMs <= collectedAtMs;
      });
      const selfSignedOnly = validCerts.length > 0 && validCerts.every((c) => c.selfSigned === true);
      const expiringSoon = validCerts.every((c) => {
        const expMs = c.notAfter ? Date.parse(c.notAfter) : NaN;
        return !Number.isNaN(expMs) && expMs - collectedAtMs < 30 * 24 * 60 * 60 * 1000;
      });

      if (validCerts.length === 0) {
        push({
          controlId: 'AD-LDAP-004',
          title: 'All Collected DC LDAPS Certificates Are Expired or Use Weak Signature Algorithms',
          severity: 'High',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.ldapHardening.ldapsCertificates`,
          technicalExplanation: `Found ${data.ldapsCertificates.length} Server Auth certificate(s) on DC '${dc?.hostnameIdentifier || 'unknown'}' (expired=${expiredCerts.length}), with 0 valid SHA-256+ non-expired candidates. Offline metadata checks public fields only and does not prove private-key access or live TCP 636 negotiation. ${dcCoverageNote}`,
          riskAndImpact:
            'Expired or SHA-1 LDAPS certificates break TLS validation and push clients toward unsigned LDAP or insecure trust overrides.',
          remediationGuidance:
            'Renew and auto-enroll a SHA-256+ enterprise CA Domain Controller certificate and remove expired certificates.',
        });
      } else if (selfSignedOnly || expiringSoon) {
        push({
          controlId: 'AD-LDAP-004',
          title: selfSignedOnly
            ? 'DC LDAPS Certificate Appears Self-Signed (Enterprise CA Recommended)'
            : 'DC LDAPS Certificate Expiring Within 30 Days',
          severity: 'Medium',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.ldapHardening.ldapsCertificates`,
          technicalExplanation: `Valid Server Auth certificate(s) present (${validCerts.length}), but ${
            selfSignedOnly
              ? 'all valid certificates appear self-signed rather than enterprise CA-issued'
              : 'all valid certificates expire within 30 days of bundle collection'
          }. Offline metadata evaluates public X.509 properties only and does not verify private-key access or live TCP 636 handshake. ${dcCoverageNote}`,
          riskAndImpact:
            'Self-signed or soon-expiring certificates risk LDAPS outages and client certificate verification failures.',
          remediationGuidance:
            'Enroll an enterprise PKI certificate with auto-enrollment enabled and verify LDAPS handshake from a domain client.',
        });
      } else {
        push({
          controlId: 'AD-LDAP-004',
          title: `Valid Enterprise LDAPS Public Certificate Metadata Present (${validCerts.length})`,
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.ldapHardening.ldapsCertificates`,
          technicalExplanation: `Found ${validCerts.length} non-expired, CA-issued, SHA-256+ Server Auth certificate(s) in LocalMachine\\My (e.g., subject='${validCerts[0].subject ?? 'unknown'}', expires='${validCerts[0].notAfter ?? 'unknown'}'). Note: offline bundle checks public X.509 metadata only and does not verify private-key binding or live TCP 636 TLS handshake. ${dcCoverageNote}`,
          riskAndImpact: 'Valid CA-issued certificates support encrypted LDAPS transport.',
          remediationGuidance: 'No action required; verify live TCP 636 handshake via change control when rotating certificates.',
        });
      }
    }

    // AD-LDAP-005: DC Local NTDS Registry vs Default Domain Controllers Policy GPO Drift
    const gpo = data.gpoDomainControllerPolicy;
    if (!gpo.collected || !data.ntdsRegistry.collected) {
      push({
        controlId: 'AD-LDAP-005',
        title: 'DC Local Registry vs Default Domain Controllers Policy GPO Cross-Check Unavailable',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.ldapHardening.gpoDomainControllerPolicy`,
        technicalExplanation: `Cannot compare local DC NTDS registry (collected=${String(data.ntdsRegistry.collected)}) against Default Domain Controllers Policy GPO (collected=${String(gpo.collected)}). ${dcCoverageNote}`,
        riskAndImpact: 'Policy drift between Domain Controllers OU GPO and local DC registry cannot be confirmed.',
        remediationGuidance: 'Run the collector on a Domain Controller with RSAT GroupPolicy module installed.',
      });
    } else {
      const drifts: string[] = [];
      if (
        gpo.ldapServerIntegrity !== null &&
        data.ntdsRegistry.ldapServerIntegrity !== null &&
        gpo.ldapServerIntegrity !== data.ntdsRegistry.ldapServerIntegrity
      ) {
        drifts.push(
          `LDAPServerIntegrity (LocalDC=${data.ntdsRegistry.ldapServerIntegrity} vs GPO=${gpo.ldapServerIntegrity})`
        );
      }
      if (
        gpo.ldapEnforceChannelBinding !== null &&
        data.ntdsRegistry.ldapEnforceChannelBinding !== null &&
        gpo.ldapEnforceChannelBinding !== data.ntdsRegistry.ldapEnforceChannelBinding
      ) {
        drifts.push(
          `LdapEnforceChannelBinding (LocalDC=${data.ntdsRegistry.ldapEnforceChannelBinding} vs GPO=${gpo.ldapEnforceChannelBinding})`
        );
      }

      if (drifts.length > 0) {
        push({
          controlId: 'AD-LDAP-005',
          title: 'Configuration Drift Between DC Local NTDS Registry and Default Domain Controllers Policy GPO',
          severity: 'Medium',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.ldapHardening.gpoDomainControllerPolicy`,
          technicalExplanation: `Local NTDS registry differs from Default Domain Controllers Policy GPO: ${drifts.join('; ')}. ${dcCoverageNote}`,
          riskAndImpact:
            'GPO-to-registry drift indicates failed Group Policy processing, local registry overrides, or conflicting GPOs linked to the Domain Controllers OU.',
          remediationGuidance:
            'Run gpresult /r on the Domain Controller, resolve conflicting GPOs linked to OU=Domain Controllers, and standardize LDAP hardening via GPO.',
        });
      } else {
        push({
          controlId: 'AD-LDAP-005',
          title: 'DC Local NTDS LDAP Settings Consistent with Default Domain Controllers Policy GPO',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.ldapHardening.gpoDomainControllerPolicy`,
          technicalExplanation: `Local NTDS LDAP parameters match Default Domain Controllers Policy GPO settings with zero detected drift. ${dcCoverageNote}`,
          riskAndImpact: 'Consistent local and GPO state indicates reliable Domain Controller policy application.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-LDAP-006: LDAP Signing / Channel Binding Diagnostic Audit Logging
    const diag = data.ldapAuditDiagnostics;
    if (!diag.collected) {
      push({
        controlId: 'AD-LDAP-006',
        title: 'DC LDAP Diagnostic Audit Logging State Uncollected',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.ldapHardening.ldapAuditDiagnostics`,
        technicalExplanation: `NTDS Diagnostics (16 LDAP Interface Events) registry settings were not collected. ${dcCoverageNote}`,
        riskAndImpact: 'Cannot verify whether Event ID 2889 / 3039 unsigned LDAP & channel binding diagnostics are enabled.',
        remediationGuidance: 'Collect NTDS\\Diagnostics registry metadata directly on the Domain Controller.',
      });
    } else if ((diag.ldapInterfaceEvents ?? 0) < 2 && (signingVal !== 2 || cbtVal !== 2)) {
      push({
        controlId: 'AD-LDAP-006',
        title: 'LDAP Interface Diagnostic Logging (Event ID 2889) Disabled While Hardening Incomplete',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.ldapHardening.ldapAuditDiagnostics`,
        technicalExplanation: `NTDS Diagnostics "16 LDAP Interface Events" is ${diag.ldapInterfaceEvents ?? 0} (<2) while LDAP signing (${signingVal ?? '?'}) or channel binding (${cbtVal ?? '?'}) is not yet strictly enforced. ${dcCoverageNote}`,
        riskAndImpact:
          'Without LDAP Interface Events >= 2, administrators cannot identify legacy unsigned LDAP clients (Event ID 2889) prior to enforcing signing.',
        remediationGuidance:
          'Set HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Diagnostics\\"16 LDAP Interface Events" = 2 during hardening rollouts to capture Event ID 2889.',
      });
    } else {
      push({
        controlId: 'AD-LDAP-006',
        title: 'DC LDAP Diagnostic Logging Posture Acceptable',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.ldapHardening.ldapAuditDiagnostics`,
        technicalExplanation: `NTDS Diagnostics "16 LDAP Interface Events"=${diag.ldapInterfaceEvents ?? 0} alongside enforced LDAP signing/channel binding posture. ${dcCoverageNote}`,
        riskAndImpact: 'Adequate diagnostic visibility for LDAP hardening posture.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-LDAP-007: Domain Controller OS Lifecycle, Core Directory Services & Replication Health
    const repl = dc?.replicationSummary;
    const replFailing = Boolean(repl?.collected && (repl.failingPartnerCount ?? 0) > 0);
    const serviceDegraded =
      (dc?.ntdsServiceStatus !== null &&
        dc?.ntdsServiceStatus !== undefined &&
        dc.ntdsServiceStatus.toLowerCase() !== 'running') ||
      dc?.sysvolReady === false ||
      dc?.netlogonReady === false;

    if (envSupport?.isKnownEolDc || replFailing || serviceDegraded) {
      const problems: string[] = [];
      if (envSupport?.isKnownEolDc) {
        problems.push(
          `Domain Controller runs End-of-Life OS (${envSupport.dcDisplayName}, Build ${dc?.buildNumber ?? '?'})`
        );
      }
      if (replFailing) {
        problems.push(
          `AD replication reports ${repl?.failingPartnerCount} failing partner(s) out of ${repl?.partnerCount ?? '?'}`
        );
      }
      if (serviceDegraded) {
        problems.push(
          `Core DC service degraded (NTDS=${dc?.ntdsServiceStatus ?? '?'}, SYSVOL=${String(dc?.sysvolReady)}, NETLOGON=${String(dc?.netlogonReady)})`
        );
      }
      push({
        controlId: 'AD-LDAP-007',
        title: 'Domain Controller OS Lifecycle or Replication Health Requires Remediation',
        severity: envSupport?.isKnownEolDc ? 'High' : 'Medium',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: domainController`,
        technicalExplanation: `${problems.join('; ')}. ${envSupport?.supportNote || ''} ${dcCoverageNote}`,
        riskAndImpact:
          'End-of-Life Domain Controllers no longer receive security updates for Kerberos/LDAP/Netlogon vulnerabilities, and failing replication prevents consistent security policy and revocation convergence.',
        remediationGuidance:
          'Decommission End-of-Life Domain Controllers in favor of Windows Server 2022/2025, raise Domain/Forest Functional Levels, and resolve AD replication partner failures.',
      });
    } else if (envSupport?.dcLifecycle === 'extended_or_eos') {
      push({
        controlId: 'AD-LDAP-007',
        title: `Domain Controller Running Extended-Support OS (${envSupport.dcDisplayName})`,
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: domainController`,
        technicalExplanation: `${envSupport.supportNote} NTDS=${dc?.ntdsServiceStatus ?? 'uncollected'}, SYSVOL=${String(dc?.sysvolReady)}, NETLOGON=${String(dc?.netlogonReady)}. ${dcCoverageNote}`,
        riskAndImpact:
          'Extended-support Domain Controllers approach end-of-life and lack newer Kerberos/TLS/Credential Guard hardening features.',
        remediationGuidance: 'Plan phased migration to Windows Server 2022 or Windows Server 2025 Domain Controllers.',
      });
    } else if (dc && dc.buildNumber > 0) {
      push({
        controlId: 'AD-LDAP-007',
        title: `Domain Controller OS Supported (${envSupport?.dcDisplayName || dc.osCaption}) & Core Services Healthy`,
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: domainController`,
        technicalExplanation: `DC '${dc.hostnameIdentifier}' runs ${envSupport?.dcDisplayName || dc.osCaption} (Build ${dc.buildNumber}${dc.ubr !== null ? `.${dc.ubr}` : ''}), NTDS=${dc.ntdsServiceStatus ?? 'n/a'}, SYSVOL=${String(dc.sysvolReady)}, NETLOGON=${String(dc.netlogonReady)}, replication failing partners=${repl?.collected ? String(repl.failingPartnerCount ?? 0) : 'not collected'}. ${dcCoverageNote}`,
        riskAndImpact: 'Supported Domain Controller OS and healthy core directory services sustain timely security updates and policy replication.',
        remediationGuidance: 'No action required.',
      });
    } else {
      push({
        controlId: 'AD-LDAP-007',
        title: 'Domain Controller OS Lifecycle Metadata Uncollected',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: domainController`,
        technicalExplanation: `Domain Controller OS build number was not collected. ${dcCoverageNote}`,
        riskAndImpact: 'Cannot confirm whether the queried Domain Controller runs a supported Windows Server build.',
        remediationGuidance: 'Run the collector directly on the Domain Controller to capture OS build and replication metadata.',
      });
    }

    return findings;
  },
};
