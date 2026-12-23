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

export const WIN_SMB_MODULE_ID = 'win_smb_protocol_signing';
export const WIN_SMB_SERVER_EVIDENCE_ID = 'win_smb_server_config';
export const WIN_SMB_CLIENT_EVIDENCE_ID = 'win_smb_client_config';

export interface NormalizedSmbServerConfig {
  readonly cmdletAvailable: boolean;
  readonly cmdletCollected: boolean;
  readonly effective: {
    readonly enableSmb1Protocol: boolean | null;
    readonly enableSmb2Protocol: boolean | null;
    readonly requireSecuritySignature: boolean | null;
    readonly enableSecuritySignature: boolean | null;
    readonly encryptData: boolean | null;
    readonly rejectUnencryptedAccess: boolean | null;
    readonly auditSmb1Access: boolean | null;
  };
  readonly registry: {
    readonly requireSecuritySignature: number | null;
    readonly enableSecuritySignature: number | null;
    readonly smb1: number | null;
    readonly encryptData: number | null;
    readonly restrictNullSessAccess: number | null;
  };
  readonly smb1FeatureState: string;
  readonly smb1DriverStart: number | null;
}

export interface NormalizedSmbClientConfig {
  readonly cmdletAvailable: boolean;
  readonly cmdletCollected: boolean;
  readonly effective: {
    readonly requireSecuritySignature: boolean | null;
    readonly enableSecuritySignature: boolean | null;
    readonly allowInsecureGuestAuth: boolean | null;
    readonly requireEncryption: boolean | null;
  };
  readonly registry: {
    readonly requireSecuritySignature: number | null;
    readonly enableSecuritySignature: number | null;
    readonly allowInsecureGuestAuth: number | null;
  };
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asStr(v: unknown, fallback = 'Unknown', maxLen = 64): string {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : fallback;
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function normalizeSmbServer(rawSection: Record<string, unknown>): NormalizedSmbServerConfig {
  const srv = asRecord(rawSection.server);
  const eff = asRecord(srv.effective);
  const reg = asRecord(srv.registry);

  return {
    cmdletAvailable: Boolean(srv.cmdletAvailable),
    cmdletCollected: Boolean(srv.cmdletCollected),
    effective: {
      enableSmb1Protocol: asNullableBool(eff.enableSmb1Protocol),
      enableSmb2Protocol: asNullableBool(eff.enableSmb2Protocol),
      requireSecuritySignature: asNullableBool(eff.requireSecuritySignature),
      enableSecuritySignature: asNullableBool(eff.enableSecuritySignature),
      encryptData: asNullableBool(eff.encryptData),
      rejectUnencryptedAccess: asNullableBool(eff.rejectUnencryptedAccess),
      auditSmb1Access: asNullableBool(eff.auditSmb1Access),
    },
    registry: {
      requireSecuritySignature: asNullableInt(reg.requireSecuritySignature),
      enableSecuritySignature: asNullableInt(reg.enableSecuritySignature),
      smb1: asNullableInt(reg.smb1),
      encryptData: asNullableInt(reg.encryptData),
      restrictNullSessAccess: asNullableInt(reg.restrictNullSessAccess),
    },
    smb1FeatureState: asStr(rawSection.smb1FeatureState ?? srv.smb1FeatureState, 'Unknown', 48),
    smb1DriverStart: asNullableInt(rawSection.smb1DriverStart ?? srv.smb1DriverStart),
  };
}

function normalizeSmbClient(rawSection: Record<string, unknown>): NormalizedSmbClientConfig {
  const cli = asRecord(rawSection.client);
  const eff = asRecord(cli.effective);
  const reg = asRecord(cli.registry);

  return {
    cmdletAvailable: Boolean(cli.cmdletAvailable),
    cmdletCollected: Boolean(cli.cmdletCollected),
    effective: {
      requireSecuritySignature: asNullableBool(eff.requireSecuritySignature),
      enableSecuritySignature: asNullableBool(eff.enableSecuritySignature),
      allowInsecureGuestAuth: asNullableBool(eff.allowInsecureGuestAuth),
      requireEncryption: asNullableBool(eff.requireEncryption),
    },
    registry: {
      requireSecuritySignature: asNullableInt(reg.requireSecuritySignature),
      enableSecuritySignature: asNullableInt(reg.enableSecuritySignature),
      allowInsecureGuestAuth: asNullableInt(reg.allowInsecureGuestAuth),
    },
  };
}

function intFlagToBool(v: number | null): boolean | null {
  if (v === null) return null;
  if (v === 0) return false;
  if (v === 1) return true;
  return null;
}

export const windowsSmbProtocolSigningModule: ExecutableAssessmentModule = {
  id: WIN_SMB_MODULE_ID,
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
            evidenceId: WIN_SMB_SERVER_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.smb;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_SMB_SECTION',
            stage: 'evidence_collection',
            message:
              'Windows offline evidence bundle does not contain a modules.smb section (requires collector v1.1.0+).',
            evidenceId: WIN_SMB_SERVER_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const smbRecord = rawSection as Record<string, unknown>;
    const serverObj = asRecord(smbRecord.server);
    const clientObj = asRecord(smbRecord.client);

    const evidence = [];
    const providedEvidenceSpecIds: string[] = [];
    const errors: AssessmentCollectionError[] = [];

    if (Object.keys(serverObj).length > 0) {
      const serverBuilt = buildWindowsSectionEvidence({
        context,
        bundle,
        evidenceType: WIN_SMB_SERVER_EVIDENCE_ID,
        sectionName: 'smb',
        sectionData: {
          status: smbRecord.status ?? 'ok',
          server: serverObj,
          smb1FeatureState: smbRecord.smb1FeatureState ?? serverObj.smb1FeatureState ?? 'Unknown',
          smb1DriverStart: smbRecord.smb1DriverStart ?? serverObj.smb1DriverStart ?? null,
        },
      });
      evidence.push(serverBuilt.evidence);
      providedEvidenceSpecIds.push(WIN_SMB_SERVER_EVIDENCE_ID);
      errors.push(...serverBuilt.collectionErrors);
    } else {
      errors.push({
        code: 'MISSING_SMB_SERVER_SECTION',
        stage: 'evidence_collection',
        message: 'modules.smb.server is missing or empty in the Windows evidence bundle.',
        evidenceId: WIN_SMB_SERVER_EVIDENCE_ID,
        recoverable: true,
        timestamp: bundle.collectedAt,
      });
    }

    if (Object.keys(clientObj).length > 0) {
      const clientBuilt = buildWindowsSectionEvidence({
        context,
        bundle,
        evidenceType: WIN_SMB_CLIENT_EVIDENCE_ID,
        sectionName: 'smb',
        sectionData: {
          status: smbRecord.status ?? 'ok',
          client: clientObj,
        },
      });
      evidence.push(clientBuilt.evidence);
      providedEvidenceSpecIds.push(WIN_SMB_CLIENT_EVIDENCE_ID);
      // Avoid duplicating identical smb section bundle errors
      if (errors.length === 0) {
        errors.push(...clientBuilt.collectionErrors);
      }
    } else {
      errors.push({
        code: 'MISSING_SMB_CLIENT_SECTION',
        stage: 'evidence_collection',
        message: 'modules.smb.client is missing or empty in the Windows evidence bundle.',
        evidenceId: WIN_SMB_CLIENT_EVIDENCE_ID,
        recoverable: true,
        timestamp: bundle.collectedAt,
      });
    }

    return {
      evidence,
      providedEvidenceSpecIds,
      errors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const serverEv = batch.evidence.find((e) => e.evidenceType === WIN_SMB_SERVER_EVIDENCE_ID);
    const clientEv = batch.evidence.find((e) => e.evidenceType === WIN_SMB_CLIENT_EVIDENCE_ID);
    const missing: string[] = [];
    const normalized = [];

    if (serverEv) normalized.push(serverEv);
    else missing.push(WIN_SMB_SERVER_EVIDENCE_ID);

    if (clientEv) normalized.push(clientEv);
    else missing.push(WIN_SMB_CLIENT_EVIDENCE_ID);

    return {
      valid: missing.length === 0,
      normalizedEvidence: normalized,
      missingRequiredEvidenceIds: missing,
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<AssessmentControlFindingDraft[]> {
    const serverEv = validated.normalizedEvidence.find(
      (e) => e.evidenceType === WIN_SMB_SERVER_EVIDENCE_ID
    );
    const clientEv = validated.normalizedEvidence.find(
      (e) => e.evidenceType === WIN_SMB_CLIENT_EVIDENCE_ID
    );

    const primaryEv = serverEv ?? clientEv;
    if (!primaryEv) return [];

    const primaryContent = primaryEv.content as Record<string, unknown>;
    const stale = Boolean(primaryContent.stale);
    const ageHours = Number(primaryContent.ageHours ?? 0);
    const host = (primaryContent.host ?? {}) as { hostnameIdentifier?: string };
    const bundleErrors = Array.isArray(primaryContent.bundleErrors)
      ? (primaryContent.bundleErrors as Array<{ code?: string; item?: string; message?: string }>)
      : [];

    const filename = String(primaryEv.sourceMetadata?.filename ?? 'windows-bundle.json');
    const requireSmbEncryption = Boolean(context.moduleSettings?.requireSmbEncryption);
    const findings: AssessmentControlFindingDraft[] = [];

    // WIN-SMB-000: Stale bundle check
    if (stale) {
      findings.push({
        moduleId: WIN_SMB_MODULE_ID,
        controlId: 'WIN-SMB-000',
        title: `Offline Windows Evidence Bundle Is Stale (${ageHours}h Old)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [primaryEv.evidenceId],
        evidenceSource: `${filename} :: modules.smb :: collectedAt`,
        technicalExplanation: `The Windows evidence bundle for '${host.hostnameIdentifier ?? 'unknown'}' was collected at ${primaryEv.collectedAt} (${ageHours} hours ago, exceeding the 168-hour freshness threshold).`,
        riskAndImpact: 'SMB signing, SMBv1, or encryption policy may have changed since capture.',
        remediationGuidance:
          'Re-run collectors/windows/sovaeye-windows-collector.ps1 to capture a fresh read-only SMB snapshot.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    }

    // Evaluate SMB Server section checks (WIN-SMB-001, WIN-SMB-002, WIN-SMB-004)
    if (serverEv) {
      const serverContent = serverEv.content as Record<string, unknown>;
      const srv = normalizeSmbServer(asRecord(serverContent.section));
      const srvEvId = serverEv.evidenceId;
      const srvSource = `${filename} :: modules.smb.server`;

      // WIN-SMB-001: SMBv1 Protocol Enablement Status
      const effSmb1 = srv.effective.enableSmb1Protocol;
      const regSmb1 = intFlagToBool(srv.registry.smb1);
      const driverStart = srv.smb1DriverStart;
      const driverDisabled = driverStart === 4;
      const featureLower = srv.smb1FeatureState.toLowerCase();
      const featureEnabled = featureLower === 'enabled' || featureLower === 'installed';
      const featureDisabled =
        featureLower === 'disabled' ||
        featureLower === 'removed' ||
        featureLower === 'available' ||
        featureLower === 'notinstalled';

      const smb1Conflict =
        (effSmb1 !== null && regSmb1 !== null && effSmb1 !== regSmb1) ||
        (effSmb1 === false && featureEnabled) ||
        (effSmb1 === true && driverDisabled);

      if (smb1Conflict) {
        findings.push({
          moduleId: WIN_SMB_MODULE_ID,
          controlId: 'WIN-SMB-001',
          title: 'Conflicting SMBv1 Configuration Evidence Between Effective Runtime and Registry/Feature State',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [srvEvId],
          evidenceSource: `${srvSource} :: enableSmb1Protocol`,
          technicalExplanation: `SMBv1 telemetry is inconsistent: Get-SmbServerConfiguration EnableSMB1Protocol=${String(effSmb1)}, LanmanServer registry SMB1=${String(srv.registry.smb1)}, mrxsmb10 Start=${String(driverStart)}, SMB1 feature='${srv.smb1FeatureState}'. Conflicting state is NOT treated as PASS (a reboot may be pending after policy change).`,
          riskAndImpact:
            'Inconsistent SMBv1 configuration may leave legacy SMBv1 listeners or clients active until reboot or policy reconciliation.',
          remediationGuidance:
            'Disable SMBv1 cleanly via Set-SmbServerConfiguration -EnableSMB1Protocol $false, remove the SMB1Protocol/FS-SMB1 Windows feature, disable mrxsmb10, and reboot during a maintenance window.',
          confidence: 'Medium',
          evidenceQuality: 'partial',
        });
      } else if (effSmb1 === true || regSmb1 === true || featureEnabled) {
        findings.push({
          moduleId: WIN_SMB_MODULE_ID,
          controlId: 'WIN-SMB-001',
          title: 'Legacy SMBv1 Protocol Enabled on Windows Host',
          severity: 'Critical',
          resultStatus: 'fail',
          evidenceReferences: [srvEvId],
          evidenceSource: `${srvSource} :: enableSmb1Protocol`,
          technicalExplanation: `SMBv1 is enabled (Effective EnableSMB1Protocol=${String(effSmb1)}, Registry SMB1=${String(srv.registry.smb1)}, SMB1 feature='${srv.smb1FeatureState}', mrxsmb10 Start=${String(driverStart)}). Note: Local configuration confirms SMBv1 is enabled locally; it does not prove external TCP/445 reachability.`,
          riskAndImpact:
            'SMBv1 lacks modern cryptographic signing/encryption protections and exposes hosts to severe legacy protocol attacks and NTLM relay/downgrade risks on reachable networks.',
          remediationGuidance:
            'Disable SMBv1 via Set-SmbServerConfiguration -EnableSMB1Protocol $false, remove the FS-SMB1 / SMB1Protocol Windows feature, and verify mrxsmb10 Start=4.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.4.x', 'Microsoft SMBv1 Deprecation'],
        });
      } else if (effSmb1 === false || regSmb1 === false || featureDisabled || driverDisabled) {
        findings.push({
          moduleId: WIN_SMB_MODULE_ID,
          controlId: 'WIN-SMB-001',
          title: 'SMBv1 Protocol Disabled in Local Host Configuration',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [srvEvId],
          evidenceSource: `${srvSource} :: enableSmb1Protocol`,
          technicalExplanation: `Local configuration confirms SMBv1 is disabled (Effective EnableSMB1Protocol=${String(effSmb1)}, Registry SMB1=${String(srv.registry.smb1)}, SMB1 feature='${srv.smb1FeatureState}', mrxsmb10 Start=${String(driverStart)}, EnableSMB2Protocol=${String(srv.effective.enableSmb2Protocol)}). Note: Local configuration does not replace network-level SMB dialect testing.`,
          riskAndImpact: 'Legacy SMBv1 server/client attack surface is reduced in local host configuration.',
          remediationGuidance: 'No action required.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.4.x'],
        });
      } else {
        const smbServerFailed = bundleErrors.some((e) => e.code === 'SMB_SERVER_QUERY_FAILED');
        findings.push({
          moduleId: WIN_SMB_MODULE_ID,
          controlId: 'WIN-SMB-001',
          title: smbServerFailed
            ? 'SMBv1 Configuration Collection Failed'
            : 'SMBv1 Enablement Status Unavailable in Evidence',
          severity: 'Informational',
          resultStatus: smbServerFailed ? 'collection_error' : 'insufficient_evidence',
          evidenceReferences: [srvEvId],
          evidenceSource: `${srvSource} :: enableSmb1Protocol`,
          technicalExplanation:
            'Neither Get-SmbServerConfiguration EnableSMB1Protocol nor LanmanServer SMB1 / feature / mrxsmb10 telemetry was collected. Missing evidence is NEVER treated as PASS.',
          riskAndImpact: 'Cannot verify whether legacy SMBv1 is disabled on this host.',
          remediationGuidance:
            'Run sovaeye-windows-collector.ps1 with Administrator privileges so SmbShare cmdlets and SMB feature state can be queried.',
          confidence: 'High',
          evidenceQuality: 'partial',
        });
      }

      // WIN-SMB-002: SMB Server Signing Requirement (Effective vs Registry)
      const effReq = srv.effective.requireSecuritySignature;
      const effEn = srv.effective.enableSecuritySignature;
      const regReq = intFlagToBool(srv.registry.requireSecuritySignature);
      const regEn = intFlagToBool(srv.registry.enableSecuritySignature);

      const serverSigningConflict =
        (effReq !== null && regReq !== null && effReq !== regReq) ||
        (effReq === true && effEn === false);

      if (serverSigningConflict) {
        findings.push({
          moduleId: WIN_SMB_MODULE_ID,
          controlId: 'WIN-SMB-002',
          title: 'Conflicting SMB Server Signing Evidence (Effective Runtime vs Registry)',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [srvEvId],
          evidenceSource: `${srvSource} :: requireSecuritySignature`,
          technicalExplanation: `SMB Server signing settings conflict between effective configuration (RequireSecuritySignature=${String(effReq)}, EnableSecuritySignature=${String(effEn)}) and LanmanServer registry (RequireSecuritySignature=${String(srv.registry.requireSecuritySignature)}, EnableSecuritySignature=${String(srv.registry.enableSecuritySignature)}). A reboot or Group Policy refresh may be required before enforcement takes effect.`,
          riskAndImpact: 'Actual SMB server signing enforcement cannot be verified while runtime and registry values diverge.',
          remediationGuidance:
            'Align Group Policy ("Microsoft network server: Digitally sign communications (always)") with local LanmanServer settings and re-verify after policy refresh/reboot.',
          confidence: 'Medium',
          evidenceQuality: 'partial',
        });
      } else {
        const effectiveRequired = effReq ?? regReq;
        const effectiveSupported = effEn ?? regEn;

        if (effectiveRequired === true) {
          findings.push({
            moduleId: WIN_SMB_MODULE_ID,
            controlId: 'WIN-SMB-002',
            title: 'SMB Server Packet Signing Required',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [srvEvId],
            evidenceSource: `${srvSource} :: requireSecuritySignature`,
            technicalExplanation: `SMB Server requires security signatures (Effective RequireSecuritySignature=${String(effReq)}, Registry=${String(srv.registry.requireSecuritySignature)}, EnableSecuritySignature=${String(effectiveSupported)}). Limitation: Local configuration does not prove negotiated SMB session behavior on the wire.`,
            riskAndImpact: 'Host SMB server policy enforces message signing to mitigate NTLM relay and tampering.',
            remediationGuidance: 'No action required.',
            confidence: effReq !== null ? 'High' : 'Medium',
            evidenceQuality: effReq !== null ? 'verified' : 'partial',
            benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.9.2'],
          });
        } else if (effectiveRequired === false && effectiveSupported === true) {
          findings.push({
            moduleId: WIN_SMB_MODULE_ID,
            controlId: 'WIN-SMB-002',
            title: 'SMB Server Signing Supported Only (Not Required)',
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [srvEvId],
            evidenceSource: `${srvSource} :: requireSecuritySignature`,
            technicalExplanation: `SMB Server signing is enabled/supported (EnableSecuritySignature=true) but NOT required (RequireSecuritySignature=false). Clients can negotiate unsigned SMB sessions. Note: Local host configuration does not confirm live wire-level negotiation.`,
            riskAndImpact:
              'When SMB server signing is optional rather than required, attackers on the same network segment can perform NTLM relay and man-in-the-middle SMB session hijacking.',
            remediationGuidance:
              'Enable "Microsoft network server: Digitally sign communications (always)" via Group Policy or Set-SmbServerConfiguration -RequireSecuritySignature $true.',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.9.2'],
          });
        } else if (effectiveRequired === false && effectiveSupported === false) {
          findings.push({
            moduleId: WIN_SMB_MODULE_ID,
            controlId: 'WIN-SMB-002',
            title: 'SMB Server Signing Disabled',
            severity: 'Critical',
            resultStatus: 'fail',
            evidenceReferences: [srvEvId],
            evidenceSource: `${srvSource} :: requireSecuritySignature`,
            technicalExplanation:
              'Both RequireSecuritySignature and EnableSecuritySignature are false on the SMB server. SMB server message signing is completely disabled in local configuration.',
            riskAndImpact:
              'Unsigned SMB server sessions are directly vulnerable to NTLM relay and SMB message tampering on reachable networks.',
            remediationGuidance:
              'Enable and require SMB server signing via Group Policy ("Microsoft network server: Digitally sign communications (always)" = Enabled) and verify via Get-SmbServerConfiguration.',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.9.2'],
          });
        } else {
          const srvFailed = bundleErrors.some((e) => e.code === 'SMB_SERVER_QUERY_FAILED');
          findings.push({
            moduleId: WIN_SMB_MODULE_ID,
            controlId: 'WIN-SMB-002',
            title: srvFailed
              ? 'SMB Server Signing Collection Failed'
              : 'SMB Server Signing Status Unavailable',
            severity: 'Informational',
            resultStatus: srvFailed ? 'collection_error' : 'insufficient_evidence',
            evidenceReferences: [srvEvId],
            evidenceSource: `${srvSource} :: requireSecuritySignature`,
            technicalExplanation:
              'SMB server RequireSecuritySignature was neither returned by Get-SmbServerConfiguration nor present in LanmanServer\\Parameters. Missing telemetry is NEVER treated as PASS.',
            riskAndImpact: 'Cannot verify whether SMB server signing is required.',
            remediationGuidance:
              'Run sovaeye-windows-collector.ps1 with elevated read-only privileges to collect SmbServerConfiguration.',
            confidence: 'High',
            evidenceQuality: 'partial',
          });
        }
      }

      // WIN-SMB-004: SMB 3.x Encryption & Null-Session Restrictions
      const encData = srv.effective.encryptData ?? intFlagToBool(srv.registry.encryptData);
      const rejectUnenc = srv.effective.rejectUnencryptedAccess;
      const restrictNull = intFlagToBool(srv.registry.restrictNullSessAccess);

      const issues: string[] = [];
      if (restrictNull === false) {
        issues.push('LanmanServer RestrictNullSessAccess=0 (anonymous null-session share access permitted)');
      }
      if (requireSmbEncryption && encData !== true) {
        issues.push(
          `SMB server encryption is not globally required (EncryptData=${String(encData)}, RejectUnencryptedAccess=${String(rejectUnenc)}) under baseline setting requireSmbEncryption=true`
        );
      }

      if (issues.length > 0) {
        findings.push({
          moduleId: WIN_SMB_MODULE_ID,
          controlId: 'WIN-SMB-004',
          title: 'SMB Server Encryption or Null-Session Restriction Non-Compliant',
          severity: restrictNull === false ? 'High' : 'Medium',
          resultStatus: 'fail',
          evidenceReferences: [srvEvId],
          evidenceSource: `${srvSource} :: encryptData`,
          technicalExplanation: `${issues.join('; ')}. Note: Per-share SMB encryption is evaluated separately from global server EncryptData.`,
          riskAndImpact:
            'Unrestricted null sessions allow unauthenticated share/pipe enumeration; unencrypted SMB traffic exposes file transfer payloads to passive network interception.',
          remediationGuidance:
            'Set LanmanServer\\Parameters\\RestrictNullSessAccess=1 and enable SMB 3.x encryption (Set-SmbServerConfiguration -EncryptData $true) where required by baseline.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.10.x'],
        });
      } else if (encData === null && restrictNull === null) {
        findings.push({
          moduleId: WIN_SMB_MODULE_ID,
          controlId: 'WIN-SMB-004',
          title: 'SMB Encryption and Null-Session Telemetry Unavailable',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [srvEvId],
          evidenceSource: `${srvSource} :: encryptData`,
          technicalExplanation:
            'Neither SMB EncryptData nor RestrictNullSessAccess was available in collected server evidence.',
          riskAndImpact: 'Cannot verify SMB encryption posture or null-session restrictions.',
          remediationGuidance: 'Re-collect SMB server configuration with elevated read-only access.',
          confidence: 'Medium',
          evidenceQuality: 'partial',
        });
      } else if (encData === false && !requireSmbEncryption) {
        findings.push({
          moduleId: WIN_SMB_MODULE_ID,
          controlId: 'WIN-SMB-004',
          title: 'Global SMB 3.x Encryption Not Enabled (Advisory)',
          severity: 'Low',
          resultStatus: 'warning',
          evidenceReferences: [srvEvId],
          evidenceSource: `${srvSource} :: encryptData`,
          technicalExplanation: `RestrictNullSessAccess is not disabled (${String(srv.registry.restrictNullSessAccess ?? 'default/enabled')}), but global SMB server EncryptData is false (RejectUnencryptedAccess=${String(rejectUnenc)}). Baseline requireSmbEncryption is false, so this is reported as an advisory warning.`,
          riskAndImpact:
            'Unless per-share SMB encryption or IPsec is enforced, SMB file payloads traverse the network unencrypted even when signed.',
          remediationGuidance:
            'Consider enabling SMB 3.x encryption globally or on sensitive shares via Set-SmbShare -EncryptData $true.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: WIN_SMB_MODULE_ID,
          controlId: 'WIN-SMB-004',
          title: 'SMB Encryption & Null-Session Restriction Posture Compliant',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [srvEvId],
          evidenceSource: `${srvSource} :: encryptData`,
          technicalExplanation: `SMB Server EncryptData=${String(encData)}, RejectUnencryptedAccess=${String(rejectUnenc)}, RestrictNullSessAccess=${String(srv.registry.restrictNullSessAccess ?? 'default')}.`,
          riskAndImpact: 'No global SMB encryption or anonymous null-session policy gap detected.',
          remediationGuidance: 'No action required.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // WIN-SMB-003: SMB Client Signing Requirement & Insecure Guest Auth
    if (clientEv) {
      const clientContent = clientEv.content as Record<string, unknown>;
      const cli = normalizeSmbClient(asRecord(clientContent.section));
      const cliEvId = clientEv.evidenceId;
      const cliSource = `${filename} :: modules.smb.client`;

      const effReq = cli.effective.requireSecuritySignature;
      const effEn = cli.effective.enableSecuritySignature;
      const regReq = intFlagToBool(cli.registry.requireSecuritySignature);
      const regEn = intFlagToBool(cli.registry.enableSecuritySignature);
      const insecureGuest =
        cli.effective.allowInsecureGuestAuth ?? intFlagToBool(cli.registry.allowInsecureGuestAuth);

      const clientConflict =
        (effReq !== null && regReq !== null && effReq !== regReq) ||
        (effReq === true && effEn === false);

      if (clientConflict) {
        findings.push({
          moduleId: WIN_SMB_MODULE_ID,
          controlId: 'WIN-SMB-003',
          title: 'Conflicting SMB Client Signing Evidence (Effective Runtime vs Registry)',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [cliEvId],
          evidenceSource: `${cliSource} :: requireSecuritySignature`,
          technicalExplanation: `SMB Client signing values conflict between effective Get-SmbClientConfiguration (RequireSecuritySignature=${String(effReq)}, EnableSecuritySignature=${String(effEn)}) and LanmanWorkstation registry (RequireSecuritySignature=${String(cli.registry.requireSecuritySignature)}, EnableSecuritySignature=${String(cli.registry.enableSecuritySignature)}).`,
          riskAndImpact: 'Actual SMB client signing enforcement cannot be verified while runtime and registry state diverge.',
          remediationGuidance:
            'Reconcile Group Policy ("Microsoft network client: Digitally sign communications (always)") and verify effective client configuration after policy refresh.',
          confidence: 'Medium',
          evidenceQuality: 'partial',
        });
      } else {
        const effectiveRequired = effReq ?? regReq;
        const effectiveSupported = effEn ?? regEn;

        if (effectiveRequired === true && insecureGuest !== true) {
          findings.push({
            moduleId: WIN_SMB_MODULE_ID,
            controlId: 'WIN-SMB-003',
            title: 'SMB Client Packet Signing Required & Insecure Guest Logons Disabled',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [cliEvId],
            evidenceSource: `${cliSource} :: requireSecuritySignature`,
            technicalExplanation: `SMB Client requires security signatures (RequireSecuritySignature=true, EnableSecuritySignature=${String(effectiveSupported)}, AllowInsecureGuestAuth=${String(insecureGuest)}). Limitation: Local client settings do not observe actual negotiated SMB connections on the network.`,
            riskAndImpact: 'Outbound SMB client sessions enforce signing to protect against rogue SMB server relay attacks.',
            remediationGuidance: 'No action required.',
            confidence: effReq !== null ? 'High' : 'Medium',
            evidenceQuality: effReq !== null ? 'verified' : 'partial',
            benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.8.1'],
          });
        } else if (effectiveRequired === false || insecureGuest === true) {
          const reasons: string[] = [];
          if (effectiveRequired === false && effectiveSupported === false) {
            reasons.push('SMB client signing is completely disabled (RequireSecuritySignature=false, EnableSecuritySignature=false)');
          } else if (effectiveRequired === false) {
            reasons.push('SMB client signing is supported but NOT required (RequireSecuritySignature=false)');
          }
          if (insecureGuest === true) {
            reasons.push('AllowInsecureGuestAuth is enabled (permits unauthenticated SMB guest fallbacks)');
          }
          findings.push({
            moduleId: WIN_SMB_MODULE_ID,
            controlId: 'WIN-SMB-003',
            title:
              effectiveRequired === false && effectiveSupported === false
                ? 'SMB Client Signing Disabled'
                : 'SMB Client Signing Not Required or Insecure Guest Auth Enabled',
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [cliEvId],
            evidenceSource: `${cliSource} :: requireSecuritySignature`,
            technicalExplanation: `${reasons.join('; ')}. Note: Local configuration reflects host policy only and does not prove wire-level SMB negotiation.`,
            riskAndImpact:
              'Clients that do not require SMB signing or allow insecure guest logons are susceptible to credential capture, rogue SMB servers, and file tampering.',
            remediationGuidance:
              'Enable "Microsoft network client: Digitally sign communications (always)" and disable "Enable insecure guest logons" via Group Policy or Set-SmbClientConfiguration.',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.8.1', 'CIS 18.6.14.1'],
          });
        } else {
          const cliFailed = bundleErrors.some((e) => e.code === 'SMB_CLIENT_QUERY_FAILED');
          findings.push({
            moduleId: WIN_SMB_MODULE_ID,
            controlId: 'WIN-SMB-003',
            title: cliFailed
              ? 'SMB Client Signing Collection Failed'
              : 'SMB Client Signing Status Unavailable',
            severity: 'Informational',
            resultStatus: cliFailed ? 'collection_error' : 'insufficient_evidence',
            evidenceReferences: [cliEvId],
            evidenceSource: `${cliSource} :: requireSecuritySignature`,
            technicalExplanation:
              'SMB client signing configuration was neither returned by Get-SmbClientConfiguration nor present in LanmanWorkstation\\Parameters. Missing evidence is NEVER treated as PASS.',
            riskAndImpact: 'Cannot verify whether outbound SMB client connections require signing.',
            remediationGuidance: 'Re-run sovaeye-windows-collector.ps1 with read access to SmbClientConfiguration.',
            confidence: 'High',
            evidenceQuality: 'partial',
          });
        }
      }
    }

    return findings;
  },
};
