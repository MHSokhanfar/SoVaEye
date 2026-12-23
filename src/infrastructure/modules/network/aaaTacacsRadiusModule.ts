import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_NETWORK_AAA_SERVERS,
  MAX_NETWORK_LOCAL_ACCOUNTS,
  buildNetworkSectionEvidence,
  checkNetworkDeviceScopeMatch,
  parseAndValidateNetworkOfflineBundle,
  type NetworkDeviceMetadata,
} from './bundleSchema.ts';

export const NET_AAA_TACACS_RADIUS_MODULE_ID = 'net_aaa_tacacs_radius';
export const NET_AAA_CONFIG_EVIDENCE_ID = 'net_aaa_config';

export interface NormalizedAaaServerRecord {
  readonly name: string;
  readonly protocol: 'tacacs+' | 'radius' | 'ldap_tls' | 'saml' | 'unknown';
  readonly address: string | null;
  readonly encryptedTransport: boolean | null;
  readonly sharedKeyConfigured: boolean | null;
}

export interface NormalizedLocalAccountRecord {
  readonly username: string;
  readonly privilegeLevel: number | null;
  readonly role: string | null;
  readonly breakGlassOnly: boolean | null;
  readonly passwordHashAlgorithm: string | null;
  readonly disabled: boolean;
}

export interface NormalizedAaaEvidence {
  readonly status: string;
  readonly aaaNewModelEnabled: boolean | null;
  readonly centralizedAuthConfigured: boolean | null;
  readonly commandAuthorizationEnabled: boolean | null;
  readonly commandAccountingEnabled: boolean | null;
  readonly localFallbackConfigured: boolean | null;
  readonly localFallbackOnlyWhenAaaUnreachable: boolean | null;
  readonly enableSecretConfigured: boolean | null;
  readonly enableSecretAlgorithm: string | null;
  readonly servicePasswordEncryptionEnabled: boolean | null;
  readonly aaaServers: readonly NormalizedAaaServerRecord[] | null;
  readonly localAccounts: readonly NormalizedLocalAccountRecord[] | null;
  readonly runtimeAaaReachabilityVerified: boolean | null;
}

const WEAK_HASH_ALGORITHMS = new Set([
  'type0',
  'type_0',
  'cleartext',
  'plaintext',
  'plain',
  'type7',
  'type_7',
  'vigenere',
  'type5',
  'type_5',
  'md5',
  'des',
  'sha1',
  'type4',
  'type_4',
]);

const STRONG_HASH_ALGORITHMS = new Set([
  'type8',
  'type_8',
  'pbkdf2',
  'pbkdf2-sha256',
  'type9',
  'type_9',
  'scrypt',
  'sha512',
  'sha-512',
  'sha512-crypt',
  'argon2',
  'argon2id',
  'bcrypt',
]);

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function normalizeProtocol(raw: unknown): NormalizedAaaServerRecord['protocol'] {
  if (typeof raw !== 'string') return 'unknown';
  const n = raw.trim().toLowerCase();
  if (n.includes('tacacs')) return 'tacacs+';
  if (n.includes('radius')) return 'radius';
  if (n.includes('ldap')) return 'ldap_tls';
  if (n.includes('saml')) return 'saml';
  return 'unknown';
}

export function normalizeAaaSection(raw: Record<string, unknown>): NormalizedAaaEvidence {
  const rawServers = Array.isArray(raw.aaaServers) ? raw.aaaServers : null;
  const aaaServers: NormalizedAaaServerRecord[] | null = rawServers
    ? rawServers
        .slice(0, MAX_NETWORK_AAA_SERVERS)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          name: asNullableStr(item.name, 64) ?? `aaa-server-${idx + 1}`,
          protocol: normalizeProtocol(item.protocol),
          address: asNullableStr(item.address, 64),
          encryptedTransport: asNullableBool(item.encryptedTransport),
          sharedKeyConfigured: asNullableBool(item.sharedKeyConfigured),
        }))
    : null;

  const rawAccounts = Array.isArray(raw.localAccounts) ? raw.localAccounts : null;
  const localAccounts: NormalizedLocalAccountRecord[] | null = rawAccounts
    ? rawAccounts
        .slice(0, MAX_NETWORK_LOCAL_ACCOUNTS)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          username: asNullableStr(item.username, 64) ?? `local-user-${idx + 1}`,
          privilegeLevel: asNullableInt(item.privilegeLevel),
          role: asNullableStr(item.role, 64),
          breakGlassOnly: asNullableBool(item.breakGlassOnly),
          passwordHashAlgorithm: asNullableStr(item.passwordHashAlgorithm, 48),
          disabled: item.disabled === true,
        }))
    : null;

  return {
    status: asNullableStr(raw.status, 32) ?? 'collected',
    aaaNewModelEnabled: asNullableBool(raw.aaaNewModelEnabled),
    centralizedAuthConfigured: asNullableBool(raw.centralizedAuthConfigured),
    commandAuthorizationEnabled: asNullableBool(raw.commandAuthorizationEnabled),
    commandAccountingEnabled: asNullableBool(raw.commandAccountingEnabled),
    localFallbackConfigured: asNullableBool(raw.localFallbackConfigured),
    localFallbackOnlyWhenAaaUnreachable: asNullableBool(
      raw.localFallbackOnlyWhenAaaUnreachable
    ),
    enableSecretConfigured: asNullableBool(raw.enableSecretConfigured),
    enableSecretAlgorithm: asNullableStr(raw.enableSecretAlgorithm, 48),
    servicePasswordEncryptionEnabled: asNullableBool(raw.servicePasswordEncryptionEnabled),
    aaaServers,
    localAccounts,
    runtimeAaaReachabilityVerified: asNullableBool(raw.runtimeAaaReachabilityVerified),
  };
}

export function evaluateAaaChecks(params: {
  readonly normalized: NormalizedAaaEvidence;
  readonly device: NetworkDeviceMetadata;
  readonly evidenceId: string;
  readonly evidenceSource: string;
  readonly evidenceTimestamp: string;
  readonly maxLocalAdminAccounts: number;
}): AssessmentControlFindingDraft[] {
  const {
    normalized,
    device,
    evidenceId,
    evidenceSource,
    evidenceTimestamp,
    maxLocalAdminAccounts,
  } = params;
  const drafts: AssessmentControlFindingDraft[] = [];
  const devLabel = `${device.hostname} (${device.vendorDisplayName})`;
  const runtimeNote =
    normalized.runtimeAaaReachabilityVerified === true
      ? 'Runtime AAA server reachability metadata was included.'
      : 'Offline configuration analysis only; configured AAA servers do not prove live TACACS+/RADIUS server reachability or backend policy enforcement.';

  // NET-AAA-001: Centralized AAA Authentication & Server Redundancy
  const servers = normalized.aaaServers ?? [];
  if (normalized.centralizedAuthConfigured === null && normalized.aaaServers === null) {
    drafts.push({
      findingId: 'NET-AAA-001',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-001',
      title: 'Centralized AAA Authentication Configuration Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Neither centralizedAuthConfigured nor aaaServers was present in modules.aaaAuth for ${devLabel}.`,
      riskAndImpact: 'Without centralized AAA, shared local accounts cannot be centrally revoked or attributed to individual operators.',
      remediationGuidance: 'Include centralized AAA authentication flags and server definitions (without shared secrets) in modules.aaaAuth.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Network Device Benchmark — AAA', 'NIST SP 800-53 IA-2'],
    });
  } else if (
    normalized.centralizedAuthConfigured === false ||
    normalized.aaaNewModelEnabled === false ||
    servers.length === 0
  ) {
    drafts.push({
      findingId: 'NET-AAA-001',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-001',
      title: 'Centralized AAA Authentication (TACACS+ / RADIUS) Not Configured',
      severity: 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Device ${devLabel} lacks active centralized AAA authentication (centralizedAuthConfigured=${String(normalized.centralizedAuthConfigured)}, aaaServers=${servers.length}). ${runtimeNote}`,
      riskAndImpact:
        'Relying on local device accounts prevents centralized deprovisioning, MFA enforcement, and per-operator audit attribution.',
      remediationGuidance:
        'Configure redundant TACACS+ or RADIUS/SAML AAA authentication servers and restrict local accounts strictly to break-glass fallback.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — AAA', 'NIST SP 800-53 IA-2'],
    });
  } else if (servers.length < 2) {
    drafts.push({
      findingId: 'NET-AAA-001',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-001',
      title: `Single Centralized AAA Server Configured (${servers[0].protocol}) — No Redundancy`,
      severity: 'Medium',
      resultStatus: 'warning',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Only 1 centralized AAA server (${servers[0].name}, protocol=${servers[0].protocol}) is configured on ${devLabel}. ${runtimeNote}`,
      riskAndImpact: 'A single AAA server outage forces fallback to local break-glass credentials or causes management lockout.',
      remediationGuidance: 'Configure at least two redundant TACACS+ or RADIUS servers across independent fault domains.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — AAA'],
    });
  } else {
    drafts.push({
      findingId: 'NET-AAA-001',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-001',
      title: `Redundant Centralized AAA Configured (${servers.length} Server(s))`,
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Device ${devLabel} configures centralized AAA across ${servers.length} server(s) (${servers.map((s) => `${s.name}:${s.protocol}`).join(', ')}). ${runtimeNote}`,
      riskAndImpact: 'Redundant centralized AAA supports operator attribution and availability.',
      remediationGuidance: 'Validate live AAA failover and MFA integration periodically.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — AAA'],
    });
  }

  // NET-AAA-002: Command Authorization & Accounting
  if (
    normalized.commandAuthorizationEnabled === null &&
    normalized.commandAccountingEnabled === null
  ) {
    drafts.push({
      findingId: 'NET-AAA-002',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-002',
      title: 'AAA Command Authorization & Accounting Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Neither commandAuthorizationEnabled nor commandAccountingEnabled was provided for ${devLabel}.`,
      riskAndImpact: 'Without command authorization and accounting, configuration changes cannot be governed by least privilege or reconstructed during incident response.',
      remediationGuidance: 'Export commandAuthorizationEnabled and commandAccountingEnabled metadata in modules.aaaAuth.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Network Device Benchmark — AAA Accounting', 'NIST SP 800-53 AU-2'],
    });
  } else if (
    normalized.commandAuthorizationEnabled === false ||
    normalized.commandAccountingEnabled === false
  ) {
    const missing: string[] = [];
    if (normalized.commandAuthorizationEnabled === false) missing.push('command authorization');
    if (normalized.commandAccountingEnabled === false) missing.push('command accounting');
    drafts.push({
      findingId: 'NET-AAA-002',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-002',
      title: `AAA Missing ${missing.join(' and ')}`,
      severity: 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `On ${devLabel}, centralized ${missing.join(' and ')} is disabled in configuration. ${runtimeNote}`,
      riskAndImpact:
        'Missing command accounting prevents attributing unauthorized firewall rule changes or routing modifications to an operator identity.',
      remediationGuidance:
        'Enable TACACS+ command authorization and start-stop exec/command accounting for all privileged privilege levels.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — AAA Accounting', 'NIST SP 800-53 AU-2'],
    });
  } else {
    drafts.push({
      findingId: 'NET-AAA-002',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-002',
      title: 'AAA Command Authorization and Accounting Configured',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Configuration for ${devLabel} enables centralized command authorization and accounting. ${runtimeNote}`,
      riskAndImpact: 'Command authorization and accounting support least privilege and forensic traceability.',
      remediationGuidance: 'Confirm accounting logs are forwarded to SIEM and protected against local tampering.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — AAA Accounting'],
    });
  }

  // NET-AAA-003: Weak / Reversible Local Password Hash Algorithms (never stores raw hashes)
  const activeAccounts = (normalized.localAccounts ?? []).filter((a) => !a.disabled);
  const weakAccounts = activeAccounts.filter((a) => {
    const alg = a.passwordHashAlgorithm?.trim().toLowerCase() ?? '';
    return alg !== '' && WEAK_HASH_ALGORITHMS.has(alg);
  });
  const unknownAlgAccounts = activeAccounts.filter((a) => {
    const alg = a.passwordHashAlgorithm?.trim().toLowerCase() ?? '';
    return alg === '' || (!WEAK_HASH_ALGORITHMS.has(alg) && !STRONG_HASH_ALGORITHMS.has(alg));
  });
  const weakEnableAlg =
    normalized.enableSecretAlgorithm !== null &&
    WEAK_HASH_ALGORITHMS.has(normalized.enableSecretAlgorithm.trim().toLowerCase());

  if (normalized.localAccounts === null && normalized.enableSecretAlgorithm === null) {
    drafts.push({
      findingId: 'NET-AAA-003',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-003',
      title: 'Local Password Hash Algorithm Strength Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No localAccounts hash-algorithm metadata or enableSecretAlgorithm was provided for ${devLabel}.`,
      riskAndImpact: 'Reversible Cisco Type 7 or legacy MD5 Type 5 hashes can be decoded or cracked rapidly from backed-up configurations.',
      remediationGuidance: 'Include redacted passwordHashAlgorithm metadata (e.g., type9/scrypt, type8/pbkdf2, sha512) for local accounts.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Cisco IOS-XE Benchmark — Password Algorithms'],
    });
  } else if (weakAccounts.length > 0 || weakEnableAlg) {
    const details: string[] = [];
    if (weakAccounts.length > 0) {
      details.push(
        `weak local account hash(es): ${weakAccounts
          .slice(0, 6)
          .map((a) => `${a.username} (${a.passwordHashAlgorithm})`)
          .join(', ')}`
      );
    }
    if (weakEnableAlg) {
      details.push(`weak enable secret algorithm (${normalized.enableSecretAlgorithm})`);
    }
    drafts.push({
      findingId: 'NET-AAA-003',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-003',
      title: 'Weak or Reversible Local Password Hash Algorithm Detected',
      severity: 'Critical',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Configuration on ${devLabel} uses deprecated/reversible password storage: ${details.join('; ')}. (Raw hashes are never stored by SoVaEye.)`,
      riskAndImpact:
        'Cleartext (Type 0), reversible Vigenere (Type 7), and unsalted/legacy MD5 (Type 5) password formats allow trivial credential recovery from config backups.',
      remediationGuidance:
        'Migrate all local break-glass accounts and enable secrets to scrypt (Type 9), PBKDF2-SHA256 (Type 8), SHA-512, or Argon2id and rotate affected passwords.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Cisco IOS-XE Benchmark — Password Algorithms'],
    });
  } else if (unknownAlgAccounts.length > 0 && activeAccounts.length > 0) {
    drafts.push({
      findingId: 'NET-AAA-003',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-003',
      title: `Local Account Password Hash Algorithm Unrecognized (${unknownAlgAccounts.length} Account(s))`,
      severity: 'Medium',
      resultStatus: 'warning',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Active local account(s) on ${devLabel} reported unrecognized or missing passwordHashAlgorithm: ${unknownAlgAccounts
        .slice(0, 5)
        .map((a) => `${a.username} (${a.passwordHashAlgorithm ?? 'missing'})`)
        .join(', ')}.`,
      riskAndImpact: 'Unverified password hashing schemes may rely on weak legacy algorithms.',
      remediationGuidance: 'Confirm strong memory-hard or salted SHA-2/PBKDF2/scrypt hashing for all local accounts.',
      confidence: 'Medium',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Cisco IOS-XE Benchmark — Password Algorithms'],
    });
  } else {
    drafts.push({
      findingId: 'NET-AAA-003',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-003',
      title: 'Strong Local Password Hashing Algorithms Configured',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `All ${activeAccounts.length} active local account(s) and enable secret metadata on ${devLabel} report strong modern hash algorithms (e.g., scrypt/PBKDF2/SHA-512).`,
      riskAndImpact: 'Modern salted/memory-hard hashes resist offline cracking of configuration backups.',
      remediationGuidance: 'Maintain strong password hashing standards across config templates.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Cisco IOS-XE Benchmark — Password Algorithms'],
    });
  }

  // NET-AAA-004: Local Break-Glass Fallback Hygiene
  const nonBreakGlassAdmins = activeAccounts.filter((a) => {
    const isPriv =
      (a.privilegeLevel !== null && a.privilegeLevel >= 15) ||
      (a.role !== null && /admin|super|root|priv|rw/i.test(a.role));
    return isPriv && a.breakGlassOnly !== true;
  });

  if (normalized.localAccounts === null && normalized.localFallbackOnlyWhenAaaUnreachable === null) {
    drafts.push({
      findingId: 'NET-AAA-004',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-004',
      title: 'Local Break-Glass Account Hygiene Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Local account inventory and localFallbackOnlyWhenAaaUnreachable flag were not provided for ${devLabel}.`,
      riskAndImpact: 'Excessive local admin accounts bypass centralized AAA revocation and MFA.',
      remediationGuidance: 'Include localAccounts and localFallbackOnlyWhenAaaUnreachable in modules.aaaAuth.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Network Device Benchmark — Local Fallback'],
    });
  } else if (
    normalized.localFallbackOnlyWhenAaaUnreachable === false ||
    nonBreakGlassAdmins.length > maxLocalAdminAccounts ||
    activeAccounts.length > maxLocalAdminAccounts + 2
  ) {
    const reasons: string[] = [];
    if (normalized.localFallbackOnlyWhenAaaUnreachable === false) {
      reasons.push('local authentication is permitted even when centralized AAA is reachable');
    }
    if (nonBreakGlassAdmins.length > maxLocalAdminAccounts) {
      reasons.push(
        `${nonBreakGlassAdmins.length} active privileged local account(s) are not restricted to break-glass (${nonBreakGlassAdmins
          .slice(0, 5)
          .map((a) => a.username)
          .join(', ')})`
      );
    }
    if (activeAccounts.length > maxLocalAdminAccounts + 2) {
      reasons.push(`${activeAccounts.length} total active local accounts exceed minimal break-glass baseline`);
    }
    drafts.push({
      findingId: 'NET-AAA-004',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-004',
      title: 'Excessive Local Privileged Accounts or Unrestricted Local Fallback',
      severity: 'Medium',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `On ${devLabel}, ${reasons.join('; ')}.`,
      riskAndImpact:
        'Permitting routine local logins or maintaining excess local admin accounts weakens centralized access revocation and MFA controls.',
      remediationGuidance: `Limit local accounts to <= ${maxLocalAdminAccounts} vaulted break-glass account(s) and configure AAA method lists so local fallback activates only when AAA servers are unreachable.`,
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Local Fallback'],
    });
  } else {
    drafts.push({
      findingId: 'NET-AAA-004',
      moduleId: NET_AAA_TACACS_RADIUS_MODULE_ID,
      controlId: 'NET-AAA-004',
      title: `Local Fallback Restricted to Break-Glass Hygiene (${activeAccounts.length} Active Local Account(s))`,
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Local account posture on ${devLabel} limits active local accounts (${activeAccounts.length}) and restricts local fallback to AAA-unreachable conditions.`,
      riskAndImpact: 'Strict break-glass fallback prevents bypassing centralized AAA while preserving emergency recovery.',
      remediationGuidance: 'Store break-glass credentials in a PAM vault with automated alerting on use.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Local Fallback'],
    });
  }

  return drafts;
}

export const netAaaTacacsRadiusModule: ExecutableAssessmentModule = {
  id: NET_AAA_TACACS_RADIUS_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateNetworkOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: NET_AAA_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const scopeMatch = checkNetworkDeviceScopeMatch(parsed.bundle, context.asset.targetAddress);
    if (!scopeMatch.matches) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'DEVICE_SCOPE_MISMATCH',
            stage: 'evidence_collection',
            message: scopeMatch.reason || 'Bundle device identity does not match target scope.',
            evidenceId: NET_AAA_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const section = parsed.bundle.modules.aaaAuth;
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AAA_AUTH_SECTION',
            stage: 'evidence_collection',
            message:
              'Network & Firewall offline bundle does not include the required modules.aaaAuth section.',
            evidenceId: NET_AAA_CONFIG_EVIDENCE_ID,
            recoverable: true,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildNetworkSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: NET_AAA_CONFIG_EVIDENCE_ID,
      sectionName: 'aaaAuth',
      sectionData: section as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [NET_AAA_CONFIG_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    if (batch.evidence.length === 0) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [NET_AAA_CONFIG_EVIDENCE_ID],
        errors: [],
      };
    }
    return {
      valid: true,
      normalizedEvidence: batch.evidence,
      missingRequiredEvidenceIds: [],
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const ev = validated.normalizedEvidence[0];
    if (!ev) return [];
    const content = ev.content as Record<string, unknown>;
    const section = (content.section ?? {}) as Record<string, unknown>;
    const device = content.device as NetworkDeviceMetadata;
    const normalized = normalizeAaaSection(section);

    const rawMaxLocal = Number(context.moduleSettings?.maxLocalAdminAccounts);
    const maxLocalAdminAccounts =
      Number.isFinite(rawMaxLocal) && rawMaxLocal >= 1 && rawMaxLocal <= 10
        ? Math.floor(rawMaxLocal)
        : 2;

    return evaluateAaaChecks({
      normalized,
      device,
      evidenceId: ev.evidenceId,
      evidenceSource: `offline_bundle:${content.schemaId}@${content.schemaVersion}`,
      evidenceTimestamp: ev.collectedAt,
      maxLocalAdminAccounts,
    });
  },
};
