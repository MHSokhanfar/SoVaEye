import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_NETWORK_RULES,
  buildNetworkSectionEvidence,
  checkNetworkDeviceScopeMatch,
  parseAndValidateNetworkOfflineBundle,
  type NetworkBundleScopeMetadata,
  type NetworkDeviceMetadata,
} from './bundleSchema.ts';

export const NET_FIREWALL_ANY_ANY_RULES_MODULE_ID = 'net_firewall_any_any_rules';
export const NET_FIREWALL_POLICY_EVIDENCE_ID = 'net_firewall_policy_table';

export interface NormalizedFirewallRuleRecord {
  readonly ruleId: string;
  readonly name: string;
  readonly position: number;
  readonly enabled: boolean;
  readonly action: 'allow' | 'deny' | 'drop' | 'reject' | 'unknown';
  readonly sourceZones: readonly string[];
  readonly destinationZones: readonly string[];
  readonly sourceAddresses: readonly string[];
  readonly destinationAddresses: readonly string[];
  readonly services: readonly string[];
  readonly logAtSessionEnd: boolean | null;
  readonly securityProfileGroup: string | null;
  readonly hitCount: number | null;
  readonly description: string | null;
}

export interface NormalizedFirewallPolicyEvidence {
  readonly status: string;
  readonly policyTableName: string | null;
  readonly defaultImplicitAction: string | null;
  readonly defaultImplicitLoggingEnabled: boolean | null;
  readonly rules: readonly NormalizedFirewallRuleRecord[] | null;
  readonly rulesTruncated: boolean;
  readonly runtimeEnforcementTelemetryCollected: boolean | null;
}

const HIGH_RISK_ADMIN_SERVICES = new Map<string, string>([
  ['22', 'SSH (TCP/22)'],
  ['tcp/22', 'SSH (TCP/22)'],
  ['ssh', 'SSH (TCP/22)'],
  ['23', 'Telnet (TCP/23)'],
  ['tcp/23', 'Telnet (TCP/23)'],
  ['telnet', 'Telnet (TCP/23)'],
  ['3389', 'RDP (TCP/3389)'],
  ['tcp/3389', 'RDP (TCP/3389)'],
  ['rdp', 'RDP (TCP/3389)'],
  ['ms-rdp', 'RDP (TCP/3389)'],
  ['445', 'SMB (TCP/445)'],
  ['tcp/445', 'SMB (TCP/445)'],
  ['smb', 'SMB (TCP/445)'],
  ['5985', 'WinRM HTTP (TCP/5985)'],
  ['tcp/5985', 'WinRM HTTP (TCP/5985)'],
  ['5986', 'WinRM HTTPS (TCP/5986)'],
  ['tcp/5986', 'WinRM HTTPS (TCP/5986)'],
  ['winrm', 'WinRM (TCP/5985-5986)'],
  ['161', 'SNMP (UDP/161)'],
  ['udp/161', 'SNMP (UDP/161)'],
  ['snmp', 'SNMP (UDP/161)'],
]);

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableNonNegInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.trunc(v) : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asStrList(v: unknown, maxItems = 32, maxLen = 64): string[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, maxItems)
    .map((item) => item.trim().slice(0, maxLen));
}

function isAnyToken(value: string): boolean {
  const n = value.trim().toLowerCase();
  return (
    n === 'any' ||
    n === 'all' ||
    n === '*' ||
    n === '0.0.0.0/0' ||
    n === '::/0' ||
    n === 'any-ipv4' ||
    n === 'any-ipv6'
  );
}

function listContainsAny(values: readonly string[]): boolean {
  return values.some(isAnyToken);
}

function isUntrustedZone(zone: string): boolean {
  const n = zone.trim().toLowerCase();
  return (
    n === 'any' ||
    n === '*' ||
    n.includes('untrust') ||
    n.includes('wan') ||
    n.includes('internet') ||
    n.includes('external') ||
    n.includes('outside') ||
    n.includes('public')
  );
}

function normalizeAction(raw: unknown): NormalizedFirewallRuleRecord['action'] {
  if (typeof raw !== 'string') return 'unknown';
  const n = raw.trim().toLowerCase();
  if (n === 'allow' || n === 'permit' || n === 'accept') return 'allow';
  if (n === 'deny') return 'deny';
  if (n === 'drop' || n === 'discard') return 'drop';
  if (n === 'reject' || n === 'reset-both' || n === 'reset-client') return 'reject';
  return 'unknown';
}

function setSuperset(broad: readonly string[], narrow: readonly string[]): boolean {
  if (broad.length === 0 || narrow.length === 0) return false;
  if (listContainsAny(broad)) return true;
  if (listContainsAny(narrow)) return false;
  const broadLower = new Set(broad.map((x) => x.toLowerCase()));
  return narrow.every((item) => broadLower.has(item.toLowerCase()));
}

export function normalizeFirewallPolicySection(
  raw: Record<string, unknown>
): NormalizedFirewallPolicyEvidence {
  const rawRules = Array.isArray(raw.rules) ? raw.rules : null;
  const rulesTruncated =
    raw.rulesTruncated === true ||
    (rawRules !== null && rawRules.length > MAX_NETWORK_RULES);

  const rules: NormalizedFirewallRuleRecord[] | null = rawRules
    ? rawRules
        .slice(0, MAX_NETWORK_RULES)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          ruleId: asNullableStr(item.ruleId, 64) ?? `rule-${idx + 1}`,
          name: asNullableStr(item.name, 96) ?? `Rule #${idx + 1}`,
          position: asNullableNonNegInt(item.position) ?? idx + 1,
          enabled: item.enabled !== false,
          action: normalizeAction(item.action),
          sourceZones: asStrList(item.sourceZones),
          destinationZones: asStrList(item.destinationZones),
          sourceAddresses: asStrList(item.sourceAddresses),
          destinationAddresses: asStrList(item.destinationAddresses),
          services: asStrList(item.services),
          logAtSessionEnd: asNullableBool(item.logAtSessionEnd),
          securityProfileGroup: asNullableStr(item.securityProfileGroup, 96),
          hitCount: asNullableNonNegInt(item.hitCount),
          description: asNullableStr(item.description, 200),
        }))
        .sort((a, b) => a.position - b.position)
    : null;

  return {
    status: asNullableStr(raw.status, 32) ?? 'collected',
    policyTableName: asNullableStr(raw.policyTableName, 96),
    defaultImplicitAction: asNullableStr(raw.defaultImplicitAction, 32),
    defaultImplicitLoggingEnabled: asNullableBool(raw.defaultImplicitLoggingEnabled),
    rules,
    rulesTruncated,
    runtimeEnforcementTelemetryCollected: asNullableBool(
      raw.runtimeEnforcementTelemetryCollected
    ),
  };
}

export function evaluateFirewallPolicyChecks(params: {
  readonly normalized: NormalizedFirewallPolicyEvidence;
  readonly device: NetworkDeviceMetadata;
  readonly scope: NetworkBundleScopeMetadata;
  readonly evidenceId: string;
  readonly evidenceSource: string;
  readonly evidenceTimestamp: string;
  readonly maxUnloggedAllowRules: number;
}): AssessmentControlFindingDraft[] {
  const {
    normalized,
    device,
    scope,
    evidenceId,
    evidenceSource,
    evidenceTimestamp,
    maxUnloggedAllowRules,
  } = params;
  const drafts: AssessmentControlFindingDraft[] = [];
  const devLabel = `${device.hostname} (${device.vendorDisplayName})`;
  const rules = normalized.rules;

  if (!rules || rules.length === 0) {
    drafts.push({
      findingId: 'NET-FW-001',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-001',
      title: 'Firewall Policy Ruleset Missing or Empty — Cannot Verify Rule Hygiene',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No ordered firewall policy rules were present in modules.firewallRules.rules for ${devLabel}. Missing rulesets are never evaluated as PASS.`,
      riskAndImpact: 'Firewall policy hygiene, Any-Any exposure, and shadowed rules cannot be assessed without an exported ruleset.',
      remediationGuidance: 'Provide the normalized ordered firewall ruleset in modules.firewallRules.rules.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['NIST SP 800-41 §4.1', 'CIS Firewall Benchmark'],
    });
    return drafts;
  }

  const enabledRules = rules.filter((r) => r.enabled);
  const enabledAllowRules = enabledRules.filter((r) => r.action === 'allow');

  // NET-FW-001: Overly Permissive Any-Any-Any Allow Rules
  const anyAnyAllowRules = enabledAllowRules.filter(
    (r) =>
      listContainsAny(r.sourceAddresses) &&
      listContainsAny(r.destinationAddresses) &&
      listContainsAny(r.services)
  );
  const broadTwoAxisAllow = enabledAllowRules.filter(
    (r) =>
      !anyAnyAllowRules.includes(r) &&
      listContainsAny(r.services) &&
      (listContainsAny(r.sourceAddresses) || listContainsAny(r.destinationAddresses))
  );

  if (anyAnyAllowRules.length > 0) {
    const names = anyAnyAllowRules
      .slice(0, 8)
      .map((r) => `${r.ruleId} (${r.name})`)
      .join(', ');
    drafts.push({
      findingId: 'NET-FW-001',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-001',
      title: `Overly Permissive Any-Source / Any-Destination / Any-Service Allow Rule(s) (${anyAnyAllowRules.length})`,
      severity: 'Critical',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Detected ${anyAnyAllowRules.length} enabled allow rule(s) permitting Any source, Any destination, and Any service on ${devLabel}: ${names}.`,
      riskAndImpact:
        'Unrestricted Any-Any-Any allow rules defeat zone segmentation and permit unrestricted lateral movement or perimeter bypass across all ports and protocols.',
      remediationGuidance:
        'Replace Any-Any-Any allow rules with least-privilege rules specifying explicit source/destination address objects, security zones, and required application/port services.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1', 'PCI DSS Req. 1.2'],
    });
  } else if (broadTwoAxisAllow.length > 0) {
    const names = broadTwoAxisAllow
      .slice(0, 8)
      .map((r) => `${r.ruleId} (${r.name})`)
      .join(', ');
    drafts.push({
      findingId: 'NET-FW-001',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-001',
      title: `Broad Any-Service Allow Rule(s) With Wildcard Source or Destination (${broadTwoAxisAllow.length})`,
      severity: 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Detected ${broadTwoAxisAllow.length} enabled allow rule(s) permitting Any service with wildcard source or destination on ${devLabel}: ${names}.`,
      riskAndImpact:
        'Allowing all services toward or from wildcard address ranges widens the exposed attack surface unnecessarily.',
      remediationGuidance:
        'Constrain services to explicitly required ports/applications and narrow address objects.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1', 'PCI DSS Req. 1.2'],
    });
  } else {
    drafts.push({
      findingId: 'NET-FW-001',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-001',
      title: `No Any-Any-Any Allow Rules Found Across ${enabledRules.length} Active Policy Rule(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Inspected ${enabledRules.length} active firewall rule(s) on ${devLabel}; no Any-Source/Any-Destination/Any-Service allow rules were present in the exported policy table.`,
      riskAndImpact: 'Avoiding blanket Any-Any allow rules preserves least-privilege policy boundaries.',
      remediationGuidance: 'Continue periodic firewall rule recertification and unused-rule cleanup.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1'],
    });
  }

  // NET-FW-002: Administrative Ports Exposed from Untrusted/WAN Zones
  const adminExposedFindings: string[] = [];
  for (const r of enabledAllowRules) {
    const fromUntrusted =
      r.sourceZones.some(isUntrustedZone) || listContainsAny(r.sourceAddresses);
    if (!fromUntrusted) continue;
    const matchedPorts: string[] = [];
    for (const svc of r.services) {
      const lower = svc.trim().toLowerCase();
      if (isAnyToken(lower)) {
        matchedPorts.push('Any Service (includes SSH/RDP/SMB/WinRM)');
      } else {
        const hit = HIGH_RISK_ADMIN_SERVICES.get(lower);
        if (hit) matchedPorts.push(hit);
      }
    }
    if (matchedPorts.length > 0) {
      adminExposedFindings.push(
        `${r.ruleId} (${r.name}): [${matchedPorts.slice(0, 4).join(', ')}]`
      );
    }
  }

  if (adminExposedFindings.length > 0) {
    drafts.push({
      findingId: 'NET-FW-002',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-002',
      title: `High-Risk Administrative Port(s) Permitted From Untrusted/Any Sources (${adminExposedFindings.length} Rule(s))`,
      severity: 'Critical',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Active allow rule(s) on ${devLabel} expose administrative protocols from untrusted/WAN zones or wildcard sources: ${adminExposedFindings.slice(0, 6).join('; ')}.`,
      riskAndImpact:
        'Exposing SSH, RDP, SMB, WinRM, Telnet, or SNMP from untrusted zones enables direct credential stuffing, ransomware initial access, and remote exploitation.',
      remediationGuidance:
        'Remove untrusted inbound allow rules for administrative ports; require VPN/ZTNA bastion authentication before accessing management protocols.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1', 'CISA Known Exploited Initial Access Controls'],
    });
  } else {
    drafts.push({
      findingId: 'NET-FW-002',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-002',
      title: 'No Untrusted Inbound Allow Rules Exposing High-Risk Administrative Ports',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Reviewed ${enabledAllowRules.length} enabled allow rule(s) on ${devLabel}; none permit SSH, RDP, SMB, WinRM, Telnet, or SNMP from untrusted/wildcard sources.`,
      riskAndImpact: 'Blocking direct administrative port exposure from untrusted zones reduces external breach pathways.',
      remediationGuidance: 'Verify NAT/port-forwarding tables separately to confirm no bypass rules exist.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1'],
    });
  }

  // NET-FW-003: Explicit Deny-All Cleanup Rule & Cleanup Logging
  const denyCleanupRules = enabledRules.filter(
    (r) =>
      (r.action === 'deny' || r.action === 'drop' || r.action === 'reject') &&
      listContainsAny(r.sourceAddresses) &&
      listContainsAny(r.destinationAddresses) &&
      listContainsAny(r.services)
  );
  const lastCleanup = denyCleanupRules[denyCleanupRules.length - 1] ?? null;

  if (!lastCleanup) {
    const implicitDeny =
      normalized.defaultImplicitAction?.toLowerCase() === 'deny' ||
      normalized.defaultImplicitAction?.toLowerCase() === 'drop';
    if (implicitDeny && normalized.defaultImplicitLoggingEnabled === true) {
      drafts.push({
        findingId: 'NET-FW-003',
        moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
        controlId: 'NET-FW-003',
        title: 'Implicit Deny-All Configured With Logging (Explicit Cleanup Rule Recommended)',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `No explicit bottom-of-table deny-all cleanup rule was found on ${devLabel}, though defaultImplicitAction='${normalized.defaultImplicitAction}' has logging enabled.`,
        riskAndImpact: 'Relying solely on implicit deny rules reduces rulebase clarity and auditability across vendor upgrades.',
        remediationGuidance: 'Add an explicit logged Deny-All cleanup rule at the bottom of the policy table.',
        confidence: 'Medium',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-41 §4.1', 'CIS Firewall Benchmark'],
      });
    } else {
      drafts.push({
        findingId: 'NET-FW-003',
        moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
        controlId: 'NET-FW-003',
        title: 'Missing Logged Explicit Deny-All Cleanup Rule',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Policy table on ${devLabel} lacks an explicit bottom Deny-All cleanup rule with logging enabled (defaultImplicitAction='${normalized.defaultImplicitAction ?? 'unspecified'}', defaultImplicitLoggingEnabled=${String(normalized.defaultImplicitLoggingEnabled)}).`,
        riskAndImpact:
          'Without a logged Deny-All cleanup rule, dropped reconnaissance and lateral-movement attempts go unrecorded in security logs.',
        remediationGuidance:
          'Add an explicit Any-Any-Any Deny/Drop cleanup rule as the final rule in the policy table with session logging enabled.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-41 §4.1', 'CIS Firewall Benchmark'],
      });
    }
  } else if (lastCleanup.logAtSessionEnd !== true) {
    drafts.push({
      findingId: 'NET-FW-003',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-003',
      title: `Explicit Deny-All Cleanup Rule '${lastCleanup.name}' Lacks Logging`,
      severity: 'Medium',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Explicit cleanup rule '${lastCleanup.ruleId}' (${lastCleanup.name}) on ${devLabel} has logAtSessionEnd=${String(lastCleanup.logAtSessionEnd)}.`,
      riskAndImpact: 'Unlogged deny-all cleanup rules blind SOC teams to blocked scanning and unauthorized access attempts.',
      remediationGuidance: `Enable session logging on cleanup rule '${lastCleanup.name}' and forward logs to central SIEM.`,
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1'],
    });
  } else {
    drafts.push({
      findingId: 'NET-FW-003',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-003',
      title: `Explicit Logged Deny-All Cleanup Rule Configured ('${lastCleanup.name}')`,
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Policy table on ${devLabel} terminates with explicit cleanup rule '${lastCleanup.ruleId}' (${lastCleanup.name}, action=${lastCleanup.action}, logAtSessionEnd=true).`,
      riskAndImpact: 'Explicit logged cleanup rules ensure visibility into denied traffic.',
      remediationGuidance: 'Verify cleanup rule log volume reaches central SIEM.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1'],
    });
  }

  // NET-FW-004: Logging & Security Inspection Profile Coverage on Active Allow Rules
  const unloggedAllow = enabledAllowRules.filter((r) => r.logAtSessionEnd === false);
  const missingProfileInternetAllow = enabledAllowRules.filter(
    (r) =>
      (r.sourceZones.some(isUntrustedZone) || r.destinationZones.some(isUntrustedZone)) &&
      !r.securityProfileGroup
  );

  if (unloggedAllow.length > maxUnloggedAllowRules || missingProfileInternetAllow.length > 0) {
    const parts: string[] = [];
    if (unloggedAllow.length > maxUnloggedAllowRules) {
      parts.push(
        `${unloggedAllow.length} active allow rule(s) have logging disabled (${unloggedAllow
          .slice(0, 5)
          .map((r) => r.ruleId)
          .join(', ')})`
      );
    }
    if (missingProfileInternetAllow.length > 0) {
      parts.push(
        `${missingProfileInternetAllow.length} untrusted/perimeter allow rule(s) lack a security/threat inspection profile (${missingProfileInternetAllow
          .slice(0, 5)
          .map((r) => r.ruleId)
          .join(', ')})`
      );
    }
    drafts.push({
      findingId: 'NET-FW-004',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-004',
      title: 'Allow Rules Missing Session Logging or Threat Inspection Profiles',
      severity: 'Medium',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `On ${devLabel}, ${parts.join('; ')}.`,
      riskAndImpact:
        'Unlogged allow rules impede incident forensics, and perimeter allow rules lacking IPS/AV/threat profiles fail to inspect permitted flows.',
      remediationGuidance:
        'Enable session-end logging across active allow rules and attach IPS/Anti-Spyware/Vulnerability Protection profiles to perimeter rules.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1', 'CIS Firewall Benchmark'],
    });
  } else {
    drafts.push({
      findingId: 'NET-FW-004',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-004',
      title: 'Active Allow Rules Include Logging and Perimeter Security Profile Attachments',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Reviewed ${enabledAllowRules.length} active allow rule(s) on ${devLabel}; logging and perimeter security profile baselines are satisfied.`,
      riskAndImpact: 'Consistent rule logging and inspection profiles support detection and response.',
      remediationGuidance: 'Audit security profile contents periodically to confirm strict alert/block actions.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1'],
    });
  }

  // NET-FW-005: Deterministically Shadowed / Unreachable Firewall Rules
  const shadowedPairs: string[] = [];
  for (let i = 1; i < enabledRules.length; i++) {
    const current = enabledRules[i];
    for (let j = 0; j < i; j++) {
      const prior = enabledRules[j];
      if (
        setSuperset(prior.sourceZones, current.sourceZones) &&
        setSuperset(prior.destinationZones, current.destinationZones) &&
        setSuperset(prior.sourceAddresses, current.sourceAddresses) &&
        setSuperset(prior.destinationAddresses, current.destinationAddresses) &&
        setSuperset(prior.services, current.services)
      ) {
        shadowedPairs.push(
          `${current.ruleId} (${current.name}, action=${current.action}) shadowed by earlier rule ${prior.ruleId} (${prior.name}, action=${prior.action})`
        );
        break;
      }
    }
  }

  if (shadowedPairs.length > 0) {
    drafts.push({
      findingId: 'NET-FW-005',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-005',
      title: `Deterministically Shadowed / Unreachable Firewall Rule(s) Detected (${shadowedPairs.length})`,
      severity: 'Medium',
      resultStatus: 'warning',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Ordered top-down policy evaluation on ${devLabel} found ${shadowedPairs.length} rule(s) completely shadowed by broader earlier rules: ${shadowedPairs.slice(0, 5).join('; ')}.`,
      riskAndImpact:
        'Shadowed rules never match traffic, creating false assurance (e.g., an intended deny or stricter inspection rule sitting below a broader allow rule).',
      remediationGuidance:
        'Reorder more specific deny/allow rules above broader rules and remove redundant shadowed entries after change-control review.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1'],
    });
  } else {
    drafts.push({
      findingId: 'NET-FW-005',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-005',
      title: 'No Direct Top-Down Rule Shadowing Detected in Exported Policy Table',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Deterministic top-down superset check across ${enabledRules.length} active rule(s) on ${devLabel} found no directly shadowed rules.`,
      riskAndImpact: 'Absence of direct rule shadowing reduces unintended policy bypass.',
      remediationGuidance: 'Continue validating address-group expansions during policy changes.',
      confidence: 'Medium',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.1'],
    });
  }

  // NET-FW-006: Configured Policy vs Verified Runtime Enforcement Boundary
  const runtimeVerified =
    normalized.runtimeEnforcementTelemetryCollected === true ||
    scope.runtimeEnforcementVerified === true;
  if (!runtimeVerified) {
    drafts.push({
      findingId: 'NET-FW-006',
      moduleId: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
      controlId: 'NET-FW-006',
      title: `Runtime Packet Enforcement Unverified (${enabledRules.length} Configured Rule(s) Audited Offline)`,
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Evaluated ${enabledRules.length} configured policy rule(s) on ${devLabel} from an offline configuration export${normalized.rulesTruncated ? ' (ruleset truncated to safety cap)' : ''}. Runtime packet enforcement telemetry was not collected (runtimeEnforcementTelemetryCollected=false). Presence of a configured firewall rule never proves traffic is blocked at runtime or across the wider network.`,
      riskAndImpact:
        'Uncommitted candidate changes, asymmetric routing, upstream bypass links, or disabled dataplane interfaces can diverge from exported configuration.',
      remediationGuidance:
        'Correlate offline firewall policy reviews with committed dataplane state, rule hit-count telemetry, and authorized network segmentation validation.',
      confidence: 'High',
      evidenceQuality: 'partial',
      benchmarkMapping: ['NIST SP 800-41 §4.1'],
    });
  }

  return drafts;
}

export const netFirewallAnyAnyRulesModule: ExecutableAssessmentModule = {
  id: NET_FIREWALL_ANY_ANY_RULES_MODULE_ID,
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
            evidenceId: NET_FIREWALL_POLICY_EVIDENCE_ID,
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
            evidenceId: NET_FIREWALL_POLICY_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const section = parsed.bundle.modules.firewallRules;
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_FIREWALL_RULES_SECTION',
            stage: 'evidence_collection',
            message:
              'Network & Firewall offline bundle does not include the required modules.firewallRules section.',
            evidenceId: NET_FIREWALL_POLICY_EVIDENCE_ID,
            recoverable: true,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildNetworkSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: NET_FIREWALL_POLICY_EVIDENCE_ID,
      sectionName: 'firewallRules',
      sectionData: section as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [NET_FIREWALL_POLICY_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [NET_FIREWALL_POLICY_EVIDENCE_ID],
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
    const scope = content.scope as NetworkBundleScopeMetadata;
    const normalized = normalizeFirewallPolicySection(section);

    const rawMaxUnlogged = Number(context.moduleSettings?.maxUnloggedAllowRules);
    const maxUnloggedAllowRules =
      Number.isFinite(rawMaxUnlogged) && rawMaxUnlogged >= 0 && rawMaxUnlogged <= 50
        ? Math.floor(rawMaxUnlogged)
        : 0;

    return evaluateFirewallPolicyChecks({
      normalized,
      device,
      scope,
      evidenceId: ev.evidenceId,
      evidenceSource: `offline_bundle:${content.schemaId}@${content.schemaVersion}`,
      evidenceTimestamp: ev.collectedAt,
      maxUnloggedAllowRules,
    });
  },
};
