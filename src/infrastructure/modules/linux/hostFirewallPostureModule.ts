import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import type { InfrastructureEvidence } from '../../types.ts';
import {
  buildLinuxSectionEvidence,
  parseAndValidateLinuxOfflineBundle,
  parseLinuxFileRecord,
  type LinuxBundleCollectionErrorRecord,
} from './bundleSchema.ts';

export const LINUX_FIREWALL_MODULE_ID = 'linux_host_firewall_posture';
export const LINUX_FIREWALL_EVIDENCE_ID = 'linux_firewall_ruleset';

interface ServiceState {
  readonly service: string;
  readonly active: string;
  readonly enabled: string;
}

export interface ParsedFirewallAnalysis {
  readonly activeFrameworks: string[];
  readonly installedInactiveFrameworks: string[];
  readonly detectedBackend: string;
  readonly inputDefaultPolicy: 'drop' | 'reject' | 'accept' | 'unknown';
  readonly outputDefaultPolicy: 'drop' | 'reject' | 'accept' | 'unknown';
  readonly broadInboundAcceptRules: string[];
  readonly managementPortOpenRules: string[];
  readonly loopbackAllowPresent: boolean;
  readonly runtimeReadable: boolean;
  readonly persistentConfigured: boolean;
  readonly bootServiceEnabled: boolean;
}

const MANAGEMENT_PORTS = new Set(['22', '2375', '2376', '3306', '5432', '6379', '9200', '27017', 'ssh']);

export function analyzeFirewallSection(
  section: Record<string, unknown>,
  bundleErrors: readonly LinuxBundleCollectionErrorRecord[]
): ParsedFirewallAnalysis {
  const services: ServiceState[] = Array.isArray(section.services)
    ? section.services
        .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object'))
        .map((s) => ({
          service: String(s.service ?? '').trim(),
          active: String(s.active ?? 'unknown').trim().toLowerCase(),
          enabled: String(s.enabled ?? 'unknown').trim().toLowerCase(),
        }))
    : [];

  const svcMap = new Map(services.map((s) => [s.service, s]));

  const nft = (section.nftables ?? {}) as Record<string, unknown>;
  const ipt = (section.iptables ?? {}) as Record<string, unknown>;
  const ufw = (section.ufw ?? {}) as Record<string, unknown>;
  const fwd = (section.firewalld ?? {}) as Record<string, unknown>;

  const nftText = typeof nft.runtimeRuleset === 'string' ? nft.runtimeRuleset : null;
  const iptText = typeof ipt.runtimeRules === 'string' ? ipt.runtimeRules : null;
  const ufwText = typeof ufw.statusVerbose === 'string' ? ufw.statusVerbose : null;
  const fwdState = typeof fwd.state === 'string' ? fwd.state.trim().toLowerCase() : null;
  const fwdZones = typeof fwd.listAllZones === 'string' ? fwd.listAllZones : null;

  const activeFrameworks: string[] = [];
  const installedInactiveFrameworks: string[] = [];

  // UFW active detection
  const ufwActive = Boolean(ufwText && /Status:\s*active/i.test(ufwText));
  if (ufwActive) activeFrameworks.push('ufw');
  else if (ufw.available) installedInactiveFrameworks.push('ufw');

  // firewalld active detection
  const fwdActive = fwdState === 'running' || svcMap.get('firewalld')?.active === 'active';
  if (fwdActive) activeFrameworks.push('firewalld');
  else if (fwd.available) installedInactiveFrameworks.push('firewalld');

  // Detect underlying kernel packet-filtering backend accurately
  const nftHasFirewalldTable = Boolean(nftText && /table\s+inet\s+firewalld\b/i.test(nftText));
  const nftHasInputChain = Boolean(nftText && /hook\s+input\b/i.test(nftText));
  const nftServiceActive = svcMap.get('nftables')?.active === 'active';
  const nftHasNonFirewalldInput = Boolean(
    nftHasInputChain && (!nftHasFirewalldTable || /table\s+(?:inet|ip|ip6)\s+(?!firewalld\b)\S+/i.test(nftText ?? ''))
  );

  let detectedBackend = 'unknown';
  if (fwdActive) {
    detectedBackend = nftHasFirewalldTable || nft.available ? 'firewalld (nftables backend)' : 'firewalld (iptables backend)';
  } else if (ufwActive) {
    detectedBackend = nft.available ? 'ufw (iptables-nft/netfilter backend)' : 'ufw (iptables backend)';
  } else if (nftHasInputChain || nftServiceActive) {
    detectedBackend = 'nftables (standalone)';
    activeFrameworks.push('nftables');
  } else if (nft.available && !nftHasInputChain && !nftServiceActive) {
    installedInactiveFrameworks.push('nftables');
  }

  // iptables active detection (only standalone when ufw/firewalld/nftables are not the active manager)
  const iptLines = iptText ? iptText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean) : [];
  const iptHasCustomRules = iptLines.some((l) => l.startsWith('-A '));
  const iptInputPolicyMatch = iptLines.find((l) => /^-P\s+INPUT\s+/i.test(l));
  const iptNonAcceptInput = Boolean(iptInputPolicyMatch && !/ACCEPT$/i.test(iptInputPolicyMatch));
  if ((iptHasCustomRules || iptNonAcceptInput) && !ufwActive && !fwdActive && !nftHasInputChain) {
    detectedBackend = 'iptables (standalone)';
    activeFrameworks.push('iptables');
  } else if (ipt.available && !iptHasCustomRules && !iptNonAcceptInput && !ufwActive && !fwdActive && !nftHasInputChain) {
    installedInactiveFrameworks.push('iptables');
  }

  // Only classify genuine competing active manager daemons as a conflict — never flag
  // firewalld/UFW coexisting with their own underlying nftables/iptables-nft backend!
  if (fwdActive && nftServiceActive && nftHasNonFirewalldInput && !activeFrameworks.includes('nftables')) {
    activeFrameworks.push('nftables');
  }
  if (ufwActive && nftServiceActive && !activeFrameworks.includes('nftables')) {
    activeFrameworks.push('nftables');
  }

  let inputDefaultPolicy: 'drop' | 'reject' | 'accept' | 'unknown' = 'unknown';
  let outputDefaultPolicy: 'drop' | 'reject' | 'accept' | 'unknown' = 'unknown';
  const broadInboundAcceptRules: string[] = [];
  const managementPortOpenRules: string[] = [];
  let loopbackAllowPresent = false;

  // Evaluate UFW
  if (ufwActive && ufwText) {
    const defMatch = /Default:\s*([a-z]+)\s*\(incoming\)\s*,\s*([a-z]+)\s*\(outgoing\)/i.exec(ufwText);
    if (defMatch) {
      const inc = defMatch[1].toLowerCase();
      const out = defMatch[2].toLowerCase();
      inputDefaultPolicy = inc === 'deny' ? 'drop' : inc === 'reject' ? 'reject' : inc === 'allow' ? 'accept' : 'unknown';
      outputDefaultPolicy = out === 'deny' ? 'drop' : out === 'reject' ? 'reject' : out === 'allow' ? 'accept' : 'unknown';
    }
    loopbackAllowPresent = true; // UFW manages loopback allow in before.rules by default
    for (const line of ufwText.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!/ALLOW IN/i.test(trimmed)) continue;
      if (/Anywhere/i.test(trimmed)) {
        if (/^Anywhere\s+ALLOW IN\s+Anywhere/i.test(trimmed)) {
          broadInboundAcceptRules.push(`ufw: ${trimmed}`);
        }
        const portMatch = /^(\d+|ssh)(?:\/(tcp|udp))?\s+/i.exec(trimmed);
        if (portMatch && MANAGEMENT_PORTS.has(portMatch[1].toLowerCase())) {
          managementPortOpenRules.push(`ufw: ${trimmed}`);
        }
      }
    }
  }

  // Evaluate firewalld
  if (fwdActive && fwdZones) {
    // Parse active zones (marked "(active)")
    const zoneBlocks = fwdZones.split(/\n(?=[A-Za-z0-9_-]+\s*(\(active\))?\n)/);
    const activeBlocks = zoneBlocks.filter((b) => /\(active\)/.test(b.split('\n')[0] ?? ''));
    const inspectBlocks = activeBlocks.length > 0 ? activeBlocks : zoneBlocks.slice(0, 1);
    loopbackAllowPresent = true; // firewalld allows loopback by default

    for (const block of inspectBlocks) {
      const zoneName = (block.split('\n')[0] ?? 'zone').trim();
      const targetMatch = /^\s*target:\s*([^\s]+)/m.exec(block);
      const target = targetMatch ? targetMatch[1].toLowerCase() : 'default';
      if (target === 'drop') inputDefaultPolicy = 'drop';
      else if (target === '%%reject%%' || target === 'reject' || target === 'default') {
        if (inputDefaultPolicy !== 'accept') inputDefaultPolicy = 'reject';
      } else if (target === 'accept') {
        inputDefaultPolicy = 'accept';
        broadInboundAcceptRules.push(`firewalld zone '${zoneName}' has target: ACCEPT`);
      }

      const svcLine = /^\s*services:\s*(.*)$/m.exec(block)?.[1] ?? '';
      const portLine = /^\s*ports:\s*(.*)$/m.exec(block)?.[1] ?? '';
      for (const s of svcLine.split(/\s+/).filter(Boolean)) {
        if (MANAGEMENT_PORTS.has(s.toLowerCase())) {
          managementPortOpenRules.push(`firewalld (${zoneName}): service ${s} open to zone`);
        }
      }
      for (const p of portLine.split(/\s+/).filter(Boolean)) {
        const portNum = p.split('/')[0] ?? '';
        if (MANAGEMENT_PORTS.has(portNum)) {
          managementPortOpenRules.push(`firewalld (${zoneName}): port ${p} open to zone`);
        }
      }
    }
  }

  // Evaluate nftables
  if (nftText && nftHasInputChain && inputDefaultPolicy === 'unknown') {
    const inputChainMatch = /chain\s+\S+\s*\{[^}]*hook\s+input[^}]*\}/is.exec(nftText);
    if (inputChainMatch) {
      const chainBody = inputChainMatch[0];
      const polMatch = /policy\s+(drop|reject|accept)\s*;/i.exec(chainBody);
      if (polMatch) {
        inputDefaultPolicy = polMatch[1].toLowerCase() as 'drop' | 'reject' | 'accept';
      }
      if (/iif(?:name)?\s+"?lo"?\s+accept/i.test(chainBody)) {
        loopbackAllowPresent = true;
      }
      for (const line of chainBody.split(/\r?\n/)) {
        const t = line.trim();
        if (!/\baccept\b/i.test(t) || /iif(?:name)?\s+"?lo"?/i.test(t) || /ct\s+state\s+established/i.test(t)) {
          continue;
        }
        if (/^accept\s*$/i.test(t) || /ip\s+saddr\s+0\.0\.0\.0\/0\s+accept/i.test(t)) {
          broadInboundAcceptRules.push(`nftables: ${t}`);
        }
        const dport = /(?:tcp|udp)\s+dport\s+\{?([0-9,\s]+)\}?\s+accept/i.exec(t);
        if (dport && !/saddr/i.test(t)) {
          for (const p of dport[1].split(/[,\s]+/).filter(Boolean)) {
            if (MANAGEMENT_PORTS.has(p)) {
              managementPortOpenRules.push(`nftables: unrestricted dport ${p} (${t})`);
            }
          }
        }
      }
    }
    const outputChainMatch = /chain\s+\S+\s*\{[^}]*hook\s+output[^}]*\}/is.exec(nftText);
    if (outputChainMatch) {
      const polMatch = /policy\s+(drop|reject|accept)\s*;/i.exec(outputChainMatch[0]);
      if (polMatch) {
        outputDefaultPolicy = polMatch[1].toLowerCase() as 'drop' | 'reject' | 'accept';
      }
    }
  }

  // Evaluate iptables
  if (iptText && inputDefaultPolicy === 'unknown' && iptLines.length > 0) {
    for (const line of iptLines) {
      const pIn = /^-P\s+INPUT\s+(DROP|REJECT|ACCEPT)$/i.exec(line);
      if (pIn) inputDefaultPolicy = pIn[1].toLowerCase() as 'drop' | 'reject' | 'accept';
      const pOut = /^-P\s+OUTPUT\s+(DROP|REJECT|ACCEPT)$/i.exec(line);
      if (pOut) outputDefaultPolicy = pOut[1].toLowerCase() as 'drop' | 'reject' | 'accept';

      if (/^-A\s+INPUT\b.*-i\s+lo\b.*-j\s+ACCEPT/i.test(line)) {
        loopbackAllowPresent = true;
      }
      if (/^-A\s+INPUT\b.*-j\s+ACCEPT\s*$/i.test(line)) {
        if (!/-i\s+lo\b/i.test(line) && !/--ctstate\s+.*ESTABLISHED/i.test(line) && !/--state\s+.*ESTABLISHED/i.test(line)) {
          if (!/--dport\b/i.test(line) && (!/-s\b/i.test(line) || /-s\s+0\.0\.0\.0\/0/i.test(line))) {
            broadInboundAcceptRules.push(`iptables: ${line}`);
          }
          const dp = /--dport\s+(\d+)/i.exec(line);
          if (dp && MANAGEMENT_PORTS.has(dp[1]) && (!/-s\b/i.test(line) || /-s\s+0\.0\.0\.0\/0/i.test(line))) {
            managementPortOpenRules.push(`iptables: unrestricted port ${dp[1]} (${line})`);
          }
        }
      }
    }
  }

  const nftPersist = parseLinuxFileRecord(nft.persistentConfig);
  const persistentConfigured = Boolean(
    (nftPersist?.readable && nftPersist.content && nftPersist.content.trim().length > 20) ||
      ufwActive ||
      fwdActive
  );
  const bootServiceEnabled = services.some((s) => s.enabled === 'enabled');

  const hadFirewallPermissionError = bundleErrors.some(
    (e) => e.section === 'firewall' && (e.code === 'PERMISSION_DENIED' || e.code === 'COMMAND_FAILED')
  );
  const runtimeReadable = Boolean(
    nftText !== null || iptText !== null || ufwText !== null || (fwdState !== null && fwdState !== '')
  ) && (!hadFirewallPermissionError || activeFrameworks.length > 0);

  return {
    activeFrameworks,
    installedInactiveFrameworks,
    detectedBackend,
    inputDefaultPolicy,
    outputDefaultPolicy,
    broadInboundAcceptRules,
    managementPortOpenRules,
    loopbackAllowPresent,
    runtimeReadable,
    persistentConfigured,
    bootServiceEnabled,
  };
}

export const linuxHostFirewallPostureModule: ExecutableAssessmentModule = {
  id: LINUX_FIREWALL_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateLinuxOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: LINUX_FIREWALL_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = parsed.bundle.modules.firewall;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_FIREWALL_SECTION',
            stage: 'evidence_collection',
            message: 'Offline Linux bundle does not contain a modules.firewall evidence section.',
            evidenceId: LINUX_FIREWALL_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildLinuxSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: LINUX_FIREWALL_EVIDENCE_ID,
      sectionName: 'firewall',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [LINUX_FIREWALL_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = batch.evidence.find((e) => e.evidenceType === LINUX_FIREWALL_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_FIREWALL_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_FIREWALL_EVIDENCE',
            stage: 'evidence_validation',
            message: 'Host firewall status and ruleset evidence is required.',
            evidenceId: LINUX_FIREWALL_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }
    return {
      valid: true,
      normalizedEvidence: [ev],
      missingRequiredEvidenceIds: [],
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const ev: InfrastructureEvidence | undefined = validated.normalizedEvidence.find(
      (e) => e.evidenceType === LINUX_FIREWALL_EVIDENCE_ID
    );
    if (!ev) return [];

    const evId = ev.evidenceId;
    const evSource = `${ev.sourceMetadata?.filename ?? 'offline_bundle'} :: modules.firewall`;
    const content = ev.content as Record<string, unknown>;
    const section = (content.section ?? {}) as Record<string, unknown>;
    const bundleErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as LinuxBundleCollectionErrorRecord[])
      : [];

    const findings: AssessmentControlFindingDraft[] = [];

    if (Boolean(content.stale)) {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-000-STALE',
        title: 'Offline Evidence Bundle Is Stale',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Imported bundle is ${String(content.ageHours ?? 'unknown')} hours old.`,
        riskAndImpact: 'Host firewall rulesets may have changed since collection.',
        remediationGuidance: 'Collect a fresh offline bundle with sovaeye-linux-collector.sh.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    const analysis = analyzeFirewallSection(section, bundleErrors);

    // If runtime rules could not be read due to permissions, never claim FAIL or PASS — report collection_error
    if (!analysis.runtimeReadable && analysis.activeFrameworks.length === 0) {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-COLLECTION',
        title: 'Runtime Host Firewall Ruleset Could Not Be Collected',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation:
          'Collector lacked privileges (CAP_NET_ADMIN / root) to query active nftables/iptables/ufw/firewalld runtime rulesets. Installed packages or persistent files alone do not prove an active runtime firewall.',
        riskAndImpact: 'Host firewall posture cannot be verified without runtime ruleset inspection and is never reported as PASS.',
        remediationGuidance: 'Run sovaeye-linux-collector.sh with read-only CAP_NET_ADMIN / root privileges to capture runtime firewall state.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
      return findings;
    }

    // LNX-FW-001: Active host firewall presence (distinguishing active vs installed-but-stopped)
    if (analysis.activeFrameworks.length === 0) {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-001',
        title: 'No Active Host Firewall Detected at Runtime',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation:
          analysis.installedInactiveFrameworks.length > 0
            ? `Firewall binaries are installed (${analysis.installedInactiveFrameworks.join(', ')}), but none have an active runtime inbound ruleset or running firewall manager.`
            : 'No active nftables, iptables, firewalld, or UFW firewall ruleset was detected at runtime.',
        riskAndImpact:
          'Without a host-based firewall, every listening local socket relies solely on upstream perimeter controls for network segmentation. (Note: this evaluates local host policy only and does not measure external network reachability.)',
        remediationGuidance:
          'Enable and persist a single supported host firewall framework (nftables, firewalld, or UFW) with a default-deny inbound policy.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['Linux Host Firewall: active runtime enforcement'],
      });
      return findings;
    }

    // LNX-FW-002: Conflicting active firewall frameworks
    if (analysis.activeFrameworks.length > 1) {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-002',
        title: `Conflicting Active Host Firewall Frameworks Detected (${analysis.activeFrameworks.join(', ')})`,
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Multiple firewall frameworks appear active concurrently: ${analysis.activeFrameworks.join(', ')}.`,
        riskAndImpact: 'Simultaneous firewall managers can overwrite each other’s chains or leave unintended packet-accept paths.',
        remediationGuidance: 'Standardize on a single host firewall manager and disable/mask competing firewall services.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-001',
        title: `Single Active Host Firewall Framework Verified (${analysis.activeFrameworks[0]})`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Detected active runtime host firewall managed by '${analysis.activeFrameworks[0]}' (enforcement path: ${analysis.detectedBackend}) with no competing firewall managers. Note: Evaluates local host rules only and does not claim external network exposure or perimeter reachability.`,
        riskAndImpact: 'Provides host-level network filtering defense-in-depth.',
        remediationGuidance: 'Maintain a single active host firewall framework.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // LNX-FW-003: Default inbound policy
    if (analysis.inputDefaultPolicy === 'drop' || analysis.inputDefaultPolicy === 'reject') {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-003',
        title: `Default-Deny Inbound Firewall Policy Enforced (${analysis.inputDefaultPolicy.toUpperCase()})`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Runtime inbound default policy is '${analysis.inputDefaultPolicy.toUpperCase()}'.`,
        riskAndImpact: 'Blocks unsolicited inbound traffic unless explicitly allowed.',
        remediationGuidance: 'Maintain default-deny inbound posture and audit allow rules regularly.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (analysis.inputDefaultPolicy === 'accept') {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-003',
        title: 'Host Firewall Inbound Default Policy Is Permissive (ACCEPT)',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Active framework (${analysis.activeFrameworks.join(', ')}) has an inbound default policy of ACCEPT.`,
        riskAndImpact: 'Any newly started listening daemon is automatically reachable at the host firewall layer.',
        remediationGuidance: 'Configure default inbound policy to DROP or REJECT after verifying loopback, established/related, and required management allow rules.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-003',
        title: 'Default Inbound Firewall Policy Could Not Be Determined',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: 'Unable to unambiguously parse the default inbound chain policy from the collected firewall output.',
        riskAndImpact: 'Inbound default-deny enforcement is unverified and is not marked PASS.',
        remediationGuidance: 'Verify default inbound policy directly via `nft list ruleset`, `ufw status verbose`, or `firewall-cmd --list-all-zones`.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    }

    // LNX-FW-004: Broad inbound accept rules
    if (analysis.broadInboundAcceptRules.length > 0) {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-004',
        title: `Overly Broad Inbound Accept Rules Detected (${analysis.broadInboundAcceptRules.length})`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Found unrestricted inbound allow rule(s): ${analysis.broadInboundAcceptRules.slice(0, 5).join('; ')}.`,
        riskAndImpact: 'Unrestricted inbound accept rules bypass default-deny host firewall protection.',
        remediationGuidance: 'Remove catch-all inbound ACCEPT rules and replace with least-privilege port and source-CIDR allow rules.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // LNX-FW-005: Unrestricted management-port inbound rules (explicitly noting local-only scope)
    if (analysis.managementPortOpenRules.length > 0) {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-005',
        title: `Management or Data-Plane Ports Allowed Without Source CIDR Restriction (${analysis.managementPortOpenRules.length})`,
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Host firewall permits inbound access from any source to sensitive service/management ports: ${analysis.managementPortOpenRules.slice(0, 5).join('; ')}. (Scope note: this assessment evaluates local host firewall policy only and does not claim external internet reachability.)`,
        riskAndImpact: 'Permitting SSH or database/container management ports from any source increases lateral movement exposure within the network.',
        remediationGuidance: 'Restrict inbound management port rules (e.g., TCP/22) to dedicated bastion/management subnets where operationally feasible.',
        confidence: 'Medium',
        evidenceQuality: 'verified',
      });
    }

    // LNX-FW-006: Persistence across reboots (runtime vs persistent / systemd enabled)
    if (!analysis.bootServiceEnabled || !analysis.persistentConfigured) {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-006',
        title: 'Host Firewall Persistence Across Reboots Not Confirmed',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: systemd & persistent config`,
        technicalExplanation: `Active runtime firewall detected (${analysis.activeFrameworks.join(', ')}), but boot enablement (enabled=${analysis.bootServiceEnabled}) or persistent ruleset file (persisted=${analysis.persistentConfigured}) was not confirmed.`,
        riskAndImpact: 'Runtime-only firewall rules are lost on system reboot, silently leaving the host unprotected.',
        remediationGuidance: 'Enable the chosen firewall service at boot (`systemctl enable nftables|firewalld|ufw`) and persist rules (e.g., `/etc/nftables.conf`).',
        confidence: 'Medium',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: LINUX_FIREWALL_MODULE_ID,
        controlId: 'LNX-FW-006',
        title: 'Host Firewall Service Enabled and Persisted for Boot',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: systemd & persistent config`,
        technicalExplanation: 'Host firewall service is enabled for boot and persistent configuration is present.',
        riskAndImpact: 'Ensures host firewall rules survive system restarts.',
        remediationGuidance: 'Keep runtime and persistent firewall rules synchronized after every change.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    return findings;
  },
};
