import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_NETWORK_SWITCHPORTS,
  buildNetworkSectionEvidence,
  checkNetworkDeviceScopeMatch,
  parseAndValidateNetworkOfflineBundle,
  type NetworkBundleScopeMetadata,
  type NetworkDeviceMetadata,
} from './bundleSchema.ts';

export const NET_L2_SWITCHPORT_HARDENING_MODULE_ID = 'net_l2_switchport_hardening';
export const NET_SWITCHPORT_CONFIG_EVIDENCE_ID = 'net_switchport_config';

export interface NormalizedAccessPortRecord {
  readonly name: string;
  readonly adminUp: boolean | null;
  readonly operUp: boolean | null;
  readonly isUnusedPort: boolean | null;
  readonly vlanId: number | null;
  readonly isQuarantineVlan: boolean | null;
  readonly portFastOrEdgeEnabled: boolean | null;
  readonly bpduGuardEnabled: boolean | null;
  readonly dhcpSnoopingTrusted: boolean | null;
  readonly portSecurityEnabled: boolean | null;
  readonly dot1xEnabled: boolean | null;
  readonly maxMacAddresses: number | null;
  readonly stormControlEnabled: boolean | null;
}

export interface NormalizedTrunkPortRecord {
  readonly name: string;
  readonly adminUp: boolean | null;
  readonly nativeVlanId: number | null;
  readonly allowedVlans: readonly number[];
  readonly allowsAllVlans: boolean | null;
  readonly dtpNegotiationEnabled: boolean | null;
  readonly rootGuardEnabled: boolean | null;
}

export interface NormalizedL2SwitchportEvidence {
  readonly status: string;
  readonly l2SwitchingEnabled: boolean | null;
  readonly globalBpduGuardDefault: boolean | null;
  readonly dhcpSnoopingEnabled: boolean | null;
  readonly dhcpSnoopingVlans: readonly number[];
  readonly daiEnabled: boolean | null;
  readonly daiVlans: readonly number[];
  readonly accessPorts: readonly NormalizedAccessPortRecord[] | null;
  readonly trunkPorts: readonly NormalizedTrunkPortRecord[] | null;
  readonly runtimeCamTableVerified: boolean | null;
  readonly portsTruncated: boolean;
}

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

function asVlanList(v: unknown, maxItems = 128): number[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((item): item is number => typeof item === 'number' && Number.isFinite(item) && item >= 1 && item <= 4094)
    .slice(0, maxItems)
    .map((n) => Math.trunc(n));
}

export function normalizeL2SwitchportSection(
  raw: Record<string, unknown>
): NormalizedL2SwitchportEvidence {
  const rawAccess = Array.isArray(raw.accessPorts) ? raw.accessPorts : null;
  const rawTrunks = Array.isArray(raw.trunkPorts) ? raw.trunkPorts : null;

  const portsTruncated =
    raw.portsTruncated === true ||
    (rawAccess !== null && rawAccess.length > MAX_NETWORK_SWITCHPORTS) ||
    (rawTrunks !== null && rawTrunks.length > MAX_NETWORK_SWITCHPORTS);

  const accessPorts: NormalizedAccessPortRecord[] | null = rawAccess
    ? rawAccess
        .slice(0, MAX_NETWORK_SWITCHPORTS)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          name: asNullableStr(item.name, 64) ?? `access-port-${idx + 1}`,
          adminUp: asNullableBool(item.adminUp),
          operUp: asNullableBool(item.operUp),
          isUnusedPort: asNullableBool(item.isUnusedPort),
          vlanId: asNullableInt(item.vlanId),
          isQuarantineVlan: asNullableBool(item.isQuarantineVlan),
          portFastOrEdgeEnabled: asNullableBool(item.portFastOrEdgeEnabled),
          bpduGuardEnabled: asNullableBool(item.bpduGuardEnabled),
          dhcpSnoopingTrusted: asNullableBool(item.dhcpSnoopingTrusted),
          portSecurityEnabled: asNullableBool(item.portSecurityEnabled),
          dot1xEnabled: asNullableBool(item.dot1xEnabled),
          maxMacAddresses: asNullableInt(item.maxMacAddresses),
          stormControlEnabled: asNullableBool(item.stormControlEnabled),
        }))
    : null;

  const trunkPorts: NormalizedTrunkPortRecord[] | null = rawTrunks
    ? rawTrunks
        .slice(0, MAX_NETWORK_SWITCHPORTS)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          name: asNullableStr(item.name, 64) ?? `trunk-port-${idx + 1}`,
          adminUp: asNullableBool(item.adminUp),
          nativeVlanId: asNullableInt(item.nativeVlanId),
          allowedVlans: asVlanList(item.allowedVlans, 128),
          allowsAllVlans: asNullableBool(item.allowsAllVlans),
          dtpNegotiationEnabled: asNullableBool(item.dtpNegotiationEnabled),
          rootGuardEnabled: asNullableBool(item.rootGuardEnabled),
        }))
    : null;

  return {
    status: asNullableStr(raw.status, 32) ?? 'collected',
    l2SwitchingEnabled: asNullableBool(raw.l2SwitchingEnabled),
    globalBpduGuardDefault: asNullableBool(raw.globalBpduGuardDefault),
    dhcpSnoopingEnabled: asNullableBool(raw.dhcpSnoopingEnabled),
    dhcpSnoopingVlans: asVlanList(raw.dhcpSnoopingVlans, 128),
    daiEnabled: asNullableBool(raw.daiEnabled),
    daiVlans: asVlanList(raw.daiVlans, 128),
    accessPorts,
    trunkPorts,
    runtimeCamTableVerified: asNullableBool(raw.runtimeCamTableVerified),
    portsTruncated,
  };
}

export function evaluateL2SwitchportChecks(params: {
  readonly normalized: NormalizedL2SwitchportEvidence;
  readonly device: NetworkDeviceMetadata;
  readonly scope: NetworkBundleScopeMetadata;
  readonly evidenceId: string;
  readonly evidenceSource: string;
  readonly evidenceTimestamp: string;
  readonly maxUnusedActivePorts: number;
}): AssessmentControlFindingDraft[] {
  const {
    normalized,
    device,
    scope,
    evidenceId,
    evidenceSource,
    evidenceTimestamp,
    maxUnusedActivePorts,
  } = params;
  const drafts: AssessmentControlFindingDraft[] = [];
  const devLabel = `${device.hostname} (${device.vendorDisplayName})`;
  const runtimeNote =
    normalized.runtimeCamTableVerified === true || scope.runtimeEnforcementVerified
      ? 'Independent runtime MAC/STP telemetry metadata was included.'
      : 'Evaluated from sanitized offline switch configuration only; live CAM/MAC tables, physical cable patches, and runtime STP topology convergence are not verified.';

  if (normalized.l2SwitchingEnabled === false) {
    for (const [cid, title] of [
      ['NET-L2-001', 'Access Port STP / BPDU Guard Not Applicable (L2 Switching Disabled)'],
      ['NET-L2-002', 'DHCP Snooping & DAI Not Applicable (L2 Switching Disabled)'],
      ['NET-L2-003', 'Trunk Hardening & Native VLAN 1 Check Not Applicable (L2 Switching Disabled)'],
      ['NET-L2-004', 'Unused Active Switchport Hygiene Not Applicable (L2 Switching Disabled)'],
      ['NET-L2-005', 'Port-Security / 802.1X NAC Not Applicable (L2 Switching Disabled)'],
    ] as const) {
      drafts.push({
        findingId: cid,
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: cid,
        title,
        severity: 'Informational',
        resultStatus: 'not_applicable',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Device ${devLabel} reports l2SwitchingEnabled=false (pure Layer-3 router/firewall without L2 switchports); control ${cid} is not applicable.`,
        riskAndImpact: 'No Layer-2 switchport attack surface is present on this appliance.',
        remediationGuidance: 'No Layer-2 switchport remediation required unless L2 switching is enabled.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Switch Benchmarks — Layer-2 Security'],
      });
    }
    return drafts;
  }

  const allAccessPorts = normalized.accessPorts ?? [];
  const activeAccessPorts = allAccessPorts.filter(
    (p) => p.adminUp !== false && p.isUnusedPort !== true
  );
  const allTrunks = (normalized.trunkPorts ?? []).filter((t) => t.adminUp !== false);

  // NET-L2-001: STP BPDU Guard & PortFast/Edge Protection on Access Ports
  if (normalized.accessPorts === null && normalized.globalBpduGuardDefault === null) {
    drafts.push({
      findingId: 'NET-L2-001',
      moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
      controlId: 'NET-L2-001',
      title: 'Access Port STP BPDU Guard Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Neither globalBpduGuardDefault nor accessPorts inventory was provided for ${devLabel}.`,
      riskAndImpact: 'Missing BPDU Guard on edge ports allows rogue switches to inject BPDUs and hijack the Spanning-Tree Root Bridge.',
      remediationGuidance: 'Include globalBpduGuardDefault and per-port bpduGuardEnabled/portFastOrEdgeEnabled fields in modules.l2Switchport.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Spanning-Tree BPDU Guard'],
    });
  } else {
    const portsWithoutBpduGuard = activeAccessPorts.filter((p) => {
      if (p.bpduGuardEnabled === true) return false;
      if (p.bpduGuardEnabled === false) return true;
      return !(normalized.globalBpduGuardDefault === true && p.portFastOrEdgeEnabled === true);
    });
    if (portsWithoutBpduGuard.length > 0) {
      const sample = portsWithoutBpduGuard
        .slice(0, 8)
        .map((p) => p.name)
        .join(', ');
      drafts.push({
        findingId: 'NET-L2-001',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-001',
        title: `BPDU Guard Missing on ${portsWithoutBpduGuard.length} Active Access Port(s)`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Active access port(s) on ${devLabel} lack BPDU Guard protection: ${sample}${portsWithoutBpduGuard.length > 8 ? '…' : ''}. ${runtimeNote}`,
        riskAndImpact:
          'An attacker or misconfigured downstream switch connected to an access port without BPDU Guard can forge superior BPDUs, hijack the Spanning-Tree topology, or cause Layer-2 denial of service.',
        remediationGuidance:
          'Enable global spanning-tree portfast bpduguard default (or explicit per-port bpduguard enable) on all access/edge ports and enable Root Guard on distribution downlinks.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Spanning-Tree BPDU Guard'],
      });
    } else if (activeAccessPorts.length === 0 && normalized.globalBpduGuardDefault !== true) {
      drafts.push({
        findingId: 'NET-L2-001',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-001',
        title: 'Global BPDU Guard Default Disabled (No Active Access Ports Reported)',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `globalBpduGuardDefault is disabled on ${devLabel} with zero active access ports reported in the bundle.`,
        riskAndImpact: 'Future access ports provisioned without explicit per-port BPDU Guard will remain unprotected.',
        remediationGuidance: 'Enable global BPDU Guard default on PortFast/edge interfaces.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Spanning-Tree BPDU Guard'],
      });
    } else {
      drafts.push({
        findingId: 'NET-L2-001',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-001',
        title: `STP BPDU Guard Enforced Across Active Access Ports (${activeAccessPorts.length} Inspected)`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${activeAccessPorts.length} active access port(s) on ${devLabel} enforce BPDU Guard. ${runtimeNote}`,
        riskAndImpact: 'BPDU Guard automatically err-disables edge ports receiving unexpected BPDUs.',
        remediationGuidance: 'Pair BPDU Guard with Root Guard on core/distribution inter-switch downlinks.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Spanning-Tree BPDU Guard'],
      });
    }
  }

  // NET-L2-002: DHCP Snooping & Dynamic ARP Inspection (DAI)
  const trustedAccessPorts = activeAccessPorts.filter((p) => p.dhcpSnoopingTrusted === true);
  if (normalized.dhcpSnoopingEnabled === null && normalized.daiEnabled === null) {
    drafts.push({
      findingId: 'NET-L2-002',
      moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
      controlId: 'NET-L2-002',
      title: 'DHCP Snooping & Dynamic ARP Inspection (DAI) Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Neither dhcpSnoopingEnabled nor daiEnabled metadata was supplied for ${devLabel}.`,
      riskAndImpact: 'Without DHCP Snooping and DAI, local hosts can perform rogue DHCP server attacks and ARP spoofing / MitM interception.',
      remediationGuidance: 'Include dhcpSnoopingEnabled, dhcpSnoopingVlans, daiEnabled, and daiVlans in modules.l2Switchport.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — DHCP Snooping & DAI'],
    });
  } else if (
    normalized.dhcpSnoopingEnabled === false ||
    trustedAccessPorts.length > 0 ||
    (normalized.dhcpSnoopingEnabled === true && normalized.daiEnabled === false)
  ) {
    const reasons: string[] = [];
    if (normalized.dhcpSnoopingEnabled === false) reasons.push('DHCP Snooping disabled');
    if (normalized.daiEnabled === false) reasons.push('Dynamic ARP Inspection (DAI) disabled');
    if (trustedAccessPorts.length > 0) {
      reasons.push(
        `${trustedAccessPorts.length} access port(s) erroneously configured as DHCP Snooping trusted (${trustedAccessPorts.map((p) => p.name).join(', ')})`
      );
    }
    const isHigh = normalized.dhcpSnoopingEnabled === false || trustedAccessPorts.length > 0;
    drafts.push({
      findingId: 'NET-L2-002',
      moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
      controlId: 'NET-L2-002',
      title: isHigh
        ? 'DHCP Snooping Disabled or Access Ports Misconfigured as Trusted'
        : 'Dynamic ARP Inspection (DAI) Disabled on Access Switch',
      severity: isHigh ? 'High' : 'Medium',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `First-hop Layer-2 spoofing protection gaps on ${devLabel}: ${reasons.join('; ')}. ${runtimeNote}`,
      riskAndImpact:
        'Missing DHCP Snooping and DAI allows rogue DHCP servers, DHCP starvation, and ARP cache poisoning for local Man-in-the-Middle attacks.',
      remediationGuidance:
        'Enable DHCP Snooping and Dynamic ARP Inspection (DAI) on all user/access VLANs and mark ONLY authorized uplink/DHCP-server ports as trusted.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — DHCP Snooping & DAI'],
    });
  } else {
    drafts.push({
      findingId: 'NET-L2-002',
      moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
      controlId: 'NET-L2-002',
      title: `DHCP Snooping (${normalized.dhcpSnoopingVlans.length} VLAN(s)) & DAI (${normalized.daiVlans.length} VLAN(s)) Enabled`,
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `DHCP Snooping and Dynamic ARP Inspection (DAI) are enabled on ${devLabel} with zero untrusted access ports marked as DHCP trusted. ${runtimeNote}`,
      riskAndImpact: 'First-hop L2 binding validation blocks rogue DHCP offers and forged ARP replies.',
      remediationGuidance: 'Ensure newly created user VLANs are added to both DHCP Snooping and DAI VLAN lists.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — DHCP Snooping & DAI'],
    });
  }

  // NET-L2-003: Trunk Port Hardening, DTP & Native VLAN 1 Misuse
  if (normalized.trunkPorts === null) {
    drafts.push({
      findingId: 'NET-L2-003',
      moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
      controlId: 'NET-L2-003',
      title: 'Trunk Port Native VLAN & DTP Hardening Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No trunkPorts inventory was supplied for ${devLabel}.`,
      riskAndImpact: 'Default native VLAN 1, unrestricted trunk VLAN lists, and active DTP enable VLAN hopping attacks.',
      remediationGuidance: 'Include trunkPorts with nativeVlanId, allowedVlans, allowsAllVlans, and dtpNegotiationEnabled.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Trunk & Native VLAN Hardening'],
    });
  } else if (allTrunks.length === 0) {
    drafts.push({
      findingId: 'NET-L2-003',
      moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
      controlId: 'NET-L2-003',
      title: 'No Active Layer-2 Trunk Ports Configured',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Zero active trunk ports were reported in modules.l2Switchport.trunkPorts on ${devLabel}.`,
      riskAndImpact: 'No trunk native VLAN or DTP exposure exists.',
      remediationGuidance: 'Disable DTP and avoid native VLAN 1 if trunk links are configured later.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Trunk & Native VLAN Hardening'],
    });
  } else {
    const trunkIssues: string[] = [];
    for (const t of allTrunks) {
      if (t.nativeVlanId === 1) trunkIssues.push(`${t.name}: uses default native VLAN 1`);
      if (t.allowsAllVlans === true) trunkIssues.push(`${t.name}: permits unrestricted all VLANs`);
      if (t.allowedVlans.includes(1)) trunkIssues.push(`${t.name}: allows default VLAN 1 on trunk`);
      if (t.dtpNegotiationEnabled === true) trunkIssues.push(`${t.name}: DTP dynamic negotiation enabled`);
    }

    if (trunkIssues.length > 0) {
      drafts.push({
        findingId: 'NET-L2-003',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-003',
        title: `Trunk Port Hardening Violations Detected (${trunkIssues.length} Issue(s))`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Trunk configuration issues on ${devLabel}: ${trunkIssues.join('; ')}. ${runtimeNote}`,
        riskAndImpact:
          'Permitting default VLAN 1 as native, leaving DTP negotiation active, or allowing unrestricted VLAN lists enables switch-spoofing and double-tagging VLAN hopping attacks.',
        remediationGuidance:
          'Configure switchport nonegotiate (disable DTP), assign an unused non-1 native VLAN across both trunk ends, and explicitly prune switchport trunk allowed vlan lists.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Trunk & Native VLAN Hardening'],
      });
    } else {
      drafts.push({
        findingId: 'NET-L2-003',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-003',
        title: `All ${allTrunks.length} Active Trunk Port(s) Prune VLANs, Avoid Native VLAN 1 & Disable DTP`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${allTrunks.length} active trunk port(s) on ${devLabel} disable DTP, use dedicated non-1 native VLANs, and restrict allowed VLAN lists. ${runtimeNote}`,
        riskAndImpact: 'Pruned trunks without DTP or native VLAN 1 prevent VLAN hopping and switch spoofing.',
        remediationGuidance: 'Verify matching native VLAN configuration on peer switch uplinks.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Trunk & Native VLAN Hardening'],
      });
    }
  }

  // NET-L2-004: Unused Active Switchports & Quarantine VLAN Hygiene
  if (normalized.accessPorts === null) {
    drafts.push({
      findingId: 'NET-L2-004',
      moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
      controlId: 'NET-L2-004',
      title: 'Unused Switchport Shutdown & Quarantine VLAN Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No accessPorts inventory was provided for ${devLabel} to assess unused switchports.`,
      riskAndImpact: 'Active unused ports in production VLANs allow unauthorized physical plug-in access.',
      remediationGuidance: 'Include adminUp, operUp, isUnusedPort, vlanId, and isQuarantineVlan per access port.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Unused Switchport Hygiene'],
    });
  } else {
    const unusedActivePorts = allAccessPorts.filter(
      (p) =>
        (p.isUnusedPort === true && p.adminUp === true) ||
        (p.adminUp === true && p.operUp === false)
    );
    const unusedNonQuarantine = allAccessPorts.filter(
      (p) =>
        p.isUnusedPort === true &&
        (p.vlanId === 1 || p.isQuarantineVlan === false)
    );

    if (unusedActivePorts.length > maxUnusedActivePorts || unusedNonQuarantine.length > 0) {
      const reasons: string[] = [];
      if (unusedActivePorts.length > maxUnusedActivePorts) {
        reasons.push(
          `${unusedActivePorts.length} administratively UP unused port(s) exceed threshold (${maxUnusedActivePorts}): ${unusedActivePorts.slice(0, 6).map((p) => p.name).join(', ')}`
        );
      }
      if (unusedNonQuarantine.length > 0) {
        reasons.push(
          `${unusedNonQuarantine.length} unused port(s) remain in VLAN 1 or non-quarantine VLANs: ${unusedNonQuarantine.slice(0, 6).map((p) => `${p.name}(VLAN ${p.vlanId ?? '?'})`).join(', ')}`
        );
      }
      drafts.push({
        findingId: 'NET-L2-004',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-004',
        title: 'Unused Switchports Left Administratively Up or Outside Quarantine VLAN',
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Unused switchport hygiene issues on ${devLabel}: ${reasons.join('; ')}. ${runtimeNote}`,
        riskAndImpact:
          'Administratively enabled unused ports assigned to production or default VLAN 1 allow unauthorized physical devices to connect directly to internal networks.',
        remediationGuidance:
          'Administratively shut down all unused switchports and assign them to a dedicated unrouted dead/quarantine VLAN (never VLAN 1).',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Unused Switchport Hygiene'],
      });
    } else {
      drafts.push({
        findingId: 'NET-L2-004',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-004',
        title: 'Unused Switchports Administratively Shut Down & Parked in Quarantine VLAN',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Unused switchport count exceeding baseline (${maxUnusedActivePorts}) is zero on ${devLabel}, and reported unused ports are shut down in a quarantine VLAN.`,
        riskAndImpact: 'Disabling and quarantining unused ports reduces physical plug-in exposure.',
        remediationGuidance: 'Audit unused port shutdown status during regular closet inspections.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Unused Switchport Hygiene'],
      });
    }
  }

  // NET-L2-005: Access Port-Security / 802.1X NAC & Storm Control
  if (normalized.accessPorts === null || activeAccessPorts.length === 0) {
    drafts.push({
      findingId: 'NET-L2-005',
      moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
      controlId: 'NET-L2-005',
      title:
        normalized.accessPorts === null
          ? 'Access Port-Security & 802.1X NAC Posture Unverified'
          : 'Access Port-Security & 802.1X Not Applicable (No Active Access Ports)',
      severity: 'Informational',
      resultStatus: normalized.accessPorts === null ? 'insufficient_evidence' : 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation:
        normalized.accessPorts === null
          ? `No accessPorts inventory was supplied for ${devLabel}.`
          : `No active user access ports were reported on ${devLabel}.`,
      riskAndImpact: 'Without Port-Security MAC limits or 802.1X NAC, access ports are vulnerable to MAC flooding and unauthorized host connection.',
      remediationGuidance: 'Enforce 802.1X NAC and/or switchport port-security with bounded MAC limits on all active access ports.',
      confidence: normalized.accessPorts === null ? 'Low' : 'High',
      evidenceQuality: normalized.accessPorts === null ? 'partial' : 'verified',
      benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Port Security & 802.1X'],
    });
  } else {
    const unprotectedAccess = activeAccessPorts.filter(
      (p) => p.portSecurityEnabled === false && p.dot1xEnabled === false
    );
    const unverifiedAccess = activeAccessPorts.filter(
      (p) => p.portSecurityEnabled === null && p.dot1xEnabled === null
    );
    const missingStorm = activeAccessPorts.filter((p) => p.stormControlEnabled === false);

    if (unprotectedAccess.length > 0) {
      drafts.push({
        findingId: 'NET-L2-005',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-005',
        title: `${unprotectedAccess.length} Active Access Port(s) Lack Both 802.1X NAC and Port-Security`,
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Active access port(s) on ${devLabel} disable both IEEE 802.1X and Port-Security MAC limiting: ${unprotectedAccess.slice(0, 8).map((p) => p.name).join(', ')}. ${runtimeNote}`,
        riskAndImpact:
          'Unprotected access ports allow CAM table MAC-flooding attacks and permit unauthorized endpoints to join internal VLANs without authentication.',
        remediationGuidance:
          'Deploy IEEE 802.1X network access control and/or switchport port-security with bounded maximum MAC addresses and violation restrict/shutdown, plus broadcast storm control.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Port Security & 802.1X'],
      });
    } else if (unverifiedAccess.length > 0) {
      drafts.push({
        findingId: 'NET-L2-005',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-005',
        title: `Port-Security / 802.1X Status Unverified on ${unverifiedAccess.length} Active Port(s)`,
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Neither portSecurityEnabled nor dot1xEnabled was supplied for port(s) on ${devLabel}: ${unverifiedAccess.slice(0, 8).map((p) => p.name).join(', ')}.`,
        riskAndImpact: 'Missing port-security and 802.1X metadata prevents confirming Layer-2 admission controls.',
        remediationGuidance: 'Include portSecurityEnabled, dot1xEnabled, and stormControlEnabled per access port.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Port Security & 802.1X'],
      });
    } else if (missingStorm.length > 0) {
      drafts.push({
        findingId: 'NET-L2-005',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-005',
        title: `Port-Security/802.1X Configured, But Storm Control Missing on ${missingStorm.length} Access Port(s)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${activeAccessPorts.length} active access port(s) on ${devLabel} enforce Port-Security or 802.1X, but ${missingStorm.length} port(s) lack broadcast/multicast storm control.`,
        riskAndImpact: 'Without storm control, malfunctioning or hostile endpoints can saturate broadcast domains.',
        remediationGuidance: 'Configure broadcast and multicast storm-control thresholds on active edge switchports.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Port Security & Storm Control'],
      });
    } else {
      drafts.push({
        findingId: 'NET-L2-005',
        moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
        controlId: 'NET-L2-005',
        title: `All ${activeAccessPorts.length} Active Access Port(s) Enforce Port-Security / 802.1X & Storm Control`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${activeAccessPorts.length} active access port(s) on ${devLabel} enforce Port-Security or 802.1X NAC along with storm control. ${runtimeNote}`,
        riskAndImpact: 'Layer-2 admission controls and storm limits mitigate MAC flooding and unauthorized physical access.',
        remediationGuidance: 'Keep 802.1X authentication servers redundant and monitor port-security violation logs.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Cisco IOS / NX-OS Benchmarks — Port Security & 802.1X'],
      });
    }
  }

  return drafts;
}

export const netL2SwitchportHardeningModule: ExecutableAssessmentModule = {
  id: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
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
            evidenceId: NET_SWITCHPORT_CONFIG_EVIDENCE_ID,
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
            evidenceId: NET_SWITCHPORT_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const section = parsed.bundle.modules.l2Switchport;
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_L2_SWITCHPORT_SECTION',
            stage: 'evidence_collection',
            message:
              'Network & Firewall offline bundle does not include the required modules.l2Switchport section.',
            evidenceId: NET_SWITCHPORT_CONFIG_EVIDENCE_ID,
            recoverable: true,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildNetworkSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: NET_SWITCHPORT_CONFIG_EVIDENCE_ID,
      sectionName: 'l2Switchport',
      sectionData: section as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [NET_SWITCHPORT_CONFIG_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [NET_SWITCHPORT_CONFIG_EVIDENCE_ID],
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
    const normalized = normalizeL2SwitchportSection(section);

    const rawMaxUnused = Number(context.moduleSettings?.maxUnusedActivePorts);
    const maxUnusedActivePorts =
      Number.isFinite(rawMaxUnused) && rawMaxUnused >= 0 && rawMaxUnused <= 50
        ? Math.floor(rawMaxUnused)
        : 0;

    return evaluateL2SwitchportChecks({
      normalized,
      device,
      scope,
      evidenceId: ev.evidenceId,
      evidenceSource: `offline_bundle:${content.schemaId}@${content.schemaVersion}`,
      evidenceTimestamp: ev.collectedAt,
      maxUnusedActivePorts,
    });
  },
};
