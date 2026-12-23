import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_NETWORK_ROUTING_PEERS,
  buildNetworkSectionEvidence,
  checkNetworkDeviceScopeMatch,
  parseAndValidateNetworkOfflineBundle,
  type NetworkBundleScopeMetadata,
  type NetworkDeviceMetadata,
} from './bundleSchema.ts';

export const NET_ROUTING_PROTOCOL_AUTH_MODULE_ID = 'net_routing_protocol_auth';
export const NET_ROUTING_CONFIG_EVIDENCE_ID = 'net_routing_config';

export type RoutingAuthAlgorithm =
  | 'tcp-ao'
  | 'hmac-sha256'
  | 'sha256'
  | 'md5'
  | 'sha1'
  | 'cleartext'
  | 'none'
  | 'unknown';

export interface NormalizedBgpPeerRecord {
  readonly peerAddress: string;
  readonly peerAsn: number | null;
  readonly peerType: 'ebgp' | 'ibgp' | 'unknown';
  readonly enabled: boolean;
  readonly authEnabled: boolean | null;
  readonly authAlgorithm: RoutingAuthAlgorithm;
  readonly inboundPrefixListApplied: boolean | null;
  readonly outboundPrefixListApplied: boolean | null;
  readonly maxPrefixLimit: number | null;
  readonly gtsmTtlSecurityEnabled: boolean | null;
}

export interface NormalizedOspfAreaRecord {
  readonly areaId: string;
  readonly authType: RoutingAuthAlgorithm;
}

export interface NormalizedOspfInterfaceRecord {
  readonly interfaceName: string;
  readonly isTransitLink: boolean | null;
  readonly passive: boolean | null;
  readonly authType: RoutingAuthAlgorithm;
}

export interface NormalizedRoutingAuthEvidence {
  readonly status: string;
  readonly bgpEnabled: boolean | null;
  readonly ospfEnabled: boolean | null;
  readonly bgpPeers: readonly NormalizedBgpPeerRecord[] | null;
  readonly ospfPassiveInterfaceDefault: boolean | null;
  readonly ospfAreas: readonly NormalizedOspfAreaRecord[] | null;
  readonly ospfInterfaces: readonly NormalizedOspfInterfaceRecord[] | null;
  readonly runtimeAdjacencyVerified: boolean | null;
  readonly peersTruncated: boolean;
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

function normalizeRoutingAuthAlgo(raw: unknown): RoutingAuthAlgorithm {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase().replace(/[\s_]+/g, '-');
  if (v === 'tcp-ao' || v === 'tcpao' || v === 'ao') return 'tcp-ao';
  if (v === 'hmac-sha-256' || v === 'hmac-sha256' || v === 'hmac-sha-384' || v === 'hmac-sha-512') {
    return 'hmac-sha256';
  }
  if (v === 'sha256' || v === 'sha-256' || v === 'sha384' || v === 'sha512' || v === 'sha2') {
    return 'sha256';
  }
  if (v === 'md5' || v === 'message-digest' || v === 'tcp-md5') return 'md5';
  if (v === 'sha1' || v === 'sha-1' || v === 'hmac-sha1') return 'sha1';
  if (v === 'cleartext' || v === 'simple' || v === 'plaintext' || v === 'simple-password') {
    return 'cleartext';
  }
  if (v === 'none' || v === 'null' || v === 'disabled') return 'none';
  return 'unknown';
}

function normalizePeerType(raw: unknown): 'ebgp' | 'ibgp' | 'unknown' {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase();
  if (v === 'ebgp' || v === 'external') return 'ebgp';
  if (v === 'ibgp' || v === 'internal') return 'ibgp';
  return 'unknown';
}

export function normalizeRoutingAuthSection(
  raw: Record<string, unknown>
): NormalizedRoutingAuthEvidence {
  const rawPeers = Array.isArray(raw.bgpPeers) ? raw.bgpPeers : null;
  const rawAreas = Array.isArray(raw.ospfAreas) ? raw.ospfAreas : null;
  const rawIfaces = Array.isArray(raw.ospfInterfaces) ? raw.ospfInterfaces : null;

  const peersTruncated =
    raw.peersTruncated === true ||
    (rawPeers !== null && rawPeers.length > MAX_NETWORK_ROUTING_PEERS) ||
    (rawIfaces !== null && rawIfaces.length > MAX_NETWORK_ROUTING_PEERS);

  const bgpPeers: NormalizedBgpPeerRecord[] | null = rawPeers
    ? rawPeers
        .slice(0, MAX_NETWORK_ROUTING_PEERS)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          peerAddress: asNullableStr(item.peerAddress, 64) ?? `bgp-peer-${idx + 1}`,
          peerAsn: asNullableInt(item.peerAsn),
          peerType: normalizePeerType(item.peerType),
          enabled: item.enabled !== false,
          authEnabled: asNullableBool(item.authEnabled),
          authAlgorithm: normalizeRoutingAuthAlgo(item.authAlgorithm),
          inboundPrefixListApplied: asNullableBool(item.inboundPrefixListApplied),
          outboundPrefixListApplied: asNullableBool(item.outboundPrefixListApplied),
          maxPrefixLimit: asNullableInt(item.maxPrefixLimit),
          gtsmTtlSecurityEnabled: asNullableBool(item.gtsmTtlSecurityEnabled),
        }))
    : null;

  const ospfAreas: NormalizedOspfAreaRecord[] | null = rawAreas
    ? rawAreas
        .slice(0, MAX_NETWORK_ROUTING_PEERS)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          areaId: asNullableStr(item.areaId, 32) ?? `${idx}`,
          authType: normalizeRoutingAuthAlgo(item.authType),
        }))
    : null;

  const ospfInterfaces: NormalizedOspfInterfaceRecord[] | null = rawIfaces
    ? rawIfaces
        .slice(0, MAX_NETWORK_ROUTING_PEERS)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          interfaceName: asNullableStr(item.interfaceName, 64) ?? `ospf-iface-${idx + 1}`,
          isTransitLink: asNullableBool(item.isTransitLink),
          passive: asNullableBool(item.passive),
          authType: normalizeRoutingAuthAlgo(item.authType),
        }))
    : null;

  return {
    status: asNullableStr(raw.status, 32) ?? 'collected',
    bgpEnabled: asNullableBool(raw.bgpEnabled),
    ospfEnabled: asNullableBool(raw.ospfEnabled),
    bgpPeers,
    ospfPassiveInterfaceDefault: asNullableBool(raw.ospfPassiveInterfaceDefault),
    ospfAreas,
    ospfInterfaces,
    runtimeAdjacencyVerified: asNullableBool(raw.runtimeAdjacencyVerified),
    peersTruncated,
  };
}

export function evaluateRoutingProtocolAuthChecks(params: {
  readonly normalized: NormalizedRoutingAuthEvidence;
  readonly device: NetworkDeviceMetadata;
  readonly scope: NetworkBundleScopeMetadata;
  readonly evidenceId: string;
  readonly evidenceSource: string;
  readonly evidenceTimestamp: string;
  readonly maxBgpPrefixLimit: number;
}): AssessmentControlFindingDraft[] {
  const {
    normalized,
    device,
    scope,
    evidenceId,
    evidenceSource,
    evidenceTimestamp,
    maxBgpPrefixLimit,
  } = params;
  const drafts: AssessmentControlFindingDraft[] = [];
  const devLabel = `${device.hostname} (${device.vendorDisplayName})`;
  const runtimeNote =
    normalized.runtimeAdjacencyVerified === true || scope.runtimeEnforcementVerified
      ? 'Independent runtime routing adjacency summary was included.'
      : 'Evaluated from sanitized offline routing configuration only; BGP/OSPF key material is never retained, and live BGP RIB / OSPF LSDB tables are not inspected.';

  const activeBgpPeers = (normalized.bgpPeers ?? []).filter((p) => p.enabled);

  // NET-RTG-001: BGP Neighbor Cryptographic Authentication
  if (normalized.bgpEnabled === false) {
    drafts.push({
      findingId: 'NET-RTG-001',
      moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
      controlId: 'NET-RTG-001',
      title: 'BGP Neighbor Authentication Not Applicable (BGP Disabled)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `BGP routing is explicitly disabled in configuration on ${devLabel}.`,
      riskAndImpact: 'No active BGP peering attack surface is configured.',
      remediationGuidance: 'If BGP peering is enabled later, require TCP-AO or TCP MD5 authentication.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 7454 BGP Operations and Security', 'CIS Network Device Benchmark — Routing'],
    });
  } else if (normalized.bgpPeers === null || activeBgpPeers.length === 0) {
    drafts.push({
      findingId: 'NET-RTG-001',
      moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
      controlId: 'NET-RTG-001',
      title: 'BGP Neighbor Authentication Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No active bgpPeers metadata was supplied for ${devLabel} while bgpEnabled is not false.`,
      riskAndImpact: 'Unauthenticated BGP sessions are vulnerable to TCP reset attacks and route injection.',
      remediationGuidance: 'Export sanitized BGP neighbor auth flags and algorithm labels in modules.routingAuth.bgpPeers.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['RFC 7454 BGP Operations and Security', 'CIS Network Device Benchmark — Routing'],
    });
  } else {
    const cleartextPeers = activeBgpPeers.filter((p) => p.authAlgorithm === 'cleartext');
    const unauthPeers = activeBgpPeers.filter(
      (p) => p.authEnabled === false || p.authAlgorithm === 'none'
    );
    const unknownAuthPeers = activeBgpPeers.filter(
      (p) => p.authEnabled === null && p.authAlgorithm === 'unknown'
    );

    if (cleartextPeers.length > 0 || unauthPeers.length > 0) {
      const list = [...cleartextPeers, ...unauthPeers].map(
        (p) => `${p.peerAddress} (${p.peerType}, auth=${p.authAlgorithm})`
      );
      drafts.push({
        findingId: 'NET-RTG-001',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-001',
        title: `Unauthenticated or Weakly Configured BGP Peer(s) Detected (${list.length})`,
        severity: cleartextPeers.length > 0 ? 'Critical' : 'High',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Active BGP peer(s) on ${devLabel} lack cryptographic neighbor authentication: ${list.join('; ')}. ${runtimeNote}`,
        riskAndImpact:
          'Unauthenticated BGP peers permit spoofed TCP RST session teardown and fraudulent route hijacking.',
        remediationGuidance:
          'Enable TCP-AO (RFC 5925) or strong per-peer cryptographic neighbor authentication (or TCP MD5 where TCP-AO is unsupported by the peer) on every BGP session.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 7454 BGP Operations and Security', 'CIS Network Device Benchmark — Routing'],
      });
    } else if (unknownAuthPeers.length > 0) {
      drafts.push({
        findingId: 'NET-RTG-001',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-001',
        title: `BGP Authentication Metadata Missing on ${unknownAuthPeers.length} Peer(s)`,
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Authentication state was omitted for BGP peer(s) on ${devLabel}: ${unknownAuthPeers.map((p) => p.peerAddress).join(', ')}.`,
        riskAndImpact: 'Missing authentication metadata prevents confirming BGP session integrity.',
        remediationGuidance: 'Include authEnabled and authAlgorithm (tcp-ao / sha256 / md5 / none) per BGP neighbor.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['RFC 7454 BGP Operations and Security'],
      });
    } else {
      const algos = Array.from(new Set(activeBgpPeers.map((p) => p.authAlgorithm))).join(', ');
      drafts.push({
        findingId: 'NET-RTG-001',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-001',
        title: `All ${activeBgpPeers.length} Active BGP Peer(s) Enforce Cryptographic Authentication (${algos})`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${activeBgpPeers.length} active BGP peer(s) on ${devLabel} enforce cryptographic neighbor authentication (${algos}). ${runtimeNote}`,
        riskAndImpact: 'Neighbor authentication mitigates spoofed TCP resets and unauthorized session injection.',
        remediationGuidance: 'Prefer migrating legacy TCP MD5 peers to TCP-AO (RFC 5925) with HMAC-SHA-256 as peer support matures.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 7454 BGP Operations and Security'],
      });
    }
  }

  // NET-RTG-002: BGP Prefix-List Filtering & Maximum-Prefix Safeguards
  if (normalized.bgpEnabled === false) {
    drafts.push({
      findingId: 'NET-RTG-002',
      moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
      controlId: 'NET-RTG-002',
      title: 'BGP Prefix Filtering & Max-Prefix Not Applicable (BGP Disabled)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `BGP is disabled on ${devLabel}; route filtering checks are not applicable.`,
      riskAndImpact: 'No BGP route leaks or table exhaustion paths are active.',
      remediationGuidance: 'Apply strict inbound/outbound prefix-lists and max-prefix caps if BGP is enabled.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 7454 BGP Operations and Security §6'],
    });
  } else if (activeBgpPeers.length === 0) {
    drafts.push({
      findingId: 'NET-RTG-002',
      moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
      controlId: 'NET-RTG-002',
      title: 'BGP Prefix Filtering & Max-Prefix Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No active BGP peer filter metadata was supplied for ${devLabel}.`,
      riskAndImpact: 'Unfiltered BGP peers risk route leaks, bogon ingestion, and FIB/RIB memory exhaustion.',
      remediationGuidance: 'Export inboundPrefixListApplied, outboundPrefixListApplied, and maxPrefixLimit per BGP peer.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['RFC 7454 BGP Operations and Security §6'],
    });
  } else {
    const missingFilters: string[] = [];
    const missingOrHighMaxPrefix: string[] = [];
    const incompleteFilterPeers: string[] = [];

    for (const p of activeBgpPeers) {
      if (
        p.inboundPrefixListApplied === null &&
        p.outboundPrefixListApplied === null &&
        p.maxPrefixLimit === null
      ) {
        incompleteFilterPeers.push(p.peerAddress);
        continue;
      }
      if (p.peerType === 'ebgp') {
        if (p.inboundPrefixListApplied === false || p.outboundPrefixListApplied === false) {
          missingFilters.push(
            `${p.peerAddress} (in=${String(p.inboundPrefixListApplied)}, out=${String(p.outboundPrefixListApplied)})`
          );
        }
      }
      if (p.maxPrefixLimit === null || p.maxPrefixLimit <= 0) {
        missingOrHighMaxPrefix.push(`${p.peerAddress} (no max-prefix limit)`);
      } else if (p.maxPrefixLimit > maxBgpPrefixLimit) {
        missingOrHighMaxPrefix.push(
          `${p.peerAddress} (maxPrefix=${p.maxPrefixLimit} > baseline ${maxBgpPrefixLimit})`
        );
      }
    }

    if (missingFilters.length > 0 || missingOrHighMaxPrefix.length > 0) {
      const reasons: string[] = [];
      if (missingFilters.length > 0) reasons.push(`missing eBGP prefix filters: ${missingFilters.join(', ')}`);
      if (missingOrHighMaxPrefix.length > 0) {
        reasons.push(`missing/excessive max-prefix limits: ${missingOrHighMaxPrefix.join(', ')}`);
      }
      drafts.push({
        findingId: 'NET-RTG-002',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-002',
        title: 'BGP Peers Lack Explicit Prefix-List Filtering or Bounded Max-Prefix Limits',
        severity: missingFilters.length > 0 ? 'High' : 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `BGP route-filtering gaps on ${devLabel}: ${reasons.join('; ')}. ${runtimeNote}`,
        riskAndImpact:
          'Missing inbound/outbound prefix filters and unbounded max-prefix limits allow accidental route leaks, malicious prefix hijacking, and router RIB/FIB memory exhaustion.',
        remediationGuidance: `Apply explicit inbound and outbound prefix-lists/route-maps to all eBGP neighbors and configure maximum-prefix limits <= ${maxBgpPrefixLimit} per peer.`,
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 7454 BGP Operations and Security §6'],
      });
    } else if (incompleteFilterPeers.length > 0) {
      drafts.push({
        findingId: 'NET-RTG-002',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-002',
        title: `BGP Route Filter Metadata Incomplete (${incompleteFilterPeers.length} Peer(s))`,
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Route filtering and max-prefix fields were missing on ${devLabel} for peers: ${incompleteFilterPeers.join(', ')}.`,
        riskAndImpact: 'Unverified BGP filtering cannot confirm protection against route leaks.',
        remediationGuidance: 'Include prefix-list and maxPrefixLimit fields for every BGP neighbor.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['RFC 7454 BGP Operations and Security §6'],
      });
    } else {
      drafts.push({
        findingId: 'NET-RTG-002',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-002',
        title: `All ${activeBgpPeers.length} BGP Peer(s) Enforce Prefix Filtering & Bounded Max-Prefix Limits`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All active BGP peers on ${devLabel} apply explicit prefix-lists and maximum-prefix limits <= ${maxBgpPrefixLimit}. ${runtimeNote}`,
        riskAndImpact: 'Prefix filtering and max-prefix safeguards prevent route leaks and table exhaustion.',
        remediationGuidance: 'Consider pairing prefix-lists with RPKI ROA origin validation where supported.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 7454 BGP Operations and Security §6'],
      });
    }
  }

  // NET-RTG-003: eBGP GTSM (Generalized TTL Security Mechanism)
  const activeEbgpPeers = activeBgpPeers.filter((p) => p.peerType === 'ebgp');
  if (normalized.bgpEnabled === false || (activeBgpPeers.length > 0 && activeEbgpPeers.length === 0)) {
    drafts.push({
      findingId: 'NET-RTG-003',
      moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
      controlId: 'NET-RTG-003',
      title: 'eBGP GTSM / TTL Security Not Applicable (No Active eBGP Peers)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No active external BGP (eBGP) peers are configured on ${devLabel}.`,
      riskAndImpact: 'GTSM applies primarily to directly connected eBGP peering sessions.',
      remediationGuidance: 'Enable GTSM (ttl-security hops 1) if external eBGP peering is added.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 5082 GTSM', 'RFC 7454 §5.2'],
    });
  } else if (activeEbgpPeers.length === 0) {
    drafts.push({
      findingId: 'NET-RTG-003',
      moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
      controlId: 'NET-RTG-003',
      title: 'eBGP GTSM / TTL Security Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No eBGP peer GTSM metadata was supplied for ${devLabel}.`,
      riskAndImpact: 'Without GTSM, remote off-path packets can target the BGP control-plane CPU.',
      remediationGuidance: 'Export gtsmTtlSecurityEnabled per eBGP peer in modules.routingAuth.bgpPeers.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['RFC 5082 GTSM', 'RFC 7454 §5.2'],
    });
  } else {
    const noGtsm = activeEbgpPeers.filter((p) => p.gtsmTtlSecurityEnabled === false);
    const unknownGtsm = activeEbgpPeers.filter((p) => p.gtsmTtlSecurityEnabled === null);
    if (noGtsm.length > 0) {
      drafts.push({
        findingId: 'NET-RTG-003',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-003',
        title: `eBGP GTSM (TTL Security) Disabled on ${noGtsm.length} External Peer(s)`,
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `External BGP peer(s) on ${devLabel} do not enable GTSM (RFC 5082): ${noGtsm.map((p) => p.peerAddress).join(', ')}.`,
        riskAndImpact:
          'Without GTSM, spoofed remote packets with low TTL values can reach the router control plane and consume BGP processing resources.',
        remediationGuidance:
          'Enable BGP TTL Security (GTSM, e.g., ttl-security hops 1 for directly connected peers) in coordination with peering partners.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 5082 GTSM', 'RFC 7454 §5.2'],
      });
    } else if (unknownGtsm.length > 0) {
      drafts.push({
        findingId: 'NET-RTG-003',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-003',
        title: `eBGP GTSM Status Unverified on ${unknownGtsm.length} Peer(s)`,
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `gtsmTtlSecurityEnabled was omitted for eBGP peer(s) on ${devLabel}: ${unknownGtsm.map((p) => p.peerAddress).join(', ')}.`,
        riskAndImpact: 'Unverified TTL security cannot confirm control-plane packet filtering.',
        remediationGuidance: 'Include gtsmTtlSecurityEnabled boolean metadata per eBGP peer.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['RFC 5082 GTSM', 'RFC 7454 §5.2'],
      });
    } else {
      drafts.push({
        findingId: 'NET-RTG-003',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-003',
        title: `GTSM (TTL Security) Enabled on All ${activeEbgpPeers.length} eBGP Peer(s)`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${activeEbgpPeers.length} active eBGP peer(s) on ${devLabel} enforce GTSM (RFC 5082) TTL security.`,
        riskAndImpact: 'GTSM drops off-path spoofed BGP frames before they consume control-plane CPU.',
        remediationGuidance: 'Maintain GTSM alongside TCP-AO/MD5 authentication and control-plane policing (CoPP).',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 5082 GTSM', 'RFC 7454 §5.2'],
      });
    }
  }

  // NET-RTG-004: OSPF Cryptographic Authentication
  if (normalized.ospfEnabled === false) {
    drafts.push({
      findingId: 'NET-RTG-004',
      moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
      controlId: 'NET-RTG-004',
      title: 'OSPF Cryptographic Authentication Not Applicable (OSPF Disabled)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `OSPF routing is explicitly disabled on ${devLabel}.`,
      riskAndImpact: 'No active OSPF neighbor attack surface is configured.',
      remediationGuidance: 'Enforce HMAC-SHA-256 OSPF authentication if OSPF is enabled.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 7474 OSPF HMAC-SHA Authentication', 'CIS Network Device Benchmark — OSPF'],
    });
  } else {
    const areas = normalized.ospfAreas ?? [];
    const activeOspfIfaces = (normalized.ospfInterfaces ?? []).filter((i) => i.passive !== true);
    if (areas.length === 0 && activeOspfIfaces.length === 0) {
      drafts.push({
        findingId: 'NET-RTG-004',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-004',
        title: 'OSPF Authentication Posture Unverified',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `No ospfAreas or active ospfInterfaces authentication metadata was supplied for ${devLabel}.`,
        riskAndImpact: 'Unauthenticated OSPF adjacencies allow rogue routers on the segment to inject malicious LSAs and hijack traffic.',
        remediationGuidance: 'Export ospfAreas and ospfInterfaces authType metadata in modules.routingAuth.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['RFC 7474 OSPF HMAC-SHA Authentication', 'CIS Network Device Benchmark — OSPF'],
      });
    } else {
      const items: Array<{ label: string; auth: RoutingAuthAlgorithm }> = [
        ...areas.map((a) => ({ label: `area ${a.areaId}`, auth: a.authType })),
        ...activeOspfIfaces.map((i) => ({ label: `iface ${i.interfaceName}`, auth: i.authType })),
      ];
      const cleartext = items.filter((x) => x.auth === 'cleartext');
      const unauth = items.filter((x) => x.auth === 'none');
      const legacyMd5OrSha1 = items.filter((x) => x.auth === 'md5' || x.auth === 'sha1');
      const unknown = items.filter((x) => x.auth === 'unknown');

      if (cleartext.length > 0) {
        drafts.push({
          findingId: 'NET-RTG-004',
          moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
          controlId: 'NET-RTG-004',
          title: `Cleartext OSPF Authentication Detected (${cleartext.length} Area/Interface(s))`,
          severity: 'Critical',
          resultStatus: 'fail',
          evidenceReferences: [evidenceId],
          evidenceSource,
          evidenceTimestamp,
          technicalExplanation: `Cleartext/simple-password OSPF authentication is configured on ${devLabel}: ${cleartext.map((x) => x.label).join(', ')}. ${runtimeNote}`,
          riskAndImpact:
            'Type-1 cleartext OSPF authentication transmits the authentication string in every OSPF packet without cryptographic protection.',
          remediationGuidance:
            'Migrate all OSPF areas and active interfaces to cryptographic HMAC-SHA-256 (RFC 7474) authentication via key-chains.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['RFC 7474 OSPF HMAC-SHA Authentication', 'CIS Network Device Benchmark — OSPF'],
        });
      } else if (unauth.length > 0) {
        drafts.push({
          findingId: 'NET-RTG-004',
          moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
          controlId: 'NET-RTG-004',
          title: `Unauthenticated OSPF Area/Interface(s) Detected (${unauth.length})`,
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evidenceId],
          evidenceSource,
          evidenceTimestamp,
          technicalExplanation: `OSPF authentication is disabled ('none') on ${devLabel}: ${unauth.map((x) => x.label).join(', ')}. ${runtimeNote}`,
          riskAndImpact:
            'Unauthenticated OSPF interfaces permit any host on the broadcast domain to form a rogue adjacency and inject falsified LSAs.',
          remediationGuidance:
            'Enable cryptographic OSPF authentication (HMAC-SHA-256 preferred, or MD5 only on legacy hardware) across all active OSPF areas and links.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['RFC 7474 OSPF HMAC-SHA Authentication', 'CIS Network Device Benchmark — OSPF'],
        });
      } else if (legacyMd5OrSha1.length > 0) {
        drafts.push({
          findingId: 'NET-RTG-004',
          moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
          controlId: 'NET-RTG-004',
          title: `OSPF Uses Legacy MD5/SHA-1 Instead of HMAC-SHA-256 (${legacyMd5OrSha1.length} Entry/Entries)`,
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evidenceId],
          evidenceSource,
          evidenceTimestamp,
          technicalExplanation: `OSPF authentication is enabled on ${devLabel} but uses legacy MD5/SHA-1 on: ${legacyMd5OrSha1.map((x) => `${x.label} (${x.auth})`).join(', ')}.`,
          riskAndImpact:
            'While legacy OSPF MD5 blocks trivial unauthenticated peering, MD5 is cryptographically weak compared to RFC 7474 HMAC-SHA-256.',
          remediationGuidance: 'Upgrade OSPF key-chains to HMAC-SHA-256 (RFC 7474) where platform support allows.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['RFC 7474 OSPF HMAC-SHA Authentication'],
        });
      } else if (unknown.length > 0) {
        drafts.push({
          findingId: 'NET-RTG-004',
          moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
          controlId: 'NET-RTG-004',
          title: `OSPF Authentication Type Unverified (${unknown.length} Entry/Entries)`,
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evidenceId],
          evidenceSource,
          evidenceTimestamp,
          technicalExplanation: `OSPF authType metadata was unknown on ${devLabel}: ${unknown.map((x) => x.label).join(', ')}.`,
          riskAndImpact: 'Unverified OSPF authentication cannot confirm protection against rogue LSAs.',
          remediationGuidance: 'Include explicit authType values (hmac-sha256 / md5 / cleartext / none).',
          confidence: 'Low',
          evidenceQuality: 'partial',
          benchmarkMapping: ['RFC 7474 OSPF HMAC-SHA Authentication'],
        });
      } else {
        drafts.push({
          findingId: 'NET-RTG-004',
          moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
          controlId: 'NET-RTG-004',
          title: 'OSPF Enforces Strong SHA-2 Cryptographic Authentication',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evidenceId],
          evidenceSource,
          evidenceTimestamp,
          technicalExplanation: `All inspected OSPF areas and active interfaces on ${devLabel} enforce SHA-2 / HMAC-SHA-256 authentication. ${runtimeNote}`,
          riskAndImpact: 'Cryptographic OSPF authentication prevents unauthorized adjacency formation and LSA spoofing.',
          remediationGuidance: 'Rotate OSPF authentication key-chains cleanly with overlapping lifetimes.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['RFC 7474 OSPF HMAC-SHA Authentication'],
        });
      }
    }
  }

  // NET-RTG-005: OSPF Passive-Interface Default & Non-Transit Hygiene
  if (normalized.ospfEnabled === false) {
    drafts.push({
      findingId: 'NET-RTG-005',
      moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
      controlId: 'NET-RTG-005',
      title: 'OSPF Passive-Interface Hygiene Not Applicable (OSPF Disabled)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `OSPF is disabled on ${devLabel}; passive-interface controls are not applicable.`,
      riskAndImpact: 'No OSPF Hello packets are advertised on user/access segments.',
      remediationGuidance: 'Configure passive-interface default if OSPF is introduced.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — OSPF Passive Interface'],
    });
  } else {
    const exposedNonTransit = (normalized.ospfInterfaces ?? []).filter(
      (i) => i.isTransitLink === false && i.passive === false
    );
    if (normalized.ospfPassiveInterfaceDefault === null && exposedNonTransit.length === 0) {
      drafts.push({
        findingId: 'NET-RTG-005',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-005',
        title: 'OSPF Passive-Interface Default Posture Unverified',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Neither ospfPassiveInterfaceDefault nor non-transit ospfInterfaces passive state was provided for ${devLabel}.`,
        riskAndImpact: 'Advertising OSPF Hellos on user or server VLANs enables rogue neighbor discovery and routing attacks.',
        remediationGuidance: 'Include ospfPassiveInterfaceDefault and per-interface passive flags in modules.routingAuth.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['CIS Network Device Benchmark — OSPF Passive Interface'],
      });
    } else if (normalized.ospfPassiveInterfaceDefault === false || exposedNonTransit.length > 0) {
      const reasons: string[] = [];
      if (normalized.ospfPassiveInterfaceDefault === false) {
        reasons.push('passive-interface default is disabled');
      }
      if (exposedNonTransit.length > 0) {
        reasons.push(
          `non-transit interface(s) actively sending OSPF Hellos: ${exposedNonTransit.map((i) => i.interfaceName).join(', ')}`
        );
      }
      drafts.push({
        findingId: 'NET-RTG-005',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-005',
        title: 'OSPF Passive-Interface Default Disabled or Non-Transit Interfaces Exposed',
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `OSPF passive-interface gaps on ${devLabel}: ${reasons.join('; ')}.`,
        riskAndImpact:
          'Sending OSPF Hello packets onto stub/access VLANs leaks topology metadata and allows rogue endpoints to attempt OSPF peering.',
        remediationGuidance:
          'Configure passive-interface default globally under the OSPF process and explicitly issue no passive-interface only on authorized router-to-router transit links.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Network Device Benchmark — OSPF Passive Interface'],
      });
    } else {
      drafts.push({
        findingId: 'NET-RTG-005',
        moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
        controlId: 'NET-RTG-005',
        title: 'OSPF Enforces Passive-Interface Default on Non-Transit Segments',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `OSPF on ${devLabel} enables passive-interface default with zero exposed non-transit interfaces.`,
        riskAndImpact: 'Restricting OSPF Hellos strictly to explicit transit links eliminates rogue adjacency attempts on stub networks.',
        remediationGuidance: 'Ensure newly provisioned access SVIs inherit passive-interface default.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Network Device Benchmark — OSPF Passive Interface'],
      });
    }
  }

  return drafts;
}

export const netRoutingProtocolAuthModule: ExecutableAssessmentModule = {
  id: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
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
            evidenceId: NET_ROUTING_CONFIG_EVIDENCE_ID,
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
            evidenceId: NET_ROUTING_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const section = parsed.bundle.modules.routingAuth;
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_ROUTING_AUTH_SECTION',
            stage: 'evidence_collection',
            message:
              'Network & Firewall offline bundle does not include the required modules.routingAuth section.',
            evidenceId: NET_ROUTING_CONFIG_EVIDENCE_ID,
            recoverable: true,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildNetworkSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: NET_ROUTING_CONFIG_EVIDENCE_ID,
      sectionName: 'routingAuth',
      sectionData: section as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [NET_ROUTING_CONFIG_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [NET_ROUTING_CONFIG_EVIDENCE_ID],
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
    const normalized = normalizeRoutingAuthSection(section);

    const rawMaxPrefix = Number(context.moduleSettings?.maxBgpPrefixLimit);
    const maxBgpPrefixLimit =
      Number.isFinite(rawMaxPrefix) && rawMaxPrefix >= 10 && rawMaxPrefix <= 1000000
        ? Math.floor(rawMaxPrefix)
        : 50000;

    return evaluateRoutingProtocolAuthChecks({
      normalized,
      device,
      scope,
      evidenceId: ev.evidenceId,
      evidenceSource: `offline_bundle:${content.schemaId}@${content.schemaVersion}`,
      evidenceTimestamp: ev.collectedAt,
      maxBgpPrefixLimit,
    });
  },
};
