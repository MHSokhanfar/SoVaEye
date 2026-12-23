import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  buildVmwareSectionEvidence,
  parseAndValidateVmwareOfflineBundle,
  type ValidatedVmwareBundleEnvelope,
  type VmwareBundleScopeMetadata,
  type VmwareEvidenceConflict,
} from './bundleSchema.ts';

export const VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID = 'vmware_vswitch_network_isolation';
export const VMWARE_VSWITCH_POLICIES_EVIDENCE_ID = 'vmware_vswitch_policies';

export type NormalizedVlanType = 'none' | 'access' | 'trunk' | 'private_vlan' | 'unknown';

export type NormalizedTrafficRole =
  | 'management'
  | 'vmotion'
  | 'vsan'
  | 'storage'
  | 'ft'
  | 'vm_workload'
  | 'ids_monitoring'
  | 'mixed'
  | 'unknown';

export interface NormalizedSwitchSecurityPolicy {
  readonly allowPromiscuous: boolean | null;
  readonly forgedTransmits: boolean | null;
  readonly macChanges: boolean | null;
}

export interface NormalizedPortGroupRecord {
  readonly name: string;
  readonly key: string | null;
  readonly isUplinkPortGroup: boolean;
  readonly vlanId: number | null;
  readonly vlanType: NormalizedVlanType | null;
  readonly vlanTrunkRanges: readonly string[];
  readonly trafficRole: NormalizedTrafficRole;
  readonly authorizedPromiscuousContext: string | null;
  readonly allowPromiscuous: boolean | null;
  readonly forgedTransmits: boolean | null;
  readonly macChanges: boolean | null;
  readonly inheritsSecurityPolicy: boolean | null;
  readonly overrideSecurityPolicyAllowed: boolean | null;
  readonly activeUplinks: readonly string[] | null;
}

export interface NormalizedStandardSwitchRecord {
  readonly name: string;
  readonly uplinks: readonly string[] | null;
  readonly securityPolicy: NormalizedSwitchSecurityPolicy | null;
  readonly portGroups: readonly NormalizedPortGroupRecord[] | null;
}

export interface NormalizedVmkernelNicRecord {
  readonly device: string;
  readonly portGroupName: string | null;
  readonly switchName: string | null;
  readonly switchType: 'standard' | 'distributed' | 'unknown';
  readonly vlanId: number | null;
  readonly managementTrafficEnabled: boolean | null;
  readonly vmotionEnabled: boolean | null;
  readonly vsanEnabled: boolean | null;
  readonly faultToleranceEnabled: boolean | null;
  readonly storageTrafficEnabled: boolean | null;
  readonly provisioningEnabled: boolean | null;
}

export interface NormalizedPhysicalUplinkRecord {
  readonly device: string;
  readonly linkUp: boolean | null;
  readonly speedMb: number | null;
  readonly cdpOrLldpVisible: boolean | null;
  readonly physicalSwitchObserved: boolean | null;
}

export interface NormalizedVswitchHostRecord {
  readonly hostId: string;
  readonly hostname: string;
  readonly standardSwitches: readonly NormalizedStandardSwitchRecord[] | null;
  readonly vmkernelNics: readonly NormalizedVmkernelNicRecord[] | null;
  readonly physicalUplinks: readonly NormalizedPhysicalUplinkRecord[] | null;
}

export interface NormalizedDistributedSwitchRecord {
  readonly vdsId: string | null;
  readonly name: string;
  readonly version: string | null;
  readonly uplinkCount: number | null;
  readonly connectedHostNames: readonly string[];
  readonly portGroups: readonly NormalizedPortGroupRecord[] | null;
}

export interface NormalizedVswitchPoliciesEvidence {
  readonly status: string;
  readonly hosts: readonly NormalizedVswitchHostRecord[];
  readonly distributedSwitches: readonly NormalizedDistributedSwitchRecord[] | null;
  readonly physicalNetworkEvidenceCollected: boolean | null;
  readonly switchesTruncated: boolean;
  readonly portGroupsTruncated: boolean;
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

function asStr(v: unknown, fallback = 'unknown', maxLen = 128): string {
  return asNullableStr(v, maxLen) ?? fallback;
}

function asStrList(v: unknown, maxItems = 40, maxLen = 96): string[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, maxItems)
    .map((item) => item.trim().slice(0, maxLen));
}

function normalizeVlanType(v: unknown): NormalizedVlanType | null {
  if (typeof v !== 'string') return null;
  const n = v.trim().toLowerCase();
  if (n === 'none' || n === 'untagged') return 'none';
  if (n === 'access' || n === 'single') return 'access';
  if (n === 'trunk' || n === 'vgt' || n === 'range') return 'trunk';
  if (n === 'private_vlan' || n === 'pvlan') return 'private_vlan';
  if (n === 'unknown') return 'unknown';
  return null;
}

function normalizeTrafficRole(v: unknown, pgName: string): NormalizedTrafficRole {
  if (typeof v === 'string') {
    const n = v.trim().toLowerCase();
    if (n === 'management' || n === 'mgmt') return 'management';
    if (n === 'vmotion') return 'vmotion';
    if (n === 'vsan') return 'vsan';
    if (n === 'storage' || n === 'iscsi' || n === 'nfs') return 'storage';
    if (n === 'ft' || n === 'fault_tolerance') return 'ft';
    if (n === 'vm_workload' || n === 'vm' || n === 'guest') return 'vm_workload';
    if (n === 'ids_monitoring' || n === 'ids' || n === 'span' || n === 'monitoring')
      return 'ids_monitoring';
    if (n === 'mixed') return 'mixed';
    if (n === 'unknown') return 'unknown';
  }
  const lower = pgName.toLowerCase();
  if (/\bmanagement\b|mgmt/.test(lower)) return 'management';
  if (/vmotion/.test(lower)) return 'vmotion';
  if (/vsan/.test(lower)) return 'vsan';
  if (/iscsi|nfs|storage/.test(lower)) return 'storage';
  if (/\bids\b|mirror|span|tap/.test(lower)) return 'ids_monitoring';
  return 'unknown';
}

function normalizePortGroups(raw: unknown): NormalizedPortGroupRecord[] | null {
  if (!Array.isArray(raw)) return null;
  return raw
    .filter(
      (pg): pg is Record<string, unknown> =>
        Boolean(pg && typeof pg === 'object' && !Array.isArray(pg))
    )
    .slice(0, 150)
    .map((pgr, idx) => {
      const name = asStr(pgr.name, `portgroup-${idx + 1}`, 128);
      return {
        name,
        key: asNullableStr(pgr.key, 96),
        isUplinkPortGroup: Boolean(pgr.isUplinkPortGroup),
        vlanId: asNullableInt(pgr.vlanId),
        vlanType: normalizeVlanType(pgr.vlanType),
        vlanTrunkRanges: asStrList(pgr.vlanTrunkRanges, 20, 48),
        trafficRole: normalizeTrafficRole(pgr.trafficRole, name),
        authorizedPromiscuousContext: asNullableStr(pgr.authorizedPromiscuousContext, 200),
        allowPromiscuous: asNullableBool(pgr.allowPromiscuous),
        forgedTransmits: asNullableBool(pgr.forgedTransmits),
        macChanges: asNullableBool(pgr.macChanges),
        inheritsSecurityPolicy: asNullableBool(pgr.inheritsSecurityPolicy),
        overrideSecurityPolicyAllowed: asNullableBool(pgr.overrideSecurityPolicyAllowed),
        activeUplinks: Array.isArray(pgr.activeUplinks) ? asStrList(pgr.activeUplinks, 16, 48) : null,
      };
    });
}

/**
 * Counts approximate VLAN span across trunk range strings like "100-110", "4095", "0-4094".
 */
function countTrunkRangeVlans(ranges: readonly string[]): number {
  let total = 0;
  for (const r of ranges) {
    const match = /^(\d{1,4})(?:\s*-\s*(\d{1,4}))?$/.exec(r.trim());
    if (!match) continue;
    const start = Number(match[1]);
    const end = match[2] !== undefined ? Number(match[2]) : start;
    if (Number.isFinite(start) && Number.isFinite(end) && end >= start) {
      total += end - start + 1;
    }
  }
  return total;
}

export function normalizeVswitchPoliciesEvidence(
  rawSection: Record<string, unknown>
): NormalizedVswitchPoliciesEvidence {
  const rawHosts = Array.isArray(rawSection.hosts) ? rawSection.hosts : [];
  const hosts: NormalizedVswitchHostRecord[] = rawHosts
    .filter(
      (h): h is Record<string, unknown> =>
        Boolean(h && typeof h === 'object' && !Array.isArray(h))
    )
    .slice(0, 100)
    .map((hr, idx) => {
      const hostname = asStr(hr.hostname, `esxi-host-${idx + 1}`, 128);
      const standardSwitches: NormalizedStandardSwitchRecord[] | null = Array.isArray(
        hr.standardSwitches
      )
        ? hr.standardSwitches
            .filter(
              (s): s is Record<string, unknown> =>
                Boolean(s && typeof s === 'object' && !Array.isArray(s))
            )
            .slice(0, 40)
            .map((sr, sIdx) => {
              const rawSec =
                sr.securityPolicy &&
                typeof sr.securityPolicy === 'object' &&
                !Array.isArray(sr.securityPolicy)
                  ? (sr.securityPolicy as Record<string, unknown>)
                  : null;
              return {
                name: asStr(sr.name, `vSwitch${sIdx}`, 96),
                uplinks: Array.isArray(sr.uplinks) ? asStrList(sr.uplinks, 16, 48) : null,
                securityPolicy: rawSec
                  ? {
                      allowPromiscuous: asNullableBool(rawSec.allowPromiscuous),
                      forgedTransmits: asNullableBool(rawSec.forgedTransmits),
                      macChanges: asNullableBool(rawSec.macChanges),
                    }
                  : null,
                portGroups: normalizePortGroups(sr.portGroups),
              };
            })
        : null;

      const vmkernelNics: NormalizedVmkernelNicRecord[] | null = Array.isArray(hr.vmkernelNics)
        ? hr.vmkernelNics
            .filter(
              (n): n is Record<string, unknown> =>
                Boolean(n && typeof n === 'object' && !Array.isArray(n))
            )
            .slice(0, 40)
            .map((nr, nIdx) => {
              const rawType = String(nr.switchType ?? 'unknown').trim().toLowerCase();
              const switchType: NormalizedVmkernelNicRecord['switchType'] =
                rawType === 'standard' || rawType === 'vss'
                  ? 'standard'
                  : rawType === 'distributed' || rawType === 'vds'
                    ? 'distributed'
                    : 'unknown';
              return {
                device: asStr(nr.device, `vmk${nIdx}`, 32),
                portGroupName: asNullableStr(nr.portGroupName, 128),
                switchName: asNullableStr(nr.switchName, 96),
                switchType,
                vlanId: asNullableInt(nr.vlanId),
                managementTrafficEnabled: asNullableBool(nr.managementTrafficEnabled),
                vmotionEnabled: asNullableBool(nr.vmotionEnabled),
                vsanEnabled: asNullableBool(nr.vsanEnabled),
                faultToleranceEnabled: asNullableBool(nr.faultToleranceEnabled),
                storageTrafficEnabled: asNullableBool(nr.storageTrafficEnabled),
                provisioningEnabled: asNullableBool(nr.provisioningEnabled),
              };
            })
        : null;

      const physicalUplinks: NormalizedPhysicalUplinkRecord[] | null = Array.isArray(
        hr.physicalUplinks
      )
        ? hr.physicalUplinks
            .filter(
              (u): u is Record<string, unknown> =>
                Boolean(u && typeof u === 'object' && !Array.isArray(u))
            )
            .slice(0, 32)
            .map((ur, uIdx) => ({
              device: asStr(ur.device, `vmnic${uIdx}`, 32),
              linkUp: asNullableBool(ur.linkUp),
              speedMb: asNullableInt(ur.speedMb),
              cdpOrLldpVisible: asNullableBool(ur.cdpOrLldpVisible),
              physicalSwitchObserved: asNullableBool(ur.physicalSwitchObserved),
            }))
        : null;

      return {
        hostId: asStr(hr.hostId, `esxi-net-${idx + 1}-${hostname}`, 96),
        hostname,
        standardSwitches,
        vmkernelNics,
        physicalUplinks,
      };
    });

  const distributedSwitches: NormalizedDistributedSwitchRecord[] | null = Array.isArray(
    rawSection.distributedSwitches
  )
    ? rawSection.distributedSwitches
        .filter(
          (d): d is Record<string, unknown> =>
            Boolean(d && typeof d === 'object' && !Array.isArray(d))
        )
        .slice(0, 30)
        .map((dr, dIdx) => ({
          vdsId: asNullableStr(dr.vdsId, 96),
          name: asStr(dr.name, `vDS-${dIdx + 1}`, 128),
          version: asNullableStr(dr.version, 32),
          uplinkCount: asNullableInt(dr.uplinkCount),
          connectedHostNames: asStrList(dr.connectedHostNames, 100, 128),
          portGroups: normalizePortGroups(dr.portGroups),
        }))
    : null;

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    hosts,
    distributedSwitches,
    physicalNetworkEvidenceCollected: asNullableBool(rawSection.physicalNetworkEvidenceCollected),
    switchesTruncated: Boolean(rawSection.switchesTruncated),
    portGroupsTruncated: Boolean(rawSection.portGroupsTruncated),
  };
}

interface EffectivePortGroupEval {
  readonly scopeLabel: string;
  readonly switchKind: 'standard' | 'distributed';
  readonly switchName: string;
  readonly pg: NormalizedPortGroupRecord;
  readonly effectivePromiscuous: boolean | null;
  readonly effectiveForgedTransmits: boolean | null;
  readonly effectiveMacChanges: boolean | null;
}

export function evaluateVswitchNetworkIsolationChecks(params: {
  readonly evidenceId: string;
  readonly evidenceTimestamp: string;
  readonly evidenceSource: string;
  readonly data: NormalizedVswitchPoliciesEvidence;
  readonly scope: VmwareBundleScopeMetadata;
  readonly crossLayerConflicts: readonly VmwareEvidenceConflict[];
  readonly stale: boolean;
  readonly ageHours: number;
  readonly maxTrunkVlansPerPortGroup: number;
  readonly minRedundantUplinks: number;
}): AssessmentControlFindingDraft[] {
  const findings: AssessmentControlFindingDraft[] = [];
  const {
    evidenceId,
    evidenceTimestamp,
    evidenceSource,
    data,
    scope,
    crossLayerConflicts,
    stale,
    ageHours,
    maxTrunkVlansPerPortGroup,
    minRedundantUplinks,
  } = params;

  const baseRef = {
    moduleId: VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID,
    evidenceReferences: [evidenceId],
    evidenceSource,
    evidenceTimestamp,
  };

  // Collect effective policies and detect internal network policy contradictions
  const policyConflicts: string[] = [];
  const evaluatedPortGroups: EffectivePortGroupEval[] = [];
  let totalStandardSwitches = 0;
  let totalVdsSwitches = 0;

  for (const h of data.hosts) {
    const pgVlanByName = new Map<string, number>();

    for (const sw of h.standardSwitches ?? []) {
      totalStandardSwitches += 1;
      for (const pg of sw.portGroups ?? []) {
        if (pg.isUplinkPortGroup) continue;
        if (pg.vlanId !== null) pgVlanByName.set(pg.name.toLowerCase(), pg.vlanId);

        // Contradiction checks
        if (pg.vlanId === 4095 && pg.vlanType === 'access') {
          policyConflicts.push(
            `${h.hostname}/${sw.name}/${pg.name}: vlanId=4095 (VGT trunk all) contradicts vlanType='access'`
          );
        }
        if (
          pg.inheritsSecurityPolicy === true &&
          sw.securityPolicy &&
          ((pg.allowPromiscuous !== null &&
            sw.securityPolicy.allowPromiscuous !== null &&
            pg.allowPromiscuous !== sw.securityPolicy.allowPromiscuous) ||
            (pg.forgedTransmits !== null &&
              sw.securityPolicy.forgedTransmits !== null &&
              pg.forgedTransmits !== sw.securityPolicy.forgedTransmits) ||
            (pg.macChanges !== null &&
              sw.securityPolicy.macChanges !== null &&
              pg.macChanges !== sw.securityPolicy.macChanges))
        ) {
          policyConflicts.push(
            `${h.hostname}/${sw.name}/${pg.name}: port group claims inheritsSecurityPolicy=true while overriding parent vSwitch security policy`
          );
        }

        const effectivePromiscuous =
          pg.allowPromiscuous !== null
            ? pg.allowPromiscuous
            : pg.inheritsSecurityPolicy === true
              ? sw.securityPolicy?.allowPromiscuous ?? null
              : null;
        const effectiveForgedTransmits =
          pg.forgedTransmits !== null
            ? pg.forgedTransmits
            : pg.inheritsSecurityPolicy === true
              ? sw.securityPolicy?.forgedTransmits ?? null
              : null;
        const effectiveMacChanges =
          pg.macChanges !== null
            ? pg.macChanges
            : pg.inheritsSecurityPolicy === true
              ? sw.securityPolicy?.macChanges ?? null
              : null;

        evaluatedPortGroups.push({
          scopeLabel: `${h.hostname}/${sw.name}/${pg.name}`,
          switchKind: 'standard',
          switchName: sw.name,
          pg,
          effectivePromiscuous,
          effectiveForgedTransmits,
          effectiveMacChanges,
        });
      }
    }

    // Check VMkernel VLAN vs port group VLAN conflict
    for (const vmk of h.vmkernelNics ?? []) {
      if (vmk.portGroupName && vmk.vlanId !== null) {
        const expectedVlan = pgVlanByName.get(vmk.portGroupName.toLowerCase());
        if (expectedVlan !== undefined && expectedVlan !== vmk.vlanId) {
          policyConflicts.push(
            `${h.hostname}/${vmk.device}: VMkernel VLAN ${vmk.vlanId} contradicts port group '${vmk.portGroupName}' VLAN ${expectedVlan}`
          );
        }
      }
    }
  }

  for (const vds of data.distributedSwitches ?? []) {
    totalVdsSwitches += 1;
    for (const pg of vds.portGroups ?? []) {
      if (pg.isUplinkPortGroup) continue;
      if (pg.vlanId === 4095 && pg.vlanType === 'access') {
        policyConflicts.push(
          `vDS:${vds.name}/${pg.name}: vlanId=4095 contradicts vlanType='access'`
        );
      }
      evaluatedPortGroups.push({
        scopeLabel: `vDS:${vds.name}/${pg.name}`,
        switchKind: 'distributed',
        switchName: vds.name,
        pg,
        effectivePromiscuous: pg.allowPromiscuous,
        effectiveForgedTransmits: pg.forgedTransmits,
        effectiveMacChanges: pg.macChanges,
      });
    }
  }

  // VMW-NET-000: Scope, freshness, truncation & conflicting network policy evidence
  const scopeNotes: string[] = [];
  if (scope.singleHostSnapshot || scope.coverageLevel === 'single_esxi_host') {
    scopeNotes.push(
      'Single ESXi host snapshot: virtual switch policies apply strictly to this host; vSphere Distributed Switch (vDS) posture across other cluster hosts cannot be inferred.'
    );
  } else if (!scope.vcenterWideClaimSupported) {
    scopeNotes.push(
      `Partial inventory coverage (${scope.coverageLevel}; ${data.hosts.length} host(s), ${totalStandardSwitches} Standard vSwitch(es), ${totalVdsSwitches} vDS).`
    );
  }
  if (stale) {
    scopeNotes.push(`Offline bundle is stale (${ageHours} hours old).`);
  }
  if (
    data.switchesTruncated ||
    data.portGroupsTruncated ||
    scope.truncatedSections.includes('vswitchPolicies')
  ) {
    scopeNotes.push(
      'Virtual switch or port group lists were truncated by collector bounds; additional port groups were not evaluated.'
    );
  }

  if (crossLayerConflicts.length > 0 || policyConflicts.length > 0) {
    const conflictSummaries = [
      ...crossLayerConflicts.map((c) => `[${c.code}] ${c.detail}`),
      ...policyConflicts.map((d) => `[VSWITCH_POLICY_CONFLICT] ${d}`),
    ];
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-000-CONFLICT',
      controlId: 'VMW-NET-000',
      title: 'Conflicting Virtual Switch / Port Group Network Policy Evidence Detected',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Contradictory virtual networking policy evidence was detected: ${conflictSummaries.join(' ')}`,
      riskAndImpact:
        'Contradictory vSwitch/port-group inheritance or VLAN metadata indicates configuration drift, stale cached views, or inconsistent offline export records.',
      remediationGuidance:
        'Re-collect read-only vSwitch, vDS, port group, and VMkernel configuration directly from vCenter/ESXi and resolve conflicting overrides.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware vSphere Networking Security Policies'],
    });
  } else if (scopeNotes.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-000-SCOPE',
      controlId: 'VMW-NET-000',
      title: 'Virtual Network Assessment Scope, Freshness & Coverage Boundaries',
      severity: stale ? 'Medium' : 'Informational',
      resultStatus: stale || data.switchesTruncated || data.portGroupsTruncated ? 'warning' : 'not_assessed',
      technicalExplanation: scopeNotes.join(' '),
      riskAndImpact:
        'Truncated, single-host, or stale virtual networking exports cannot verify uniform segmentation across uncollected hosts or distributed switches.',
      remediationGuidance:
        'Export a complete, fresh read-only vCenter networking snapshot covering all Standard vSwitches, vDS port groups, and VMkernel interfaces.',
      confidence: 'High',
      evidenceQuality: data.switchesTruncated || data.portGroupsTruncated ? 'partial' : 'verified',
    });
  }

  if (totalStandardSwitches === 0 && totalVdsSwitches === 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-000-NOSWITCHES',
      controlId: 'VMW-NET-000-EMPTY',
      title: 'Insufficient Evidence: No Standard vSwitch or vDS Inventory Collected',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        'The modules.vswitchPolicies section contained zero Standard vSwitches and zero vSphere Distributed Switches. Virtual network security policies and VLAN isolation could not be evaluated.',
      riskAndImpact: 'Unverified virtual switching and port group policies cannot be treated as compliant.',
      remediationGuidance:
        'Collect read-only Standard vSwitch, vDS, port group, and VMkernel metadata via the VMware collector and re-import.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
    return findings;
  }

  // VMW-NET-001: Switch Inventory (Standard vSwitch vs vDS) & Physical Segmentation Visibility Boundary
  // CRITICAL: Virtual switch settings NEVER prove physical switch VLAN isolation or end-to-end segmentation.
  const anyPhysicalSwitchObserved = data.hosts.some((h) =>
    (h.physicalUplinks ?? []).some((u) => u.physicalSwitchObserved === true)
  );
  const physicalEvidenceAvailable =
    data.physicalNetworkEvidenceCollected === true && anyPhysicalSwitchObserved;

  if (!physicalEvidenceAvailable) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-001-PHYSICAL-BOUNDARY',
      controlId: 'VMW-NET-001',
      title: `Virtual Switch Inventory Collected (${totalStandardSwitches} Standard vSwitch, ${totalVdsSwitches} vDS) — Physical Network Segmentation Unverified`,
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Inventoried ${totalStandardSwitches} Standard vSwitch(es) and ${totalVdsSwitches} vSphere Distributed Switch(es) (${evaluatedPortGroups.length} non-uplink port group(s)). Physical switch ACLs, upstream VLAN trunk allowlists, and Layer-2/Layer-3 physical segmentation evidence were NOT collected (physicalNetworkEvidenceCollected=${String(data.physicalNetworkEvidenceCollected)}). Virtual switch configuration alone does NOT prove physical network segmentation and is never treated as PASS for end-to-end isolation.`,
      riskAndImpact:
        'Even hardened vSwitch/vDS VLAN tags can be bypassed or bridged if upstream physical switches permit unconstrained inter-VLAN routing, misconfigured native VLANs, or missing firewall ACLs.',
      remediationGuidance:
        'Correlate virtual switch findings with physical top-of-rack switch and firewall policy audits to validate end-to-end L2/L3 segmentation.',
      confidence: 'High',
      evidenceQuality: 'partial',
      benchmarkMapping: ['VMware vSphere Networking Security Policies', 'CIS VMware ESXi Benchmark'],
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-001-PASS',
      controlId: 'VMW-NET-001',
      title: `Virtual Switch Inventory & Correlated Physical Uplink Context Verified (${totalStandardSwitches} VSS, ${totalVdsSwitches} vDS)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Inventoried ${totalStandardSwitches} Standard vSwitch(es) and ${totalVdsSwitches} vDS (${evaluatedPortGroups.length} non-uplink port group(s)) with correlated physical uplink switch metadata declared. Continue verifying upstream firewall/routing ACLs independently.`,
      riskAndImpact: 'Structured virtual and uplink visibility supports accurate segmentation auditing.',
      remediationGuidance: 'Maintain synchronized vSwitch/vDS and physical top-of-rack switch documentation.',
      confidence: 'Medium',
      evidenceQuality: 'verified',
    });
  }

  // VMW-NET-002: Promiscuous Mode Policy (Context-Aware)
  const unauthorizedPromiscuous: string[] = [];
  const authorizedMonitoringPromiscuous: string[] = [];
  const missingPromiscuous: string[] = [];

  // Check Standard vSwitch default policies too
  for (const h of data.hosts) {
    for (const sw of h.standardSwitches ?? []) {
      if (sw.securityPolicy === null || sw.securityPolicy.allowPromiscuous === null) {
        missingPromiscuous.push(`${h.hostname}/${sw.name} (switch default)`);
      } else if (sw.securityPolicy.allowPromiscuous === true) {
        unauthorizedPromiscuous.push(`${h.hostname}/${sw.name} (vSwitch default allowPromiscuous=true)`);
      }
    }
  }

  for (const entry of evaluatedPortGroups) {
    if (entry.effectivePromiscuous === null) {
      missingPromiscuous.push(entry.scopeLabel);
    } else if (entry.effectivePromiscuous === true) {
      if (entry.pg.trafficRole === 'ids_monitoring') {
        authorizedMonitoringPromiscuous.push(
          `${entry.scopeLabel} (${entry.pg.authorizedPromiscuousContext ? `annotated context: ${entry.pg.authorizedPromiscuousContext}` : 'marked ids_monitoring without documented change/context reference'})`
        );
      } else {
        unauthorizedPromiscuous.push(
          `${entry.scopeLabel} (role=${entry.pg.trafficRole}, switchType=${entry.switchKind})`
        );
      }
    }
  }

  if (unauthorizedPromiscuous.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-002-FAIL',
      controlId: 'VMW-NET-002',
      title: `Promiscuous Mode Enabled on ${unauthorizedPromiscuous.length} Non-Monitoring Virtual Switch / Port Group(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Promiscuous Mode (allowPromiscuous=true) is enabled on non-monitoring virtual networking object(s): ${unauthorizedPromiscuous.slice(0, 12).join('; ')}${unauthorizedPromiscuous.length > 12 ? ` (+${unauthorizedPromiscuous.length - 12} more)` : ''}.${authorizedMonitoringPromiscuous.length > 0 ? ` Additionally, ${authorizedMonitoringPromiscuous.length} IDS/monitoring port group(s) have Promiscuous Mode enabled with context.` : ''}`,
      riskAndImpact:
        'Enabling Promiscuous Mode on general workload or management port groups allows any VM attached to that port group to capture unicast network traffic destined for other virtual machines.',
      remediationGuidance:
        'Set Promiscuous Mode to Reject on all Standard vSwitches, Standard port groups, and vDS port groups unless strictly isolated to a dedicated, documented IDS/SPAN monitoring port group.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 6.1', 'VMware SCG vSwitch.reject-promiscuous-mode'],
    });
  } else if (authorizedMonitoringPromiscuous.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-002-MONITORING-WARN',
      controlId: 'VMW-NET-002',
      title: `Promiscuous Mode Enabled on ${authorizedMonitoringPromiscuous.length} IDS / Monitoring Port Group(s) — Context Verification Required`,
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `General workload and management port groups reject Promiscuous Mode, but IDS/monitoring port group(s) allow Promiscuous Mode: ${authorizedMonitoringPromiscuous.join('; ')}. Context-aware evaluation treats documented monitoring taps as Warning rather than High Fail, subject to strict VM membership and VLAN scoping verification.`,
      riskAndImpact:
        'Even legitimate IDS/SPAN port groups can expose cross-VM traffic if unauthorized VMs are attached or VLAN filtering is overly broad.',
      remediationGuidance:
        'Confirm only authorized passive sensor VMs are attached to monitoring port groups, prefer vDS Port Mirroring over Promiscuous Mode where supported, and review approval tickets periodically.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 6.1'],
    });
  } else if (missingPromiscuous.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-002-MISSING',
      controlId: 'VMW-NET-002',
      title: `Insufficient Evidence: Promiscuous Mode Policy Missing on ${missingPromiscuous.length} Switch / Port Group(s)`,
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Effective Promiscuous Mode setting was not collected for: ${missingPromiscuous.slice(0, 10).join('; ')}. Missing security policy fields are never evaluated as PASS.`,
      riskAndImpact: 'Cannot verify that guest VMs are blocked from promiscuous traffic interception.',
      remediationGuidance: 'Collect complete vSwitch and vDS port group security policy flags and re-run.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-002-PASS',
      controlId: 'VMW-NET-002',
      title: `Promiscuous Mode Rejected Across All ${evaluatedPortGroups.length} Evaluated Port Group(s) and Switches`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified allowPromiscuous=false on all ${totalStandardSwitches} Standard vSwitch(es) and ${evaluatedPortGroups.length} non-uplink Standard/vDS port group(s).`,
      riskAndImpact: 'Virtual machines cannot passively sniff peer unicast traffic at the virtual switch layer.',
      remediationGuidance: 'Maintain Reject Promiscuous Mode via vDS templates and Host Profiles.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 6.1'],
    });
  }

  // VMW-NET-003: Forged Transmits, MAC Address Changes & vDS Port-Level Security Overrides
  const forgedOrMacViolations: string[] = [];
  const vdsOverrideWarnings: string[] = [];
  const missingForgedOrMac: string[] = [];

  for (const h of data.hosts) {
    for (const sw of h.standardSwitches ?? []) {
      if (
        sw.securityPolicy === null ||
        sw.securityPolicy.forgedTransmits === null ||
        sw.securityPolicy.macChanges === null
      ) {
        missingForgedOrMac.push(`${h.hostname}/${sw.name} (switch default)`);
      } else {
        const flags: string[] = [];
        if (sw.securityPolicy.forgedTransmits === true) flags.push('forgedTransmits=true');
        if (sw.securityPolicy.macChanges === true) flags.push('macChanges=true');
        if (flags.length > 0) {
          forgedOrMacViolations.push(`${h.hostname}/${sw.name} (${flags.join(', ')})`);
        }
      }
    }
  }

  for (const entry of evaluatedPortGroups) {
    if (entry.effectiveForgedTransmits === null || entry.effectiveMacChanges === null) {
      missingForgedOrMac.push(entry.scopeLabel);
    } else {
      const flags: string[] = [];
      if (entry.effectiveForgedTransmits === true) flags.push('forgedTransmits=true');
      if (entry.effectiveMacChanges === true) flags.push('macChanges=true');
      if (flags.length > 0) {
        forgedOrMacViolations.push(`${entry.scopeLabel} (${flags.join(', ')})`);
      }
    }
    if (entry.switchKind === 'distributed' && entry.pg.overrideSecurityPolicyAllowed === true) {
      vdsOverrideWarnings.push(`${entry.scopeLabel} (vDS port-level security policy override enabled)`);
    }
  }

  if (forgedOrMacViolations.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-003-FAIL',
      controlId: 'VMW-NET-003',
      title: `Forged Transmits and/or MAC Address Changes Accepted on ${forgedOrMacViolations.length} Virtual Switch / Port Group(s)`,
      severity: forgedOrMacViolations.some((v) => v.includes('forgedTransmits=true') && v.includes('macChanges=true'))
        ? 'High'
        : 'Medium',
      resultStatus: 'fail',
      technicalExplanation: `Virtual switch Layer-2 anti-spoofing protections are weakened on: ${forgedOrMacViolations.slice(0, 12).join('; ')}${forgedOrMacViolations.length > 12 ? ` (+${forgedOrMacViolations.length - 12} more)` : ''}.${vdsOverrideWarnings.length > 0 ? ` Additionally, vDS port-level overrides are allowed on: ${vdsOverrideWarnings.slice(0, 5).join('; ')}.` : ''}`,
      riskAndImpact:
        'Accepting Forged Transmits or MAC Address Changes permits guest OS workloads to spoof source MAC addresses, enabling ARP spoofing, MAC impersonation, and virtual switch policy evasion.',
      remediationGuidance:
        'Configure Forged Transmits = Reject and MAC Address Changes = Reject on all Standard vSwitches, Standard port groups, and vDS port groups (with documented exceptions only for specialized nested/NLB clusters), and disable vDS port-level security overrides.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: [
        'CIS VMware ESXi 8 Benchmark 6.2 / 6.3',
        'VMware SCG vSwitch.reject-forged-transmits / vSwitch.reject-mac-changes',
      ],
    });
  } else if (vdsOverrideWarnings.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-003-OVERRIDE-WARN',
      controlId: 'VMW-NET-003',
      title: `vDS Port-Level Security Policy Overrides Permitted on ${vdsOverrideWarnings.length} Port Group(s)`,
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `Forged Transmits and MAC Changes are rejected at the port-group level, but individual vDS port overrides are allowed on: ${vdsOverrideWarnings.join('; ')}.`,
      riskAndImpact:
        'Allowing per-port security overrides lets individual VM ports bypass port-group Reject policies without changing the parent port group.',
      remediationGuidance:
        'Disable Security Policy override permissions in vDS port group port-level configuration policies.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware vSphere Networking Security Policies'],
    });
  } else if (missingForgedOrMac.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-003-MISSING',
      controlId: 'VMW-NET-003',
      title: `Insufficient Evidence: Forged Transmits / MAC Changes Missing on ${missingForgedOrMac.length} Switch / Port Group(s)`,
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `forgedTransmits and/or macChanges policy settings were missing for: ${missingForgedOrMac.slice(0, 10).join('; ')}. Missing evidence is never evaluated as PASS.`,
      riskAndImpact: 'Layer-2 MAC spoofing protections at the virtual switch could not be confirmed.',
      remediationGuidance: 'Collect complete security policy attributes for all Standard vSwitches and vDS port groups.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-003-PASS',
      controlId: 'VMW-NET-003',
      title: 'Forged Transmits & MAC Address Changes Rejected Across All Evaluated Switches and Port Groups',
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified forgedTransmits=false and macChanges=false across all ${totalStandardSwitches} Standard vSwitch(es) and ${evaluatedPortGroups.length} non-uplink port group(s), with zero unsafe vDS security policy overrides.`,
      riskAndImpact: 'Guest virtual machines cannot transmit spoofed source MAC frames or alter effective NIC MAC addresses.',
      remediationGuidance: 'Maintain Reject policies consistently through vDS port group templates.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 6.2 / 6.3'],
    });
  }

  // VMW-NET-004: VLAN Tagging, Trunk VLAN (4095 / Broad Ranges) & Native/Untagged Exposure
  const highRiskTrunkPgs: string[] = [];
  const nativeOrUntaggedPgs: string[] = [];
  const missingVlanPgs: string[] = [];

  for (const entry of evaluatedPortGroups) {
    const pg = entry.pg;
    if (pg.vlanId === null && (pg.vlanType === null || pg.vlanType === 'unknown')) {
      missingVlanPgs.push(entry.scopeLabel);
      continue;
    }

    if (pg.vlanId === 4095) {
      highRiskTrunkPgs.push(`${entry.scopeLabel} (VLAN 4095 VGT — passes all VLANs to guest VMs)`);
    } else if (pg.vlanType === 'trunk') {
      const span = countTrunkRangeVlans(pg.vlanTrunkRanges);
      if (span === 0 || span > maxTrunkVlansPerPortGroup) {
        highRiskTrunkPgs.push(
          `${entry.scopeLabel} (trunk ranges=[${pg.vlanTrunkRanges.join(', ') || 'unspecified'}], span=${span || 'unknown'} > max ${maxTrunkVlansPerPortGroup})`
        );
      }
    } else if (pg.vlanId === 1) {
      nativeOrUntaggedPgs.push(`${entry.scopeLabel} (VLAN 1 default native VLAN)`);
    } else if (pg.vlanId === 0 || pg.vlanType === 'none') {
      nativeOrUntaggedPgs.push(
        `${entry.scopeLabel} (untagged VLAN 0 — relies entirely on unverified physical switch native VLAN)`
      );
    }
  }

  if (highRiskTrunkPgs.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-004-TRUNK-FAIL',
      controlId: 'VMW-NET-004',
      title: `Overly Broad VLAN Trunking or VLAN 4095 (VGT) Detected on ${highRiskTrunkPgs.length} Port Group(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Port group(s) expose all VLANs (4095) or overly broad VLAN trunk ranges: ${highRiskTrunkPgs.slice(0, 10).join('; ')}.${nativeOrUntaggedPgs.length > 0 ? ` Additionally, native/untagged VLANs detected on: ${nativeOrUntaggedPgs.slice(0, 6).join('; ')}.` : ''} Note: Virtual VLAN tags alone never guarantee physical switch segmentation.`,
      riskAndImpact:
        'Virtual Guest Tagging (VLAN 4095) or broad VLAN trunks allow attached VMs to inject arbitrary 802.1Q tags and reach management, storage, or restricted segments reachable on host uplinks.',
      remediationGuidance:
        'Replace VLAN 4095 with dedicated single-access VLAN port groups (VST), or strictly constrain vDS trunk ranges to the minimal explicitly required VLAN list for approved virtual appliances.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 6.4 / 6.5', 'VMware SCG vSwitch.forbid-vlan-4095'],
    });
  } else if (missingVlanPgs.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-004-MISSING',
      controlId: 'VMW-NET-004',
      title: `Insufficient Evidence: VLAN Configuration Missing on ${missingVlanPgs.length} Port Group(s)`,
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `VLAN ID and VLAN type metadata were missing for: ${missingVlanPgs.slice(0, 10).join('; ')}. Missing VLAN evidence is never evaluated as PASS.`,
      riskAndImpact: 'Cannot verify whether port groups expose VLAN 4095, broad trunks, or untagged native VLANs.',
      remediationGuidance: 'Collect explicit VLAN ID, VLAN type, and trunk range settings for every port group.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else if (nativeOrUntaggedPgs.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-004-NATIVE-WARN',
      controlId: 'VMW-NET-004',
      title: `Untagged (VLAN 0) or Default Native VLAN 1 Used on ${nativeOrUntaggedPgs.length} Port Group(s)`,
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `No VLAN 4095 or broad trunk port groups were found, but untagged or native VLAN 1 port group(s) are configured: ${nativeOrUntaggedPgs.slice(0, 10).join('; ')}. Untagged virtual port groups depend entirely on physical switch access/native VLAN isolation, which cannot be verified from vSphere alone.`,
      riskAndImpact:
        'Using native VLAN 1 or untagged VLAN 0 increases risk of VLAN hopping or unintended traffic sharing across physical trunk defaults.',
      remediationGuidance:
        'Assign explicit non-default dedicated 802.1Q VLAN IDs (Virtual Switch Tagging) for Management, vMotion, vSAN, Storage, and VM workload port groups, and validate physical switch native VLAN hardening.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 6.4', 'VMware SCG vSwitch.avoid-native-vlan'],
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-004-PASS',
      controlId: 'VMW-NET-004',
      title: `Explicit Scoped VLAN Tagging Configured Across All ${evaluatedPortGroups.length} Port Group(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified zero VLAN 4095 (VGT), zero overly broad trunk ranges (> ${maxTrunkVlansPerPortGroup} VLANs), and zero native VLAN 1 / untagged VLAN 0 port groups across ${evaluatedPortGroups.length} evaluated port group(s). Reminder: Virtual switch VLAN configuration alone does not prove physical switch ACL or L2/L3 isolation.`,
      riskAndImpact: 'Scoped Virtual Switch Tagging constrains VM port group traffic to explicit 802.1Q VLAN IDs.',
      remediationGuidance: 'Verify matching VLAN allowlists and inter-VLAN firewall controls on physical top-of-rack switches.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 6.4 / 6.5'],
    });
  }

  // VMW-NET-005: Management, vMotion, vSAN & Storage VMkernel Separation
  const mixedVmkViolations: string[] = [];
  const sharedVlanWithVmViolations: string[] = [];
  const missingVmkHosts: string[] = [];
  let totalVmksEvaluated = 0;

  // Build set of guest VM workload VLANs (across Standard + vDS)
  const vmWorkloadVlans = new Set<number>();
  for (const entry of evaluatedPortGroups) {
    if (
      entry.pg.trafficRole === 'vm_workload' &&
      entry.pg.vlanId !== null &&
      entry.pg.vlanId > 0 &&
      entry.pg.vlanId < 4095
    ) {
      vmWorkloadVlans.add(entry.pg.vlanId);
    }
  }

  for (const h of data.hosts) {
    if (h.vmkernelNics === null || h.vmkernelNics.length === 0) {
      missingVmkHosts.push(h.hostname);
      continue;
    }

    for (const vmk of h.vmkernelNics) {
      totalVmksEvaluated += 1;
      const enabledRoles: string[] = [];
      if (vmk.managementTrafficEnabled === true) enabledRoles.push('management');
      if (vmk.vmotionEnabled === true) enabledRoles.push('vmotion');
      if (vmk.vsanEnabled === true) enabledRoles.push('vsan');
      if (vmk.storageTrafficEnabled === true) enabledRoles.push('storage');
      if (vmk.faultToleranceEnabled === true) enabledRoles.push('ft');

      if (enabledRoles.length > 1) {
        mixedVmkViolations.push(
          `${h.hostname}/${vmk.device} (${vmk.portGroupName ?? 'unnamed'} combines ${enabledRoles.join(' + ')})`
        );
      }

      if (
        vmk.vlanId !== null &&
        vmWorkloadVlans.has(vmk.vlanId) &&
        (vmk.managementTrafficEnabled === true ||
          vmk.vmotionEnabled === true ||
          vmk.vsanEnabled === true ||
          vmk.storageTrafficEnabled === true)
      ) {
        sharedVlanWithVmViolations.push(
          `${h.hostname}/${vmk.device} (${enabledRoles.join('/')} shares VLAN ${vmk.vlanId} with guest VM workload port group)`
        );
      }
    }
  }

  if (mixedVmkViolations.length > 0 || sharedVlanWithVmViolations.length > 0) {
    const details = [...mixedVmkViolations, ...sharedVlanWithVmViolations];
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-005-FAIL',
      controlId: 'VMW-NET-005',
      title: 'Insufficient Virtual Network Separation for Management / vMotion / Storage VMkernel Traffic',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `VMkernel network separation deficiencies detected: ${details.slice(0, 12).join('; ')}.`,
      riskAndImpact:
        'Combining Management, vMotion, vSAN, or Storage traffic on a single VMkernel interface or sharing VLANs with guest VM workloads exposes hypervisor control-plane and unencrypted migration/storage traffic to lateral movement and traffic interception.',
      remediationGuidance:
        'Dedicate separate VMkernel interfaces and non-overlapping isolated VLANs for ESXi Management, vMotion (with vMotion encryption enabled), vSAN, and IP Storage, completely separated from guest VM workload VLANs.',
      confidence: 'High',
      evidenceQuality: missingVmkHosts.length > 0 ? 'partial' : 'verified',
      benchmarkMapping: [
        'CIS VMware ESXi 8 Benchmark 6.6 / 6.7',
        'VMware SCG Network.isolate-management / Network.isolate-vmotion',
      ],
    });
  } else if (missingVmkHosts.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-005-MISSING',
      controlId: 'VMW-NET-005',
      title: `Insufficient Evidence: VMkernel Interface Metadata Missing on ${missingVmkHosts.length} Host(s)`,
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `VMkernel NIC (vmk*) traffic service flags were not collected for: ${missingVmkHosts.join(', ')}. Missing VMkernel evidence is never evaluated as PASS.`,
      riskAndImpact: 'Cannot verify isolation of ESXi Management, vMotion, vSAN, and Storage traffic.',
      remediationGuidance: 'Include Get-VMHostNetworkAdapter -VMKernel read-only metadata in the offline bundle.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-005-PASS',
      controlId: 'VMW-NET-005',
      title: `VMkernel Services Separated Across All ${totalVmksEvaluated} Evaluated VMkernel Interface(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Evaluated ${totalVmksEvaluated} VMkernel interface(s) across ${data.hosts.length} host(s): Management, vMotion, vSAN, and Storage services use dedicated VMkernel NICs with no VLAN overlap against guest VM workload port groups (virtual-layer separation verified; confirm physical firewall/router isolation separately).`,
      riskAndImpact: 'Dedicated VMkernel interfaces reduce control-plane, migration, and storage cross-exposure.',
      remediationGuidance: 'Ensure vMotion encryption and physical ACL isolation are enforced alongside VMkernel separation.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 6.6 / 6.7'],
    });
  }

  // VMW-NET-006: Uplink Association & Redundancy Metadata
  const downUplinks: string[] = [];
  const lowRedundancySwitches: string[] = [];
  const missingUplinkContext: string[] = [];

  for (const h of data.hosts) {
    for (const sw of h.standardSwitches ?? []) {
      if (sw.uplinks === null) {
        missingUplinkContext.push(`${h.hostname}/${sw.name}`);
      } else if (sw.uplinks.length > 0 && sw.uplinks.length < minRedundantUplinks) {
        lowRedundancySwitches.push(
          `${h.hostname}/${sw.name} (${sw.uplinks.length} uplink: ${sw.uplinks.join(', ')}, expected >= ${minRedundantUplinks})`
        );
      }
    }
    if (h.physicalUplinks === null) {
      missingUplinkContext.push(`${h.hostname} (physicalUplinks)`);
    } else {
      for (const u of h.physicalUplinks) {
        if (u.linkUp === false) {
          downUplinks.push(`${h.hostname}/${u.device} (linkUp=false)`);
        }
      }
    }
  }

  for (const vds of data.distributedSwitches ?? []) {
    if (vds.uplinkCount === null) {
      missingUplinkContext.push(`vDS:${vds.name} (uplinkCount)`);
    } else if (vds.uplinkCount < minRedundantUplinks) {
      lowRedundancySwitches.push(
        `vDS:${vds.name} (${vds.uplinkCount} uplink(s), expected >= ${minRedundantUplinks})`
      );
    }
  }

  if (downUplinks.length > 0 || lowRedundancySwitches.length > 0) {
    const details = [...downUplinks, ...lowRedundancySwitches];
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-006-WARN',
      controlId: 'VMW-NET-006',
      title: 'Virtual Switch Uplink Redundancy or Link State Warning',
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `Uplink availability or redundancy gaps observed: ${details.slice(0, 10).join('; ')}.${missingUplinkContext.length > 0 ? ` Uplink metadata also incomplete for: ${missingUplinkContext.slice(0, 6).join(', ')}.` : ''}`,
      riskAndImpact:
        'Single or degraded physical uplinks create availability single points of failure for ESXi management and cluster communication.',
      remediationGuidance:
        `Associate at least ${minRedundantUplinks} active physical uplinks across diverse physical top-of-rack switches for management and production virtual switches.`,
      confidence: 'High',
      evidenceQuality: missingUplinkContext.length > 0 ? 'partial' : 'verified',
    });
  } else if (missingUplinkContext.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-006-MISSING',
      controlId: 'VMW-NET-006',
      title: 'Insufficient Evidence: Physical Uplink Association Metadata Incomplete',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Physical NIC / uplink association metadata was not collected for: ${missingUplinkContext.slice(0, 10).join(', ')}. Missing uplink metadata is never evaluated as PASS.`,
      riskAndImpact: 'Cannot verify uplink redundancy or link health for virtual switches.',
      remediationGuidance: 'Include physical NIC (vmnic) link state and switch uplink associations in the offline bundle.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-NET-006-PASS',
      controlId: 'VMW-NET-006',
      title: `Redundant Active Uplinks (>= ${minRedundantUplinks}) Observed Across Evaluated Switches`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `All evaluated Standard vSwitches, vDS instances, and physical uplinks report active link state and at least ${minRedundantUplinks} configured uplink(s). Physical switch port security, STP/BPDU Guard, and ACLs remain outside vSphere offline visibility.`,
      riskAndImpact: 'Redundant active uplinks support resilient management and workload network connectivity.',
      remediationGuidance: 'Verify uplinks terminate on physically redundant upstream switches with matching VLAN allowlists.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  }

  return findings;
}

export const vmwareVswitchNetworkIsolationModule: ExecutableAssessmentModule = {
  id: VMWARE_VSWITCH_NETWORK_ISOLATION_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateVmwareOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: VMWARE_VSWITCH_POLICIES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedVmwareBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.vswitchPolicies;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_VMWARE_SECTION',
            stage: 'evidence_collection',
            message:
              'VMware offline bundle does not contain the required modules.vswitchPolicies section.',
            evidenceId: VMWARE_VSWITCH_POLICIES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildVmwareSectionEvidence({
      context,
      bundle,
      evidenceType: VMWARE_VSWITCH_POLICIES_EVIDENCE_ID,
      sectionName: 'vswitchPolicies',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [VMWARE_VSWITCH_POLICIES_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch,
    _context: AssessmentModuleExecutionContext
  ): Promise<ValidatedEvidenceBatch> {
    const item = batch.evidence.find((e) => e.evidenceType === VMWARE_VSWITCH_POLICIES_EVIDENCE_ID);
    if (!item) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [VMWARE_VSWITCH_POLICIES_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_REQUIRED_EVIDENCE',
            stage: 'evidence_validation',
            message: `Required VMware vSwitch/vDS policy evidence (${VMWARE_VSWITCH_POLICIES_EVIDENCE_ID}) was not collected.`,
            evidenceId: VMWARE_VSWITCH_POLICIES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const content = item.content as Record<string, unknown>;
    const rawSection = content.section;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [VMWARE_VSWITCH_POLICIES_EVIDENCE_ID],
        errors: [
          {
            code: 'INVALID_VMWARE_SECTION',
            stage: 'evidence_validation',
            message: 'modules.vswitchPolicies evidence section is malformed.',
            evidenceId: VMWARE_VSWITCH_POLICIES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const normalized = normalizeVswitchPoliciesEvidence(rawSection as Record<string, unknown>);
    const normalizedEvidence = {
      ...item,
      content: {
        ...content,
        normalized,
      },
    };

    return {
      valid: true,
      normalizedEvidence: [normalizedEvidence],
      missingRequiredEvidenceIds: [],
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const item = validated.normalizedEvidence.find(
      (e) => e.evidenceType === VMWARE_VSWITCH_POLICIES_EVIDENCE_ID
    );
    if (!item) return [];

    const content = item.content as Record<string, unknown>;
    const data =
      (content.normalized as NormalizedVswitchPoliciesEvidence | undefined) ??
      normalizeVswitchPoliciesEvidence((content.section as Record<string, unknown>) ?? {});
    const scope = content.scope as VmwareBundleScopeMetadata;
    const crossLayerConflicts = (content.crossLayerConflicts as VmwareEvidenceConflict[]) ?? [];
    const stale = Boolean(content.stale);
    const ageHours = typeof content.ageHours === 'number' ? content.ageHours : 0;

    const rawMaxTrunk = Number(context.moduleSettings?.maxTrunkVlansPerPortGroup ?? 16);
    const maxTrunkVlansPerPortGroup = Number.isFinite(rawMaxTrunk)
      ? Math.max(1, Math.min(256, Math.trunc(rawMaxTrunk)))
      : 16;

    const rawMinUplinks = Number(context.moduleSettings?.minRedundantUplinks ?? 2);
    const minRedundantUplinks = Number.isFinite(rawMinUplinks)
      ? Math.max(1, Math.min(8, Math.trunc(rawMinUplinks)))
      : 2;

    return evaluateVswitchNetworkIsolationChecks({
      evidenceId: item.evidenceId,
      evidenceTimestamp: item.collectedAt,
      evidenceSource: `offline_bundle:${String(content.schemaId ?? '')}@${String(content.schemaVersion ?? '')}`,
      data,
      scope,
      crossLayerConflicts,
      stale,
      ageHours,
      maxTrunkVlansPerPortGroup,
      minRedundantUplinks,
    });
  },
};
