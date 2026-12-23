import type {
  AssessmentControlFindingDraft,
  AssessmentEvidenceQuality,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_CLOUD_NETWORK_SCOPES,
  MAX_CLOUD_PUBLIC_INTERFACES,
  MAX_CLOUD_SECURITY_GROUPS,
  MAX_CLOUD_SG_RULES_PER_GROUP,
  MAX_CLOUD_TOTAL_SG_RULES,
  buildCloudM365SectionEvidence,
  checkCloudTenantScopeMatch,
  parseAndValidateCloudM365OfflineBundle,
  type CloudBundleScopeMetadata,
  type CloudTenantMetadata,
} from './bundleSchema.ts';

export const CLOUD_NETWORK_PERIMETER_SG_MODULE_ID = 'cloud_network_perimeter_sg';
export const CLOUD_VPC_SG_RULES_EVIDENCE_ID = 'cloud_vpc_sg_rules';

export type CloudNetworkProvider =
  | 'aws_sg'
  | 'azure_nsg'
  | 'gcp_vpc_firewall'
  | 'generic';

export type PublicInterfaceResourceType =
  | 'bastion'
  | 'load_balancer'
  | 'k8s_api'
  | 'database'
  | 'vm_nic'
  | 'storage_endpoint'
  | 'management_portal'
  | 'other';

export interface NormalizedCloudFirewallRule {
  readonly ruleId: string;
  readonly direction: 'ingress' | 'egress';
  readonly action: 'allow' | 'deny';
  readonly protocol: string;
  readonly fromPort: number | null;
  readonly toPort: number | null;
  readonly cidrBlocks: readonly string[];
  readonly referencedGroupIds: readonly string[];
  readonly priority: number | null;
  readonly description: string | null;
}

export interface NormalizedCloudSecurityGroup {
  readonly id: string;
  readonly name: string;
  readonly provider: CloudNetworkProvider;
  readonly scopeId: string;
  readonly vpcOrVnetId: string | null;
  readonly isDefaultGroup: boolean;
  readonly attachedResourceCount: number | null;
  readonly defaultDenyIngress: boolean | null;
  readonly defaultDenyEgress: boolean | null;
  readonly rules: readonly NormalizedCloudFirewallRule[];
}

export interface NormalizedPublicManagementInterface {
  readonly name: string;
  readonly resourceType: PublicInterfaceResourceType;
  readonly scopeId: string;
  readonly publiclyAccessible: boolean;
  readonly sourceIpRestricted: boolean | null;
  readonly exposedPorts: readonly number[];
}

export interface NormalizedFlowLogScope {
  readonly networkId: string;
  readonly scopeId: string;
  readonly flowLogsEnabled: boolean | null;
  readonly capturesRejectedTraffic: boolean | null;
}

export interface NormalizedCloudNetworkPerimeterEvidence {
  readonly status: string;
  readonly inventoryComplete: boolean | null;
  readonly securityGroups: readonly NormalizedCloudSecurityGroup[] | null;
  readonly publicManagementInterfaces: readonly NormalizedPublicManagementInterface[] | null;
  readonly flowLogCoverage: readonly NormalizedFlowLogScope[] | null;
  readonly expectedNetworkScopes: readonly string[] | null;
  readonly runtimeReachabilityVerified: boolean | null;
  readonly entriesTruncated: boolean;
}

const SENSITIVE_ADMIN_PORTS: ReadonlyMap<number, string> = new Map([
  [22, 'SSH'],
  [23, 'Telnet'],
  [135, 'RPC'],
  [139, 'NetBIOS'],
  [445, 'SMB'],
  [2375, 'Docker-Unencrypted'],
  [2376, 'Docker-TLS'],
  [3389, 'RDP'],
  [5985, 'WinRM-HTTP'],
  [5986, 'WinRM-HTTPS'],
  [6443, 'Kubernetes-API'],
]);

const SENSITIVE_DB_PORTS: ReadonlyMap<number, string> = new Map([
  [1433, 'MSSQL'],
  [1521, 'Oracle'],
  [3306, 'MySQL'],
  [5432, 'PostgreSQL'],
  [6379, 'Redis'],
  [9200, 'Elasticsearch'],
  [27017, 'MongoDB'],
]);

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asNullablePort(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 65535) return null;
  return Math.floor(v);
}

function asNullableNonNegInt(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return null;
  return Math.floor(v);
}

function normalizeNetworkProvider(raw: unknown): CloudNetworkProvider {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (v === 'aws_sg' || v === 'aws_vpc' || v === 'aws') return 'aws_sg';
  if (v === 'azure_nsg' || v === 'nsg' || v === 'azure') return 'azure_nsg';
  if (v === 'gcp_vpc_firewall' || v === 'gcp_firewall' || v === 'gcp') return 'gcp_vpc_firewall';
  return 'generic';
}

function normalizeResourceType(raw: unknown): PublicInterfaceResourceType {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (
    v === 'bastion' ||
    v === 'load_balancer' ||
    v === 'k8s_api' ||
    v === 'database' ||
    v === 'vm_nic' ||
    v === 'storage_endpoint' ||
    v === 'management_portal'
  ) {
    return v;
  }
  return 'other';
}

function normalizeStringList(raw: unknown, maxItems: number): readonly string[] | null {
  if (!Array.isArray(raw)) return null;
  return raw
    .slice(0, maxItems)
    .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
    .map((s) => s.trim().slice(0, 128));
}

function isWildcardSource(cidr: string): boolean {
  const v = cidr.trim().toLowerCase();
  return (
    v === '0.0.0.0/0' ||
    v === '::/0' ||
    v === '*' ||
    v === 'any' ||
    v === 'internet' ||
    v === 'all'
  );
}

function isExcessiveNonWildcardCidr(cidr: string): boolean {
  const trimmed = cidr.trim();
  if (isWildcardSource(trimmed)) return false;
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(trimmed);
  if (ipv4Match) {
    const a = Number(ipv4Match[1]);
    const b = Number(ipv4Match[2]);
    const prefix = Number(ipv4Match[5]);
    if (prefix <= 8) return true;
    const isPrivate =
      a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
    if (!isPrivate && prefix < 16) return true;
    return false;
  }
  const ipv6Match = /^[0-9a-f:]+\/(\d{1,3})$/i.exec(trimmed);
  if (ipv6Match) {
    const prefix = Number(ipv6Match[1]);
    if (prefix > 0 && prefix <= 32) return true;
  }
  return false;
}

function isAllProtocolsOrAllPorts(rule: NormalizedCloudFirewallRule): boolean {
  const proto = rule.protocol.trim().toLowerCase();
  if (proto === 'all' || proto === '-1' || proto === '*' || proto === 'any') {
    return true;
  }
  if (rule.fromPort === null && rule.toPort === null) {
    return proto === 'tcp' || proto === 'udp';
  }
  if (rule.fromPort === 0 && rule.toPort === 65535) return true;
  return false;
}

function ruleMatchesPort(rule: NormalizedCloudFirewallRule, port: number): boolean {
  if (isAllProtocolsOrAllPorts(rule)) return true;
  const proto = rule.protocol.trim().toLowerCase();
  if (proto === 'icmp' || proto === 'icmpv6') return false;
  const from = rule.fromPort ?? rule.toPort;
  const to = rule.toPort ?? rule.fromPort;
  if (from === null || to === null) return false;
  const low = Math.min(from, to);
  const high = Math.max(from, to);
  return port >= low && port <= high;
}

function rulePortSpan(rule: NormalizedCloudFirewallRule): number {
  if (isAllProtocolsOrAllPorts(rule)) return 65536;
  const from = rule.fromPort ?? rule.toPort;
  const to = rule.toPort ?? rule.fromPort;
  if (from === null || to === null) return 0;
  return Math.abs(to - from) + 1;
}

function formatRulePorts(rule: NormalizedCloudFirewallRule): string {
  if (isAllProtocolsOrAllPorts(rule)) return `${rule.protocol}:ALL`;
  if (rule.fromPort === rule.toPort) return `${rule.protocol}:${rule.fromPort}`;
  return `${rule.protocol}:${rule.fromPort}-${rule.toPort}`;
}

function rulesOverlap(a: NormalizedCloudFirewallRule, b: NormalizedCloudFirewallRule): boolean {
  if (a.direction !== b.direction) return false;
  const protoA = a.protocol.toLowerCase();
  const protoB = b.protocol.toLowerCase();
  const protoMatch =
    protoA === protoB ||
    protoA === 'all' ||
    protoA === '*' ||
    protoA === '-1' ||
    protoB === 'all' ||
    protoB === '*' ||
    protoB === '-1';
  if (!protoMatch) return false;

  const aFrom = isAllProtocolsOrAllPorts(a) ? 0 : (a.fromPort ?? 0);
  const aTo = isAllProtocolsOrAllPorts(a) ? 65535 : (a.toPort ?? aFrom);
  const bFrom = isAllProtocolsOrAllPorts(b) ? 0 : (b.fromPort ?? 0);
  const bTo = isAllProtocolsOrAllPorts(b) ? 65535 : (b.toPort ?? bFrom);
  const portsOverlap = Math.max(aFrom, bFrom) <= Math.min(aTo, bTo);
  if (!portsOverlap) return false;

  const aWild = a.cidrBlocks.some(isWildcardSource);
  const bWild = b.cidrBlocks.some(isWildcardSource);
  if (aWild || bWild) return true;
  const bSet = new Set(b.cidrBlocks.map((c) => c.toLowerCase()));
  return a.cidrBlocks.some((c) => bSet.has(c.toLowerCase()));
}

function normalizeNetworkPerimeterSection(
  raw: Record<string, unknown>
): NormalizedCloudNetworkPerimeterEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';
  const inventoryComplete = asNullableBool(raw.inventoryComplete);
  let truncated = raw.entriesTruncated === true;
  let totalRules = 0;

  let securityGroups: NormalizedCloudSecurityGroup[] | null = null;
  if (Array.isArray(raw.securityGroups)) {
    if (raw.securityGroups.length > MAX_CLOUD_SECURITY_GROUPS) truncated = true;
    securityGroups = raw.securityGroups
      .slice(0, MAX_CLOUD_SECURITY_GROUPS)
      .filter((g): g is Record<string, unknown> => Boolean(g && typeof g === 'object'))
      .map((g, gIdx) => {
        const rawRules = Array.isArray(g.rules) ? g.rules : [];
        if (rawRules.length > MAX_CLOUD_SG_RULES_PER_GROUP) truncated = true;
        const normalizedRules: NormalizedCloudFirewallRule[] = [];
        for (let rIdx = 0; rIdx < rawRules.length && rIdx < MAX_CLOUD_SG_RULES_PER_GROUP; rIdx++) {
          if (totalRules >= MAX_CLOUD_TOTAL_SG_RULES) {
            truncated = true;
            break;
          }
          const r = rawRules[rIdx];
          if (!r || typeof r !== 'object') continue;
          const rec = r as Record<string, unknown>;
          const dirRaw = typeof rec.direction === 'string' ? rec.direction.trim().toLowerCase() : '';
          const direction: 'ingress' | 'egress' =
            dirRaw === 'egress' || dirRaw === 'outbound' ? 'egress' : 'ingress';
          const actRaw = typeof rec.action === 'string' ? rec.action.trim().toLowerCase() : '';
          const action: 'allow' | 'deny' =
            actRaw === 'deny' || actRaw === 'drop' || actRaw === 'reject' ? 'deny' : 'allow';
          const cidrBlocks = Array.isArray(rec.cidrBlocks)
            ? rec.cidrBlocks
                .slice(0, 32)
                .filter((c): c is string => typeof c === 'string' && c.trim().length > 0)
                .map((c) => c.trim().slice(0, 64))
            : [];
          const referencedGroupIds = Array.isArray(rec.referencedGroupIds)
            ? rec.referencedGroupIds
                .slice(0, 32)
                .filter((id): id is string => typeof id === 'string' && id.trim().length > 0)
                .map((id) => id.trim().slice(0, 96))
            : [];
          normalizedRules.push({
            ruleId: asNullableStr(rec.ruleId, 96) ?? `rule-${gIdx + 1}-${rIdx + 1}`,
            direction,
            action,
            protocol: asNullableStr(rec.protocol, 24) ?? 'all',
            fromPort: asNullablePort(rec.fromPort),
            toPort: asNullablePort(rec.toPort),
            cidrBlocks,
            referencedGroupIds,
            priority: asNullableNonNegInt(rec.priority),
            description: asNullableStr(rec.description, 160),
          });
          totalRules++;
        }

        return {
          id: asNullableStr(g.id, 128) ?? `sg-${gIdx + 1}`,
          name: asNullableStr(g.name, 128) ?? `security-group-${gIdx + 1}`,
          provider: normalizeNetworkProvider(g.provider),
          scopeId: asNullableStr(g.scopeId, 128) ?? 'default-scope',
          vpcOrVnetId: asNullableStr(g.vpcOrVnetId, 128),
          isDefaultGroup: g.isDefaultGroup === true,
          attachedResourceCount: asNullableNonNegInt(g.attachedResourceCount),
          defaultDenyIngress: asNullableBool(g.defaultDenyIngress),
          defaultDenyEgress: asNullableBool(g.defaultDenyEgress),
          rules: normalizedRules,
        };
      });
  }

  let publicManagementInterfaces: NormalizedPublicManagementInterface[] | null = null;
  if (Array.isArray(raw.publicManagementInterfaces)) {
    if (raw.publicManagementInterfaces.length > MAX_CLOUD_PUBLIC_INTERFACES) truncated = true;
    publicManagementInterfaces = raw.publicManagementInterfaces
      .slice(0, MAX_CLOUD_PUBLIC_INTERFACES)
      .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === 'object'))
      .map((p, idx) => ({
        name: asNullableStr(p.name, 128) ?? `public-iface-${idx + 1}`,
        resourceType: normalizeResourceType(p.resourceType),
        scopeId: asNullableStr(p.scopeId, 128) ?? 'default-scope',
        publiclyAccessible: p.publiclyAccessible === true,
        sourceIpRestricted: asNullableBool(p.sourceIpRestricted),
        exposedPorts: Array.isArray(p.exposedPorts)
          ? p.exposedPorts
              .slice(0, 32)
              .map((port) => asNullablePort(port))
              .filter((port): port is number => port !== null)
          : [],
      }));
  }

  let flowLogCoverage: NormalizedFlowLogScope[] | null = null;
  if (Array.isArray(raw.flowLogCoverage)) {
    if (raw.flowLogCoverage.length > MAX_CLOUD_NETWORK_SCOPES) truncated = true;
    flowLogCoverage = raw.flowLogCoverage
      .slice(0, MAX_CLOUD_NETWORK_SCOPES)
      .filter((f): f is Record<string, unknown> => Boolean(f && typeof f === 'object'))
      .map((f, idx) => ({
        networkId: asNullableStr(f.networkId, 128) ?? `network-${idx + 1}`,
        scopeId: asNullableStr(f.scopeId, 128) ?? 'default-scope',
        flowLogsEnabled: asNullableBool(f.flowLogsEnabled),
        capturesRejectedTraffic: asNullableBool(f.capturesRejectedTraffic),
      }));
  }

  return {
    status,
    inventoryComplete,
    securityGroups,
    publicManagementInterfaces,
    flowLogCoverage,
    expectedNetworkScopes: normalizeStringList(raw.expectedNetworkScopes, MAX_CLOUD_NETWORK_SCOPES),
    runtimeReachabilityVerified: asNullableBool(raw.runtimeReachabilityVerified),
    entriesTruncated: truncated,
  };
}

function resolveRequireVpcFlowLogs(settings: Readonly<Record<string, unknown>>): boolean {
  return settings.requireVpcFlowLogs !== false;
}

export const cloudNetworkPerimeterSgModule: ExecutableAssessmentModule = {
  id: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateCloudM365OfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_validation',
            message: parsed.message,
            evidenceId: CLOUD_VPC_SG_RULES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const scopeMatch = checkCloudTenantScopeMatch(parsed.bundle, context.profile.targetHost);
    if (!scopeMatch.matches) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'TENANT_SCOPE_MISMATCH',
            stage: 'evidence_validation',
            message:
              scopeMatch.reason ||
              'Cloud offline evidence bundle tenant/account does not match authorized scope.',
            evidenceId: CLOUD_VPC_SG_RULES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = parsed.bundle.modules.networkPerimeter;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_CLOUD_NETWORK_PERIMETER_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Cloud & Microsoft 365 bundle does not contain a modules.networkPerimeter section required for cloud_network_perimeter_sg.',
            evidenceId: CLOUD_VPC_SG_RULES_EVIDENCE_ID,
            recoverable: false,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const normalized = normalizeNetworkPerimeterSection(rawSection as Record<string, unknown>);
    const built = buildCloudM365SectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: CLOUD_VPC_SG_RULES_EVIDENCE_ID,
      sectionName: 'networkPerimeter',
      sectionData: normalized as unknown as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [CLOUD_VPC_SG_RULES_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [CLOUD_VPC_SG_RULES_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_REQUIRED_EVIDENCE',
                  stage: 'evidence_validation',
                  message:
                    'Required Cloud VPC Security Group / NSG & Flow Log metadata evidence (modules.networkPerimeter) is missing or invalid.',
                  evidenceId: CLOUD_VPC_SG_RULES_EVIDENCE_ID,
                  recoverable: false,
                  timestamp: new Date().toISOString(),
                },
              ],
      };
    }

    return {
      valid: true,
      normalizedEvidence: batch.evidence,
      missingRequiredEvidenceIds: [],
      errors: batch.errors,
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const primary = validated.normalizedEvidence[0];
    if (!primary || !primary.content || typeof primary.content !== 'object') {
      return [];
    }

    const content = primary.content as {
      schemaId?: string;
      schemaVersion?: string;
      stale?: boolean;
      tenant?: CloudTenantMetadata;
      scope?: CloudBundleScopeMetadata;
      section?: NormalizedCloudNetworkPerimeterEvidence;
    };

    const net = content.section;
    const tenant = content.tenant;
    const scope = content.scope;
    const evidenceId = primary.evidenceId;
    const schemaRef = `offline_bundle:${String(content.schemaId ?? 'sovaeye.cloud_m365.offline_bundle')}@${String(content.schemaVersion ?? '1.1.0')}`;
    const stale = content.stale === true;
    const requireFlowLogs = resolveRequireVpcFlowLogs(context.moduleSettings);

    if (!net || !tenant || !evidenceId) {
      return [];
    }

    const targetLabel = `${tenant.displayName} (${tenant.providerDisplayName})`;
    const evidenceRefs = [evidenceId];
    const quality: AssessmentEvidenceQuality = stale ? 'partial' : 'verified';
    const findings: AssessmentControlFindingDraft[] = [];

    if (net.status === 'not_applicable') {
      findings.push({
        moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
        controlId: 'CLOUD-NET-001',
        title: 'Cloud Network Perimeter Export Marked Not Applicable for Target Scope',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'not_applicable',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `The offline bundle explicitly marked modules.networkPerimeter as not_applicable for ${targetLabel} (e.g., SaaS-only Microsoft 365 tenant without IaaS VPC/VNet workloads). No network-perimeter compliance was inferred.`,
        riskAndImpact:
          'Network perimeter controls were not applicable to the declared scope; verify no IaaS VPC/VNet resources exist.',
        remediationGuidance:
          'If this scope hosts AWS VPCs, Azure VNets/NSGs, or GCP VPCs, export read-only modules.networkPerimeter metadata and re-run.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
      return findings;
    }

    if (net.status === 'unavailable' || net.status === 'error') {
      findings.push({
        moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
        controlId: 'CLOUD-NET-001',
        title: 'Cloud Network Perimeter Metadata Unavailable in Offline Bundle',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'missing',
        technicalExplanation: `modules.networkPerimeter reported status '${net.status}' for ${targetLabel}. Missing security-group/NSG/firewall metadata cannot produce PASS.`,
        riskAndImpact:
          'Without read-only network perimeter rule exports, publicly exposed SSH/RDP/database ports or permissive default groups cannot be ruled out.',
        remediationGuidance:
          'Run collectors/cloud/sovaeye-cloud-m365-collector.ps1 with read-only Network Reader / SecurityAudit permissions and re-import the bundle.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
      return findings;
    }

    const groups = net.securityGroups;
    const publicIfaces = net.publicManagementInterfaces ?? [];

    // 1. CLOUD-NET-001: Publicly Exposed Management & Database Ports / Public Management Interfaces
    if (groups === null && net.publicManagementInterfaces === null) {
      findings.push({
        moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
        controlId: 'CLOUD-NET-001',
        title: 'Insufficient Evidence for Publicly Exposed Management & Database Ports',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `Both modules.networkPerimeter.securityGroups and publicManagementInterfaces were omitted for ${targetLabel}. Public management-port exposure cannot be assessed.`,
        riskAndImpact:
          'Uninspected security groups or NSGs may expose SSH, RDP, WinRM, Kubernetes APIs, or databases to the public internet.',
        remediationGuidance:
          'Export read-only Security Group / NSG / VPC firewall rules and public management endpoint metadata in modules.networkPerimeter.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 5.1–5.2', 'CIS Azure Foundations Benchmark 6.1–6.2'],
      });
    } else if (
      (groups === null || groups.length === 0) &&
      publicIfaces.length === 0 &&
      net.inventoryComplete !== true
    ) {
      findings.push({
        moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
        controlId: 'CLOUD-NET-001',
        title: 'Empty Security Group Inventory Without Confirmed Collection Completeness',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.networkPerimeter reported 0 security groups and 0 public interfaces for ${targetLabel} with inventoryComplete=${String(net.inventoryComplete)}. Absence of rules in an incomplete export cannot prove zero internet exposure.`,
        riskAndImpact:
          'Incomplete collection runs may hide exposed internet-facing management ports in unscanned regions or subscriptions.',
        remediationGuidance:
          'Verify read-only Network Reader permissions and re-export complete security group and public interface metadata.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else {
      const exposedAdminRules: string[] = [];
      const exposedDbRules: string[] = [];

      for (const sg of groups ?? []) {
        for (const r of sg.rules) {
          if (r.direction !== 'ingress' || r.action !== 'allow') continue;
          const wildCidrs = r.cidrBlocks.filter(isWildcardSource);
          if (wildCidrs.length === 0) continue;

          if (isAllProtocolsOrAllPorts(r)) {
            exposedAdminRules.push(
              `${sg.name}/${r.ruleId} (${wildCidrs.join(',')} -> ${formatRulePorts(r)} [ALL PORTS])`
            );
            continue;
          }

          const matchedAdmin: string[] = [];
          for (const [port, label] of SENSITIVE_ADMIN_PORTS.entries()) {
            if (ruleMatchesPort(r, port)) matchedAdmin.push(`${port}/${label}`);
          }
          if (matchedAdmin.length > 0) {
            exposedAdminRules.push(
              `${sg.name}/${r.ruleId} (${wildCidrs.join(',')} -> ${matchedAdmin.slice(0, 3).join(', ')})`
            );
          }

          const matchedDb: string[] = [];
          for (const [port, label] of SENSITIVE_DB_PORTS.entries()) {
            if (ruleMatchesPort(r, port)) matchedDb.push(`${port}/${label}`);
          }
          if (matchedDb.length > 0) {
            exposedDbRules.push(
              `${sg.name}/${r.ruleId} (${wildCidrs.join(',')} -> ${matchedDb.slice(0, 3).join(', ')})`
            );
          }
        }
      }

      const unrestrictedPublicIfaces = publicIfaces.filter(
        (iface) => iface.publiclyAccessible && iface.sourceIpRestricted !== true
      );

      if (
        exposedAdminRules.length > 0 ||
        exposedDbRules.length > 0 ||
        unrestrictedPublicIfaces.length > 0
      ) {
        const parts: string[] = [];
        if (exposedAdminRules.length > 0) {
          parts.push(
            `${exposedAdminRules.length} wildcard admin/all-port ingress rule(s): ${exposedAdminRules.slice(0, 4).join('; ')}`
          );
        }
        if (exposedDbRules.length > 0) {
          parts.push(
            `${exposedDbRules.length} wildcard database-port ingress rule(s): ${exposedDbRules.slice(0, 4).join('; ')}`
          );
        }
        if (unrestrictedPublicIfaces.length > 0) {
          parts.push(
            `${unrestrictedPublicIfaces.length} unrestricted public management interface(s): ${unrestrictedPublicIfaces.map((i) => `${i.name} (${i.resourceType})`).slice(0, 4).join(', ')}`
          );
        }
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-001',
          title: `Unrestricted Public Administrative or Database Exposure Detected (${exposedAdminRules.length + exposedDbRules.length + unrestrictedPublicIfaces.length} Finding(s))`,
          severity: 'Critical',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Static network perimeter metadata for ${targetLabel} reports: ${parts.join(' | ')}.`,
          riskAndImpact:
            'Exposing SSH, RDP, WinRM, Kubernetes APIs, databases, or management consoles to 0.0.0.0/0 or ::/0 invites automated credential stuffing, vulnerability exploitation, and direct compromise.',
          remediationGuidance:
            'Remove 0.0.0.0/0 and ::/0 ingress on management and database ports immediately; replace with private endpoints, SSM Session Manager / Azure Bastion / IAP, or strictly allowlisted corporate VPN CIDRs.',
          benchmarkMapping: [
            'CIS AWS Foundations Benchmark 5.1–5.2',
            'CIS Azure Foundations Benchmark 6.1–6.3',
            'CIS GCP Benchmark 3.6–3.7',
          ],
        });
      } else if (net.inventoryComplete !== true || net.entriesTruncated) {
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-001',
          title: 'No Public Admin/DB Exposure in Exported Slice, but Inventory Is Partial',
          severity: 'Low',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `Inspected ${(groups ?? []).length} security group(s) and ${publicIfaces.length} public interface(s) on ${targetLabel} with zero unrestricted admin/database exposures, but inventoryComplete=${String(net.inventoryComplete)} and entriesTruncated=${String(net.entriesTruncated)}.`,
          riskAndImpact:
            'Truncated rule exports may omit internet-exposed management ports in uncollected security groups or regions.',
          remediationGuidance:
            'Export complete untruncated network perimeter rule sets across all active accounts, subscriptions, and regions.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-001',
          title: 'No Unrestricted Wildcard Management or Database Ingress Configured (Metadata)',
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Inspected ${(groups ?? []).length} security group(s)/NSG(s) and ${publicIfaces.length} public interface record(s) for ${targetLabel}: zero allow rules permit 0.0.0.0/0 or ::/0 ingress to administrative or database ports.`,
          riskAndImpact:
            'Restricting management and database ingress reduces direct internet attack surface.',
          remediationGuidance:
            'Enforce infrastructure-as-code policy checks (OPA/SCP/Azure Policy) to prevent future wildcard administrative ingress rules.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 5.1–5.2', 'CIS Azure Foundations Benchmark 6.1–6.2'],
        });
      }
    }

    // 2. CLOUD-NET-002: Broad Ingress/Egress Rules & Excessive CIDR Ranges
    if (groups === null) {
      findings.push({
        moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
        controlId: 'CLOUD-NET-002',
        title: 'Insufficient Evidence for Broad Ingress/Egress Rules and Excessive CIDRs',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.networkPerimeter.securityGroups was omitted for ${targetLabel}. Broad CIDR and egress hygiene cannot be assessed.`,
        riskAndImpact:
          'Excessive CIDR masks and unrestricted egress rules facilitate lateral movement and command-and-control exfiltration.',
        remediationGuidance:
          'Include security group ingress and egress rules with CIDR blocks and port ranges in modules.networkPerimeter.securityGroups.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else {
      const excessiveCidrRules: string[] = [];
      const broadIngressRules: string[] = [];
      const unrestrictedEgressRules: string[] = [];

      for (const sg of groups) {
        for (const r of sg.rules) {
          if (r.action !== 'allow') continue;
          const excessiveCidrs = r.cidrBlocks.filter(isExcessiveNonWildcardCidr);
          if (excessiveCidrs.length > 0 && r.direction === 'ingress') {
            excessiveCidrRules.push(
              `${sg.name}/${r.ruleId} (${excessiveCidrs.join(',')} -> ${formatRulePorts(r)})`
            );
          }

          if (r.direction === 'ingress') {
            const hasWild = r.cidrBlocks.some(isWildcardSource);
            const span = rulePortSpan(r);
            const isWebOnly =
              (r.fromPort === 443 && r.toPort === 443) ||
              (r.fromPort === 80 && r.toPort === 80);
            if (hasWild && !isWebOnly && (span > 10 || isAllProtocolsOrAllPorts(r))) {
              broadIngressRules.push(
                `${sg.name}/${r.ruleId} (${r.cidrBlocks.filter(isWildcardSource).join(',')} -> ${formatRulePorts(r)})`
              );
            }
          }

          if (r.direction === 'egress') {
            const hasWild = r.cidrBlocks.some(isWildcardSource);
            if (hasWild && isAllProtocolsOrAllPorts(r)) {
              unrestrictedEgressRules.push(
                `${sg.name}/${r.ruleId} (-> ${r.cidrBlocks.filter(isWildcardSource).join(',')} ${formatRulePorts(r)})`
              );
            }
          }
        }
      }

      if (excessiveCidrRules.length > 0 || broadIngressRules.length > 0) {
        const issues: string[] = [];
        if (excessiveCidrRules.length > 0) {
          issues.push(
            `${excessiveCidrRules.length} excessive CIDR ingress rule(s) (/8 or broad public </16): ${excessiveCidrRules.slice(0, 4).join('; ')}`
          );
        }
        if (broadIngressRules.length > 0) {
          issues.push(
            `${broadIngressRules.length} broad wildcard port-range ingress rule(s): ${broadIngressRules.slice(0, 4).join('; ')}`
          );
        }
        if (unrestrictedEgressRules.length > 0) {
          issues.push(
            `${unrestrictedEgressRules.length} unrestricted all-port wildcard egress rule(s)`
          );
        }
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-002',
          title: 'Overly Broad Ingress Rules or Excessive CIDR Ranges Detected',
          severity: 'High',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Evaluated ${groups.length} security group(s) on ${targetLabel}: ${issues.join(' | ')}.`,
          riskAndImpact:
            'Overly wide CIDR blocks and broad port-range ingress rules defeat least-privilege segmentation and widen lateral-movement paths.',
          remediationGuidance:
            'Tighten CIDR masks to specific subnets or security-group references, restrict ingress to explicitly required single service ports, and constrain egress where workloads do not require general internet access.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks', 'NIST SP 800-41'],
        });
      } else if (unrestrictedEgressRules.length > 0) {
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-002',
          title: `Unrestricted Wildcard All-Port Egress Configured on ${unrestrictedEgressRules.length} Rule(s)`,
          severity: 'Medium',
          confidence: 'High',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `No excessive CIDR or broad wildcard ingress rules were found across ${groups.length} security group(s) on ${targetLabel}, but ${unrestrictedEgressRules.length} egress rule(s) allow unrestricted all-port outbound traffic (${unrestrictedEgressRules.slice(0, 4).join('; ')}).`,
          riskAndImpact:
            'Unconstrained outbound 0.0.0.0/0 traffic simplifies data exfiltration, reverse shells, and malware command-and-control.',
          remediationGuidance:
            'Restrict workload egress to required destination CIDRs, VPC endpoints, or inspected egress proxy/firewall appliances.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      } else if (groups.length === 0 && net.inventoryComplete !== true) {
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-002',
          title: 'Insufficient Evidence to Confirm Scoped Ingress/Egress Rules',
          severity: 'Low',
          confidence: 'Low',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `0 security groups were supplied for ${targetLabel} with inventoryComplete=${String(net.inventoryComplete)}.`,
          riskAndImpact: 'Incomplete inventory cannot verify absence of broad CIDRs or egress rules.',
          remediationGuidance: 'Provide a complete security group inventory export.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-002',
          title: 'Ingress/Egress Rules Use Scoped CIDRs and Bounded Ports (Metadata)',
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Evaluated ${groups.length} security group(s) on ${targetLabel}: zero excessive CIDR masks, zero broad wildcard port-range ingress rules, and zero unrestricted all-port wildcard egress rules.`,
          riskAndImpact:
            'Scoped ingress and egress rules limit lateral movement and unauthorized outbound connections.',
          remediationGuidance:
            'Maintain periodic reviews of security group CIDR allocations and outbound firewall rules.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      }
    }

    // 3. CLOUD-NET-003: Default-Deny Posture, Default VPC Security Groups, Segmentation & Rule Conflicts
    if (groups === null) {
      findings.push({
        moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
        controlId: 'CLOUD-NET-003',
        title: 'Insufficient Evidence for Default-Deny Posture & Security Group Segmentation',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.networkPerimeter.securityGroups was omitted for ${targetLabel}. Default VPC security groups, default-deny posture, and rule conflicts cannot be evaluated.`,
        riskAndImpact:
          'Permissive default security groups or shadowed deny rules silently weaken network segmentation.',
        remediationGuidance:
          'Export security group metadata including isDefaultGroup, defaultDenyIngress, rule priority, and referencedGroupIds.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 5.4'],
      });
    } else {
      const permissiveDefaultGroups = groups.filter(
        (sg) => sg.isDefaultGroup && sg.rules.some((r) => r.action === 'allow')
      );
      const missingDefaultDenyIngress = groups.filter((sg) => sg.defaultDenyIngress === false);
      const conflicts: string[] = [];
      let sgToSgLinks = 0;

      for (const sg of groups) {
        const allowRules = sg.rules.filter((r) => r.action === 'allow');
        const denyRules = sg.rules.filter((r) => r.action === 'deny');
        for (const r of sg.rules) {
          sgToSgLinks += r.referencedGroupIds.length;
        }
        for (const allow of allowRules) {
          for (const deny of denyRules) {
            if (!rulesOverlap(allow, deny)) continue;
            // Lower numeric priority executes earlier (NSG/GCP priority model); if no priority, flag contradiction
            if (
              allow.priority === null ||
              deny.priority === null ||
              allow.priority < deny.priority
            ) {
              conflicts.push(
                `${sg.name}: allow ${allow.ruleId} (prio=${allow.priority ?? 'n/a'}) overlaps/precedes deny ${deny.ruleId} (prio=${deny.priority ?? 'n/a'})`
              );
            }
          }
        }
      }

      if (permissiveDefaultGroups.length > 0 || missingDefaultDenyIngress.length > 0) {
        const issues: string[] = [];
        if (permissiveDefaultGroups.length > 0) {
          issues.push(
            `${permissiveDefaultGroups.length} default VPC security group(s) still permit traffic (${permissiveDefaultGroups.map((g) => g.name).slice(0, 4).join(', ')})`
          );
        }
        if (missingDefaultDenyIngress.length > 0) {
          issues.push(
            `${missingDefaultDenyIngress.length} security group(s) lack default-deny ingress posture (${missingDefaultDenyIngress.map((g) => g.name).slice(0, 4).join(', ')})`
          );
        }
        if (conflicts.length > 0) {
          issues.push(`${conflicts.length} rule conflict/shadowing issue(s) detected`);
        }
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-003',
          title: 'Permissive Default Security Groups or Default-Deny Posture Violations Detected',
          severity: 'High',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Segmentation analysis across ${groups.length} security group(s) on ${targetLabel} (${sgToSgLinks} SG-to-SG reference link(s)) reports: ${issues.join(' | ')}.`,
          riskAndImpact:
            'Allow rules on default VPC security groups or missing default-deny ingress allow newly launched instances to inherit unintended connectivity.',
          remediationGuidance:
            'Remove all ingress and egress allow rules from every default VPC security group, enforce explicit default-deny ingress, and resolve overlapping allow/deny rule priorities.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 5.4', 'NIST SP 800-41'],
        });
      } else if (conflicts.length > 0) {
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-003',
          title: `Security Group / Firewall Rule Conflicts or Shadowed Denies Detected (${conflicts.length})`,
          severity: 'Medium',
          confidence: 'High',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Default security groups are clean on ${targetLabel}, but ${conflicts.length} allow/deny rule conflict(s) were detected: ${conflicts.slice(0, 4).join('; ')}.`,
          riskAndImpact:
            'Higher-priority allow rules that shadow explicit deny rules can accidentally permit traffic operators believe is blocked.',
          remediationGuidance:
            'Review rule evaluation priorities (NSG / GCP VPC Firewall) so intended deny rules precede broader allow rules, and remove redundant/conflicting entries.',
          benchmarkMapping: ['NIST SP 800-41'],
        });
      } else if (groups.length === 0 && net.inventoryComplete !== true) {
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-003',
          title: 'Insufficient Evidence to Confirm Default-Deny & Segmentation Posture',
          severity: 'Low',
          confidence: 'Low',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `0 security groups were supplied for ${targetLabel} with inventoryComplete=${String(net.inventoryComplete)}.`,
          riskAndImpact: 'Default VPC security groups and segmentation links cannot be verified without complete exports.',
          remediationGuidance: 'Provide a complete security group inventory including default VPC groups.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 5.4'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-003',
          title: 'Default Security Groups Restricted & Default-Deny Segmentation Consistent (Metadata)',
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Analyzed ${groups.length} security group(s) on ${targetLabel} (${sgToSgLinks} SG-to-SG segmentation reference(s)): zero permissive default VPC groups, zero missing default-deny ingress postures, and zero allow-before-deny rule conflicts.`,
          riskAndImpact:
            'Restricting default security groups and eliminating shadowed rules supports clean tier-to-tier segmentation.',
          remediationGuidance:
            'Continue modeling tier-to-tier connectivity via security-group/tag references rather than broad CIDR ranges.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 5.4'],
        });
      }
    }

    // 4. CLOUD-NET-004: VPC / NSG Flow Logs & Multi-Scope Perimeter Coverage
    const flowLogs = net.flowLogCoverage;
    const expectedScopes = net.expectedNetworkScopes ?? [];
    const seenScopes = new Set<string>();
    for (const sg of groups ?? []) seenScopes.add(sg.scopeId.toLowerCase());
    for (const fl of flowLogs ?? []) seenScopes.add(fl.scopeId.toLowerCase());
    const uncoveredScopes = expectedScopes.filter((s) => !seenScopes.has(s.toLowerCase()));

    if (flowLogs === null) {
      findings.push({
        moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
        controlId: 'CLOUD-NET-004',
        title: 'Insufficient Evidence for VPC / NSG Flow Log Coverage',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.networkPerimeter.flowLogCoverage was omitted for ${targetLabel}. Network flow-logging enablement cannot be inferred.`,
        riskAndImpact:
          'Without VPC/NSG Flow Logs, anomalous network scanning, unauthorized lateral movement, and blocked perimeter probes cannot be investigated.',
        remediationGuidance:
          'Export read-only VPC/NSG flow log configuration per network/VPC in modules.networkPerimeter.flowLogCoverage.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 3.9', 'CIS Azure Foundations Benchmark 6.4'],
      });
    } else if (flowLogs.length === 0 && net.inventoryComplete !== true) {
      findings.push({
        moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
        controlId: 'CLOUD-NET-004',
        title: 'Empty Flow Log Inventory Without Confirmed Collection Completeness',
        severity: 'Low',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.networkPerimeter.flowLogCoverage is empty for ${targetLabel} with inventoryComplete=${String(net.inventoryComplete)}.`,
        riskAndImpact: 'Flow log status across active VPCs/VNets remains unverified.',
        remediationGuidance: 'Confirm read-only network permissions and export complete VPC/VNet flow log status.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 3.9'],
      });
    } else {
      const disabledFlowLogs = flowLogs.filter((f) => f.flowLogsEnabled === false);
      const unknownFlowLogs = flowLogs.filter((f) => f.flowLogsEnabled === null);
      const missingRejectedCapture = flowLogs.filter(
        (f) => f.flowLogsEnabled === true && f.capturesRejectedTraffic === false
      );

      if (disabledFlowLogs.length > 0 || uncoveredScopes.length > 0) {
        const issues: string[] = [];
        if (disabledFlowLogs.length > 0) {
          issues.push(
            `${disabledFlowLogs.length} network(s) have VPC/NSG Flow Logs disabled (${disabledFlowLogs.map((f) => f.networkId).slice(0, 4).join(', ')})`
          );
        }
        if (uncoveredScopes.length > 0) {
          issues.push(
            `${uncoveredScopes.length} expected cloud account/region scope(s) missing from perimeter export (${uncoveredScopes.slice(0, 4).join(', ')})`
          );
        }
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-004',
          title: 'VPC / NSG Flow Log or Multi-Scope Network Coverage Gaps Detected',
          severity: requireFlowLogs ? 'Medium' : 'Low',
          confidence: 'High',
          resultStatus: requireFlowLogs ? 'fail' : 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Evaluated ${flowLogs.length} network scope(s) on ${targetLabel}: ${issues.join('; ')}.`,
          riskAndImpact:
            'Missing VPC/NSG flow logs or unassessed cloud regions leave perimeter traffic visibility blind spots during security investigations.',
          remediationGuidance:
            'Enable VPC Flow Logs / Azure VNet Flow Logs (capturing both accepted and rejected traffic) across all active VPCs/VNets and regions.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 3.9', 'CIS Azure Foundations Benchmark 6.4', 'CIS GCP Benchmark 3.8'],
        });
      } else if (unknownFlowLogs.length > 0 || missingRejectedCapture.length > 0) {
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-004',
          title: 'VPC / NSG Flow Logs Missing Rejected-Traffic Capture or Status Metadata',
          severity: 'Low',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: unknownFlowLogs.length > 0 ? 'partial' : quality,
          technicalExplanation: `On ${targetLabel}, ${missingRejectedCapture.length} network(s) exclude rejected traffic from flow logs and ${unknownFlowLogs.length} omitted flowLogsEnabled.`,
          riskAndImpact:
            'Omitting rejected flow records reduces visibility into blocked port scans and failed lateral-movement probes.',
          remediationGuidance:
            'Configure flow logs to record ALL (accepted + rejected) traffic for production VPCs and VNets.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 3.9'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
          controlId: 'CLOUD-NET-004',
          title: `VPC / NSG Flow Logs Enabled Across Scoped Networks (${flowLogs.length} Verified in Metadata)`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Sanitized metadata for ${targetLabel} confirms VPC/NSG Flow Logs are enabled across all ${flowLogs.length} scoped network(s) with zero uncovered expected scopes.`,
          riskAndImpact:
            'Network flow telemetry aids forensic reconstruction of east-west and north-south traffic.',
          remediationGuidance:
            'Forward flow logs to centralized storage/SIEM and alert on unexpected egress or blocked management-port scans.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 3.9', 'CIS Azure Foundations Benchmark 6.4'],
        });
      }
    }

    // 5. CLOUD-NET-005: Configured Security Group Rules vs. Verified Runtime Network Reachability Boundary
    const runtimeVerified =
      net.runtimeReachabilityVerified === true && scope?.runtimeEnforcementVerified === true;
    findings.push({
      moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
      controlId: 'CLOUD-NET-005',
      title: runtimeVerified
        ? 'Network Perimeter Rules Paired With Verified Runtime Reachability Analysis'
        : 'Offline Network Perimeter Boundary — Effective Runtime Reachability Not Verified',
      severity: runtimeVerified ? 'Informational' : 'Low',
      confidence: runtimeVerified ? 'Medium' : 'High',
      resultStatus: runtimeVerified ? 'pass' : 'warning',
      evidenceReferences: evidenceRefs,
      evidenceSource: schemaRef,
      evidenceQuality: quality,
      technicalExplanation: runtimeVerified
        ? `Bundle scope and modules.networkPerimeter report independently verified runtime network reachability analysis for ${targetLabel}.`
        : `This assessment evaluated static Security Group / NSG / VPC firewall configuration metadata for ${targetLabel} (inventoryComplete=${String(net.inventoryComplete)}, truncated=${String(net.entriesTruncated)}). Configured security group rules do NOT prove effective network isolation or runtime reachability across route tables, Internet/NAT gateways, NACLs, VPC peering, transit gateways, Private Endpoints, or host firewalls.`,
      riskAndImpact:
        'Effective network reachability depends on routing tables, public IP assignments, NACLs, peering links, and load balancer listeners in addition to security group rules.',
      remediationGuidance:
        'Complement offline rule audits with provider-native reachability analyzers (AWS VPC Reachability Analyzer, Azure Network Watcher IP Flow Verify, GCP Connectivity Tests) and authorized perimeter testing.',
      benchmarkMapping: ['CIS Cloud Foundations Benchmarks', 'NIST SP 800-41'],
    });

    return findings;
  },
};
