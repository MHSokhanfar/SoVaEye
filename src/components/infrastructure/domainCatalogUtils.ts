import type {
  AssessmentDomainDefinition,
  AssessmentExecutionMethod,
  AssessmentModuleDescriptor,
  AssessmentModuleStatus,
  AssessmentPlatformDomain,
  AssessmentStatusMetrics,
} from '../../infrastructure/modules/types';

export type DomainIconKey =
  | 'windows'
  | 'linux'
  | 'ad_identity'
  | 'vmware'
  | 'network'
  | 'containers'
  | 'cloud'
  | 'storage';

export interface DomainUiMetadata {
  readonly displayName: string;
  readonly shortLabel: string;
  readonly iconKey: DomainIconKey;
  readonly workflowLabel: string;
  readonly workflowSummary: string;
  readonly evidenceBoundaryNote: string;
  readonly collectorReference: string | null;
}

/**
 * Presentation metadata per authoritative Enterprise domain ID.
 * Never hardcodes module IDs or module counts — those always come strictly
 * from the backend /api/infrastructure/modules catalog response.
 */
export const DOMAIN_UI_META: Record<AssessmentPlatformDomain, DomainUiMetadata> = {
  windows_security: {
    displayName: 'Windows Security',
    shortLabel: 'Windows',
    iconKey: 'windows',
    workflowLabel: 'PowerShell Offline Evidence',
    workflowSummary:
      'Evaluates Windows Server and workstation hardening across accounts, SMB, RDP, Defender, BitLocker, firewall, auditing, services, scheduled tasks, and TLS from read-only PowerShell collector bundles.',
    evidenceBoundaryNote:
      'Read-only offline evidence bundles (sovaeye.windows.offline_bundle v1.0.0–v1.2.0). Remote WinRM and agent execution remain planned.',
    collectorReference: 'collectors/windows/sovaeye-windows-collector.ps1',
  },
  linux_security: {
    displayName: 'Linux Security',
    shortLabel: 'Linux',
    iconKey: 'linux',
    workflowLabel: 'POSIX Shell Offline Evidence',
    workflowSummary:
      'Audits RHEL, Rocky, Ubuntu, Debian, SLES, and Oracle Linux baselines covering SSH, privileges, PAM, firewall, kernel sysctl, file permissions, auditd, patching, and crypto policies.',
    evidenceBoundaryNote:
      'Read-only offline evidence bundles (sovaeye.linux.offline_bundle v1.0.0–v1.1.0). Remote SSH and agent execution remain planned.',
    collectorReference: 'collectors/linux/sovaeye-linux-collector.sh',
  },
  ad_identity: {
    displayName: 'Active Directory & Identity',
    shortLabel: 'AD & Identity',
    iconKey: 'ad_identity',
    workflowLabel: 'AD & IdP Offline Exports',
    workflowSummary:
      'Assesses domain password policy, Kerberos and delegation paths, privileged group hygiene, LDAP/SMB signing, AD CS templates, GPO/SYSVOL ACLs, trusts, KRBTGT rotation, and IdP MFA/SSO posture.',
    evidenceBoundaryNote:
      'Read-only offline AD bundles (sovaeye.ad_identity.offline_bundle v1.0.0–v1.1.0) and explicit IdP JSON exports (sovaeye.idp.sso_mfa v1.0.0). Remote LDAPS/WinRM and live IdP API calls remain planned.',
    collectorReference: 'collectors/ad/sovaeye-ad-collector.ps1',
  },
  vmware_virtualization: {
    displayName: 'VMware & Virtualization',
    shortLabel: 'VMware',
    iconKey: 'vmware',
    workflowLabel: 'PowerCLI Offline Evidence',
    workflowSummary:
      'Reviews ESXi lockdown, SSH/shell posture, vCenter SSO/RBAC, host firewall, VIB acceptance & Secure Boot, vSwitch network isolation, and syslog/NTP/patch baselines from read-only exports.',
    evidenceBoundaryNote:
      'Read-only offline VMware bundles (sovaeye.vmware.offline_bundle v1.0.0). Remote vCenter REST, PowerCLI, and ESXi SSH execution remain planned.',
    collectorReference: 'collectors/vmware/sovaeye-vmware-collector.ps1',
  },
  network_firewall: {
    displayName: 'Network & Firewall',
    shortLabel: 'Network',
    iconKey: 'network',
    workflowLabel: 'Offline Config Bundles',
    workflowSummary:
      'Audits firewall, router, and switch management plane exposure, overly permissive Any-Any and shadowed rules, centralized AAA/password hashing, Syslog/NTP/config drift, SNMPv3 authPriv, IPsec/TLS VPN cryptography, BGP/OSPF routing authentication, and L2 switchport hardening from sanitized offline exports.',
    evidenceBoundaryNote:
      'Read-only sanitized offline configuration bundles (sovaeye.network_firewall.offline_bundle v1.0.0) across all 8 implemented Network & Firewall modules. Remote REST/SSH remains planned (HTTP 501) and agent execution is unsupported on closed appliances (HTTP 501).',
    collectorReference: 'collectors/network/sovaeye-network-offline-normalizer.ps1',
  },
  containers_kubernetes: {
    displayName: 'Containers & Kubernetes',
    shortLabel: 'Containers & K8s',
    iconKey: 'containers',
    workflowLabel: 'Offline Cluster Bundles',
    workflowSummary:
      'Audits Kubernetes API server authentication, authorization, admission, audit, and encryption posture, RBAC least privilege & ServiceAccount hygiene, Pod Security Admission & workload securityContext hardening, NetworkPolicy namespace segmentation & CNI boundaries, and etcd Secrets encryption-at-rest & mTLS metadata from sanitized offline exports.',
    evidenceBoundaryNote:
      'Read-only sanitized offline cluster bundles (sovaeye.containers_kubernetes.offline_bundle v1.0.0–v1.1.0) across all 5 implemented Containers & Kubernetes modules; strictly excludes Secret payloads, encryption keys, and etcd DB dumps. Remote HTTPS REST and agent execution remain planned (HTTP 501).',
    collectorReference: 'collectors/kubernetes/sovaeye-k8s-collector.sh',
  },
  cloud_m365: {
    displayName: 'Cloud & Microsoft 365',
    shortLabel: 'Cloud & M365',
    iconKey: 'cloud',
    workflowLabel: 'Offline Cloud & M365 Bundles',
    workflowSummary:
      'Audits Cloud IAM root MFA, static access keys, and least privilege, cloud object storage public access and encryption posture, control-plane audit trails and alerting, VPC Security Groups / NSGs and Flow Logs, and Microsoft 365 & Entra ID tenant hardening from sanitized offline exports.',
    evidenceBoundaryNote:
      'Read-only sanitized offline bundles (sovaeye.cloud_m365.offline_bundle v1.0.0–v1.1.0) across all 5 implemented Cloud & Microsoft 365 modules. Strictly excludes passwords, tokens, client secrets, private keys, stored objects, and mailbox content. Live remote HTTPS REST and agent execution remain planned (HTTP 501).',
    collectorReference: 'collectors/cloud/sovaeye-cloud-m365-collector.ps1',
  },
  storage_backup: {
    displayName: 'Storage & Backup',
    shortLabel: 'Storage & Backup',
    iconKey: 'storage',
    workflowLabel: 'Offline Storage & Backup Bundles',
    workflowSummary:
      'Audits backup repository WORM/Object Lock immutability and retention windows, admin console MFA/RBAC/four-eyes dual approval, encryption-at-rest and KMIP/TLS key separation, and NAS NFS/SMB share ACL exposure from sanitized offline exports.',
    evidenceBoundaryNote:
      'Read-only sanitized offline bundles (sovaeye.storage_backup.offline_bundle v1.0.0) across all 4 implemented Storage & Backup modules. Strictly excludes file/share reads, backup payloads, passwords, MFA secrets, and encryption keys. Remote HTTPS REST/SSH and agent execution remain planned (HTTP 501).',
    collectorReference: 'collectors/storage/sovaeye-storage-backup-collector.ps1',
  },
};

export interface DomainCatalogSummary {
  readonly id: AssessmentPlatformDomain;
  readonly name: string;
  readonly authoritativeName: string;
  readonly description: string;
  readonly platformFamily: AssessmentDomainDefinition['platformFamily'];
  readonly targetCount: number;
  readonly total: number;
  readonly implemented: number;
  readonly partial: number;
  readonly planned: number;
  readonly unsupported: number;
  readonly progressPercent: number;
  readonly executableCount: number;
  readonly hasOfflineImplemented: boolean;
  readonly isPlannedOnly: boolean;
  readonly evidenceSchemaIds: readonly string[];
  readonly uiMeta: DomainUiMetadata;
  readonly modules: readonly AssessmentModuleDescriptor[];
}

export interface EnterpriseCatalogOverviewMetrics {
  readonly catalogVersion: string;
  readonly domainCount: number;
  readonly totalCatalogModules: number;
  readonly implementedModules: number;
  readonly partialModules: number;
  readonly plannedModules: number;
  readonly unsupportedModules: number;
  readonly overallProgressPercent: number;
  readonly targetMinimumImplemented: number;
}

export interface GlobalModuleSearchMatch {
  readonly module: AssessmentModuleDescriptor;
  readonly domainId: AssessmentPlatformDomain;
  readonly domainDisplayName: string;
}

export interface DomainFilterOptions {
  readonly query: string;
  readonly status: 'all' | AssessmentModuleStatus;
  readonly method?: 'all' | AssessmentExecutionMethod;
}

export interface CatalogDomainIntegrityReport {
  readonly valid: boolean;
  readonly domainCount: number;
  readonly totalModules: number;
  readonly duplicateModuleIds: readonly string[];
  readonly orphanModuleIds: readonly string[];
  readonly domainCounts: Readonly<Record<string, number>>;
}

export function getDomainDisplayName(
  domainId: AssessmentPlatformDomain,
  authoritativeName?: string
): string {
  return DOMAIN_UI_META[domainId]?.displayName ?? authoritativeName ?? domainId;
}

export function computeEnterpriseSummary(
  modules: readonly AssessmentModuleDescriptor[],
  domains: readonly AssessmentDomainDefinition[],
  metrics: AssessmentStatusMetrics | null
): EnterpriseCatalogOverviewMetrics {
  const total = metrics?.totalCatalogModules ?? modules.length;
  const implemented =
    metrics?.implementedModules ??
    modules.filter((m) => m.implementationStatus === 'implemented').length;
  const partial =
    metrics?.partialModules ??
    modules.filter((m) => m.implementationStatus === 'partial').length;
  const planned =
    metrics?.plannedModules ??
    modules.filter((m) => m.implementationStatus === 'planned').length;
  const unsupported =
    metrics?.unsupportedModules ??
    modules.filter((m) => m.implementationStatus === 'unsupported').length;

  const overallProgressPercent =
    total > 0 ? Math.round((implemented / total) * 100) : 0;

  return {
    catalogVersion: metrics?.catalogVersion ?? '1.0.0',
    domainCount: domains.length,
    totalCatalogModules: total,
    implementedModules: implemented,
    partialModules: partial,
    plannedModules: planned,
    unsupportedModules: unsupported,
    overallProgressPercent,
    targetMinimumImplemented: metrics?.targetMinimumImplemented ?? 50,
  };
}

export function buildDomainSummaries(
  domains: readonly AssessmentDomainDefinition[],
  modules: readonly AssessmentModuleDescriptor[]
): readonly DomainCatalogSummary[] {
  const grouped = new Map<AssessmentPlatformDomain, AssessmentModuleDescriptor[]>();
  for (const domain of domains) {
    grouped.set(domain.id, []);
  }
  for (const mod of modules) {
    const bucket = grouped.get(mod.domain);
    if (bucket) {
      bucket.push(mod);
    }
  }

  return domains.map((domain) => {
    const domainModules = grouped.get(domain.id) ?? [];
    const total = domainModules.length;
    const implemented = domainModules.filter(
      (m) => m.implementationStatus === 'implemented'
    ).length;
    const partial = domainModules.filter(
      (m) => m.implementationStatus === 'partial'
    ).length;
    const planned = domainModules.filter(
      (m) => m.implementationStatus === 'planned'
    ).length;
    const unsupported = domainModules.filter(
      (m) => m.implementationStatus === 'unsupported'
    ).length;
    const executableCount = domainModules.filter((m) => m.executable).length;
    const hasOfflineImplemented = domainModules.some(
      (m) =>
        m.executable &&
        m.executionMethods.some(
          (method) => method.method === 'offline' && method.status === 'supported'
        )
    );
    const schemaSet = new Set<string>();
    for (const mod of domainModules) {
      if (mod.evidenceSchema?.schemaId) {
        schemaSet.add(mod.evidenceSchema.schemaId);
      }
    }
    const uiMeta = DOMAIN_UI_META[domain.id];
    const progressPercent = total > 0 ? Math.round((implemented / total) * 100) : 0;

    return {
      id: domain.id,
      name: getDomainDisplayName(domain.id, domain.name),
      authoritativeName: domain.name,
      description: domain.description,
      platformFamily: domain.platformFamily,
      targetCount: domain.targetCount,
      total,
      implemented,
      partial,
      planned,
      unsupported,
      progressPercent,
      executableCount,
      hasOfflineImplemented,
      isPlannedOnly: implemented === 0 && partial === 0 && planned > 0,
      evidenceSchemaIds: Array.from(schemaSet),
      uiMeta,
      modules: domainModules,
    };
  });
}

export function getModuleExecutionSummary(mod: AssessmentModuleDescriptor): {
  readonly label: string;
  readonly mode: 'offline_only' | 'remote_supported' | 'planned' | 'unsupported';
  readonly detail: string;
} {
  if (mod.implementationStatus === 'unsupported') {
    return {
      label: 'Unsupported',
      mode: 'unsupported',
      detail: 'Blocked from execution in this build.',
    };
  }

  if (!mod.executable || mod.implementationStatus !== 'implemented') {
    return {
      label: 'Planned · Non-Executable',
      mode: 'planned',
      detail: 'Contract defined; execution blocked until implemented.',
    };
  }

  const supportedMethods = mod.executionMethods
    .filter((m) => m.status === 'supported')
    .map((m) => m.method);

  if (supportedMethods.length === 1 && supportedMethods[0] === 'offline') {
    return {
      label: 'Offline Evidence',
      mode: 'offline_only',
      detail: 'Read-only offline collector bundle evaluation only.',
    };
  }

  if (supportedMethods.includes('remote')) {
    return {
      label: supportedMethods.includes('offline')
        ? 'Remote & Offline'
        : 'Remote Read-Only',
      mode: 'remote_supported',
      detail: 'Read-only authenticated assessment.',
    };
  }

  return {
    label: 'Offline Evidence',
    mode: 'offline_only',
    detail: 'Read-only offline evidence evaluation.',
  };
}

export function filterDomainModules(
  domainModules: readonly AssessmentModuleDescriptor[],
  filters: DomainFilterOptions
): readonly AssessmentModuleDescriptor[] {
  const q = filters.query.trim().toLowerCase();
  const method = filters.method ?? 'all';

  return domainModules.filter((mod) => {
    if (filters.status !== 'all' && mod.implementationStatus !== filters.status) {
      return false;
    }
    if (method !== 'all') {
      const supports = mod.executionMethods.some(
        (m) => m.method === method && m.status !== 'unsupported'
      );
      if (!supports) return false;
    }
    if (q) {
      const haystack = [
        mod.id,
        mod.name,
        mod.description,
        mod.technology,
        mod.evidenceSchema.schemaId,
        ...mod.securityControlCategories,
        ...mod.assessmentObjectives,
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });
}

export function searchModulesAcrossDomains(
  modules: readonly AssessmentModuleDescriptor[],
  domains: readonly AssessmentDomainDefinition[],
  filters: { readonly query: string; readonly status: 'all' | AssessmentModuleStatus }
): readonly GlobalModuleSearchMatch[] {
  const q = filters.query.trim().toLowerCase();
  const hasQuery = q.length > 0;
  const hasStatusFilter = filters.status !== 'all';

  if (!hasQuery && !hasStatusFilter) {
    return [];
  }

  const domainMap = new Map(domains.map((d) => [d.id, d]));

  return modules
    .filter((mod) => {
      if (hasStatusFilter && mod.implementationStatus !== filters.status) {
        return false;
      }
      if (!hasQuery) return true;

      const domainDef = domainMap.get(mod.domain);
      const displayName = getDomainDisplayName(mod.domain, domainDef?.name);
      const haystack = [
        mod.id,
        mod.name,
        mod.description,
        mod.technology,
        mod.domain,
        displayName,
        domainDef?.name ?? '',
        mod.evidenceSchema.schemaId,
        ...mod.securityControlCategories,
        ...mod.assessmentObjectives,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    })
    .map((mod) => {
      const domainDef = domainMap.get(mod.domain);
      return {
        module: mod,
        domainId: mod.domain,
        domainDisplayName: getDomainDisplayName(mod.domain, domainDef?.name),
      };
    });
}

export function validateCatalogDomainIntegrity(
  domains: readonly AssessmentDomainDefinition[],
  modules: readonly AssessmentModuleDescriptor[]
): CatalogDomainIntegrityReport {
  const validDomainIds = new Set(domains.map((d) => d.id));
  const seenIds = new Set<string>();
  const duplicateModuleIds: string[] = [];
  const orphanModuleIds: string[] = [];
  const domainCounts: Record<string, number> = {};

  for (const domain of domains) {
    domainCounts[domain.id] = 0;
  }

  for (const mod of modules) {
    if (seenIds.has(mod.id)) {
      duplicateModuleIds.push(mod.id);
    } else {
      seenIds.add(mod.id);
    }

    if (!validDomainIds.has(mod.domain)) {
      orphanModuleIds.push(mod.id);
    } else {
      domainCounts[mod.domain] = (domainCounts[mod.domain] ?? 0) + 1;
    }
  }

  return {
    valid: duplicateModuleIds.length === 0 && orphanModuleIds.length === 0,
    domainCount: domains.length,
    totalModules: modules.length,
    duplicateModuleIds,
    orphanModuleIds,
    domainCounts,
  };
}
