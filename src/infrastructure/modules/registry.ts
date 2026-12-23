import type {
  AssessmentDomainDefinition,
  AssessmentExecutionMethod,
  AssessmentModuleDescriptor,
  AssessmentModuleStatus,
  AssessmentPlatformDomain,
  AssessmentStatusMetrics,
  DomainStatusBreakdown,
  ExecutableAssessmentModule,
} from './types.ts';
import {
  ASSESSMENT_CATALOG_VERSION,
  TARGET_CATALOG_MODULES,
  TARGET_MINIMUM_IMPLEMENTED_MODULES,
} from './types.ts';
import type { PlatformFamilyId } from '../types.ts';

const VALID_MODULE_ID = /^[a-z][a-z0-9_]{2,63}$/;

export class AssessmentModuleRegistryError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'AssessmentModuleRegistryError';
    this.code = code;
  }
}

export class DuplicateAssessmentModuleError extends AssessmentModuleRegistryError {
  constructor(id: string) {
    super('DUPLICATE_ASSESSMENT_MODULE_ID', `Assessment module '${id}' is already registered.`);
    this.name = 'DuplicateAssessmentModuleError';
  }
}

export class InvalidAssessmentModuleError extends AssessmentModuleRegistryError {
  constructor(message: string) {
    super('INVALID_ASSESSMENT_MODULE', message);
    this.name = 'InvalidAssessmentModuleError';
  }
}

export const ASSESSMENT_DOMAINS: readonly AssessmentDomainDefinition[] = [
  {
    id: 'windows_security',
    name: 'Windows Security',
    platformFamily: 'windows',
    targetCount: 12,
    description:
      'Windows Server and enterprise endpoint hardening controls covering authentication, SMB, WinRM, Defender, auditing, PowerShell, LSA, RDP, firewall, services, BitLocker, and servicing.',
  },
  {
    id: 'linux_security',
    name: 'Linux Security',
    platformFamily: 'linux',
    targetCount: 10,
    description:
      'Enterprise Linux hardening controls covering OpenSSH, sudoers, kernel sysctl, PAM, SELinux/AppArmor, host firewall, auditd, filesystem permissions, package updates, and systemd exposure.',
  },
  {
    id: 'ad_identity',
    name: 'Active Directory and Identity',
    platformFamily: 'identity_infrastructure',
    targetCount: 10,
    description:
      'Active Directory domain, Kerberos, LDAP, ADCS, GPO/SYSVOL, trust boundaries, privileged tier hygiene, KRBTGT rotation, and enterprise IdP/SSO MFA posture.',
  },
  {
    id: 'vmware_virtualization',
    name: 'VMware and Virtualization',
    platformFamily: 'vmware',
    targetCount: 6,
    description:
      'VMware ESXi and vCenter Server controls covering lockdown mode, shell exposure, VIB/Secure Boot, SSO/RBAC, virtual switch isolation, TLS certificates, and logging/patching.',
  },
  {
    id: 'network_firewall',
    name: 'Network and Firewall',
    platformFamily: 'network_devices',
    targetCount: 8,
    description:
      'Enterprise firewall, router, and switch controls covering management plane isolation, AAA, SNMPv3, rule hygiene, VPN cryptography, routing authentication, L2 switchport security, and syslog/NTP.',
  },
  {
    id: 'containers_kubernetes',
    name: 'Containers and Kubernetes',
    platformFamily: 'containers_orchestration',
    targetCount: 5,
    description:
      'Kubernetes control-plane and workload controls covering API server authentication, RBAC least privilege, Pod Security Admission, NetworkPolicy segmentation, and etcd/image trust.',
  },
  {
    id: 'cloud_m365',
    name: 'Cloud and Microsoft 365',
    platformFamily: 'cloud_platforms',
    targetCount: 5,
    description:
      'Multi-cloud control plane and Microsoft 365 / Entra ID controls covering IAM root/MFA, object storage exposure, audit trails, network perimeter security groups, and M365 tenant hardening.',
  },
  {
    id: 'storage_backup',
    name: 'Storage and Backup',
    platformFamily: 'storage_backup',
    targetCount: 4,
    description:
      'Enterprise backup and SAN/NAS controls covering ransomware immutability/WORM, admin plane MFA/RBAC, encryption at rest and in transit, and NAS export ACL hygiene.',
  },
];

const VALID_DOMAINS = new Set<AssessmentPlatformDomain>(ASSESSMENT_DOMAINS.map((d) => d.id));
const VALID_STATUSES = new Set<AssessmentModuleStatus>([
  'implemented',
  'partial',
  'planned',
  'unsupported',
]);

function validateDescriptor(
  descriptor: AssessmentModuleDescriptor,
  hasImplementation: boolean
): void {
  if (!descriptor || typeof descriptor !== 'object') {
    throw new InvalidAssessmentModuleError('Assessment module descriptor must be an object.');
  }
  if (!VALID_MODULE_ID.test(descriptor.id)) {
    throw new InvalidAssessmentModuleError(
      `Assessment module id '${String(descriptor.id)}' must match ${VALID_MODULE_ID.toString()}.`
    );
  }
  if (!descriptor.name?.trim() || !descriptor.description?.trim()) {
    throw new InvalidAssessmentModuleError(
      `Assessment module '${descriptor.id}' must define non-empty name and description.`
    );
  }
  if (!VALID_DOMAINS.has(descriptor.domain)) {
    throw new InvalidAssessmentModuleError(
      `Assessment module '${descriptor.id}' has unknown domain '${String(descriptor.domain)}'.`
    );
  }
  if (!VALID_STATUSES.has(descriptor.implementationStatus)) {
    throw new InvalidAssessmentModuleError(
      `Assessment module '${descriptor.id}' has invalid status '${String(descriptor.implementationStatus)}'.`
    );
  }
  if (!Array.isArray(descriptor.assessmentObjectives) || descriptor.assessmentObjectives.length === 0) {
    throw new InvalidAssessmentModuleError(
      `Assessment module '${descriptor.id}' must declare at least one assessment objective.`
    );
  }
  if (!Array.isArray(descriptor.requiredEvidence) || descriptor.requiredEvidence.length === 0) {
    throw new InvalidAssessmentModuleError(
      `Assessment module '${descriptor.id}' must declare at least one required evidence item.`
    );
  }
  if (!Array.isArray(descriptor.executionMethods) || descriptor.executionMethods.length === 0) {
    throw new InvalidAssessmentModuleError(
      `Assessment module '${descriptor.id}' must declare execution method support.`
    );
  }
  if (!descriptor.evidenceSchema?.schemaId || !descriptor.evidenceSchema?.version) {
    throw new InvalidAssessmentModuleError(
      `Assessment module '${descriptor.id}' must declare evidenceSchema.schemaId and version.`
    );
  }

  // Strict honesty invariant: never allow `implemented` or `executable: true` without real implementation
  if (descriptor.implementationStatus === 'implemented' && !hasImplementation) {
    throw new InvalidAssessmentModuleError(
      `Assessment module '${descriptor.id}' cannot be marked 'implemented' without a registered ExecutableAssessmentModule implementation.`
    );
  }
  if (descriptor.executable && (!hasImplementation || descriptor.implementationStatus !== 'implemented')) {
    throw new InvalidAssessmentModuleError(
      `Assessment module '${descriptor.id}' cannot be marked executable unless status is 'implemented' and backed by a registered implementation.`
    );
  }
}

export interface ModuleCatalogFilters {
  readonly domain?: AssessmentPlatformDomain;
  readonly platformFamily?: PlatformFamilyId;
  readonly status?: AssessmentModuleStatus;
  readonly executionMethod?: AssessmentExecutionMethod;
  readonly query?: string;
}

/**
 * Authoritative registry for the 60-module Enterprise Infrastructure Assessment Catalog.
 * Strictly distinguishes catalog metadata from genuinely implemented, executable modules.
 */
export class AssessmentModuleRegistry {
  private readonly descriptors = new Map<string, AssessmentModuleDescriptor>();
  private readonly implementations = new Map<string, ExecutableAssessmentModule>();
  private readonly orderedIds: string[] = [];

  registerCatalogEntry(descriptor: AssessmentModuleDescriptor): void {
    if (this.descriptors.has(descriptor.id)) {
      throw new DuplicateAssessmentModuleError(descriptor.id);
    }
    validateDescriptor(descriptor, false);
    this.descriptors.set(descriptor.id, descriptor);
    this.orderedIds.push(descriptor.id);
  }

  /**
   * Registers a genuinely implemented, independently testable module execution handler
   * and updates its catalog status to `implemented` and `executable: true`.
   */
  registerImplementation(
    descriptor: Omit<AssessmentModuleDescriptor, 'implementationStatus' | 'executable'>,
    implementation: ExecutableAssessmentModule
  ): void {
    if (implementation.id !== descriptor.id) {
      throw new InvalidAssessmentModuleError(
        `Implementation ID '${implementation.id}' does not match descriptor ID '${descriptor.id}'.`
      );
    }
    if (
      typeof implementation.collectReadOnlyEvidence !== 'function' ||
      typeof implementation.validateAndNormalizeEvidence !== 'function' ||
      typeof implementation.evaluateSecurityChecks !== 'function'
    ) {
      throw new InvalidAssessmentModuleError(
        `Implementation for '${descriptor.id}' must implement collectReadOnlyEvidence, validateAndNormalizeEvidence, and evaluateSecurityChecks.`
      );
    }
    if (this.descriptors.has(descriptor.id)) {
      throw new DuplicateAssessmentModuleError(descriptor.id);
    }

    const fullDescriptor: AssessmentModuleDescriptor = {
      ...descriptor,
      implementationStatus: 'implemented',
      executable: true,
    };
    validateDescriptor(fullDescriptor, true);
    this.descriptors.set(descriptor.id, fullDescriptor);
    this.implementations.set(descriptor.id, implementation);
    this.orderedIds.push(descriptor.id);
  }

  getDescriptor(id: string): AssessmentModuleDescriptor | undefined {
    return this.descriptors.get(id);
  }

  /**
   * Returns an executable implementation ONLY when status is `implemented`
   * and a verified handler is registered. Planned, partial, and unsupported
   * modules always return undefined.
   */
  getExecutable(id: string): ExecutableAssessmentModule | undefined {
    const desc = this.descriptors.get(id);
    if (!desc || desc.implementationStatus !== 'implemented' || !desc.executable) {
      return undefined;
    }
    return this.implementations.get(id);
  }

  listDomains(): readonly AssessmentDomainDefinition[] {
    return ASSESSMENT_DOMAINS;
  }

  listModules(filters: ModuleCatalogFilters = {}): AssessmentModuleDescriptor[] {
    const q = filters.query?.trim().toLowerCase() ?? '';
    const out: AssessmentModuleDescriptor[] = [];

    for (const id of this.orderedIds) {
      const mod = this.descriptors.get(id);
      if (!mod) continue;
      if (filters.domain && mod.domain !== filters.domain) continue;
      if (filters.platformFamily && mod.platformFamily !== filters.platformFamily) continue;
      if (filters.status && mod.implementationStatus !== filters.status) continue;
      if (filters.executionMethod) {
        const supportsMethod = mod.executionMethods.some(
          (m) => m.method === filters.executionMethod && m.status !== 'unsupported'
        );
        if (!supportsMethod) continue;
      }
      if (q) {
        const haystack = [
          mod.id,
          mod.name,
          mod.description,
          mod.technology,
          ...mod.securityControlCategories,
          ...mod.assessmentObjectives,
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) continue;
      }
      out.push(mod);
    }

    return out;
  }

  /**
   * Computes honest, strictly separated implementation metrics.
   * `operationalModuleCount` ONLY counts `implemented` modules.
   */
  getMetrics(): AssessmentStatusMetrics {
    const all = this.listModules();
    const implementedModules = all.filter(
      (m) => m.implementationStatus === 'implemented' && m.executable && this.implementations.has(m.id)
    ).length;
    const partialModules = all.filter((m) => m.implementationStatus === 'partial').length;
    const plannedModules = all.filter((m) => m.implementationStatus === 'planned').length;
    const unsupportedModules = all.filter((m) => m.implementationStatus === 'unsupported').length;

    const byDomain: DomainStatusBreakdown[] = ASSESSMENT_DOMAINS.map((domainDef) => {
      const inDomain = all.filter((m) => m.domain === domainDef.id);
      return {
        domain: domainDef.id,
        name: domainDef.name,
        targetCount: domainDef.targetCount,
        total: inDomain.length,
        implemented: inDomain.filter(
          (m) => m.implementationStatus === 'implemented' && m.executable && this.implementations.has(m.id)
        ).length,
        partial: inDomain.filter((m) => m.implementationStatus === 'partial').length,
        planned: inDomain.filter((m) => m.implementationStatus === 'planned').length,
        unsupported: inDomain.filter((m) => m.implementationStatus === 'unsupported').length,
      };
    });

    return {
      catalogVersion: ASSESSMENT_CATALOG_VERSION,
      totalCatalogModules: all.length,
      operationalModuleCount: implementedModules,
      implementedModules,
      partialModules,
      plannedModules,
      unsupportedModules,
      targetMinimumImplemented: TARGET_MINIMUM_IMPLEMENTED_MODULES,
      catalogTarget: TARGET_CATALOG_MODULES,
      byDomain,
    };
  }
}
