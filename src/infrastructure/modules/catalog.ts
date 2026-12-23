import type { AssessmentModuleDescriptor } from './types.ts';
import {
  AD_IDENTITY_MODULES,
  LINUX_SECURITY_MODULES,
  WINDOWS_SECURITY_MODULES,
} from './catalogSystems.ts';
import {
  CLOUD_M365_MODULES,
  CONTAINERS_KUBERNETES_MODULES,
  NETWORK_FIREWALL_MODULES,
  STORAGE_BACKUP_MODULES,
  VMWARE_VIRTUALIZATION_MODULES,
} from './catalogEnterprise.ts';
import { AssessmentModuleRegistry } from './registry.ts';
import { IMPLEMENTED_LINUX_MODULES } from './linux/index.ts';
import { IMPLEMENTED_WINDOWS_MODULES } from './windows/index.ts';
import { IMPLEMENTED_AD_MODULES } from './ad/index.ts';
import { IMPLEMENTED_VMWARE_MODULES } from './vmware/index.ts';
import { IMPLEMENTED_NETWORK_MODULES } from './network/index.ts';
import { IMPLEMENTED_KUBERNETES_MODULES } from './kubernetes/index.ts';
import { IMPLEMENTED_CLOUD_M365_MODULES } from './cloud/index.ts';
import { IMPLEMENTED_STORAGE_BACKUP_MODULES } from './storage/index.ts';

/**
 * Versioned 60-module Enterprise Infrastructure Assessment Catalog.
 *
 * Distribution:
 * 1. Windows Security: 12 (12 implemented offline in Stage 8D.1 + 8D.2 + 8D.3, 0 planned)
 * 2. Linux Security: 10 (10 implemented offline in Stage 8C.1 + 8C.2, 0 planned)
 * 3. Active Directory and Identity: 10 (10 implemented offline in Stage 8E.1 + 8E.2, 0 planned)
 * 4. VMware and Virtualization: 6 (6 implemented offline in Stage 8F.1 + 8F.2, 0 planned)
 * 5. Network and Firewall: 8 (8 implemented offline in Stage 8G.1 + 8G.2, 0 planned)
 * 6. Containers and Kubernetes: 5 (5 implemented offline in Stage 8H.1 + 8H.2, 0 planned)
 * 7. Cloud and Microsoft 365: 5 (5 implemented offline in Stage 8I.1 + 8I.2, 0 planned)
 * 8. Storage and Backup: 4 (4 implemented offline in Stage 8J, 0 planned)
 * Total: 60 catalog modules (60 implemented, 0 partial, 0 planned, 0 unsupported).
 */
export const ASSESSMENT_MODULE_CATALOG: readonly AssessmentModuleDescriptor[] = [
  ...WINDOWS_SECURITY_MODULES,
  ...LINUX_SECURITY_MODULES,
  ...AD_IDENTITY_MODULES,
  ...VMWARE_VIRTUALIZATION_MODULES,
  ...NETWORK_FIREWALL_MODULES,
  ...CONTAINERS_KUBERNETES_MODULES,
  ...CLOUD_M365_MODULES,
  ...STORAGE_BACKUP_MODULES,
];

export function createDefaultAssessmentModuleRegistry(): AssessmentModuleRegistry {
  const registry = new AssessmentModuleRegistry();
  for (const descriptor of ASSESSMENT_MODULE_CATALOG) {
    const impl =
      IMPLEMENTED_LINUX_MODULES.get(descriptor.id) ??
      IMPLEMENTED_WINDOWS_MODULES.get(descriptor.id) ??
      IMPLEMENTED_AD_MODULES.get(descriptor.id) ??
      IMPLEMENTED_VMWARE_MODULES.get(descriptor.id) ??
      IMPLEMENTED_NETWORK_MODULES.get(descriptor.id) ??
      IMPLEMENTED_KUBERNETES_MODULES.get(descriptor.id) ??
      IMPLEMENTED_CLOUD_M365_MODULES.get(descriptor.id) ??
      IMPLEMENTED_STORAGE_BACKUP_MODULES.get(descriptor.id);
    if (impl) {
      const { implementationStatus: _s, executable: _e, unavailableReason: _u, ...base } = descriptor;
      registry.registerImplementation(
        {
          ...base,
          testCoverageStatus: 'unit_and_integration',
        },
        impl
      );
    } else {
      registry.registerCatalogEntry(descriptor);
    }
  }
  return registry;
}
