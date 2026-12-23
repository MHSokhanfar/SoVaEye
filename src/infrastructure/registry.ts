import type {
  InfrastructureAdapter,
  InfrastructureAdapterMetadata,
  InfrastructurePlatform,
  PlannedInfrastructureAdapter,
  PlatformFamilyId,
} from './types.ts';
import { PLATFORM_FAMILIES } from './catalog.ts';

const VALID_ADAPTER_ID = /^[a-z][a-z0-9_]{1,63}$/;
const VALID_PLATFORMS = new Set<PlatformFamilyId>(PLATFORM_FAMILIES.map((p) => p.id));

export class InfrastructureRegistryError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'InfrastructureRegistryError';
    this.code = code;
  }
}

export class DuplicateAdapterError extends InfrastructureRegistryError {
  constructor(id: string) {
    super('DUPLICATE_ADAPTER_ID', `Infrastructure adapter '${id}' is already registered.`);
    this.name = 'DuplicateAdapterError';
  }
}

export class InvalidAdapterDefinitionError extends InfrastructureRegistryError {
  constructor(message: string) {
    super('INVALID_ADAPTER_DEFINITION', message);
    this.name = 'InvalidAdapterDefinitionError';
  }
}

function validateAdapterFields(
  adapter: Omit<InfrastructureAdapterMetadata, 'executable'>,
  requireExecutableMethods: boolean,
  candidate?: Partial<InfrastructureAdapter>
): void {
  if (!adapter || typeof adapter !== 'object') {
    throw new InvalidAdapterDefinitionError('Adapter definition must be an object.');
  }
  if (typeof adapter.id !== 'string' || !VALID_ADAPTER_ID.test(adapter.id)) {
    throw new InvalidAdapterDefinitionError(
      `Adapter id '${String(adapter.id)}' must match ${VALID_ADAPTER_ID.toString()}.`
    );
  }
  if (!adapter.displayName?.trim() || !adapter.description?.trim() || !adapter.version?.trim()) {
    throw new InvalidAdapterDefinitionError(
      `Adapter '${adapter.id}' must declare displayName, description, and version.`
    );
  }
  if (!VALID_PLATFORMS.has(adapter.platformFamily)) {
    throw new InvalidAdapterDefinitionError(
      `Adapter '${adapter.id}' has unsupported platformFamily '${String(adapter.platformFamily)}'.`
    );
  }
  if (!Array.isArray(adapter.supportedConnectionMethods) || adapter.supportedConnectionMethods.length === 0) {
    throw new InvalidAdapterDefinitionError(
      `Adapter '${adapter.id}' must declare at least one supported connection method.`
    );
  }
  if (!Array.isArray(adapter.capabilities) || adapter.capabilities.length === 0) {
    throw new InvalidAdapterDefinitionError(
      `Adapter '${adapter.id}' must declare at least one read-only capability.`
    );
  }
  if (typeof adapter.supportsReadOnly !== 'boolean') {
    throw new InvalidAdapterDefinitionError(
      `Adapter '${adapter.id}' must declare boolean supportsReadOnly.`
    );
  }

  if (requireExecutableMethods) {
    if (
      adapter.implementationStatus !== 'implemented' &&
      adapter.implementationStatus !== 'partially_implemented'
    ) {
      throw new InvalidAdapterDefinitionError(
        `Executable adapter '${adapter.id}' cannot use implementationStatus '${adapter.implementationStatus}'.`
      );
    }
    if (
      typeof candidate?.validateConnection !== 'function' ||
      typeof candidate?.collectEvidence !== 'function'
    ) {
      throw new InvalidAdapterDefinitionError(
        `Executable adapter '${adapter.id}' must implement validateConnection() and collectEvidence().`
      );
    }
  }
}

/**
 * Authoritative registry for SoVaEye Infrastructure Assessment adapters.
 * Strictly separates executable implemented adapters from non-executable
 * planned/unavailable roadmap entries.
 */
export class InfrastructureAdapterRegistry {
  private readonly executableAdapters = new Map<string, InfrastructureAdapter>();
  private readonly plannedAdapters = new Map<string, PlannedInfrastructureAdapter>();
  private readonly orderedIds: string[] = [];

  register(adapter: InfrastructureAdapter): void {
    validateAdapterFields(adapter, true, adapter);
    if (this.executableAdapters.has(adapter.id) || this.plannedAdapters.has(adapter.id)) {
      throw new DuplicateAdapterError(adapter.id);
    }
    this.executableAdapters.set(adapter.id, adapter);
    this.orderedIds.push(adapter.id);
  }

  registerPlanned(descriptor: PlannedInfrastructureAdapter): void {
    validateAdapterFields(descriptor, false);
    if (
      descriptor.implementationStatus !== 'planned' &&
      descriptor.implementationStatus !== 'unavailable'
    ) {
      throw new InvalidAdapterDefinitionError(
        `Planned adapter '${descriptor.id}' must use implementationStatus 'planned' or 'unavailable'.`
      );
    }
    if (this.executableAdapters.has(descriptor.id) || this.plannedAdapters.has(descriptor.id)) {
      throw new DuplicateAdapterError(descriptor.id);
    }
    this.plannedAdapters.set(descriptor.id, descriptor);
    this.orderedIds.push(descriptor.id);
  }

  /**
   * Returns an executable InfrastructureAdapter ONLY if implemented.
   * Planned, unavailable, or unknown IDs always return undefined.
   */
  getExecutable(id: string): InfrastructureAdapter | undefined {
    return this.executableAdapters.get(id);
  }

  getMetadata(id: string): InfrastructureAdapterMetadata | undefined {
    const impl = this.executableAdapters.get(id);
    if (impl) return this.toMetadata(impl, true);
    const planned = this.plannedAdapters.get(id);
    if (planned) return this.toMetadata(planned, false);
    return undefined;
  }

  has(id: string): boolean {
    return this.executableAdapters.has(id) || this.plannedAdapters.has(id);
  }

  listAdapters(filters?: {
    platformFamily?: PlatformFamilyId;
    status?: InfrastructureAdapterMetadata['implementationStatus'];
  }): InfrastructureAdapterMetadata[] {
    const items: InfrastructureAdapterMetadata[] = [];
    for (const id of this.orderedIds) {
      const meta = this.getMetadata(id);
      if (!meta) continue;
      if (filters?.platformFamily && meta.platformFamily !== filters.platformFamily) continue;
      if (filters?.status && meta.implementationStatus !== filters.status) continue;
      items.push(meta);
    }
    return items;
  }

  listPlatforms(): InfrastructurePlatform[] {
    const all = this.listAdapters();
    return PLATFORM_FAMILIES.map((platform) => {
      const matching = all.filter((a) => a.platformFamily === platform.id);
      const implementedAdapterCount = matching.filter((a) => a.executable).length;
      const plannedAdapterCount = matching.filter((a) => !a.executable).length;
      return {
        ...platform,
        supportedConnectionMethods: [...platform.supportedConnectionMethods],
        exampleProducts: [...platform.exampleProducts],
        adapterCount: matching.length,
        implementedAdapterCount,
        plannedAdapterCount,
      };
    });
  }

  private toMetadata(
    adapter: Omit<InfrastructureAdapterMetadata, 'executable'>,
    executable: boolean
  ): InfrastructureAdapterMetadata {
    return {
      id: adapter.id,
      displayName: adapter.displayName,
      description: adapter.description,
      version: adapter.version,
      platformFamily: adapter.platformFamily,
      supportedProducts: [...adapter.supportedProducts],
      ...(adapter.supportedVendors ? { supportedVendors: [...adapter.supportedVendors] } : {}),
      ...(adapter.supportedProtocols ? { supportedProtocols: [...adapter.supportedProtocols] } : {}),
      supportedConnectionMethods: [...adapter.supportedConnectionMethods],
      requiredPermissions: [...adapter.requiredPermissions],
      capabilities: adapter.capabilities.map((c) => ({
        ...c,
        supportedMethods: [...c.supportedMethods],
      })),
      configurationSchema: { ...adapter.configurationSchema },
      requiredCredentialCategories: [...adapter.requiredCredentialCategories],
      supportsReadOnly: adapter.supportsReadOnly,
      implementationStatus: adapter.implementationStatus,
      executable,
      ...(adapter.unavailableReason ? { unavailableReason: adapter.unavailableReason } : {}),
      ...(adapter.collectionLimitations
        ? { collectionLimitations: [...adapter.collectionLimitations] }
        : {}),
      ...(adapter.verificationStatus
        ? { verificationStatus: { ...adapter.verificationStatus } }
        : {}),
    };
  }
}
