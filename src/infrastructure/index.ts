import {
  PLANNED_INFRASTRUCTURE_ADAPTERS,
  createImplementedInfrastructureAdapters,
} from './catalog.ts';
import { InfrastructureAdapterRegistry } from './registry.ts';
import { CredentialManager } from './credentialManager.ts';
import { ConnectionProfileStore } from './connectionProfiles.ts';
import { InfrastructureAdapterManager } from './adapterManager.ts';
import { OperatorAuthService } from './operatorAuth.ts';
import {
  AssessmentModuleRunner,
  createDefaultAssessmentModuleRegistry,
} from './modules/index.ts';

export * from './types.ts';
export * from './authorization.ts';
export * from './credentialManager.ts';
export * from './evidence.ts';
export * from './normalizer.ts';
export * from './registry.ts';
export * from './catalog.ts';
export * from './connectionProfiles.ts';
export * from './adapterManager.ts';
export * from './operatorAuth.ts';
export * from './validators/profileValidator.ts';
export * from './transports/httpsRestTransport.ts';
export * from './transports/offlineSnapshotTransport.ts';
export * from './transports/sshTransport.ts';
export * from './transports/winrmTransport.ts';
export * from './transports/ldapsTransport.ts';
export * from './adapters/adapterHelpers.ts';
export * from './adapters/httpsRestBaselineAdapter.ts';
export * from './adapters/offlineEvidenceAdapter.ts';
export * from './adapters/windowsHostAuditAdapter.ts';
export * from './adapters/linuxHostAuditAdapter.ts';
export * from './adapters/vmwareEsxiVcenterAdapter.ts';
export * from './adapters/networkDeviceAuditAdapter.ts';
export * from './adapters/containerOrchestrationAdapter.ts';
export * from './adapters/cloudPostureAdapter.ts';
export * from './adapters/storageBackupAuditAdapter.ts';
export * from './adapters/identityInfraAdapter.ts';
export * from './adapters/securityProductAdapter.ts';
export * from './modules/index.ts';
export * from './simulation/index.ts';

export function createDefaultInfrastructureRegistry(): InfrastructureAdapterRegistry {
  const registry = new InfrastructureAdapterRegistry();
  for (const adapter of createImplementedInfrastructureAdapters()) {
    registry.register(adapter);
  }
  for (const planned of PLANNED_INFRASTRUCTURE_ADAPTERS) {
    registry.registerPlanned(planned);
  }
  return registry;
}

export const defaultInfrastructureRegistry = createDefaultInfrastructureRegistry();
export const defaultCredentialManager = new CredentialManager();
export const defaultConnectionProfileStore = new ConnectionProfileStore({
  registry: defaultInfrastructureRegistry,
  credentials: defaultCredentialManager,
});
export const defaultAdapterManager = new InfrastructureAdapterManager({
  registry: defaultInfrastructureRegistry,
  credentials: defaultCredentialManager,
  profiles: defaultConnectionProfileStore,
});
export const defaultOperatorAuth = new OperatorAuthService();
export const defaultAssessmentModuleRegistry = createDefaultAssessmentModuleRegistry();
export const defaultAssessmentModuleRunner = new AssessmentModuleRunner({
  registry: defaultAssessmentModuleRegistry,
  credentials: defaultCredentialManager,
});
