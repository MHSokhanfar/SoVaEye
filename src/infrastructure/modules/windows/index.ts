import type { ExecutableAssessmentModule } from '../types.ts';
import { windowsPatchUpdateComplianceModule } from './patchUpdateComplianceModule.ts';
import { windowsAccountLockoutPasswordModule } from './accountLockoutPasswordModule.ts';
import { windowsDefenderEndpointPostureModule } from './defenderEndpointPostureModule.ts';
import { windowsFirewallProfilePostureModule } from './firewallProfilePostureModule.ts';
import { windowsBitlockerVolumeEncryptionModule } from './bitlockerVolumeEncryptionModule.ts';
import { windowsSmbProtocolSigningModule } from './smbProtocolSigningModule.ts';
import { windowsAuditLoggingPolicyModule } from './auditLoggingPolicyModule.ts';
import { windowsPowershellLoggingModule } from './powershellLoggingModule.ts';
import { windowsLsaCredentialGuardModule } from './lsaCredentialGuardModule.ts';
import { windowsServicePermissionsUnquotedPathsModule } from './servicePermissionsUnquotedPathsModule.ts';
import { windowsWinrmRemotingHardeningModule } from './winrmRemotingHardeningModule.ts';
import { windowsRdpNetworkLevelAuthModule } from './rdpNetworkLevelAuthModule.ts';

export * from './bundleSchema.ts';
export * from './patchUpdateComplianceModule.ts';
export * from './accountLockoutPasswordModule.ts';
export * from './defenderEndpointPostureModule.ts';
export * from './firewallProfilePostureModule.ts';
export * from './bitlockerVolumeEncryptionModule.ts';
export * from './smbProtocolSigningModule.ts';
export * from './auditLoggingPolicyModule.ts';
export * from './powershellLoggingModule.ts';
export * from './lsaCredentialGuardModule.ts';
export * from './servicePermissionsUnquotedPathsModule.ts';
export * from './winrmRemotingHardeningModule.ts';
export * from './rdpNetworkLevelAuthModule.ts';

/**
 * All twelve genuinely implemented offline Windows Security assessment modules
 * (Stage 8D.1 + Stage 8D.2 + Stage 8D.3 — 12/12 Windows Security domain complete).
 * Remote WinRM transport and agent execution remain strictly 'planned'.
 */
export const IMPLEMENTED_WINDOWS_MODULES: ReadonlyMap<string, ExecutableAssessmentModule> = new Map(
  [
    windowsPatchUpdateComplianceModule,
    windowsAccountLockoutPasswordModule,
    windowsDefenderEndpointPostureModule,
    windowsFirewallProfilePostureModule,
    windowsBitlockerVolumeEncryptionModule,
    windowsSmbProtocolSigningModule,
    windowsAuditLoggingPolicyModule,
    windowsPowershellLoggingModule,
    windowsLsaCredentialGuardModule,
    windowsServicePermissionsUnquotedPathsModule,
    windowsWinrmRemotingHardeningModule,
    windowsRdpNetworkLevelAuthModule,
  ].map((mod) => [mod.id, mod])
);
