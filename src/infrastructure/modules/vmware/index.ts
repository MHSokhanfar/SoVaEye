import type { ExecutableAssessmentModule } from '../types.ts';
import { vmwareEsxiLockdownShellModule } from './esxiLockdownShellModule.ts';
import { vmwareEsxiVibSecureBootModule } from './esxiVibSecureBootModule.ts';
import { vmwareVcenterRbacSsoModule } from './vcenterRbacSsoModule.ts';
import { vmwareVswitchNetworkIsolationModule } from './vswitchNetworkIsolationModule.ts';
import { vmwareTlsCertificatePostureModule } from './tlsCertificatePostureModule.ts';
import { vmwareSyslogNtpPatchBaselineModule } from './syslogNtpPatchBaselineModule.ts';

export const IMPLEMENTED_VMWARE_MODULES: ReadonlyMap<string, ExecutableAssessmentModule> =
  new Map([
    [vmwareEsxiLockdownShellModule.id, vmwareEsxiLockdownShellModule],
    [vmwareEsxiVibSecureBootModule.id, vmwareEsxiVibSecureBootModule],
    [vmwareVcenterRbacSsoModule.id, vmwareVcenterRbacSsoModule],
    [vmwareVswitchNetworkIsolationModule.id, vmwareVswitchNetworkIsolationModule],
    [vmwareTlsCertificatePostureModule.id, vmwareTlsCertificatePostureModule],
    [vmwareSyslogNtpPatchBaselineModule.id, vmwareSyslogNtpPatchBaselineModule],
  ]);

export {
  vmwareEsxiLockdownShellModule,
  vmwareEsxiVibSecureBootModule,
  vmwareVcenterRbacSsoModule,
  vmwareVswitchNetworkIsolationModule,
  vmwareTlsCertificatePostureModule,
  vmwareSyslogNtpPatchBaselineModule,
};
export * from './bundleSchema.ts';
export * from './esxiLockdownShellModule.ts';
export * from './esxiVibSecureBootModule.ts';
export * from './vcenterRbacSsoModule.ts';
export * from './vswitchNetworkIsolationModule.ts';
export * from './tlsCertificatePostureModule.ts';
export * from './syslogNtpPatchBaselineModule.ts';
