import type { ExecutableAssessmentModule } from '../types.ts';
import { linuxSshdHardeningModule, LINUX_SSHD_MODULE_ID } from './sshdHardeningModule.ts';
import { linuxSudoersPrivilegeModule, LINUX_SUDOERS_MODULE_ID } from './sudoersPrivilegeModule.ts';
import { linuxKernelSysctlModule, LINUX_SYSCTL_MODULE_ID } from './kernelSysctlModule.ts';
import { linuxPamPasswordAgingModule, LINUX_PAM_MODULE_ID } from './pamPasswordAgingModule.ts';
import { linuxHostFirewallPostureModule, LINUX_FIREWALL_MODULE_ID } from './hostFirewallPostureModule.ts';
import { linuxMacSelinuxApparmorModule, LINUX_MAC_MODULE_ID } from './macSelinuxApparmorModule.ts';
import { linuxAuditdLoggingCoverageModule, LINUX_AUDITD_MODULE_ID } from './auditdLoggingCoverageModule.ts';
import {
  linuxFilesystemPermissionsSuidModule,
  LINUX_FILESYSTEM_MODULE_ID,
} from './filesystemPermissionsSuidModule.ts';
import {
  linuxPackageSecurityUpdatesModule,
  LINUX_PACKAGES_MODULE_ID,
} from './packageSecurityUpdatesModule.ts';
import {
  linuxSystemdServiceExposureModule,
  LINUX_SYSTEMD_MODULE_ID,
} from './systemdServiceExposureModule.ts';

export * from './bundleSchema.ts';
export * from './sshdHardeningModule.ts';
export * from './sudoersPrivilegeModule.ts';
export * from './kernelSysctlModule.ts';
export * from './pamPasswordAgingModule.ts';
export * from './hostFirewallPostureModule.ts';
export * from './macSelinuxApparmorModule.ts';
export * from './auditdLoggingCoverageModule.ts';
export * from './filesystemPermissionsSuidModule.ts';
export * from './packageSecurityUpdatesModule.ts';
export * from './systemdServiceExposureModule.ts';

/**
 * All ten genuinely implemented, independently testable Linux offline
 * security assessment modules (Stage 8C.1 + Stage 8C.2).
 */
export const IMPLEMENTED_LINUX_MODULES: ReadonlyMap<string, ExecutableAssessmentModule> = new Map([
  [LINUX_SSHD_MODULE_ID, linuxSshdHardeningModule],
  [LINUX_SUDOERS_MODULE_ID, linuxSudoersPrivilegeModule],
  [LINUX_SYSCTL_MODULE_ID, linuxKernelSysctlModule],
  [LINUX_PAM_MODULE_ID, linuxPamPasswordAgingModule],
  [LINUX_FIREWALL_MODULE_ID, linuxHostFirewallPostureModule],
  [LINUX_MAC_MODULE_ID, linuxMacSelinuxApparmorModule],
  [LINUX_AUDITD_MODULE_ID, linuxAuditdLoggingCoverageModule],
  [LINUX_FILESYSTEM_MODULE_ID, linuxFilesystemPermissionsSuidModule],
  [LINUX_PACKAGES_MODULE_ID, linuxPackageSecurityUpdatesModule],
  [LINUX_SYSTEMD_MODULE_ID, linuxSystemdServiceExposureModule],
]);
