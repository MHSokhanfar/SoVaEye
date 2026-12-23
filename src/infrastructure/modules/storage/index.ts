import type { ExecutableAssessmentModule } from '../types.ts';
import {
  STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
  storageBackupImmutabilityModule,
} from './backupImmutabilityModule.ts';
import {
  STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
  storageAdminPlaneMfaRbacModule,
} from './adminPlaneMfaRbacModule.ts';
import {
  STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
  storageEncryptionAtRestTransitModule,
} from './encryptionAtRestTransitModule.ts';
import {
  STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
  storageNasExportAclExposureModule,
} from './nasExportAclExposureModule.ts';

export * from './bundleSchema.ts';
export * from './backupImmutabilityModule.ts';
export * from './adminPlaneMfaRbacModule.ts';
export * from './encryptionAtRestTransitModule.ts';
export * from './nasExportAclExposureModule.ts';

/**
 * Implemented Storage & Backup assessment modules (Stage 8J: all 4 of 4 catalog modules).
 * Offline sanitized evidence bundle execution (sovaeye.storage_backup.offline_bundle v1.0.0)
 * is supported; live remote HTTPS REST / SSH and agent execution remain strictly planned (HTTP 501).
 */
export const IMPLEMENTED_STORAGE_BACKUP_MODULES: ReadonlyMap<string, ExecutableAssessmentModule> =
  new Map<string, ExecutableAssessmentModule>([
    [STORAGE_BACKUP_IMMUTABILITY_MODULE_ID, storageBackupImmutabilityModule],
    [STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID, storageAdminPlaneMfaRbacModule],
    [STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID, storageEncryptionAtRestTransitModule],
    [STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID, storageNasExportAclExposureModule],
  ]);
