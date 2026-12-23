import type { ExecutableAssessmentModule } from '../types.ts';
import {
  CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
  cloudIamRootMfaLeastPrivModule,
} from './iamRootMfaLeastPrivModule.ts';
import {
  CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
  cloudObjectStorageExposureModule,
} from './objectStorageExposureModule.ts';
import {
  M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
  m365EntraExchangePostureModule,
} from './m365EntraExchangePostureModule.ts';
import {
  CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
  cloudAuditLoggingTrailsModule,
} from './auditLoggingTrailsModule.ts';
import {
  CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
  cloudNetworkPerimeterSgModule,
} from './networkPerimeterSgModule.ts';

export * from './bundleSchema.ts';
export * from './iamRootMfaLeastPrivModule.ts';
export * from './objectStorageExposureModule.ts';
export * from './m365EntraExchangePostureModule.ts';
export * from './auditLoggingTrailsModule.ts';
export * from './networkPerimeterSgModule.ts';

/**
 * Implemented Cloud & Microsoft 365 assessment modules (Stage 8I.1 + 8I.2: all 5 of 5 catalog modules).
 * Offline sanitized evidence bundle execution (sovaeye.cloud_m365.offline_bundle v1.0.0–v1.1.0)
 * is supported; live remote HTTPS REST and agent execution remain strictly planned (HTTP 501).
 */
export const IMPLEMENTED_CLOUD_M365_MODULES: ReadonlyMap<string, ExecutableAssessmentModule> =
  new Map<string, ExecutableAssessmentModule>([
    [CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID, cloudIamRootMfaLeastPrivModule],
    [CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID, cloudObjectStorageExposureModule],
    [CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID, cloudAuditLoggingTrailsModule],
    [CLOUD_NETWORK_PERIMETER_SG_MODULE_ID, cloudNetworkPerimeterSgModule],
    [M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID, m365EntraExchangePostureModule],
  ]);
