import { apiSecurityScanner } from './modules/apiSecurityScanner.ts';
import { authPostureScanner } from './modules/authPostureScanner.ts';
import { commandInjectionPostureScanner } from './modules/commandInjectionPostureScanner.ts';
import { cookieSecurityScanner } from './modules/cookieSecurityScanner.ts';
import { corsSecurityScanner } from './modules/corsSecurityScanner.ts';
import { dnsSecurityPostureScanner } from './modules/dnsSecurityPostureScanner.ts';
import { fileInclusionPostureScanner } from './modules/fileInclusionPostureScanner.ts';
import { fileUploadSecurityScanner } from './modules/fileUploadSecurityScanner.ts';
import { graphqlSecurityScanner } from './modules/graphqlSecurityScanner.ts';
import { httpMethodsSecurityScanner } from './modules/httpMethodsSecurityScanner.ts';
import { jwtSecurityScanner } from './modules/jwtSecurityScanner.ts';
import { securityHeadersScanner } from './modules/securityHeadersScanner.ts';
import { securityTxtPolicyScanner } from './modules/securityTxtPolicyScanner.ts';
import { sensitiveInfoExposureScanner } from './modules/sensitiveInfoExposureScanner.ts';
import { sqlInjectionPostureScanner } from './modules/sqlInjectionPostureScanner.ts';
import { ssrfPostureScanner } from './modules/ssrfPostureScanner.ts';
import { tlsCertificateSecurityScanner } from './modules/tlsCertificateSecurityScanner.ts';
import { websocketSecurityScanner } from './modules/websocketSecurityScanner.ts';
import { xssPostureScanner } from './modules/xssPostureScanner.ts';
import { ScannerRegistry } from './registry.ts';
import type { PlannedScannerDescriptor, ScannerPlugin } from './types.ts';

/**
 * All 19 authoritative native TypeScript Web & API Security scanner modules,
 * genuinely implemented and verified as of Stage 7G.
 */
export const IMPLEMENTED_NATIVE_SCANNERS: readonly ScannerPlugin[] = [
  securityHeadersScanner,
  sensitiveInfoExposureScanner,
  websocketSecurityScanner,
  jwtSecurityScanner,
  authPostureScanner,
  ssrfPostureScanner,
  fileInclusionPostureScanner,
  securityTxtPolicyScanner,
  cookieSecurityScanner,
  corsSecurityScanner,
  httpMethodsSecurityScanner,
  tlsCertificateSecurityScanner,
  dnsSecurityPostureScanner,
  apiSecurityScanner,
  graphqlSecurityScanner,
  sqlInjectionPostureScanner,
  xssPostureScanner,
  commandInjectionPostureScanner,
  fileUploadSecurityScanner,
];

/**
 * Backward-compatible alias preserved from Stage 7A.
 */
export const MIGRATED_NATIVE_SCANNERS = IMPLEMENTED_NATIVE_SCANNERS;

/**
 * Planned Web & API scanner descriptors. Empty as of Stage 7G — all 19 authoritative
 * Web & API Security scanners are implemented and verified.
 */
export const PLANNED_SCANNER_MODULES: readonly PlannedScannerDescriptor[] = [];

export function createDefaultScannerRegistry(): ScannerRegistry {
  const registry = new ScannerRegistry();
  for (const scanner of IMPLEMENTED_NATIVE_SCANNERS) {
    registry.register(scanner);
  }
  for (const planned of PLANNED_SCANNER_MODULES) {
    registry.registerPlanned(planned);
  }
  return registry;
}

export const defaultScannerRegistry = createDefaultScannerRegistry();
