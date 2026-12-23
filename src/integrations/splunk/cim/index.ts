export {
  CIM_DATASET_IDS,
  CIM_MAPPING_PROFILES,
  CimMappingError,
  DEFAULT_CIM_MAPPING_PROFILE,
  type CimAlertsMappedFields,
  type CimAlertsSeverity,
  type CimDatasetId,
  type CimDatasetMapper,
  type CimDatasetMapperContext,
  type CimDatasetMappingOutput,
  type CimEnrichedSplunkEvent,
  type CimEventClassification,
  type CimEventEnrichment,
  type CimMappedFieldMap,
  type CimMappingOptions,
  type CimMappingProfileId,
  type CimMappingProfileSpec,
  type CimMappingResult,
  type CimOmittedFieldReason,
  type CimValidatedVulnerabilityMetadata,
} from './types.ts';

export {
  CIM_MAPPING_PROFILE_SPECS,
  getCimMappingProfileSpec,
  isSupportedCimMappingProfile,
  resolveCimMappingProfile,
} from './cimMappingProfiles.ts';

export {
  APPROVED_SOVAEYE_TO_CIM_CATEGORY,
  CANONICAL_TO_CIM_ALERTS_SEVERITY,
  CIM_MAX_CWE_IDS,
  CIM_MAX_DESCRIPTION_LENGTH,
  CIM_MAX_OWASP_CATEGORIES,
  CIM_MAX_OWASP_LENGTH,
  CIM_MAX_SIGNATURE_ID_LENGTH,
  CIM_MAX_SIGNATURE_LENGTH,
  CIM_MAX_TAGS,
  CIM_MAX_TAG_LENGTH,
  assertNoPrototypePollution,
  mapCanonicalSeverityToCimAlerts,
  sanitizeCimString,
  validateCimAlertsCategory,
  validateCimConfidence,
  validateCimCvssScore,
  validateCimCvssVector,
  validateCimCweIds,
  validateCimDescription,
  validateCimEvidence,
  validateCimModuleVersion,
  validateCimOwaspCategories,
  validateCimSignature,
  validateCimSignatureId,
  validateCimTags,
  validateCimTimestamp,
  validateCimVendorAndProduct,
} from './cimFieldValidators.ts';

export {
  cimAlertsMapper,
  cimVulnerabilitiesMapper,
  extractValidatedFindingVulnerabilityMetadata,
} from './mappings/index.ts';

export {
  CIM_CUSTOM_ONLY_EVENT_TYPES,
  CimMappingRegistry,
  DEFAULT_CIM_MAPPING_REGISTRY,
  type CimEventRouteDecision,
  type CimRegistryDatasetSummary,
} from './cimMappingRegistry.ts';

export {
  CimMappingEngine,
  DEFAULT_CIM_MAPPING_ENGINE,
  mapCanonicalEvent,
} from './cimMappingEngine.ts';
