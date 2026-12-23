import {
  SplunkIntegrationError,
  type SplunkEventType,
  type SplunkNormalizedEvent,
} from '../types.ts';

export const CIM_MAPPING_PROFILES = ['canonical_only', 'cim_5x_v1'] as const;

export type CimMappingProfileId = (typeof CIM_MAPPING_PROFILES)[number];

export const DEFAULT_CIM_MAPPING_PROFILE: CimMappingProfileId = 'canonical_only';

export const CIM_DATASET_IDS = ['alerts', 'vulnerabilities'] as const;

export type CimDatasetId = (typeof CIM_DATASET_IDS)[number];

export type CimEventClassification =
  | 'CANONICAL_ONLY'
  | 'CIM_MAPPED'
  | 'CUSTOM_ONLY'
  | 'UNSUPPORTED';

export type CimAlertsSeverity =
  | 'critical'
  | 'high'
  | 'medium'
  | 'low'
  | 'informational';

/**
 * Approved Splunk CIM 5.x Alerts dataset fields that SoVaEye may populate
 * ONLY when backed by verified canonical finding provenance.
 *
 * Intentionally excludes unverified network/identity/CVE fields (`src`, `dest`,
 * `user`, `app`, `cve`, `change_type`, `change_user`) unless verified evidence
 * supports their exact CIM semantics.
 */
export interface CimAlertsMappedFields {
  readonly signature?: string;
  readonly signature_id?: string;
  readonly severity?: CimAlertsSeverity;
  readonly description?: string;
  readonly vendor?: 'SoVaEye';
  readonly product?: 'SoVaEye';
  readonly category?: string;
  readonly tag?: readonly string[];
}

/**
 * Validated vulnerability-related metadata extracted from Phase E2-1A canonical
 * finding fields. Reserved for future CIM Vulnerabilities dataset enablement
 * once verified asset-inventory and vulnerability-lifecycle semantics are approved.
 * Not emitted as a CIM Vulnerabilities dataset in `cim_5x_v1`.
 */
export interface CimValidatedVulnerabilityMetadata {
  readonly signature?: string;
  readonly signature_id?: string;
  readonly severity?: CimAlertsSeverity;
  readonly cvss?: number;
  readonly cvss_vector?: string;
  readonly cwe_ids?: readonly string[];
  readonly owasp_categories?: readonly string[];
  readonly confidence?: 'high' | 'medium' | 'low';
  readonly detected_at?: string;
  readonly module_version?: string;
}

export type CimMappedFieldMap = Readonly<Record<string, unknown>>;

/**
 * Collision-free CIM enrichment payload attached under `event.cim` ONLY when:
 * 1. An opt-in CIM profile (e.g. `cim_5x_v1`) is explicitly selected, AND
 * 2. The event type is classified `CIM_MAPPED` with at least one verified CIM field.
 *
 * Canonical fields at the event root are never overwritten.
 */
export interface CimEventEnrichment {
  readonly profile: Exclude<CimMappingProfileId, 'canonical_only'>;
  readonly mapping_version: string;
  readonly cim_spec_version: string;
  readonly dataset: CimDatasetId;
  readonly fields: CimMappedFieldMap;
}

export type CimEnrichedSplunkEvent = SplunkNormalizedEvent & {
  readonly cim?: CimEventEnrichment;
};

export interface CimOmittedFieldReason {
  readonly field: string;
  readonly reason: string;
}

export interface CimDatasetMappingOutput {
  readonly dataset: CimDatasetId;
  readonly fields: CimMappedFieldMap;
  readonly mappedFieldNames: readonly string[];
  readonly omittedFields: readonly CimOmittedFieldReason[];
}

export interface CimDatasetMapperContext {
  readonly profile: CimMappingProfileId;
  readonly knownSecretsToScrub: readonly string[];
}

export interface CimDatasetMapper {
  readonly dataset: CimDatasetId;
  readonly cimDataModelName: string;
  readonly cimSpecVersion: string;
  readonly mapperVersion: string;
  readonly supportedEventTypes: readonly SplunkEventType[];
  readonly enabledInProfiles: readonly CimMappingProfileId[];
  map(
    event: SplunkNormalizedEvent,
    context: CimDatasetMapperContext
  ): CimDatasetMappingOutput;
}

export interface CimMappingProfileSpec {
  readonly id: CimMappingProfileId;
  readonly version: string;
  readonly cimSpecVersion: string | null;
  readonly description: string;
  readonly isDefault: boolean;
  readonly enrichesEvents: boolean;
  readonly enabledDatasets: readonly CimDatasetId[];
}

export interface CimMappingOptions {
  readonly knownSecretsToScrub?: readonly string[];
}

export interface CimMappingResult {
  readonly profile: CimMappingProfileId;
  readonly profileVersion: string;
  readonly cimSpecVersion: string | null;
  readonly eventType: string;
  readonly classification: CimEventClassification;
  readonly mapped: boolean;
  readonly dataset: CimDatasetId | null;
  readonly event: CimEnrichedSplunkEvent;
  readonly cimFields: CimMappedFieldMap | null;
  readonly mappedFieldNames: readonly string[];
  readonly omittedFields: readonly CimOmittedFieldReason[];
}

export class CimMappingError extends SplunkIntegrationError {
  constructor(code: string, statusCode: number, message: string) {
    super(code, statusCode, message);
    this.name = 'CimMappingError';
  }
}
