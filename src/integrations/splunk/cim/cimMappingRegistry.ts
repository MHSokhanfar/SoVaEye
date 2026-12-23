import { isVerifiedSplunkEvent } from '../splunkEventCatalog.ts';
import type { SplunkEventType } from '../types.ts';
import { cimAlertsMapper, cimVulnerabilitiesMapper } from './mappings/index.ts';
import {
  type CimDatasetId,
  type CimDatasetMapper,
  type CimEventClassification,
  type CimMappingProfileId,
} from './types.ts';

/**
 * Authoritative Stage 8O-C Phase E2-1B event types explicitly classified as
 * `CUSTOM_ONLY` (never mapped to CIM Alerts, Vulnerabilities, Inventory, or Change).
 */
export const CIM_CUSTOM_ONLY_EVENT_TYPES: ReadonlySet<string> = new Set([
  'assessment.completed',
  'assessment.failed',
  'infrastructure.assessment_completed',
  'delivery.dead_lettered',
  'integration.connection_test',
]);

export interface CimEventRouteDecision {
  readonly eventType: string;
  readonly profile: CimMappingProfileId;
  readonly classification: CimEventClassification;
  readonly mapper: CimDatasetMapper | null;
  readonly reason: string;
}

export interface CimRegistryDatasetSummary {
  readonly dataset: CimDatasetId;
  readonly cimDataModelName: string;
  readonly cimSpecVersion: string;
  readonly mapperVersion: string;
  readonly supportedEventTypes: readonly SplunkEventType[];
  readonly enabledInProfiles: readonly CimMappingProfileId[];
}

/**
 * Extensible, immutable-by-default CIM Mapping Registry.
 *
 * Decouples canonical event producers from Splunk CIM dataset selection so new
 * datasets or future CIM profiles can be registered cleanly without modifying
 * `AssessmentLifecycleManager`, `server.ts`, or `DeliveryWorker`.
 */
export class CimMappingRegistry {
  private readonly mappersByDataset = new Map<CimDatasetId, CimDatasetMapper>();

  constructor(initialMappers: readonly CimDatasetMapper[] = []) {
    for (const mapper of initialMappers) {
      this.registerMapper(mapper);
    }
  }

  registerMapper(mapper: CimDatasetMapper): void {
    this.mappersByDataset.set(mapper.dataset, mapper);
  }

  getMapper(dataset: CimDatasetId): CimDatasetMapper | undefined {
    return this.mappersByDataset.get(dataset);
  }

  listDatasets(): readonly CimRegistryDatasetSummary[] {
    return Array.from(this.mappersByDataset.values()).map((mapper) => ({
      dataset: mapper.dataset,
      cimDataModelName: mapper.cimDataModelName,
      cimSpecVersion: mapper.cimSpecVersion,
      mapperVersion: mapper.mapperVersion,
      supportedEventTypes: [...mapper.supportedEventTypes],
      enabledInProfiles: [...mapper.enabledInProfiles],
    }));
  }

  resolveRoute(
    eventType: string,
    profile: CimMappingProfileId
  ): CimEventRouteDecision {
    if (profile === 'canonical_only') {
      return {
        eventType,
        profile,
        classification: 'CANONICAL_ONLY',
        mapper: null,
        reason: 'Profile canonical_only preserves canonical events without CIM enrichment.',
      };
    }

    if (CIM_CUSTOM_ONLY_EVENT_TYPES.has(eventType)) {
      return {
        eventType,
        profile,
        classification: 'CUSTOM_ONLY',
        mapper: null,
        reason: `Event type "${eventType}" is explicitly classified CUSTOM_ONLY and is never mapped to a CIM dataset.`,
      };
    }

    if (!isVerifiedSplunkEvent(eventType)) {
      return {
        eventType,
        profile,
        classification: 'UNSUPPORTED',
        mapper: null,
        reason: `Event type "${eventType}" is not a verified SoVaEye Splunk event type.`,
      };
    }

    for (const mapper of this.mappersByDataset.values()) {
      if (
        mapper.enabledInProfiles.includes(profile) &&
        mapper.supportedEventTypes.includes(eventType)
      ) {
        return {
          eventType,
          profile,
          classification: 'CIM_MAPPED',
          mapper,
          reason: `Mapped via ${mapper.cimDataModelName} (${mapper.dataset}) mapper v${mapper.mapperVersion}.`,
        };
      }
    }

    return {
      eventType,
      profile,
      classification: 'CUSTOM_ONLY',
      mapper: null,
      reason: `No CIM dataset mapper is enabled for "${eventType}" under profile "${profile}".`,
    };
  }
}

export const DEFAULT_CIM_MAPPING_REGISTRY = new CimMappingRegistry([
  cimAlertsMapper,
  cimVulnerabilitiesMapper,
]);
