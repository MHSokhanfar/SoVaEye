import type { SplunkNormalizedEvent } from '../types.ts';
import {
  assertNoPrototypePollution,
  validateCimTimestamp,
} from './cimFieldValidators.ts';
import {
  getCimMappingProfileSpec,
  resolveCimMappingProfile,
} from './cimMappingProfiles.ts';
import {
  CimMappingRegistry,
  DEFAULT_CIM_MAPPING_REGISTRY,
} from './cimMappingRegistry.ts';
import {
  CimMappingError,
  type CimEnrichedSplunkEvent,
  type CimEventEnrichment,
  type CimMappingOptions,
  type CimMappingProfileId,
  type CimMappingResult,
} from './types.ts';

function deepClonePlain<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepClonePlain(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>)) {
    out[key] = deepClonePlain((value as Record<string, unknown>)[key]);
  }
  return out as T;
}

function assertValidCanonicalEventInput(
  event: unknown
): asserts event is SplunkNormalizedEvent {
  if (
    typeof event !== 'object' ||
    event === null ||
    Array.isArray(event)
  ) {
    throw new CimMappingError(
      'SPLUNK_CIM_INVALID_EVENT',
      400,
      'Canonical Splunk event must be a plain JSON object.'
    );
  }
  const proto = Object.getPrototypeOf(event);
  if (proto !== Object.prototype && proto !== null) {
    throw new CimMappingError(
      'SPLUNK_CIM_INVALID_EVENT',
      400,
      'Canonical Splunk event must be a plain JSON object.'
    );
  }
  assertNoPrototypePollution(event);
}

/**
 * Pure, deterministic Splunk CIM Mapping Engine (Stage 8O-C Phase E2-1B).
 *
 * Guarantees:
 * - Zero network access, zero database access, zero credential handling.
 * - Zero mutation of input canonical events (returns a clean cloned event object).
 * - `canonical_only` is the default when profile configuration is missing/empty.
 * - Unknown or invalid profile values fail closed with `SPLUNK_INVALID_CIM_PROFILE`.
 * - Canonical event fields at the root are NEVER overwritten; approved CIM fields
 *   are attached cleanly under `event.cim` only for `CIM_MAPPED` event types.
 * - `CUSTOM_ONLY` and `UNSUPPORTED` events never receive a `cim` property.
 */
export class CimMappingEngine {
  private readonly registry: CimMappingRegistry;

  constructor(registry: CimMappingRegistry = DEFAULT_CIM_MAPPING_REGISTRY) {
    this.registry = registry;
  }

  getRegistry(): CimMappingRegistry {
    return this.registry;
  }

  mapCanonicalEvent(
    canonicalEvent: SplunkNormalizedEvent,
    rawProfile?: CimMappingProfileId | string | null,
    options: CimMappingOptions = {}
  ): CimMappingResult {
    assertValidCanonicalEventInput(canonicalEvent);
    const profile = resolveCimMappingProfile(rawProfile);
    const profileSpec = getCimMappingProfileSpec(profile);

    // Strip any untrusted caller-supplied `cim` block before cloning canonical data
    const clonedEvent = deepClonePlain(canonicalEvent) as unknown as Record<
      string,
      unknown
    >;
    delete clonedEvent.cim;
    const safeCanonicalEvent = clonedEvent as unknown as SplunkNormalizedEvent;

    const eventType =
      typeof safeCanonicalEvent.event_type === 'string'
        ? safeCanonicalEvent.event_type.trim()
        : '';

    const route = this.registry.resolveRoute(eventType, profile);

    if (route.classification !== 'CIM_MAPPED' || !route.mapper) {
      return {
        profile,
        profileVersion: profileSpec.version,
        cimSpecVersion: profileSpec.cimSpecVersion,
        eventType,
        classification: route.classification,
        mapped: false,
        dataset: null,
        event: safeCanonicalEvent,
        cimFields: null,
        mappedFieldNames: [],
        omittedFields: [],
      };
    }

    // Validate canonical event_time before producing CIM enrichment (never coerce invalid timestamps)
    const validEventTime = validateCimTimestamp(safeCanonicalEvent.event_time);
    if (!validEventTime) {
      throw new CimMappingError(
        'SPLUNK_CIM_INVALID_TIMESTAMP',
        400,
        'Canonical event_time must be a valid ISO-8601 UTC timestamp for CIM mapping.'
      );
    }

    const mappedOutput = route.mapper.map(safeCanonicalEvent, {
      profile,
      knownSecretsToScrub: options.knownSecretsToScrub ?? [],
    });

    if (mappedOutput.mappedFieldNames.length === 0) {
      return {
        profile,
        profileVersion: profileSpec.version,
        cimSpecVersion: profileSpec.cimSpecVersion,
        eventType,
        classification: route.classification,
        mapped: false,
        dataset: mappedOutput.dataset,
        event: safeCanonicalEvent,
        cimFields: null,
        mappedFieldNames: [],
        omittedFields: mappedOutput.omittedFields,
      };
    }

    const cimEnrichment: CimEventEnrichment = {
      profile: profile as Exclude<CimMappingProfileId, 'canonical_only'>,
      mapping_version: `${profileSpec.version}/${route.mapper.mapperVersion}`,
      cim_spec_version: route.mapper.cimSpecVersion,
      dataset: mappedOutput.dataset,
      fields: mappedOutput.fields,
    };

    const enrichedEvent: CimEnrichedSplunkEvent = {
      ...safeCanonicalEvent,
      cim: cimEnrichment,
    };

    return {
      profile,
      profileVersion: profileSpec.version,
      cimSpecVersion: route.mapper.cimSpecVersion,
      eventType,
      classification: 'CIM_MAPPED',
      mapped: true,
      dataset: mappedOutput.dataset,
      event: enrichedEvent,
      cimFields: mappedOutput.fields,
      mappedFieldNames: mappedOutput.mappedFieldNames,
      omittedFields: mappedOutput.omittedFields,
    };
  }
}

export const DEFAULT_CIM_MAPPING_ENGINE = new CimMappingEngine(
  DEFAULT_CIM_MAPPING_REGISTRY
);

/**
 * Deterministic top-level helper invoking the default `CimMappingEngine`.
 */
export function mapCanonicalEvent(
  canonicalEvent: SplunkNormalizedEvent,
  profile?: CimMappingProfileId | string | null,
  options?: CimMappingOptions
): CimMappingResult {
  return DEFAULT_CIM_MAPPING_ENGINE.mapCanonicalEvent(
    canonicalEvent,
    profile,
    options
  );
}
