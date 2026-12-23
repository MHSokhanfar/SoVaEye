import {
  CIM_MAPPING_PROFILES,
  CimMappingError,
  DEFAULT_CIM_MAPPING_PROFILE,
  type CimMappingProfileId,
  type CimMappingProfileSpec,
} from './types.ts';

export const CIM_MAPPING_PROFILE_SPECS: Readonly<
  Record<CimMappingProfileId, CimMappingProfileSpec>
> = Object.freeze({
  canonical_only: Object.freeze({
    id: 'canonical_only',
    version: '1.0.0',
    cimSpecVersion: null,
    description:
      'Default profile. Preserves canonical SoVaEye normalized events unchanged with zero CIM enrichment.',
    isDefault: true,
    enrichesEvents: false,
    enabledDatasets: Object.freeze([] as const),
  }),
  cim_5x_v1: Object.freeze({
    id: 'cim_5x_v1',
    version: '1.0.0',
    cimSpecVersion: '5.x',
    description:
      'Opt-in Splunk CIM 5.x mapping profile (v1). Preserves all canonical event fields and attaches verified CIM Alerts fields under the collision-free event.cim namespace for finding.created and finding.severity_changed only. All other operational events remain CUSTOM_ONLY.',
    isDefault: false,
    enrichesEvents: true,
    enabledDatasets: Object.freeze(['alerts'] as const),
  }),
});

const VALID_PROFILE_SET: ReadonlySet<string> = new Set(CIM_MAPPING_PROFILES);

export function isSupportedCimMappingProfile(
  value: unknown
): value is CimMappingProfileId {
  return typeof value === 'string' && VALID_PROFILE_SET.has(value);
}

/**
 * Resolves a CIM mapping profile configuration with strict fail-closed semantics:
 * - Missing configuration (`undefined`, `null`, or empty/whitespace-only string)
 *   resolves safely to the default `'canonical_only'`.
 * - Explicit `'canonical_only'` or `'cim_5x_v1'` returns that exact profile.
 * - Any non-string type or unknown profile string fails closed with
 *   `CimMappingError('SPLUNK_INVALID_CIM_PROFILE', 400, ...)`.
 */
export function resolveCimMappingProfile(
  rawProfile?: unknown
): CimMappingProfileId {
  if (rawProfile === undefined || rawProfile === null) {
    return DEFAULT_CIM_MAPPING_PROFILE;
  }

  if (typeof rawProfile !== 'string') {
    throw new CimMappingError(
      'SPLUNK_INVALID_CIM_PROFILE',
      400,
      `Invalid CIM mapping profile type "${typeof rawProfile}". Supported profiles: ${CIM_MAPPING_PROFILES.join(', ')}.`
    );
  }

  const trimmed = rawProfile.trim();
  if (trimmed.length === 0) {
    return DEFAULT_CIM_MAPPING_PROFILE;
  }

  if (!VALID_PROFILE_SET.has(trimmed)) {
    throw new CimMappingError(
      'SPLUNK_INVALID_CIM_PROFILE',
      400,
      `Unknown CIM mapping profile "${trimmed.slice(0, 64)}". Supported profiles: ${CIM_MAPPING_PROFILES.join(', ')}.`
    );
  }

  return trimmed as CimMappingProfileId;
}

export function getCimMappingProfileSpec(
  profile: CimMappingProfileId
): CimMappingProfileSpec {
  const spec = CIM_MAPPING_PROFILE_SPECS[profile];
  if (!spec) {
    throw new CimMappingError(
      'SPLUNK_INVALID_CIM_PROFILE',
      400,
      `Unknown CIM mapping profile "${String(profile)}".`
    );
  }
  return spec;
}
