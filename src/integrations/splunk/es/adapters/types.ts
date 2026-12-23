import type { SplunkEsRestClient, SplunkEsRestResponse } from '../splunkEsRestClient.ts';
import {
  buildCapabilityResult,
  type SplunkEsCapabilityDefinition,
} from '../splunkEsCapabilityRegistry.ts';
import type {
  SplunkEsAdapterId,
  SplunkEsCapabilityResult,
  SplunkEsDeploymentDetectionResult,
  SplunkEsVersionDetectionResult,
} from '../types.ts';

export interface SplunkCurrentContextSummary {
  readonly verified: boolean;
  readonly httpStatus: number | null;
  readonly roles: readonly string[];
  readonly capabilities: readonly string[];
}

export interface SplunkEsAdapterDiscoveryContext {
  readonly integrationId: string;
  readonly adapterId: SplunkEsAdapterId;
  readonly restClient: SplunkEsRestClient;
  readonly versionDetection: SplunkEsVersionDetectionResult;
  readonly deploymentDetection: SplunkEsDeploymentDetectionResult;
  readonly currentContext: SplunkCurrentContextSummary;
  readonly customCaEnabled: boolean;
  readonly customCaUsed: boolean;
  readonly checkedAt: string;
  readonly signal?: AbortSignal;
}

export interface SplunkEsAdapter {
  readonly baseAdapterFamily: 'es7' | 'es8' | 'discovery_only';
  discoverCapabilities(
    ctx: SplunkEsAdapterDiscoveryContext
  ): Promise<readonly SplunkEsCapabilityResult[]>;
}

/**
 * Extracts roles and Splunk service-account capabilities from `/services/authentication/current-context`.
 * Never returns usernames, emails, or session secrets.
 */
export function parseSplunkCurrentContext(
  response: SplunkEsRestResponse | null
): SplunkCurrentContextSummary {
  if (!response) {
    return { verified: false, httpStatus: null, roles: [], capabilities: [] };
  }
  if (response.status !== 200 || !response.json || response.jsonParseError) {
    return {
      verified: false,
      httpStatus: response.status,
      roles: [],
      capabilities: [],
    };
  }
  const entry = response.json.entry;
  if (!Array.isArray(entry) || entry.length === 0) {
    return {
      verified: false,
      httpStatus: response.status,
      roles: [],
      capabilities: [],
    };
  }
  const first = entry[0];
  if (!first || typeof first !== 'object') {
    return {
      verified: false,
      httpStatus: response.status,
      roles: [],
      capabilities: [],
    };
  }
  const content = (first as Record<string, unknown>).content;
  if (!content || typeof content !== 'object' || Array.isArray(content)) {
    return {
      verified: false,
      httpStatus: response.status,
      roles: [],
      capabilities: [],
    };
  }
  const c = content as Record<string, unknown>;
  const roles = Array.isArray(c.roles)
    ? c.roles.filter((r): r is string => typeof r === 'string').map((r) => r.trim())
    : [];
  const capabilities = Array.isArray(c.capabilities)
    ? c.capabilities
        .filter((cap): cap is string => typeof cap === 'string')
        .map((cap) => cap.trim())
    : [];

  const verified = roles.length > 0 || capabilities.length > 0;
  return {
    verified,
    httpStatus: response.status,
    roles: Object.freeze(roles),
    capabilities: Object.freeze(capabilities),
  };
}

/**
 * Validates that a Splunk REST `/servicesNS/.../saved/searches` response contains an
 * authentic Splunk `entry` array (HTTP 200 alone is NEVER sufficient evidence).
 */
export function hasValidSplunkEntryArray(
  json: Record<string, unknown> | null
): boolean {
  if (!json || typeof json !== 'object') return false;
  if (!Array.isArray(json.entry)) return false;
  // Every element in `entry` (if non-empty) must be an object with a `name` or `content`
  return json.entry.every(
    (item) =>
      Boolean(item) &&
      typeof item === 'object' &&
      !Array.isArray(item) &&
      (typeof (item as Record<string, unknown>).name === 'string' ||
        typeof (item as Record<string, unknown>).content === 'object')
  );
}

/**
 * Validates that a Splunk ES 8.x Mission Control v2 response contains an authentic
 * findings or investigations collection structure (HTTP 200 with empty `{}` or
 * HTML/non-collection payload NEVER marks the capability supported).
 */
export function hasValidMissionControlCollectionPayload(
  json: Record<string, unknown> | null,
  expectedCollectionKey: 'findings' | 'investigations'
): boolean {
  if (!json || typeof json !== 'object') return false;
  const candidateKeys = ['items', expectedCollectionKey, 'entry'];
  for (const key of candidateKeys) {
    if (Array.isArray(json[key])) {
      return true;
    }
  }
  return false;
}

/**
 * Builds the baseline foundation capabilities shared by all adapters
 * (`rest_connectivity`, `version_detection`, `es_version_detection`, `custom_ca_support`).
 */
export function buildSharedFoundationCapabilities(
  ctx: SplunkEsAdapterDiscoveryContext
): SplunkEsCapabilityResult[] {
  const { adapterId, checkedAt, versionDetection, customCaEnabled, customCaUsed } =
    ctx;

  const restConnectivity = buildCapabilityResult({
    capability: 'rest_connectivity',
    status: 'supported',
    evidence: [
      'Authenticated HTTPS REST connection succeeded via Safe HTTP Client with strict TLS and DNS pinning.',
    ],
    checkedAt,
    adapter: adapterId,
  });

  const versionDetectionCap = buildCapabilityResult({
    capability: 'version_detection',
    status: versionDetection.detectedSplunkVersion ? 'supported' : 'unknown',
    evidence: versionDetection.detectedSplunkVersion
      ? [
          `Splunk platform version ${versionDetection.detectedSplunkVersion} verified from /services/server/info.`,
        ]
      : [
          'Splunk platform version could not be conclusively verified from /services/server/info.',
        ],
    checkedAt,
    adapter: adapterId,
  });

  const esVersionCap = buildCapabilityResult({
    capability: 'es_version_detection',
    status:
      versionDetection.versionFamily !== 'unknown'
        ? 'supported'
        : versionDetection.unsupportedVersion
          ? 'unsupported'
          : 'unknown',
    evidence:
      versionDetection.detectedEsVersion && versionDetection.versionFamily !== 'unknown'
        ? [
            `Splunk Enterprise Security ${versionDetection.detectedEsVersion} (${versionDetection.versionFamily}) verified via SplunkEnterpriseSecuritySuite app metadata.`,
          ]
        : versionDetection.unsupportedVersion
          ? [
              `Detected Splunk ES version ${versionDetection.detectedEsVersion ?? 'unknown'} is outside supported 7.x/8.x families.`,
            ]
          : [
              'Splunk Enterprise Security app version could not be verified from server metadata.',
            ],
    checkedAt,
    adapter: adapterId,
  });

  const customCaCap = buildCapabilityResult({
    capability: 'custom_ca_support',
    status: customCaEnabled
      ? customCaUsed
        ? 'supported'
        : 'unsupported'
      : 'not_tested',
    evidence: customCaEnabled
      ? customCaUsed
        ? [
            'Server-managed internal CA bundle (SOVAEYE_SPLUNK_ES_CA_CERT_PATH) validated and used with rejectUnauthorized=true.',
          ]
        : [
            'Integration requested custom CA support, but no server-managed CA trust handle was active.',
          ]
      : [
          'Integration uses default public CA trust store (customCaEnabled=false); custom CA path not exercised.',
        ],
    checkedAt,
    adapter: adapterId,
    limitations: [
      'Internal CA certificates are managed exclusively on the server via SOVAEYE_SPLUNK_ES_CA_CERT_PATH.',
    ],
  });

  return [restConnectivity, versionDetectionCap, esVersionCap, customCaCap];
}

/**
 * Shared read-only probe for `correlation_search_read` using
 * `GET /servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches?output_mode=json&count=1`.
 */
export async function probeCorrelationSearchReadCapability(
  ctx: SplunkEsAdapterDiscoveryContext
): Promise<SplunkEsCapabilityResult> {
  const { integrationId, adapterId, checkedAt, restClient, signal } = ctx;
  try {
    const res = await restClient.executeReadOnlyRequest({
      integrationId,
      operationId: 'es_correlation_searches_list',
      apiPath: '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches',
      method: 'GET',
      queryParams: { output_mode: 'json', count: 1 },
      signal,
    });

    if (res.status === 200) {
      if (!res.jsonParseError && hasValidSplunkEntryArray(res.json)) {
        return buildCapabilityResult({
          capability: 'correlation_search_read',
          status: 'supported',
          evidence: [
            'Read-only GET to SplunkEnterpriseSecuritySuite/saved/searches returned HTTP 200 with verified Splunk entry[] schema.',
          ],
          checkedAt,
          adapter: adapterId,
          limitations: [
            'Stage E3-C verifies read-only endpoint accessibility only; correlation search catalog browsing is deferred to later phases.',
          ],
        });
      }
      return buildCapabilityResult({
        capability: 'correlation_search_read',
        status: 'unknown',
        evidence: [
          'HTTP 200 returned from saved/searches, but response lacked valid Splunk entry[] structure; refusing to mark supported.',
        ],
        checkedAt,
        adapter: adapterId,
      });
    }

    if (res.status === 403) {
      return buildCapabilityResult({
        capability: 'correlation_search_read',
        status: 'requires_permission',
        evidence: [
          'Splunk returned HTTP 403 when listing SplunkEnterpriseSecuritySuite saved searches (missing Splunk role capability).',
        ],
        checkedAt,
        adapter: adapterId,
      });
    }

    if (res.status === 404) {
      return buildCapabilityResult({
        capability: 'correlation_search_read',
        status: 'unsupported',
        evidence: [
          'SplunkEnterpriseSecuritySuite saved/searches endpoint returned HTTP 404 (unavailable on target).',
        ],
        checkedAt,
        adapter: adapterId,
      });
    }

    return buildCapabilityResult({
      capability: 'correlation_search_read',
      status: 'unknown',
      evidence: [
        `Read-only correlation search probe returned HTTP ${res.status}; capability cannot be confirmed.`,
      ],
      checkedAt,
      adapter: adapterId,
    });
  } catch {
    return buildCapabilityResult({
      capability: 'correlation_search_read',
      status: 'unknown',
      evidence: [
        'Read-only correlation search probe could not complete due to transport/policy error.',
      ],
      checkedAt,
      adapter: adapterId,
    });
  }
}

export type { SplunkEsCapabilityDefinition };
