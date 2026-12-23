import type { PermissionKey } from '../../../iam/types.ts';
import {
  SPLUNK_ES_CAPABILITY_NAMES,
  type SplunkEsAdapterId,
  type SplunkEsCapabilityName,
  type SplunkEsCapabilityResult,
  type SplunkEsCapabilityStatus,
  type SplunkEsCompatibilityMatrixEntry,
  type SplunkEsDeploymentType,
  type SplunkEsVersionFamily,
} from './types.ts';

export interface SplunkEsCapabilityDefinition {
  readonly capability: SplunkEsCapabilityName;
  readonly operationalInStageE3C: boolean;
  readonly operationalInStageE3D2: boolean;
  readonly operationalInStageE3D3?: boolean;
  readonly operationalInStageE3D5B?: boolean;
  readonly requiredPermission: PermissionKey | null;
  readonly description: string;
}

/**
 * Authoritative Splunk ES capability registry (Stage E3-C foundation + Stage E3-D2 read-only retrieval
 * + Stage E3-D3 controlled Notable/Finding mutations).
 *
 * Out-of-scope write capabilities (`mission_control_investigation_update`, `correlation_search_deploy`,
 * `rba_support`) remain strictly deferred beyond Stage E3-D3.
 */
export const SPLUNK_ES_CAPABILITY_DEFINITIONS: Readonly<
  Record<SplunkEsCapabilityName, SplunkEsCapabilityDefinition>
> = Object.freeze({
  rest_connectivity: {
    capability: 'rest_connectivity',
    operationalInStageE3C: true,
    operationalInStageE3D2: true,
    requiredPermission: 'splunk_es.view',
    description: 'Authenticated HTTPS REST connectivity to Splunk management endpoint.',
  },
  version_detection: {
    capability: 'version_detection',
    operationalInStageE3C: true,
    operationalInStageE3D2: true,
    requiredPermission: 'splunk_es.view',
    description: 'Evidence-based detection of Splunk platform version via /services/server/info.',
  },
  es_version_detection: {
    capability: 'es_version_detection',
    operationalInStageE3C: true,
    operationalInStageE3D2: true,
    requiredPermission: 'splunk_es.view',
    description: 'Evidence-based detection of Splunk Enterprise Security version (7.x vs 8.x).',
  },
  notable_read: {
    capability: 'notable_read',
    operationalInStageE3C: false,
    operationalInStageE3D2: true,
    requiredPermission: 'splunk_es.notables.view',
    description: 'Read-only bounded retrieval of Splunk ES 7.x notable events via server-authored search jobs.',
  },
  notable_details_read: {
    capability: 'notable_details_read',
    operationalInStageE3C: false,
    operationalInStageE3D2: true,
    requiredPermission: 'splunk_es.notables.view',
    description: 'Read-only detail retrieval for a specific Splunk ES 7.x notable event by validated composite ID.',
  },
  review_statuses_read: {
    capability: 'review_statuses_read',
    operationalInStageE3C: false,
    operationalInStageE3D2: true,
    requiredPermission: 'splunk_es.notables.view',
    description: 'Read-only discovery of Splunk ES Incident Review status definitions from conf-reviewstatuses.',
  },
  incident_review_read: {
    capability: 'incident_review_read',
    operationalInStageE3C: false,
    operationalInStageE3D2: true,
    requiredPermission: 'splunk_es.notables.view',
    description: 'Read-only inspection of Splunk ES Incident Review status and queue metadata.',
  },
  legacy_notable_update: {
    capability: 'legacy_notable_update',
    operationalInStageE3C: false,
    operationalInStageE3D2: false,
    operationalInStageE3D3: false,
    requiredPermission: 'splunk_es.notables.manage',
    description: 'Legacy Stage E3-C discovery marker for /services/notable_update (never probed destructively during connection tests).',
  },
  notable_update: {
    capability: 'notable_update',
    operationalInStageE3C: false,
    operationalInStageE3D2: false,
    operationalInStageE3D3: true,
    requiredPermission: 'splunk_es.notables.manage',
    description: 'Stage E3-D3 controlled single-notable triage update via ES 7.x POST /services/notable_update with idempotency and pre-mutation verification.',
  },
  mission_control_findings_read: {
    capability: 'mission_control_findings_read',
    operationalInStageE3C: false,
    operationalInStageE3D2: true,
    operationalInStageE3D3: true,
    requiredPermission: 'splunk_es.notables.view',
    description: 'ES 8.x Mission Control v2 findings read-only list retrieval API.',
  },
  mission_control_finding_details_read: {
    capability: 'mission_control_finding_details_read',
    operationalInStageE3C: false,
    operationalInStageE3D2: true,
    operationalInStageE3D3: true,
    requiredPermission: 'splunk_es.notables.view',
    description: 'ES 8.x Mission Control v2 single-finding read-only detail API (GET /findings/{id}).',
  },
  mission_control_finding_update: {
    capability: 'mission_control_finding_update',
    operationalInStageE3C: false,
    operationalInStageE3D2: false,
    operationalInStageE3D3: true,
    requiredPermission: 'splunk_es.notables.manage',
    description: 'Stage E3-D3 controlled single-finding triage update via ES 8.x Mission Control v2 POST /findings/{id} with idempotency and pre-mutation verification.',
  },
  mission_control_investigations_read: {
    capability: 'mission_control_investigations_read',
    operationalInStageE3C: false,
    operationalInStageE3D2: true,
    operationalInStageE3D3: true,
    requiredPermission: 'splunk_es.notables.view',
    description: 'ES 8.x Mission Control v2 investigations read-only list retrieval API.',
  },
  mission_control_investigation_details_read: {
    capability: 'mission_control_investigation_details_read',
    operationalInStageE3C: false,
    operationalInStageE3D2: true,
    operationalInStageE3D3: true,
    requiredPermission: 'splunk_es.notables.view',
    description: 'ES 8.x Mission Control v2 single-investigation read-only detail API (GET /investigations/{id}).',
  },
  mission_control_investigation_notes_read: {
    capability: 'mission_control_investigation_notes_read',
    operationalInStageE3C: false,
    operationalInStageE3D2: false,
    operationalInStageE3D3: false,
    operationalInStageE3D5B: true,
    requiredPermission: 'splunk_es.notables.view',
    description:
      'Stage E3-D5B read-only retrieval of Splunk ES 8.x Mission Control v2 investigation notes (GET /investigations/{id}/notes); verified fail-closed on live retrieval rather than assumed from documentation.',
  },
  mission_control_investigation_update: {
    capability: 'mission_control_investigation_update',
    operationalInStageE3C: false,
    operationalInStageE3D2: false,
    operationalInStageE3D3: false,
    requiredPermission: 'splunk_es.investigations.manage',
    description:
      'Stage E3-D5C controlled single-investigation triage update via ES 8.x Mission Control v2 POST /investigations/{id}; architecture verified against official OpenAPI spec, capability remains DEFERRED and DISABLED pending live Splunk ES 8.x tenant verification.',
  },
  correlation_search_read: {
    capability: 'correlation_search_read',
    operationalInStageE3C: false,
    operationalInStageE3D2: false,
    requiredPermission: 'splunk_es.correlation_searches.view',
    description: 'Read-only listing of Splunk ES correlation searches.',
  },
  correlation_search_deploy: {
    capability: 'correlation_search_deploy',
    operationalInStageE3C: false,
    operationalInStageE3D2: false,
    requiredPermission: 'splunk_es.correlation_searches.deploy',
    description: 'Creation, modification, or removal of Splunk ES correlation searches (deferred to E3-E+).',
  },
  rba_support: {
    capability: 'rba_support',
    operationalInStageE3C: false,
    operationalInStageE3D2: false,
    requiredPermission: 'splunk_es.rba.manage',
    description: 'Risk-Based Alerting (RBA) risk event dispatch support (deferred to E3-E+).',
  },
  custom_ca_support: {
    capability: 'custom_ca_support',
    operationalInStageE3C: true,
    operationalInStageE3D2: true,
    requiredPermission: 'splunk_es.manage',
    description: 'Server-managed internal enterprise PKI CA bundle verification for ES TLS.',
  },
});

/**
 * Official Stage E3-C Version × Deployment compatibility matrix.
 */
export const SPLUNK_ES_COMPATIBILITY_MATRIX: readonly SplunkEsCompatibilityMatrixEntry[] =
  Object.freeze([
    {
      versionFamily: 'es_7x',
      deploymentType: 'on_prem',
      adapterId: 'es7_adapter',
      cloudRestricted: false,
      summary:
        'Splunk ES 7.x on Splunk Enterprise On-Premises — legacy notable/Incident Review model; Mission Control v2 APIs unsupported.',
    },
    {
      versionFamily: 'es_8x',
      deploymentType: 'on_prem',
      adapterId: 'es8_adapter',
      cloudRestricted: false,
      summary:
        'Splunk ES 8.x on Splunk Enterprise On-Premises — Mission Control v2 read-only capability verification supported where app & schema validate.',
    },
    {
      versionFamily: 'es_7x',
      deploymentType: 'cloud',
      adapterId: 'es7_cloud_restricted',
      cloudRestricted: true,
      summary:
        'Splunk ES 7.x on Splunk Cloud — ES 7.x adapter with Cloud management REST restrictions enforced.',
    },
    {
      versionFamily: 'es_8x',
      deploymentType: 'cloud',
      adapterId: 'es8_cloud_restricted',
      cloudRestricted: true,
      summary:
        'Splunk ES 8.x on Splunk Cloud — ES 8.x adapter with Cloud management REST restrictions enforced.',
    },
    {
      versionFamily: 'unknown',
      deploymentType: 'unknown',
      adapterId: 'discovery_only',
      cloudRestricted: true,
      summary:
        'Unknown ES version or unverified deployment — restricted discovery-only mode; operational ES capabilities remain unknown or not_tested.',
    },
  ]);

/**
 * Selects the appropriate adapter ID from verified version family and Cloud restriction state.
 * Cloud restrictions can NEVER be bypassed by selecting an On-Premises adapter.
 */
export function selectSplunkEsAdapterId(
  versionFamily: SplunkEsVersionFamily,
  cloudRestrictionsApplied: boolean
): SplunkEsAdapterId {
  if (versionFamily === 'es_7x') {
    return cloudRestrictionsApplied ? 'es7_cloud_restricted' : 'es7_adapter';
  }
  if (versionFamily === 'es_8x') {
    return cloudRestrictionsApplied ? 'es8_cloud_restricted' : 'es8_adapter';
  }
  return 'discovery_only';
}

export function buildCapabilityResult(params: {
  readonly capability: SplunkEsCapabilityName;
  readonly status: SplunkEsCapabilityStatus;
  readonly evidence: readonly string[];
  readonly checkedAt: string;
  readonly adapter: SplunkEsAdapterId;
  readonly limitations?: readonly string[];
  readonly requiredPermission?: PermissionKey | null;
}): SplunkEsCapabilityResult {
  const def = SPLUNK_ES_CAPABILITY_DEFINITIONS[params.capability];
  return {
    capability: params.capability,
    status: params.status,
    evidence: Object.freeze([...params.evidence]),
    checkedAt: params.checkedAt,
    requiredPermission:
      params.requiredPermission !== undefined
        ? params.requiredPermission
        : def.requiredPermission,
    adapter: params.adapter,
    limitations: Object.freeze([...(params.limitations ?? [])]),
  };
}

/**
 * Applies Splunk Cloud deployment restrictions as a non-bypassable policy layer on top
 * of adapter capability results.
 */
export function applySplunkCloudRestrictionsToCapabilities(
  capabilities: readonly SplunkEsCapabilityResult[],
  options: {
    readonly cloudRestrictionsApplied: boolean;
    readonly detectedDeploymentType: SplunkEsDeploymentType;
  }
): readonly SplunkEsCapabilityResult[] {
  if (!options.cloudRestrictionsApplied) {
    return capabilities;
  }

  return capabilities.map((cap) => {
    const cloudLimitations = [...cap.limitations];
    const cloudEvidence = [...cap.evidence];

    if (cap.capability === 'custom_ca_support' && options.detectedDeploymentType === 'cloud') {
      return {
        ...cap,
        status: 'unsupported',
        evidence: Object.freeze([
          ...cloudEvidence,
          'cloud_restriction: Splunk Cloud endpoints use public CA certificates; internal enterprise CA bundles are not applicable.',
        ]),
        limitations: Object.freeze([
          ...cloudLimitations,
          'Custom enterprise CA bundles are restricted to On-Premises Splunk ES deployments.',
        ]),
      };
    }

    if (cap.capability === 'correlation_search_deploy') {
      return {
        ...cap,
        status: cap.status === 'supported' ? 'deferred' : cap.status,
        limitations: Object.freeze([
          ...cloudLimitations,
          'Splunk Cloud restricts direct management-plane saved search/app deployment APIs (ACS/private-app governance may apply).',
        ]),
      };
    }

    if (
      cap.capability === 'notable_read' ||
      cap.capability === 'notable_details_read' ||
      cap.capability === 'review_statuses_read' ||
      cap.capability === 'incident_review_read' ||
      cap.capability === 'notable_update' ||
      cap.capability === 'mission_control_findings_read' ||
      cap.capability === 'mission_control_finding_details_read' ||
      cap.capability === 'mission_control_finding_update' ||
      cap.capability === 'mission_control_investigations_read' ||
      cap.capability === 'mission_control_investigation_details_read' ||
      cap.capability === 'mission_control_investigation_notes_read' ||
      cap.capability === 'mission_control_investigation_update' ||
      cap.capability === 'correlation_search_read'
    ) {
      cloudLimitations.push(
        'Splunk Cloud REST API availability depends on tenant IP allowlist, bearer token scope, and ACS configuration.'
      );
      return {
        ...cap,
        limitations: Object.freeze(Array.from(new Set(cloudLimitations))),
      };
    }

    return cap;
  });
}

/**
 * Ensures all 12 canonical capabilities are present in deterministic order and enforces
 * the Stage E3-C invariant that deferred write/operational capabilities are NEVER activated
 * as `supported` and `unknown` is NEVER promoted to `supported`.
 */
export function finalizeCapabilitySet(
  results: readonly SplunkEsCapabilityResult[],
  adapter: SplunkEsAdapterId,
  checkedAt: string
): readonly SplunkEsCapabilityResult[] {
  const byName = new Map<SplunkEsCapabilityName, SplunkEsCapabilityResult>();
  for (const item of results) {
    // Hard fail-closed guardrail: NEVER mark deferred write/mutation capabilities as 'supported' during discovery
    if (
      (item.capability === 'legacy_notable_update' ||
        item.capability === 'mission_control_investigation_update' ||
        item.capability === 'correlation_search_deploy' ||
        item.capability === 'rba_support') &&
      item.status === 'supported'
    ) {
      byName.set(item.capability, {
        ...item,
        status: 'deferred',
        limitations: Object.freeze([
          ...item.limitations,
          item.capability === 'mission_control_investigation_update'
            ? 'Stage E3-D5C ES 8.x investigation write capability remains deferred and disabled pending live Splunk ES 8.x tenant verification.'
            : 'Write/operational execution is deferred beyond Stage E3-D3.',
        ]),
      });
    } else {
      byName.set(item.capability, item);
    }
  }

  return Object.freeze(
    SPLUNK_ES_CAPABILITY_NAMES.map((capName) => {
      const existing = byName.get(capName);
      if (existing) return existing;
      return buildCapabilityResult({
        capability: capName,
        status: 'not_tested',
        evidence: ['Capability was not probed during this discovery run.'],
        checkedAt,
        adapter,
      });
    })
  );
}
