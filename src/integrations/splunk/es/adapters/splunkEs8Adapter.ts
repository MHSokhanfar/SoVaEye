import { buildCapabilityResult } from '../splunkEsCapabilityRegistry.ts';
import type { SplunkEsCapabilityResult } from '../types.ts';
import {
  buildSharedFoundationCapabilities,
  hasValidMissionControlCollectionPayload,
  probeCorrelationSearchReadCapability,
  type SplunkEsAdapter,
  type SplunkEsAdapterDiscoveryContext,
} from './types.ts';

function hasAnySplunkCapability(
  caps: readonly string[],
  candidates: readonly string[]
): boolean {
  const set = new Set(caps.map((c) => c.toLowerCase()));
  return candidates.some((c) => set.has(c.toLowerCase()));
}

/**
 * Splunk Enterprise Security 8.x Capability Discovery Adapter (Mission Control-aware).
 *
 * Explicit ES 8.x boundary:
 * - Independently verifies Mission Control v2 `findings` and `investigations` read-only
 *   endpoints via bounded `GET count=1` requests AND strict JSON collection validation.
 * - Never assumes Mission Control app presence alone proves every Mission Control feature
 *   is enabled or authorized.
 * - HTTP 200 without valid expected payload structure NEVER marks a capability `supported`.
 * - Write/mutation capabilities remain strictly deferred beyond Stage E3-C.
 */
export class SplunkEs8Adapter implements SplunkEsAdapter {
  readonly baseAdapterFamily = 'es8' as const;

  async discoverCapabilities(
    ctx: SplunkEsAdapterDiscoveryContext
  ): Promise<readonly SplunkEsCapabilityResult[]> {
    const { integrationId, adapterId, checkedAt, restClient, currentContext, signal } =
      ctx;
    const results: SplunkEsCapabilityResult[] = [
      ...buildSharedFoundationCapabilities(ctx),
    ];

    // 1. Safe read-only probe of Mission Control v2 Findings endpoint
    const mcFindingsCap = await this.probeMissionControlEndpoint(
      ctx,
      'mission_control_findings_read',
      'es_mc_findings_list',
      '/servicesNS/nobody/missioncontrol/public/v2/findings',
      'findings'
    );
    results.push(mcFindingsCap);

    // 2. Safe read-only probe of Mission Control v2 Investigations endpoint
    const mcInvestigationsCap = await this.probeMissionControlEndpoint(
      ctx,
      'mission_control_investigations_read',
      'es_mc_investigations_list',
      '/servicesNS/nobody/missioncontrol/public/v2/investigations',
      'investigations'
    );
    results.push(mcInvestigationsCap);

    // 3. Safe read-only probe of Correlation Searches
    results.push(await probeCorrelationSearchReadCapability(ctx));

    // 4. Evaluate deferred capabilities honestly from ES 8.x + current-context evidence
    const canSearch =
      currentContext.verified &&
      hasAnySplunkCapability(currentContext.capabilities, [
        'search',
        'admin_all_objects',
      ]);
    const canEditNotables =
      currentContext.verified &&
      hasAnySplunkCapability(currentContext.capabilities, [
        'edit_notable_events',
        'ess_analyst',
        'admin_all_objects',
      ]);
    const canAdminSavedSearches =
      currentContext.verified &&
      hasAnySplunkCapability(currentContext.capabilities, [
        'schedule_search',
        'edit_saved_searches',
        'admin_all_objects',
      ]);

    results.push(
      buildCapabilityResult({
        capability: 'mission_control_finding_details_read',
        status:
          mcFindingsCap.status === 'unsupported'
            ? 'unsupported'
            : mcFindingsCap.status === 'requires_permission'
              ? 'requires_permission'
              : 'not_tested',
        evidence:
          mcFindingsCap.status === 'supported'
            ? [
                'Mission Control v2 findings list verified; single-finding GET /findings/{id} requires live finding ID and schema validation at retrieval time.',
              ]
            : [
                `Mission Control v2 finding detail availability not assumed because list probe status is "${mcFindingsCap.status}".`,
              ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Single-finding detail schema is validated fail-closed on live retrieval; list verification alone does not mark detail retrieval supported.',
        ],
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigation_details_read',
        status:
          mcInvestigationsCap.status === 'unsupported'
            ? 'unsupported'
            : mcInvestigationsCap.status === 'requires_permission'
              ? 'requires_permission'
              : 'not_tested',
        evidence:
          mcInvestigationsCap.status === 'supported'
            ? [
                'Mission Control v2 investigations list verified; single-investigation GET /investigations/{id} requires live investigation ID and schema validation at retrieval time.',
              ]
            : [
                `Mission Control v2 investigation detail availability not assumed because list probe status is "${mcInvestigationsCap.status}".`,
              ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Single-investigation detail schema is validated fail-closed on live retrieval; list verification alone does not mark detail retrieval supported.',
        ],
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigation_notes_read',
        status:
          mcInvestigationsCap.status === 'unsupported'
            ? 'unsupported'
            : mcInvestigationsCap.status === 'requires_permission'
              ? 'requires_permission'
              : 'not_tested',
        evidence:
          mcInvestigationsCap.status === 'supported'
            ? [
                'Mission Control v2 investigations list verified; read-only GET /investigations/{id}/notes is NOT assumed operational from documentation alone and is validated fail-closed against a live investigation ID and OpenAPI schema at retrieval time.',
              ]
            : [
                `Mission Control v2 investigation notes availability not assumed because investigations list probe status is "${mcInvestigationsCap.status}".`,
              ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Connection tests never probe arbitrary investigation IDs; notes retrieval schema (items[]) is validated fail-closed on live GET /investigations/{id}/notes calls.',
          'Strictly read-only in Stage E3-D5B; note creation, editing, deletion, and attachments remain unsupported/deferred.',
        ],
      }),
      buildCapabilityResult({
        capability: 'notable_read',
        status:
          mcFindingsCap.status === 'supported'
            ? 'unsupported'
            : !currentContext.verified
              ? 'unknown'
              : canSearch
                ? 'not_tested'
                : 'requires_permission',
        evidence:
          mcFindingsCap.status === 'supported'
            ? [
                'ES 8.x uses Mission Control Findings v2 APIs rather than legacy ES 7.x notable search-job endpoints.',
              ]
            : !currentContext.verified
              ? [
                  'Neither Mission Control findings nor Splunk current-context capabilities could be confirmed.',
                ]
              : canSearch
                ? [
                    'ES 8.x detected; prefer Mission Control Findings v2 read-only APIs over legacy ES 7.x notable search templates.',
                  ]
                : [
                    'Splunk service account lacks search capability and Mission Control findings access was not confirmed.',
                  ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'In Splunk ES 8.x, findings supersede legacy notables; use /findings and /investigations routes.',
        ],
      }),
      buildCapabilityResult({
        capability: 'notable_details_read',
        status: 'unsupported',
        evidence: [
          'Splunk ES 8.x supersedes legacy ES 7.x notable details with Mission Control findings detail retrieval.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Use ES 8.x Mission Control finding detail APIs instead of legacy ES 7.x notable detail queries.'],
      }),
      buildCapabilityResult({
        capability: 'review_statuses_read',
        status: 'not_tested',
        evidence: [
          'Legacy SA-ThreatIntelligence conf-reviewstatuses was not probed on ES 8.x during discovery.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'ES 8.x Mission Control status governance may differ from legacy ES 7.x conf-reviewstatuses.',
        ],
      }),
      buildCapabilityResult({
        capability: 'incident_review_read',
        status:
          mcInvestigationsCap.status === 'supported' || mcFindingsCap.status === 'supported'
            ? 'supported'
            : !currentContext.verified
              ? 'unknown'
              : canSearch
                ? 'not_tested'
                : 'requires_permission',
        evidence:
          mcInvestigationsCap.status === 'supported' || mcFindingsCap.status === 'supported'
            ? [
                'ES 8.x Mission Control read endpoints verified for read-only operational queue visibility.',
              ]
            : [
                'ES 8.x Mission Control read access not confirmed during discovery.',
              ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Stage E3-D2 supports read-only retrieval only; write/update workflows remain deferred.',
        ],
      }),
      buildCapabilityResult({
        capability: 'legacy_notable_update',
        status: 'deferred',
        evidence: [
          'ES 8.x deprecates legacy /services/notable_update in favor of Mission Control Public v2 finding APIs.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Legacy ES 7.x /services/notable_update is not used on ES 8.x integrations.',
        ],
      }),
      buildCapabilityResult({
        capability: 'notable_update',
        status: 'unsupported',
        evidence: [
          'ES 8.x deprecates /services/notable_update; use Mission Control v2 controlled finding mutations instead.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Use /findings/{findingId}/mutations on ES 8.x integrations.'],
      }),
      buildCapabilityResult({
        capability: 'mission_control_finding_update',
        status:
          mcFindingsCap.status === 'unsupported'
            ? 'unsupported'
            : mcFindingsCap.status === 'requires_permission' ||
                (currentContext.verified && !canEditNotables)
              ? 'requires_permission'
              : 'not_tested',
        evidence:
          mcFindingsCap.status === 'supported' && (!currentContext.verified || canEditNotables)
            ? [
                'ES 8.x Mission Control v2 findings endpoint is reachable; connection tests never issue synthetic finding updates (validated fail-closed at execution time against live ES 8.x schema).',
              ]
            : [
                `ES 8.x Mission Control finding updates cannot be assumed available (findings read probe: "${mcFindingsCap.status}").`,
              ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Exact ES 8.x minor-version POST /public/v2/findings/{id} writable schema must be verified against the target instance OpenAPI specification.',
        ],
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigation_update',
        status: 'deferred',
        evidence: [
          'Mission Control Investigation updates and notes CRUD are explicitly deferred beyond Stage E3-D3 (awaiting Stage E3-D4 authorization).',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Deferred to Stage E3-D4.'],
      }),
      buildCapabilityResult({
        capability: 'correlation_search_deploy',
        status: !currentContext.verified
          ? 'unknown'
          : canAdminSavedSearches
            ? 'deferred'
            : 'requires_permission',
        evidence: !currentContext.verified
          ? [
              'Splunk service-account saved-search administration posture could not be verified.',
            ]
          : canAdminSavedSearches
            ? [
                'Correlation search deployment is deferred to Stage E3-E+; never executed in Stage E3-D2.',
              ]
            : [
                'Splunk service account lacks schedule_search / admin_all_objects capability for correlation search deployment.',
              ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Requires SoVaEye `splunk_es.correlation_searches.deploy` permission in addition to Splunk service-account privileges.',
        ],
      }),
      buildCapabilityResult({
        capability: 'rba_support',
        status: 'deferred',
        evidence: [
          'Risk-Based Alerting (RBA) dispatch is deferred to Stage E3-E+ and is not enabled in Stage E3-D2.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Deferred to Stage E3-E+.'],
      })
    );

    void integrationId;
    void restClient;
    void signal;
    return results;
  }

  private async probeMissionControlEndpoint(
    ctx: SplunkEsAdapterDiscoveryContext,
    capability: 'mission_control_findings_read' | 'mission_control_investigations_read',
    operationId: 'es_mc_findings_list' | 'es_mc_investigations_list',
    apiPath: string,
    collectionKey: 'findings' | 'investigations'
  ): Promise<SplunkEsCapabilityResult> {
    const { integrationId, adapterId, checkedAt, restClient, signal } = ctx;
    try {
      const res = await restClient.executeReadOnlyRequest({
        integrationId,
        operationId,
        apiPath,
        method: 'GET',
        queryParams: { count: 1 },
        signal,
      });

      if (res.status === 200) {
        if (
          !res.jsonParseError &&
          hasValidMissionControlCollectionPayload(res.json, collectionKey)
        ) {
          return buildCapabilityResult({
            capability,
            status: 'supported',
            evidence: [
              `Read-only GET ${apiPath}?count=1 returned HTTP 200 with verified Mission Control JSON collection structure.`,
            ],
            checkedAt,
            adapter: adapterId,
            limitations: [
              'Presence of read-only v2 endpoint does not prove write/update permissions; write operations are deferred beyond Stage E3-C.',
            ],
          });
        }
        return buildCapabilityResult({
          capability,
          status: 'unknown',
          evidence: [
            `HTTP 200 received from ${apiPath}, but response lacked expected Mission Control JSON collection schema; refusing to mark supported.`,
          ],
          checkedAt,
          adapter: adapterId,
        });
      }

      if (res.status === 403) {
        return buildCapabilityResult({
          capability,
          status: 'requires_permission',
          evidence: [
            `Mission Control endpoint ${apiPath} returned HTTP 403 (Splunk account lacks required Mission Control role capability).`,
          ],
          checkedAt,
          adapter: adapterId,
        });
      }

      if (res.status === 404 || res.status === 405) {
        return buildCapabilityResult({
          capability,
          status: 'unsupported',
          evidence: [
            `Mission Control endpoint ${apiPath} returned HTTP ${res.status} (endpoint unavailable or Mission Control v2 disabled).`,
          ],
          checkedAt,
          adapter: adapterId,
        });
      }

      return buildCapabilityResult({
        capability,
        status: 'unknown',
        evidence: [
          `Mission Control probe ${apiPath} returned HTTP ${res.status}; availability cannot be confirmed.`,
        ],
        checkedAt,
        adapter: adapterId,
      });
    } catch {
      return buildCapabilityResult({
        capability,
        status: 'unknown',
        evidence: [
          `Mission Control read-only probe ${apiPath} failed due to transport or security policy error.`,
        ],
        checkedAt,
        adapter: adapterId,
      });
    }
  }
}
