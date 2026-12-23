import { buildCapabilityResult } from '../splunkEsCapabilityRegistry.ts';
import type { SplunkEsCapabilityResult } from '../types.ts';
import {
  buildSharedFoundationCapabilities,
  hasValidSplunkEntryArray,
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
 * Splunk Enterprise Security 7.x Capability Discovery Adapter.
 *
 * Explicit ES 7.x boundary:
 * - Mission Control v2 findings & investigations APIs (list & detail) are explicitly `unsupported`.
 * - Read-only correlation search listing and Incident Review status discovery are verified via
 *   safe bounded `GET count=1` requests with strict Splunk `entry[]` payload validation.
 * - Notable search jobs are NEVER executed during connection tests (`notable_read` and
 *   `notable_details_read` report `not_tested`, `requires_permission`, or `unknown` until verified).
 * - Write/mutation operations (`legacy_notable_update`, `correlation_search_deploy`, `rba_support`)
 *   remain strictly `deferred`, `requires_permission`, or `unknown`.
 */
export class SplunkEs7Adapter implements SplunkEsAdapter {
  readonly baseAdapterFamily = 'es7' as const;

  async discoverCapabilities(
    ctx: SplunkEsAdapterDiscoveryContext
  ): Promise<readonly SplunkEsCapabilityResult[]> {
    const { adapterId, checkedAt, currentContext } = ctx;
    const results: SplunkEsCapabilityResult[] = [
      ...buildSharedFoundationCapabilities(ctx),
    ];

    // 1. Mission Control v2 endpoints are NOT part of ES 7.x
    results.push(
      buildCapabilityResult({
        capability: 'mission_control_findings_read',
        status: 'unsupported',
        evidence: [
          'Splunk ES 7.x does not expose Splunk ES 8.x Mission Control public v2 findings APIs.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Requires Splunk Enterprise Security 8.x with Mission Control.'],
      }),
      buildCapabilityResult({
        capability: 'mission_control_finding_details_read',
        status: 'unsupported',
        evidence: [
          'Splunk ES 7.x does not expose Splunk ES 8.x Mission Control public v2 finding detail APIs.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Requires Splunk Enterprise Security 8.x with Mission Control.'],
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigations_read',
        status: 'unsupported',
        evidence: [
          'Splunk ES 7.x does not expose Splunk ES 8.x Mission Control public v2 investigations APIs.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Requires Splunk Enterprise Security 8.x with Mission Control.'],
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigation_details_read',
        status: 'unsupported',
        evidence: [
          'Splunk ES 7.x does not expose Splunk ES 8.x Mission Control public v2 investigation detail APIs.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Requires Splunk Enterprise Security 8.x with Mission Control.'],
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigation_notes_read',
        status: 'unsupported',
        evidence: [
          'Splunk ES 7.x does not expose Splunk ES 8.x Mission Control public v2 investigation notes APIs.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Requires Splunk Enterprise Security 8.x with Mission Control.'],
      }),
      buildCapabilityResult({
        capability: 'mission_control_finding_update',
        status: 'unsupported',
        evidence: [
          'Splunk ES 7.x does not expose Splunk ES 8.x Mission Control public v2 finding update APIs.',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Use ES 7.x controlled notable mutations instead.'],
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigation_update',
        status: 'unsupported',
        evidence: [
          'Splunk ES 7.x does not expose Splunk ES 8.x Mission Control investigation APIs (deferred to Stage E3-D4 on ES 8.x).',
        ],
        checkedAt,
        adapter: adapterId,
        limitations: ['Requires Splunk Enterprise Security 8.x and Stage E3-D4 authorization.'],
      })
    );

    // 2. Read-only correlation search and review-status metadata endpoint checks
    results.push(await probeCorrelationSearchReadCapability(ctx));
    const reviewStatusesCap = await this.probeReviewStatusesReadCapability(ctx);
    results.push(reviewStatusesCap);

    // 3. Evaluate Splunk service-account role posture from current-context without executing SPL or writes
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
        capability: 'notable_read',
        status: !currentContext.verified
          ? 'unknown'
          : canSearch
            ? 'not_tested'
            : 'requires_permission',
        evidence: !currentContext.verified
          ? [
              'Unable to verify Splunk service-account capabilities via /services/authentication/current-context.',
            ]
          : canSearch
            ? [
                'ES 7.x detected and Splunk service account holds search capability; connection test does not dispatch SPL search jobs (verified on live notable query).',
              ]
            : [
                'Splunk service account lacks the `search` capability required for ES 7.x notable retrieval.',
              ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Connection tests never execute SPL search jobs; notable retrieval requires the Splunk account to read the notable index and `notable` macro.',
        ],
      }),
      buildCapabilityResult({
        capability: 'notable_details_read',
        status: !currentContext.verified
          ? 'unknown'
          : canSearch
            ? 'not_tested'
            : 'requires_permission',
        evidence: !currentContext.verified
          ? [
              'Unable to verify Splunk service-account capabilities for ES 7.x notable detail retrieval.',
            ]
          : canSearch
            ? [
                'ES 7.x service account holds search capability; single-notable detail retrieval uses bounded server-authored search jobs on demand.',
              ]
            : [
                'Splunk service account lacks the `search` capability required for ES 7.x notable detail retrieval.',
              ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Verified on demand when retrieving a specific notable by validated composite event_id.',
        ],
      }),
      buildCapabilityResult({
        capability: 'incident_review_read',
        status:
          reviewStatusesCap.status === 'supported'
            ? 'supported'
            : !currentContext.verified
              ? 'unknown'
              : canSearch
                ? 'not_tested'
                : 'requires_permission',
        evidence:
          reviewStatusesCap.status === 'supported'
            ? [
                'ES 7.x Incident Review status definitions verified via read-only conf-reviewstatuses query.',
              ]
            : !currentContext.verified
              ? [
                  'Unable to verify Splunk service-account Incident Review permissions via current-context.',
                ]
              : canSearch
                ? [
                    'ES 7.x detected with search posture; Incident Review queue retrieval is available in read-only mode.',
                  ]
                : [
                    'Splunk service account lacks required search capability for Incident Review read access.',
                  ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Stage E3-D2 supports read-only Incident Review status and notable retrieval only; mutations remain deferred.',
        ],
      }),
      buildCapabilityResult({
        capability: 'legacy_notable_update',
        status: !currentContext.verified
          ? 'unknown'
          : canEditNotables
            ? 'deferred'
            : 'requires_permission',
        evidence: !currentContext.verified
          ? [
              'Splunk service-account notable mutation capabilities could not be verified from current-context.',
            ]
          : canEditNotables
            ? [
                'ES 7.x service account holds edit_notable_events posture; connection tests never probe writes directly.',
              ]
            : [
                'Splunk service account lacks edit_notable_events capability for ES 7.x notable updates.',
              ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Controlled single-notable mutations are tracked via `notable_update` in Stage E3-D3.',
        ],
      }),
      buildCapabilityResult({
        capability: 'notable_update',
        status: !currentContext.verified
          ? 'unknown'
          : canEditNotables
            ? 'not_tested'
            : 'requires_permission',
        evidence: !currentContext.verified
          ? [
              'Splunk service-account notable mutation posture could not be verified via /services/authentication/current-context.',
            ]
          : canEditNotables
            ? [
                'ES 7.x service account holds edit_notable_events posture; connection tests never issue synthetic mutations (validated at execution time against tenant conf-reviewstatuses).',
              ]
            : [
                'Splunk service account lacks edit_notable_events capability required for ES 7.x /services/notable_update.',
              ],
        checkedAt,
        adapter: adapterId,
        limitations: [
          'Requires live tenant conf-reviewstatuses validation, expectedState match, and explicit Idempotency-Key per mutation.',
        ],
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
        limitations: [
          'Requires dedicated RBA risk-index HEC/ES governance in a later stage.',
        ],
      })
    );

    return results;
  }

  private async probeReviewStatusesReadCapability(
    ctx: SplunkEsAdapterDiscoveryContext
  ): Promise<SplunkEsCapabilityResult> {
    const { integrationId, adapterId, checkedAt, restClient, signal } = ctx;
    const apiPath = '/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses';
    try {
      const res = await restClient.executeReadOnlyRequest({
        integrationId,
        operationId: 'es_review_statuses_read',
        apiPath,
        method: 'GET',
        queryParams: { output_mode: 'json', count: 1 },
        signal,
      });

      if (res.status === 200) {
        if (!res.jsonParseError && hasValidSplunkEntryArray(res.json)) {
          return buildCapabilityResult({
            capability: 'review_statuses_read',
            status: 'supported',
            evidence: [
              `Read-only GET ${apiPath}?output_mode=json&count=1 returned HTTP 200 with verified Splunk entry[] schema.`,
            ],
            checkedAt,
            adapter: adapterId,
          });
        }
        return buildCapabilityResult({
          capability: 'review_statuses_read',
          status: 'unknown',
          evidence: [
            `HTTP 200 received from ${apiPath}, but response lacked valid Splunk entry[] structure; refusing to mark supported.`,
          ],
          checkedAt,
          adapter: adapterId,
        });
      }

      if (res.status === 403) {
        return buildCapabilityResult({
          capability: 'review_statuses_read',
          status: 'requires_permission',
          evidence: [
            `Review status discovery endpoint ${apiPath} returned HTTP 403 (Splunk account lacks config read permission).`,
          ],
          checkedAt,
          adapter: adapterId,
        });
      }

      if (res.status === 404 || res.status === 405) {
        return buildCapabilityResult({
          capability: 'review_statuses_read',
          status: 'unsupported',
          evidence: [
            `Review status discovery endpoint ${apiPath} returned HTTP ${res.status} (unavailable on target).`,
          ],
          checkedAt,
          adapter: adapterId,
        });
      }

      return buildCapabilityResult({
        capability: 'review_statuses_read',
        status: 'unknown',
        evidence: [
          `Review status discovery probe returned HTTP ${res.status}; availability cannot be confirmed.`,
        ],
        checkedAt,
        adapter: adapterId,
      });
    } catch {
      return buildCapabilityResult({
        capability: 'review_statuses_read',
        status: 'unknown',
        evidence: [
          'Read-only review status discovery probe failed due to transport or security policy error.',
        ],
        checkedAt,
        adapter: adapterId,
      });
    }
  }
}
