import { buildCapabilityResult } from '../splunkEsCapabilityRegistry.ts';
import type { SplunkEsCapabilityResult } from '../types.ts';
import {
  buildSharedFoundationCapabilities,
  type SplunkEsAdapter,
  type SplunkEsAdapterDiscoveryContext,
} from './types.ts';

/**
 * Restricted Discovery-Only Adapter used whenever Splunk ES version family is `unknown`
 * or unsupported.
 *
 * Security & fail-closed invariant:
 * - Never guesses ES 7.x or ES 8.x behavior.
 * - Never activates operational ES capabilities; keeps all ES-specific capabilities
 *   strictly `unknown` or `not_tested`.
 */
export class SplunkEsDiscoveryOnlyAdapter implements SplunkEsAdapter {
  readonly baseAdapterFamily = 'discovery_only' as const;

  async discoverCapabilities(
    ctx: SplunkEsAdapterDiscoveryContext
  ): Promise<readonly SplunkEsCapabilityResult[]> {
    const { adapterId, checkedAt, versionDetection } = ctx;
    const reason = versionDetection.unsupportedVersion
      ? `Detected Splunk ES version (${versionDetection.detectedEsVersion ?? 'unknown'}) is outside supported 7.x/8.x families; restricted discovery-only mode active.`
      : 'Splunk ES version family could not be reliably verified; restricted discovery-only mode active (unknown is never treated as supported).';

    const results: SplunkEsCapabilityResult[] = [
      ...buildSharedFoundationCapabilities(ctx),
      buildCapabilityResult({
        capability: 'notable_read',
        status: 'unknown',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'notable_details_read',
        status: 'unknown',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'review_statuses_read',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'incident_review_read',
        status: 'unknown',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'legacy_notable_update',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'notable_update',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'mission_control_findings_read',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'mission_control_finding_details_read',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'mission_control_finding_update',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigations_read',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigation_details_read',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigation_notes_read',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'mission_control_investigation_update',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'correlation_search_read',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'correlation_search_deploy',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
      buildCapabilityResult({
        capability: 'rba_support',
        status: 'not_tested',
        evidence: [reason],
        checkedAt,
        adapter: adapterId,
      }),
    ];

    return results;
  }
}
