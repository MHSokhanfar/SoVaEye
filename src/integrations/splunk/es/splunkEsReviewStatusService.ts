import { hasValidSplunkEntryArray } from './adapters/types.ts';
import type { SplunkEsRepository } from './splunkEsRepository.ts';
import type { SplunkEsRestClient } from './splunkEsRestClient.ts';
import {
  assertOperationalIntegrationPosture,
  buildOperationalReadMeta,
  pickSafeBoolean,
  pickSafeString,
  pickSafeStringArray,
  throwOnNonOkRestResponse,
} from './splunkEsReadHelpers.ts';
import {
  SplunkEsError,
  type SplunkEsReviewStatusListResponse,
  type SplunkEsReviewStatusRecord,
} from './types.ts';

const ES7_REVIEW_STATUSES_PATH =
  '/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses';

export interface SplunkEsReviewStatusServiceOptions {
  readonly repository: SplunkEsRepository;
  readonly restClient: SplunkEsRestClient;
}

function normalizeReviewStatusEntry(
  rawEntry: unknown
): SplunkEsReviewStatusRecord | null {
  if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
    return null;
  }
  const entry = rawEntry as Record<string, unknown>;
  const stanzaName = pickSafeString(entry, ['name'], 128);
  if (!stanzaName) return null;

  // Skip Splunk's internal "default" meta-stanza if it has no label/status definition
  const rawContent = entry.content;
  if (!rawContent || typeof rawContent !== 'object' || Array.isArray(rawContent)) {
    return null;
  }
  const content = rawContent as Record<string, unknown>;

  const statusId =
    pickSafeString(content, ['status', 'id'], 64) ?? stanzaName;
  const label =
    pickSafeString(content, ['label', 'title'], 128) ?? stanzaName;

  return {
    statusId,
    stanzaName,
    label,
    description: pickSafeString(content, ['description'], 512),
    statusType: pickSafeString(content, ['status_type', 'type'], 64),
    disabled: pickSafeBoolean(content, 'disabled', false),
    isDefault: pickSafeBoolean(content, 'default', false),
    isEnd: pickSafeBoolean(content, 'end', false),
    hidden: pickSafeBoolean(content, 'hidden', false),
    selected: pickSafeBoolean(content, 'selected', false),
    allowedTransitions: pickSafeStringArray(
      content,
      ['transitions', 'allowed_transitions'],
      50,
      64
    ),
  };
}

/**
 * Stage E3-D2 Read-Only Splunk ES 7.x Incident Review Status Discovery Service.
 *
 * Security & correctness invariants:
 * - Never hardcodes numeric status IDs; preserves remote Splunk stanza/status IDs and display labels.
 * - Strictly validates Splunk `entry[]` JSON payload structure (fails closed on empty `{}` or invalid payloads).
 * - Enforces integration enabled state, verified ES 7.x adapter posture, and Cloud restrictions.
 */
export class SplunkEsReviewStatusService {
  private readonly repository: SplunkEsRepository;
  private readonly restClient: SplunkEsRestClient;

  constructor(options: SplunkEsReviewStatusServiceOptions) {
    this.repository = options.repository;
    this.restClient = options.restClient;
  }

  async listReviewStatuses(
    integrationId: string,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsReviewStatusListResponse> {
    const startedAtMs = Date.now();
    const record = this.repository.getById(integrationId);
    const posture = assertOperationalIntegrationPosture(
      record,
      integrationId,
      'es_7x',
      'review_statuses_read'
    );

    const res = await this.restClient.executeOperationalReadRequest({
      integrationId: posture.record.id,
      operationId: 'es_review_statuses_read',
      apiPath: ES7_REVIEW_STATUSES_PATH,
      method: 'GET',
      queryParams: {
        output_mode: 'json',
        count: 200,
        offset: 0,
      },
      signal: options.signal,
    });

    throwOnNonOkRestResponse(res, 'ES 7.x review status discovery');

    if (res.jsonParseError || !hasValidSplunkEntryArray(res.json)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES returned a malformed conf-reviewstatuses payload (missing valid entry[] schema).',
        { category: 'response_invalid' }
      );
    }

    const entries = (res.json as { entry: unknown[] }).entry;
    const reviewStatuses: SplunkEsReviewStatusRecord[] = [];
    for (const item of entries) {
      const normalized = normalizeReviewStatusEntry(item);
      if (!normalized) {
        throw new SplunkEsError(
          'SPLUNK_ES_MALFORMED_RESPONSE',
          502,
          'Splunk ES conf-reviewstatuses response contained an invalid stanza entry.',
          { category: 'response_invalid' }
        );
      }
      // Exclude Splunk's internal "default" template stanza when it carries no label/status metadata
      if (
        normalized.stanzaName.toLowerCase() === 'default' &&
        normalized.label.toLowerCase() === 'default' &&
        !normalized.description &&
        !normalized.statusType
      ) {
        continue;
      }
      reviewStatuses.push(normalized);
    }

    return {
      reviewStatuses: Object.freeze(reviewStatuses),
      total: reviewStatuses.length,
      meta: buildOperationalReadMeta({
        posture,
        startedAtMs,
        limitations: [
          'Review status definitions reflect live remote conf-reviewstatuses stanzas without hardcoding numeric status IDs.',
        ],
      }),
    };
  }
}
