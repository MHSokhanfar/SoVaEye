import { SplunkIntegrationError } from '../types.ts';
import { hasValidMissionControlCollectionPayload } from './adapters/types.ts';
import type { SplunkEsRepository } from './splunkEsRepository.ts';
import type { SplunkEsRestClient } from './splunkEsRestClient.ts';
import {
  assertOperationalIntegrationPosture,
  buildOperationalReadMeta,
  extractBoundedPrimitiveAttributes,
  pickSafeString,
  pickSafeStringArray,
  throwOnNonOkRestResponse,
  validateAndBoundTimeRange,
  validateOptionalFilterToken,
  validateOptionalIdList,
  validateOptionalUrgencyFilter,
  validatePaginationParams,
  validateSortDirection,
} from './splunkEsReadHelpers.ts';
import { validateSplunkEsInvestigationId } from './splunkEsSecurity.ts';
import {
  SplunkEsError,
  type SplunkEsInvestigationDetailResponse,
  type SplunkEsInvestigationListQuery,
  type SplunkEsInvestigationListResponse,
  type SplunkEsNormalizedInvestigation,
} from './types.ts';

const ES8_MC_INVESTIGATIONS_BASE_PATH =
  '/servicesNS/nobody/missioncontrol/public/v2/investigations';

const INVESTIGATION_KNOWN_KEYS = new Set([
  'id',
  'investigation_id',
  'name',
  'title',
  'description',
  'status',
  'status_label',
  'urgency',
  'sensitivity',
  'owner',
  'assignee',
  'disposition',
  'disposition_label',
  'created_at',
  'create_time',
  'updated_at',
  'update_time',
  'finding_count',
  'findings_count',
  'finding_ids',
  'findings',
]);

export interface SplunkEsInvestigationServiceOptions {
  readonly repository: SplunkEsRepository;
  readonly restClient: SplunkEsRestClient;
}

function unwrapRawObject(raw: unknown): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  if (
    obj.content &&
    typeof obj.content === 'object' &&
    !Array.isArray(obj.content)
  ) {
    return {
      ...(typeof obj.name === 'string' ? { id: obj.name } : {}),
      ...(obj.content as Record<string, unknown>),
    };
  }
  return obj;
}

function extractCollectionArray(
  json: Record<string, unknown>
): { readonly items: unknown[]; readonly total: number | null } {
  let items: unknown[] = [];
  if (Array.isArray(json.items)) {
    items = json.items;
  } else if (Array.isArray(json.investigations)) {
    items = json.investigations;
  } else if (Array.isArray(json.entry)) {
    items = json.entry;
  }

  let total: number | null = null;
  for (const key of ['total', 'total_count', 'totalCount']) {
    const candidate = json[key];
    if (typeof candidate === 'number' && Number.isFinite(candidate) && candidate >= 0) {
      total = Math.floor(candidate);
      break;
    }
  }
  if (
    total === null &&
    json.paging &&
    typeof json.paging === 'object' &&
    !Array.isArray(json.paging)
  ) {
    const pagingTotal = (json.paging as Record<string, unknown>).total;
    if (typeof pagingTotal === 'number' && Number.isFinite(pagingTotal) && pagingTotal >= 0) {
      total = Math.floor(pagingTotal);
    }
  }

  return { items, total };
}

function normalizeInvestigationObject(
  raw: unknown
): SplunkEsNormalizedInvestigation | null {
  const obj = unwrapRawObject(raw);
  if (!obj) return null;

  const investigationId = pickSafeString(obj, ['id', 'investigation_id'], 128);
  if (!investigationId) return null;

  const findingIds = pickSafeStringArray(obj, ['finding_ids'], 50, 160);
  let findingCount: number | null = null;
  for (const key of ['finding_count', 'findings_count']) {
    const val = obj[key];
    if (typeof val === 'number' && Number.isFinite(val) && val >= 0) {
      findingCount = Math.floor(val);
      break;
    }
  }
  if (findingCount === null && findingIds.length > 0) {
    findingCount = findingIds.length;
  }

  return {
    investigationId,
    name: pickSafeString(obj, ['name', 'title'], 256),
    description: pickSafeString(obj, ['description'], 512),
    status: pickSafeString(obj, ['status_label', 'status'], 64),
    urgency: pickSafeString(obj, ['urgency'], 32),
    sensitivity: pickSafeString(obj, ['sensitivity'], 64),
    owner: pickSafeString(obj, ['owner', 'assignee'], 128),
    disposition: pickSafeString(obj, ['disposition_label', 'disposition'], 128),
    createdAt: pickSafeString(obj, ['created_at', 'create_time'], 64),
    updatedAt: pickSafeString(obj, ['updated_at', 'update_time'], 64),
    findingCount,
    findingIds,
    additionalAttributes: extractBoundedPrimitiveAttributes(
      obj,
      INVESTIGATION_KNOWN_KEYS,
      25
    ),
  };
}

function extractSingleInvestigationPayload(
  json: Record<string, unknown> | null
): Record<string, unknown> | null {
  if (!json || typeof json !== 'object' || Array.isArray(json)) {
    return null;
  }
  if (
    json.investigation &&
    typeof json.investigation === 'object' &&
    !Array.isArray(json.investigation)
  ) {
    return json.investigation as Record<string, unknown>;
  }
  if (
    json.data &&
    typeof json.data === 'object' &&
    !Array.isArray(json.data)
  ) {
    return json.data as Record<string, unknown>;
  }
  if (
    json.item &&
    typeof json.item === 'object' &&
    !Array.isArray(json.item)
  ) {
    return json.item as Record<string, unknown>;
  }
  if (Array.isArray(json.entry) && json.entry.length === 1) {
    return unwrapRawObject(json.entry[0]);
  }
  return json;
}

/**
 * Stage E3-D2 Read-Only Splunk ES 8.x Mission Control Investigations Service.
 *
 * Security & compatibility invariants:
 * - Strictly requires verified ES 8.x integration (`es8_adapter` or `es8_cloud_restricted`).
 * - Blocks ES 7.x and discovery-only integrations fail-closed.
 * - Strictly validates Mission Control v2 JSON collection and single-object schemas;
 *   never treats empty `{}` or unexpected JSON as valid investigation data.
 * - Never enables investigation mutation or note creation/deletion endpoints.
 */
export class SplunkEsInvestigationService {
  private readonly repository: SplunkEsRepository;
  private readonly restClient: SplunkEsRestClient;

  constructor(options: SplunkEsInvestigationServiceOptions) {
    this.repository = options.repository;
    this.restClient = options.restClient;
  }

  async listInvestigations(
    integrationId: string,
    query: SplunkEsInvestigationListQuery = {},
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsInvestigationListResponse> {
    const startedAtMs = Date.now();
    const record = this.repository.getById(integrationId);
    const posture = assertOperationalIntegrationPosture(
      record,
      integrationId,
      'es_8x',
      'mission_control_investigations_read'
    );

    const { earliest, latest } = validateAndBoundTimeRange(
      query.earliest,
      query.latest
    );
    const { count, offset } = validatePaginationParams(
      query.count,
      query.offset
    );
    const status = validateOptionalFilterToken(query.status, 'status');
    const urgency = validateOptionalUrgencyFilter(query.urgency);
    const owner = validateOptionalFilterToken(query.owner, 'owner');
    const sortDir = validateSortDirection(query.sortDir);
    const ids = validateOptionalIdList(query.ids, 'investigation');

    const queryParams: Record<string, string | number | undefined> = {
      count,
      offset,
      earliest,
      latest,
      sort_dir: sortDir,
      ...(status ? { status } : {}),
      ...(urgency ? { urgency } : {}),
      ...(owner ? { owner } : {}),
      ...(ids ? { ids } : {}),
    };

    const res = await this.restClient.executeOperationalReadRequest({
      integrationId: posture.record.id,
      operationId: 'es_mc_investigations_list',
      apiPath: ES8_MC_INVESTIGATIONS_BASE_PATH,
      method: 'GET',
      queryParams,
      signal: options.signal,
    });

    throwOnNonOkRestResponse(
      res,
      'ES 8.x Mission Control investigations list retrieval'
    );

    if (
      res.jsonParseError ||
      !hasValidMissionControlCollectionPayload(res.json, 'investigations')
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES 8.x Mission Control investigations endpoint returned a malformed or unrecognized JSON collection payload.',
        { category: 'response_invalid' }
      );
    }

    const { items, total } = extractCollectionArray(
      res.json as Record<string, unknown>
    );
    const investigations: SplunkEsNormalizedInvestigation[] = [];
    for (const rawItem of items) {
      const normalized = normalizeInvestigationObject(rawItem);
      if (!normalized) {
        throw new SplunkEsError(
          'SPLUNK_ES_MALFORMED_RESPONSE',
          502,
          'Splunk ES 8.x Mission Control investigations response contained an item missing a valid investigation identifier.',
          { category: 'response_invalid' }
        );
      }
      investigations.push(normalized);
    }

    const hasMore =
      total !== null
        ? offset + investigations.length < total
        : investigations.length === count;

    const appliedFilters: Record<string, string | number> = {
      earliest,
      latest,
      count,
      offset,
      sortDir,
      ...(status ? { status } : {}),
      ...(urgency ? { urgency } : {}),
      ...(owner ? { owner } : {}),
      ...(ids ? { ids } : {}),
    };

    return {
      investigations: Object.freeze(investigations),
      pagination: {
        count,
        offset,
        returned: investigations.length,
        total,
        hasMore,
      },
      appliedFilters: Object.freeze(appliedFilters),
      meta: buildOperationalReadMeta({
        posture,
        startedAtMs,
        limitations: [
          'Mission Control v2 investigations retrieval is strictly read-only; field-level extensions should be verified against your target ES 8.x minor build.',
        ],
      }),
    };
  }

  async getInvestigationDetail(
    integrationId: string,
    rawInvestigationId: string,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsInvestigationDetailResponse> {
    const startedAtMs = Date.now();
    const record = this.repository.getById(integrationId);
    assertOperationalIntegrationPosture(
      record,
      integrationId,
      'es_8x',
      'mission_control_investigations_read'
    );
    const posture = assertOperationalIntegrationPosture(
      record,
      integrationId,
      'es_8x',
      'mission_control_investigation_details_read'
    );

    let investigationId: string;
    try {
      investigationId = validateSplunkEsInvestigationId(rawInvestigationId);
    } catch (err) {
      if (err instanceof SplunkIntegrationError) {
        throw new SplunkEsError(err.code, 400, err.message, {
          category: 'invalid_request',
        });
      }
      throw err;
    }

    const res = await this.restClient.executeOperationalReadRequest({
      integrationId: posture.record.id,
      operationId: 'es_mc_investigation_get',
      apiPath: `${ES8_MC_INVESTIGATIONS_BASE_PATH}/${investigationId}`,
      method: 'GET',
      signal: options.signal,
    });

    throwOnNonOkRestResponse(
      res,
      'ES 8.x Mission Control investigation detail retrieval'
    );

    if (res.jsonParseError || !res.json || typeof res.json !== 'object') {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES 8.x Mission Control investigation detail endpoint returned malformed JSON.',
        { category: 'response_invalid' }
      );
    }

    const unwrapped = extractSingleInvestigationPayload(res.json);
    const normalized = normalizeInvestigationObject(unwrapped);
    if (!normalized) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES 8.x Mission Control investigation detail response lacked a recognizable investigation object schema.',
        { category: 'response_invalid' }
      );
    }

    return {
      investigation: normalized,
      meta: buildOperationalReadMeta({
        posture,
        startedAtMs,
        limitations: [
          'Mission Control v2 GET /investigations/{id} single-object field shapes vary across ES 8.x minor releases and require live environment validation before expanding field mappings.',
        ],
      }),
    };
  }
}
