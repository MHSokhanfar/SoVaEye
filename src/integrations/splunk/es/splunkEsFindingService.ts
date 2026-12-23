import { SplunkIntegrationError } from '../types.ts';
import { hasValidMissionControlCollectionPayload } from './adapters/types.ts';
import type { SplunkEsRepository } from './splunkEsRepository.ts';
import type { SplunkEsRestClient } from './splunkEsRestClient.ts';
import {
  assertOperationalIntegrationPosture,
  buildOperationalReadMeta,
  extractBoundedPrimitiveAttributes,
  pickSafeString,
  throwOnNonOkRestResponse,
  validateAndBoundTimeRange,
  validateOptionalFilterToken,
  validateOptionalIdList,
  validateOptionalUrgencyFilter,
  validatePaginationParams,
  validateSortDirection,
} from './splunkEsReadHelpers.ts';
import { validateSplunkEsNotableId } from './splunkEsSecurity.ts';
import {
  SplunkEsError,
  type SplunkEsFindingDetailResponse,
  type SplunkEsFindingListQuery,
  type SplunkEsFindingListResponse,
  type SplunkEsNormalizedFinding,
} from './types.ts';

const ES8_MC_FINDINGS_BASE_PATH =
  '/servicesNS/nobody/missioncontrol/public/v2/findings';

const FINDING_KNOWN_KEYS = new Set([
  'id',
  'finding_id',
  'event_id',
  'rule_title',
  'title',
  'name',
  'description',
  'rule_description',
  'rule_name',
  'search_name',
  'status',
  'status_label',
  'status_id',
  'urgency',
  'severity',
  'owner',
  'assignee',
  'disposition',
  'disposition_label',
  'security_domain',
  'source',
  'created_at',
  'create_time',
  '_time',
  'updated_at',
  'update_time',
  'src',
  'dest',
  'user',
  'host',
]);

export interface SplunkEsFindingServiceOptions {
  readonly repository: SplunkEsRepository;
  readonly restClient: SplunkEsRestClient;
}

function unwrapRawObject(raw: unknown): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  // Handle Splunk REST entry envelope `{ name, content: { ... } }` if present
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
  } else if (Array.isArray(json.findings)) {
    items = json.findings;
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

function normalizeFindingObject(
  raw: unknown
): SplunkEsNormalizedFinding | null {
  const obj = unwrapRawObject(raw);
  if (!obj) return null;

  const findingId = pickSafeString(obj, ['id', 'finding_id', 'event_id'], 180);
  if (!findingId) return null;

  return {
    findingId,
    title: pickSafeString(obj, ['rule_title', 'title', 'name'], 256),
    description: pickSafeString(obj, ['description', 'rule_description'], 512),
    ruleName: pickSafeString(obj, ['rule_name', 'search_name'], 256),
    status: pickSafeString(obj, ['status_label', 'status'], 64),
    statusId: pickSafeString(obj, ['status_id', 'status'], 64),
    urgency: pickSafeString(obj, ['urgency'], 32),
    severity: pickSafeString(obj, ['severity'], 32),
    owner: pickSafeString(obj, ['owner', 'assignee'], 128),
    disposition: pickSafeString(obj, ['disposition_label', 'disposition'], 128),
    securityDomain: pickSafeString(obj, ['security_domain'], 64),
    source: pickSafeString(obj, ['source'], 256),
    createdAt: pickSafeString(obj, ['created_at', 'create_time', '_time'], 64),
    updatedAt: pickSafeString(obj, ['updated_at', 'update_time'], 64),
    entitySummary: Object.freeze({
      src: pickSafeString(obj, ['src'], 128),
      dest: pickSafeString(obj, ['dest'], 128),
      user: pickSafeString(obj, ['user'], 128),
      host: pickSafeString(obj, ['host'], 128),
    }),
    additionalAttributes: extractBoundedPrimitiveAttributes(
      obj,
      FINDING_KNOWN_KEYS,
      25
    ),
  };
}

function extractSingleFindingPayload(
  json: Record<string, unknown> | null
): Record<string, unknown> | null {
  if (!json || typeof json !== 'object' || Array.isArray(json)) {
    return null;
  }
  if (
    json.finding &&
    typeof json.finding === 'object' &&
    !Array.isArray(json.finding)
  ) {
    return json.finding as Record<string, unknown>;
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
 * Stage E3-D2 Read-Only Splunk ES 8.x Mission Control Findings Service.
 *
 * Security & compatibility invariants:
 * - Strictly requires verified ES 8.x integration (`es8_adapter` or `es8_cloud_restricted`).
 * - Blocks ES 7.x and discovery-only integrations fail-closed.
 * - Strictly validates Mission Control v2 JSON collection and single-object schemas;
 *   never treats empty `{}` or unexpected JSON as valid findings data.
 * - Never enables finding creation or PUT/PATCH mutation operations.
 */
export class SplunkEsFindingService {
  private readonly repository: SplunkEsRepository;
  private readonly restClient: SplunkEsRestClient;

  constructor(options: SplunkEsFindingServiceOptions) {
    this.repository = options.repository;
    this.restClient = options.restClient;
  }

  async listFindings(
    integrationId: string,
    query: SplunkEsFindingListQuery = {},
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsFindingListResponse> {
    const startedAtMs = Date.now();
    const record = this.repository.getById(integrationId);
    const posture = assertOperationalIntegrationPosture(
      record,
      integrationId,
      'es_8x',
      'mission_control_findings_read'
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
    const ids = validateOptionalIdList(query.ids, 'finding');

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
      operationId: 'es_mc_findings_list',
      apiPath: ES8_MC_FINDINGS_BASE_PATH,
      method: 'GET',
      queryParams,
      signal: options.signal,
    });

    throwOnNonOkRestResponse(res, 'ES 8.x Mission Control findings list retrieval');

    if (
      res.jsonParseError ||
      !hasValidMissionControlCollectionPayload(res.json, 'findings')
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES 8.x Mission Control findings endpoint returned a malformed or unrecognized JSON collection payload.',
        { category: 'response_invalid' }
      );
    }

    const { items, total } = extractCollectionArray(
      res.json as Record<string, unknown>
    );
    const findings: SplunkEsNormalizedFinding[] = [];
    for (const rawItem of items) {
      const normalized = normalizeFindingObject(rawItem);
      if (!normalized) {
        throw new SplunkEsError(
          'SPLUNK_ES_MALFORMED_RESPONSE',
          502,
          'Splunk ES 8.x Mission Control findings response contained an item missing a valid finding identifier.',
          { category: 'response_invalid' }
        );
      }
      findings.push(normalized);
    }

    const hasMore =
      total !== null ? offset + findings.length < total : findings.length === count;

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
      findings: Object.freeze(findings),
      pagination: {
        count,
        offset,
        returned: findings.length,
        total,
        hasMore,
      },
      appliedFilters: Object.freeze(appliedFilters),
      meta: buildOperationalReadMeta({
        posture,
        startedAtMs,
        limitations: [
          'Mission Control v2 findings retrieval is strictly read-only; field-level extensions should be verified against your target ES 8.x minor build.',
        ],
      }),
    };
  }

  async getFindingDetail(
    integrationId: string,
    rawFindingId: string,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsFindingDetailResponse> {
    const startedAtMs = Date.now();
    const record = this.repository.getById(integrationId);
    // Ensure both list-level and detail-level capabilities are not unsupported/denied
    assertOperationalIntegrationPosture(
      record,
      integrationId,
      'es_8x',
      'mission_control_findings_read'
    );
    const posture = assertOperationalIntegrationPosture(
      record,
      integrationId,
      'es_8x',
      'mission_control_finding_details_read'
    );

    let findingId: string;
    try {
      findingId = validateSplunkEsNotableId(rawFindingId, 'findingId');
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
      operationId: 'es_mc_finding_get',
      apiPath: `${ES8_MC_FINDINGS_BASE_PATH}/${findingId}`,
      method: 'GET',
      signal: options.signal,
    });

    throwOnNonOkRestResponse(res, 'ES 8.x Mission Control finding detail retrieval');

    if (res.jsonParseError || !res.json || typeof res.json !== 'object') {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES 8.x Mission Control finding detail endpoint returned malformed JSON.',
        { category: 'response_invalid' }
      );
    }

    const unwrapped = extractSingleFindingPayload(res.json);
    const normalized = normalizeFindingObject(unwrapped);
    if (!normalized) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES 8.x Mission Control finding detail response lacked a recognizable finding object schema.',
        { category: 'response_invalid' }
      );
    }

    return {
      finding: normalized,
      meta: buildOperationalReadMeta({
        posture,
        startedAtMs,
        limitations: [
          'Mission Control v2 GET /findings/{id} single-object field shapes vary across ES 8.x minor releases and require live environment validation before expanding field mappings.',
        ],
      }),
    };
  }
}
