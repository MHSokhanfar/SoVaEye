import { SplunkIntegrationError } from '../types.ts';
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
  validateOptionalUrgencyFilter,
  validatePaginationParams,
  validateSortDirection,
} from './splunkEsReadHelpers.ts';
import {
  validateSplunkEsNotableId,
  validateSplunkEsSearchSid,
} from './splunkEsSecurity.ts';
import {
  SplunkEsError,
  type SplunkEsNormalizedNotable,
  type SplunkEsNotableDetail,
  type SplunkEsNotableDetailResponse,
  type SplunkEsNotableListQuery,
  type SplunkEsNotableListResponse,
} from './types.ts';

const ES7_SEARCH_JOBS_PATH =
  '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs';

const DEFAULT_POLL_INTERVAL_MS = 250;
const DEFAULT_MAX_POLL_ATTEMPTS = 20;
const DEFAULT_TOTAL_JOB_TIMEOUT_MS = 12_000;
const DEFAULT_SEARCH_MAX_TIME_SECONDS = 20;
const DEFAULT_SEARCH_AUTO_CANCEL_SECONDS = 30;
const MAX_SEARCH_HEAD_CAP = 500;

const NOTABLE_KNOWN_KEYS = new Set([
  'event_id',
  'notable_id',
  'rule_id',
  'rule_name',
  'search_name',
  'rule_title',
  'rule_description',
  'status',
  'status_label',
  'status_group',
  'urgency',
  'severity',
  'owner',
  'disposition',
  'disposition_label',
  'security_domain',
  'source',
  'sourcetype',
  'host',
  'index',
  '_time',
  'time',
  'src',
  'dest',
  'user',
  'comment',
  'tag',
  'tags',
]);

export interface SplunkEsNotableServiceOptions {
  readonly repository: SplunkEsRepository;
  readonly restClient: SplunkEsRestClient;
  readonly pollIntervalMs?: number;
  readonly maxPollAttempts?: number;
  readonly totalJobTimeoutMs?: number;
  readonly sleepFn?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('ABORTED'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error('ABORTED'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function normalizeNotableRow(
  row: Record<string, unknown>
): SplunkEsNormalizedNotable | null {
  const eventId = pickSafeString(row, ['event_id', 'notable_id'], 180);
  if (!eventId) return null;

  return {
    notableId: eventId,
    eventId,
    ruleName: pickSafeString(row, ['rule_name', 'search_name'], 256),
    ruleTitle: pickSafeString(row, ['rule_title', 'rule_name'], 256),
    ruleDescription: pickSafeString(row, ['rule_description'], 512),
    statusId: pickSafeString(row, ['status'], 64),
    statusLabel: pickSafeString(row, ['status_label'], 128),
    statusGroup: pickSafeString(row, ['status_group'], 64),
    urgency: pickSafeString(row, ['urgency'], 32),
    severity: pickSafeString(row, ['severity'], 32),
    owner: pickSafeString(row, ['owner'], 128),
    disposition: pickSafeString(row, ['disposition_label', 'disposition'], 128),
    securityDomain: pickSafeString(row, ['security_domain'], 64),
    source: pickSafeString(row, ['source'], 256),
    sourcetype: pickSafeString(row, ['sourcetype'], 128),
    host: pickSafeString(row, ['host'], 128),
    time: pickSafeString(row, ['_time', 'time'], 64),
    src: pickSafeString(row, ['src'], 128),
    dest: pickSafeString(row, ['dest'], 128),
    user: pickSafeString(row, ['user'], 128),
    rawFieldCount: Object.keys(row).length,
  };
}

function normalizeNotableDetailRow(
  row: Record<string, unknown>
): SplunkEsNotableDetail | null {
  const base = normalizeNotableRow(row);
  if (!base) return null;

  return {
    ...base,
    index: pickSafeString(row, ['index'], 128),
    comment: pickSafeString(row, ['comment'], 512),
    tags: pickSafeStringArray(row, ['tag', 'tags'], 30, 64),
    additionalAttributes: extractBoundedPrimitiveAttributes(
      row,
      NOTABLE_KNOWN_KEYS,
      25
    ),
  };
}

/**
 * Stage E3-D2 Read-Only Splunk ES 7.x Notable Retrieval Service.
 *
 * Security invariants:
 * - Strictly server-authored static SPL templates ONLY; never accepts client SPL or client SIDs.
 * - Bounded time window (default -24h..now, max 30 days) and bounded pagination (max 100 per page).
 * - Bounded asynchronous search job lifecycle: dispatch -> bounded poll -> bounded results fetch.
 * - Cancels/cleans up temporary search jobs via DELETE `/search/jobs/{sid}` on timeout, failure, or abort.
 * - Fails closed on disabled integrations, ES 8.x/discovery-only integrations, or malformed JSON responses.
 */
export class SplunkEsNotableService {
  private readonly repository: SplunkEsRepository;
  private readonly restClient: SplunkEsRestClient;
  private readonly pollIntervalMs: number;
  private readonly maxPollAttempts: number;
  private readonly totalJobTimeoutMs: number;
  private readonly sleepFn: (ms: number, signal?: AbortSignal) => Promise<void>;

  constructor(options: SplunkEsNotableServiceOptions) {
    this.repository = options.repository;
    this.restClient = options.restClient;
    this.pollIntervalMs = Math.max(
      0,
      Math.min(2_000, options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS)
    );
    this.maxPollAttempts = Math.max(
      1,
      Math.min(40, options.maxPollAttempts ?? DEFAULT_MAX_POLL_ATTEMPTS)
    );
    this.totalJobTimeoutMs = Math.max(
      200,
      Math.min(30_000, options.totalJobTimeoutMs ?? DEFAULT_TOTAL_JOB_TIMEOUT_MS)
    );
    this.sleepFn = options.sleepFn ?? defaultSleep;
  }

  async listNotables(
    integrationId: string,
    query: SplunkEsNotableListQuery = {},
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsNotableListResponse> {
    const startedAtMs = Date.now();
    const record = this.repository.getById(integrationId);
    const posture = assertOperationalIntegrationPosture(
      record,
      integrationId,
      'es_7x',
      'notable_read'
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

    // Build strictly server-authored static SPL template with validated allowlisted filters
    const filterClauses: string[] = [];
    if (status) {
      filterClauses.push(`status="${status}"`);
    }
    if (urgency) {
      filterClauses.push(`urgency="${urgency}"`);
    }
    if (owner) {
      filterClauses.push(`owner="${owner}"`);
    }
    const filterSegment =
      filterClauses.length > 0 ? ` ${filterClauses.join(' ')}` : '';
    const headCap = Math.min(MAX_SEARCH_HEAD_CAP, offset + count + 1);
    const sortPrefix = sortDir === 'asc' ? '+' : '-';

    const serverAuthoredSpl =
      `search \`notable\`${filterSegment}` +
      ` | sort 0 ${sortPrefix}_time` +
      ` | fields _time event_id rule_id rule_name rule_title rule_description status status_label status_group urgency severity owner disposition disposition_label security_domain source sourcetype host src dest user` +
      ` | head ${headCap}`;

    const jobResult = await this.executeBoundedSearchJob({
      integrationId: posture.record.id,
      serverAuthoredSpl,
      earliest,
      latest,
      maxCount: headCap,
      resultCount: count,
      resultOffset: offset,
      signal: options.signal,
      contextLabel: 'ES 7.x notable list retrieval',
    });

    const notables: SplunkEsNormalizedNotable[] = [];
    for (const rawRow of jobResult.rows) {
      const normalized = normalizeNotableRow(rawRow);
      if (!normalized) {
        throw new SplunkEsError(
          'SPLUNK_ES_MALFORMED_RESPONSE',
          502,
          'Splunk ES returned notable rows missing required event_id fields.',
          { category: 'response_invalid' }
        );
      }
      notables.push(normalized);
    }

    const total = jobResult.resultCount;
    const hasMore =
      total !== null ? offset + notables.length < total : notables.length === count;

    const appliedFilters: Record<string, string | number> = {
      earliest,
      latest,
      count,
      offset,
      sortDir,
      ...(status ? { status } : {}),
      ...(urgency ? { urgency } : {}),
      ...(owner ? { owner } : {}),
    };

    return {
      notables: Object.freeze(notables),
      pagination: {
        count,
        offset,
        returned: notables.length,
        total,
        hasMore,
      },
      appliedFilters: Object.freeze(appliedFilters),
      meta: buildOperationalReadMeta({
        posture,
        startedAtMs,
        limitations: [
          'ES 7.x notable retrieval uses bounded server-authored `notable` macro search jobs capped at 500 events and a 30-day window.',
        ],
      }),
    };
  }

  async getNotableDetail(
    integrationId: string,
    rawNotableId: string,
    query: { readonly earliest?: string; readonly latest?: string } = {},
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsNotableDetailResponse> {
    const startedAtMs = Date.now();
    const record = this.repository.getById(integrationId);
    const posture = assertOperationalIntegrationPosture(
      record,
      integrationId,
      'es_7x',
      'notable_details_read'
    );

    let notableId: string;
    try {
      notableId = validateSplunkEsNotableId(rawNotableId, 'notableId');
    } catch (err) {
      if (err instanceof SplunkIntegrationError) {
        throw new SplunkEsError(err.code, 400, err.message, {
          category: 'invalid_request',
        });
      }
      throw err;
    }

    const { earliest, latest } = validateAndBoundTimeRange(
      query.earliest ?? '-30d',
      query.latest ?? 'now'
    );

    const serverAuthoredSpl =
      `search \`notable\` event_id="${notableId}"` +
      ` | head 1` +
      ` | fields _time event_id rule_id rule_name rule_title rule_description status status_label status_group urgency severity owner disposition disposition_label security_domain source sourcetype host index src dest user comment tag`;

    const jobResult = await this.executeBoundedSearchJob({
      integrationId: posture.record.id,
      serverAuthoredSpl,
      earliest,
      latest,
      maxCount: 1,
      resultCount: 1,
      resultOffset: 0,
      signal: options.signal,
      contextLabel: 'ES 7.x notable detail retrieval',
    });

    if (jobResult.rows.length === 0) {
      throw new SplunkEsError(
        'SPLUNK_ES_NOTABLE_NOT_FOUND',
        404,
        `Notable "${notableId}" was not found within the bounded search window.`,
        { category: 'not_found' }
      );
    }

    const detail = normalizeNotableDetailRow(jobResult.rows[0]);
    if (!detail) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES returned a malformed notable detail row without event_id.',
        { category: 'response_invalid' }
      );
    }

    return {
      notable: detail,
      meta: buildOperationalReadMeta({
        posture,
        startedAtMs,
        limitations: [
          'ES 7.x notable detail retrieval queries the bounded server-authored `notable` macro template within a maximum 30-day window.',
        ],
      }),
    };
  }

  private async executeBoundedSearchJob(params: {
    readonly integrationId: string;
    readonly serverAuthoredSpl: string;
    readonly earliest: string;
    readonly latest: string;
    readonly maxCount: number;
    readonly resultCount: number;
    readonly resultOffset: number;
    readonly signal?: AbortSignal;
    readonly contextLabel: string;
  }): Promise<{
    readonly rows: readonly Record<string, unknown>[];
    readonly resultCount: number | null;
  }> {
    const deadlineMs = Date.now() + this.totalJobTimeoutMs;

    // 1. Dispatch bounded asynchronous search job (server-authored form body ONLY)
    const formParams = new URLSearchParams();
    formParams.set('search', params.serverAuthoredSpl);
    formParams.set('earliest_time', params.earliest);
    formParams.set('latest_time', params.latest);
    formParams.set('exec_mode', 'normal');
    formParams.set('max_time', String(DEFAULT_SEARCH_MAX_TIME_SECONDS));
    formParams.set('auto_cancel', String(DEFAULT_SEARCH_AUTO_CANCEL_SECONDS));
    formParams.set('max_count', String(Math.min(MAX_SEARCH_HEAD_CAP, params.maxCount)));
    formParams.set('status_buckets', '0');
    formParams.set('adhoc_search_level', 'fast');
    formParams.set('output_mode', 'json');

    const createRes = await this.restClient.executeOperationalReadRequest({
      integrationId: params.integrationId,
      operationId: 'es_search_job_create_readonly',
      apiPath: ES7_SEARCH_JOBS_PATH,
      method: 'POST',
      queryParams: { output_mode: 'json' },
      formBody: formParams.toString(),
      signal: params.signal,
    });

    throwOnNonOkRestResponse(createRes, `${params.contextLabel} (job dispatch)`);

    if (
      createRes.jsonParseError ||
      !createRes.json ||
      typeof createRes.json !== 'object'
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES returned malformed JSON when creating read-only search job.',
        { category: 'response_invalid' }
      );
    }

    let sid: string;
    try {
      sid = validateSplunkEsSearchSid(createRes.json.sid);
    } catch (err) {
      if (err instanceof SplunkIntegrationError) {
        throw new SplunkEsError(err.code, 502, err.message, {
          category: 'response_invalid',
        });
      }
      throw err;
    }

    let jobCompleted = false;
    let totalResultCount: number | null = null;

    try {
      // 2. Bounded polling loop until isDone=true
      const statusPath = `${ES7_SEARCH_JOBS_PATH}/${sid}`;
      for (let attempt = 1; attempt <= this.maxPollAttempts; attempt += 1) {
        if (params.signal?.aborted) {
          throw new SplunkEsError(
            'SPLUNK_ES_SEARCH_ABORTED',
            504,
            'Read-only Splunk ES search job was aborted before completion.',
            { category: 'timeout' }
          );
        }
        if (Date.now() > deadlineMs) {
          throw new SplunkEsError(
            'SPLUNK_ES_SEARCH_JOB_TIMEOUT',
            504,
            'Read-only Splunk ES search job exceeded total execution timeout.',
            { category: 'timeout' }
          );
        }

        const statusRes = await this.restClient.executeOperationalReadRequest({
          integrationId: params.integrationId,
          operationId: 'es_search_job_status',
          apiPath: statusPath,
          method: 'GET',
          queryParams: { output_mode: 'json' },
          signal: params.signal,
        });

        throwOnNonOkRestResponse(statusRes, `${params.contextLabel} (job status poll)`);

        const jobState = this.parseSearchJobStatus(statusRes.json, statusRes.jsonParseError);
        if (jobState.isFailed) {
          throw new SplunkEsError(
            'SPLUNK_ES_SEARCH_JOB_FAILED',
            502,
            'Read-only Splunk ES search job failed on the remote Splunk server.',
            { category: 'remote_unavailable' }
          );
        }

        if (jobState.isDone) {
          jobCompleted = true;
          totalResultCount = jobState.resultCount;
          break;
        }

        if (attempt === this.maxPollAttempts || Date.now() >= deadlineMs) {
          throw new SplunkEsError(
            'SPLUNK_ES_SEARCH_JOB_TIMEOUT',
            504,
            'Read-only Splunk ES search job did not complete within maximum poll attempts.',
            { category: 'timeout' }
          );
        }

        try {
          await this.sleepFn(this.pollIntervalMs, params.signal);
        } catch {
          throw new SplunkEsError(
            'SPLUNK_ES_SEARCH_ABORTED',
            504,
            'Read-only Splunk ES search job polling was aborted.',
            { category: 'timeout' }
          );
        }
      }

      // 3. Fetch paginated JSON results
      const resultsPath = `${ES7_SEARCH_JOBS_PATH}/${sid}/results`;
      const resultsRes = await this.restClient.executeOperationalReadRequest({
        integrationId: params.integrationId,
        operationId: 'es_search_job_results',
        apiPath: resultsPath,
        method: 'GET',
        queryParams: {
          output_mode: 'json',
          count: params.resultCount,
          offset: params.resultOffset,
        },
        signal: params.signal,
      });

      throwOnNonOkRestResponse(resultsRes, `${params.contextLabel} (results fetch)`);

      if (
        resultsRes.jsonParseError ||
        !resultsRes.json ||
        typeof resultsRes.json !== 'object' ||
        !Array.isArray(resultsRes.json.results)
      ) {
        throw new SplunkEsError(
          'SPLUNK_ES_MALFORMED_RESPONSE',
          502,
          'Splunk ES returned malformed search job results payload (missing results array).',
          { category: 'response_invalid' }
        );
      }

      const rawRows = resultsRes.json.results as unknown[];
      const validRows: Record<string, unknown>[] = [];
      for (const item of rawRows) {
        if (!item || typeof item !== 'object' || Array.isArray(item)) {
          throw new SplunkEsError(
            'SPLUNK_ES_MALFORMED_RESPONSE',
            502,
            'Splunk ES returned a non-object row in search job results.',
            { category: 'response_invalid' }
          );
        }
        validRows.push(item as Record<string, unknown>);
      }

      return {
        rows: validRows,
        resultCount: totalResultCount,
      };
    } finally {
      // Cancel/clean up any incomplete, timed-out, failed, or aborted temporary search job
      if (!jobCompleted) {
        await this.cancelTemporarySearchJobBestEffort(params.integrationId, sid);
      }
    }
  }

  private parseSearchJobStatus(
    json: Record<string, unknown> | null,
    jsonParseError: boolean
  ): {
    readonly isDone: boolean;
    readonly isFailed: boolean;
    readonly resultCount: number | null;
  } {
    if (jsonParseError || !json || typeof json !== 'object') {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES returned malformed JSON when polling search job status.',
        { category: 'response_invalid' }
      );
    }
    const entry = json.entry;
    if (!Array.isArray(entry) || entry.length === 0) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES search job status response lacked a valid entry array.',
        { category: 'response_invalid' }
      );
    }
    const first = entry[0];
    if (!first || typeof first !== 'object' || Array.isArray(first)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES search job status entry is malformed.',
        { category: 'response_invalid' }
      );
    }
    const content = (first as Record<string, unknown>).content;
    if (!content || typeof content !== 'object' || Array.isArray(content)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES search job status response lacked a valid content object.',
        { category: 'response_invalid' }
      );
    }

    const c = content as Record<string, unknown>;
    if (
      typeof c.isDone !== 'boolean' &&
      typeof c.dispatchState !== 'string'
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES search job status content lacked required isDone/dispatchState fields.',
        { category: 'response_invalid' }
      );
    }

    const dispatchState =
      typeof c.dispatchState === 'string' ? c.dispatchState.toUpperCase() : '';
    const isFailed = c.isFailed === true || dispatchState === 'FAILED';
    const isDone = c.isDone === true || dispatchState === 'DONE';
    const resultCount =
      typeof c.resultCount === 'number' && Number.isFinite(c.resultCount)
        ? Math.max(0, Math.floor(c.resultCount))
        : null;

    return { isDone, isFailed, resultCount };
  }

  private async cancelTemporarySearchJobBestEffort(
    integrationId: string,
    sid: string
  ): Promise<void> {
    try {
      await this.restClient.executeOperationalReadRequest({
        integrationId,
        operationId: 'es_search_job_cancel_readonly',
        apiPath: `${ES7_SEARCH_JOBS_PATH}/${sid}`,
        method: 'DELETE',
        queryParams: { output_mode: 'json' },
        timeoutMs: 3_000,
      });
    } catch {
      // Cleanup is best-effort; never mask the original operational timeout/error
    }
  }
}
