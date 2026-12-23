import { scrubSplunkSecrets } from '../splunkSecurity.ts';
import { SplunkIntegrationError } from '../types.ts';
import type { SplunkEsRepository } from './splunkEsRepository.ts';
import type { SplunkEsRestClient } from './splunkEsRestClient.ts';
import {
  assertOperationalIntegrationPosture,
  buildOperationalReadMeta,
  throwOnNonOkRestResponse,
  validatePaginationParams,
} from './splunkEsReadHelpers.ts';
import { validateSplunkEsInvestigationId } from './splunkEsSecurity.ts';
import {
  SplunkEsError,
  type SplunkEsInvestigationNotesQuery,
  type SplunkEsInvestigationNotesResponse,
  type SplunkEsNormalizedInvestigationNote,
} from './types.ts';

const ES8_MC_INVESTIGATIONS_BASE_PATH =
  '/servicesNS/nobody/missioncontrol/public/v2/investigations';

/** Hard per-response safety ceiling for normalized notes items. */
export const SPLUNK_ES_MAX_NOTES_PER_RESPONSE = 200;
/** Hard character ceiling for a single note title. */
export const SPLUNK_ES_MAX_NOTE_TITLE_CHARS = 256;
/** Hard character ceiling for a single note body returned to callers. */
export const SPLUNK_ES_MAX_NOTE_CONTENT_CHARS = 8_192;
/** Bounded timeout (ms) enforced for read-only investigation notes retrieval. */
export const SPLUNK_ES_NOTES_TIMEOUT_MS = 10_000;
/** Bounded response size (bytes) enforced for read-only investigation notes retrieval. */
export const SPLUNK_ES_NOTES_MAX_RESPONSE_BYTES = 200_000;

export interface SplunkEsInvestigationNotesServiceOptions {
  readonly repository: SplunkEsRepository;
  readonly restClient: SplunkEsRestClient;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function stripControlChars(raw: string, allowNewlines: boolean): string {
  // Strip NUL bytes and disallowed ASCII control characters while preserving tabs/newlines in note bodies.
  return allowNewlines
    ? raw.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    : raw.replace(/[\x00-\x1F\x7F]/g, ' ').replace(/\s+/g, ' ').trim();
}

function normalizeNoteTimestamp(
  raw: unknown,
  fieldLabel: string
): string | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw < 0) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        `Splunk ES 8.x investigation notes response contained an invalid numeric timestamp in "${fieldLabel}".`,
        { category: 'response_invalid' }
      );
    }
    // Splunk ES 8.x OpenAPI returns Unix epoch seconds as float (e.g. 1761639950.3005178).
    // If value is already in epoch milliseconds (> 1e12), preserve milliseconds directly.
    const ms = raw > 1e12 ? raw : raw * 1000;
    const dt = new Date(ms);
    if (!Number.isFinite(dt.getTime())) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        `Splunk ES 8.x investigation notes response contained an out-of-range timestamp in "${fieldLabel}".`,
        { category: 'response_invalid' }
      );
    }
    return dt.toISOString();
  }
  if (typeof raw === 'string') {
    const clean = stripControlChars(raw, false);
    if (clean.length === 0) return null;
    if (clean.length > 64) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        `Splunk ES 8.x investigation notes response contained an oversized timestamp in "${fieldLabel}".`,
        { category: 'response_invalid' }
      );
    }
    return scrubSplunkSecrets(clean);
  }
  throw new SplunkEsError(
    'SPLUNK_ES_MALFORMED_RESPONSE',
    502,
    `Splunk ES 8.x investigation notes response contained an unexpected type in "${fieldLabel}".`,
    { category: 'response_invalid' }
  );
}

function normalizeNoteAuthor(rawAuthor: unknown, rawCreateUser: unknown): string | null {
  const candidate = rawAuthor !== undefined ? rawAuthor : rawCreateUser;
  if (candidate === undefined || candidate === null) {
    return null;
  }
  if (typeof candidate === 'string') {
    const clean = stripControlChars(candidate, false);
    return clean.length > 0 ? scrubSplunkSecrets(clean).slice(0, 128) : null;
  }
  if (isPlainRecord(candidate)) {
    const username = candidate.username ?? candidate.name ?? candidate.realname;
    if (username === undefined || username === null) {
      return null;
    }
    if (typeof username !== 'string') {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES 8.x investigation notes response contained a non-string author.username field.',
        { category: 'response_invalid' }
      );
    }
    const clean = stripControlChars(username, false);
    return clean.length > 0 ? scrubSplunkSecrets(clean).slice(0, 128) : null;
  }
  throw new SplunkEsError(
    'SPLUNK_ES_MALFORMED_RESPONSE',
    502,
    'Splunk ES 8.x investigation notes response contained an invalid author structure.',
    { category: 'response_invalid' }
  );
}

/**
 * Pure, fail-closed validator and normalizer for the documented Splunk ES 8.x
 * Mission Control `public_v2_get_notes_from_investigation` JSON response schema:
 *
 * Documented OpenAPI envelope:
 * ```json
 * {
 *   "items": [
 *     {
 *       "note_id": "uuid",
 *       "title": "Note title",
 *       "content": "Note body",
 *       "create_time": 1761639950.3005178,
 *       "update_time": 1761639950.3005178,
 *       "author": { "username": "analyst" },
 *       "ai_generated": false,
 *       "files": [],
 *       "source_type": "Incident"
 *     }
 *   ],
 *   "total": 1
 * }
 * ```
 *
 * Security & schema invariants:
 * - Strictly requires a top-level plain JSON object with an explicit `items` array;
 *   empty `{}` or unexpected non-collection payloads are REJECTED fail-closed.
 * - Rejects malformed note items (missing `note_id`/`id`, missing both `title` and `content`,
 *   non-string text fields, invalid timestamps/author/files/ai_generated types).
 * - Never exposes raw attachment URLs or binary blobs (exposes `attachmentCount` only).
 * - Redacts Splunk tokens/credentials via `scrubSplunkSecrets()` across all returned text fields.
 */
export function validateAndNormalizeInvestigationNotesPayload(rawJson: unknown): {
  readonly notes: readonly SplunkEsNormalizedInvestigationNote[];
  readonly total: number | null;
} {
  if (!isPlainRecord(rawJson)) {
    throw new SplunkEsError(
      'SPLUNK_ES_MALFORMED_RESPONSE',
      502,
      'Splunk ES 8.x Mission Control investigation notes endpoint returned a non-object or empty JSON payload.',
      { category: 'response_invalid' }
    );
  }

  if (!Array.isArray(rawJson.items)) {
    throw new SplunkEsError(
      'SPLUNK_ES_MALFORMED_RESPONSE',
      502,
      'Splunk ES 8.x Mission Control investigation notes response violated the documented schema (missing required "items" array).',
      { category: 'response_invalid' }
    );
  }

  if (rawJson.items.length > SPLUNK_ES_MAX_NOTES_PER_RESPONSE) {
    throw new SplunkEsError(
      'SPLUNK_ES_MALFORMED_RESPONSE',
      502,
      `Splunk ES 8.x Mission Control investigation notes response exceeded maximum safe item count (${SPLUNK_ES_MAX_NOTES_PER_RESPONSE}).`,
      { category: 'response_invalid' }
    );
  }

  let total: number | null = null;
  for (const totalKey of ['total', 'total_count', 'totalCount'] as const) {
    const rawTotal = rawJson[totalKey];
    if (rawTotal === undefined || rawTotal === null) continue;
    if (
      typeof rawTotal !== 'number' ||
      !Number.isInteger(rawTotal) ||
      rawTotal < 0
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        `Splunk ES 8.x investigation notes response contained an invalid "${totalKey}" value.`,
        { category: 'response_invalid' }
      );
    }
    total = rawTotal;
    break;
  }

  const normalized: SplunkEsNormalizedInvestigationNote[] = [];

  for (let i = 0; i < rawJson.items.length; i += 1) {
    const item = rawJson.items[i];
    if (!isPlainRecord(item)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        `Splunk ES 8.x investigation notes response contained a non-object note entry at index ${i}.`,
        { category: 'response_invalid' }
      );
    }

    const rawNoteId = item.note_id !== undefined ? item.note_id : item.id;
    if (typeof rawNoteId !== 'string') {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        `Splunk ES 8.x investigation notes response contained a note missing a string "note_id" at index ${i}.`,
        { category: 'response_invalid' }
      );
    }
    const cleanNoteId = stripControlChars(rawNoteId, false);
    if (cleanNoteId.length === 0 || cleanNoteId.length > 128) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        `Splunk ES 8.x investigation notes response contained an invalid "note_id" at index ${i}.`,
        { category: 'response_invalid' }
      );
    }

    let title: string | null = null;
    if (item.title !== undefined && item.title !== null) {
      if (typeof item.title !== 'string') {
        throw new SplunkEsError(
          'SPLUNK_ES_MALFORMED_RESPONSE',
          502,
          `Splunk ES 8.x investigation notes response contained a non-string "title" at index ${i}.`,
          { category: 'response_invalid' }
        );
      }
      const cleanTitle = stripControlChars(item.title, false);
      title =
        cleanTitle.length > 0
          ? scrubSplunkSecrets(cleanTitle).slice(0, SPLUNK_ES_MAX_NOTE_TITLE_CHARS)
          : null;
    }

    if (item.content !== undefined && item.content !== null && typeof item.content !== 'string') {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        `Splunk ES 8.x investigation notes response contained a non-string "content" at index ${i}.`,
        { category: 'response_invalid' }
      );
    }

    const rawContent = typeof item.content === 'string' ? item.content : '';
    const cleanedContent = scrubSplunkSecrets(stripControlChars(rawContent, true)).trim();

    // Fail closed if a note item carries neither a title nor content
    if (title === null && cleanedContent.length === 0) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        `Splunk ES 8.x investigation notes response contained an empty note entry lacking both "title" and "content" at index ${i}.`,
        { category: 'response_invalid' }
      );
    }

    const contentTruncated = cleanedContent.length > SPLUNK_ES_MAX_NOTE_CONTENT_CHARS;
    const boundedContent = contentTruncated
      ? cleanedContent.slice(0, SPLUNK_ES_MAX_NOTE_CONTENT_CHARS)
      : cleanedContent;

    const createdAt = normalizeNoteTimestamp(
      item.create_time !== undefined ? item.create_time : item.created_at,
      'create_time'
    );
    const updatedAt = normalizeNoteTimestamp(
      item.update_time !== undefined ? item.update_time : item.updated_at,
      'update_time'
    );
    const author = normalizeNoteAuthor(item.author, item.create_user);

    let aiGenerated: boolean | null = null;
    if (item.ai_generated !== undefined && item.ai_generated !== null) {
      if (typeof item.ai_generated !== 'boolean') {
        throw new SplunkEsError(
          'SPLUNK_ES_MALFORMED_RESPONSE',
          502,
          `Splunk ES 8.x investigation notes response contained a non-boolean "ai_generated" field at index ${i}.`,
          { category: 'response_invalid' }
        );
      }
      aiGenerated = item.ai_generated;
    }

    let attachmentCount = 0;
    if (item.files !== undefined && item.files !== null) {
      if (!Array.isArray(item.files)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MALFORMED_RESPONSE',
          502,
          `Splunk ES 8.x investigation notes response contained a non-array "files" field at index ${i}.`,
          { category: 'response_invalid' }
        );
      }
      attachmentCount = item.files.length;
    }

    let sourceType: string | null = null;
    if (item.source_type !== undefined && item.source_type !== null) {
      if (typeof item.source_type !== 'string') {
        throw new SplunkEsError(
          'SPLUNK_ES_MALFORMED_RESPONSE',
          502,
          `Splunk ES 8.x investigation notes response contained a non-string "source_type" field at index ${i}.`,
          { category: 'response_invalid' }
        );
      }
      const cleanSourceType = stripControlChars(item.source_type, false);
      sourceType =
        cleanSourceType.length > 0
          ? scrubSplunkSecrets(cleanSourceType).slice(0, 64)
          : null;
    }

    normalized.push(
      Object.freeze({
        noteId: scrubSplunkSecrets(cleanNoteId),
        title,
        content: boundedContent,
        contentTruncated,
        author,
        createdAt,
        updatedAt,
        aiGenerated,
        sourceType,
        attachmentCount,
      })
    );
  }

  return {
    notes: Object.freeze(normalized),
    total,
  };
}

/**
 * Stage E3-D5B Dedicated Read-Only Splunk ES 8.x Mission Control Investigation Notes Service.
 *
 * Security & operational invariants:
 * - Strictly HTTP GET only (`es_mc_investigation_notes_list`).
 * - Strictly requires a verified ES 8.x integration (`es8_adapter` or `es8_cloud_restricted`);
 *   ES 7.x and discovery-only integrations fail closed.
 * - Strictly validates `investigationId` before constructing the API path.
 * - Preserves all Stage 7C & E3-B transport controls: strict TLS, server-managed CA bundle,
 *   redirects disabled, DNS pinning, bounded timeout, and bounded response size.
 * - Strictly validates the documented ES 8.x OpenAPI response schema (`items[]`), rejecting
 *   empty bodies, empty `{}` objects, and malformed note structures fail-closed.
 * - Never persists note content to SQLite, never logs raw note bodies, and never enables
 *   any note creation, editing, deletion, or attachment download operations.
 */
export class SplunkEsInvestigationNotesService {
  private readonly repository: SplunkEsRepository;
  private readonly restClient: SplunkEsRestClient;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;

  constructor(options: SplunkEsInvestigationNotesServiceOptions) {
    this.repository = options.repository;
    this.restClient = options.restClient;
    this.timeoutMs = options.timeoutMs ?? SPLUNK_ES_NOTES_TIMEOUT_MS;
    this.maxResponseBytes =
      options.maxResponseBytes ?? SPLUNK_ES_NOTES_MAX_RESPONSE_BYTES;
  }

  async listInvestigationNotes(
    integrationId: string,
    rawInvestigationId: string,
    query: SplunkEsInvestigationNotesQuery = {},
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsInvestigationNotesResponse> {
    const startedAtMs = Date.now();
    const record = this.repository.getById(integrationId);

    // Fail closed if integration is missing, disabled, unverified, ES 7.x, or lacks investigation/notes capability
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
      'mission_control_investigation_notes_read'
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

    const { count, offset } = validatePaginationParams(query.count, query.offset);

    const res = await this.restClient.executeOperationalReadRequest({
      integrationId: posture.record.id,
      operationId: 'es_mc_investigation_notes_list',
      apiPath: `${ES8_MC_INVESTIGATIONS_BASE_PATH}/${investigationId}/notes`,
      method: 'GET',
      queryParams: {
        count,
        offset,
      },
      timeoutMs: this.timeoutMs,
      maxResponseBytes: this.maxResponseBytes,
      signal: options.signal,
    });

    throwOnNonOkRestResponse(
      res,
      'ES 8.x Mission Control investigation notes retrieval'
    );

    if (res.jsonParseError || res.json === null || res.json === undefined) {
      throw new SplunkEsError(
        'SPLUNK_ES_MALFORMED_RESPONSE',
        502,
        'Splunk ES 8.x Mission Control investigation notes endpoint returned empty or malformed JSON.',
        { category: 'response_invalid' }
      );
    }

    const { notes, total } = validateAndNormalizeInvestigationNotesPayload(res.json);

    const hasMore =
      total !== null
        ? offset + notes.length < total
        : notes.length === count;

    return {
      investigationId,
      notes,
      pagination: {
        count,
        offset,
        returned: notes.length,
        total,
        hasMore,
      },
      meta: buildOperationalReadMeta({
        posture,
        startedAtMs,
        limitations: [
          'Read-only Stage E3-D5B retrieval validated against documented Splunk ES 8.x OpenAPI schema (public_v2_get_notes_from_investigation); live tenant validation against your exact ES 8.x minor release is still required.',
          'Note attachments are never downloaded; only attachmentCount is reported. Note creation, editing, and deletion remain disabled.',
        ],
      }),
    };
  }
}
