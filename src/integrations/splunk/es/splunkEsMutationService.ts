import type { AuditLogService, AuditOutcome } from '../../../ops/auditLog.ts';
import {
  scrubSplunkSecrets,
  scrubSplunkSecretsInObject,
} from '../splunkSecurity.ts';
import { SplunkIntegrationError } from '../types.ts';
import type { SplunkEsFindingService } from './splunkEsFindingService.ts';
import {
  computeMutationRequestFingerprint,
  type SplunkEsMutationLedger,
} from './splunkEsMutationLedger.ts';
import type { SplunkEsNotableService } from './splunkEsNotableService.ts';
import {
  assertOperationalIntegrationPosture,
  pickSafeString,
  throwOnNonOkRestResponse,
  type VerifiedOperationalPosture,
} from './splunkEsReadHelpers.ts';
import type { SplunkEsRepository } from './splunkEsRepository.ts';
import type { SplunkEsRestClient } from './splunkEsRestClient.ts';
import type { SplunkEsReviewStatusService } from './splunkEsReviewStatusService.ts';
import { validateSplunkEsNotableId } from './splunkEsSecurity.ts';
import {
  SplunkEsError,
  type SplunkEs7NotableMutationChanges,
  type SplunkEs8FindingMutationChanges,
  type SplunkEsFindingMutationInput,
  type SplunkEsMutationExecutionResult,
  type SplunkEsMutationListQuery,
  type SplunkEsMutationListResponse,
  type SplunkEsMutationRecord,
  type SplunkEsMutationStateSnapshot,
  type SplunkEsNotableMutationInput,
  type SplunkEsReviewStatusRecord,
} from './types.ts';

const ES7_NOTABLE_UPDATE_PATH = '/services/notable_update';
const ES8_MC_FINDINGS_BASE_PATH =
  '/servicesNS/nobody/missioncontrol/public/v2/findings';

const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9._:-]{8,128}$/;
const ALLOWED_URGENCY_VALUES = new Set([
  'informational',
  'low',
  'medium',
  'high',
  'critical',
]);
const SAFE_STATUS_PATTERN = /^[A-Za-z0-9._: -]{1,64}$/;
const SAFE_OWNER_PATTERN = /^[A-Za-z0-9._@-]{1,64}$/;
const SAFE_DISPOSITION_PATTERN = /^[A-Za-z0-9._:@ -]{1,64}$/;
const ES8_VERSION_PATTERN = /^8\.\d+(?:\.\d+)?/;

const ALLOWED_EXPECTED_STATE_KEYS = new Set([
  'statusId',
  'status',
  'urgency',
  'owner',
  'disposition',
]);

const ALLOWED_ES7_CHANGE_KEYS = new Set([
  'statusId',
  'urgency',
  'owner',
  'disposition',
  'comment',
]);

const ALLOWED_ES8_CHANGE_KEYS = new Set([
  'status',
  'urgency',
  'owner',
  'disposition',
]);

const PROHIBITED_CLIENT_MUTATION_KEYS = new Set([
  'searchid',
  'search_id',
  'ruleuids',
  'rule_uids',
  'search',
  'spl',
  'q',
  'query',
  'eval',
  'command',
  'apipath',
  'api_path',
  'endpointurl',
  'endpoint_url',
  'investigationid',
  'investigation_id',
  'notes',
  '__proto__',
  'constructor',
  'prototype',
]);

export interface SplunkEsMutationServiceOptions {
  readonly repository: SplunkEsRepository;
  readonly restClient: SplunkEsRestClient;
  readonly ledger: SplunkEsMutationLedger;
  readonly notableService: SplunkEsNotableService;
  readonly reviewStatusService: SplunkEsReviewStatusService;
  readonly findingService: SplunkEsFindingService;
  readonly auditLog: AuditLogService;
}

function validateIdempotencyKey(rawKey: unknown): string {
  if (typeof rawKey !== 'string' || rawKey.trim().length === 0) {
    throw new SplunkEsError(
      'SPLUNK_ES_IDEMPOTENCY_KEY_REQUIRED',
      400,
      'A valid Idempotency-Key header (8-128 safe characters) is required for every Splunk ES mutation.',
      { category: 'invalid_request' }
    );
  }
  const trimmed = rawKey.trim();
  if (!IDEMPOTENCY_KEY_PATTERN.test(trimmed)) {
    throw new SplunkEsError(
      'SPLUNK_ES_IDEMPOTENCY_KEY_INVALID',
      400,
      'Idempotency-Key must be 8-128 characters using letters, digits, ".", "_", ":", or "-".',
      { category: 'invalid_request' }
    );
  }
  return trimmed;
}

function validateExpectedState(raw: unknown): SplunkEsMutationStateSnapshot {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new SplunkEsError(
      'SPLUNK_ES_EXPECTED_STATE_REQUIRED',
      400,
      'A non-empty "expectedState" object is required for optimistic pre-mutation drift verification.',
      { category: 'invalid_request' }
    );
  }
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length === 0) {
    throw new SplunkEsError(
      'SPLUNK_ES_EXPECTED_STATE_REQUIRED',
      400,
      '"expectedState" must include at least one current triage field (statusId, status, urgency, owner, or disposition).',
      { category: 'invalid_request' }
    );
  }

  const normalized: Record<string, string | null> = {};
  for (const key of keys) {
    if (PROHIBITED_CLIENT_MUTATION_KEYS.has(key.toLowerCase())) {
      throw new SplunkEsError(
        'SPLUNK_ES_PROHIBITED_MUTATION_FIELD',
        403,
        `Field "${key}" is prohibited in mutation expectedState.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (!ALLOWED_EXPECTED_STATE_KEYS.has(key)) {
      throw new SplunkEsError(
        'SPLUNK_ES_EXPECTED_STATE_INVALID',
        400,
        `Unexpected field "${key}" is not allowed in "expectedState".`,
        { category: 'invalid_request' }
      );
    }
    const val = obj[key];
    if (val === null) {
      normalized[key] = null;
    } else if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed.length === 0 || trimmed.length > 128 || /[\r\n\0]/.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_EXPECTED_STATE_INVALID',
          400,
          `Expected state field "${key}" must be null or a bounded single-line string.`,
          { category: 'invalid_request' }
        );
      }
      normalized[key] = trimmed;
    } else {
      throw new SplunkEsError(
        'SPLUNK_ES_EXPECTED_STATE_INVALID',
        400,
        `Expected state field "${key}" must be a string or null (nested objects/arrays are rejected).`,
        { category: 'invalid_request' }
      );
    }
  }

  return Object.freeze(normalized) as SplunkEsMutationStateSnapshot;
}

function validateOptionalReason(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string') {
    throw new SplunkEsError(
      'SPLUNK_ES_MUTATION_FIELD_INVALID',
      400,
      'Field "reason" must be a string.',
      { category: 'invalid_request' }
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.length > 500 || /\0/.test(trimmed)) {
    throw new SplunkEsError(
      'SPLUNK_ES_MUTATION_FIELD_INVALID',
      400,
      'Field "reason" must be <= 500 characters and free of NUL bytes.',
      { category: 'invalid_request' }
    );
  }
  return scrubSplunkSecrets(trimmed);
}

function validateEs7NotableChanges(
  raw: unknown
): Readonly<Record<string, string>> & SplunkEs7NotableMutationChanges {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new SplunkEsError(
      'SPLUNK_ES_MUTATION_CHANGES_INVALID',
      400,
      'A non-empty "changes" object is required.',
      { category: 'invalid_request' }
    );
  }
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length === 0) {
    throw new SplunkEsError(
      'SPLUNK_ES_MUTATION_EMPTY_CHANGES',
      400,
      '"changes" must include at least one allowlisted triage field (statusId, urgency, owner, disposition, or comment).',
      { category: 'invalid_request' }
    );
  }

  const out: Record<string, string> = {};
  for (const key of keys) {
    if (PROHIBITED_CLIENT_MUTATION_KEYS.has(key.toLowerCase())) {
      throw new SplunkEsError(
        'SPLUNK_ES_PROHIBITED_MUTATION_FIELD',
        403,
        `Field "${key}" is strictly prohibited in ES 7.x notable mutations.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (!ALLOWED_ES7_CHANGE_KEYS.has(key)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_FIELD_NOT_ALLOWED',
        400,
        `Field "${key}" is not allowed in ES 7.x notable mutations.`,
        { category: 'invalid_request' }
      );
    }
    const val = obj[key];
    if (typeof val !== 'string' || val.trim().length === 0) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        `Change field "${key}" must be a non-empty string.`,
        { category: 'invalid_request' }
      );
    }
    const trimmed = val.trim();
    if (key === 'statusId') {
      if (!SAFE_STATUS_PATTERN.test(trimmed) || /[\r\n\0]/.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Field "statusId" contains unsupported characters.',
          { category: 'invalid_request' }
        );
      }
      out.statusId = trimmed;
    } else if (key === 'urgency') {
      const lower = trimmed.toLowerCase();
      if (!ALLOWED_URGENCY_VALUES.has(lower)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Field "urgency" must be one of: informational, low, medium, high, critical.',
          { category: 'invalid_request' }
        );
      }
      out.urgency = lower;
    } else if (key === 'owner') {
      if (!SAFE_OWNER_PATTERN.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Field "owner" contains unsupported characters.',
          { category: 'invalid_request' }
        );
      }
      out.owner = trimmed;
    } else if (key === 'disposition') {
      if (!SAFE_DISPOSITION_PATTERN.test(trimmed) || /[\r\n\0]/.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Field "disposition" contains unsupported characters.',
          { category: 'invalid_request' }
        );
      }
      out.disposition = trimmed;
    } else if (key === 'comment') {
      if (trimmed.length > 2_000 || /\0/.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Field "comment" must be <= 2000 characters and free of NUL bytes.',
          { category: 'invalid_request' }
        );
      }
      out.comment = scrubSplunkSecrets(trimmed);
    }
  }

  return Object.freeze(out);
}

function validateEs8FindingChanges(
  raw: unknown
): Readonly<Record<string, string>> & SplunkEs8FindingMutationChanges {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new SplunkEsError(
      'SPLUNK_ES_MUTATION_CHANGES_INVALID',
      400,
      'A non-empty "changes" object is required.',
      { category: 'invalid_request' }
    );
  }
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length === 0) {
    throw new SplunkEsError(
      'SPLUNK_ES_MUTATION_EMPTY_CHANGES',
      400,
      '"changes" must include at least one allowlisted ES 8.x finding field (status, urgency, owner, or disposition).',
      { category: 'invalid_request' }
    );
  }

  const out: Record<string, string> = {};
  for (const key of keys) {
    if (PROHIBITED_CLIENT_MUTATION_KEYS.has(key.toLowerCase())) {
      throw new SplunkEsError(
        'SPLUNK_ES_PROHIBITED_MUTATION_FIELD',
        403,
        `Field "${key}" is strictly prohibited in ES 8.x Mission Control finding mutations.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (!ALLOWED_ES8_CHANGE_KEYS.has(key)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_FIELD_NOT_ALLOWED',
        400,
        `Field "${key}" is not allowed in Stage E3-D3 ES 8.x Mission Control finding mutations.`,
        { category: 'invalid_request' }
      );
    }
    const val = obj[key];
    if (typeof val !== 'string' || val.trim().length === 0 || /[\r\n\0]/.test(val)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        `Change field "${key}" must be a non-empty single-line string (nested objects/arrays are rejected).`,
        { category: 'invalid_request' }
      );
    }
    const trimmed = val.trim();
    if (key === 'urgency') {
      const lower = trimmed.toLowerCase();
      if (!ALLOWED_URGENCY_VALUES.has(lower)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Field "urgency" must be one of: informational, low, medium, high, critical.',
          { category: 'invalid_request' }
        );
      }
      out.urgency = lower;
    } else if (key === 'status') {
      if (!SAFE_STATUS_PATTERN.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Field "status" contains unsupported characters.',
          { category: 'invalid_request' }
        );
      }
      out.status = trimmed;
    } else if (key === 'owner') {
      if (!SAFE_OWNER_PATTERN.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Field "owner" contains unsupported characters.',
          { category: 'invalid_request' }
        );
      }
      out.owner = trimmed;
    } else if (key === 'disposition') {
      if (!SAFE_DISPOSITION_PATTERN.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Field "disposition" contains unsupported characters.',
          { category: 'invalid_request' }
        );
      }
      out.disposition = trimmed;
    }
  }

  return Object.freeze(out);
}

function normLower(val: string | null | undefined): string | null {
  if (val === null || val === undefined) return null;
  const trimmed = val.trim().toLowerCase();
  return trimmed.length > 0 ? trimmed : null;
}

function normExact(val: string | null | undefined): string | null {
  if (val === null || val === undefined) return null;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Compares caller's `expectedState` against live remote `beforeState`.
 * Returns an array of human-readable drift descriptions (empty if all fields match).
 */
function detectStateDrift(
  expected: SplunkEsMutationStateSnapshot,
  actual: SplunkEsMutationStateSnapshot
): string[] {
  const mismatches: string[] = [];

  if (expected.statusId !== undefined) {
    if (normExact(expected.statusId) !== normExact(actual.statusId)) {
      mismatches.push(
        `statusId expected "${expected.statusId ?? 'null'}" but remote has "${actual.statusId ?? 'null'}"`
      );
    }
  }
  if (expected.status !== undefined) {
    const expNorm = normLower(expected.status);
    const actualStatusNorm = normLower(actual.status);
    const actualLabelNorm = normLower(actual.statusLabel);
    const actualIdNorm = normLower(actual.statusId);
    const matches =
      expNorm === actualStatusNorm ||
      (actualLabelNorm !== null && expNorm === actualLabelNorm) ||
      (actualIdNorm !== null && expNorm === actualIdNorm);
    if (!matches) {
      mismatches.push(
        `status expected "${expected.status ?? 'null'}" but remote has "${actual.status ?? actual.statusLabel ?? actual.statusId ?? 'null'}"`
      );
    }
  }
  if (expected.urgency !== undefined) {
    if (normLower(expected.urgency) !== normLower(actual.urgency)) {
      mismatches.push(
        `urgency expected "${expected.urgency ?? 'null'}" but remote has "${actual.urgency ?? 'null'}"`
      );
    }
  }
  if (expected.owner !== undefined) {
    if (normLower(expected.owner) !== normLower(actual.owner)) {
      mismatches.push(
        `owner expected "${expected.owner ?? 'null'}" but remote has "${actual.owner ?? 'null'}"`
      );
    }
  }
  if (expected.disposition !== undefined) {
    if (normLower(expected.disposition) !== normLower(actual.disposition)) {
      mismatches.push(
        `disposition expected "${expected.disposition ?? 'null'}" but remote has "${actual.disposition ?? 'null'}"`
      );
    }
  }

  return mismatches;
}

/**
 * Checks whether an authoritative remote read-back snapshot confirms ALL requested
 * triage changes from an uncertain timeout mutation.
 */
function remoteStateConfirmsRequestedChanges(
  targetType: 'notable' | 'finding',
  requestedChanges: Readonly<Record<string, string>>,
  observed: SplunkEsMutationStateSnapshot
): { readonly confirmed: boolean; readonly missingFields: readonly string[] } {
  const missing: string[] = [];

  if (targetType === 'notable') {
    if (requestedChanges.statusId !== undefined) {
      if (normExact(observed.statusId) !== normExact(requestedChanges.statusId)) {
        missing.push('statusId');
      }
    }
    if (requestedChanges.urgency !== undefined) {
      if (normLower(observed.urgency) !== normLower(requestedChanges.urgency)) {
        missing.push('urgency');
      }
    }
    if (requestedChanges.owner !== undefined) {
      if (normLower(observed.owner) !== normLower(requestedChanges.owner)) {
        missing.push('owner');
      }
    }
    if (requestedChanges.disposition !== undefined) {
      if (
        normLower(observed.disposition) !== normLower(requestedChanges.disposition)
      ) {
        missing.push('disposition');
      }
    }
    if (requestedChanges.comment !== undefined) {
      // Comment can only be confirmed when remote detail exposes an exact matching comment
      if (normExact(observed.comment) !== normExact(requestedChanges.comment)) {
        missing.push('comment');
      }
    }
  } else {
    if (requestedChanges.status !== undefined) {
      const want = normLower(requestedChanges.status);
      const ok =
        normLower(observed.status) === want ||
        normLower(observed.statusId) === want;
      if (!ok) missing.push('status');
    }
    if (requestedChanges.urgency !== undefined) {
      if (normLower(observed.urgency) !== normLower(requestedChanges.urgency)) {
        missing.push('urgency');
      }
    }
    if (requestedChanges.owner !== undefined) {
      if (normLower(observed.owner) !== normLower(requestedChanges.owner)) {
        missing.push('owner');
      }
    }
    if (requestedChanges.disposition !== undefined) {
      if (
        normLower(observed.disposition) !== normLower(requestedChanges.disposition)
      ) {
        missing.push('disposition');
      }
    }
  }

  return { confirmed: missing.length === 0, missingFields: missing };
}

function buildLimitationsForPosture(
  posture: VerifiedOperationalPosture,
  targetType: 'notable' | 'finding'
): readonly string[] {
  const list: string[] = [
    'Pre-mutation drift verification uses application-level read-before-write comparison; concurrent updates in Splunk between read and write remain subject to remote server concurrency.',
  ];
  if (targetType === 'notable') {
    list.push(
      'ES 7.x notable updates target a single explicitly identified notable via POST /services/notable_update with tenant-discovered conf-reviewstatuses validation.'
    );
  } else {
    list.push(
      'ES 8.x Mission Control finding updates target a single finding via POST /servicesNS/nobody/missioncontrol/public/v2/findings/{id}; exact minor-release schema compatibility should be validated against the target tenant OpenAPI specification.'
    );
  }
  if (posture.cloudRestrictionsApplied) {
    list.push(
      'Splunk Cloud deployment restrictions apply; management REST availability depends on tenant IP allowlist, bearer token scope, and ACS configuration.'
    );
  }
  return Object.freeze(list);
}

/**
 * Stage E3-D3 Controlled Notable (ES 7.x) & Mission Control Finding (ES 8.x) Mutation Service.
 *
 * Security & operational safety invariants:
 * - Strictly single-target updates only (prohibits searchID, mass updates, and Investigation mutations).
 * - Persistent SQLite idempotency ledger (Migration v11) with persist-before-dispatch and
 *   SHA-256 request fingerprint conflict detection (HTTP 409).
 * - Mandatory pre-mutation remote state retrieval via Stage E3-D2 read-only services + expectedState
 *   drift validation (HTTP 409 on drift).
 * - Dynamic ES 7.x tenant review-status & allowed-transition validation via conf-reviewstatuses
 *   (zero hardcoded numeric status IDs).
 * - Zero automatic retries after uncertain dispatch/timeout; performs single bounded read-back
 *   reconciliation and returns HTTP 202 when unresolved.
 * - Minimized, secret-scrubbed before/after audit events across every lifecycle transition.
 */
export class SplunkEsMutationService {
  private readonly repository: SplunkEsRepository;
  private readonly restClient: SplunkEsRestClient;
  private readonly ledger: SplunkEsMutationLedger;
  private readonly notableService: SplunkEsNotableService;
  private readonly reviewStatusService: SplunkEsReviewStatusService;
  private readonly findingService: SplunkEsFindingService;
  private readonly auditLog: AuditLogService;

  constructor(options: SplunkEsMutationServiceOptions) {
    this.repository = options.repository;
    this.restClient = options.restClient;
    this.ledger = options.ledger;
    this.notableService = options.notableService;
    this.reviewStatusService = options.reviewStatusService;
    this.findingService = options.findingService;
    this.auditLog = options.auditLog;
  }

  private recordMutationAudit(params: {
    readonly actorId: string;
    readonly action: string;
    readonly integrationId: string;
    readonly targetType: 'notable' | 'finding';
    readonly targetId: string;
    readonly outcome: AuditOutcome;
    readonly correlationId: string;
    readonly metadata: Record<string, unknown>;
  }): void {
    this.auditLog.record({
      actorId: params.actorId,
      action: params.action,
      targetResource: `splunk_es:${params.integrationId}:${params.targetType}:${params.targetId}`,
      outcome: params.outcome,
      correlationId: params.correlationId,
      metadata: scrubSplunkSecretsInObject({
        integrationId: params.integrationId,
        targetType: params.targetType,
        targetId: params.targetId,
        ...params.metadata,
      }) as Record<string, unknown>,
    });
  }

  getMutation(integrationId: string, mutationId: string): SplunkEsMutationRecord {
    const integration = this.repository.getById(integrationId);
    if (!integration) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${integrationId}" was not found.`,
        { category: 'not_found' }
      );
    }
    const cleanId = String(mutationId || '').trim();
    if (!/^esmut_[a-f0-9]{16,32}$/.test(cleanId)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_NOT_FOUND',
        404,
        `Splunk ES mutation "${cleanId}" was not found.`,
        { category: 'not_found' }
      );
    }
    const record = this.ledger.getById(integration.id, cleanId);
    if (!record) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_NOT_FOUND',
        404,
        `Splunk ES mutation "${cleanId}" was not found for integration "${integration.id}".`,
        { category: 'not_found' }
      );
    }
    return record;
  }

  listMutations(
    integrationId: string,
    query: SplunkEsMutationListQuery = {}
  ): SplunkEsMutationListResponse {
    const integration = this.repository.getById(integrationId);
    if (!integration) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${integrationId}" was not found.`,
        { category: 'not_found' }
      );
    }
    return this.ledger.list(integration.id, query);
  }

  /**
   * Executes a controlled Splunk ES 7.x single-notable triage mutation via
   * `POST /services/notable_update`.
   */
  async mutateNotable(
    integrationId: string,
    rawNotableId: string,
    input: SplunkEsNotableMutationInput,
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsMutationExecutionResult> {
    const effectiveActor = (actorId ?? '').trim() || 'anonymous';
    const effectiveCorrelation =
      (correlationId ?? '').trim() || `esmut_${Date.now()}`;

    // 1. Validate inputs strictly before any ledger or network operation
    const idempotencyKey = validateIdempotencyKey(input?.idempotencyKey);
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
    const expectedState = validateExpectedState(input?.expectedState);
    const changes = validateEs7NotableChanges(input?.changes);
    const reason = validateOptionalReason(input?.reason);

    // 2. Verify integration posture, ES 7.x version family, capability, and Cloud rules
    const record = this.repository.getById(integrationId);
    const posture = assertOperationalIntegrationPosture(
      record,
      integrationId,
      'es_7x',
      'notable_update'
    );
    this.assertCloudSafeMutationPosture(posture);

    const limitations = buildLimitationsForPosture(posture, 'notable');
    const requestFingerprint = computeMutationRequestFingerprint({
      integrationId: posture.record.id,
      targetType: 'notable',
      targetId: notableId,
      expectedState,
      changes,
    });

    // 3. Atomic idempotency claim (persist BEFORE pre-checks/dispatch)
    const claim = this.ledger.claimOrGet({
      integrationId: posture.record.id,
      idempotencyKey,
      requestFingerprint,
      targetType: 'notable',
      targetId: notableId,
      adapterId: posture.adapter,
      operationId: 'es_legacy_notable_update',
      actorId: effectiveActor,
      correlationId: effectiveCorrelation,
      reason,
      requestedChanges: changes,
      expectedState,
    });

    const replayResult = await this.handleExistingLedgerClaim({
      claim,
      posture,
      targetType: 'notable',
      targetId: notableId,
      actorId: effectiveActor,
      correlationId: effectiveCorrelation,
      limitations,
      readBackFn: () =>
        this.readEs7NotableSnapshot(
          posture.record.id,
          notableId,
          { earliest: input.earliest, latest: input.latest },
          options.signal
        ),
    });
    if (replayResult) {
      return replayResult;
    }

    const mutation = claim.record;
    this.recordMutationAudit({
      actorId: effectiveActor,
      action: 'splunk_es.mutation.requested',
      integrationId: posture.record.id,
      targetType: 'notable',
      targetId: notableId,
      outcome: 'success',
      correlationId: effectiveCorrelation,
      metadata: {
        mutationId: mutation.id,
        idempotencyKey,
        adapter: posture.adapter,
        operationId: 'es_legacy_notable_update',
        requestedFields: Object.keys(changes),
        reason,
      },
    });

    // 4. Mandatory pre-mutation remote state verification via Stage E3-D2 read-only service
    let beforeState: SplunkEsMutationStateSnapshot;
    try {
      beforeState = await this.readEs7NotableSnapshot(
        posture.record.id,
        notableId,
        { earliest: input.earliest, latest: input.latest },
        options.signal
      );
    } catch (err) {
      const code =
        err instanceof SplunkEsError ? err.code : 'SPLUNK_ES_PRECHECK_FAILED';
      const msg =
        err instanceof Error
          ? err.message
          : 'Pre-mutation remote notable retrieval failed.';
      this.ledger.markRejected(mutation.id, {
        errorCode: code,
        errorMessage: msg,
      });
      this.recordMutationAudit({
        actorId: effectiveActor,
        action: 'splunk_es.mutation.rejected',
        integrationId: posture.record.id,
        targetType: 'notable',
        targetId: notableId,
        outcome: 'failure',
        correlationId: effectiveCorrelation,
        metadata: {
          mutationId: mutation.id,
          stage: 'pre_mutation_read',
          errorCode: code,
        },
      });
      throw err;
    }

    const drift = detectStateDrift(expectedState, beforeState);
    if (drift.length > 0) {
      const driftMsg = `Remote notable state drifted from expectedState: ${drift.join('; ')}.`;
      this.ledger.markRejected(mutation.id, {
        errorCode: 'SPLUNK_ES_STATE_DRIFT_CONFLICT',
        errorMessage: driftMsg,
        beforeState,
      });
      this.recordMutationAudit({
        actorId: effectiveActor,
        action: 'splunk_es.mutation.rejected',
        integrationId: posture.record.id,
        targetType: 'notable',
        targetId: notableId,
        outcome: 'denied',
        correlationId: effectiveCorrelation,
        metadata: {
          mutationId: mutation.id,
          stage: 'drift_detection',
          expectedState,
          beforeState,
          drift,
        },
      });
      throw new SplunkEsError(
        'SPLUNK_ES_STATE_DRIFT_CONFLICT',
        409,
        driftMsg,
        { category: 'validation' }
      );
    }

    // 5. Dynamic tenant review-status & allowed-transition validation via conf-reviewstatuses
    let validatedTargetStatus: SplunkEsReviewStatusRecord | null = null;
    if (changes.statusId !== undefined) {
      let reviewStatuses: readonly SplunkEsReviewStatusRecord[];
      try {
        const rsRes = await this.reviewStatusService.listReviewStatuses(
          posture.record.id,
          { signal: options.signal }
        );
        reviewStatuses = rsRes.reviewStatuses;
      } catch (err) {
        const code =
          err instanceof SplunkEsError
            ? err.code
            : 'SPLUNK_ES_REVIEW_STATUS_DISCOVERY_FAILED';
        const msg =
          err instanceof Error
            ? err.message
            : 'Unable to discover tenant review statuses from conf-reviewstatuses before status mutation.';
        this.ledger.markRejected(mutation.id, {
          errorCode: code,
          errorMessage: msg,
          beforeState,
        });
        this.recordMutationAudit({
          actorId: effectiveActor,
          action: 'splunk_es.mutation.rejected',
          integrationId: posture.record.id,
          targetType: 'notable',
          targetId: notableId,
          outcome: 'failure',
          correlationId: effectiveCorrelation,
          metadata: {
            mutationId: mutation.id,
            stage: 'review_status_validation',
            errorCode: code,
          },
        });
        throw err;
      }

      const targetStatus = reviewStatuses.find(
        (rs) => rs.statusId === changes.statusId
      );
      if (!targetStatus || targetStatus.disabled) {
        const msg = targetStatus?.disabled
          ? `Requested review status "${changes.statusId}" is disabled in tenant conf-reviewstatuses.`
          : `Requested review status "${changes.statusId}" does not exist in tenant conf-reviewstatuses.`;
        this.ledger.markRejected(mutation.id, {
          errorCode: 'SPLUNK_ES_INVALID_REVIEW_STATUS',
          errorMessage: msg,
          beforeState,
        });
        this.recordMutationAudit({
          actorId: effectiveActor,
          action: 'splunk_es.mutation.rejected',
          integrationId: posture.record.id,
          targetType: 'notable',
          targetId: notableId,
          outcome: 'denied',
          correlationId: effectiveCorrelation,
          metadata: {
            mutationId: mutation.id,
            stage: 'review_status_validation',
            requestedStatusId: changes.statusId,
            beforeState,
            errorCode: 'SPLUNK_ES_INVALID_REVIEW_STATUS',
          },
        });
        throw new SplunkEsError('SPLUNK_ES_INVALID_REVIEW_STATUS', 422, msg, {
          category: 'validation',
        });
      }

      const currentStatus = beforeState.statusId
        ? reviewStatuses.find((rs) => rs.statusId === beforeState.statusId)
        : undefined;
      if (
        currentStatus &&
        currentStatus.allowedTransitions.length > 0 &&
        !currentStatus.allowedTransitions.includes(targetStatus.statusId) &&
        !currentStatus.allowedTransitions.includes(targetStatus.stanzaName)
      ) {
        const msg = `Review status transition from "${currentStatus.statusId}" (${currentStatus.label}) to "${targetStatus.statusId}" (${targetStatus.label}) is not allowed by tenant conf-reviewstatuses.`;
        this.ledger.markRejected(mutation.id, {
          errorCode: 'SPLUNK_ES_TRANSITION_NOT_ALLOWED',
          errorMessage: msg,
          beforeState,
        });
        this.recordMutationAudit({
          actorId: effectiveActor,
          action: 'splunk_es.mutation.rejected',
          integrationId: posture.record.id,
          targetType: 'notable',
          targetId: notableId,
          outcome: 'denied',
          correlationId: effectiveCorrelation,
          metadata: {
            mutationId: mutation.id,
            stage: 'transition_validation',
            fromStatusId: currentStatus.statusId,
            toStatusId: targetStatus.statusId,
            allowedTransitions: currentStatus.allowedTransitions,
            errorCode: 'SPLUNK_ES_TRANSITION_NOT_ALLOWED',
          },
        });
        throw new SplunkEsError('SPLUNK_ES_TRANSITION_NOT_ALLOWED', 422, msg, {
          category: 'validation',
        });
      }

      validatedTargetStatus = targetStatus;
    }

    // Persist verified beforeState and transition atomically to `dispatched` BEFORE network send
    this.ledger.saveBeforeState(mutation.id, beforeState);
    this.ledger.markDispatched(mutation.id);
    this.recordMutationAudit({
      actorId: effectiveActor,
      action: 'splunk_es.mutation.dispatched',
      integrationId: posture.record.id,
      targetType: 'notable',
      targetId: notableId,
      outcome: 'success',
      correlationId: effectiveCorrelation,
      metadata: {
        mutationId: mutation.id,
        idempotencyKey,
        operationId: 'es_legacy_notable_update',
        beforeState,
        requestedChanges: changes,
      },
    });

    // 6. Build strictly single-target form payload for POST /services/notable_update
    const formParams = new URLSearchParams();
    formParams.set('ruleUIDs', notableId);
    formParams.set('output_mode', 'json');
    if (changes.statusId !== undefined) formParams.set('status', changes.statusId);
    if (changes.urgency !== undefined) formParams.set('urgency', changes.urgency);
    if (changes.owner !== undefined) formParams.set('newOwner', changes.owner);
    if (changes.disposition !== undefined) {
      formParams.set('disposition', changes.disposition);
    }
    if (changes.comment !== undefined) formParams.set('comment', changes.comment);

    // 7. Execute ONCE through explicitly authorized controlled mutation transport
    try {
      const res = await this.restClient.executeControlledMutationRequest({
        integrationId: posture.record.id,
        operationId: 'es_legacy_notable_update',
        apiPath: ES7_NOTABLE_UPDATE_PATH,
        method: 'POST',
        queryParams: { output_mode: 'json' },
        body: formParams.toString(),
        contentType: 'application/x-www-form-urlencoded',
        signal: options.signal,
      });

      const remoteRequestId = res.headers['x-splunk-request-id'] ?? null;

      // HTTP 504 after dispatch is an uncertain timeout -> NEVER auto-retry; reconcile read-back
      if (res.status === 504) {
        return this.handleUncertainTimeoutAndReconcile({
          mutationId: mutation.id,
          posture,
          targetType: 'notable',
          targetId: notableId,
          actorId: effectiveActor,
          correlationId: effectiveCorrelation,
          requestedChanges: changes,
          beforeState,
          errorCode: 'SPLUNK_ES_HTTP_504',
          errorMessage:
            'Splunk ES returned HTTP 504 Gateway Timeout after notable mutation dispatch; remote outcome is uncertain.',
          remoteHttpStatus: 504,
          idempotentReplay: false,
          limitations,
          readBackFn: () =>
            this.readEs7NotableSnapshot(
              posture.record.id,
              notableId,
              { earliest: input.earliest, latest: input.latest },
              options.signal
            ),
        });
      }

      if (!res.ok) {
        try {
          throwOnNonOkRestResponse(res, 'ES 7.x notable update mutation');
        } catch (mappedErr) {
          const code =
            mappedErr instanceof SplunkEsError
              ? mappedErr.code
              : `SPLUNK_ES_HTTP_${res.status}`;
          const msg =
            mappedErr instanceof Error
              ? mappedErr.message
              : `Splunk ES rejected notable update with HTTP ${res.status}.`;
          this.ledger.markFailed(mutation.id, {
            errorCode: code,
            errorMessage: msg,
            remoteHttpStatus: res.status,
            remoteRequestId,
          });
          this.recordMutationAudit({
            actorId: effectiveActor,
            action: 'splunk_es.mutation.failed',
            integrationId: posture.record.id,
            targetType: 'notable',
            targetId: notableId,
            outcome: res.status === 403 ? 'denied' : 'failure',
            correlationId: effectiveCorrelation,
            metadata: {
              mutationId: mutation.id,
              remoteHttpStatus: res.status,
              remoteRequestId,
              errorCode: code,
              beforeState,
            },
          });
          throw mappedErr;
        }
      }

      // Strict ES 7.x /services/notable_update response schema validation
      const validation = this.validateEs7MutationResponse(res.json, res.jsonParseError);
      if (!validation.ok) {
        this.ledger.markFailed(mutation.id, {
          errorCode: validation.errorCode,
          errorMessage: validation.errorMessage,
          remoteHttpStatus: res.status,
          remoteRequestId,
        });
        this.recordMutationAudit({
          actorId: effectiveActor,
          action: 'splunk_es.mutation.failed',
          integrationId: posture.record.id,
          targetType: 'notable',
          targetId: notableId,
          outcome: 'failure',
          correlationId: effectiveCorrelation,
          metadata: {
            mutationId: mutation.id,
            remoteHttpStatus: res.status,
            remoteRequestId,
            errorCode: validation.errorCode,
            beforeState,
          },
        });
        throw new SplunkEsError(
          validation.errorCode,
          validation.httpStatus,
          validation.errorMessage,
          { category: validation.httpStatus === 422 ? 'validation' : 'response_invalid', remoteHttpStatus: res.status }
        );
      }

      const afterState: SplunkEsMutationStateSnapshot = Object.freeze({
        statusId: changes.statusId ?? beforeState.statusId ?? null,
        statusLabel:
          validatedTargetStatus?.label ?? beforeState.statusLabel ?? null,
        urgency: changes.urgency ?? beforeState.urgency ?? null,
        owner: changes.owner ?? beforeState.owner ?? null,
        disposition: changes.disposition ?? beforeState.disposition ?? null,
        comment: changes.comment ?? beforeState.comment ?? null,
      });

      const completed = this.ledger.markSucceeded(mutation.id, {
        afterState,
        remoteHttpStatus: res.status,
        remoteRequestId,
      });

      this.recordMutationAudit({
        actorId: effectiveActor,
        action: 'splunk_es.mutation.succeeded',
        integrationId: posture.record.id,
        targetType: 'notable',
        targetId: notableId,
        outcome: 'success',
        correlationId: effectiveCorrelation,
        metadata: {
          mutationId: completed.id,
          idempotencyKey,
          remoteHttpStatus: res.status,
          remoteRequestId,
          beforeState,
          afterState,
          requestedChanges: changes,
        },
      });

      return {
        httpStatus: 200,
        mutation: completed,
        idempotentReplay: false,
        reconciliationRequired: false,
        limitations,
      };
    } catch (err) {
      if (err instanceof SplunkEsError && err.dispatchedUncertain) {
        return this.handleUncertainTimeoutAndReconcile({
          mutationId: mutation.id,
          posture,
          targetType: 'notable',
          targetId: notableId,
          actorId: effectiveActor,
          correlationId: effectiveCorrelation,
          requestedChanges: changes,
          beforeState,
          errorCode: err.code,
          errorMessage: err.message,
          remoteHttpStatus: err.remoteHttpStatus,
          idempotentReplay: false,
          limitations,
          readBackFn: () =>
            this.readEs7NotableSnapshot(
              posture.record.id,
              notableId,
              { earliest: input.earliest, latest: input.latest },
              options.signal
            ),
        });
      }

      // If not already transitioned to terminal failed state (e.g., pre-dispatch TLS/DNS/policy error)
      const latest = this.ledger.getById(posture.record.id, mutation.id);
      if (latest && latest.status === 'dispatched') {
        const code =
          err instanceof SplunkEsError ? err.code : 'SPLUNK_ES_MUTATION_FAILED';
        const msg =
          err instanceof Error
            ? err.message
            : 'Splunk ES notable mutation failed before remote confirmation.';
        this.ledger.markFailed(mutation.id, {
          errorCode: code,
          errorMessage: msg,
          remoteHttpStatus:
            err instanceof SplunkEsError ? err.remoteHttpStatus : null,
        });
        this.recordMutationAudit({
          actorId: effectiveActor,
          action: 'splunk_es.mutation.failed',
          integrationId: posture.record.id,
          targetType: 'notable',
          targetId: notableId,
          outcome: 'failure',
          correlationId: effectiveCorrelation,
          metadata: {
            mutationId: mutation.id,
            errorCode: code,
            beforeState,
          },
        });
      }
      throw err;
    }
  }

  /**
   * Executes a controlled Splunk ES 8.x Mission Control single-finding triage mutation via
   * `POST /servicesNS/nobody/missioncontrol/public/v2/findings/{findingId}`.
   *
   * Strictly scoped to Findings ONLY (Investigations are prohibited in Stage E3-D3).
   */
  async mutateFinding(
    integrationId: string,
    rawFindingId: string,
    input: SplunkEsFindingMutationInput,
    actorId: string | null = null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsMutationExecutionResult> {
    const effectiveActor = (actorId ?? '').trim() || 'anonymous';
    const effectiveCorrelation =
      (correlationId ?? '').trim() || `esmut_${Date.now()}`;

    // 1. Strict input validation
    const idempotencyKey = validateIdempotencyKey(input?.idempotencyKey);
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
    const expectedState = validateExpectedState(input?.expectedState);
    const changes = validateEs8FindingChanges(input?.changes);
    const reason = validateOptionalReason(input?.reason);

    // 2. Verify integration posture, ES 8.x version family, concrete 8.x minor version, and capabilities
    const record = this.repository.getById(integrationId);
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
      'mission_control_finding_update'
    );
    this.assertCloudSafeMutationPosture(posture);

    if (
      !posture.record.detectedVersion ||
      !ES8_VERSION_PATTERN.test(posture.record.detectedVersion.trim())
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_VERSION_UNVERIFIED',
        409,
        'Splunk ES 8.x minor version has not been verified; Mission Control finding mutations fail closed until version detection confirms an ES 8.x release.',
        { category: 'endpoint_blocked' }
      );
    }

    const limitations = buildLimitationsForPosture(posture, 'finding');
    const requestFingerprint = computeMutationRequestFingerprint({
      integrationId: posture.record.id,
      targetType: 'finding',
      targetId: findingId,
      expectedState,
      changes,
    });

    // 3. Atomic idempotency claim (persist BEFORE pre-checks/dispatch)
    const claim = this.ledger.claimOrGet({
      integrationId: posture.record.id,
      idempotencyKey,
      requestFingerprint,
      targetType: 'finding',
      targetId: findingId,
      adapterId: posture.adapter,
      operationId: 'es_mc_finding_update_post',
      actorId: effectiveActor,
      correlationId: effectiveCorrelation,
      reason,
      requestedChanges: changes,
      expectedState,
    });

    const replayResult = await this.handleExistingLedgerClaim({
      claim,
      posture,
      targetType: 'finding',
      targetId: findingId,
      actorId: effectiveActor,
      correlationId: effectiveCorrelation,
      limitations,
      readBackFn: () =>
        this.readEs8FindingSnapshot(posture.record.id, findingId, options.signal),
    });
    if (replayResult) {
      return replayResult;
    }

    const mutation = claim.record;
    this.recordMutationAudit({
      actorId: effectiveActor,
      action: 'splunk_es.mutation.requested',
      integrationId: posture.record.id,
      targetType: 'finding',
      targetId: findingId,
      outcome: 'success',
      correlationId: effectiveCorrelation,
      metadata: {
        mutationId: mutation.id,
        idempotencyKey,
        adapter: posture.adapter,
        detectedEsVersion: posture.record.detectedVersion,
        operationId: 'es_mc_finding_update_post',
        requestedFields: Object.keys(changes),
        reason,
      },
    });

    // 4. Mandatory pre-mutation remote state verification via Stage E3-D2 finding detail service
    let beforeState: SplunkEsMutationStateSnapshot;
    try {
      beforeState = await this.readEs8FindingSnapshot(
        posture.record.id,
        findingId,
        options.signal
      );
    } catch (err) {
      const code =
        err instanceof SplunkEsError ? err.code : 'SPLUNK_ES_PRECHECK_FAILED';
      const msg =
        err instanceof Error
          ? err.message
          : 'Pre-mutation Mission Control finding retrieval failed.';
      this.ledger.markRejected(mutation.id, {
        errorCode: code,
        errorMessage: msg,
      });
      this.recordMutationAudit({
        actorId: effectiveActor,
        action: 'splunk_es.mutation.rejected',
        integrationId: posture.record.id,
        targetType: 'finding',
        targetId: findingId,
        outcome: 'failure',
        correlationId: effectiveCorrelation,
        metadata: {
          mutationId: mutation.id,
          stage: 'pre_mutation_read',
          errorCode: code,
        },
      });
      throw err;
    }

    const drift = detectStateDrift(expectedState, beforeState);
    if (drift.length > 0) {
      const driftMsg = `Remote Mission Control finding state drifted from expectedState: ${drift.join('; ')}.`;
      this.ledger.markRejected(mutation.id, {
        errorCode: 'SPLUNK_ES_STATE_DRIFT_CONFLICT',
        errorMessage: driftMsg,
        beforeState,
      });
      this.recordMutationAudit({
        actorId: effectiveActor,
        action: 'splunk_es.mutation.rejected',
        integrationId: posture.record.id,
        targetType: 'finding',
        targetId: findingId,
        outcome: 'denied',
        correlationId: effectiveCorrelation,
        metadata: {
          mutationId: mutation.id,
          stage: 'drift_detection',
          expectedState,
          beforeState,
          drift,
        },
      });
      throw new SplunkEsError(
        'SPLUNK_ES_STATE_DRIFT_CONFLICT',
        409,
        driftMsg,
        { category: 'validation' }
      );
    }

    // Persist verified beforeState & mark dispatched BEFORE network transmission
    this.ledger.saveBeforeState(mutation.id, beforeState);
    this.ledger.markDispatched(mutation.id);
    this.recordMutationAudit({
      actorId: effectiveActor,
      action: 'splunk_es.mutation.dispatched',
      integrationId: posture.record.id,
      targetType: 'finding',
      targetId: findingId,
      outcome: 'success',
      correlationId: effectiveCorrelation,
      metadata: {
        mutationId: mutation.id,
        idempotencyKey,
        operationId: 'es_mc_finding_update_post',
        beforeState,
        requestedChanges: changes,
      },
    });

    // 5. Execute ONCE via controlled mutation transport with strict flat JSON payload
    const jsonBody = JSON.stringify(changes);
    try {
      const res = await this.restClient.executeControlledMutationRequest({
        integrationId: posture.record.id,
        operationId: 'es_mc_finding_update_post',
        apiPath: `${ES8_MC_FINDINGS_BASE_PATH}/${findingId}`,
        method: 'POST',
        body: jsonBody,
        contentType: 'application/json',
        signal: options.signal,
      });

      const remoteRequestId = res.headers['x-splunk-request-id'] ?? null;

      if (res.status === 504) {
        return this.handleUncertainTimeoutAndReconcile({
          mutationId: mutation.id,
          posture,
          targetType: 'finding',
          targetId: findingId,
          actorId: effectiveActor,
          correlationId: effectiveCorrelation,
          requestedChanges: changes,
          beforeState,
          errorCode: 'SPLUNK_ES_HTTP_504',
          errorMessage:
            'Splunk ES 8.x returned HTTP 504 Gateway Timeout after finding mutation dispatch; remote outcome is uncertain.',
          remoteHttpStatus: 504,
          idempotentReplay: false,
          limitations,
          readBackFn: () =>
            this.readEs8FindingSnapshot(
              posture.record.id,
              findingId,
              options.signal
            ),
        });
      }

      if (!res.ok) {
        try {
          throwOnNonOkRestResponse(res, 'ES 8.x Mission Control finding update');
        } catch (mappedErr) {
          const code =
            mappedErr instanceof SplunkEsError
              ? mappedErr.code
              : `SPLUNK_ES_HTTP_${res.status}`;
          const msg =
            mappedErr instanceof Error
              ? mappedErr.message
              : `Splunk ES 8.x rejected finding update with HTTP ${res.status}.`;
          this.ledger.markFailed(mutation.id, {
            errorCode: code,
            errorMessage: msg,
            remoteHttpStatus: res.status,
            remoteRequestId,
          });
          this.recordMutationAudit({
            actorId: effectiveActor,
            action: 'splunk_es.mutation.failed',
            integrationId: posture.record.id,
            targetType: 'finding',
            targetId: findingId,
            outcome: res.status === 403 ? 'denied' : 'failure',
            correlationId: effectiveCorrelation,
            metadata: {
              mutationId: mutation.id,
              remoteHttpStatus: res.status,
              remoteRequestId,
              errorCode: code,
              beforeState,
            },
          });
          throw mappedErr;
        }
      }

      // Strict ES 8.x Mission Control response schema verification (empty `{}` NEVER succeeds)
      const validation = this.validateEs8FindingMutationResponse(
        res.json,
        res.jsonParseError,
        findingId
      );
      if (!validation.ok) {
        this.ledger.markFailed(mutation.id, {
          errorCode: validation.errorCode,
          errorMessage: validation.errorMessage,
          remoteHttpStatus: res.status,
          remoteRequestId,
        });
        this.recordMutationAudit({
          actorId: effectiveActor,
          action: 'splunk_es.mutation.failed',
          integrationId: posture.record.id,
          targetType: 'finding',
          targetId: findingId,
          outcome: 'failure',
          correlationId: effectiveCorrelation,
          metadata: {
            mutationId: mutation.id,
            remoteHttpStatus: res.status,
            remoteRequestId,
            errorCode: validation.errorCode,
            beforeState,
          },
        });
        throw new SplunkEsError(
          validation.errorCode,
          validation.httpStatus,
          validation.errorMessage,
          {
            category:
              validation.httpStatus === 422 ? 'validation' : 'response_invalid',
            remoteHttpStatus: res.status,
          }
        );
      }

      const afterState: SplunkEsMutationStateSnapshot = Object.freeze({
        status:
          validation.observedAfter?.status ??
          changes.status ??
          beforeState.status ??
          null,
        statusId:
          validation.observedAfter?.statusId ??
          beforeState.statusId ??
          null,
        urgency:
          validation.observedAfter?.urgency ??
          changes.urgency ??
          beforeState.urgency ??
          null,
        owner:
          validation.observedAfter?.owner ??
          changes.owner ??
          beforeState.owner ??
          null,
        disposition:
          validation.observedAfter?.disposition ??
          changes.disposition ??
          beforeState.disposition ??
          null,
      });

      const completed = this.ledger.markSucceeded(mutation.id, {
        afterState,
        remoteHttpStatus: res.status,
        remoteRequestId,
      });

      this.recordMutationAudit({
        actorId: effectiveActor,
        action: 'splunk_es.mutation.succeeded',
        integrationId: posture.record.id,
        targetType: 'finding',
        targetId: findingId,
        outcome: 'success',
        correlationId: effectiveCorrelation,
        metadata: {
          mutationId: completed.id,
          idempotencyKey,
          remoteHttpStatus: res.status,
          remoteRequestId,
          beforeState,
          afterState,
          requestedChanges: changes,
        },
      });

      return {
        httpStatus: 200,
        mutation: completed,
        idempotentReplay: false,
        reconciliationRequired: false,
        limitations,
      };
    } catch (err) {
      if (err instanceof SplunkEsError && err.dispatchedUncertain) {
        return this.handleUncertainTimeoutAndReconcile({
          mutationId: mutation.id,
          posture,
          targetType: 'finding',
          targetId: findingId,
          actorId: effectiveActor,
          correlationId: effectiveCorrelation,
          requestedChanges: changes,
          beforeState,
          errorCode: err.code,
          errorMessage: err.message,
          remoteHttpStatus: err.remoteHttpStatus,
          idempotentReplay: false,
          limitations,
          readBackFn: () =>
            this.readEs8FindingSnapshot(
              posture.record.id,
              findingId,
              options.signal
            ),
        });
      }

      const latest = this.ledger.getById(posture.record.id, mutation.id);
      if (latest && latest.status === 'dispatched') {
        const code =
          err instanceof SplunkEsError ? err.code : 'SPLUNK_ES_MUTATION_FAILED';
        const msg =
          err instanceof Error
            ? err.message
            : 'Splunk ES 8.x finding mutation failed before remote confirmation.';
        this.ledger.markFailed(mutation.id, {
          errorCode: code,
          errorMessage: msg,
          remoteHttpStatus:
            err instanceof SplunkEsError ? err.remoteHttpStatus : null,
        });
        this.recordMutationAudit({
          actorId: effectiveActor,
          action: 'splunk_es.mutation.failed',
          integrationId: posture.record.id,
          targetType: 'finding',
          targetId: findingId,
          outcome: 'failure',
          correlationId: effectiveCorrelation,
          metadata: {
            mutationId: mutation.id,
            errorCode: code,
            beforeState,
          },
        });
      }
      throw err;
    }
  }

  private assertCloudSafeMutationPosture(posture: VerifiedOperationalPosture): void {
    if (
      posture.cloudRestrictionsApplied &&
      posture.record.detectedDeploymentType === 'cloud' &&
      posture.record.customCaEnabled
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_CLOUD_CUSTOM_CA_PROHIBITED',
        403,
        'Custom enterprise CA bundles are prohibited on Splunk Cloud integrations.',
        { category: 'endpoint_blocked' }
      );
    }
  }

  private async handleExistingLedgerClaim(params: {
    readonly claim:
      | { readonly outcome: 'claimed'; readonly record: SplunkEsMutationRecord }
      | { readonly outcome: 'existing'; readonly record: SplunkEsMutationRecord }
      | { readonly outcome: 'conflict'; readonly record: SplunkEsMutationRecord };
    readonly posture: VerifiedOperationalPosture;
    readonly targetType: 'notable' | 'finding';
    readonly targetId: string;
    readonly actorId: string;
    readonly correlationId: string;
    readonly limitations: readonly string[];
    readonly readBackFn: () => Promise<SplunkEsMutationStateSnapshot>;
  }): Promise<SplunkEsMutationExecutionResult | null> {
    if (params.claim.outcome === 'claimed') {
      return null;
    }

    if (params.claim.outcome === 'conflict') {
      this.recordMutationAudit({
        actorId: params.actorId,
        action: 'splunk_es.mutation.rejected',
        integrationId: params.posture.record.id,
        targetType: params.targetType,
        targetId: params.targetId,
        outcome: 'denied',
        correlationId: params.correlationId,
        metadata: {
          existingMutationId: params.claim.record.id,
          idempotencyKey: params.claim.record.idempotencyKey,
          reason: 'idempotency_fingerprint_conflict',
        },
      });
      throw new SplunkEsError(
        'SPLUNK_ES_IDEMPOTENCY_CONFLICT',
        409,
        `Idempotency-Key "${params.claim.record.idempotencyKey}" was already used with a different mutation request payload.`,
        { category: 'validation' }
      );
    }

    const existing = params.claim.record;

    if (existing.status === 'succeeded' || existing.status === 'reconciled') {
      return {
        httpStatus: 200,
        mutation: existing,
        idempotentReplay: true,
        reconciliationRequired: false,
        limitations: params.limitations,
      };
    }

    if (existing.status === 'pending' || existing.status === 'dispatched') {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_IN_PROGRESS',
        409,
        `Mutation "${existing.id}" for this Idempotency-Key is currently in progress (${existing.status}); duplicate dispatch is blocked.`,
        { category: 'concurrency_limited' }
      );
    }

    if (
      existing.status === 'uncertain_timeout' ||
      existing.status === 'reconciliation_required'
    ) {
      // Idempotent replay of an uncertain/reconciliation_required mutation performs ONLY
      // bounded read-back reconciliation — NEVER re-dispatches the remote write!
      return this.reconcileMutationByReadBack({
        mutation: existing,
        posture: params.posture,
        actorId: params.actorId,
        correlationId: params.correlationId,
        idempotentReplay: true,
        limitations: params.limitations,
        readBackFn: params.readBackFn,
      });
    }

    // Terminal `failed` or `rejected`: require a fresh Idempotency-Key for a new attempt
    throw new SplunkEsError(
      'SPLUNK_ES_IDEMPOTENCY_KEY_EXHAUSTED',
      409,
      `Idempotency-Key "${existing.idempotencyKey}" already terminated with status "${existing.status}" (mutation "${existing.id}"); issue a new Idempotency-Key to retry after resolving the cause.`,
      { category: 'validation' }
    );
  }

  private async handleUncertainTimeoutAndReconcile(params: {
    readonly mutationId: string;
    readonly posture: VerifiedOperationalPosture;
    readonly targetType: 'notable' | 'finding';
    readonly targetId: string;
    readonly actorId: string;
    readonly correlationId: string;
    readonly requestedChanges: Readonly<Record<string, string>>;
    readonly beforeState: SplunkEsMutationStateSnapshot;
    readonly errorCode: string;
    readonly errorMessage: string;
    readonly remoteHttpStatus: number | null;
    readonly idempotentReplay: boolean;
    readonly limitations: readonly string[];
    readonly readBackFn: () => Promise<SplunkEsMutationStateSnapshot>;
  }): Promise<SplunkEsMutationExecutionResult> {
    const timedOut = this.ledger.markUncertainTimeout(params.mutationId, {
      errorCode: params.errorCode,
      errorMessage: params.errorMessage,
      remoteHttpStatus: params.remoteHttpStatus,
    });

    this.recordMutationAudit({
      actorId: params.actorId,
      action: 'splunk_es.mutation.timed_out',
      integrationId: params.posture.record.id,
      targetType: params.targetType,
      targetId: params.targetId,
      outcome: 'timed_out',
      correlationId: params.correlationId,
      metadata: {
        mutationId: timedOut.id,
        errorCode: params.errorCode,
        remoteHttpStatus: params.remoteHttpStatus,
        beforeState: params.beforeState,
        autoRetryPerformed: false,
      },
    });

    return this.reconcileMutationByReadBack({
      mutation: timedOut,
      posture: params.posture,
      actorId: params.actorId,
      correlationId: params.correlationId,
      idempotentReplay: params.idempotentReplay,
      limitations: params.limitations,
      readBackFn: params.readBackFn,
    });
  }

  private async reconcileMutationByReadBack(params: {
    readonly mutation: SplunkEsMutationRecord;
    readonly posture: VerifiedOperationalPosture;
    readonly actorId: string;
    readonly correlationId: string;
    readonly idempotentReplay: boolean;
    readonly limitations: readonly string[];
    readonly readBackFn: () => Promise<SplunkEsMutationStateSnapshot>;
  }): Promise<SplunkEsMutationExecutionResult> {
    const { mutation, posture } = params;
    if (mutation.targetType === 'investigation') {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_TARGET_UNSUPPORTED',
        422,
        'Stage E3-D3 mutation reconciliation handles only notable and finding records; use SplunkEsInvestigationMutationService for investigation mutations.',
        { category: 'endpoint_blocked' }
      );
    }
    const targetType = mutation.targetType;

    this.recordMutationAudit({
      actorId: params.actorId,
      action: 'splunk_es.mutation.reconciliation_started',
      integrationId: posture.record.id,
      targetType,
      targetId: mutation.targetId,
      outcome: 'success',
      correlationId: params.correlationId,
      metadata: {
        mutationId: mutation.id,
        attemptNumber: mutation.reconciliationAttempts + 1,
        readOnlyReconciliation: true,
      },
    });

    try {
      const observed = await params.readBackFn();
      const check = remoteStateConfirmsRequestedChanges(
        targetType,
        mutation.requestedChanges,
        observed
      );

      if (check.confirmed) {
        const reconciled = this.ledger.markReconciled(mutation.id, {
          afterState: observed,
          summary:
            'Authoritative remote read-back confirmed all requested triage changes were applied.',
        });
        this.recordMutationAudit({
          actorId: params.actorId,
          action: 'splunk_es.mutation.reconciled',
          integrationId: posture.record.id,
          targetType,
          targetId: mutation.targetId,
          outcome: 'success',
          correlationId: params.correlationId,
          metadata: {
            mutationId: reconciled.id,
            beforeState: reconciled.beforeState,
            afterState: reconciled.afterState,
            reconciliationAttempts: reconciled.reconciliationAttempts,
          },
        });
        return {
          httpStatus: 200,
          mutation: reconciled,
          idempotentReplay: params.idempotentReplay,
          reconciliationRequired: false,
          limitations: params.limitations,
        };
      }

      const unresolved = this.ledger.markReconciliationRequired(mutation.id, {
        summary: `Remote read-back could not confirm requested change(s): ${check.missingFields.join(', ')}. Automatic write retry is prohibited.`,
        observedState: observed,
      });
      this.recordMutationAudit({
        actorId: params.actorId,
        action: 'splunk_es.mutation.reconciliation_unresolved',
        integrationId: posture.record.id,
        targetType,
        targetId: mutation.targetId,
        outcome: 'timed_out',
        correlationId: params.correlationId,
        metadata: {
          mutationId: unresolved.id,
          missingFields: check.missingFields,
          observedState: observed,
          reconciliationAttempts: unresolved.reconciliationAttempts,
        },
      });
      return {
        httpStatus: 202,
        mutation: unresolved,
        idempotentReplay: params.idempotentReplay,
        reconciliationRequired: true,
        limitations: params.limitations,
      };
    } catch (err) {
      const code =
        err instanceof SplunkEsError ? err.code : 'RECONCILIATION_READ_FAILED';
      const unresolved = this.ledger.markReconciliationRequired(mutation.id, {
        summary: `Bounded remote read-back reconciliation failed (${code}); automatic write retry is prohibited.`,
      });
      this.recordMutationAudit({
        actorId: params.actorId,
        action: 'splunk_es.mutation.reconciliation_unresolved',
        integrationId: posture.record.id,
        targetType,
        targetId: mutation.targetId,
        outcome: 'timed_out',
        correlationId: params.correlationId,
        metadata: {
          mutationId: unresolved.id,
          errorCode: code,
          reconciliationAttempts: unresolved.reconciliationAttempts,
        },
      });
      return {
        httpStatus: 202,
        mutation: unresolved,
        idempotentReplay: params.idempotentReplay,
        reconciliationRequired: true,
        limitations: params.limitations,
      };
    }
  }

  private async readEs7NotableSnapshot(
    integrationId: string,
    notableId: string,
    window: { readonly earliest?: string; readonly latest?: string },
    signal?: AbortSignal
  ): Promise<SplunkEsMutationStateSnapshot> {
    const detail = await this.notableService.getNotableDetail(
      integrationId,
      notableId,
      window,
      { signal }
    );
    return Object.freeze({
      statusId: detail.notable.statusId,
      statusLabel: detail.notable.statusLabel,
      urgency: detail.notable.urgency,
      owner: detail.notable.owner,
      disposition: detail.notable.disposition,
      comment: detail.notable.comment,
    });
  }

  private async readEs8FindingSnapshot(
    integrationId: string,
    findingId: string,
    signal?: AbortSignal
  ): Promise<SplunkEsMutationStateSnapshot> {
    const detail = await this.findingService.getFindingDetail(
      integrationId,
      findingId,
      { signal }
    );
    return Object.freeze({
      status: detail.finding.status,
      statusId: detail.finding.statusId,
      urgency: detail.finding.urgency,
      owner: detail.finding.owner,
      disposition: detail.finding.disposition,
    });
  }

  private validateEs7MutationResponse(
    json: Record<string, unknown> | null,
    jsonParseError: boolean
  ):
    | { readonly ok: true }
    | {
        readonly ok: false;
        readonly errorCode: string;
        readonly errorMessage: string;
        readonly httpStatus: number;
      } {
    if (jsonParseError || !json || typeof json !== 'object' || Array.isArray(json)) {
      return {
        ok: false,
        errorCode: 'SPLUNK_ES_MALFORMED_RESPONSE',
        errorMessage:
          'Splunk ES /services/notable_update returned malformed JSON response.',
        httpStatus: 502,
      };
    }

    if (typeof json.success !== 'boolean') {
      return {
        ok: false,
        errorCode: 'SPLUNK_ES_MALFORMED_RESPONSE',
        errorMessage:
          'Splunk ES /services/notable_update response lacked required boolean "success" field; refusing to assume success.',
        httpStatus: 502,
      };
    }

    const failureCount =
      typeof json.failure_count === 'number' && Number.isFinite(json.failure_count)
        ? json.failure_count
        : 0;
    const successCount =
      typeof json.success_count === 'number' && Number.isFinite(json.success_count)
        ? json.success_count
        : null;

    if (!json.success || failureCount > 0 || (successCount !== null && successCount < 1)) {
      return {
        ok: false,
        errorCode: 'SPLUNK_ES_MUTATION_REJECTED_BY_REMOTE',
        errorMessage:
          'Splunk ES /services/notable_update reported an unsuccessful or partial notable update.',
        httpStatus: 422,
      };
    }

    return { ok: true };
  }

  private validateEs8FindingMutationResponse(
    json: Record<string, unknown> | null,
    jsonParseError: boolean,
    expectedFindingId: string
  ):
    | {
        readonly ok: true;
        readonly observedAfter: SplunkEsMutationStateSnapshot | null;
      }
    | {
        readonly ok: false;
        readonly errorCode: string;
        readonly errorMessage: string;
        readonly httpStatus: number;
      } {
    if (jsonParseError || !json || typeof json !== 'object' || Array.isArray(json)) {
      return {
        ok: false,
        errorCode: 'SPLUNK_ES_MALFORMED_RESPONSE',
        errorMessage:
          'Splunk ES 8.x Mission Control finding update returned malformed JSON.',
        httpStatus: 502,
      };
    }

    if (Object.keys(json).length === 0) {
      return {
        ok: false,
        errorCode: 'SPLUNK_ES_MALFORMED_RESPONSE',
        errorMessage:
          'Splunk ES 8.x Mission Control finding update returned empty JSON object `{}`; refusing to assume success.',
        httpStatus: 502,
      };
    }

    if (
      json.success === false ||
      typeof json.error === 'string' ||
      (typeof json.code === 'string' && /^MC_/i.test(json.code))
    ) {
      return {
        ok: false,
        errorCode: 'SPLUNK_ES_MUTATION_REJECTED_BY_REMOTE',
        errorMessage:
          'Splunk ES 8.x Mission Control rejected the finding update payload.',
        httpStatus: 422,
      };
    }

    // Unwrap common Mission Control response envelopes (`finding`, `data`, `item`, or top-level)
    let payload: Record<string, unknown> = json;
    for (const wrapper of ['finding', 'data', 'item'] as const) {
      const candidate = json[wrapper];
      if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
        payload = candidate as Record<string, unknown>;
        break;
      }
    }

    const returnedId = pickSafeString(payload, ['id', 'finding_id', 'event_id'], 180);
    if (returnedId && returnedId !== expectedFindingId) {
      return {
        ok: false,
        errorCode: 'SPLUNK_ES_MALFORMED_RESPONSE',
        errorMessage:
          'Splunk ES 8.x Mission Control returned a mismatched finding identifier; refusing to assume success.',
        httpStatus: 502,
      };
    }

    const status = pickSafeString(payload, ['status_label', 'status'], 64);
    const statusId = pickSafeString(payload, ['status_id', 'status'], 64);
    const urgency = pickSafeString(payload, ['urgency'], 32);
    const owner = pickSafeString(payload, ['owner', 'assignee'], 128);
    const disposition = pickSafeString(payload, ['disposition_label', 'disposition'], 128);
    const updatedAt = pickSafeString(payload, ['updated_at', 'update_time'], 64);

    if (!returnedId && !status && !urgency && !owner && !disposition && !updatedAt) {
      return {
        ok: false,
        errorCode: 'SPLUNK_ES_MALFORMED_RESPONSE',
        errorMessage:
          'Splunk ES 8.x Mission Control finding update response lacked recognizable finding confirmation fields.',
        httpStatus: 502,
      };
    }

    return {
      ok: true,
      observedAfter: Object.freeze({
        status,
        statusId,
        urgency,
        owner,
        disposition,
      }),
    };
  }
}
