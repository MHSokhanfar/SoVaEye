import type { AuditLogService, AuditOutcome } from '../../../ops/auditLog.ts';
import {
  scrubSplunkSecrets,
  scrubSplunkSecretsInObject,
} from '../splunkSecurity.ts';
import { SplunkIntegrationError } from '../types.ts';
import type { SplunkEsInvestigationService } from './splunkEsInvestigationService.ts';
import {
  computeMutationRequestFingerprint,
  type SplunkEsMutationLedger,
} from './splunkEsMutationLedger.ts';
import {
  assertOperationalIntegrationPosture,
  pickSafeString,
  throwOnNonOkRestResponse,
} from './splunkEsReadHelpers.ts';
import type { SplunkEsRepository } from './splunkEsRepository.ts';
import type { SplunkEsRestClient } from './splunkEsRestClient.ts';
import { validateSplunkEsInvestigationId } from './splunkEsSecurity.ts';
import {
  SplunkEsError,
  type SplunkEs8InvestigationMutationChanges,
  type SplunkEsInvestigationMutationDetailResponse,
  type SplunkEsInvestigationMutationInput,
  type SplunkEsMutationExecutionResult,
  type SplunkEsMutationListQuery,
  type SplunkEsMutationListResponse,
  type SplunkEsMutationRecord,
  type SplunkEsMutationStateSnapshot,
  type SplunkEsNormalizedInvestigation,
} from './types.ts';

const ES8_MC_INVESTIGATIONS_BASE_PATH =
  '/servicesNS/nobody/missioncontrol/public/v2/investigations';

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
const SAFE_SENSITIVITY_PATTERN = /^[A-Za-z0-9._: -]{1,64}$/;
const ES8_VERSION_PATTERN = /^8\.\d+(?:\.\d+)?/;

const ALLOWED_INVESTIGATION_EXPECTED_STATE_KEYS = new Set([
  'status',
  'owner',
  'urgency',
  'disposition',
  'sensitivity',
  'updatedAt',
]);

const ALLOWED_INVESTIGATION_CHANGE_KEYS = new Set([
  'status',
  'owner',
  'urgency',
  'disposition',
  'sensitivity',
]);

const PROHIBITED_INVESTIGATION_CLIENT_KEYS = new Set([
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
  'cmd',
  'exec',
  'script',
  'apipath',
  'api_path',
  'endpointurl',
  'endpoint_url',
  'comment',
  'comments',
  'note',
  'notes',
  'title',
  'content',
  'name',
  'description',
  'files',
  'attachments',
  'finding_ids',
  'findingids',
  'findings',
  'ids',
  'bulk',
  'batch',
  'delete',
  'archive',
  'unarchive',
  '__proto__',
  'constructor',
  'prototype',
]);

/**
 * Canonical Splunk ES 8.x Mission Control investigation status lifecycle transitions.
 * Keys are normalized lowercase strings with hyphens/underscores folded to single spaces.
 */
const CANONICAL_INVESTIGATION_TRANSITIONS: Readonly<
  Record<string, ReadonlySet<string>>
> = Object.freeze({
  new: new Set(['in progress', 'pending', 'resolved', 'closed']),
  'in progress': new Set(['pending', 'resolved', 'closed']),
  pending: new Set(['in progress', 'resolved', 'closed']),
  resolved: new Set(['in progress', 'closed']),
  closed: new Set(['in progress']),
});

const KNOWN_CANONICAL_INVESTIGATION_STATUSES = new Set(
  Object.keys(CANONICAL_INVESTIGATION_TRANSITIONS)
);

export interface SplunkEsInvestigationMutationServiceOptions {
  readonly repository: SplunkEsRepository;
  readonly restClient: SplunkEsRestClient;
  readonly ledger: SplunkEsMutationLedger;
  readonly investigationService: SplunkEsInvestigationService;
  readonly auditLog: AuditLogService;
  /**
   * Fail-closed deferred-write gate: MUST remain `false` (default) in production until
   * live Splunk ES 8.x tenant validation is completed and explicitly authorized by the
   * Product Owner. Only enabled in automated Stage E3-D5C test harnesses.
   */
  readonly allowDeferredWriteForTesting?: boolean;
}

export function normalizeInvestigationStatusKey(
  raw: string | null | undefined
): string | null {
  if (typeof raw !== 'string') return null;
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ');
  return cleaned.length > 0 ? cleaned : null;
}

function normalizeComparableValue(val: string | null | undefined): string | null {
  if (val === null || val === undefined) return null;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed.toLowerCase() : null;
}

function validateIdempotencyKey(rawKey: unknown): string {
  if (typeof rawKey !== 'string' || rawKey.trim().length === 0) {
    throw new SplunkEsError(
      'SPLUNK_ES_IDEMPOTENCY_KEY_REQUIRED',
      400,
      'A valid Idempotency-Key header (8-128 safe characters) is required for every Splunk ES investigation mutation.',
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

/**
 * Pure validator for Stage E3-D5C `expectedState` pre-mutation drift snapshot.
 */
export function validateInvestigationExpectedState(
  raw: unknown
): SplunkEsMutationStateSnapshot {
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
      '"expectedState" must include at least one current investigation triage field (status, owner, urgency, disposition, sensitivity, or updatedAt).',
      { category: 'invalid_request' }
    );
  }

  const normalized: Record<string, string | null> = {};
  for (const key of keys) {
    if (PROHIBITED_INVESTIGATION_CLIENT_KEYS.has(key.toLowerCase())) {
      throw new SplunkEsError(
        'SPLUNK_ES_PROHIBITED_MUTATION_FIELD',
        403,
        `Field "${key}" is prohibited in investigation expectedState.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (!ALLOWED_INVESTIGATION_EXPECTED_STATE_KEYS.has(key)) {
      throw new SplunkEsError(
        'SPLUNK_ES_EXPECTED_STATE_INVALID',
        400,
        `Unexpected field "${key}" is not allowed in investigation "expectedState".`,
        { category: 'invalid_request' }
      );
    }
    const val = obj[key];
    if (val === null) {
      normalized[key] = null;
    } else if (typeof val === 'string') {
      const trimmed = val.trim();
      if (
        trimmed.length === 0 ||
        trimmed.length > 128 ||
        /[\r\n\0]/.test(trimmed)
      ) {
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

/**
 * Pure validator for Stage E3-D5C ES 8.x Investigation writable triage fields.
 * Strictly allowlists `{ status, owner, urgency, disposition, sensitivity }` ONLY.
 */
export function validateInvestigationMutationChanges(
  raw: unknown
): Readonly<Record<string, string>> & SplunkEs8InvestigationMutationChanges {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new SplunkEsError(
      'SPLUNK_ES_MUTATION_CHANGES_INVALID',
      400,
      'A non-empty "changes" object is required for investigation triage mutation.',
      { category: 'invalid_request' }
    );
  }

  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length === 0) {
    throw new SplunkEsError(
      'SPLUNK_ES_MUTATION_EMPTY_CHANGES',
      400,
      '"changes" must include at least one allowlisted investigation triage field (status, owner, urgency, disposition, or sensitivity).',
      { category: 'invalid_request' }
    );
  }

  const out: Record<string, string> = {};
  for (const key of keys) {
    if (PROHIBITED_INVESTIGATION_CLIENT_KEYS.has(key.toLowerCase())) {
      throw new SplunkEsError(
        'SPLUNK_ES_PROHIBITED_MUTATION_FIELD',
        403,
        `Field "${key}" is strictly prohibited in ES 8.x investigation triage updates.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (!ALLOWED_INVESTIGATION_CHANGE_KEYS.has(key)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_FIELD_NOT_ALLOWED',
        400,
        `Field "${key}" is not in the allowlisted ES 8.x investigation triage fields (status, owner, urgency, disposition, sensitivity).`,
        { category: 'invalid_request' }
      );
    }

    const val = obj[key];
    if (typeof val !== 'string' || val.trim().length === 0 || /[\r\n\0]/.test(val)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        `Field "${key}" must be a non-empty single-line string (nested objects/arrays are rejected).`,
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
          'Investigation urgency must be one of: informational, low, medium, high, critical.',
          { category: 'invalid_request' }
        );
      }
      out.urgency = lower;
    } else if (key === 'status') {
      if (!SAFE_STATUS_PATTERN.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Investigation status contains unsupported characters.',
          { category: 'invalid_request' }
        );
      }
      out.status = trimmed;
    } else if (key === 'owner') {
      if (!SAFE_OWNER_PATTERN.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Investigation owner contains unsupported characters.',
          { category: 'invalid_request' }
        );
      }
      out.owner = trimmed;
    } else if (key === 'disposition') {
      if (!SAFE_DISPOSITION_PATTERN.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Investigation disposition contains unsupported characters.',
          { category: 'invalid_request' }
        );
      }
      out.disposition = trimmed;
    } else if (key === 'sensitivity') {
      if (!SAFE_SENSITIVITY_PATTERN.test(trimmed)) {
        throw new SplunkEsError(
          'SPLUNK_ES_MUTATION_FIELD_INVALID',
          400,
          'Investigation sensitivity contains unsupported characters.',
          { category: 'invalid_request' }
        );
      }
      out.sensitivity = trimmed;
    }
  }

  return Object.freeze(out) as Readonly<Record<string, string>> &
    SplunkEs8InvestigationMutationChanges;
}

/**
 * Pure lifecycle transition validator for ES 8.x Mission Control investigation statuses.
 * Enforces forward/controlled triage transitions and requires an explicit reason to reopen
 * a Closed investigation back to In Progress.
 */
export function validateInvestigationLifecycleTransition(
  currentStatus: string | null | undefined,
  targetStatus: string,
  hasReason: boolean
): void {
  const targetKey = normalizeInvestigationStatusKey(targetStatus);
  if (!targetKey || !KNOWN_CANONICAL_INVESTIGATION_STATUSES.has(targetKey)) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_LIFECYCLE_TRANSITION',
      422,
      `Target investigation status "${targetStatus}" is not a recognized canonical Mission Control lifecycle state (New, In Progress, Pending, Resolved, Closed).`,
      { category: 'invalid_request' }
    );
  }

  const currentKey = normalizeInvestigationStatusKey(currentStatus);
  if (!currentKey) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_LIFECYCLE_TRANSITION',
      422,
      'Cannot validate investigation status transition because current remote investigation status is missing.',
      { category: 'invalid_request' }
    );
  }

  if (currentKey === targetKey) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_LIFECYCLE_TRANSITION',
      422,
      `Investigation is already in status "${currentStatus}"; redundant status transition rejected.`,
      { category: 'invalid_request' }
    );
  }

  const allowedTargets = CANONICAL_INVESTIGATION_TRANSITIONS[currentKey];
  if (!allowedTargets || !allowedTargets.has(targetKey)) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_LIFECYCLE_TRANSITION',
      422,
      `Lifecycle transition from "${currentStatus}" to "${targetStatus}" is prohibited for ES 8.x investigations.`,
      { category: 'invalid_request' }
    );
  }

  if (currentKey === 'closed' && targetKey === 'in progress' && !hasReason) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_LIFECYCLE_TRANSITION',
      422,
      'Reopening a Closed investigation to "In Progress" requires a non-empty audit "reason".',
      { category: 'invalid_request' }
    );
  }
}

/**
 * Extracts a strictly minimized triage snapshot from a normalized ES 8.x investigation.
 * Never retains free-text description, name, findingIds, notes, or arbitrary attributes.
 */
export function extractMinimizedInvestigationSnapshot(
  inv: SplunkEsNormalizedInvestigation
): SplunkEsMutationStateSnapshot {
  return Object.freeze({
    status: inv.status ?? null,
    owner: inv.owner ?? null,
    urgency: inv.urgency ?? null,
    disposition: inv.disposition ?? null,
    sensitivity: inv.sensitivity ?? null,
    updatedAt: inv.updatedAt ?? null,
  });
}

/**
 * Detects stale-state or concurrent modification drift between pre-read remote state and
 * caller-supplied `expectedState`.
 */
export function detectInvestigationStateDrift(
  liveState: SplunkEsMutationStateSnapshot,
  expectedState: SplunkEsMutationStateSnapshot
): readonly string[] {
  const drifted: string[] = [];
  const entries = Object.entries(expectedState) as Array<
    [keyof SplunkEsMutationStateSnapshot, string | null | undefined]
  >;

  for (const [field, expectedVal] of entries) {
    if (expectedVal === undefined) continue;
    const liveVal = liveState[field];

    if (field === 'status') {
      const normExp = normalizeInvestigationStatusKey(expectedVal);
      const normLive = normalizeInvestigationStatusKey(liveVal);
      if (normExp !== normLive) {
        drifted.push(field);
      }
      continue;
    }

    if (field === 'updatedAt') {
      const expStr = expectedVal === null ? null : expectedVal.trim();
      const liveStr =
        typeof liveVal === 'string' && liveVal.trim().length > 0
          ? liveVal.trim()
          : null;
      if (expStr !== liveStr) {
        drifted.push(field);
      }
      continue;
    }

    if (normalizeComparableValue(expectedVal) !== normalizeComparableValue(liveVal)) {
      drifted.push(field);
    }
  }

  return Object.freeze(drifted);
}

/**
 * Evaluates whether a read-back investigation state matches all requested triage changes.
 */
export function evaluateInvestigationReconciliation(
  liveState: SplunkEsMutationStateSnapshot,
  requestedChanges: Readonly<Record<string, string>>
): { readonly matched: boolean; readonly mismatchedFields: readonly string[] } {
  const mismatched: string[] = [];

  for (const [field, expectedTarget] of Object.entries(requestedChanges)) {
    const liveVal = liveState[field as keyof SplunkEsMutationStateSnapshot];
    if (field === 'status') {
      if (
        normalizeInvestigationStatusKey(liveVal) !==
        normalizeInvestigationStatusKey(expectedTarget)
      ) {
        mismatched.push(field);
      }
      continue;
    }
    if (
      normalizeComparableValue(liveVal) !==
      normalizeComparableValue(expectedTarget)
    ) {
      mismatched.push(field);
    }
  }

  return {
    matched: mismatched.length === 0,
    mismatchedFields: Object.freeze(mismatched),
  };
}

function extractAuthoritativeResponseSnapshot(
  rawJson: unknown
): SplunkEsMutationStateSnapshot | null {
  if (!rawJson || typeof rawJson !== 'object' || Array.isArray(rawJson)) {
    return null;
  }
  const root = rawJson as Record<string, unknown>;
  const obj =
    root.investigation &&
    typeof root.investigation === 'object' &&
    !Array.isArray(root.investigation)
      ? (root.investigation as Record<string, unknown>)
      : root;

  const status = pickSafeString(obj, ['status_label', 'status'], 64);
  const owner = pickSafeString(obj, ['owner', 'assignee'], 64);
  const urgency = pickSafeString(obj, ['urgency'], 32);
  const disposition = pickSafeString(
    obj,
    ['disposition_label', 'disposition'],
    64
  );
  const sensitivity = pickSafeString(obj, ['sensitivity'], 64);
  const updatedAt = pickSafeString(obj, ['updated_at', 'update_time'], 64);

  if (
    status === null &&
    owner === null &&
    urgency === null &&
    disposition === null &&
    sensitivity === null &&
    updatedAt === null
  ) {
    return null;
  }

  return Object.freeze({
    status,
    owner,
    urgency,
    disposition,
    sensitivity,
    updatedAt,
  });
}

function extractRemoteRequestId(
  headers: Readonly<Record<string, string>>
): string | null {
  for (const key of ['x-request-id', 'x-splunk-request-id', 'x-correlation-id']) {
    const val = headers[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return scrubSplunkSecrets(val.trim()).slice(0, 160);
    }
  }
  return null;
}

const STAGE_E3D5C_LIMITATIONS: readonly string[] = Object.freeze([
  'Single-investigation ES 8.x Mission Control Public v2 triage update (POST /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}) verified against official Splunk OpenAPI specification.',
  'Live Splunk ES 8.x On-Premises / Splunk Cloud tenant validation has NOT yet been completed; write capability remains deferred and disabled by default in production.',
  'Notes creation/editing, bulk investigation operations, investigation deletion, free-text description edits, and ES 7.x legacy investigation mutations are strictly prohibited.',
]);

/**
 * Stage E3-D5C Controlled Single-Investigation Triage Mutation Service (Splunk ES 8.x).
 *
 * Security & Reliability Guarantees:
 * - Fail-closed deferred gate (`allowDeferredWriteForTesting` defaults to `false`).
 * - Strictly ES 8.x Mission Control ONLY; ES 7.x legacy investigations always rejected (`422`).
 * - Single target per request; strict 5-field allowlist (`status`, `owner`, `urgency`, `disposition`, `sensitivity`).
 * - Authoritative pre-read (`GET /investigations/{id}`) + stale-state drift detection (`409`) +
 *   lifecycle transition enforcement (`422`).
 * - Persist-before-dispatch SQLite ledger (`v12`) with SHA-256 request fingerprints, atomic per-target
 *   concurrency claims, append-only `splunk_es_mutation_events`, zero automatic retries after uncertain
 *   dispatch, and bounded read-back reconciliation.
 * - Never reports success without an authoritative response or verified read-back.
 */
export class SplunkEsInvestigationMutationService {
  private readonly repository: SplunkEsRepository;
  private readonly restClient: SplunkEsRestClient;
  private readonly ledger: SplunkEsMutationLedger;
  private readonly investigationService: SplunkEsInvestigationService;
  private readonly auditLog: AuditLogService;
  readonly allowDeferredWriteForTesting: boolean;

  constructor(options: SplunkEsInvestigationMutationServiceOptions) {
    this.repository = options.repository;
    this.restClient = options.restClient;
    this.ledger = options.ledger;
    this.investigationService = options.investigationService;
    this.auditLog = options.auditLog;
    this.allowDeferredWriteForTesting =
      options.allowDeferredWriteForTesting === true;
  }

  private writeAudit(params: {
    readonly action: string;
    readonly outcome: AuditOutcome;
    readonly actorId: string | null;
    readonly correlationId: string | null;
    readonly integrationId: string;
    readonly metadata: Record<string, unknown>;
  }): void {
    this.auditLog.record({
      actorId: params.actorId,
      action: params.action,
      targetResource: `splunk_es_integration:${params.integrationId}`,
      outcome: params.outcome,
      correlationId: params.correlationId ?? null,
      metadata: scrubSplunkSecretsInObject(params.metadata) as Record<
        string,
        unknown
      >,
    });
  }

  private assertDeferredWriteGateOpen(
    integrationId: string,
    investigationId: string,
    actorId: string | null,
    correlationId: string | null
  ): void {
    if (!this.allowDeferredWriteForTesting) {
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.deferred_blocked',
        outcome: 'denied',
        actorId,
        correlationId,
        integrationId,
        metadata: {
          investigationId: scrubSplunkSecrets(String(investigationId || '')).slice(
            0,
            128
          ),
          reason:
            'mission_control_investigation_update capability is deferred and disabled pending live Splunk ES 8.x tenant verification.',
        },
      });
      throw new SplunkEsError(
        'SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED',
        422,
        'Splunk ES 8.x Mission Control investigation triage mutation capability is deferred and disabled pending live Splunk ES 8.x tenant verification.',
        { category: 'endpoint_blocked' }
      );
    }
  }

  /**
   * Executes a controlled, idempotent, single-investigation triage update on an ES 8.x
   * Mission Control integration.
   */
  async mutateInvestigation(
    integrationId: string,
    rawInvestigationId: string,
    input: SplunkEsInvestigationMutationInput,
    actorId: string | null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsMutationExecutionResult> {
    // 1. Fail-closed deferred-write gate FIRST (zero DB mutations or outbound calls when disabled)
    this.assertDeferredWriteGateOpen(
      integrationId,
      rawInvestigationId,
      actorId,
      correlationId
    );

    // 2. Strict single-target ID, idempotency key, expectedState, changes, and reason validation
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

    const idempotencyKey = validateIdempotencyKey(input.idempotencyKey);
    const expectedState = validateInvestigationExpectedState(input.expectedState);
    const changes = validateInvestigationMutationChanges(input.changes);
    const reason = validateOptionalReason(input.reason);

    // 3. Enforce verified ES 8.x operational posture (ES 7.x & untested fail closed)
    const integrationRecord = this.repository.getById(integrationId);
    const posture = assertOperationalIntegrationPosture(
      integrationRecord,
      integrationId,
      'es_8x',
      'mission_control_investigations_read'
    );

    if (
      posture.record.detectedVersion &&
      !ES8_VERSION_PATTERN.test(posture.record.detectedVersion)
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_VERSION_FAMILY_MISMATCH',
        422,
        `Detected Splunk ES version "${posture.record.detectedVersion}" is not verified as ES 8.x.`,
        { category: 'endpoint_blocked' }
      );
    }

    // 4. Compute deterministic SHA-256 request fingerprint and atomically claim intent
    const requestFingerprint = computeMutationRequestFingerprint({
      integrationId: posture.record.id,
      targetType: 'investigation',
      targetId: investigationId,
      expectedState,
      changes,
    });

    const effectiveActor = actorId ?? 'system';
    const effectiveCorr = correlationId ?? idempotencyKey;

    const claim = this.ledger.claimExclusiveTargetOrGet({
      integrationId: posture.record.id,
      idempotencyKey,
      requestFingerprint,
      targetType: 'investigation',
      targetId: investigationId,
      adapterId: posture.adapter,
      operationId: 'es_mc_investigation_update_post',
      actorId: effectiveActor,
      correlationId: effectiveCorr,
      reason,
      requestedChanges: changes,
      expectedState,
    });

    if (claim.outcome === 'conflict') {
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.idempotency_conflict',
        outcome: 'denied',
        actorId,
        correlationId: effectiveCorr,
        integrationId: posture.record.id,
        metadata: {
          investigationId,
          idempotencyKey,
          existingMutationId: claim.record.id,
        },
      });
      throw new SplunkEsError(
        'SPLUNK_ES_IDEMPOTENCY_CONFLICT',
        409,
        'Idempotency-Key was already used with a different investigation target, expectedState, or change payload.',
        { category: 'invalid_request' }
      );
    }

    if (claim.outcome === 'target_in_flight') {
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.concurrency_conflict',
        outcome: 'denied',
        actorId,
        correlationId: effectiveCorr,
        integrationId: posture.record.id,
        metadata: {
          investigationId,
          conflictingMutationId: claim.conflictingRecord.id,
          conflictingStatus: claim.conflictingRecord.status,
        },
      });
      throw new SplunkEsError(
        'SPLUNK_ES_TARGET_MUTATION_CONFLICT',
        409,
        `Another mutation (${claim.conflictingRecord.id}) is currently in flight for investigation "${investigationId}".`,
        { category: 'concurrency_limited' }
      );
    }

    if (claim.outcome === 'existing') {
      return this.handleExistingIdempotentClaim(
        claim.record,
        actorId,
        effectiveCorr,
        options.signal
      );
    }

    let mutation = claim.record;

    // 5. Authoritative pre-read (GET /investigations/{id}) BEFORE any write dispatch
    let beforeState: SplunkEsMutationStateSnapshot;
    try {
      const detail = await this.investigationService.getInvestigationDetail(
        posture.record.id,
        investigationId,
        { signal: options.signal }
      );
      beforeState = extractMinimizedInvestigationSnapshot(detail.investigation);
      mutation = this.ledger.saveBeforeState(mutation.id, beforeState);
      this.ledger.appendEvent({
        mutation,
        eventType: 'before_state_captured',
        fromStatus: 'pending',
        toStatus: 'pending',
        actorId: effectiveActor,
        correlationId: effectiveCorr,
        summary: 'Captured minimized pre-mutation investigation state via authoritative GET.',
        metadata: { beforeState },
      });
    } catch (err) {
      const statusCode =
        err instanceof SplunkEsError ? err.statusCode : 502;
      const errCode =
        err instanceof SplunkEsError
          ? err.code
          : 'SPLUNK_ES_PREREAD_FAILED';
      const errMsg = scrubSplunkSecrets(
        err instanceof Error ? err.message : String(err)
      );

      if (statusCode === 404) {
        mutation = this.ledger.markRejected(mutation.id, {
          errorCode: errCode,
          errorMessage: errMsg,
        });
        this.ledger.appendEvent({
          mutation,
          eventType: 'rejected',
          fromStatus: 'pending',
          toStatus: 'rejected',
          actorId: effectiveActor,
          correlationId: effectiveCorr,
          summary: `Pre-read rejected: ${errMsg}`,
          metadata: { errorCode: errCode },
        });
      } else {
        mutation = this.ledger.markFailed(mutation.id, {
          errorCode: errCode,
          errorMessage: errMsg,
          remoteHttpStatus:
            err instanceof SplunkEsError ? err.remoteHttpStatus : null,
        });
        this.ledger.appendEvent({
          mutation,
          eventType: 'failed',
          fromStatus: 'pending',
          toStatus: 'failed',
          actorId: effectiveActor,
          correlationId: effectiveCorr,
          summary: `Pre-read failed prior to dispatch: ${errMsg}`,
          metadata: { errorCode: errCode },
        });
      }

      this.writeAudit({
        action: 'splunk_es.investigation.mutation.failed',
        outcome: 'failure',
        actorId,
        correlationId: effectiveCorr,
        integrationId: posture.record.id,
        metadata: {
          mutationId: mutation.id,
          investigationId,
          phase: 'pre_read',
          errorCode: errCode,
        },
      });
      throw err;
    }

    // 6. Stale-state / concurrent modification drift check
    const driftedFields = detectInvestigationStateDrift(
      beforeState,
      expectedState
    );
    if (driftedFields.length > 0) {
      const msg = `Remote investigation "${investigationId}" state drifted on field(s): ${driftedFields.join(', ')}. Refresh and retry with updated expectedState.`;
      mutation = this.ledger.markRejected(mutation.id, {
        errorCode: 'SPLUNK_ES_STALE_STATE_CONFLICT',
        errorMessage: msg,
        beforeState,
      });
      this.ledger.appendEvent({
        mutation,
        eventType: 'rejected',
        fromStatus: 'pending',
        toStatus: 'rejected',
        actorId: effectiveActor,
        correlationId: effectiveCorr,
        summary: msg,
        metadata: { driftedFields, beforeState },
      });
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.rejected',
        outcome: 'denied',
        actorId,
        correlationId: effectiveCorr,
        integrationId: posture.record.id,
        metadata: {
          mutationId: mutation.id,
          investigationId,
          errorCode: 'SPLUNK_ES_STALE_STATE_CONFLICT',
          driftedFields,
          beforeState,
        },
      });
      throw new SplunkEsError('SPLUNK_ES_STALE_STATE_CONFLICT', 409, msg, {
        category: 'invalid_request',
      });
    }

    // 7. Lifecycle transition validation (when status change is requested)
    if (changes.status !== undefined) {
      try {
        validateInvestigationLifecycleTransition(
          beforeState.status,
          changes.status,
          Boolean(reason)
        );
      } catch (err) {
        const errCode =
          err instanceof SplunkEsError
            ? err.code
            : 'SPLUNK_ES_INVALID_LIFECYCLE_TRANSITION';
        const errMsg = scrubSplunkSecrets(
          err instanceof Error ? err.message : String(err)
        );
        mutation = this.ledger.markRejected(mutation.id, {
          errorCode: errCode,
          errorMessage: errMsg,
          beforeState,
        });
        this.ledger.appendEvent({
          mutation,
          eventType: 'rejected',
          fromStatus: 'pending',
          toStatus: 'rejected',
          actorId: effectiveActor,
          correlationId: effectiveCorr,
          summary: errMsg,
          metadata: {
            errorCode: errCode,
            currentStatus: beforeState.status,
            requestedStatus: changes.status,
          },
        });
        this.writeAudit({
          action: 'splunk_es.investigation.mutation.rejected',
          outcome: 'denied',
          actorId,
          correlationId: effectiveCorr,
          integrationId: posture.record.id,
          metadata: {
            mutationId: mutation.id,
            investigationId,
            errorCode: errCode,
            currentStatus: beforeState.status,
            requestedStatus: changes.status,
          },
        });
        throw err;
      }
    }

    // 8. Persist 'dispatched' intent BEFORE bytes leave SoVaEye
    mutation = this.ledger.markDispatched(mutation.id);
    this.ledger.appendEvent({
      mutation,
      eventType: 'dispatched',
      fromStatus: 'pending',
      toStatus: 'dispatched',
      actorId: effectiveActor,
      correlationId: effectiveCorr,
      summary: 'Persisted dispatched intent prior to outbound POST /public/v2/investigations/{id}.',
      metadata: { changeKeys: Object.keys(changes).sort() },
    });

    // 9. Single outbound POST via verified Stage E3-D5C transport (ZERO automatic retries)
    const canonicalBody = JSON.stringify(changes);
    let restRes;
    try {
      restRes = await this.restClient.executeInvestigationMutationRequest({
        integrationId: posture.record.id,
        operationId: 'es_mc_investigation_update_post',
        apiPath: `${ES8_MC_INVESTIGATIONS_BASE_PATH}/${investigationId}`,
        method: 'POST',
        body: canonicalBody,
        contentType: 'application/json',
        liveVerifiedWriteGateOpen: this.allowDeferredWriteForTesting,
        signal: options.signal,
      });
    } catch (err) {
      if (err instanceof SplunkEsError && err.dispatchedUncertain) {
        const errMsg = scrubSplunkSecrets(err.message);
        mutation = this.ledger.markUncertainTimeout(mutation.id, {
          errorCode: err.code,
          errorMessage: errMsg,
          remoteHttpStatus: err.remoteHttpStatus,
        });
        this.ledger.appendEvent({
          mutation,
          eventType: 'uncertain_timeout',
          fromStatus: 'dispatched',
          toStatus: 'uncertain_timeout',
          actorId: effectiveActor,
          correlationId: effectiveCorr,
          summary: errMsg,
          metadata: { errorCode: err.code },
        });
        this.writeAudit({
          action: 'splunk_es.investigation.mutation.uncertain_timeout',
          outcome: 'failure',
          actorId,
          correlationId: effectiveCorr,
          integrationId: posture.record.id,
          metadata: {
            mutationId: mutation.id,
            investigationId,
            errorCode: err.code,
          },
        });
        return this.reconcileExistingRecord(
          mutation,
          actorId,
          effectiveCorr,
          options.signal,
          false
        );
      }

      const errCode =
        err instanceof SplunkEsError ? err.code : 'SPLUNK_ES_MUTATION_FAILED';
      const errMsg = scrubSplunkSecrets(
        err instanceof Error ? err.message : String(err)
      );
      mutation = this.ledger.markFailed(mutation.id, {
        errorCode: errCode,
        errorMessage: errMsg,
        remoteHttpStatus:
          err instanceof SplunkEsError ? err.remoteHttpStatus : null,
      });
      this.ledger.appendEvent({
        mutation,
        eventType: 'failed',
        fromStatus: 'dispatched',
        toStatus: 'failed',
        actorId: effectiveActor,
        correlationId: effectiveCorr,
        summary: errMsg,
        metadata: { errorCode: errCode },
      });
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.failed',
        outcome: 'failure',
        actorId,
        correlationId: effectiveCorr,
        integrationId: posture.record.id,
        metadata: {
          mutationId: mutation.id,
          investigationId,
          errorCode: errCode,
        },
      });
      throw err;
    }

    const remoteRequestId = extractRemoteRequestId(restRes.headers);

    // Treat upstream HTTP 504 as post-dispatch uncertain timeout (NEVER auto-retry)
    if (restRes.status === 504) {
      const msg =
        'Splunk ES returned HTTP 504 Gateway Timeout after investigation mutation dispatch; performing read-back reconciliation only.';
      mutation = this.ledger.markUncertainTimeout(mutation.id, {
        errorCode: 'SPLUNK_ES_TIMEOUT',
        errorMessage: msg,
        remoteHttpStatus: 504,
      });
      this.ledger.appendEvent({
        mutation,
        eventType: 'uncertain_timeout',
        fromStatus: 'dispatched',
        toStatus: 'uncertain_timeout',
        actorId: effectiveActor,
        correlationId: effectiveCorr,
        summary: msg,
        metadata: { remoteHttpStatus: 504 },
      });
      return this.reconcileExistingRecord(
        mutation,
        actorId,
        effectiveCorr,
        options.signal,
        false
      );
    }

    if (!restRes.ok) {
      let mappedErr: SplunkEsError;
      try {
        throwOnNonOkRestResponse(
          restRes,
          'ES 8.x Mission Control investigation triage update'
        );
        mappedErr = new SplunkEsError(
          'SPLUNK_ES_MUTATION_FAILED',
          502,
          'Splunk ES investigation mutation returned non-OK status.',
          { category: 'remote_unavailable', remoteHttpStatus: restRes.status }
        );
      } catch (e) {
        mappedErr =
          e instanceof SplunkEsError
            ? e
            : new SplunkEsError(
                'SPLUNK_ES_MUTATION_FAILED',
                502,
                scrubSplunkSecrets(String(e)),
                { category: 'remote_unavailable', remoteHttpStatus: restRes.status }
              );
      }

      mutation = this.ledger.markFailed(mutation.id, {
        errorCode: mappedErr.code,
        errorMessage: mappedErr.message,
        remoteHttpStatus: restRes.status,
        remoteRequestId,
      });
      this.ledger.appendEvent({
        mutation,
        eventType: 'failed',
        fromStatus: 'dispatched',
        toStatus: 'failed',
        actorId: effectiveActor,
        correlationId: effectiveCorr,
        summary: mappedErr.message,
        metadata: {
          errorCode: mappedErr.code,
          remoteHttpStatus: restRes.status,
        },
      });
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.failed',
        outcome: 'failure',
        actorId,
        correlationId: effectiveCorr,
        integrationId: posture.record.id,
        metadata: {
          mutationId: mutation.id,
          investigationId,
          errorCode: mappedErr.code,
          remoteHttpStatus: restRes.status,
        },
      });
      throw mappedErr;
    }

    // 10. NEVER claim success without an authoritative response OR verified read-back
    const responseSnapshot = restRes.jsonParseError
      ? null
      : extractAuthoritativeResponseSnapshot(restRes.json);

    if (
      responseSnapshot &&
      evaluateInvestigationReconciliation(responseSnapshot, changes).matched
    ) {
      mutation = this.ledger.markSucceeded(mutation.id, {
        afterState: responseSnapshot,
        remoteHttpStatus: restRes.status,
        remoteRequestId,
      });
      this.ledger.appendEvent({
        mutation,
        eventType: 'succeeded',
        fromStatus: 'dispatched',
        toStatus: 'succeeded',
        actorId: effectiveActor,
        correlationId: effectiveCorr,
        summary: 'Authoritative 2xx response confirmed all requested investigation changes.',
        metadata: {
          remoteHttpStatus: restRes.status,
          beforeState,
          afterState: responseSnapshot,
        },
      });
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.succeeded',
        outcome: 'success',
        actorId,
        correlationId: effectiveCorr,
        integrationId: posture.record.id,
        metadata: {
          mutationId: mutation.id,
          investigationId,
          beforeState,
          afterState: responseSnapshot,
          remoteHttpStatus: restRes.status,
          verifiedVia: 'authoritative_response',
        },
      });

      return {
        httpStatus: 200,
        mutation,
        idempotentReplay: false,
        reconciliationRequired: false,
        limitations: STAGE_E3D5C_LIMITATIONS,
      };
    }

    // Response body did not authoritatively confirm updated fields -> run 1 bounded read-back
    try {
      const verifiedDetail =
        await this.investigationService.getInvestigationDetail(
          posture.record.id,
          investigationId,
          { signal: options.signal }
        );
      const verifiedSnapshot = extractMinimizedInvestigationSnapshot(
        verifiedDetail.investigation
      );
      const check = evaluateInvestigationReconciliation(
        verifiedSnapshot,
        changes
      );
      if (check.matched) {
        mutation = this.ledger.markSucceeded(mutation.id, {
          afterState: verifiedSnapshot,
          remoteHttpStatus: restRes.status,
          remoteRequestId,
        });
        this.ledger.appendEvent({
          mutation,
          eventType: 'succeeded',
          fromStatus: 'dispatched',
          toStatus: 'succeeded',
          actorId: effectiveActor,
          correlationId: effectiveCorr,
          summary: 'Bounded read-back GET confirmed all requested investigation changes after 2xx POST.',
          metadata: {
            remoteHttpStatus: restRes.status,
            beforeState,
            afterState: verifiedSnapshot,
          },
        });
        this.writeAudit({
          action: 'splunk_es.investigation.mutation.succeeded',
          outcome: 'success',
          actorId,
          correlationId: effectiveCorr,
          integrationId: posture.record.id,
          metadata: {
            mutationId: mutation.id,
            investigationId,
            beforeState,
            afterState: verifiedSnapshot,
            remoteHttpStatus: restRes.status,
            verifiedVia: 'read_back_verification',
          },
        });
        return {
          httpStatus: 200,
          mutation,
          idempotentReplay: false,
          reconciliationRequired: false,
          limitations: STAGE_E3D5C_LIMITATIONS,
        };
      }

      const summary = `POST returned HTTP ${restRes.status} without authoritative confirmation; read-back still mismatched on field(s): ${check.mismatchedFields.join(', ')}. Automatic write retry is prohibited.`;
      mutation = this.ledger.markReconciliationRequired(mutation.id, {
        summary,
        observedState: verifiedSnapshot,
      });
      this.ledger.appendEvent({
        mutation,
        eventType: 'reconciliation_required',
        fromStatus: 'dispatched',
        toStatus: 'reconciliation_required',
        actorId: effectiveActor,
        correlationId: effectiveCorr,
        summary,
        metadata: {
          mismatchedFields: check.mismatchedFields,
          observedState: verifiedSnapshot,
        },
      });
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.reconciliation_unresolved',
        outcome: 'failure',
        actorId,
        correlationId: effectiveCorr,
        integrationId: posture.record.id,
        metadata: {
          mutationId: mutation.id,
          investigationId,
          mismatchedFields: check.mismatchedFields,
        },
      });
      return {
        httpStatus: 202,
        mutation,
        idempotentReplay: false,
        reconciliationRequired: true,
        limitations: STAGE_E3D5C_LIMITATIONS,
      };
    } catch (readBackErr) {
      const code =
        readBackErr instanceof SplunkEsError
          ? readBackErr.code
          : 'READ_BACK_FAILED';
      const summary = `POST returned HTTP ${restRes.status} with non-authoritative body and verification read-back failed (${code}); automatic retry is prohibited.`;
      mutation = this.ledger.markReconciliationRequired(mutation.id, {
        summary,
      });
      this.ledger.appendEvent({
        mutation,
        eventType: 'reconciliation_required',
        fromStatus: 'dispatched',
        toStatus: 'reconciliation_required',
        actorId: effectiveActor,
        correlationId: effectiveCorr,
        summary,
        metadata: { readBackErrorCode: code },
      });
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.reconciliation_unresolved',
        outcome: 'failure',
        actorId,
        correlationId: effectiveCorr,
        integrationId: posture.record.id,
        metadata: {
          mutationId: mutation.id,
          investigationId,
          readBackErrorCode: code,
        },
      });
      return {
        httpStatus: 202,
        mutation,
        idempotentReplay: false,
        reconciliationRequired: true,
        limitations: STAGE_E3D5C_LIMITATIONS,
      };
    }
  }

  /**
   * Explicit bounded read-back reconciliation for an investigation mutation in
   * `uncertain_timeout` or `reconciliation_required` state (e.g. after timeout or server restart).
   * Strictly read-only (GET /investigations/{id}) — NEVER retries the write POST.
   */
  async reconcileInvestigationMutation(
    integrationId: string,
    rawInvestigationId: string,
    mutationId: string,
    actorId: string | null,
    correlationId: string | null = null,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsMutationExecutionResult> {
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

    const record = this.ledger.getById(integrationId, mutationId);
    if (
      !record ||
      record.targetType !== 'investigation' ||
      record.targetId !== investigationId
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_NOT_FOUND',
        404,
        `Investigation mutation "${mutationId}" was not found for investigation "${investigationId}".`,
        { category: 'not_found' }
      );
    }

    if (record.status === 'succeeded' || record.status === 'reconciled') {
      return {
        httpStatus: 200,
        mutation: record,
        idempotentReplay: true,
        reconciliationRequired: false,
        limitations: STAGE_E3D5C_LIMITATIONS,
      };
    }

    if (
      record.status !== 'uncertain_timeout' &&
      record.status !== 'reconciliation_required'
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_RECONCILIATION_NOT_APPLICABLE',
        409,
        `Investigation mutation "${mutationId}" is in status "${record.status}" and does not require reconciliation.`,
        { category: 'invalid_request' }
      );
    }

    return this.reconcileExistingRecord(
      record,
      actorId,
      correlationId ?? record.correlationId,
      options.signal,
      true
    );
  }

  listInvestigationMutations(
    integrationId: string,
    rawInvestigationId: string,
    query: Omit<SplunkEsMutationListQuery, 'targetType' | 'targetId'> = {}
  ): SplunkEsMutationListResponse {
    const rec = this.repository.getById(integrationId);
    if (!rec) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${integrationId}" was not found.`,
        { category: 'not_found' }
      );
    }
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
    return this.ledger.list(rec.id, {
      ...query,
      targetType: 'investigation',
      targetId: investigationId,
    });
  }

  getInvestigationMutationDetail(
    integrationId: string,
    rawInvestigationId: string,
    mutationId: string
  ): SplunkEsInvestigationMutationDetailResponse {
    const rec = this.repository.getById(integrationId);
    if (!rec) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${integrationId}" was not found.`,
        { category: 'not_found' }
      );
    }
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
    const mutation = this.ledger.getById(rec.id, mutationId);
    if (
      !mutation ||
      mutation.targetType !== 'investigation' ||
      mutation.targetId !== investigationId
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_NOT_FOUND',
        404,
        `Investigation mutation "${mutationId}" was not found for investigation "${investigationId}".`,
        { category: 'not_found' }
      );
    }
    const events = this.ledger.listEvents(rec.id, mutation.id);
    return { mutation, events };
  }

  private async handleExistingIdempotentClaim(
    existing: SplunkEsMutationRecord,
    actorId: string | null,
    correlationId: string,
    signal?: AbortSignal
  ): Promise<SplunkEsMutationExecutionResult> {
    if (existing.status === 'succeeded' || existing.status === 'reconciled') {
      return {
        httpStatus: 200,
        mutation: existing,
        idempotentReplay: true,
        reconciliationRequired: false,
        limitations: STAGE_E3D5C_LIMITATIONS,
      };
    }

    if (existing.status === 'pending' || existing.status === 'dispatched') {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_IN_PROGRESS',
        409,
        `Investigation mutation "${existing.id}" for this Idempotency-Key is currently in progress (${existing.status}).`,
        { category: 'concurrency_limited' }
      );
    }

    if (
      existing.status === 'uncertain_timeout' ||
      existing.status === 'reconciliation_required'
    ) {
      return this.reconcileExistingRecord(
        existing,
        actorId,
        correlationId,
        signal,
        true
      );
    }

    if (existing.status === 'rejected') {
      const code = existing.errorCode ?? 'SPLUNK_ES_MUTATION_REJECTED';
      const statusCode =
        code === 'SPLUNK_ES_STALE_STATE_CONFLICT'
          ? 409
          : code === 'SPLUNK_ES_INVALID_LIFECYCLE_TRANSITION'
            ? 422
            : 400;
      throw new SplunkEsError(
        code,
        statusCode,
        existing.errorMessage ??
          'Previous mutation attempt with this Idempotency-Key was rejected prior to dispatch.',
        { category: 'invalid_request' }
      );
    }

    throw new SplunkEsError(
      existing.errorCode ?? 'SPLUNK_ES_MUTATION_FAILED',
      502,
      existing.errorMessage ??
        'Previous mutation attempt with this Idempotency-Key failed.',
      {
        category: 'remote_unavailable',
        remoteHttpStatus: existing.remoteHttpStatus ?? undefined,
      }
    );
  }

  private async reconcileExistingRecord(
    record: SplunkEsMutationRecord,
    actorId: string | null,
    correlationId: string,
    signal: AbortSignal | undefined,
    idempotentReplay: boolean
  ): Promise<SplunkEsMutationExecutionResult> {
    const effectiveActor = actorId ?? record.actorId;
    const fromStatus = record.status;

    this.ledger.appendEvent({
      mutation: record,
      eventType: 'reconciliation_started',
      fromStatus,
      toStatus: fromStatus,
      actorId: effectiveActor,
      correlationId,
      summary: 'Started bounded read-only GET reconciliation against remote ES 8.x investigation.',
    });
    this.writeAudit({
      action: 'splunk_es.investigation.mutation.reconciliation_started',
      outcome: 'success',
      actorId,
      correlationId,
      integrationId: record.integrationId,
      metadata: {
        mutationId: record.id,
        investigationId: record.targetId,
        priorStatus: fromStatus,
        priorAttempts: record.reconciliationAttempts,
      },
    });

    try {
      const detail = await this.investigationService.getInvestigationDetail(
        record.integrationId,
        record.targetId,
        { signal }
      );
      const observed = extractMinimizedInvestigationSnapshot(
        detail.investigation
      );
      const check = evaluateInvestigationReconciliation(
        observed,
        record.requestedChanges
      );

      if (check.matched) {
        const reconciled = this.ledger.markReconciled(record.id, {
          afterState: observed,
          summary:
            'Authoritative read-back GET confirmed all requested investigation changes were applied remotely.',
        });
        this.ledger.appendEvent({
          mutation: reconciled,
          eventType: 'reconciled',
          fromStatus,
          toStatus: 'reconciled',
          actorId: effectiveActor,
          correlationId,
          summary: reconciled.reconciliationSummary,
          metadata: {
            beforeState: reconciled.beforeState,
            afterState: observed,
            reconciliationAttempts: reconciled.reconciliationAttempts,
          },
        });
        this.writeAudit({
          action: 'splunk_es.investigation.mutation.reconciled',
          outcome: 'success',
          actorId,
          correlationId,
          integrationId: record.integrationId,
          metadata: {
            mutationId: reconciled.id,
            investigationId: reconciled.targetId,
            beforeState: reconciled.beforeState,
            afterState: observed,
            reconciliationAttempts: reconciled.reconciliationAttempts,
          },
        });
        return {
          httpStatus: 200,
          mutation: reconciled,
          idempotentReplay,
          reconciliationRequired: false,
          limitations: STAGE_E3D5C_LIMITATIONS,
        };
      }

      const summary = `Bounded read-back GET found remote investigation still mismatched on field(s): ${check.mismatchedFields.join(', ')}. Automatic write retry is prohibited.`;
      const unresolved = this.ledger.markReconciliationRequired(record.id, {
        summary,
        observedState: observed,
      });
      this.ledger.appendEvent({
        mutation: unresolved,
        eventType: 'reconciliation_required',
        fromStatus,
        toStatus: 'reconciliation_required',
        actorId: effectiveActor,
        correlationId,
        summary,
        metadata: {
          mismatchedFields: check.mismatchedFields,
          observedState: observed,
          reconciliationAttempts: unresolved.reconciliationAttempts,
        },
      });
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.reconciliation_unresolved',
        outcome: 'failure',
        actorId,
        correlationId,
        integrationId: record.integrationId,
        metadata: {
          mutationId: unresolved.id,
          investigationId: unresolved.targetId,
          mismatchedFields: check.mismatchedFields,
          reconciliationAttempts: unresolved.reconciliationAttempts,
        },
      });
      return {
        httpStatus: 202,
        mutation: unresolved,
        idempotentReplay,
        reconciliationRequired: true,
        limitations: STAGE_E3D5C_LIMITATIONS,
      };
    } catch (err) {
      const code =
        err instanceof SplunkEsError ? err.code : 'READ_BACK_FAILED';
      const summary = `Bounded remote read-back reconciliation failed (${code}); automatic write retry is prohibited.`;
      const unresolved = this.ledger.markReconciliationRequired(record.id, {
        summary,
      });
      this.ledger.appendEvent({
        mutation: unresolved,
        eventType: 'reconciliation_required',
        fromStatus,
        toStatus: 'reconciliation_required',
        actorId: effectiveActor,
        correlationId,
        summary,
        metadata: {
          readBackErrorCode: code,
          reconciliationAttempts: unresolved.reconciliationAttempts,
        },
      });
      this.writeAudit({
        action: 'splunk_es.investigation.mutation.reconciliation_unresolved',
        outcome: 'failure',
        actorId,
        correlationId,
        integrationId: record.integrationId,
        metadata: {
          mutationId: unresolved.id,
          investigationId: unresolved.targetId,
          readBackErrorCode: code,
          reconciliationAttempts: unresolved.reconciliationAttempts,
        },
      });
      return {
        httpStatus: 202,
        mutation: unresolved,
        idempotentReplay,
        reconciliationRequired: true,
        limitations: STAGE_E3D5C_LIMITATIONS,
      };
    }
  }
}
