import express from 'express';
import { SecretVaultError } from '../../../ai/secretVault.ts';
import type { IamAugmentedRequest, RbacGuards } from '../../../iam/rbacMiddleware.ts';
import { scrubSplunkSecrets } from '../splunkSecurity.ts';
import { SplunkIntegrationError } from '../types.ts';
import type { SplunkEsIntegrationService } from './splunkEsIntegrationService.ts';
import {
  SPLUNK_ES_MUTATION_STATUSES,
  SPLUNK_ES_MUTATION_TARGET_TYPES,
  SplunkEsError,
  type SplunkEs7NotableMutationChanges,
  type SplunkEs8FindingMutationChanges,
  type SplunkEsMutationListQuery,
  type SplunkEsMutationStateSnapshot,
  type SplunkEsMutationStatus,
  type SplunkEsMutationTargetType,
} from './types.ts';

export interface CreateSplunkEsMutationRouterOptions {
  readonly splunkEsIntegrations: SplunkEsIntegrationService;
  readonly guards: RbacGuards;
}

const ALLOWED_NOTABLE_MUTATION_BODY_KEYS = new Set([
  'expectedState',
  'changes',
  'reason',
  'earliest',
  'latest',
]);

const ALLOWED_FINDING_MUTATION_BODY_KEYS = new Set([
  'expectedState',
  'changes',
  'reason',
]);

const PROHIBITED_MUTATION_BODY_KEYS = new Set([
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
  'cacertpath',
  'ca_cert_path',
  'capath',
  'cabundle',
  'tlsoptions',
  'rejectunauthorized',
  'investigationid',
  'investigation_id',
  'notes',
  'bulk',
  'batch',
  'ids',
  'notableids',
  'findingids',
  '__proto__',
  'constructor',
  'prototype',
]);

const ALLOWED_MUTATION_LIST_QUERY_KEYS = new Set([
  'status',
  'targetType',
  'targetId',
  'limit',
  'offset',
]);

const ALLOWED_EMPTY_QUERY_KEYS = new Set<string>();
const MUTATION_STATUS_SET = new Set<string>(SPLUNK_ES_MUTATION_STATUSES);
const MUTATION_TARGET_TYPE_SET = new Set<string>(SPLUNK_ES_MUTATION_TARGET_TYPES);

function extractActorUsername(req: express.Request): string | null {
  const actor = (req as IamAugmentedRequest).iamActor;
  return actor?.username ?? null;
}

function extractSafeCorrelationId(
  req: express.Request,
  res: express.Response
): string | null {
  const fromLocals =
    typeof res.locals?.correlationId === 'string'
      ? res.locals.correlationId.trim()
      : '';
  if (fromLocals) return fromLocals.slice(0, 128);
  const headerVal = req.headers['x-correlation-id'];
  const raw = Array.isArray(headerVal) ? headerVal[0] : headerVal;
  if (typeof raw === 'string' && raw.trim()) {
    return raw
      .trim()
      .replace(/[^\w.:-]/g, '_')
      .slice(0, 128);
  }
  return null;
}

function extractIdempotencyKeyHeader(req: express.Request): string {
  const headerVal = req.headers['idempotency-key'];
  const raw = Array.isArray(headerVal) ? headerVal[0] : headerVal;
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new SplunkEsError(
      'SPLUNK_ES_IDEMPOTENCY_KEY_REQUIRED',
      400,
      'Request header "Idempotency-Key" is required for every Splunk ES mutation.',
      { category: 'invalid_request' }
    );
  }
  return raw.trim();
}

function handleMutationRouteError(res: express.Response, err: unknown): void {
  if (err instanceof SecretVaultError) {
    res.status(err.statusCode).json({
      error: scrubSplunkSecrets(err.message),
      code: err.code,
    });
    return;
  }
  if (err instanceof SplunkEsError) {
    if (err.retryAfterSeconds) {
      res.setHeader('Retry-After', String(err.retryAfterSeconds));
    }
    res.status(err.statusCode).json({
      error: scrubSplunkSecrets(err.message),
      code: err.code,
      ...(err.retryAfterSeconds
        ? { retryAfterSeconds: err.retryAfterSeconds }
        : {}),
    });
    return;
  }
  if (err instanceof SplunkIntegrationError) {
    res.status(err.statusCode).json({
      error: scrubSplunkSecrets(err.message),
      code: err.code,
    });
    return;
  }
  res.status(500).json({
    error: 'Internal Splunk ES mutation error.',
    code: 'SPLUNK_ES_INTERNAL_ERROR',
  });
}

function validateStrictMutationBody(
  rawBody: unknown,
  allowedKeys: ReadonlySet<string>
): Record<string, unknown> {
  if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_BODY',
      400,
      'Request body must be a JSON object.',
      { category: 'invalid_request' }
    );
  }
  const body = rawBody as Record<string, unknown>;
  for (const key of Object.keys(body)) {
    const lower = key.toLowerCase();
    if (PROHIBITED_MUTATION_BODY_KEYS.has(lower)) {
      throw new SplunkEsError(
        'SPLUNK_ES_PROHIBITED_MUTATION_FIELD',
        403,
        `Field "${key}" is prohibited by Splunk ES Stage E3-D3 mutation security policy.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (!allowedKeys.has(key)) {
      throw new SplunkEsError(
        'SPLUNK_ES_UNKNOWN_MUTATION_FIELD',
        400,
        `Unexpected request field "${key}" is not allowed on this Splunk ES mutation endpoint.`,
        { category: 'invalid_request' }
      );
    }
  }
  return body;
}

function parseStrictQueryObject(
  rawQuery: express.Request['query'],
  allowedKeys: ReadonlySet<string>
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of Object.keys(rawQuery)) {
    const lower = key.toLowerCase();
    if (PROHIBITED_MUTATION_BODY_KEYS.has(lower)) {
      throw new SplunkEsError(
        'SPLUNK_ES_PROHIBITED_QUERY_PARAM',
        403,
        `Query parameter "${key}" is prohibited by Splunk ES security policy.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (!allowedKeys.has(key)) {
      throw new SplunkEsError(
        'SPLUNK_ES_UNKNOWN_QUERY_PARAM',
        400,
        `Query parameter "${key}" is not allowed on this Splunk ES mutation ledger endpoint.`,
        { category: 'invalid_request' }
      );
    }
    const rawVal = rawQuery[key];
    if (rawVal === undefined) continue;
    if (Array.isArray(rawVal) || typeof rawVal !== 'string') {
      throw new SplunkEsError(
        'SPLUNK_ES_INVALID_QUERY_PARAM',
        400,
        `Query parameter "${key}" must be a single string value.`,
        { category: 'invalid_request' }
      );
    }
    const trimmed = rawVal.trim();
    if (trimmed.length > 0) {
      out[key] = trimmed;
    }
  }
  return out;
}

function parseOptionalIntParam(
  raw: string | undefined,
  fieldName: string
): number | undefined {
  if (raw === undefined) return undefined;
  if (!/^\d{1,7}$/.test(raw)) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_PAGINATION',
      400,
      `Query parameter "${fieldName}" must be a non-negative integer.`,
      { category: 'invalid_request' }
    );
  }
  return Number(raw);
}

/**
 * Stage E3-D3 Authenticated & RBAC-Protected Express Router for Controlled Splunk ES
 * Notable and Mission Control Finding Triage Mutations + Persistent Mutation Ledger Reads.
 *
 * Security & RBAC invariants:
 * - Mutation execution (`POST`) requires `splunk_es.notables.manage` exclusively.
 * - Mutation ledger inspection (`GET`) requires `splunk_es.notables.view` OR `splunk_es.notables.manage`.
 * - Fails closed (401 unauthenticated, 403 missing permission).
 * - Never grants access via `splunk.manage`, `splunk_es.manage`, or `splunk_es.view`.
 * - Exposes ONLY single-Notable (ES 7.x) and single-Finding (ES 8.x) mutation endpoints.
 * - Mission Control Investigation updates, Investigation notes CRUD, bulk mutations, RBA,
 *   and Correlation Search deployment are NOT mounted and remain strictly deferred.
 */
export function createSplunkEsMutationRouter(
  options: CreateSplunkEsMutationRouterOptions
): express.Router {
  const router = express.Router();
  const { splunkEsIntegrations, guards } = options;

  const requireNotablesManage = guards.requirePermission(
    'splunk_es.notables.manage'
  );
  const requireNotablesViewOrManage = guards.requireAnyPermission([
    'splunk_es.notables.view',
    'splunk_es.notables.manage',
  ]);

  // --- ES 7.x Controlled Single-Notable Triage Mutation ---
  router.post(
    '/:id/notables/:notableId/mutations',
    requireNotablesManage,
    async (req, res) => {
      try {
        const id = String(req.params.id || '').trim();
        const notableId = String(req.params.notableId || '').trim();
        parseStrictQueryObject(req.query, ALLOWED_EMPTY_QUERY_KEYS);
        const idempotencyKey = extractIdempotencyKeyHeader(req);
        const body = validateStrictMutationBody(
          req.body,
          ALLOWED_NOTABLE_MUTATION_BODY_KEYS
        );

        const result = await splunkEsIntegrations.mutateNotable(
          id,
          notableId,
          {
            idempotencyKey,
            expectedState: body.expectedState as SplunkEsMutationStateSnapshot,
            changes: body.changes as SplunkEs7NotableMutationChanges,
            reason: body.reason as string | undefined,
            earliest: body.earliest as string | undefined,
            latest: body.latest as string | undefined,
          },
          extractActorUsername(req),
          extractSafeCorrelationId(req, res)
        );
        res.status(result.httpStatus).json(result);
      } catch (err) {
        handleMutationRouteError(res, err);
      }
    }
  );

  // --- ES 8.x Controlled Single Mission Control Finding Triage Mutation ---
  router.post(
    '/:id/findings/:findingId/mutations',
    requireNotablesManage,
    async (req, res) => {
      try {
        const id = String(req.params.id || '').trim();
        const findingId = String(req.params.findingId || '').trim();
        parseStrictQueryObject(req.query, ALLOWED_EMPTY_QUERY_KEYS);
        const idempotencyKey = extractIdempotencyKeyHeader(req);
        const body = validateStrictMutationBody(
          req.body,
          ALLOWED_FINDING_MUTATION_BODY_KEYS
        );

        const result = await splunkEsIntegrations.mutateFinding(
          id,
          findingId,
          {
            idempotencyKey,
            expectedState: body.expectedState as SplunkEsMutationStateSnapshot,
            changes: body.changes as SplunkEs8FindingMutationChanges,
            reason: body.reason as string | undefined,
          },
          extractActorUsername(req),
          extractSafeCorrelationId(req, res)
        );
        res.status(result.httpStatus).json(result);
      } catch (err) {
        handleMutationRouteError(res, err);
      }
    }
  );

  // --- Persistent Mutation Ledger List ---
  router.get('/:id/mutations', requireNotablesViewOrManage, (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const q = parseStrictQueryObject(
        req.query,
        ALLOWED_MUTATION_LIST_QUERY_KEYS
      );

      if (q.status !== undefined && !MUTATION_STATUS_SET.has(q.status)) {
        throw new SplunkEsError(
          'SPLUNK_ES_INVALID_QUERY_PARAM',
          400,
          `Query parameter "status" must be one of: ${SPLUNK_ES_MUTATION_STATUSES.join(', ')}.`,
          { category: 'invalid_request' }
        );
      }
      if (
        q.targetType !== undefined &&
        !MUTATION_TARGET_TYPE_SET.has(q.targetType)
      ) {
        throw new SplunkEsError(
          'SPLUNK_ES_INVALID_QUERY_PARAM',
          400,
          `Query parameter "targetType" must be one of: ${SPLUNK_ES_MUTATION_TARGET_TYPES.join(', ')}.`,
          { category: 'invalid_request' }
        );
      }

      const query: SplunkEsMutationListQuery = {
        status: q.status as SplunkEsMutationStatus | undefined,
        targetType: q.targetType as SplunkEsMutationTargetType | undefined,
        targetId: q.targetId,
        limit: parseOptionalIntParam(q.limit, 'limit'),
        offset: parseOptionalIntParam(q.offset, 'offset'),
      };
      const result = splunkEsIntegrations.listMutations(id, query);
      res.json(result);
    } catch (err) {
      handleMutationRouteError(res, err);
    }
  });

  // --- Persistent Mutation Ledger Single Record Detail ---
  router.get(
    '/:id/mutations/:mutationId',
    requireNotablesViewOrManage,
    (req, res) => {
      try {
        const id = String(req.params.id || '').trim();
        const mutationId = String(req.params.mutationId || '').trim();
        parseStrictQueryObject(req.query, ALLOWED_EMPTY_QUERY_KEYS);
        const mutation = splunkEsIntegrations.getMutation(id, mutationId);
        res.json({ mutation });
      } catch (err) {
        handleMutationRouteError(res, err);
      }
    }
  );

  return router;
}
