import express from 'express';
import { SecretVaultError } from '../../../ai/secretVault.ts';
import type { IamAugmentedRequest, RbacGuards } from '../../../iam/rbacMiddleware.ts';
import { scrubSplunkSecrets } from '../splunkSecurity.ts';
import { SplunkIntegrationError } from '../types.ts';
import type { SplunkEsIntegrationService } from './splunkEsIntegrationService.ts';
import {
  SPLUNK_ES_MUTATION_STATUSES,
  SplunkEsError,
  type SplunkEs8InvestigationMutationChanges,
  type SplunkEsMutationListQuery,
  type SplunkEsMutationStateSnapshot,
  type SplunkEsMutationStatus,
} from './types.ts';

export interface CreateSplunkEsInvestigationMutationRouterOptions {
  readonly splunkEsIntegrations: SplunkEsIntegrationService;
  readonly guards: RbacGuards;
  /**
   * Deferred write route gate: MUST remain `false` (default) in production until
   * live Splunk ES 8.x tenant validation is completed and explicitly authorized by
   * the Product Owner. When `false`, write/reconcile POST routes are NOT mounted
   * (failing closed with 404). Read-only investigation ledger routes remain available.
   */
  readonly enableDeferredInvestigationWriteRoutes?: boolean;
}

const ALLOWED_INVESTIGATION_MUTATION_BODY_KEYS = new Set([
  'expectedState',
  'changes',
  'reason',
]);

const PROHIBITED_INVESTIGATION_MUTATION_KEYS = new Set([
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
  'note',
  'notes',
  'comment',
  'comments',
  'name',
  'description',
  'files',
  'attachments',
  'finding_ids',
  'findingids',
  'findings',
  'bulk',
  'batch',
  'ids',
  'delete',
  'archive',
  'unarchive',
  '__proto__',
  'constructor',
  'prototype',
]);

const ALLOWED_INVESTIGATION_MUTATION_LIST_QUERY_KEYS = new Set([
  'status',
  'limit',
  'offset',
]);

const ALLOWED_EMPTY_QUERY_KEYS = new Set<string>();
const MUTATION_STATUS_SET = new Set<string>(SPLUNK_ES_MUTATION_STATUSES);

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
      'Request header "Idempotency-Key" is required for every Splunk ES investigation mutation.',
      { category: 'invalid_request' }
    );
  }
  return raw.trim();
}

function handleInvestigationMutationRouteError(
  res: express.Response,
  err: unknown
): void {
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
    error: 'Internal Splunk ES investigation mutation error.',
    code: 'SPLUNK_ES_INTERNAL_ERROR',
  });
}

function validateStrictInvestigationMutationBody(
  rawBody: unknown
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
    if (PROHIBITED_INVESTIGATION_MUTATION_KEYS.has(lower)) {
      throw new SplunkEsError(
        'SPLUNK_ES_PROHIBITED_MUTATION_FIELD',
        403,
        `Field "${key}" is prohibited by Splunk ES Stage E3-D5C investigation mutation security policy.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (!ALLOWED_INVESTIGATION_MUTATION_BODY_KEYS.has(key)) {
      throw new SplunkEsError(
        'SPLUNK_ES_UNKNOWN_MUTATION_FIELD',
        400,
        `Unexpected request field "${key}" is not allowed on the Splunk ES investigation mutation endpoint.`,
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
    if (PROHIBITED_INVESTIGATION_MUTATION_KEYS.has(lower)) {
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
        `Query parameter "${key}" is not allowed on this Splunk ES investigation mutation endpoint.`,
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
 * Stage E3-D5C Authenticated & RBAC-Protected Express Router for Controlled ES 8.x
 * Investigation Triage Mutations & Per-Investigation Ledger Inspection.
 *
 * Security & RBAC invariants (Option A independent Investigation permissions):
 * - Write & reconcile POST routes require BOTH `splunk_es.investigations.view` (pre-read)
 *   AND `splunk_es.investigations.manage` (mutation).
 * - `splunk_es.notables.manage`, `splunk_es.manage`, `splunk_es.view`, and `splunk.manage`
 *   NEVER grant investigation mutation access.
 * - Write & reconcile POST routes are NOT mounted by default (`enableDeferredInvestigationWriteRoutes = false`)
 *   and remain deferred/disabled in production pending live ES 8.x tenant validation.
 * - Ledger inspection GET routes require `splunk_es.investigations.view` OR `splunk_es.investigations.manage`.
 */
export function createSplunkEsInvestigationMutationRouter(
  options: CreateSplunkEsInvestigationMutationRouterOptions
): express.Router {
  const router = express.Router();
  const { splunkEsIntegrations, guards } = options;
  const enableDeferredWriteRoutes =
    options.enableDeferredInvestigationWriteRoutes === true;

  const requireInvestigationsView = guards.requirePermission(
    'splunk_es.investigations.view'
  );
  const requireInvestigationsManage = guards.requirePermission(
    'splunk_es.investigations.manage'
  );
  const requireInvestigationsViewOrManage = guards.requireAnyPermission([
    'splunk_es.investigations.view',
    'splunk_es.investigations.manage',
  ]);

  if (enableDeferredWriteRoutes) {
    // --- Stage E3-D5C: Controlled Single ES 8.x Investigation Triage Mutation (Deferred / Test-Gated) ---
    router.post(
      '/:id/investigations/:investigationId/mutations',
      requireInvestigationsView,
      requireInvestigationsManage,
      async (req, res) => {
        try {
          const id = String(req.params.id || '').trim();
          const investigationId = String(req.params.investigationId || '').trim();
          parseStrictQueryObject(req.query, ALLOWED_EMPTY_QUERY_KEYS);
          const idempotencyKey = extractIdempotencyKeyHeader(req);
          const body = validateStrictInvestigationMutationBody(req.body);

          const result = await splunkEsIntegrations.mutateInvestigation(
            id,
            investigationId,
            {
              idempotencyKey,
              expectedState: body.expectedState as SplunkEsMutationStateSnapshot,
              changes: body.changes as SplunkEs8InvestigationMutationChanges,
              reason: body.reason as string | undefined,
            },
            extractActorUsername(req),
            extractSafeCorrelationId(req, res)
          );
          res.status(result.httpStatus).json(result);
        } catch (err) {
          handleInvestigationMutationRouteError(res, err);
        }
      }
    );

    // --- Stage E3-D5C: Explicit Read-Only Reconciliation for Uncertain Investigation Mutation ---
    router.post(
      '/:id/investigations/:investigationId/mutations/:mutationId/reconcile',
      requireInvestigationsView,
      requireInvestigationsManage,
      async (req, res) => {
        try {
          const id = String(req.params.id || '').trim();
          const investigationId = String(req.params.investigationId || '').trim();
          const mutationId = String(req.params.mutationId || '').trim();
          parseStrictQueryObject(req.query, ALLOWED_EMPTY_QUERY_KEYS);

          const result = await splunkEsIntegrations.reconcileInvestigationMutation(
            id,
            investigationId,
            mutationId,
            extractActorUsername(req),
            extractSafeCorrelationId(req, res)
          );
          res.status(result.httpStatus).json(result);
        } catch (err) {
          handleInvestigationMutationRouteError(res, err);
        }
      }
    );
  }

  // --- Stage E3-D5C: Read-Only Investigation Mutation Ledger List ---
  router.get(
    '/:id/investigations/:investigationId/mutations',
    requireInvestigationsViewOrManage,
    (req, res) => {
      try {
        const id = String(req.params.id || '').trim();
        const investigationId = String(req.params.investigationId || '').trim();
        const q = parseStrictQueryObject(
          req.query,
          ALLOWED_INVESTIGATION_MUTATION_LIST_QUERY_KEYS
        );

        if (q.status !== undefined && !MUTATION_STATUS_SET.has(q.status)) {
          throw new SplunkEsError(
            'SPLUNK_ES_INVALID_QUERY_PARAM',
            400,
            `Query parameter "status" must be one of: ${SPLUNK_ES_MUTATION_STATUSES.join(', ')}.`,
            { category: 'invalid_request' }
          );
        }

        const query: Omit<SplunkEsMutationListQuery, 'targetType' | 'targetId'> = {
          status: q.status as SplunkEsMutationStatus | undefined,
          limit: parseOptionalIntParam(q.limit, 'limit'),
          offset: parseOptionalIntParam(q.offset, 'offset'),
        };
        const result = splunkEsIntegrations.listInvestigationMutations(
          id,
          investigationId,
          query
        );
        res.json(result);
      } catch (err) {
        handleInvestigationMutationRouteError(res, err);
      }
    }
  );

  // --- Stage E3-D5C: Read-Only Investigation Mutation Detail + Append-Only Lifecycle Events ---
  router.get(
    '/:id/investigations/:investigationId/mutations/:mutationId',
    requireInvestigationsViewOrManage,
    (req, res) => {
      try {
        const id = String(req.params.id || '').trim();
        const investigationId = String(req.params.investigationId || '').trim();
        const mutationId = String(req.params.mutationId || '').trim();
        parseStrictQueryObject(req.query, ALLOWED_EMPTY_QUERY_KEYS);

        const detail = splunkEsIntegrations.getInvestigationMutationDetail(
          id,
          investigationId,
          mutationId
        );
        res.json(detail);
      } catch (err) {
        handleInvestigationMutationRouteError(res, err);
      }
    }
  );

  return router;
}
