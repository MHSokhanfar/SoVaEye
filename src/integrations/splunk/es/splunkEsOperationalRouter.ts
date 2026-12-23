import express from 'express';
import { SecretVaultError } from '../../../ai/secretVault.ts';
import type { IamAugmentedRequest, RbacGuards } from '../../../iam/rbacMiddleware.ts';
import { scrubSplunkSecrets } from '../splunkSecurity.ts';
import { SplunkIntegrationError } from '../types.ts';
import type { SplunkEsIntegrationService } from './splunkEsIntegrationService.ts';
import {
  SplunkEsError,
  type SplunkEsFindingListQuery,
  type SplunkEsInvestigationListQuery,
  type SplunkEsInvestigationNotesQuery,
  type SplunkEsNotableListQuery,
  type SplunkEsSortDirection,
} from './types.ts';

export interface CreateSplunkEsOperationalRouterOptions {
  readonly splunkEsIntegrations: SplunkEsIntegrationService;
  readonly guards: RbacGuards;
}

/**
 * Query parameter keys that are unconditionally prohibited on Stage E3-D2 read endpoints
 * to prevent arbitrary SPL execution, client-controlled search job hijacking, or injection.
 */
const PROHIBITED_OPERATIONAL_QUERY_KEYS = new Set([
  'spl',
  'search',
  'q',
  'query',
  'sid',
  'searchid',
  'search_id',
  'eval',
  'command',
  'cmd',
  'exec',
  'script',
  'dispatch',
  'apipath',
  'api_path',
  'endpointurl',
  'endpoint_url',
  '__proto__',
  'constructor',
  'prototype',
]);

const ALLOWED_NOTABLE_LIST_QUERY_KEYS = new Set([
  'earliest',
  'latest',
  'count',
  'offset',
  'status',
  'urgency',
  'owner',
  'sortDir',
]);

const ALLOWED_NOTABLE_DETAIL_QUERY_KEYS = new Set(['earliest', 'latest']);

const ALLOWED_MC_LIST_QUERY_KEYS = new Set([
  'earliest',
  'latest',
  'count',
  'offset',
  'status',
  'urgency',
  'owner',
  'sortDir',
  'ids',
]);

const ALLOWED_INVESTIGATION_NOTES_QUERY_KEYS = new Set(['count', 'offset']);

const ALLOWED_EMPTY_QUERY_KEYS = new Set<string>();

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

function handleOperationalRouteError(res: express.Response, err: unknown): void {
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
    error: 'Internal Splunk ES operational retrieval error.',
    code: 'SPLUNK_ES_INTERNAL_ERROR',
  });
}

function parseStrictQueryObject(
  rawQuery: express.Request['query'],
  allowedKeys: ReadonlySet<string>
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of Object.keys(rawQuery)) {
    const lower = key.toLowerCase();
    if (PROHIBITED_OPERATIONAL_QUERY_KEYS.has(lower)) {
      throw new SplunkEsError(
        'SPLUNK_ES_PROHIBITED_QUERY_PARAM',
        403,
        `Query parameter "${key}" is prohibited by Splunk ES read-only security policy.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (!allowedKeys.has(key)) {
      throw new SplunkEsError(
        'SPLUNK_ES_UNKNOWN_QUERY_PARAM',
        400,
        `Query parameter "${key}" is not allowed on this Splunk ES endpoint.`,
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
 * Stage E3-D2 Authenticated & RBAC-Protected Express Router for Read-Only Splunk ES
 * Notable, Review Status, Finding, and Investigation Retrieval.
 *
 * Security & RBAC invariants:
 * - Every route requires Stage 8P `splunk_es.notables.view` exclusively.
 * - Fails closed (401 unauthenticated, 403 missing permission).
 * - Never grants access via `splunk.manage`, `splunk_es.manage`, or `splunk_es.view`.
 * - Exposes strictly read-only GET routes; zero write/mutation routes are mounted.
 * - Strictly rejects raw SPL, client-supplied SIDs, unknown query parameters, and
 *   path traversal identifiers.
 */
export function createSplunkEsOperationalRouter(
  options: CreateSplunkEsOperationalRouterOptions
): express.Router {
  const router = express.Router();
  const { splunkEsIntegrations, guards } = options;
  const requireNotablesView = guards.requirePermission('splunk_es.notables.view');
  const requireInvestigationsRead = guards.requireAnyPermission([
    'splunk_es.investigations.view',
    'splunk_es.notables.view',
  ]);

  // --- ES 7.x Read-Only Notable List ---
  router.get('/:id/notables', requireNotablesView, async (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const q = parseStrictQueryObject(req.query, ALLOWED_NOTABLE_LIST_QUERY_KEYS);
      const query: SplunkEsNotableListQuery = {
        earliest: q.earliest,
        latest: q.latest,
        count: parseOptionalIntParam(q.count, 'count'),
        offset: parseOptionalIntParam(q.offset, 'offset'),
        status: q.status,
        urgency: q.urgency,
        owner: q.owner,
        sortDir: q.sortDir as SplunkEsSortDirection | undefined,
      };
      const result = await splunkEsIntegrations.listNotables(
        id,
        query,
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json(result);
    } catch (err) {
      handleOperationalRouteError(res, err);
    }
  });

  // --- ES 7.x Read-Only Notable Detail ---
  router.get('/:id/notables/:notableId', requireNotablesView, async (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const notableId = String(req.params.notableId || '').trim();
      const q = parseStrictQueryObject(req.query, ALLOWED_NOTABLE_DETAIL_QUERY_KEYS);
      const result = await splunkEsIntegrations.getNotableDetail(
        id,
        notableId,
        { earliest: q.earliest, latest: q.latest },
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json(result);
    } catch (err) {
      handleOperationalRouteError(res, err);
    }
  });

  // --- ES 7.x Read-Only Review Status Metadata ---
  router.get('/:id/review-statuses', requireNotablesView, async (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      parseStrictQueryObject(req.query, ALLOWED_EMPTY_QUERY_KEYS);
      const result = await splunkEsIntegrations.listReviewStatuses(
        id,
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json(result);
    } catch (err) {
      handleOperationalRouteError(res, err);
    }
  });

  // --- ES 8.x Mission Control Read-Only Findings List ---
  router.get('/:id/findings', requireNotablesView, async (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const q = parseStrictQueryObject(req.query, ALLOWED_MC_LIST_QUERY_KEYS);
      const query: SplunkEsFindingListQuery = {
        earliest: q.earliest,
        latest: q.latest,
        count: parseOptionalIntParam(q.count, 'count'),
        offset: parseOptionalIntParam(q.offset, 'offset'),
        status: q.status,
        urgency: q.urgency,
        owner: q.owner,
        sortDir: q.sortDir as SplunkEsSortDirection | undefined,
        ids: q.ids,
      };
      const result = await splunkEsIntegrations.listFindings(
        id,
        query,
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json(result);
    } catch (err) {
      handleOperationalRouteError(res, err);
    }
  });

  // --- ES 8.x Mission Control Read-Only Finding Detail ---
  router.get('/:id/findings/:findingId', requireNotablesView, async (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const findingId = String(req.params.findingId || '').trim();
      parseStrictQueryObject(req.query, ALLOWED_EMPTY_QUERY_KEYS);
      const result = await splunkEsIntegrations.getFindingDetail(
        id,
        findingId,
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json(result);
    } catch (err) {
      handleOperationalRouteError(res, err);
    }
  });

  // --- ES 8.x Mission Control Read-Only Investigations List ---
  router.get('/:id/investigations', requireInvestigationsRead, async (req, res) => {
    try {
      const id = String(req.params.id || '').trim();
      const q = parseStrictQueryObject(req.query, ALLOWED_MC_LIST_QUERY_KEYS);
      const query: SplunkEsInvestigationListQuery = {
        earliest: q.earliest,
        latest: q.latest,
        count: parseOptionalIntParam(q.count, 'count'),
        offset: parseOptionalIntParam(q.offset, 'offset'),
        status: q.status,
        urgency: q.urgency,
        owner: q.owner,
        sortDir: q.sortDir as SplunkEsSortDirection | undefined,
        ids: q.ids,
      };
      const result = await splunkEsIntegrations.listInvestigations(
        id,
        query,
        extractActorUsername(req),
        extractSafeCorrelationId(req, res)
      );
      res.json(result);
    } catch (err) {
      handleOperationalRouteError(res, err);
    }
  });

  // --- ES 8.x Mission Control Read-Only Investigation Detail ---
  router.get(
    '/:id/investigations/:investigationId',
    requireInvestigationsRead,
    async (req, res) => {
      try {
        const id = String(req.params.id || '').trim();
        const investigationId = String(req.params.investigationId || '').trim();
        parseStrictQueryObject(req.query, ALLOWED_EMPTY_QUERY_KEYS);
        const result = await splunkEsIntegrations.getInvestigationDetail(
          id,
          investigationId,
          extractActorUsername(req),
          extractSafeCorrelationId(req, res)
        );
        res.json(result);
      } catch (err) {
        handleOperationalRouteError(res, err);
      }
    }
  );

  // --- Stage E3-D5B: ES 8.x Mission Control Read-Only Investigation Notes ---
  router.get(
    '/:id/investigations/:investigationId/notes',
    requireInvestigationsRead,
    async (req, res) => {
      try {
        const id = String(req.params.id || '').trim();
        const investigationId = String(req.params.investigationId || '').trim();
        const q = parseStrictQueryObject(
          req.query,
          ALLOWED_INVESTIGATION_NOTES_QUERY_KEYS
        );
        const query: SplunkEsInvestigationNotesQuery = {
          count: parseOptionalIntParam(q.count, 'count'),
          offset: parseOptionalIntParam(q.offset, 'offset'),
        };
        const result = await splunkEsIntegrations.listInvestigationNotes(
          id,
          investigationId,
          query,
          extractActorUsername(req),
          extractSafeCorrelationId(req, res)
        );
        res.json(result);
      } catch (err) {
        handleOperationalRouteError(res, err);
      }
    }
  );

  return router;
}
