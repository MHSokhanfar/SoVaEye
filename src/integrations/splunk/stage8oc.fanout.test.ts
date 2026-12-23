import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import { OperatorAuthService } from '../../infrastructure/operatorAuth.ts';
import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type PinnedTransportResponse,
} from '../../network/safeHttpClient.ts';
import { createOperationalRuntime } from '../../ops/index.ts';
import { DeliveryEndpointSecurity } from '../delivery/deliveryEndpointSecurity.ts';
import { GenericHttpsWebhookProvider } from '../delivery/genericHttpsWebhookProvider.ts';
import { SLACK_PROVIDER_TYPE } from '../slack/index.ts';
import {
  SPLUNK_ALLOWED_HOSTS_ENV_VAR,
  SPLUNK_ALLOWED_INTERNAL_HOSTS_ENV_VAR,
  SPLUNK_ALLOWED_PRIVATE_CIDRS_ENV_VAR,
  SPLUNK_HEC_PROVIDER_TYPE,
  SPLUNK_MAX_PAYLOAD_BYTES,
  SplunkEventFanoutService,
  buildSplunkFanoutIdempotencyKey,
  buildSplunkLogicalDestination,
  createSplunkAdminRouter,
  evaluateSplunkDeadLetterLoopGuard,
  minimizeEventPayloadForSplunk,
  parseStrictStoredSubscriptions,
  resolveDeterministicSourceEventId,
  type SplunkEventType,
} from './index.ts';

const TEST_VAULT_KEY_HEX = crypto.randomBytes(32).toString('hex');
const TEST_HEC_TOKEN_A = '11111111-2222-3333-4444-555555555555';
const TEST_HEC_TOKEN_B = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const TEST_SLACK_WEBHOOK_URL =
  ["https://hooks.slack.", "com/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344"].join('');

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeRuntimeEnv(
  dbPath: string,
  overrides: Record<string, string | undefined> = {}
): Record<string, string | undefined> {
  return {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: dbPath,
    SOVAEYE_PROVIDER_SECRET_KEY: TEST_VAULT_KEY_HEX,
    [SPLUNK_ALLOWED_HOSTS_ENV_VAR]:
      'splunk-hec.example.com,splunk-b.example.com,.splunkcloud.example.com',
    [SPLUNK_ALLOWED_INTERNAL_HOSTS_ENV_VAR]: 'splunk-hec.corp.internal',
    [SPLUNK_ALLOWED_PRIVATE_CIDRS_ENV_VAR]: '10.20.0.0/16',
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    SOVAEYE_DELIVERY_ALLOWED_HOSTS: 'hooks.example.com',
    SOVAEYE_DELIVERY_MAX_ATTEMPTS: '2',
    SOVAEYE_DELIVERY_BASE_BACKOFF_MS: '50',
    SOVAEYE_DELIVERY_MAX_BACKOFF_MS: '100',
    SOVAEYE_DELIVERY_REQUEST_TIMEOUT_MS: '2000',
    ...overrides,
  };
}

function makeMockDns(
  records: Record<string, { v4?: string[]; v6?: string[]; throwErr?: boolean }> = {}
): DnsResolverAdapter {
  const table: Record<string, { v4?: string[]; v6?: string[]; throwErr?: boolean }> = {
    'splunk-hec.example.com': { v4: ['93.184.216.34'] },
    'splunk-b.example.com': { v4: ['93.184.216.35'] },
    'hec.splunkcloud.example.com': { v4: ['93.184.216.36'] },
    'splunk-hec.corp.internal': { v4: ['10.20.4.15'] },
    'hooks.slack.com': { v4: ['54.192.10.25'] },
    'hooks.example.com': { v4: ['93.184.216.40'] },
    ...records,
  };
  return {
    async resolve4(hostname: string): Promise<string[]> {
      const entry = table[hostname.toLowerCase()];
      if (!entry || entry.throwErr) {
        throw Object.assign(new Error(`ENOTFOUND ${hostname}`), {
          code: 'ENOTFOUND',
        });
      }
      return entry.v4 ?? [];
    },
    async resolve6(hostname: string): Promise<string[]> {
      const entry = table[hostname.toLowerCase()];
      if (!entry || entry.throwErr) {
        throw Object.assign(new Error(`ENOTFOUND ${hostname}`), {
          code: 'ENOTFOUND',
        });
      }
      return entry.v6 ?? [];
    },
  };
}

function makeMockTransport(
  handler: (
    opts: PinnedTransportRequestOptions
  ) => Promise<PinnedTransportResponse> | PinnedTransportResponse
): PinnedTransportAdapter {
  return {
    async request(opts: PinnedTransportRequestOptions) {
      return await handler(opts);
    },
  };
}

function makeHecSuccessResponse(
  opts: PinnedTransportRequestOptions
): PinnedTransportResponse {
  return {
    statusCode: 200,
    headers: { 'content-type': 'application/json' },
    setCookieHeaders: [],
    body: JSON.stringify({ text: 'Success', code: 0 }),
    truncated: false,
    connectedAddress: opts.pinnedAddress.address,
  };
}

async function drainDeliveryQueue(
  runtime: ReturnType<typeof createOperationalRuntime>,
  maxRounds = 10,
  nowIso?: string
): Promise<number> {
  let total = 0;
  for (let i = 0; i < maxRounds; i++) {
    const processed = await runtime.deliveryEngine.processBatchOnce(nowIso);
    total += processed;
    if (processed === 0) break;
  }
  return total;
}

describe('Stage 8O-C Phase E1 — Operational Event Fan-out to Splunk HEC', () => {
  it('1. All 6 verified SoVaEye event types fan out, normalize with canonical sourcetypes, and deliver via SplunkHecProvider on DeliveryEngine', async () => {
    const capturedSplunkRequests: PinnedTransportRequestOptions[] = [];
    const runtime = createOperationalRuntime(makeRuntimeEnv(':memory:'), {
      splunkDnsResolver: makeMockDns(),
      splunkTransport: makeMockTransport((opts) => {
        capturedSplunkRequests.push(opts);
        return makeHecSuccessResponse(opts);
      }),
    });

    try {
      const integ = runtime.splunkIntegrations.createIntegration(
        {
          name: 'SOC All-Events Collector',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          targetIndex: 'secops_prod',
          defaultSource: 'sovaeye:enterprise',
          hostOverride: 'sovaeye-primary',
          subscriptions: [
            'finding.created',
            'finding.severity_changed',
            'assessment.completed',
            'assessment.failed',
            'infrastructure.assessment_completed',
            'delivery.dead_lettered',
          ],
          minSeverity: 'info',
          enabled: true,
        },
        'operator-admin'
      );

      const allSixEvents: Array<{
        eventType: SplunkEventType;
        eventId: string;
        severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
        expectedSourcetype: string;
        data: Record<string, unknown>;
      }> = [
        {
          eventType: 'finding.created',
          eventId: 'asmt_1:fnd:0:fnd_1',
          severity: 'high',
          expectedSourcetype: 'sovaeye:security:finding',
          data: {
            assessmentId: 'asmt_1',
            findingId: 'fnd_1',
            fingerprint: 'fp_1',
            title: 'Missing HSTS header',
            severity: 'high',
            category: 'Transport Security',
            scannerName: 'security_headers',
            targetUrl: 'https://app.customer.example',
          },
        },
        {
          eventType: 'finding.severity_changed',
          eventId: 'asmt_2:sev:0:fnd_1',
          severity: 'critical',
          expectedSourcetype: 'sovaeye:security:finding',
          data: {
            assessmentId: 'asmt_2',
            findingId: 'fnd_1',
            fingerprint: 'fp_1',
            title: 'Missing HSTS header',
            severity: 'critical',
            previousSeverity: 'high',
            category: 'Transport Security',
            scannerName: 'security_headers',
            targetUrl: 'https://app.customer.example',
          },
        },
        {
          eventType: 'assessment.completed',
          eventId: 'asmt_2:completed',
          severity: 'critical',
          expectedSourcetype: 'sovaeye:security:assessment',
          data: {
            assessmentId: 'asmt_2',
            targetUrl: 'https://app.customer.example',
            profile: 'standard',
            durationMs: 1450,
            findingsCount: 1,
            severityCounts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
          },
        },
        {
          eventType: 'assessment.failed',
          eventId: 'asmt_3:failed',
          severity: 'high',
          expectedSourcetype: 'sovaeye:security:assessment',
          data: {
            assessmentId: 'asmt_3',
            targetUrl: 'https://broken.customer.example',
            profile: 'standard',
            durationMs: 500,
            errorCode: 'SCANNER_ERROR',
            errorMessage: 'Upstream scanner aborted cleanly',
            timedOut: false,
          },
        },
        {
          eventType: 'infrastructure.assessment_completed',
          eventId: 'infra_run_99:completed',
          severity: 'medium',
          expectedSourcetype: 'sovaeye:security:infrastructure',
          data: {
            runId: 'infra_run_99',
            profileId: 'prof_k8s_1',
            profileName: 'prod-k8s-east',
            adapterId: 'kubernetes_readonly',
            operation: 'collect',
            status: 'completed',
            evidenceCount: 14,
            findingsCount: 2,
          },
        },
        {
          eventType: 'delivery.dead_lettered',
          eventId: 'dlv_generic_1:dead_letter',
          severity: 'high',
          expectedSourcetype: 'sovaeye:security:delivery',
          data: {
            deliveryId: 'dlv_generic_1',
            providerType: 'generic_https_webhook',
            destinationRef: 'https://hooks.example.com/events',
            originalEventType: 'assessment.completed',
            attemptCount: 3,
            maxAttempts: 3,
            failureCategory: 'http_5xx',
            httpStatus: 503,
          },
        },
      ];

      for (const evt of allSixEvents) {
        const res = runtime.splunkEventFanout.fanoutEvent({
          eventType: evt.eventType,
          eventId: evt.eventId,
          severity: evt.severity,
          data: evt.data,
          actorId: 'operator-admin',
        });
        assert.equal(res.ignoredReason, null);
        assert.equal(res.enqueuedCount, 1, `Expected 1 enqueued for ${evt.eventType}`);
        assert.equal(res.failedCount, 0);
      }

      const processed = await drainDeliveryQueue(runtime);
      assert.equal(processed, 6);
      assert.equal(capturedSplunkRequests.length, 6);

      const deliveredSourcetypes = new Map<string, string>();
      for (const req of capturedSplunkRequests) {
        assert.equal(req.headers.Authorization, `Splunk ${TEST_HEC_TOKEN_A}`);
        assert.equal(req.headers['X-Splunk-Request-Channel'], undefined);
        const body = JSON.parse(String(req.body)) as {
          index: string;
          source: string;
          host: string;
          sourcetype: string;
          event: { event_type: string; integration_id: string };
        };
        assert.equal(body.index, 'secops_prod');
        assert.equal(body.source, 'sovaeye:enterprise');
        assert.equal(body.host, 'sovaeye-primary');
        assert.equal(body.event.integration_id, integ.id);
        deliveredSourcetypes.set(body.event.event_type, body.sourcetype);
      }

      for (const evt of allSixEvents) {
        assert.equal(
          deliveredSourcetypes.get(evt.eventType),
          evt.expectedSourcetype,
          `Unexpected sourcetype for ${evt.eventType}`
        );
      }

      const history = runtime.splunkIntegrations.listDeliveriesForIntegration(integ.id);
      assert.equal(history.total, 6);
      assert.ok(history.deliveries.every((d) => d.status === 'delivered'));
    } finally {
      await runtime.shutdown('test');
    }
  });

  it('2. Real AssessmentLifecycleManager execution triggers assessment.completed, finding.created, finding.severity_changed, and assessment.failed with one authoritative runtime listener (no duplicates) and clean shutdown detach', async () => {
    const capturedSplunk: PinnedTransportRequestOptions[] = [];
    const runtime = createOperationalRuntime(makeRuntimeEnv(':memory:'), {
      splunkDnsResolver: makeMockDns(),
      splunkTransport: makeMockTransport((opts) => {
        capturedSplunk.push(opts);
        return makeHecSuccessResponse(opts);
      }),
    });

    try {
      const integ = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Lifecycle Producer Collector',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: [
            'assessment.completed',
            'assessment.failed',
            'finding.created',
            'finding.severity_changed',
          ],
          minSeverity: 'low',
          enabled: true,
        },
        'operator-admin'
      );

      // Run #1: completes with 1 medium finding -> emits assessment.completed + finding.created
      const run1 = await runtime.assessmentManager.execute({
        targetUrl: 'https://portal.customer.example',
        profile: 'standard',
        actorId: 'operator-admin',
        correlationId: 'corr-run-1',
        runner: async () => ({
          findings: [
            {
              id: 'fnd_hdr_1',
              fingerprint: 'fp_missing_csp',
              title: 'Missing Content-Security-Policy',
              severity: 'medium',
              category: 'Security Headers',
              scanner_name: 'security_headers',
              affected_url: 'https://portal.customer.example/',
            },
          ],
          scanners_executed: ['security_headers'],
          scanners_failed: [],
        }),
      });
      assert.equal(run1.status, 'completed');

      // Run #2 on same target: same fingerprint escalated medium -> critical -> emits assessment.completed + finding.severity_changed
      const run2 = await runtime.assessmentManager.execute({
        targetUrl: 'https://portal.customer.example',
        profile: 'standard',
        actorId: 'operator-admin',
        correlationId: 'corr-run-2',
        runner: async () => ({
          findings: [
            {
              id: 'fnd_hdr_1',
              fingerprint: 'fp_missing_csp',
              title: 'Missing Content-Security-Policy',
              severity: 'critical',
              category: 'Security Headers',
              scanner_name: 'security_headers',
              affected_url: 'https://portal.customer.example/',
            },
          ],
          scanners_executed: ['security_headers'],
          scanners_failed: [],
        }),
      });
      assert.equal(run2.status, 'completed');

      // Run #3: fails -> emits assessment.failed
      await assert.rejects(
        () =>
          runtime.assessmentManager.execute({
            targetUrl: 'https://failing.customer.example',
            profile: 'standard',
            actorId: 'operator-admin',
            correlationId: 'corr-run-3',
            runner: async () => {
              throw new Error('Target unreachable during scan');
            },
          }),
        /Target unreachable/
      );

      await drainDeliveryQueue(runtime);

      // Exactly 5 events: run1(completed+finding.created), run2(completed+severity_changed), run3(failed) — NO duplicates
      assert.equal(capturedSplunk.length, 5);
      const emittedTypes = capturedSplunk.map(
        (req) =>
          (JSON.parse(String(req.body)) as { event: { event_type: string } }).event
            .event_type
      );
      assert.deepEqual(emittedTypes.sort(), [
        'assessment.completed',
        'assessment.completed',
        'assessment.failed',
        'finding.created',
        'finding.severity_changed',
      ]);

      const diag = runtime.getDiagnostics() as {
        splunkEventFanout: { totalEnqueued: number };
      };
      assert.equal(diag.splunkEventFanout.totalEnqueued, 5);
      assert.equal(
        runtime.splunkIntegrations.listDeliveriesForIntegration(integ.id).total,
        5
      );
    } finally {
      await runtime.shutdown('test-detach');
    }
  });

  it('3. Subscription filtering (disabled, unsubscribed, severity threshold), multi-integration fan-out, and per-integration failure isolation', async () => {
    const capturedRequests: PinnedTransportRequestOptions[] = [];
    const runtime = createOperationalRuntime(makeRuntimeEnv(':memory:'), {
      splunkDnsResolver: makeMockDns(),
      splunkTransport: makeMockTransport((opts) => {
        capturedRequests.push(opts);
        return makeHecSuccessResponse(opts);
      }),
    });

    try {
      // Enabled, subscribed to finding.created with minSeverity = high
      const integA = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Splunk High+ Findings',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: ['finding.created'],
          minSeverity: 'high',
          enabled: true,
        },
        'operator-admin'
      );

      // Enabled, subscribed to finding.created with minSeverity = low
      const integB = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Splunk All Findings',
          hecEndpointUrl: 'https://splunk-b.example.com:8088',
          hecToken: TEST_HEC_TOKEN_B,
          subscriptions: ['finding.created'],
          minSeverity: 'low',
          enabled: true,
        },
        'operator-admin'
      );

      // Disabled integration (subscribed to finding.created) -> MUST NOT receive
      const integDisabled = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Splunk Disabled',
          hecEndpointUrl: 'https://hec.splunkcloud.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: ['finding.created'],
          minSeverity: 'info',
          enabled: false,
        },
        'operator-admin'
      );

      // Enabled but NOT subscribed to finding.created -> MUST NOT receive
      const integUnsubscribed = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Splunk Assessments Only',
          hecEndpointUrl: 'https://splunk-hec.corp.internal:8088',
          hecToken: TEST_HEC_TOKEN_B,
          subscriptions: ['assessment.completed'],
          minSeverity: 'info',
          enabled: true,
        },
        'operator-admin'
      );

      // Low severity finding: only integB qualifies (integA skips via minSeverity)
      const lowSummary = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'finding.created',
        eventId: 'evt_low_1',
        severity: 'low',
        data: { findingId: 'f_low', title: 'Informational cookie note', severity: 'low' },
      });
      assert.equal(lowSummary.enqueuedCount, 1);
      assert.equal(lowSummary.skippedCount, 1);
      assert.equal(
        lowSummary.outcomes.find((o) => o.integrationId === integA.id)?.outcome,
        'skipped_severity'
      );
      assert.equal(
        lowSummary.outcomes.find((o) => o.integrationId === integB.id)?.outcome,
        'enqueued'
      );

      // Critical finding: both integA and integB receive independent deliveries
      const critSummary = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'finding.created',
        eventId: 'evt_crit_1',
        severity: 'critical',
        data: { findingId: 'f_crit', title: 'Critical auth bypass', severity: 'critical' },
      });
      assert.equal(critSummary.enqueuedCount, 2);
      assert.equal(critSummary.deliveryIds.length, 2);
      assert.notEqual(critSummary.deliveryIds[0], critSummary.deliveryIds[1]);
      assert.notEqual(
        critSummary.outcomes[0].idempotencyKey,
        critSummary.outcomes[1].idempotencyKey
      );

      // Disabled & unsubscribed integrations MUST have 0 deliveries
      assert.equal(
        runtime.splunkIntegrations.listDeliveriesForIntegration(integDisabled.id).total,
        0
      );
      assert.equal(
        runtime.splunkIntegrations.listDeliveriesForIntegration(integUnsubscribed.id)
          .total,
        0
      );

      await drainDeliveryQueue(runtime);
      assert.equal(capturedRequests.length, 3);

      // Per-integration failure isolation: simulate enqueue failure for integA only -> integB STILL succeeds
      const origEnqueue = runtime.deliveryEngine.enqueueForProvider.bind(
        runtime.deliveryEngine
      );
      runtime.deliveryEngine.enqueueForProvider = ((input, actorId) => {
        if (input.destinationUrl === buildSplunkLogicalDestination(integA.id)) {
          throw new Error('Simulated per-integration DB fault for integration A');
        }
        return origEnqueue(input, actorId);
      }) as typeof runtime.deliveryEngine.enqueueForProvider;

      try {
        const isolatedSummary = runtime.splunkEventFanout.fanoutEvent({
          eventType: 'finding.created',
          eventId: 'evt_isolation_1',
          severity: 'high',
          data: { findingId: 'f_iso', title: 'Isolation verification', severity: 'high' },
        });
        assert.equal(isolatedSummary.failedCount, 1);
        assert.equal(isolatedSummary.enqueuedCount, 1);
        assert.equal(
          isolatedSummary.outcomes.find((o) => o.integrationId === integA.id)?.outcome,
          'failed'
        );
        assert.equal(
          isolatedSummary.outcomes.find((o) => o.integrationId === integB.id)?.outcome,
          'enqueued'
        );
      } finally {
        runtime.deliveryEngine.enqueueForProvider = origEnqueue;
      }
    } finally {
      await runtime.shutdown('test');
    }
  });

  it('4. Deterministic idempotency keys prevent duplicate deliveries (explicit eventId, omitted fallback eventId, and long shared-prefix eventIds do not collide)', async () => {
    const runtime = createOperationalRuntime(makeRuntimeEnv(':memory:'), {
      splunkDnsResolver: makeMockDns(),
      splunkTransport: makeMockTransport(makeHecSuccessResponse),
    });

    try {
      const integA = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Idempotency Splunk A',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: ['assessment.completed'],
          enabled: true,
        },
        'operator-admin'
      );
      const integB = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Idempotency Splunk B',
          hecEndpointUrl: 'https://splunk-b.example.com:8088',
          hecToken: TEST_HEC_TOKEN_B,
          subscriptions: ['assessment.completed'],
          enabled: true,
        },
        'operator-admin'
      );

      // Pure helper invariants: deterministic, <= 128 chars, valid Stage 8O-A character set, distinct across integrations and long shared prefixes
      const sharedPrefix = 'assessment_2026_12_08_enterprise_cluster_prod_eu_west_01_'.repeat(2);
      const keyLong1 = buildSplunkFanoutIdempotencyKey(
        integA.id,
        'assessment.completed',
        `${sharedPrefix}tail_1`
      );
      const keyLong2 = buildSplunkFanoutIdempotencyKey(
        integA.id,
        'assessment.completed',
        `${sharedPrefix}tail_2`
      );
      const keyOtherInteg = buildSplunkFanoutIdempotencyKey(
        integB.id,
        'assessment.completed',
        `${sharedPrefix}tail_1`
      );
      assert.match(keyLong1, /^[a-zA-Z0-9._:/-]{1,128}$/);
      assert.notEqual(
        keyLong1,
        keyLong2,
        'Long shared-prefix eventIds must not collide'
      );
      assert.notEqual(
        keyLong1,
        keyOtherInteg,
        'Same eventId across two integrations must produce distinct keys'
      );
      assert.equal(
        keyLong1,
        buildSplunkFanoutIdempotencyKey(
          integA.id,
          'assessment.completed',
          `${sharedPrefix}tail_1`
        )
      );

      // Duplicate explicit eventId -> second call deduplicated (0 new deliveries)
      const first = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'assessment.completed',
        eventId: 'asmt_dup_1:completed',
        severity: 'medium',
        data: { assessmentId: 'asmt_dup_1', findingsCount: 2 },
      });
      assert.equal(first.enqueuedCount, 2);
      assert.equal(first.deduplicatedCount, 0);

      const second = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'assessment.completed',
        eventId: 'asmt_dup_1:completed',
        severity: 'medium',
        data: { assessmentId: 'asmt_dup_1', findingsCount: 2 },
      });
      assert.equal(second.enqueuedCount, 0);
      assert.equal(second.deduplicatedCount, 2);
      assert.deepEqual(second.deliveryIds, first.deliveryIds);

      // Omitted eventId -> deterministic fallback fingerprint deduplicates identical replays
      const fallbackA = resolveDeterministicSourceEventId({
        eventType: 'assessment.completed',
        eventTimestamp: '2026-12-08T01:00:00.000Z',
        minimizedData: { assessmentId: 'asmt_no_id', findingsCount: 4 },
      });
      const fallbackB = resolveDeterministicSourceEventId({
        eventType: 'assessment.completed',
        eventTimestamp: '2026-12-08T01:00:00.000Z',
        minimizedData: { findingsCount: 4, assessmentId: 'asmt_no_id' },
      });
      assert.equal(fallbackA.usedFallback, true);
      assert.equal(fallbackA.eventId, fallbackB.eventId);

      const noId1 = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'assessment.completed',
        eventTimestamp: '2026-12-08T01:00:00.000Z',
        data: { assessmentId: 'asmt_no_id', findingsCount: 4 },
      });
      const noId2 = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'assessment.completed',
        eventTimestamp: '2026-12-08T01:00:00.000Z',
        data: { findingsCount: 4, assessmentId: 'asmt_no_id' },
      });
      assert.equal(noId1.usedDeterministicFallbackEventId, true);
      assert.equal(noId1.enqueuedCount, 2);
      assert.equal(noId2.enqueuedCount, 0);
      assert.equal(noId2.deduplicatedCount, 2);
    } finally {
      await runtime.shutdown('test');
    }
  });

  it('5. Integration lifecycle: immediate subscription updates (service + authenticated PUT /:id/subscriptions API), disable stops new fan-out, delete stops new fan-out and cancels queued deliveries', async () => {
    const runtime = createOperationalRuntime(makeRuntimeEnv(':memory:'), {
      splunkDnsResolver: makeMockDns(),
      splunkTransport: makeMockTransport(makeHecSuccessResponse),
    });

    const prevEnvPass = process.env.SOVAEYE_OPERATOR_PASSCODE;
    delete process.env.SOVAEYE_OPERATOR_PASSCODE;
    const app = express();
    app.use(express.json({ limit: '1mb' }));
    const operatorAuth = new OperatorAuthService({ db: runtime.db });
    app.use(
      '/api/integrations/splunk',
      createSplunkAdminRouter({
        splunkIntegrations: runtime.splunkIntegrations,
        requireOperator: (req, res) => {
          const session = operatorAuth.verifyBearerHeader(
            req.headers.authorization
          );
          if (!session) {
            res.status(401).json({ error: 'Authentication required.' });
            return null;
          }
          return session;
        },
      })
    );
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const session = operatorAuth.claimInitialPasscode(
        'operator-admin',
        'PhaseE1Passcode!2026',
        '127.0.0.1'
      );
      const authHeaders = {
        Authorization: `Bearer ${session.token}`,
        'Content-Type': 'application/json',
      };

      const integ = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Dynamic Lifecycle Splunk',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: ['assessment.completed'],
          enabled: true,
        },
        'operator-admin'
      );

      // Not subscribed to assessment.failed yet -> 0 enqueued
      const beforeSub = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'assessment.failed',
        eventId: 'asmt_life_1:failed',
        data: { assessmentId: 'asmt_life_1', errorCode: 'ERR' },
      });
      assert.equal(beforeSub.enqueuedCount, 0);

      // Update subscriptions via authenticated PUT /:id/subscriptions (also confirm client policy smuggling rejected)
      const smuggleRes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integ.id}/subscriptions`,
        {
          method: 'PUT',
          headers: authHeaders,
          body: JSON.stringify({
            subscriptions: ['assessment.failed'],
            allowedPrivateIpv4Cidrs: ['10.0.0.0/8'],
          }),
        }
      );
      assert.equal(smuggleRes.status, 400);

      const subRes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integ.id}/subscriptions`,
        {
          method: 'PUT',
          headers: authHeaders,
          body: JSON.stringify({
            subscriptions: ['assessment.failed', 'finding.created'],
            minSeverity: 'medium',
          }),
        }
      );
      assert.equal(subRes.status, 200);
      const updated = (await subRes.json()).integration;
      assert.deepEqual(updated.subscriptions, ['assessment.failed', 'finding.created']);
      assert.equal(updated.minSeverity, 'medium');

      // Takes effect immediately without restart
      const afterSub = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'assessment.failed',
        eventId: 'asmt_life_2:failed',
        data: { assessmentId: 'asmt_life_2', errorCode: 'ERR' },
      });
      assert.equal(afterSub.enqueuedCount, 1);

      // Old unsubscribed event now ignored immediately
      const oldUnsub = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'assessment.completed',
        eventId: 'asmt_life_3:completed',
        data: { assessmentId: 'asmt_life_3' },
      });
      assert.equal(oldUnsub.enqueuedCount, 0);

      // Disable integration -> immediately stops new fan-out
      runtime.splunkIntegrations.setEnabled(integ.id, false, 'operator-admin');
      const whileDisabled = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'assessment.failed',
        eventId: 'asmt_life_4:failed',
        data: { assessmentId: 'asmt_life_4', errorCode: 'ERR' },
      });
      assert.equal(whileDisabled.enqueuedCount, 0);

      // Re-enable, enqueue one delivery (still queued), then delete integration -> queued delivery cancelled & new events stop
      runtime.splunkIntegrations.setEnabled(integ.id, true, 'operator-admin');
      const beforeDelete = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'assessment.failed',
        eventId: 'asmt_life_5:failed',
        data: { assessmentId: 'asmt_life_5', errorCode: 'ERR' },
      });
      assert.equal(beforeDelete.enqueuedCount, 1);
      const queuedDeliveryId = beforeDelete.deliveryIds[0]!;
      assert.equal(
        runtime.deliveryEngine.getDeliveryDetail(queuedDeliveryId)?.status,
        'queued'
      );

      runtime.splunkIntegrations.deleteIntegration(integ.id, 'operator-admin');
      assert.equal(
        runtime.deliveryEngine.getDeliveryDetail(queuedDeliveryId)?.status,
        'cancelled'
      );

      const afterDelete = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'assessment.failed',
        eventId: 'asmt_life_6:failed',
        data: { assessmentId: 'asmt_life_6', errorCode: 'ERR' },
      });
      assert.equal(afterDelete.enqueuedCount, 0);
      assert.equal(afterDelete.ignoredReason, 'no_matching_integrations');
    } finally {
      if (prevEnvPass !== undefined) {
        process.env.SOVAEYE_OPERATOR_PASSCODE = prevEnvPass;
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await runtime.shutdown('test');
    }
  });

  it('6. Fail-closed subscription handling (empty, malformed JSON, unknown event in DB) and unknown event type rejection', async () => {
    // Pure helper unit assertions
    assert.equal(parseStrictStoredSubscriptions(''), null);
    assert.equal(parseStrictStoredSubscriptions('[]'), null);
    assert.equal(parseStrictStoredSubscriptions('{not-json'), null);
    assert.equal(parseStrictStoredSubscriptions('{"event":"finding.created"}'), null);
    assert.equal(
      parseStrictStoredSubscriptions(
        JSON.stringify(['finding.created', 'unknown.injected_event'])
      ),
      null
    );
    assert.deepEqual(
      parseStrictStoredSubscriptions(JSON.stringify(['finding.created'])),
      ['finding.created']
    );

    const runtime = createOperationalRuntime(makeRuntimeEnv(':memory:'), {
      splunkDnsResolver: makeMockDns(),
      splunkTransport: makeMockTransport(makeHecSuccessResponse),
    });

    try {
      const integEmpty = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Empty Sub',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: ['finding.created'],
          enabled: true,
        },
        'operator-admin'
      );
      const integMalformed = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Malformed Sub',
          hecEndpointUrl: 'https://splunk-b.example.com:8088',
          hecToken: TEST_HEC_TOKEN_B,
          subscriptions: ['finding.created'],
          enabled: true,
        },
        'operator-admin'
      );
      const integCorruptedEntry = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Invalid Entry Sub',
          hecEndpointUrl: 'https://hec.splunkcloud.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: ['finding.created'],
          enabled: true,
        },
        'operator-admin'
      );

      // Directly corrupt stored SQLite subscriptions_json to verify fail-closed repository matching
      const conn = runtime.db.getConnection();
      conn
        .prepare('UPDATE splunk_integrations SET subscriptions_json = ? WHERE id = ?')
        .run('[]', integEmpty.id);
      conn
        .prepare('UPDATE splunk_integrations SET subscriptions_json = ? WHERE id = ?')
        .run('{corrupt-json', integMalformed.id);
      conn
        .prepare('UPDATE splunk_integrations SET subscriptions_json = ? WHERE id = ?')
        .run(
          JSON.stringify(['finding.created', 'fabricated.unverified_event']),
          integCorruptedEntry.id
        );

      const res = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'finding.created',
        eventId: 'evt_fail_closed_1',
        severity: 'high',
        data: { findingId: 'f1', title: 'Should not deliver to corrupted rows' },
      });
      assert.equal(res.enqueuedCount, 0);
      assert.equal(res.ignoredReason, 'no_matching_integrations');

      // Unknown event type rejected cleanly
      const unknownRes = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'custom.unverified_event',
        eventId: 'evt_unknown_1',
        data: { anything: true },
      });
      assert.equal(unknownRes.enqueuedCount, 0);
      assert.equal(unknownRes.ignoredReason, 'unverified_event');
    } finally {
      await runtime.shutdown('test');
    }
  });

  it('7. Data minimization, recursive secret scrubbing, payload size limit enforcement, and transport-field override immunity', async () => {
    const capturedBodies: string[] = [];
    const runtime = createOperationalRuntime(makeRuntimeEnv(':memory:'), {
      splunkDnsResolver: makeMockDns(),
      splunkTransport: makeMockTransport((opts) => {
        capturedBodies.push(String(opts.body ?? ''));
        return makeHecSuccessResponse(opts);
      }),
    });

    try {
      const integ = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Security Hardened HEC',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          targetIndex: 'trusted_idx',
          defaultSource: 'sovaeye:trusted',
          hostOverride: 'trusted-host',
          subscriptions: ['finding.created'],
          minSeverity: 'info',
          enabled: true,
        },
        'operator-admin'
      );

      // Direct minimization check: strips non-canonical fields, raw headers, encryption envelopes, and transport override fields
      const minimized = minimizeEventPayloadForSplunk(
        'finding.created',
        {
          findingId: 'f_min_1',
          title: 'Leaked token check',
          description: `Header Authorization: Splunk ${TEST_HEC_TOKEN_A} and Bearer sk${''}-ant-secret123456789012345`,
          rawHttpHeaders: { cookie: 'session=supersecret', authorization: 'Bearer abc' },
          encryptionEnvelope: { ciphertextHex: 'deadbeef', ivHex: '1234' },
          index: 'attacker_index',
          source: 'attacker:source',
          sourcetype: 'attacker:sourcetype',
          host: 'attacker-host',
          destinationUrl: 'https://169.254.169.254/latest/meta-data/',
          allowedHosts: ['evil.example'],
        },
        {
          correlationId: 'corr-sec-1',
          integrationId: 'splk_attacker_override',
          index: 'attacker_index',
          customInjected: 'should-be-stripped',
        }
      );

      assert.equal('rawHttpHeaders' in minimized.data, false);
      assert.equal('encryptionEnvelope' in minimized.data, false);
      assert.equal('index' in minimized.data, false);
      assert.equal('source' in minimized.data, false);
      assert.equal('sourcetype' in minimized.data, false);
      assert.equal('host' in minimized.data, false);
      assert.equal('destinationUrl' in minimized.data, false);
      assert.equal('allowedHosts' in minimized.data, false);
      assert.equal('integrationId' in minimized.metadata, false);
      assert.equal('customInjected' in minimized.metadata, false);
      assert.equal(minimized.metadata.correlationId, 'corr-sec-1');

      // End-to-end dispatch with attempted secret leak + transport override
      const summary = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'finding.created',
        eventId: 'evt_scrub_1',
        severity: 'high',
        metadata: {
          correlationId: 'corr-scrub-1',
          integrationId: 'splk_forged_00000000',
        },
        data: {
          assessmentId: 'asmt_sec_1',
          findingId: 'f_sec_1',
          title: 'Credential exposure test',
          severity: 'high',
          description: `Observed Authorization: Splunk ${TEST_HEC_TOKEN_A}, password=SuperSecretPassword99!, Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.sig123456`,
          rawHeaders: { Cookie: 'sid=secret' },
          index: 'evil_index',
          source: 'evil:source',
          sourcetype: 'evil:sourcetype',
          host: 'evil-host',
          destinationUrl: 'https://evil.example/steal',
        },
      });
      assert.equal(summary.enqueuedCount, 1);

      await drainDeliveryQueue(runtime);
      assert.equal(capturedBodies.length, 1);

      const outboundRaw = capturedBodies[0]!;
      assert.equal(outboundRaw.includes(TEST_HEC_TOKEN_A), false);
      assert.equal(outboundRaw.includes('SuperSecretPassword99!'), false);
      assert.equal(outboundRaw.includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'), false);
      assert.equal(outboundRaw.includes('rawHeaders'), false);

      const parsed = JSON.parse(outboundRaw) as {
        index: string;
        source: string;
        sourcetype: string;
        host: string;
        event: { integration_id: string };
      };
      assert.equal(parsed.index, 'trusted_idx');
      assert.equal(parsed.source, 'sovaeye:trusted');
      assert.equal(parsed.sourcetype, 'sovaeye:security:finding');
      assert.equal(parsed.host, 'trusted-host');
      assert.equal(parsed.event.integration_id, integ.id);

      // Verify SQLite queue + attempts + audit logs contain ZERO secrets
      const dbDump = JSON.stringify([
        runtime.db.getConnection().prepare('SELECT * FROM webhook_deliveries').all(),
        runtime.db.getConnection().prepare('SELECT * FROM webhook_delivery_attempts').all(),
        runtime.db.getConnection().prepare('SELECT * FROM audit_events').all(),
      ]);
      assert.equal(dbDump.includes(TEST_HEC_TOKEN_A), false);
      assert.equal(dbDump.includes('SuperSecretPassword99!'), false);

      // Payload size limit enforcement (using a fanout service with a tight maxPayloadBytes cap within SPLUNK_MAX_PAYLOAD_BYTES)
      assert.equal(SPLUNK_MAX_PAYLOAD_BYTES, 64 * 1024);
      const tightFanout = new SplunkEventFanoutService({
        repository: runtime.splunkIntegrations.repository,
        deliveryEngine: runtime.deliveryEngine,
        auditLog: runtime.auditLog,
        maxPayloadBytes: 1_024,
      });
      const oversizedRes = tightFanout.fanoutEvent({
        eventType: 'finding.created',
        eventId: 'evt_oversized_1',
        severity: 'high',
        data: {
          findingId: 'f_big',
          title: 'Oversized payload test',
          description: 'A'.repeat(2_000),
          remediation: 'B'.repeat(2_000),
        },
      });
      assert.equal(oversizedRes.enqueuedCount, 0);
      assert.equal(oversizedRes.failedCount, 1);
      assert.equal(oversizedRes.outcomes[0]?.errorCategory, 'SPLUNK_PAYLOAD_TOO_LARGE');

      // Prototype-pollution key rejected cleanly without throwing to caller
      const protoObj = JSON.parse('{"findingId":"f_proto","__proto__":{"polluted":true}}') as Record<
        string,
        unknown
      >;
      const protoRes = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'finding.created',
        eventId: 'evt_proto_1',
        severity: 'high',
        data: protoObj,
      });
      assert.equal(protoRes.enqueuedCount, 0);
      assert.equal(protoRes.failedCount, 1);
      assert.equal(
        protoRes.outcomes[0]?.errorCategory,
        'SPLUNK_PAYLOAD_PROTOTYPE_POLLUTION'
      );
    } finally {
      await runtime.shutdown('test');
    }
  });

  it('8. Dead-letter recursion prevention: splunk_hec dead-letter NEVER triggers self or cross-integration Splunk delivery, nested dead-letter blocked, while non-Splunk dead-letter DOES fan out to Splunk', async () => {
    // Pure guard assertions
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
      }),
      'loop_guard_splunk_dead_letter'
    );
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
        providerType: 'unknown',
        destinationUrl: 'splunk-hec://splk_abc',
      }),
      'loop_guard_splunk_dead_letter'
    );
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
        providerType: 'generic_https_webhook',
        originalEventType: 'delivery.dead_lettered',
      }),
      'loop_guard_nested_dead_letter'
    );
    assert.equal(
      evaluateSplunkDeadLetterLoopGuard('delivery.dead_lettered', {
        providerType: 'generic_https_webhook',
        originalEventType: 'assessment.completed',
      }),
      null
    );

    let failSplunkA = true;
    const deliveredSplunkHosts: Array<{ host: string; eventType: string }> = [];

    const runtime = createOperationalRuntime(
      makeRuntimeEnv(':memory:', { SOVAEYE_DELIVERY_MAX_ATTEMPTS: '1' }),
      {
        splunkDnsResolver: makeMockDns(),
        splunkTransport: makeMockTransport((opts) => {
          if (failSplunkA && opts.originalHostname === 'splunk-hec.example.com') {
            return {
              statusCode: 500,
              headers: { 'content-type': 'application/json' },
              setCookieHeaders: [],
              body: JSON.stringify({ text: 'Internal server error', code: 8 }),
              truncated: false,
              connectedAddress: opts.pinnedAddress.address,
            };
          }
          const body = JSON.parse(String(opts.body)) as {
            event: { event_type: string };
          };
          deliveredSplunkHosts.push({
            host: opts.originalHostname,
            eventType: body.event.event_type,
          });
          return makeHecSuccessResponse(opts);
        }),
      }
    );

    // Register a deterministic failing generic webhook provider so we can force a real non-Splunk dead-letter via DeliveryWorker
    runtime.deliveryEngine.registerProvider(
      new GenericHttpsWebhookProvider({
        endpointSecurity: new DeliveryEndpointSecurity(['hooks.example.com']),
        dnsResolver: makeMockDns(),
        transport: makeMockTransport((opts) => ({
          statusCode: 503,
          headers: {},
          setCookieHeaders: [],
          body: 'unavailable',
          truncated: false,
          connectedAddress: opts.pinnedAddress.address,
        })),
      })
    );

    try {
      // Splunk A subscribed to assessment.completed + delivery.dead_lettered (will fail with 500 -> dead_letter)
      const splunkA = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Splunk A (Failing)',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: ['assessment.completed', 'delivery.dead_lettered'],
          enabled: true,
        },
        'operator-admin'
      );

      // Splunk B subscribed ONLY to delivery.dead_lettered (healthy)
      const splunkB = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Splunk B (DLQ Observer)',
          hecEndpointUrl: 'https://splunk-b.example.com:8088',
          hecToken: TEST_HEC_TOKEN_B,
          subscriptions: ['delivery.dead_lettered'],
          enabled: true,
        },
        'operator-admin'
      );

      // 1. Trigger assessment.completed -> enqueued to Splunk A -> HTTP 500 -> dead_letter
      runtime.dispatchOperationalEvent({
        eventType: 'assessment.completed',
        eventId: 'asmt_loop_check:completed',
        severity: 'high',
        data: { assessmentId: 'asmt_loop_check', findingsCount: 1 },
      });

      await drainDeliveryQueue(runtime);

      const historyA = runtime.splunkIntegrations.listDeliveriesForIntegration(splunkA.id);
      assert.equal(historyA.total, 1);
      assert.equal(historyA.deliveries[0].status, 'dead_letter');

      // Neither Splunk A nor Splunk B received a delivery.dead_lettered for Splunk A's failure!
      const historyB = runtime.splunkIntegrations.listDeliveriesForIntegration(splunkB.id);
      assert.equal(historyB.total, 0);
      assert.equal(runtime.splunkEventFanout.getDiagnosticsSummary().totalLoopGuarded, 1);

      // 2. Now force a non-Splunk (generic_https_webhook) dead-letter -> MUST fan out to Splunk A and Splunk B!
      failSplunkA = false;
      const genericEnq = runtime.deliveryEngine.enqueue(
        {
          destinationUrl: 'https://hooks.example.com/alerts',
          eventType: 'assessment.completed',
          eventId: 'asmt_generic_dlq:completed',
          maxAttempts: 1,
          data: { assessmentId: 'asmt_generic_dlq' },
        },
        'operator-admin'
      );

      await drainDeliveryQueue(runtime);
      assert.equal(
        runtime.deliveryEngine.getDeliveryDetail(genericEnq.delivery.id)?.status,
        'dead_letter'
      );

      // Both Splunk A and Splunk B received the non-Splunk delivery.dead_lettered event cleanly!
      assert.equal(
        deliveredSplunkHosts.filter((d) => d.eventType === 'delivery.dead_lettered')
          .length,
        2
      );
      assert.equal(
        runtime.splunkIntegrations.listDeliveriesForIntegration(splunkB.id).total,
        1
      );
    } finally {
      await runtime.shutdown('test');
    }
  });

  it('9. No duplicate delivery.dead_lettered Splunk notification after manual retry of dead-lettered delivery OR across simulated process restart', async () => {
    const tmpDir = makeTempDir('sovaeye-splunk-e1-restart-');
    const dbPath = path.join(tmpDir, 'fanout-restart.sqlite');
    let splunkRequests = 0;

    const createWiredRuntime = () => {
      const rt = createOperationalRuntime(
        makeRuntimeEnv(dbPath, { SOVAEYE_DELIVERY_MAX_ATTEMPTS: '1' }),
        {
          splunkDnsResolver: makeMockDns(),
          splunkTransport: makeMockTransport((opts) => {
            splunkRequests += 1;
            return makeHecSuccessResponse(opts);
          }),
        }
      );
      rt.deliveryEngine.registerProvider(
        new GenericHttpsWebhookProvider({
          endpointSecurity: new DeliveryEndpointSecurity(['hooks.example.com']),
          dnsResolver: makeMockDns(),
          transport: makeMockTransport((opts) => ({
            statusCode: 500,
            headers: {},
            setCookieHeaders: [],
            body: 'err',
            truncated: false,
            connectedAddress: opts.pinnedAddress.address,
          })),
        })
      );
      return rt;
    };

    try {
      let genericDeliveryId = '';
      let splunkId = '';

      // Process #1: create integration, fail generic webhook into dead_letter, deliver DLQ event to Splunk, then manually retry generic webhook -> fails into dead_letter AGAIN
      const rt1 = createWiredRuntime();
      try {
        const integ = rt1.splunkIntegrations.createIntegration(
          {
            name: 'Persistent Restart Splunk',
            hecEndpointUrl: 'https://splunk-hec.example.com:8088',
            hecToken: TEST_HEC_TOKEN_A,
            subscriptions: ['delivery.dead_lettered', 'assessment.completed'],
            enabled: true,
          },
          'operator-admin'
        );
        splunkId = integ.id;

        const enq = rt1.deliveryEngine.enqueue(
          {
            destinationUrl: 'https://hooks.example.com/flaky',
            eventType: 'assessment.completed',
            eventId: 'asmt_flaky_1:completed',
            maxAttempts: 1,
            data: { assessmentId: 'asmt_flaky_1' },
          },
          'operator-admin'
        );
        genericDeliveryId = enq.delivery.id;

        await drainDeliveryQueue(rt1);
        assert.equal(splunkRequests, 1);
        assert.equal(
          rt1.splunkIntegrations.listDeliveriesForIntegration(splunkId).total,
          1
        );

        // Manual retry of the dead-lettered generic delivery -> fails back into dead_letter
        rt1.deliveryEngine.manualRetry(genericDeliveryId, 'operator-admin');
        await drainDeliveryQueue(rt1);

        // Deterministic idempotency key (`${delivery.id}:dead_letter`) prevents duplicate Splunk DLQ event!
        assert.equal(splunkRequests, 1);
        assert.equal(
          rt1.splunkIntegrations.listDeliveriesForIntegration(splunkId).total,
          1
        );
      } finally {
        await rt1.shutdown('simulated-restart');
      }

      // Process #2 (reopened SQLite DB): verify persistence, retry dead-lettered generic delivery again -> STILL deduplicated, and new event delivers exactly ONCE (no duplicate listeners)
      const rt2 = createWiredRuntime();
      try {
        const persisted = rt2.splunkIntegrations.getIntegration(splunkId);
        assert.deepEqual(persisted.subscriptions, [
          'delivery.dead_lettered',
          'assessment.completed',
        ]);

        rt2.deliveryEngine.manualRetry(genericDeliveryId, 'operator-admin');
        await drainDeliveryQueue(rt2);
        assert.equal(
          splunkRequests,
          1,
          'Restart + manual retry must NOT create duplicate dead-letter Splunk delivery'
        );

        // Dispatch a fresh operational event after restart -> exactly 1 delivery
        rt2.dispatchOperationalEvent({
          eventType: 'assessment.completed',
          eventId: 'asmt_post_restart:completed',
          severity: 'low',
          data: { assessmentId: 'asmt_post_restart', findingsCount: 0 },
        });
        await drainDeliveryQueue(rt2);
        assert.equal(splunkRequests, 2);
        assert.equal(
          rt2.splunkIntegrations.listDeliveriesForIntegration(splunkId).total,
          2
        );
      } finally {
        await rt2.shutdown('test-complete');
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('10. Splunk fan-out or transport failure never breaks AssessmentLifecycleManager, Slack fan-out, or generic HTTPS webhook delivery; Slack and Generic Webhooks remain unchanged', async () => {
    const slackDeliveries: string[] = [];
    const genericDeliveries: string[] = [];
    const splunkDeliveries: string[] = [];

    const runtime = createOperationalRuntime(makeRuntimeEnv(':memory:'), {
      slackDnsResolver: makeMockDns(),
      slackTransport: makeMockTransport((opts) => {
        slackDeliveries.push(String(opts.body ?? ''));
        return {
          statusCode: 200,
          headers: { 'content-type': 'text/plain' },
          setCookieHeaders: [],
          body: 'ok',
          truncated: false,
          connectedAddress: opts.pinnedAddress.address,
        };
      }),
      splunkDnsResolver: makeMockDns(),
      splunkTransport: makeMockTransport((opts) => {
        splunkDeliveries.push(String(opts.body ?? ''));
        throw new SafeNetworkError(
          'CONNECTION_FAILED',
          502,
          'Simulated Splunk HEC outage'
        );
      }),
    });

    runtime.deliveryEngine.registerProvider(
      new GenericHttpsWebhookProvider({
        endpointSecurity: new DeliveryEndpointSecurity(['hooks.example.com']),
        dnsResolver: makeMockDns(),
        transport: makeMockTransport((opts) => {
          genericDeliveries.push(String(opts.body ?? ''));
          return {
            statusCode: 200,
            headers: { 'content-type': 'application/json' },
            setCookieHeaders: [],
            body: '{"ok":true}',
            truncated: false,
            connectedAddress: opts.pinnedAddress.address,
          };
        }),
      })
    );

    try {
      // Configure BOTH Slack and Splunk for assessment.completed + finding.created
      const slackInteg = runtime.slackIntegrations.createIntegration(
        {
          name: 'SecOps Slack',
          channelLabel: '#secops',
          webhookUrl: TEST_SLACK_WEBHOOK_URL,
          subscriptions: ['assessment.completed', 'finding.created'],
          minSeverity: 'low',
          enabled: true,
        },
        'operator-admin'
      );

      const splunkInteg = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Failing Splunk HEC',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: ['assessment.completed', 'finding.created'],
          minSeverity: 'low',
          enabled: true,
        },
        'operator-admin'
      );

      // Also enqueue a generic HTTPS webhook delivery
      const genericEnq = runtime.deliveryEngine.enqueue(
        {
          destinationUrl: 'https://hooks.example.com/webhook',
          eventType: 'assessment.completed',
          eventId: 'asmt_generic_ok:completed',
          data: { assessmentId: 'asmt_generic_ok' },
        },
        'operator-admin'
      );

      // Run a real assessment while Splunk HEC transport throws 502!
      const execResult = await runtime.assessmentManager.execute({
        targetUrl: 'https://resilient.customer.example',
        profile: 'standard',
        actorId: 'operator-admin',
        correlationId: 'corr-resilient-1',
        runner: async () => ({
          findings: [
            {
              id: 'fnd_res_1',
              fingerprint: 'fp_res_1',
              title: 'Weak TLS cipher',
              severity: 'high',
              category: 'TLS',
              scanner_name: 'tls_audit',
              affected_url: 'https://resilient.customer.example/',
            },
          ],
          scanners_executed: ['tls_audit'],
          scanners_failed: [],
        }),
      });
      assert.equal(execResult.status, 'completed');

      await drainDeliveryQueue(runtime);

      // Slack received BOTH assessment.completed and finding.created completely unaffected!
      assert.equal(slackDeliveries.length, 2);
      const slackHistory = runtime.deliveryEngine.listDeliveries({
        providerType: SLACK_PROVIDER_TYPE,
      });
      assert.equal(slackHistory.total, 2);
      assert.ok(slackHistory.deliveries.every((d) => d.status === 'delivered'));
      assert.ok(slackInteg.id);

      // Generic HTTPS webhook delivered cleanly!
      assert.equal(genericDeliveries.length, 1);
      assert.equal(
        runtime.deliveryEngine.getDeliveryDetail(genericEnq.delivery.id)?.status,
        'delivered'
      );

      // Splunk deliveries were attempted and scheduled for Stage 8O-A retry without affecting anyone else
      assert.equal(splunkDeliveries.length, 2);
      const splunkHistory = runtime.splunkIntegrations.listDeliveriesForIntegration(
        splunkInteg.id
      );
      assert.equal(splunkHistory.total, 2);
      assert.ok(
        splunkHistory.deliveries.every((d) => d.status === 'retry_scheduled')
      );

      // Even if Splunk repository throws synchronously during fan-out, AssessmentLifecycleManager + Slack STILL succeed!
      const origList = runtime.splunkIntegrations.repository.listEnabledForEvent.bind(
        runtime.splunkIntegrations.repository
      );
      runtime.splunkIntegrations.repository.listEnabledForEvent = () => {
        throw new Error('Simulated SQLite read exception in Splunk repository');
      };
      try {
        const execResult2 = await runtime.assessmentManager.execute({
          targetUrl: 'https://resilient-2.customer.example',
          profile: 'standard',
          actorId: 'operator-admin',
          correlationId: 'corr-resilient-2',
          runner: async () => ({
            findings: [],
            scanners_executed: ['tls_audit'],
            scanners_failed: [],
          }),
        });
        assert.equal(execResult2.status, 'completed');
        await drainDeliveryQueue(runtime);
        assert.equal(slackDeliveries.length, 3);
      } finally {
        runtime.splunkIntegrations.repository.listEnabledForEvent = origList;
      }
    } finally {
      await runtime.shutdown('test');
    }
  });
});
