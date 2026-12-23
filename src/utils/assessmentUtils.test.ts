import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildBaselineHistory,
  buildFindingsTrendData,
  buildNotificationPreview,
  buildSideBySideDiffRows,
  compareScanEntries,
  computeNextRunIso,
  computeSeverityCounts,
  filterAndSortFindings,
  formatScheduleSummary,
  generateYamlConfig,
  intervalToMs,
  parseSseChunk,
  sanitizeNotificationPreview,
  scheduleToCronExpression,
  validateTargetUrlInput,
} from './assessmentUtils.ts';
import type { Finding } from '../types/sovaeye.ts';

const sampleFindings: Finding[] = [
  {
    id: 'LOW-001',
    title: 'Missing Referrer-Policy Header',
    category: 'HTTP Security Headers',
    severity: 'Low',
    status: 'Confirmed',
    confidence: 'High',
    affected_url: 'https://example.com',
    summary: 'Header absent.',
    evidence: {},
    business_impact: 'Minor privacy default.',
    remediation: 'Add Referrer-Policy.',
    references: [],
    cvss_score: 2.0,
    scanner_name: 'security_headers',
    detected_at: '2026-11-25T00:00:00Z',
  },
  {
    id: 'HIGH-001',
    title: 'Unencrypted WebSocket Endpoint',
    category: 'WebSocket',
    severity: 'High',
    status: 'Confirmed',
    confidence: 'High',
    affected_url: 'ws://example.com/live',
    summary: 'Uses ws:// instead of wss://.',
    evidence: {},
    business_impact: 'Plaintext transport.',
    remediation: 'Use wss://.',
    references: [],
    cvss_score: 7.4,
    scanner_name: 'websocket_security',
    detected_at: '2026-11-25T00:00:00Z',
  },
];

test('computeSeverityCounts tallies findings accurately', () => {
  const counts = computeSeverityCounts(sampleFindings);
  assert.equal(counts.High, 1);
  assert.equal(counts.Low, 1);
  assert.equal(counts.Critical, 0);
  assert.equal(counts.Medium, 0);
});

test('filterAndSortFindings sorts by severity descending and filters by query/category', () => {
  const sorted = filterAndSortFindings(sampleFindings, {
    severity: 'All',
    category: 'All',
    query: '',
  });
  assert.equal(sorted[0].id, 'HIGH-001');
  assert.equal(sorted[1].id, 'LOW-001');

  const filtered = filterAndSortFindings(sampleFindings, {
    severity: 'All',
    category: 'WebSocket',
    query: 'wss',
  });
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].id, 'HIGH-001');
});

test('validateTargetUrlInput accepts https/http and rejects unsupported schemes', () => {
  assert.equal(validateTargetUrlInput('https://example.com').valid, true);
  assert.equal(validateTargetUrlInput('ftp://example.com').valid, false);
  assert.equal(validateTargetUrlInput('not-a-url').valid, false);
});

test('sanitizeNotificationPreview redacts bearer tokens, keys, and cookies', () => {
  const sanitized = sanitizeNotificationPreview(
    ["Header Bearer abc123secret Cookie=sid999 AK", "IAIOSFODNN7EXAMPLE"].join('')
  );
  assert.equal(sanitized.includes('abc123secret'), false);
  assert.equal(sanitized.includes('sid999'), false);
  assert.equal(sanitized.includes(["AK", "IAIOSFODNN7EXAMPLE"].join('')), false);
  assert.equal(sanitized.includes('[REDACTED]'), true);
});

test('generateYamlConfig outputs expected provider, scope, and notification flags', () => {
  const yaml = generateYamlConfig({
    targetUrl: 'https://app.example.org',
    profile: 'passive',
    aiEnabled: true,
    provider: 'ollama',
    maxDepth: 3,
    maxRequests: 250,
    authorizationConfirmed: true,
    notifications: {
      emailEnabled: false,
      slackEnabled: true,
      discordEnabled: false,
      notifyOnComplete: true,
      notifyOnHighSeverity: true,
      notifyOnFailure: true,
    },
  });
  assert.equal(yaml.includes('app.example.org'), true);
  assert.equal(yaml.includes('provider: ollama'), true);
  assert.equal(yaml.includes('authorization_confirmed: true'), true);
  assert.equal(yaml.includes('webhook_env: SLACK_WEBHOOK_URL'), true);

  const preview = buildNotificationPreview(null, {
    emailEnabled: false,
    slackEnabled: true,
    discordEnabled: false,
    notifyOnComplete: true,
    notifyOnHighSeverity: true,
    notifyOnFailure: true,
  });
  assert.equal(preview.includes('Slack Webhook'), true);
});

test('recurring schedule helpers compute intervals, cron expressions, and next run times', () => {
  assert.equal(intervalToMs(15, 'minutes'), 900_000);
  assert.equal(intervalToMs(6, 'hours'), 21_600_000);
  assert.equal(intervalToMs(1, 'days'), 86_400_000);
  assert.equal(intervalToMs(1, 'weekly'), 604_800_000);

  const base = new Date('2026-11-25T10:00:00.000Z');
  assert.equal(computeNextRunIso(base, 6, 'hours'), '2026-11-25T16:00:00.000Z');
  assert.equal(scheduleToCronExpression(15, 'minutes'), '*/15 * * * *');
  assert.equal(scheduleToCronExpression(6, 'hours'), '0 */6 * * *');
  assert.equal(scheduleToCronExpression(1, 'days'), '0 2 * * *');
  assert.equal(scheduleToCronExpression(1, 'weekly'), '0 2 * * 1');

  assert.equal(
    formatScheduleSummary({
      enabled: true,
      intervalValue: 6,
      intervalUnit: 'hours',
      nextRunAt: null,
      lastRunAt: null,
      runsCompleted: 0,
    }),
    'Every 6 hours'
  );
  assert.equal(
    formatScheduleSummary({
      enabled: false,
      intervalValue: 6,
      intervalUnit: 'hours',
      nextRunAt: null,
      lastRunAt: null,
      runsCompleted: 0,
    }),
    'Not scheduled'
  );
});

test('generateYamlConfig includes schedule block and disabled_plugins list', () => {
  const yaml = generateYamlConfig({
    targetUrl: 'https://app.example.org',
    profile: 'passive',
    aiEnabled: false,
    provider: 'ollama',
    maxDepth: 3,
    maxRequests: 200,
    authorizationConfirmed: true,
    notifications: {
      emailEnabled: false,
      slackEnabled: false,
      discordEnabled: false,
      notifyOnComplete: true,
      notifyOnHighSeverity: true,
      notifyOnFailure: true,
    },
    disabledPlugins: ['graphql_security', 'custom_security_txt_policy'],
    schedule: {
      enabled: true,
      intervalValue: 12,
      intervalUnit: 'hours',
      nextRunAt: '2026-11-25T22:00:00.000Z',
      lastRunAt: null,
      runsCompleted: 0,
    },
  });
  assert.equal(yaml.includes('interval_value: 12'), true);
  assert.equal(yaml.includes('interval_unit: hours'), true);
  assert.equal(yaml.includes('cron_expression: "0 */12 * * *"'), true);
  assert.equal(yaml.includes('- graphql_security'), true);
  assert.equal(yaml.includes('- custom_security_txt_policy'), true);
});

test('buildFindingsTrendData sorts runs chronologically and aggregates Critical + High counts', () => {
  const history = buildBaselineHistory();
  const points = buildFindingsTrendData(history);
  assert.equal(points.length, 3);
  assert.equal(points[0].runId, 'scan-baseline-001');
  assert.equal(points[0].critical, 1);
  assert.equal(points[0].high, 4);
  assert.equal(points[0].criticalHigh, 5);
  assert.equal(points[2].runId, 'scan-baseline-003');
  assert.equal(points[2].criticalHigh, 3);
});

test('compareScanEntries detects resolved, newly added, and persistent findings with accurate deltas', () => {
  const history = buildBaselineHistory();
  const oldest = history[2]; // 1 Critical, 4 High (5 C+H)
  const newest = history[0]; // 0 Critical, 3 High (3 C+H)
  const diff = compareScanEntries(oldest, newest);

  assert.equal(diff.deltaCriticalHigh, -2);
  assert.equal(diff.resolvedFindings.some((f) => f.id === 'EXP-KEY-001'), true);
  assert.equal(diff.resolvedFindings.some((f) => f.id === 'AUTH-TLS-001'), true);
  assert.equal(diff.newFindings.some((f) => f.id === 'CUST-SECTXT-002'), true);
  assert.equal(diff.persistentFindings.some((f) => f.id === 'HDR-009'), true);
});

test('buildFindingsTrendData limits output to the most recent 10 scans chronologically', () => {
  const base = buildBaselineHistory()[0];
  const fourteenRuns = Array.from({ length: 14 }, (_, idx) => ({
    ...base,
    id: `scan-run-${String(idx + 1).padStart(2, '0')}`,
    recordedAt: new Date(Date.UTC(2026, 10, idx + 1, 9, 0, 0)).toISOString(),
  }));
  // Shuffle descending to verify chronological ordering + latest-10 slicing
  const points = buildFindingsTrendData([...fourteenRuns].reverse());
  assert.equal(points.length, 10);
  assert.equal(points[0].runId, 'scan-run-05');
  assert.equal(points[9].runId, 'scan-run-14');
});

test('parseSseChunk extracts complete SSE frames and preserves incomplete trailing buffer', () => {
  const chunk1 =
    'event: log\ndata: {"stage":"AUTH","message":"Verified"}\n\nevent: log\ndata: {"stage":"RECON"';
  const res1 = parseSseChunk(chunk1);
  assert.equal(res1.events.length, 1);
  assert.equal(res1.events[0].event, 'log');
  assert.equal(JSON.parse(res1.events[0].data).stage, 'AUTH');
  assert.equal(res1.remainder.includes('RECON'), true);

  const chunk2 = `${res1.remainder},"message":"Done"}\n\nevent: complete\ndata: {"ok":true}\n\n`;
  const res2 = parseSseChunk(chunk2);
  assert.equal(res2.events.length, 2);
  assert.equal(res2.events[0].event, 'log');
  assert.equal(JSON.parse(res2.events[0].data).stage, 'RECON');
  assert.equal(res2.events[1].event, 'complete');
  assert.equal(res2.remainder, '');
});

test('buildSideBySideDiffRows aligns new, resolved, and persistent findings side-by-side', () => {
  const history = buildBaselineHistory();
  const oldest = history[2];
  const newest = history[0];
  const rows = buildSideBySideDiffRows(oldest, newest);

  const newRows = rows.filter((r) => r.status === 'new');
  const resolvedRows = rows.filter((r) => r.status === 'resolved');
  const persistentRows = rows.filter((r) => r.status === 'persistent');

  assert.equal(newRows.length, 1);
  assert.equal(newRows[0].baselineFinding, null);
  assert.equal(newRows[0].currentFinding?.id, 'CUST-SECTXT-002');
  assert.equal(resolvedRows.length, 2);
  assert.equal(resolvedRows[0].currentFinding, null);
  assert.equal(persistentRows.length, 9);
  // New findings appear before resolved, which appear before persistent
  assert.equal(rows[0].status, 'new');
});
