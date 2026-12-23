import { redactSecretString } from '../../infrastructure/credentialManager.ts';
import { redactSecretsInString } from '../../scanners/modules/specSafety.ts';
import type {
  DeliveryEventSeverity,
  NormalizedEventEnvelope,
} from '../delivery/types.ts';
import { validateOptionalAppBaseUrl } from './slackSecurity.ts';
import type { SlackBlockKitPayload } from './types.ts';

const MAX_HEADER_LEN = 148;
const MAX_FALLBACK_TEXT_LEN = 280;
const MAX_SECTION_TEXT_LEN = 1800;
const MAX_FIELD_VALUE_LEN = 300;
export const MAX_SLACK_PAYLOAD_BYTES = 32_768;

export interface SlackFormatterOptions {
  readonly appBaseUrl?: string | null;
  readonly integrationName?: string | null;
}

/**
 * Escapes untrusted text for Slack mrkdwn:
 * - Redacts secrets/tokens/PEM/Slack webhook URLs first.
 * - Escapes `&`, `<`, `>` to neutralize link spoofing (`<https://evil|Click>`)
 *   and channel/user mention injection (`<!channel>`, `<!here>`, `<!everyone>`, `<@U...>`).
 * - Strips non-printable control characters (preserving spaces/newlines).
 */
export function escapeSlackMrkdwn(raw: unknown, maxLen = MAX_FIELD_VALUE_LEN): string {
  if (raw === null || raw === undefined) return '';
  const str = String(raw);
  const redacted = redactSecretsInString(redactSecretString(str));
  // Strip control characters except newline/tab
  let cleaned = redacted.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  // Escape Slack mrkdwn special entities in required order (& first)
  cleaned = cleaned
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  if (cleaned.length > maxLen) {
    return `${cleaned.slice(0, Math.max(1, maxLen - 1))}…`;
  }
  return cleaned;
}

/**
 * Escapes plain_text Slack fields (headers, button text) with secret scrubbing and length bounds.
 */
export function sanitizeSlackPlainText(raw: unknown, maxLen = MAX_HEADER_LEN): string {
  if (raw === null || raw === undefined) return '';
  const redacted = redactSecretsInString(redactSecretString(String(raw)));
  const cleaned = redacted
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\x00-\x1F\x7F]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .trim();
  if (cleaned.length > maxLen) {
    return `${cleaned.slice(0, Math.max(1, maxLen - 1))}…`;
  }
  return cleaned;
}

function readOptionalString(
  obj: Record<string, unknown>,
  keys: readonly string[]
): string | null {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return null;
}

function readOptionalNumber(
  obj: Record<string, unknown>,
  keys: readonly string[]
): number | null {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'number' && Number.isFinite(val)) {
      return val;
    }
  }
  return null;
}

function buildSafeAppLink(
  appBaseUrl: string | null | undefined,
  queryParams: Record<string, string>
): string | null {
  if (!appBaseUrl) return null;
  let validated: string | null = null;
  try {
    validated = validateOptionalAppBaseUrl(appBaseUrl);
  } catch {
    return null;
  }
  if (!validated) return null;
  const search = new URLSearchParams(queryParams).toString();
  return search ? `${validated}/?${search}` : validated;
}

function formatSeverityBadge(severity: string | null | undefined): string {
  switch ((severity ?? '').toLowerCase()) {
    case 'critical':
      return '[CRITICAL]';
    case 'high':
      return '[HIGH]';
    case 'medium':
      return '[MEDIUM]';
    case 'low':
      return '[LOW]';
    default:
      return '[INFO]';
  }
}

function makeHeaderBlock(text: string): Record<string, unknown> {
  return {
    type: 'header',
    text: {
      type: 'plain_text',
      text: sanitizeSlackPlainText(text, MAX_HEADER_LEN),
      emoji: false,
    },
  };
}

function makeFieldsSection(
  fields: Array<{ label: string; value: string | null | undefined }>
): Record<string, unknown> | null {
  const populated = fields
    .filter((f) => f.value !== null && f.value !== undefined && String(f.value).trim() !== '')
    .slice(0, 10)
    .map((f) => ({
      type: 'mrkdwn',
      text: `*${escapeSlackMrkdwn(f.label, 64)}:*\n${escapeSlackMrkdwn(f.value, MAX_FIELD_VALUE_LEN)}`,
    }));

  if (populated.length === 0) return null;
  return {
    type: 'section',
    fields: populated,
  };
}

function makeMrkdwnSection(markdownText: string): Record<string, unknown> {
  const bounded =
    markdownText.length > MAX_SECTION_TEXT_LEN
      ? `${markdownText.slice(0, MAX_SECTION_TEXT_LEN - 1)}…`
      : markdownText;
  return {
    type: 'section',
    text: {
      type: 'mrkdwn',
      text: bounded,
    },
  };
}

function makeContextBlock(parts: string[]): Record<string, unknown> {
  return {
    type: 'context',
    elements: parts
      .filter((p) => p.trim().length > 0)
      .slice(0, 10)
      .map((p) => ({
        type: 'mrkdwn',
        text: p.slice(0, 400),
      })),
  };
}

function enforcePayloadByteLimit(payload: SlackBlockKitPayload): SlackBlockKitPayload {
  const serialized = JSON.stringify(payload);
  if (Buffer.byteLength(serialized, 'utf8') <= MAX_SLACK_PAYLOAD_BYTES) {
    return payload;
  }

  // Deterministically trim trailing non-header blocks until strictly under 32 KB
  const trimmedBlocks = [...payload.blocks];
  while (
    trimmedBlocks.length > 2 &&
    Buffer.byteLength(
      JSON.stringify({ text: payload.text, blocks: trimmedBlocks }),
      'utf8'
    ) > MAX_SLACK_PAYLOAD_BYTES
  ) {
    trimmedBlocks.splice(trimmedBlocks.length - 1, 1);
  }
  return {
    text: sanitizeSlackPlainText(payload.text, MAX_FALLBACK_TEXT_LEN),
    blocks: trimmedBlocks,
  };
}

/**
 * Reusable Block Kit builder for Critical, High, Medium, Low, and Info findings
 * (`finding.created` and `finding.severity_changed`).
 * Only includes verified fields actually present in the event payload.
 */
export function buildFindingSlackMessage(
  envelope: NormalizedEventEnvelope,
  options: SlackFormatterOptions = {}
): SlackBlockKitPayload {
  const data = envelope.data ?? {};
  const severity = (
    readOptionalString(data, ['severity']) ??
    envelope.severity ??
    'info'
  ).toLowerCase() as DeliveryEventSeverity;
  const previousSeverity = readOptionalString(data, ['previousSeverity', 'previous_severity']);
  const title =
    readOptionalString(data, ['title', 'findingTitle', 'name']) ??
    'Security Finding Reported';
  const findingId = readOptionalString(data, ['findingId', 'finding_id', 'ruleId', 'id']);
  const assessmentId = readOptionalString(data, ['assessmentId', 'assessment_id']);
  const affectedAsset = readOptionalString(data, [
    'affectedAsset',
    'affected_asset',
    'target',
    'targetUrl',
    'asset',
    'endpoint',
  ]);
  const riskSummary = readOptionalString(data, [
    'riskSummary',
    'risk_summary',
    'summary',
    'description',
  ]);
  const detectedAt =
    readOptionalString(data, ['detectedAt', 'detected_at', 'timestamp']) ??
    envelope.eventTimestamp;
  const scannerModule = readOptionalString(data, ['module', 'scanner', 'category']);

  const badge = formatSeverityBadge(severity);
  const isSeverityChange = envelope.eventType === 'finding.severity_changed';
  const headerTitle = isSeverityChange
    ? `${badge} Finding Severity Changed — SoVaEye`
    : `${badge} Security Finding — SoVaEye`;

  const blocks: Array<Record<string, unknown>> = [
    makeHeaderBlock(headerTitle),
    makeMrkdwnSection(`*${escapeSlackMrkdwn(title, 240)}*`),
  ];

  const severityDisplay =
    isSeverityChange && previousSeverity
      ? `${previousSeverity.toUpperCase()} -> ${severity.toUpperCase()}`
      : severity.toUpperCase();

  const fieldsSection = makeFieldsSection([
    { label: 'Severity', value: severityDisplay },
    { label: 'Affected Asset', value: affectedAsset },
    { label: 'Finding ID', value: findingId },
    { label: 'Assessment ID', value: assessmentId },
    { label: 'Scanner / Module', value: scannerModule },
    { label: 'Detected At (UTC)', value: detectedAt },
  ]);
  if (fieldsSection) blocks.push(fieldsSection);

  if (riskSummary) {
    blocks.push(
      makeMrkdwnSection(`*Risk Summary:*\n${escapeSlackMrkdwn(riskSummary, 900)}`)
    );
  }

  const recordLink = buildSafeAppLink(options.appBaseUrl, {
    tab: 'findings',
    ...(findingId ? { findingId } : {}),
    ...(assessmentId ? { assessmentId } : {}),
  });
  if (recordLink) {
    blocks.push(
      makeMrkdwnSection(`<${recordLink}|View finding in SoVaEye>`)
    );
  }

  blocks.push({ type: 'divider' });
  blocks.push(
    makeContextBlock([
      `SoVaEye Event: \`${escapeSlackMrkdwn(envelope.eventType, 64)}\``,
      `Event ID: \`${escapeSlackMrkdwn(envelope.eventId, 64)}\``,
      'Sensitive raw evidence and credentials are excluded.',
    ])
  );

  const fallbackText = sanitizeSlackPlainText(
    `${badge} SoVaEye: ${title}${affectedAsset ? ` (${affectedAsset})` : ''}`,
    MAX_FALLBACK_TEXT_LEN
  );

  return enforcePayloadByteLimit({ text: fallbackText, blocks });
}

/**
 * Reusable Block Kit builder for `assessment.completed`.
 */
export function buildAssessmentCompletedSlackMessage(
  envelope: NormalizedEventEnvelope,
  options: SlackFormatterOptions = {}
): SlackBlockKitPayload {
  const data = envelope.data ?? {};
  const assessmentId = readOptionalString(data, ['assessmentId', 'assessment_id']);
  const target = readOptionalString(data, ['targetUrl', 'target', 'affectedAsset']);
  const profile = readOptionalString(data, ['profile']);
  const findingsCount = readOptionalNumber(data, ['findingsCount', 'findings_count']);
  const durationMs = readOptionalNumber(data, ['durationMs', 'duration_ms']);
  const completedAt =
    readOptionalString(data, ['completedAt', 'completed_at']) ??
    envelope.eventTimestamp;
  const severityCounts =
    data.severityCounts && typeof data.severityCounts === 'object' && !Array.isArray(data.severityCounts)
      ? (data.severityCounts as Record<string, unknown>)
      : null;

  const blocks: Array<Record<string, unknown>> = [
    makeHeaderBlock('Security Assessment Completed — SoVaEye'),
  ];

  const fieldsSection = makeFieldsSection([
    { label: 'Target Asset', value: target },
    { label: 'Assessment ID', value: assessmentId },
    { label: 'Scan Profile', value: profile },
    {
      label: 'Total Findings',
      value: findingsCount !== null ? String(findingsCount) : null,
    },
    {
      label: 'Duration',
      value: durationMs !== null ? `${durationMs} ms` : null,
    },
    { label: 'Completed At (UTC)', value: completedAt },
  ]);
  if (fieldsSection) blocks.push(fieldsSection);

  if (severityCounts) {
    const breakdown = ['critical', 'high', 'medium', 'low', 'info']
      .filter((k) => typeof severityCounts[k] === 'number')
      .map((k) => `${k.toUpperCase()}: ${severityCounts[k]}`)
      .join(' | ');
    if (breakdown) {
      blocks.push(
        makeMrkdwnSection(`*Severity Breakdown:* ${escapeSlackMrkdwn(breakdown, 240)}`)
      );
    }
  }

  const recordLink = buildSafeAppLink(options.appBaseUrl, {
    tab: 'reports',
    ...(assessmentId ? { assessmentId } : {}),
  });
  if (recordLink) {
    blocks.push(makeMrkdwnSection(`<${recordLink}|View assessment report in SoVaEye>`));
  }

  blocks.push({ type: 'divider' });
  blocks.push(
    makeContextBlock([
      `SoVaEye Event: \`${escapeSlackMrkdwn(envelope.eventType, 64)}\``,
      `Event ID: \`${escapeSlackMrkdwn(envelope.eventId, 64)}\``,
    ])
  );

  const fallbackText = sanitizeSlackPlainText(
    `SoVaEye Assessment Completed${target ? ` for ${target}` : ''}${findingsCount !== null ? ` (${findingsCount} findings)` : ''}`,
    MAX_FALLBACK_TEXT_LEN
  );
  return enforcePayloadByteLimit({ text: fallbackText, blocks });
}

/**
 * Reusable Block Kit builder for `assessment.failed`.
 */
export function buildAssessmentFailedSlackMessage(
  envelope: NormalizedEventEnvelope,
  options: SlackFormatterOptions = {}
): SlackBlockKitPayload {
  const data = envelope.data ?? {};
  const assessmentId = readOptionalString(data, ['assessmentId', 'assessment_id']);
  const target = readOptionalString(data, ['targetUrl', 'target', 'affectedAsset']);
  const errorCode = readOptionalString(data, ['errorCode', 'error_code']);
  const errorMessage = readOptionalString(data, ['errorMessage', 'error_message', 'summary']);
  const failedAt =
    readOptionalString(data, ['completedAt', 'failedAt']) ?? envelope.eventTimestamp;

  const blocks: Array<Record<string, unknown>> = [
    makeHeaderBlock('Security Assessment Failed — SoVaEye'),
  ];

  const fieldsSection = makeFieldsSection([
    { label: 'Target Asset', value: target },
    { label: 'Assessment ID', value: assessmentId },
    { label: 'Error Code', value: errorCode },
    { label: 'Timestamp (UTC)', value: failedAt },
  ]);
  if (fieldsSection) blocks.push(fieldsSection);

  if (errorMessage) {
    blocks.push(
      makeMrkdwnSection(`*Failure Summary:*\n${escapeSlackMrkdwn(errorMessage, 600)}`)
    );
  }

  const recordLink = buildSafeAppLink(options.appBaseUrl, {
    tab: 'assessments',
    ...(assessmentId ? { assessmentId } : {}),
  });
  if (recordLink) {
    blocks.push(makeMrkdwnSection(`<${recordLink}|Inspect assessment in SoVaEye>`));
  }

  blocks.push({ type: 'divider' });
  blocks.push(
    makeContextBlock([
      `SoVaEye Event: \`${escapeSlackMrkdwn(envelope.eventType, 64)}\``,
      `Event ID: \`${escapeSlackMrkdwn(envelope.eventId, 64)}\``,
    ])
  );

  const fallbackText = sanitizeSlackPlainText(
    `SoVaEye Assessment Failed${target ? ` for ${target}` : ''}${errorCode ? ` (${errorCode})` : ''}`,
    MAX_FALLBACK_TEXT_LEN
  );
  return enforcePayloadByteLimit({ text: fallbackText, blocks });
}

/**
 * Reusable Block Kit builder for `infrastructure.assessment_completed`.
 */
export function buildInfrastructureAssessmentSlackMessage(
  envelope: NormalizedEventEnvelope,
  options: SlackFormatterOptions = {}
): SlackBlockKitPayload {
  const data = envelope.data ?? {};
  const runId = readOptionalString(data, ['runId', 'assessmentId', 'assessment_id']);
  const adapterId = readOptionalString(data, ['adapterId', 'adapter_id']);
  const profileName = readOptionalString(data, ['profileName', 'targetHost', 'affectedAsset']);
  const status = readOptionalString(data, ['status']);
  const findingsCount = readOptionalNumber(data, ['findingCount', 'findingsCount']);
  const evidenceCount = readOptionalNumber(data, ['evidenceCount']);
  const summary = readOptionalString(data, ['riskSummary', 'summary']);
  const completedAt =
    readOptionalString(data, ['completedAt']) ?? envelope.eventTimestamp;

  const blocks: Array<Record<string, unknown>> = [
    makeHeaderBlock('Infrastructure Assessment Summary — SoVaEye'),
  ];

  const fieldsSection = makeFieldsSection([
    { label: 'Target / Profile', value: profileName },
    { label: 'Adapter', value: adapterId },
    { label: 'Run ID', value: runId },
    { label: 'Status', value: status },
    {
      label: 'Findings',
      value: findingsCount !== null ? String(findingsCount) : null,
    },
    {
      label: 'Evidence Records',
      value: evidenceCount !== null ? String(evidenceCount) : null,
    },
    { label: 'Completed At (UTC)', value: completedAt },
  ]);
  if (fieldsSection) blocks.push(fieldsSection);

  if (summary) {
    blocks.push(
      makeMrkdwnSection(`*Risk Summary:*\n${escapeSlackMrkdwn(summary, 700)}`)
    );
  }

  const recordLink = buildSafeAppLink(options.appBaseUrl, {
    tab: 'infrastructure',
    ...(runId ? { runId } : {}),
  });
  if (recordLink) {
    blocks.push(makeMrkdwnSection(`<${recordLink}|View infrastructure results in SoVaEye>`));
  }

  blocks.push({ type: 'divider' });
  blocks.push(
    makeContextBlock([
      `SoVaEye Event: \`${escapeSlackMrkdwn(envelope.eventType, 64)}\``,
      `Event ID: \`${escapeSlackMrkdwn(envelope.eventId, 64)}\``,
      'Read-only assessment summary; raw credentials/logs excluded.',
    ])
  );

  const fallbackText = sanitizeSlackPlainText(
    `SoVaEye Infrastructure Assessment${adapterId ? ` (${adapterId})` : ''}${status ? `: ${status}` : ''}`,
    MAX_FALLBACK_TEXT_LEN
  );
  return enforcePayloadByteLimit({ text: fallbackText, blocks });
}

/**
 * Reusable Block Kit builder for `delivery.dead_lettered` / delivery failure notifications.
 */
export function buildDeliveryFailureSlackMessage(
  envelope: NormalizedEventEnvelope,
  options: SlackFormatterOptions = {}
): SlackBlockKitPayload {
  const data = envelope.data ?? {};
  const failedDeliveryId = readOptionalString(data, ['deliveryId', 'delivery_id']);
  const failedProvider = readOptionalString(data, ['providerType', 'provider_type']);
  const failedEventType = readOptionalString(data, ['originalEventType', 'failedEventType']);
  const destinationHost = readOptionalString(data, ['destinationHost', 'destination_host']);
  const failureCategory = readOptionalString(data, ['failureCategory', 'failure_category']);
  const attemptCount = readOptionalNumber(data, ['attemptCount', 'attempt_count']);
  const errorSummary = readOptionalString(data, ['errorMessage', 'summary']);

  const blocks: Array<Record<string, unknown>> = [
    makeHeaderBlock('Outbound Delivery Failure Alert — SoVaEye'),
  ];

  const fieldsSection = makeFieldsSection([
    { label: 'Delivery ID', value: failedDeliveryId },
    { label: 'Provider', value: failedProvider },
    { label: 'Original Event', value: failedEventType },
    { label: 'Destination Host', value: destinationHost },
    { label: 'Failure Category', value: failureCategory },
    {
      label: 'Attempts',
      value: attemptCount !== null ? String(attemptCount) : null,
    },
    { label: 'Timestamp (UTC)', value: envelope.eventTimestamp },
  ]);
  if (fieldsSection) blocks.push(fieldsSection);

  if (errorSummary) {
    blocks.push(
      makeMrkdwnSection(`*Failure Detail:*\n${escapeSlackMrkdwn(errorSummary, 500)}`)
    );
  }

  const recordLink = buildSafeAppLink(options.appBaseUrl, {
    tab: 'integrations',
  });
  if (recordLink) {
    blocks.push(makeMrkdwnSection(`<${recordLink}|Inspect delivery queue in SoVaEye>`));
  }

  blocks.push({ type: 'divider' });
  blocks.push(
    makeContextBlock([
      `SoVaEye Event: \`${escapeSlackMrkdwn(envelope.eventType, 64)}\``,
      `Event ID: \`${escapeSlackMrkdwn(envelope.eventId, 64)}\``,
    ])
  );

  const fallbackText = sanitizeSlackPlainText(
    `SoVaEye Outbound Delivery Failed${failedDeliveryId ? ` (${failedDeliveryId})` : ''}${failureCategory ? `: ${failureCategory}` : ''}`,
    MAX_FALLBACK_TEXT_LEN
  );
  return enforcePayloadByteLimit({ text: fallbackText, blocks });
}

/**
 * Reusable Block Kit builder for operator connectivity verification tests.
 */
export function buildConnectionTestSlackMessage(params: {
  integrationName: string;
  channelLabel?: string | null;
  testedAt: string;
  appBaseUrl?: string | null;
}): SlackBlockKitPayload {
  const blocks: Array<Record<string, unknown>> = [
    makeHeaderBlock('SoVaEye Slack Webhook Connectivity Test'),
    makeMrkdwnSection(
      `Authorized connectivity verification message from *SoVaEye* for integration *${escapeSlackMrkdwn(params.integrationName, 100)}*.`
    ),
  ];

  const fieldsSection = makeFieldsSection([
    { label: 'Integration', value: params.integrationName },
    { label: 'Channel Label', value: params.channelLabel ?? null },
    { label: 'Tested At (UTC)', value: params.testedAt },
    { label: 'Classification', value: 'Pilot-Ready' },
  ]);
  if (fieldsSection) blocks.push(fieldsSection);

  const link = buildSafeAppLink(params.appBaseUrl, { tab: 'integrations' });
  if (link) {
    blocks.push(makeMrkdwnSection(`<${link}|Open SoVaEye Integrations>`));
  }

  blocks.push({ type: 'divider' });
  blocks.push(
    makeContextBlock([
      'Dispatched via SoVaEye Stage 8O-B Slack Incoming Webhook provider.',
    ])
  );

  const fallbackText = sanitizeSlackPlainText(
    `SoVaEye connectivity verification for ${params.integrationName}`,
    MAX_FALLBACK_TEXT_LEN
  );
  return enforcePayloadByteLimit({ text: fallbackText, blocks });
}

/**
 * Routes any normalized SoVaEye event envelope to its dedicated Slack Block Kit builder.
 */
export function formatSlackMessageForEnvelope(
  envelope: NormalizedEventEnvelope,
  options: SlackFormatterOptions = {}
): SlackBlockKitPayload {
  switch (envelope.eventType) {
    case 'finding.created':
    case 'finding.severity_changed':
      return buildFindingSlackMessage(envelope, options);
    case 'assessment.completed':
      return buildAssessmentCompletedSlackMessage(envelope, options);
    case 'assessment.failed':
      return buildAssessmentFailedSlackMessage(envelope, options);
    case 'infrastructure.assessment_completed':
      return buildInfrastructureAssessmentSlackMessage(envelope, options);
    case 'delivery.dead_lettered':
    case 'delivery.failed':
      return buildDeliveryFailureSlackMessage(envelope, options);
    default: {
      const blocks: Array<Record<string, unknown>> = [
        makeHeaderBlock('SoVaEye Operational Event'),
        makeFieldsSection([
          { label: 'Event Type', value: envelope.eventType },
          { label: 'Event ID', value: envelope.eventId },
          { label: 'Severity', value: envelope.severity?.toUpperCase() ?? null },
          { label: 'Timestamp (UTC)', value: envelope.eventTimestamp },
        ]) ?? makeMrkdwnSection(`Event \`${escapeSlackMrkdwn(envelope.eventType, 100)}\``),
        { type: 'divider' },
        makeContextBlock([`SoVaEye Event ID: \`${escapeSlackMrkdwn(envelope.eventId, 64)}\``]),
      ];
      return enforcePayloadByteLimit({
        text: sanitizeSlackPlainText(
          `SoVaEye Event: ${envelope.eventType}`,
          MAX_FALLBACK_TEXT_LEN
        ),
        blocks,
      });
    }
  }
}
