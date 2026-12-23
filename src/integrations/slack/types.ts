import type { SecretVaultStatus } from '../../ai/secretVault.ts';
import type { DeliveryEventSeverity } from '../delivery/types.ts';

export const SLACK_PROVIDER_TYPE = 'slack_incoming_webhook' as const;

export const SLACK_SUBSCRIBABLE_EVENT_TYPES = [
  'finding.created',
  'finding.severity_changed',
  'assessment.completed',
  'assessment.failed',
  'infrastructure.assessment_completed',
  'delivery.dead_lettered',
] as const;

export type SlackEventType = (typeof SLACK_SUBSCRIBABLE_EVENT_TYPES)[number];

export interface SlackEventCatalogEntry {
  readonly eventType: SlackEventType;
  readonly label: string;
  readonly category: 'findings' | 'assessments' | 'infrastructure' | 'delivery';
  readonly description: string;
  readonly producerSource: string;
  readonly supportsMinSeverity: boolean;
}

export type SlackConnectionTestStatus =
  | 'untested'
  | 'test_successful'
  | 'invalid_webhook'
  | 'rate_limited'
  | 'server_error'
  | 'tls_error'
  | 'timeout'
  | 'redirect_rejected'
  | 'ssrf_blocked'
  | 'network_error';

/**
 * Public/API representation of a configured Slack Incoming Webhook integration.
 * NEVER includes the plaintext webhook URL or encrypted ciphertext/IV/authTag.
 */
export interface SlackIntegrationRecord {
  readonly id: string;
  readonly providerType: typeof SLACK_PROVIDER_TYPE;
  readonly name: string;
  readonly channelLabel: string | null;
  readonly enabled: boolean;
  readonly hasWebhookUrl: boolean;
  readonly webhookUrlMaskedHint: string;
  readonly webhookUrlKeyFingerprint: string;
  readonly webhookUrlUpdatedAt: string;
  readonly subscriptions: readonly SlackEventType[];
  readonly minSeverity: DeliveryEventSeverity;
  readonly appBaseUrl: string | null;
  readonly lastTestStatus: SlackConnectionTestStatus;
  readonly lastTestedAt: string | null;
  readonly lastTestHttpStatus: number | null;
  readonly lastTestLatencyMs: number | null;
  readonly lastTestError: string | null;
  readonly lastDeliveryAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly createdBy: string | null;
}

export interface CreateSlackIntegrationInput {
  readonly name: string;
  readonly channelLabel?: string | null;
  readonly webhookUrl: string;
  readonly enabled?: boolean;
  readonly subscriptions?: readonly string[];
  readonly minSeverity?: string;
  readonly appBaseUrl?: string | null;
}

export interface UpdateSlackIntegrationInput {
  readonly name?: string;
  readonly channelLabel?: string | null;
  readonly webhookUrl?: string;
  readonly enabled?: boolean;
  readonly subscriptions?: readonly string[];
  readonly minSeverity?: string;
  readonly appBaseUrl?: string | null;
}

export interface SlackConnectionTestResult {
  readonly integrationId: string;
  readonly status: SlackConnectionTestStatus;
  readonly success: boolean;
  readonly httpStatus: number | null;
  readonly latencyMs: number;
  readonly testedAt: string;
  readonly message: string;
  readonly failureCategory: string | null;
  readonly acknowledgmentNote: string;
}

export interface SlackIntegrationsOverview {
  readonly integrations: readonly SlackIntegrationRecord[];
  readonly vault: SecretVaultStatus;
  readonly eventCatalog: readonly SlackEventCatalogEntry[];
  readonly deliverySemanticsNote: string;
}

export interface SlackBlockKitPayload {
  readonly text: string;
  readonly blocks: ReadonlyArray<Record<string, unknown>>;
}

export class SlackIntegrationError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'SlackIntegrationError';
    this.code = code;
    this.statusCode = statusCode;
  }
}
