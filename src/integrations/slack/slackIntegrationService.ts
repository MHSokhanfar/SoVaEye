import { randomUUID } from 'node:crypto';
import type { ProviderSecretVault } from '../../ai/secretVault.ts';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import type { AuditLogService } from '../../ops/auditLog.ts';
import type { OperationalDatabase } from '../../ops/database.ts';
import type { DeliveryEngine } from '../delivery/deliveryEngine.ts';
import type {
  DeliveryEventSeverity,
  DeliveryLifecycleStatus,
  DeliveryListPage,
} from '../delivery/types.ts';
import {
  SOVAEYE_SLACK_EVENT_CATALOG,
  isVerifiedSoVaEyeEvent,
  meetsSeverityThreshold,
} from './slackEventCatalog.ts';
import { SlackIntegrationRepository } from './slackIntegrationRepository.ts';
import { buildSlackLogicalDestination, scrubSlackSecrets } from './slackSecurity.ts';
import { SlackIncomingWebhookProvider } from './slackWebhookProvider.ts';
import {
  SLACK_PROVIDER_TYPE,
  SlackIntegrationError,
  type CreateSlackIntegrationInput,
  type SlackConnectionTestResult,
  type SlackEventType,
  type SlackIntegrationRecord,
  type SlackIntegrationsOverview,
  type UpdateSlackIntegrationInput,
} from './types.ts';

export const SLACK_DELIVERY_SEMANTICS_NOTE =
  'HTTP 200 with body "ok" confirms Slack Incoming Webhook ingestion acknowledgment only; it does not guarantee visual display in muted, archived, or remapped channels. Delivery semantics are at-least-once via the Stage 8O-A persistent queue.';

export interface SlackIntegrationServiceOptions {
  readonly db: OperationalDatabase;
  readonly vault: ProviderSecretVault;
  readonly auditLog: AuditLogService;
  readonly deliveryEngine: DeliveryEngine;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  readonly defaultAppBaseUrl?: string | null;
}

export interface SlackDispatchEventInput {
  readonly eventType: string;
  readonly eventId?: string;
  readonly eventTimestamp?: string;
  readonly severity?: DeliveryEventSeverity | null;
  readonly metadata?: Record<string, unknown>;
  readonly data: Record<string, unknown>;
  readonly actorId?: string | null;
}

export interface SlackDispatchSummary {
  readonly eventType: string;
  readonly enqueuedCount: number;
  readonly deduplicatedCount: number;
  readonly skippedCount: number;
  readonly deliveryIds: readonly string[];
  readonly ignoredReason:
    | null
    | 'unverified_event'
    | 'loop_guard_self_delivery'
    | 'no_matching_integrations';
}

export interface SlackAdminStatusSummary {
  readonly total: number;
  readonly enabled: number;
  readonly verified: number;
  readonly failed: number;
  readonly status:
    | 'connected'
    | 'configured'
    | 'connection_failed'
    | 'implemented_not_configured';
}

function buildSafeIdempotencyKey(
  integrationId: string,
  eventType: string,
  eventId: string
): string {
  const sanitizedEventId = eventId.replace(/[^a-zA-Z0-9._:/-]/g, '_');
  const raw = `slack:${integrationId}:${eventType}:${sanitizedEventId}`;
  return raw.slice(0, 128);
}

/**
 * Enterprise Slack Integration Service (Stage 8O-B).
 *
 * Reuses the existing Stage 8O-A `DeliveryEngine` (queue, retries, dead-letter,
 * worker, recovery) and `ProviderSecretVault` (AES-256-GCM encryption).
 * Registers `SlackIncomingWebhookProvider` automatically onto `DeliveryEngine`.
 */
export class SlackIntegrationService {
  readonly repository: SlackIntegrationRepository;
  readonly provider: SlackIncomingWebhookProvider;
  private readonly vault: ProviderSecretVault;
  private readonly auditLog: AuditLogService;
  private readonly deliveryEngine: DeliveryEngine;

  constructor(options: SlackIntegrationServiceOptions) {
    this.vault = options.vault;
    this.auditLog = options.auditLog;
    this.deliveryEngine = options.deliveryEngine;
    this.repository = new SlackIntegrationRepository(options.db, options.vault);
    this.provider = new SlackIncomingWebhookProvider({
      credentialResolver: this.repository,
      dnsResolver: options.dnsResolver,
      transport: options.transport,
      defaultAppBaseUrl: options.defaultAppBaseUrl ?? null,
    });
    this.deliveryEngine.registerProvider(this.provider);
  }

  getOverview(): SlackIntegrationsOverview {
    return {
      integrations: this.repository.list(),
      vault: this.vault.getStatus(),
      eventCatalog: SOVAEYE_SLACK_EVENT_CATALOG,
      deliverySemanticsNote: SLACK_DELIVERY_SEMANTICS_NOTE,
    };
  }

  listIntegrations(): SlackIntegrationRecord[] {
    return this.repository.list();
  }

  getIntegration(id: string): SlackIntegrationRecord {
    const record = this.repository.getById(id);
    if (!record) {
      throw new SlackIntegrationError(
        'SLACK_INTEGRATION_NOT_FOUND',
        404,
        `Slack integration "${id}" was not found.`
      );
    }
    return record;
  }

  createIntegration(
    input: CreateSlackIntegrationInput,
    actorId: string | null = null
  ): SlackIntegrationRecord {
    const record = this.repository.create(input, actorId);
    this.auditLog.record({
      actorId,
      action: 'slack_integration.created',
      targetResource: `slack_integration:${record.id}`,
      outcome: 'success',
      metadata: {
        integrationId: record.id,
        name: record.name,
        channelLabel: record.channelLabel,
        enabled: record.enabled,
        maskedHint: record.webhookUrlMaskedHint,
        subscriptions: record.subscriptions,
        minSeverity: record.minSeverity,
      },
    });
    return record;
  }

  updateIntegration(
    id: string,
    input: UpdateSlackIntegrationInput,
    actorId: string | null = null
  ): SlackIntegrationRecord {
    const { record, secretRotated } = this.repository.update(id, input);
    this.auditLog.record({
      actorId,
      action: 'slack_integration.updated',
      targetResource: `slack_integration:${record.id}`,
      outcome: 'success',
      metadata: {
        integrationId: record.id,
        name: record.name,
        channelLabel: record.channelLabel,
        enabled: record.enabled,
        maskedHint: record.webhookUrlMaskedHint,
        subscriptions: record.subscriptions,
        minSeverity: record.minSeverity,
        secretRotated,
      },
    });
    if (secretRotated) {
      this.auditLog.record({
        actorId,
        action: 'slack_integration.secret_rotated',
        targetResource: `slack_integration:${record.id}`,
        outcome: 'success',
        metadata: {
          integrationId: record.id,
          name: record.name,
          maskedHint: record.webhookUrlMaskedHint,
          keyFingerprint: record.webhookUrlKeyFingerprint,
        },
      });
    }
    return record;
  }

  setEnabled(
    id: string,
    enabled: boolean,
    actorId: string | null = null
  ): SlackIntegrationRecord {
    const record = this.repository.setEnabled(id, enabled);
    this.auditLog.record({
      actorId,
      action: enabled ? 'slack_integration.enabled' : 'slack_integration.disabled',
      targetResource: `slack_integration:${record.id}`,
      outcome: 'success',
      metadata: {
        integrationId: record.id,
        name: record.name,
        enabled: record.enabled,
      },
    });
    return record;
  }

  updateSubscriptions(
    id: string,
    subscriptions: readonly string[],
    minSeverity: string | undefined,
    actorId: string | null = null
  ): SlackIntegrationRecord {
    const record = this.repository.updateSubscriptions(
      id,
      subscriptions,
      minSeverity
    );
    this.auditLog.record({
      actorId,
      action: 'slack_integration.subscriptions_updated',
      targetResource: `slack_integration:${record.id}`,
      outcome: 'success',
      metadata: {
        integrationId: record.id,
        name: record.name,
        subscriptions: record.subscriptions,
        minSeverity: record.minSeverity,
      },
    });
    return record;
  }

  deleteIntegration(
    id: string,
    actorId: string | null = null
  ): SlackIntegrationRecord {
    const deleted = this.repository.delete(id);

    // Best-effort cancellation of queued/retry_scheduled deliveries targeting the deleted integration.
    try {
      const pending = this.deliveryEngine.listDeliveries({
        providerType: SLACK_PROVIDER_TYPE,
        destinationUrl: buildSlackLogicalDestination(deleted.id),
        limit: 100,
        offset: 0,
      });
      for (const item of pending.deliveries) {
        if (item.status === 'queued' || item.status === 'retry_scheduled') {
          try {
            this.deliveryEngine.cancelDelivery(item.id, actorId);
          } catch {
            // Ignore race if worker claimed concurrently
          }
        }
      }
    } catch {
      // Non-fatal cleanup
    }

    this.auditLog.record({
      actorId,
      action: 'slack_integration.deleted',
      targetResource: `slack_integration:${deleted.id}`,
      outcome: 'success',
      metadata: {
        integrationId: deleted.id,
        name: deleted.name,
        maskedHint: deleted.webhookUrlMaskedHint,
      },
    });
    return deleted;
  }

  async testConnection(
    id: string,
    actorId: string | null = null
  ): Promise<SlackConnectionTestResult> {
    const resolved = this.repository.resolveDecryptedWebhook(id);
    if (!resolved) {
      throw new SlackIntegrationError(
        'SLACK_INTEGRATION_NOT_FOUND',
        404,
        `Slack integration "${id}" was not found.`
      );
    }

    const testedAt = new Date().toISOString();
    const result = await this.provider.sendConnectionTest({
      webhookUrl: resolved.webhookUrl,
      integrationName: resolved.name,
      channelLabel: resolved.channelLabel,
      appBaseUrl: resolved.appBaseUrl,
      timeoutMs: this.deliveryEngine.config.requestTimeoutMs,
      maxResponseBytes: this.deliveryEngine.config.maxResponseBytes,
    });

    const sanitizedError = result.errorMessage
      ? scrubSlackSecrets(result.errorMessage, resolved.webhookUrl)
      : null;

    this.repository.recordTestResult(id, {
      status: result.testStatus,
      testedAt,
      httpStatus: result.httpStatus,
      latencyMs: result.durationMs,
      errorMessage: sanitizedError,
    });

    this.auditLog.record({
      actorId,
      action: 'slack_integration.tested',
      targetResource: `slack_integration:${id}`,
      outcome: result.success ? 'success' : 'failure',
      metadata: {
        integrationId: id,
        name: resolved.name,
        testStatus: result.testStatus,
        httpStatus: result.httpStatus,
        latencyMs: result.durationMs,
        failureCategory: result.failureCategory,
      },
    });

    return {
      integrationId: id,
      status: result.testStatus,
      success: result.success,
      httpStatus: result.httpStatus,
      latencyMs: result.durationMs,
      testedAt,
      message: result.success
        ? 'Slack webhook endpoint acknowledged the test message (HTTP 200 "ok").'
        : sanitizedError || 'Slack webhook connectivity test failed.',
      failureCategory: result.failureCategory,
      acknowledgmentNote: SLACK_DELIVERY_SEMANTICS_NOTE,
    };
  }

  /**
   * Dispatches a verified SoVaEye operational event to all enabled Slack integrations
   * subscribed to that event type via the Stage 8O-A persistent DeliveryEngine.
   */
  dispatchEvent(input: SlackDispatchEventInput): SlackDispatchSummary {
    const eventType = String(input?.eventType ?? '').trim();
    if (!isVerifiedSoVaEyeEvent(eventType)) {
      return {
        eventType,
        enqueuedCount: 0,
        deduplicatedCount: 0,
        skippedCount: 0,
        deliveryIds: [],
        ignoredReason: 'unverified_event',
      };
    }

    // Recursion / infinite-loop guard: never emit Slack alerts for dead-lettered Slack deliveries.
    if (
      eventType === 'delivery.dead_lettered' &&
      String(input.data?.providerType ?? '') === SLACK_PROVIDER_TYPE
    ) {
      return {
        eventType,
        enqueuedCount: 0,
        deduplicatedCount: 0,
        skippedCount: 0,
        deliveryIds: [],
        ignoredReason: 'loop_guard_self_delivery',
      };
    }

    const matching = this.repository.listEnabledForEvent(eventType);
    if (matching.length === 0) {
      return {
        eventType,
        enqueuedCount: 0,
        deduplicatedCount: 0,
        skippedCount: 0,
        deliveryIds: [],
        ignoredReason: 'no_matching_integrations',
      };
    }

    const eventId =
      typeof input.eventId === 'string' && input.eventId.trim()
        ? input.eventId.trim()
        : `evt_${randomUUID().replace(/-/g, '')}`;

    let enqueuedCount = 0;
    let deduplicatedCount = 0;
    let skippedCount = 0;
    const deliveryIds: string[] = [];

    for (const integration of matching) {
      if (
        (eventType === 'finding.created' ||
          eventType === 'finding.severity_changed') &&
        !meetsSeverityThreshold(input.severity, integration.minSeverity)
      ) {
        skippedCount += 1;
        continue;
      }

      const result = this.deliveryEngine.enqueueForProvider(
        {
          providerType: SLACK_PROVIDER_TYPE,
          destinationUrl: buildSlackLogicalDestination(integration.id),
          destinationHost: 'hooks.slack.com',
          destinationRef: integration.webhookUrlMaskedHint,
          eventType,
          eventId,
          eventTimestamp: input.eventTimestamp,
          severity: input.severity ?? null,
          metadata: {
            ...(input.metadata ?? {}),
            integrationId: integration.id,
            integrationName: integration.name,
            channelLabel: integration.channelLabel,
          },
          data: input.data,
          idempotencyKey: buildSafeIdempotencyKey(
            integration.id,
            eventType,
            eventId
          ),
        },
        input.actorId ?? 'system:slack-dispatcher'
      );

      deliveryIds.push(result.delivery.id);
      if (result.deduplicated) {
        deduplicatedCount += 1;
      } else {
        enqueuedCount += 1;
      }
    }

    return {
      eventType,
      enqueuedCount,
      deduplicatedCount,
      skippedCount,
      deliveryIds,
      ignoredReason: null,
    };
  }

  listDeliveries(filters?: {
    integrationId?: string;
    status?: DeliveryLifecycleStatus;
    eventType?: SlackEventType | string;
    limit?: number;
    offset?: number;
  }): DeliveryListPage {
    const destinationUrl = filters?.integrationId
      ? buildSlackLogicalDestination(filters.integrationId.trim())
      : undefined;
    return this.deliveryEngine.listDeliveries({
      providerType: SLACK_PROVIDER_TYPE,
      destinationUrl,
      status: filters?.status,
      eventType: filters?.eventType,
      limit: filters?.limit,
      offset: filters?.offset,
    });
  }

  getAdminStatusSummary(): SlackAdminStatusSummary {
    const list = this.repository.list();
    const total = list.length;
    const enabled = list.filter((i) => i.enabled).length;
    const verified = list.filter(
      (i) => i.enabled && i.lastTestStatus === 'test_successful'
    ).length;
    const failed = list.filter(
      (i) =>
        i.enabled &&
        i.lastTestStatus !== 'untested' &&
        i.lastTestStatus !== 'test_successful'
    ).length;

    let status: SlackAdminStatusSummary['status'] = 'implemented_not_configured';
    if (total > 0) {
      if (verified > 0) {
        status = 'connected';
      } else if (failed > 0 && enabled === failed) {
        status = 'connection_failed';
      } else {
        status = 'configured';
      }
    }

    return { total, enabled, verified, failed, status };
  }
}
