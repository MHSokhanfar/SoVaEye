export {
  SLACK_PROVIDER_TYPE,
  SLACK_SUBSCRIBABLE_EVENT_TYPES,
  SlackIntegrationError,
  type CreateSlackIntegrationInput,
  type SlackBlockKitPayload,
  type SlackConnectionTestResult,
  type SlackConnectionTestStatus,
  type SlackEventCatalogEntry,
  type SlackEventType,
  type SlackIntegrationRecord,
  type SlackIntegrationsOverview,
  type UpdateSlackIntegrationInput,
} from './types.ts';

export {
  ALLOWED_SLACK_WEBHOOK_HOSTS,
  SLACK_LOGICAL_DEST_PREFIX,
  buildSlackLogicalDestination,
  buildSlackSecretAad,
  maskSlackWebhookUrl,
  parseSlackLogicalDestination,
  scrubSlackSecrets,
  validateOptionalAppBaseUrl,
  validateSlackWebhookUrl,
  type ValidatedSlackWebhookUrl,
} from './slackSecurity.ts';

export {
  SEVERITY_RANK,
  SOVAEYE_SLACK_EVENT_CATALOG,
  isVerifiedSoVaEyeEvent,
  meetsSeverityThreshold,
  validateEventSubscriptions,
  validateMinSeverity,
} from './slackEventCatalog.ts';

export {
  MAX_SLACK_PAYLOAD_BYTES,
  buildAssessmentCompletedSlackMessage,
  buildAssessmentFailedSlackMessage,
  buildConnectionTestSlackMessage,
  buildDeliveryFailureSlackMessage,
  buildFindingSlackMessage,
  buildInfrastructureAssessmentSlackMessage,
  escapeSlackMrkdwn,
  formatSlackMessageForEnvelope,
  sanitizeSlackPlainText,
} from './slackMessageFormatter.ts';

export {
  SlackIncomingWebhookProvider,
  type SlackCredentialResolver,
  type SlackIncomingWebhookProviderOptions,
} from './slackWebhookProvider.ts';

export { SlackIntegrationRepository } from './slackIntegrationRepository.ts';

export {
  SLACK_DELIVERY_SEMANTICS_NOTE,
  SlackIntegrationService,
  type SlackAdminStatusSummary,
  type SlackDispatchEventInput,
  type SlackDispatchSummary,
  type SlackIntegrationServiceOptions,
} from './slackIntegrationService.ts';
