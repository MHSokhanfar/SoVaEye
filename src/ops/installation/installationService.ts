import type { OperationalDatabase } from '../database';
import type { AuditLogService } from '../auditLog';
import type { IamService } from '../../iam/index';
import type { ProviderSecretVault } from '../../ai/secretVault';
import type { AiProviderService } from '../../ai/providerService';
import type { DeliveryEngine } from '../../integrations/delivery/index';
import type { SlackIntegrationService } from '../../integrations/slack/index';
import type {
  SplunkEsIntegrationService,
  SplunkIntegrationService,
} from '../../integrations/splunk/index';
import type { BackupRestoreCoordinator } from '../restoreCoordinator';
import type { BackupReplicationManager } from '../backupReplication';
import type { BackupScheduler } from '../backupScheduler';
import type { OperationalHealthService } from '../operationalHealth';
import type { ComplianceScheduler } from '../../compliance/index';
import type { ValidatedRuntimeConfig } from '../runtimeConfig';
import { runConfigurationValidation } from './configValidationEngine';
import {
  inspectDatabaseAndStorage,
  type StorageCheckFsAdapter,
} from './databaseStorageChecks';
import type {
  ConfigSettingStatus,
  ConfigValidationIssue,
  ConfigValidationReport,
  InstallationComponentState,
  InstallationComponentStatus,
  InstallationReadinessAssessment,
  InstallationReadinessClassification,
  InstallationStatusSnapshot,
  IntegrationConnectivityTestRequest,
  IntegrationConnectivityTestResponse,
  IntegrationReadinessEntry,
  IntegrationReadinessStage,
  IntegrationTargetReadiness,
  IntegrationTypeId,
  ReadinessCriterionResult,
  SecretVaultReadiness,
  TlsReverseProxyPosture,
} from './types';

export const INTEGRATION_STAGE_LABELS: Record<IntegrationReadinessStage, string> = {
  not_configured: 'Not Configured',
  configuration_present: 'Configuration Present',
  validated_locally: 'Validated Locally',
  connectivity_tested: 'Connectivity Tested',
  authentication_validated: 'Authentication Validated',
  operational: 'Operational',
};

const STAGE_ORDER: readonly IntegrationReadinessStage[] = [
  'not_configured',
  'configuration_present',
  'validated_locally',
  'connectivity_tested',
  'authentication_validated',
  'operational',
];

function highestStage(stages: readonly IntegrationReadinessStage[]): IntegrationReadinessStage {
  let maxIdx = 0;
  for (const s of stages) {
    const idx = STAGE_ORDER.indexOf(s);
    if (idx > maxIdx) maxIdx = idx;
  }
  return STAGE_ORDER[maxIdx];
}

function sanitizeShortError(raw: string | null | undefined): string | null {
  if (!raw) return null;
  // Strip any bearer/token/credential-like substrings conservatively
  const scrubbed = raw
    .replace(/Bearer\s+[A-Za-z0-9._\-+/=]+/gi, 'Bearer [REDACTED]')
    .replace(/Splunk\s+[A-Za-z0-9._\-+/=]+/gi, 'Splunk [REDACTED]')
    .replace(/https?:\/\/[^/\s:@]+:[^/\s@]+@/gi, 'https://[REDACTED]@')
    .replace(/(sk-[A-Za-z0-9_-]{8,}|xai-[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{8,})/g, '[REDACTED]')
    .replace(/hooks\.slack\.com\/services\/[^\s"']+/gi, 'hooks.slack.com/services/[REDACTED]');
  return scrubbed.length > 220 ? `${scrubbed.slice(0, 217)}...` : scrubbed;
}

export class InstallationOperationError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'InstallationOperationError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface InstallationConfigServiceDeps {
  readonly config: ValidatedRuntimeConfig;
  readonly envProvider: () => Readonly<Record<string, string | undefined>>;
  readonly db: OperationalDatabase;
  readonly auditLog: AuditLogService;
  readonly iamService: IamService;
  readonly secretVault: ProviderSecretVault;
  readonly aiProviders: AiProviderService;
  readonly deliveryEngine: DeliveryEngine;
  readonly slackIntegrations: SlackIntegrationService;
  readonly splunkIntegrations: SplunkIntegrationService;
  readonly splunkEsIntegrations: SplunkEsIntegrationService;
  readonly backupRestoreCoordinator: BackupRestoreCoordinator;
  readonly backupReplicationManager: BackupReplicationManager;
  readonly backupScheduler: BackupScheduler;
  readonly complianceScheduler: ComplianceScheduler;
  readonly operationalHealth: OperationalHealthService;
  readonly startedAtMs: number;
  readonly fsAdapter?: StorageCheckFsAdapter;
  readonly readFileSync?: (filePath: string, encoding: BufferEncoding) => string;
  readonly existsSync?: (filePath: string) => boolean;
  readonly nowProvider?: () => Date;
}

/**
 * Centralized Stage 9G Installation, Configuration & Deployment Readiness Service.
 *
 * Security & operational invariants:
 * - Read and local-validation methods NEVER initiate outbound network requests.
 * - No secret values, master encryption keys, tokens, or raw credentials are returned or audited.
 * - Live integration connectivity checks execute ONLY on explicit authorized administrator request,
 *   delegating to each integration's existing hardened transport/SSRF/TLS implementation.
 */
export class InstallationConfigService {
  private readonly deps: InstallationConfigServiceDeps;
  private readonly nowProvider: () => Date;
  private lastLocalValidationAt: string | null = null;

  constructor(deps: InstallationConfigServiceDeps) {
    this.deps = deps;
    this.nowProvider = deps.nowProvider ?? (() => new Date());
  }

  private getEncryptedConsumersBreakdown(): {
    aiProviders: number;
    slackIntegrations: number;
    splunkHecIntegrations: number;
    splunkEsIntegrations: number;
    total: number;
  } {
    if (!this.deps.db.isOpen()) {
      return {
        aiProviders: 0,
        slackIntegrations: 0,
        splunkHecIntegrations: 0,
        splunkEsIntegrations: 0,
        total: 0,
      };
    }

    let aiProvidersCount = 0;
    let slackCount = 0;
    let splunkHecCount = 0;
    let splunkEsCount = 0;

    try {
      aiProvidersCount = this.deps.aiProviders
        .listProviders()
        .filter((p) => p.hasApiKey).length;
    } catch {
      aiProvidersCount = 0;
    }

    try {
      slackCount = this.deps.slackIntegrations
        .listIntegrations()
        .filter((s) => s.hasWebhookUrl).length;
    } catch {
      slackCount = 0;
    }

    try {
      splunkHecCount = this.deps.splunkIntegrations
        .listIntegrations()
        .filter((s) => s.hasHecToken).length;
    } catch {
      splunkHecCount = 0;
    }

    try {
      splunkEsCount = this.deps.splunkEsIntegrations
        .listIntegrations()
        .filter((s) => s.hasCredentials).length;
    } catch {
      splunkEsCount = 0;
    }

    return {
      aiProviders: aiProvidersCount,
      slackIntegrations: slackCount,
      splunkHecIntegrations: splunkHecCount,
      splunkEsIntegrations: splunkEsCount,
      total: aiProvidersCount + slackCount + splunkHecCount + splunkEsCount,
    };
  }

  private inspectSecretVaultReadiness(nowIso: string): SecretVaultReadiness {
    const status = this.deps.secretVault.getStatus();
    const consumers = this.getEncryptedConsumersBreakdown();
    const isProd = (this.deps.envProvider().NODE_ENV ?? '').trim().toLowerCase() === 'production';

    const issues: ConfigValidationIssue[] = [];
    let seq = 0;
    const pushIssue = (issue: Omit<ConfigValidationIssue, 'id'>) => {
      seq += 1;
      issues.push({ id: `vault_${seq}`, ...issue });
    };

    const encryptionValidationStatus: 'valid' | 'invalid' | 'not_configured' = !status.configured
      ? 'not_configured'
      : status.valid
        ? 'valid'
        : 'invalid';

    let state: InstallationComponentState = 'ready';
    if (encryptionValidationStatus === 'invalid') {
      state = 'misconfigured';
      pushIssue({
        domain: 'secret_vault',
        severity: 'error',
        settingKey: 'SOVAEYE_PROVIDER_SECRET_KEY',
        code: 'VAULT_MASTER_KEY_INVALID',
        title: 'SecretVault master encryption key is invalid',
        message:
          'SOVAEYE_PROVIDER_SECRET_KEY is configured but does not decode to a valid 32-byte key (64 hex chars or 44-char base64). Encrypted credential storage and decryption will fail closed.',
        remediation:
          'Supply a valid 32-byte key via SOVAEYE_PROVIDER_SECRET_KEY (openssl rand -hex 32) and restart the server.',
        restartRequired: true,
      });
    } else if (encryptionValidationStatus === 'not_configured') {
      if (consumers.total > 0 || isProd) {
        state = 'misconfigured';
        pushIssue({
          domain: 'secret_vault',
          severity: 'error',
          settingKey: 'SOVAEYE_PROVIDER_SECRET_KEY',
          code:
            consumers.total > 0
              ? 'VAULT_KEY_MISSING_WITH_ENCRYPTED_CONSUMERS'
              : 'VAULT_KEY_MISSING_IN_PRODUCTION',
          title:
            consumers.total > 0
              ? 'SecretVault key missing while encrypted credentials exist'
              : 'SecretVault key required for production deployments',
          message:
            consumers.total > 0
              ? `${consumers.total} integration credential record(s) rely on SecretVault AES-256-GCM encryption, but SOVAEYE_PROVIDER_SECRET_KEY is not configured.`
              : 'SOVAEYE_PROVIDER_SECRET_KEY is not configured in production mode; persistent encrypted credential storage is disabled.',
          remediation:
            'Configure SOVAEYE_PROVIDER_SECRET_KEY in the server environment (using the original key if restoring existing encrypted credentials) and restart.',
          restartRequired: true,
        });
      } else {
        state = 'not_configured';
        pushIssue({
          domain: 'secret_vault',
          severity: 'warning',
          settingKey: 'SOVAEYE_PROVIDER_SECRET_KEY',
          code: 'VAULT_KEY_UNSET_DEV',
          title: 'SecretVault encryption key is not configured',
          message:
            'Persistent encrypted storage for AI providers, Slack webhooks, Splunk HEC tokens, and Splunk ES credentials is unavailable until SOVAEYE_PROVIDER_SECRET_KEY is set.',
          remediation:
            'Generate a 32-byte key (openssl rand -hex 32), set SOVAEYE_PROVIDER_SECRET_KEY, store an offline recovery copy in your enterprise secret manager, and restart.',
          restartRequired: true,
        });
      }
    } else {
      state = 'ready';
    }

    const keyRotationReadiness: SecretVaultReadiness['keyRotationReadiness'] = !status.valid
      ? 'unavailable'
      : status.previousKeyConfigured
        ? 'rotation_key_loaded'
        : 'ready_for_rotation';

    return {
      checkedAt: nowIso,
      state,
      encryptionConfigured: status.configured,
      masterKeyAvailable: status.valid,
      encryptionValidationStatus,
      persistentEncryptedStorageAvailable: status.persistentStorageEnabled,
      keyRotationReadiness,
      algorithm: 'aes-256-gcm',
      aadBindingEnabled: true,
      externalKmsIntegrated: false,
      encryptedConsumersCount: consumers.total,
      encryptedConsumersBreakdown: {
        aiProviders: consumers.aiProviders,
        slackIntegrations: consumers.slackIntegrations,
        splunkHecIntegrations: consumers.splunkHecIntegrations,
        splunkEsIntegrations: consumers.splunkEsIntegrations,
      },
      recoveryLimitations: [
        'SecretVault uses local AES-256-GCM authenticated encryption with record-bound AAD and an environment-managed master key (no external KMS integration).',
        'SQLite backups exclude SOVAEYE_PROVIDER_SECRET_KEY by design; disaster recovery of encrypted integration credentials requires restoring the matching master key (or previous rotation key).',
        'Losing the master key makes existing encrypted AI provider, Slack, Splunk HEC, and Splunk ES credentials irrecoverable and requires re-entering integration secrets after recovery.',
      ],
      issues,
    };
  }

  private inspectTlsAndReverseProxy(env: Readonly<Record<string, string | undefined>>): TlsReverseProxyPosture {
    const nodeEnv = (env.NODE_ENV ?? 'development').trim().toLowerCase() || 'development';
    const appUrl = (env.APP_URL ?? '').trim();
    const appUrlConfigured = appUrl.length > 0;
    const appUrlUsesHttps = /^https:\/\//i.test(appUrl);
    const trustProxyConfigured = (env.SOVAEYE_TRUST_PROXY ?? '').trim().length > 0;
    const bootstrapOriginAllowlistConfigured =
      (env.SOVAEYE_BOOTSTRAP_ALLOWED_ORIGINS ?? '').trim().length > 0;

    const customCaBundles = {
      splunkHecConfigured: (env.SOVAEYE_SPLUNK_CA_CERT_PATH ?? '').trim().length > 0,
      splunkEsConfigured: (env.SOVAEYE_SPLUNK_ES_CA_CERT_PATH ?? '').trim().length > 0,
      remoteBackupConfigured: (env.SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH ?? '').trim().length > 0,
    };

    let state: InstallationComponentState = 'ready';
    let summary =
      'TLS certificate verification is enforced on all outbound integrations; configure HTTPS reverse proxy for external access.';

    if (nodeEnv === 'production' && (!appUrlConfigured || !appUrlUsesHttps)) {
      state = 'requires_attention';
      summary = !appUrlConfigured
        ? 'APP_URL is not configured for production reverse-proxy deployment.'
        : 'APP_URL does not use https://; terminate TLS at an enterprise reverse proxy.';
    } else if (appUrlConfigured && appUrlUsesHttps && trustProxyConfigured) {
      state = 'ready';
      summary =
        'HTTPS APP_URL and reverse-proxy trust configuration are present with strict outbound TLS verification.';
    } else if (appUrlConfigured && !appUrlUsesHttps) {
      state = 'requires_attention';
      summary = 'APP_URL uses HTTP; HTTPS is recommended behind a TLS-terminating reverse proxy.';
    }

    return {
      state,
      nodeEnv,
      appUrlConfigured,
      appUrlUsesHttps,
      trustProxyConfigured,
      bootstrapOriginAllowlistConfigured,
      customCaBundles,
      tlsVerificationEnforced: true,
      summary,
    };
  }

  private buildIntegrationReadiness(
    vaultReadiness: SecretVaultReadiness,
    nowIso: string
  ): readonly IntegrationReadinessEntry[] {
    const dbOpen = this.deps.db.isOpen();

    // 1. AI Providers
    const aiTargets: IntegrationTargetReadiness[] = dbOpen
      ? this.deps.aiProviders.listProviders().map((p) => {
          const tested = Boolean(p.lastTestedAt);
          const connected = p.healthStatus === 'test_successful';
          const failed =
            tested && p.healthStatus !== 'test_successful' && p.healthStatus !== 'untested';
          let stage: IntegrationReadinessStage = 'configuration_present';
          let state: InstallationComponentState = 'configured';
          if (connected && p.enabled) {
            stage = 'operational';
            state = 'ready';
          } else if (connected && !p.enabled) {
            stage = 'authentication_validated';
            state = 'configured';
          } else if (tested && failed) {
            stage = 'connectivity_tested';
            state = 'requires_attention';
          } else if (p.hasApiKey && vaultReadiness.masterKeyAvailable) {
            stage = 'validated_locally';
            state = 'configured';
          } else if (p.hasApiKey && !vaultReadiness.masterKeyAvailable) {
            stage = 'configuration_present';
            state = 'misconfigured';
          }

          return {
            id: p.id,
            name: `${p.name} (${p.providerType})`,
            enabled: p.enabled,
            stage,
            state,
            localValidationSummary: p.hasApiKey
              ? vaultReadiness.masterKeyAvailable
                ? `Encrypted API key stored (${p.apiKeyMaskedHint ?? 'redacted'}); model ${p.model}.`
                : 'Encrypted API key present, but SecretVault master key is unavailable.'
              : `No API key persisted; model ${p.model}.`,
            lastTestedAt: p.lastTestedAt,
            lastTestOutcome: !tested ? 'untested' : connected ? 'success' : 'failure',
            lastErrorSummary: sanitizeShortError(p.lastErrorMessage),
            testable: p.enabled && vaultReadiness.masterKeyAvailable,
          };
        })
      : [];

    const aiEntry = this.summarizeIntegrationEntry({
      type: 'ai_providers',
      label: 'AI Providers',
      targets: aiTargets,
      supportsLiveConnectivityTest: true,
      requiredPermissionToTest: 'ai_providers.manage',
      authoritativeLocation: {
        workspace: 'administration',
        tabId: 'ai_providers',
        label: 'Administration → AI Providers',
      },
      notConfiguredSummary: 'No AI providers configured yet (optional for core security assessments).',
      notConfiguredRemediation:
        'Configure an AI provider in Administration → AI Providers if AI-assisted narrative reports are required.',
    });

    // 2. Slack Webhooks
    const slackTargets: IntegrationTargetReadiness[] = dbOpen
      ? this.deps.slackIntegrations.listIntegrations().map((s) => {
          const tested = Boolean(s.lastTestedAt);
          const succeeded = s.lastTestStatus === 'test_successful';
          const failed =
            tested && s.lastTestStatus !== 'test_successful' && s.lastTestStatus !== 'untested';
          let stage: IntegrationReadinessStage = 'configuration_present';
          let state: InstallationComponentState = 'configured';
          if (succeeded && s.enabled) {
            stage = 'operational';
            state = 'ready';
          } else if (succeeded && !s.enabled) {
            stage = 'authentication_validated';
            state = 'configured';
          } else if (tested && failed) {
            stage = 'connectivity_tested';
            state = 'requires_attention';
          } else if (s.hasWebhookUrl && vaultReadiness.masterKeyAvailable) {
            stage = 'validated_locally';
            state = 'configured';
          } else if (s.hasWebhookUrl && !vaultReadiness.masterKeyAvailable) {
            stage = 'configuration_present';
            state = 'misconfigured';
          }

          return {
            id: s.id,
            name: s.channelLabel ? `${s.name} (${s.channelLabel})` : s.name,
            enabled: s.enabled,
            stage,
            state,
            localValidationSummary: vaultReadiness.masterKeyAvailable
              ? `Encrypted Slack webhook (${s.webhookUrlMaskedHint}); ${s.subscriptions.length} event subscription(s).`
              : 'Encrypted Slack webhook stored, but SecretVault master key is unavailable.',
            lastTestedAt: s.lastTestedAt,
            lastTestOutcome: !tested ? 'untested' : succeeded ? 'success' : 'failure',
            lastErrorSummary: sanitizeShortError(s.lastTestError),
            testable: vaultReadiness.masterKeyAvailable,
          };
        })
      : [];

    const slackEntry = this.summarizeIntegrationEntry({
      type: 'slack_webhooks',
      label: 'Slack Webhooks',
      targets: slackTargets,
      supportsLiveConnectivityTest: true,
      requiredPermissionToTest: 'slack.manage',
      authoritativeLocation: {
        workspace: 'integrations',
        tabId: 'slack',
        label: 'Integrations & CLI → Slack',
      },
      notConfiguredSummary: 'No Slack webhook destinations configured.',
      notConfiguredRemediation:
        'Configure Slack notification webhooks in Integrations & CLI → Slack.',
    });

    // 3. Generic Webhook Delivery Engine
    const deliveryCfg = this.deps.deliveryEngine.getSanitizedConfig();
    const deliveryHealth = this.deps.deliveryEngine.getHealth();
    const deliveryStage: IntegrationReadinessStage = !deliveryCfg.workerEnabled
      ? 'not_configured'
      : deliveryHealth.workerRunning
        ? 'validated_locally'
        : 'configuration_present';
    const deliveryState: InstallationComponentState = !deliveryCfg.workerEnabled
      ? 'not_configured'
      : deliveryHealth.workerRunning
        ? deliveryHealth.deadLetterCount > 0
          ? 'requires_attention'
          : 'ready'
        : 'unavailable';

    const webhookEntry: IntegrationReadinessEntry = {
      type: 'webhook_delivery',
      label: 'Webhook Delivery Engine',
      state: deliveryState,
      stage: deliveryStage,
      stageLabel: INTEGRATION_STAGE_LABELS[deliveryStage],
      configuredCount: deliveryCfg.workerEnabled ? 1 : 0,
      enabledCount: deliveryCfg.workerEnabled ? 1 : 0,
      operationalCount: deliveryCfg.workerEnabled && deliveryHealth.workerRunning ? 1 : 0,
      supportsLiveConnectivityTest: false,
      requiredPermissionToTest: 'integrations.test',
      authoritativeLocation: {
        workspace: 'integrations',
        tabId: 'webhooks',
        label: 'Integrations & CLI → Webhook Delivery',
      },
      lastValidatedAt: nowIso,
      summary: deliveryCfg.workerEnabled
        ? deliveryHealth.workerRunning
          ? `Delivery worker running (queued: ${deliveryHealth.queuedCount}, dead-letter: ${deliveryHealth.deadLetterCount}, allowed hosts: ${deliveryCfg.allowedHosts.length}).`
          : 'Webhook delivery worker is enabled in configuration but not currently running.'
        : 'Webhook delivery worker is disabled by environment configuration.',
      remediation:
        deliveryHealth.deadLetterCount > 0
          ? 'Inspect and replay or resolve dead-lettered webhook deliveries in Integrations & CLI → Webhook Delivery.'
          : !deliveryCfg.workerEnabled
            ? 'Set SOVAEYE_DELIVERY_WORKER_ENABLED=true and restart to activate asynchronous webhook delivery.'
            : null,
      targets: [
        {
          id: 'delivery-engine',
          name: 'Outbound Delivery Worker',
          enabled: deliveryCfg.workerEnabled,
          stage: deliveryStage,
          state: deliveryState,
          localValidationSummary: `Timeout ${deliveryCfg.requestTimeoutMs}ms, max attempts ${deliveryCfg.maxAttempts}, SSRF allowlist hosts: ${deliveryCfg.allowedHosts.length}.`,
          lastTestedAt: null,
          lastTestOutcome: 'untested',
          lastErrorSummary:
            deliveryHealth.deadLetterCount > 0
              ? `${deliveryHealth.deadLetterCount} dead-letter delivery record(s) require operator review.`
              : null,
          testable: false,
        },
      ],
    };

    // 4. Splunk HEC
    const splunkHecTargets: IntegrationTargetReadiness[] = dbOpen
      ? this.deps.splunkIntegrations.listIntegrations().map((s) => {
          const tested = Boolean(s.lastTestedAt);
          const succeeded = s.lastTestStatus === 'test_successful';
          const failed =
            tested && s.lastTestStatus !== 'test_successful' && s.lastTestStatus !== 'untested';
          let stage: IntegrationReadinessStage = 'configuration_present';
          let state: InstallationComponentState = 'configured';
          if (succeeded && s.enabled) {
            stage = 'operational';
            state = 'ready';
          } else if (succeeded && !s.enabled) {
            stage = 'authentication_validated';
            state = 'configured';
          } else if (tested && failed) {
            stage = 'connectivity_tested';
            state = 'requires_attention';
          } else if (s.hasHecToken && vaultReadiness.masterKeyAvailable) {
            stage = 'validated_locally';
            state = 'configured';
          } else if (s.hasHecToken && !vaultReadiness.masterKeyAvailable) {
            stage = 'configuration_present';
            state = 'misconfigured';
          }

          return {
            id: s.id,
            name: `${s.name} (${s.hecEndpointHost})`,
            enabled: s.enabled,
            stage,
            state,
            localValidationSummary: vaultReadiness.masterKeyAvailable
              ? `Encrypted HEC token (${s.hecTokenMaskedHint}); scope ${s.destinationScope}; index ${s.targetIndex ?? 'default'}.`
              : 'Encrypted HEC token stored, but SecretVault master key is unavailable.',
            lastTestedAt: s.lastTestedAt,
            lastTestOutcome: !tested ? 'untested' : succeeded ? 'success' : 'failure',
            lastErrorSummary: sanitizeShortError(s.lastTestError),
            testable: vaultReadiness.masterKeyAvailable,
          };
        })
      : [];

    const splunkHecEntry = this.summarizeIntegrationEntry({
      type: 'splunk_hec',
      label: 'Splunk HEC',
      targets: splunkHecTargets,
      supportsLiveConnectivityTest: true,
      requiredPermissionToTest: 'splunk.manage',
      authoritativeLocation: {
        workspace: 'integrations',
        tabId: 'splunk_hec',
        label: 'Integrations & CLI → Splunk HEC',
      },
      notConfiguredSummary: 'No Splunk HEC destinations configured.',
      notConfiguredRemediation:
        'Configure Splunk HEC endpoints and tokens in Integrations & CLI → Splunk HEC.',
    });

    // 5. Splunk ES REST (read-only)
    const splunkEsTargets: IntegrationTargetReadiness[] = dbOpen
      ? this.deps.splunkEsIntegrations.listIntegrations().map((s) => {
          const tested = Boolean(s.lastConnectionTestAt);
          const connected = s.connectionStatus === 'connected';
          const failed =
            tested &&
            s.connectionStatus !== 'connected' &&
            s.connectionStatus !== 'untested';
          let stage: IntegrationReadinessStage = 'configuration_present';
          let state: InstallationComponentState = 'configured';
          if (connected && s.enabled) {
            stage = 'operational';
            state = 'ready';
          } else if (connected && !s.enabled) {
            stage = 'authentication_validated';
            state = 'configured';
          } else if (tested && failed) {
            stage = 'connectivity_tested';
            state = 'requires_attention';
          } else if (s.hasCredentials && vaultReadiness.masterKeyAvailable) {
            stage = 'validated_locally';
            state = 'configured';
          } else if (s.hasCredentials && !vaultReadiness.masterKeyAvailable) {
            stage = 'configuration_present';
            state = 'misconfigured';
          }

          return {
            id: s.id,
            name: `${s.name} (${s.endpointHost}:${s.endpointPort})`,
            enabled: s.enabled,
            stage,
            state,
            localValidationSummary: vaultReadiness.masterKeyAvailable
              ? `Read-only REST (${s.authenticationType}); encrypted credential (${s.credentialMaskedHint}); status ${s.connectionStatus}.`
              : 'Encrypted Splunk ES credential stored, but SecretVault master key is unavailable.',
            lastTestedAt: s.lastConnectionTestAt,
            lastTestOutcome: !tested ? 'untested' : connected ? 'success' : 'failure',
            lastErrorSummary: sanitizeShortError(s.lastErrorMessage),
            testable: vaultReadiness.masterKeyAvailable,
          };
        })
      : [];

    const splunkEsEntry = this.summarizeIntegrationEntry({
      type: 'splunk_es_rest',
      label: 'Splunk ES REST (Read-Only)',
      targets: splunkEsTargets,
      supportsLiveConnectivityTest: true,
      requiredPermissionToTest: 'splunk_es.manage',
      authoritativeLocation: {
        workspace: 'integrations',
        tabId: 'splunk_es',
        label: 'Integrations & CLI → Splunk ES',
      },
      notConfiguredSummary:
        'No Splunk ES REST integrations configured (live tenant validation remains pending).',
      notConfiguredRemediation:
        'Configure read-only Splunk ES connectivity in Integrations & CLI → Splunk ES when a Splunk ES tenant is onboarded.',
    });

    // 6. S3-Compatible Off-Site Backup Storage
    const remoteStatus = this.deps.backupReplicationManager.getSanitizedRemoteStatus();
    const caps = remoteStatus.capabilities;
    let s3Stage: IntegrationReadinessStage = 'not_configured';
    let s3State: InstallationComponentState = 'not_configured';
    let s3Summary = 'Off-site S3-compatible backup replication storage is not configured.';
    let s3Remediation: string | null =
      'Configure an S3-compatible endpoint, bucket, and environment credentials in Administration → Backup & Recovery if off-site disaster recovery is required.';

    if (remoteStatus.configured || remoteStatus.endpointUrl || remoteStatus.bucket) {
      if (remoteStatus.configurationError) {
        s3Stage = 'configuration_present';
        s3State = 'misconfigured';
        s3Summary = `Off-site S3 configuration has an error: ${sanitizeShortError(remoteStatus.configurationError) ?? 'invalid settings'}.`;
        s3Remediation =
          'Review S3 endpoint, bucket, credentials, and CA bundle configuration in Administration → Backup & Recovery.';
      } else if (caps) {
        if (caps.reachable && caps.bucketAccessible && remoteStatus.enabled) {
          s3Stage = 'operational';
          s3State = 'ready';
          s3Summary = `S3 bucket ${remoteStatus.bucket} verified reachable and accessible (TLS verified: ${caps.tlsVerified ? 'yes' : 'no'}).`;
          s3Remediation = null;
        } else if (caps.reachable && caps.bucketAccessible && !remoteStatus.enabled) {
          s3Stage = 'authentication_validated';
          s3State = 'configured';
          s3Summary = `S3 bucket ${remoteStatus.bucket} verified accessible, but remote replication is currently disabled.`;
          s3Remediation = 'Enable off-site replication in Administration → Backup & Recovery when ready.';
        } else {
          s3Stage = 'connectivity_tested';
          s3State = 'requires_attention';
          s3Summary = `Last S3 connectivity check failed (${caps.errorCode ?? 'UNREACHABLE'}).`;
          s3Remediation =
            'Check S3 endpoint reachability, TLS CA bundle, SSRF allowlist, and IAM bucket permissions.';
        }
      } else if (remoteStatus.credentialsConfigured) {
        s3Stage = 'validated_locally';
        s3State = 'configured';
        s3Summary = `S3 endpoint and bucket (${remoteStatus.bucket}) validated locally; live connectivity has not been tested yet.`;
        s3Remediation = 'Run an explicit S3 connectivity test to verify bucket reachability and credentials.';
      } else {
        s3Stage = 'configuration_present';
        s3State = 'misconfigured';
        s3Summary =
          'S3 endpoint/bucket is configured, but SOVAEYE_BACKUP_S3_ACCESS_KEY_ID / SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY are not set.';
        s3Remediation = 'Set S3 access credentials in the server environment and restart.';
      }
    }

    const s3Targets: IntegrationTargetReadiness[] =
      remoteStatus.configured || remoteStatus.endpointUrl || remoteStatus.bucket
        ? [
            {
              id: 's3-remote-backup',
              name: remoteStatus.bucket
                ? `${remoteStatus.bucket} (${remoteStatus.region || 'default-region'})`
                : 'Off-Site S3 Storage',
              enabled: remoteStatus.enabled,
              stage: s3Stage,
              state: s3State,
              localValidationSummary: remoteStatus.credentialsConfigured
                ? `Endpoint configured; credential source: ${remoteStatus.credentialSource}; custom CA: ${remoteStatus.tlsCaBundleConfigured ? 'yes' : 'no'}.`
                : 'S3 environment credentials are not configured.',
              lastTestedAt: caps?.checkedAt ?? null,
              lastTestOutcome: !caps
                ? 'untested'
                : caps.reachable && caps.bucketAccessible
                  ? 'success'
                  : 'failure',
              lastErrorSummary: sanitizeShortError(
                caps?.errorMessage ?? remoteStatus.configurationError
              ),
              testable:
                Boolean(remoteStatus.endpointUrl && remoteStatus.bucket) &&
                remoteStatus.credentialsConfigured &&
                !remoteStatus.configurationError,
            },
          ]
        : [];

    const s3Entry: IntegrationReadinessEntry = {
      type: 's3_backup_storage',
      label: 'S3-Compatible Backup Storage',
      state: s3State,
      stage: s3Stage,
      stageLabel: INTEGRATION_STAGE_LABELS[s3Stage],
      configuredCount: s3Targets.length,
      enabledCount: remoteStatus.enabled && s3Targets.length > 0 ? 1 : 0,
      operationalCount: s3Stage === 'operational' ? 1 : 0,
      supportsLiveConnectivityTest: true,
      requiredPermissionToTest: 'backups.restore',
      authoritativeLocation: {
        workspace: 'administration',
        tabId: 'backup_recovery',
        label: 'Administration → Backup & Recovery',
      },
      lastValidatedAt: caps?.checkedAt ?? null,
      summary: s3Summary,
      remediation: s3Remediation,
      targets: s3Targets,
    };

    return [
      aiEntry,
      slackEntry,
      webhookEntry,
      splunkHecEntry,
      splunkEsEntry,
      s3Entry,
    ];
  }

  private summarizeIntegrationEntry(params: {
    readonly type: IntegrationTypeId;
    readonly label: string;
    readonly targets: readonly IntegrationTargetReadiness[];
    readonly supportsLiveConnectivityTest: boolean;
    readonly requiredPermissionToTest: string;
    readonly authoritativeLocation: IntegrationReadinessEntry['authoritativeLocation'];
    readonly notConfiguredSummary: string;
    readonly notConfiguredRemediation: string;
  }): IntegrationReadinessEntry {
    const { targets } = params;
    if (targets.length === 0) {
      return {
        type: params.type,
        label: params.label,
        state: 'not_configured',
        stage: 'not_configured',
        stageLabel: INTEGRATION_STAGE_LABELS.not_configured,
        configuredCount: 0,
        enabledCount: 0,
        operationalCount: 0,
        supportsLiveConnectivityTest: params.supportsLiveConnectivityTest,
        requiredPermissionToTest: params.requiredPermissionToTest,
        authoritativeLocation: params.authoritativeLocation,
        lastValidatedAt: null,
        summary: params.notConfiguredSummary,
        remediation: params.notConfiguredRemediation,
        targets: [],
      };
    }

    const enabledCount = targets.filter((t) => t.enabled).length;
    const operationalCount = targets.filter((t) => t.stage === 'operational').length;
    const misconfiguredCount = targets.filter((t) => t.state === 'misconfigured').length;
    const attentionCount = targets.filter((t) => t.state === 'requires_attention').length;
    const stage = highestStage(targets.map((t) => t.stage));
    const latestTested = targets
      .map((t) => t.lastTestedAt)
      .filter((v): v is string => Boolean(v))
      .sort()
      .reverse()[0] ?? null;

    let state: InstallationComponentState = 'configured';
    if (misconfiguredCount > 0) {
      state = 'misconfigured';
    } else if (operationalCount > 0 && attentionCount === 0) {
      state = 'ready';
    } else if (attentionCount > 0) {
      state = 'requires_attention';
    } else {
      state = 'configured';
    }

    const summary =
      misconfiguredCount > 0
        ? `${misconfiguredCount} of ${targets.length} configured target(s) are misconfigured (check SecretVault or endpoint policy).`
        : operationalCount > 0
          ? `${operationalCount} of ${targets.length} target(s) verified operational (${enabledCount} enabled).`
          : attentionCount > 0
            ? `${attentionCount} of ${targets.length} target(s) failed their last connectivity test.`
            : `${targets.length} target(s) validated locally; live connectivity has not been tested yet.`;

    const remediation =
      misconfiguredCount > 0
        ? `Resolve configuration or SecretVault errors in ${params.authoritativeLocation.label}.`
        : attentionCount > 0
          ? `Review connectivity errors and re-test in ${params.authoritativeLocation.label}.`
          : operationalCount === 0
            ? 'Run an explicit connectivity test to validate network reachability and authentication.'
            : null;

    return {
      type: params.type,
      label: params.label,
      state,
      stage,
      stageLabel: INTEGRATION_STAGE_LABELS[stage],
      configuredCount: targets.length,
      enabledCount,
      operationalCount,
      supportsLiveConnectivityTest: params.supportsLiveConnectivityTest,
      requiredPermissionToTest: params.requiredPermissionToTest,
      authoritativeLocation: params.authoritativeLocation,
      lastValidatedAt: latestTested,
      summary,
      remediation,
      targets,
    };
  }

  getInstallationStatus(): InstallationStatusSnapshot {
    const now = this.nowProvider();
    const nowIso = now.toISOString();
    const env = this.deps.envProvider();
    const isProd = (env.NODE_ENV ?? '').trim().toLowerCase() === 'production';

    const dbStorage = inspectDatabaseAndStorage({
      db: this.deps.db,
      dbPath: this.deps.config.dbPath,
      backupDir: this.deps.config.backupDir,
      isProduction: isProd,
      fsAdapter: this.deps.fsAdapter,
      nowIso,
    });

    const secretVault = this.inspectSecretVaultReadiness(nowIso);
    const tlsAndReverseProxy = this.inspectTlsAndReverseProxy(env);
    const integrations = this.buildIntegrationReadiness(secretVault, nowIso);

    // First-run setup & Super Admin status
    let setupCompleted = false;
    let setupStatus: 'pending' | 'in_progress' | 'completed' = 'pending';
    let setupCompletedAt: string | null = null;
    let activeSuperAdminCount = 0;
    let totalUsersCount = 0;
    let totalPermissionsCount = 83;

    if (this.deps.db.isOpen()) {
      try {
        const boot = this.deps.iamService.getBootstrapStatus();
        setupCompleted = boot.setupCompleted;
        setupStatus = boot.setupStatus;
        setupCompletedAt = boot.setupCompletedAt;

        const diag = this.deps.iamService.getAuthDiagnostics();
        totalUsersCount = diag.totalUsers;
        totalPermissionsCount = diag.totalPermissions;

        const users = this.deps.iamService.listUsers({ status: 'active' });
        activeSuperAdminCount = users.filter((u) =>
          u.roles.some((r) => r.slug === 'super_admin')
        ).length;
      } catch {
        // Keep safe defaults if DB is unreachable or mid-failure
      }
    }

    const superAdminProvisioned = activeSuperAdminCount > 0;
    const initState: InstallationComponentState = !this.deps.db.isOpen()
      ? 'unavailable'
      : setupCompleted && superAdminProvisioned
        ? 'ready'
        : 'requires_attention';

    // Backup & recovery posture (derived from authoritative Stage 9A/9B/9C health snapshot)
    let localBackupCount = 0;
    let verifiedBackupCount = 0;
    let latestBackupAt: string | null = null;
    let latestVerifiedBackupAt: string | null = null;
    const restoreInProgress = this.deps.backupRestoreCoordinator.isRestoreInProgress();
    const schedulerStatus = this.deps.backupScheduler.getStatus();
    const remoteStatus = this.deps.backupReplicationManager.getSanitizedRemoteStatus();

    try {
      const unified = this.deps.operationalHealth.getUnifiedHealth();
      localBackupCount = unified.backupPosture.local.totalBackups;
      verifiedBackupCount = unified.backupPosture.local.completeBackups;
      latestBackupAt = unified.backupPosture.local.lastBackupCreatedAt;
      latestVerifiedBackupAt = unified.backupPosture.local.lastBackupVerifiedAt;
    } catch {
      // Fall back safely if DB is closed
    }

    const backupDirCheck = dbStorage.directories.find((d) => d.id === 'backup_dir');
    const restoreStagingCheck = dbStorage.directories.find((d) => d.id === 'restore_staging_dir');

    let backupState: InstallationComponentState = 'ready';
    let backupSummary = `${verifiedBackupCount} verified local backup(s) available.`;
    if (backupDirCheck && !backupDirCheck.writable) {
      backupState = 'unavailable';
      backupSummary = 'Backup directory is missing or not writable.';
    } else if (restoreInProgress) {
      backupState = 'requires_attention';
      backupSummary = 'A database restore operation is currently in progress.';
    } else if (verifiedBackupCount === 0) {
      backupState = 'requires_attention';
      backupSummary = 'No verified local backup has been created yet; create an initial baseline backup.';
    } else if (remoteStatus.enabled && remoteStatus.configurationError) {
      backupState = 'misconfigured';
      backupSummary = 'Local backups are available, but off-site S3 replication is misconfigured.';
    }

    const restoreReadinessState: InstallationComponentState =
      restoreInProgress
        ? 'requires_attention'
        : !dbStorage.accessible || (restoreStagingCheck && !restoreStagingCheck.writable)
          ? 'unavailable'
          : verifiedBackupCount > 0
            ? 'ready'
            : 'requires_attention';

    // Background workers status
    const deliveryHealth = this.deps.deliveryEngine.getHealth();
    const deliveryCfg = this.deps.deliveryEngine.getSanitizedConfig();
    const complianceRunning = this.deps.complianceScheduler.isRunning();
    const backupSchedulerRunning = this.deps.backupScheduler.isRunning();
    const scheduleTimeStr = `${String(schedulerStatus.config.hour).padStart(2, '0')}:${String(
      schedulerStatus.config.minute
    ).padStart(2, '0')}`;

    const workers = [
      {
        id: 'webhook_delivery_worker',
        label: 'Webhook Delivery Worker',
        enabled: deliveryCfg.workerEnabled,
        running: deliveryHealth.workerRunning,
        state: !deliveryCfg.workerEnabled
          ? 'disabled'
          : deliveryHealth.workerRunning
            ? 'healthy'
            : 'unhealthy',
        summary: !deliveryCfg.workerEnabled
          ? 'Disabled by configuration.'
          : deliveryHealth.workerRunning
            ? `Running (queued: ${deliveryHealth.queuedCount}, dead-letter: ${deliveryHealth.deadLetterCount}).`
            : 'Enabled but stopped.',
      },
      {
        id: 'backup_scheduler',
        label: 'Automated Backup Scheduler',
        enabled: schedulerStatus.config.enabled,
        running: backupSchedulerRunning,
        state: this.deps.db.isMemory
          ? 'not_applicable'
          : backupSchedulerRunning
            ? schedulerStatus.config.enabled
              ? 'healthy'
              : 'idle'
            : 'stopped',
        summary: this.deps.db.isMemory
          ? 'Inactive in in-memory database mode.'
          : backupSchedulerRunning
            ? schedulerStatus.config.enabled
              ? `Active (${schedulerStatus.config.frequency} at ${scheduleTimeStr} ${schedulerStatus.config.timezone}).`
              : 'Scheduler loop loaded; automated schedule is currently disabled.'
            : 'Scheduler loop is stopped.',
      },
      {
        id: 'compliance_scheduler',
        label: 'Continuous Compliance Scheduler',
        enabled: !this.deps.db.isMemory,
        running: complianceRunning,
        state: this.deps.db.isMemory
          ? 'not_applicable'
          : complianceRunning
            ? 'healthy'
            : 'stopped',
        summary: this.deps.db.isMemory
          ? 'Inactive in in-memory database mode.'
          : complianceRunning
            ? 'Active for scheduled compliance snapshot evaluations.'
            : 'Compliance scheduler is stopped.',
      },
    ] as const;

    const enabledWorkers = workers.filter((w) => w.enabled);
    const runningWorkers = workers.filter((w) => w.running).length;
    const anyEnabledWorkerStopped = enabledWorkers.some(
      (w) => w.state === 'unhealthy' || w.state === 'stopped'
    );
    const workersState: InstallationComponentState = anyEnabledWorkerStopped
      ? 'requires_attention'
      : 'ready';

    // Top-level component cards
    const components: InstallationComponentStatus[] = [
      {
        id: 'first_run_iam',
        label: 'First-Run Setup & Super Admin IAM',
        category: 'core',
        state: initState,
        summary:
          initState === 'ready'
            ? `Setup completed; ${activeSuperAdminCount} active Super Admin account(s) across ${totalUsersCount} user(s) and ${totalPermissionsCount} IAM permissions.`
            : !this.deps.db.isOpen()
              ? 'Database is unavailable; unable to verify setup status.'
              : 'First-run setup or Super Admin provisioning is incomplete.',
        lastCheckedAt: nowIso,
        authoritativeLocation: {
          workspace: 'administration',
          tabId: 'users',
          label: 'Administration → Users & IAM',
        },
        remediation:
          initState === 'ready'
            ? null
            : 'Complete the Stage 9F First-Run Setup Wizard or provision an active Super Admin via CLI.',
        details: {
          setupStatus,
          setupCompleted,
          activeSuperAdminCount,
          totalUsersCount,
          totalPermissionsCount,
        },
      },
      {
        id: 'database_storage',
        label: 'Database & Storage Readiness',
        category: 'storage',
        state: dbStorage.state,
        summary: dbStorage.accessible
          ? `SQLite ${dbStorage.walModeEnabled ? 'WAL' : dbStorage.journalMode ?? 'standard'} mode, Schema v${dbStorage.schemaVersion ?? '?'}, integrity ${dbStorage.integrityOk ? 'OK' : 'FAILED'}.`
          : 'SQLite database is unavailable.',
        lastCheckedAt: dbStorage.checkedAt,
        authoritativeLocation: {
          workspace: 'administration',
          tabId: 'system_ops',
          label: 'Administration → System Ops',
        },
        remediation: dbStorage.issues[0]?.remediation ?? null,
        details: {
          storageMode: dbStorage.storageMode,
          schemaVersion: dbStorage.schemaVersion,
          walModeEnabled: dbStorage.walModeEnabled,
          integrityOk: dbStorage.integrityOk,
          diskSpaceState: dbStorage.diskSpaceState,
        },
      },
      {
        id: 'secret_vault',
        label: 'SecretVault & Encryption',
        category: 'security',
        state: secretVault.state,
        summary: secretVault.masterKeyAvailable
          ? `AES-256-GCM active (${secretVault.encryptedConsumersCount} encrypted consumer(s)); key rotation: ${secretVault.keyRotationReadiness}.`
          : secretVault.encryptionValidationStatus === 'invalid'
            ? 'Master key is malformed; encrypted storage fails closed.'
            : 'SOVAEYE_PROVIDER_SECRET_KEY is not configured; encrypted credential persistence disabled.',
        lastCheckedAt: secretVault.checkedAt,
        authoritativeLocation: {
          workspace: 'administration',
          tabId: 'platform_config',
          label: 'Administration → Platform Config',
        },
        remediation: secretVault.issues[0]?.remediation ?? null,
        details: {
          algorithm: secretVault.algorithm,
          masterKeyAvailable: secretVault.masterKeyAvailable,
          encryptedConsumersCount: secretVault.encryptedConsumersCount,
          externalKmsIntegrated: secretVault.externalKmsIntegrated,
        },
      },
      {
        id: 'backup_dr',
        label: 'Backup & Disaster Recovery',
        category: 'backup',
        state: backupState,
        summary: backupSummary,
        lastCheckedAt: nowIso,
        authoritativeLocation: {
          workspace: 'administration',
          tabId: 'backup_recovery',
          label: 'Administration → Backup & Recovery',
        },
        remediation:
          verifiedBackupCount === 0
            ? 'Create and verify an initial baseline backup in Administration → Backup & Recovery.'
            : backupState === 'unavailable'
              ? 'Ensure SOVAEYE_BACKUP_DIR exists and is readable and writable.'
              : null,
        details: {
          localBackupCount,
          verifiedBackupCount,
          schedulerEnabled: schedulerStatus.config.enabled,
          remoteReplicationEnabled: remoteStatus.enabled,
          restoreReadinessState,
        },
      },
      {
        id: 'tls_reverse_proxy',
        label: 'TLS & Reverse Proxy Posture',
        category: 'security',
        state: tlsAndReverseProxy.state,
        summary: tlsAndReverseProxy.summary,
        lastCheckedAt: nowIso,
        authoritativeLocation: {
          workspace: 'administration',
          tabId: 'platform_config',
          label: 'Administration → Platform Config',
        },
        remediation:
          tlsAndReverseProxy.state === 'requires_attention'
            ? 'Configure APP_URL with https:// and set SOVAEYE_TRUST_PROXY when behind an enterprise reverse proxy.'
            : null,
        details: {
          nodeEnv: tlsAndReverseProxy.nodeEnv,
          appUrlUsesHttps: tlsAndReverseProxy.appUrlUsesHttps,
          trustProxyConfigured: tlsAndReverseProxy.trustProxyConfigured,
          tlsVerificationEnforced: tlsAndReverseProxy.tlsVerificationEnforced,
        },
      },
      {
        id: 'background_workers',
        label: 'Background Workers & Schedulers',
        category: 'runtime',
        state: workersState,
        summary: `${runningWorkers} of ${workers.length} background worker loops currently active.`,
        lastCheckedAt: nowIso,
        authoritativeLocation: {
          workspace: 'administration',
          tabId: 'system_ops',
          label: 'Administration → System Ops',
        },
        remediation: anyEnabledWorkerStopped
          ? 'Inspect System Ops health diagnostics and restart the affected worker or runtime.'
          : null,
        details: {
          totalWorkers: workers.length,
          runningWorkers,
        },
      },
    ];

    return {
      generatedAt: nowIso,
      lastLocalValidationAt: this.lastLocalValidationAt,
      applicationVersion: '1.0.0',
      productClassification: 'Pilot-Ready',
      schemaVersion: dbStorage.schemaVersion,
      nodeVersion: process.version,
      uptimeSeconds: Math.max(0, Math.floor((now.getTime() - this.deps.startedAtMs) / 1000)),
      initialization: {
        state: initState,
        firstRunSetupCompleted: setupCompleted,
        setupStatus,
        setupCompletedAt,
        superAdminProvisioned,
        activeSuperAdminCount,
        totalUsersCount,
        totalPermissionsCount,
      },
      databaseAndStorage: dbStorage,
      secretVault,
      backupAndRecovery: {
        state: backupState,
        localBackupCount,
        verifiedBackupCount,
        latestBackupAt,
        latestVerifiedBackupAt,
        restoreReadinessState,
        restoreInProgress,
        schedulerEnabled: schedulerStatus.config.enabled,
        remoteReplicationEnabled: remoteStatus.enabled,
        remoteStorageConfigured: remoteStatus.configured,
        summary: backupSummary,
      },
      backgroundWorkers: {
        state: workersState,
        totalWorkers: workers.length,
        runningWorkers,
        workers,
      },
      tlsAndReverseProxy,
      integrations,
      components,
      platformCatalogDisclosure: {
        webApiScanners: '19/19',
        enterpriseModules: '60/60',
        infrastructureAdapters: '11/11',
        externalVendorVerifiedCount: 0,
        totalAdaptersCount: 11,
        complianceControlsCount: 50,
        iamPermissionsCount: totalPermissionsCount,
        disclosureNote:
          'SoVaEye is currently classified as Enterprise Pilot-Ready. Live external vendor validation across the 11 infrastructure adapters stands at 0/11 (Splunk ES live tenant validation remains pending). Unverified external vendor integrations do not block local installation readiness.',
      },
    };
  }

  getConfigurationValidation(): ConfigValidationReport {
    const now = this.nowProvider();
    const nowIso = now.toISOString();
    const env = this.deps.envProvider();
    const consumers = this.getEncryptedConsumersBreakdown();
    const setupCompleted = this.deps.db.isOpen()
      ? (() => {
          try {
            return this.deps.iamService.getBootstrapStatus().setupCompleted;
          } catch {
            return false;
          }
        })()
      : false;

    const baseReport = runConfigurationValidation({
      env,
      setupCompleted,
      encryptedConsumersCount: consumers.total,
      dbPath: this.deps.config.dbPath,
      backupDir: this.deps.config.backupDir,
      existsSync: this.deps.existsSync,
      readFileSync: this.deps.readFileSync,
      nowIso,
    });

    // Append database-managed and runtime-discovered settings for complete transparency
    const extraSettings: ConfigSettingStatus[] = [];

    if (this.deps.db.isOpen()) {
      const backupSchedule = this.deps.backupScheduler.getConfig();
      const remoteCfg = this.deps.backupReplicationManager.getSanitizedRemoteStatus();

      extraSettings.push(
        {
          key: 'backup.schedule.enabled',
          domain: 'backup_dr',
          source: 'database_managed',
          required: false,
          isSecret: false,
          present: true,
          validationState: backupSchedule.enabled ? 'valid' : 'default',
          purpose: 'Controls automated local backup scheduler execution.',
          expectedFormat: 'Boolean (managed in Administration → Backup & Recovery)',
          safeDisplayValue: backupSchedule.enabled
            ? `enabled (${backupSchedule.frequency} ${String(backupSchedule.hour).padStart(2, '0')}:${String(
                backupSchedule.minute
              ).padStart(2, '0')} ${backupSchedule.timezone})`
            : 'disabled',
          restartRequired: false,
          guidance: 'Manage schedule policy in Administration → Backup & Recovery.',
        },
        {
          key: 'backup.remote.enabled',
          domain: 'external_object_storage',
          source: 'database_managed',
          required: false,
          isSecret: false,
          present: remoteCfg.configured,
          validationState: remoteCfg.configurationError
            ? 'invalid'
            : remoteCfg.enabled
              ? 'valid'
              : 'unset',
          purpose: 'Controls off-site S3-compatible backup replication.',
          expectedFormat: 'Boolean + S3 endpoint/bucket (managed in Backup & Recovery)',
          safeDisplayValue: remoteCfg.configured
            ? `${remoteCfg.enabled ? 'enabled' : 'disabled'} (bucket: ${remoteCfg.bucket || 'unset'})`
            : 'not configured',
          restartRequired: false,
          guidance: 'Manage off-site replication settings in Administration → Backup & Recovery.',
        },
        {
          key: 'runtime.sqlite.schema_version',
          domain: 'database_storage',
          source: 'runtime_discovered',
          required: true,
          isSecret: false,
          present: true,
          validationState: 'valid',
          purpose: 'Current applied SQLite schema migration version.',
          expectedFormat: 'Integer >= 15',
          safeDisplayValue: `v${this.deps.db.getSchemaVersion()}`,
          restartRequired: false,
          guidance: 'Schema migrations execute automatically at startup.',
        },
        {
          key: 'runtime.nodejs.version',
          domain: 'application_runtime',
          source: 'runtime_discovered',
          required: true,
          isSecret: false,
          present: true,
          validationState: 'valid',
          purpose: 'Active Node.js runtime engine version.',
          expectedFormat: 'Node.js 22+ LTS (>= 22.5.0)',
          safeDisplayValue: process.version,
          restartRequired: false,
          guidance: 'Run SoVaEye on Node.js 22.5.0+ LTS (required for built-in node:sqlite).',
        }
      );
    }

    return {
      ...baseReport,
      settings: [...baseReport.settings, ...extraSettings],
    };
  }

  assessReadiness(): InstallationReadinessAssessment {
    const nowIso = this.nowProvider().toISOString();
    const status = this.getInstallationStatus();
    const validation = this.getConfigurationValidation();

    // Merge and deduplicate issues by code across validation engine, DB/storage, and SecretVault
    const mergedIssues: ConfigValidationIssue[] = [];
    const seenCodes = new Set<string>();
    const addUnique = (issue: ConfigValidationIssue) => {
      const dedupeKey = `${issue.code}:${issue.settingKey ?? ''}`;
      if (!seenCodes.has(dedupeKey)) {
        seenCodes.add(dedupeKey);
        mergedIssues.push(issue);
      }
    };

    for (const issue of status.secretVault.issues) addUnique(issue);
    for (const issue of status.databaseAndStorage.issues) addUnique(issue);
    for (const issue of validation.issues) {
      // Avoid duplicating SecretVault master-key issues already authoritatively reported by secretVault readiness
      const duplicateVaultIssue =
        issue.settingKey === 'SOVAEYE_PROVIDER_SECRET_KEY' &&
        mergedIssues.some((existing) => existing.settingKey === 'SOVAEYE_PROVIDER_SECRET_KEY');
      if (!duplicateVaultIssue) {
        addUnique(issue);
      }
    }

    // Add installation-level blocking or warning conditions not covered by env validation
    if (!status.initialization.firstRunSetupCompleted || !status.initialization.superAdminProvisioned) {
      addUnique({
        id: 'readiness_init_incomplete',
        domain: 'application_runtime',
        severity: 'error',
        settingKey: null,
        code: 'INSTALL_FIRST_RUN_INCOMPLETE',
        title: 'First-run setup or Super Admin provisioning is incomplete',
        message: !status.initialization.firstRunSetupCompleted
          ? 'Stage 9F first-run installation has not been completed yet.'
          : 'No active Super Admin user account is provisioned.',
        remediation:
          'Complete the First-Run Setup Wizard in the browser or run the local Super Admin bootstrap CLI.',
        restartRequired: false,
      });
    }

    if (status.backupAndRecovery.verifiedBackupCount === 0) {
      addUnique({
        id: 'readiness_no_verified_backup',
        domain: 'backup_dr',
        severity: 'warning',
        settingKey: null,
        code: 'OPS_NO_VERIFIED_BACKUP',
        title: 'No verified local backup exists yet',
        message:
          'Disaster recovery readiness requires at least one verified local SQLite backup before declaring full operational readiness.',
        remediation:
          'Create and verify a baseline backup in Administration → Backup & Recovery.',
        restartRequired: false,
      });
    }

    if (status.backgroundWorkers.state === 'requires_attention') {
      addUnique({
        id: 'readiness_worker_stopped',
        domain: 'application_runtime',
        severity: 'warning',
        settingKey: null,
        code: 'OPS_BACKGROUND_WORKER_STOPPED',
        title: 'One or more enabled background workers are not running',
        message:
          'An enabled background service (delivery worker, backup scheduler, or compliance scheduler) is currently stopped.',
        remediation:
          'Review Administration → System Ops and restart the runtime if the worker failed to initialize.',
        restartRequired: true,
      });
    }

    const blockingIssues = mergedIssues.filter((i) => i.severity === 'error');
    const warnings = mergedIssues.filter((i) => i.severity === 'warning');

    const criteria: ReadinessCriterionResult[] = [
      {
        id: 'criterion_db_accessible',
        label: 'SQLite Database Accessible & Integrity Verified',
        requiredFor: 'installation_ready',
        passed:
          status.databaseAndStorage.accessible && status.databaseAndStorage.integrityOk,
        blocking: true,
        state:
          status.databaseAndStorage.accessible && status.databaseAndStorage.integrityOk
            ? 'ready'
            : 'unavailable',
        evidence: status.databaseAndStorage.accessible
          ? `Schema v${status.databaseAndStorage.schemaVersion ?? '?'} · ${status.databaseAndStorage.integritySummary}`
          : 'Database connection is unavailable.',
        remediation:
          status.databaseAndStorage.accessible && status.databaseAndStorage.integrityOk
            ? null
            : 'Restore database accessibility or execute verified restore from Backup & Recovery.',
      },
      {
        id: 'criterion_storage_dirs',
        label: 'Persistent Data, Backup & Restore Directories Writable',
        requiredFor: 'installation_ready',
        passed:
          status.databaseAndStorage.directories.every((d) => d.readable && d.writable) &&
          status.databaseAndStorage.diskSpaceState !== 'unavailable',
        blocking: true,
        state:
          status.databaseAndStorage.directories.every((d) => d.readable && d.writable) &&
          status.databaseAndStorage.diskSpaceState !== 'unavailable'
            ? status.databaseAndStorage.diskSpaceState === 'requires_attention'
              ? 'requires_attention'
              : 'ready'
            : 'unavailable',
        evidence: `${status.databaseAndStorage.directories.filter((d) => d.writable).length}/${status.databaseAndStorage.directories.length} required directories writable; disk state: ${status.databaseAndStorage.diskSpaceState}.`,
        remediation:
          status.databaseAndStorage.directories.every((d) => d.readable && d.writable)
            ? null
            : 'Fix filesystem ownership/permissions and ensure adequate free disk space.',
      },
      {
        id: 'criterion_first_run_setup',
        label: 'Stage 9F First-Run Setup & Active Super Admin Provisioned',
        requiredFor: 'installation_ready',
        passed:
          status.initialization.firstRunSetupCompleted &&
          status.initialization.superAdminProvisioned,
        blocking: true,
        state: status.initialization.state,
        evidence: status.initialization.firstRunSetupCompleted
          ? `Setup completed (${status.initialization.activeSuperAdminCount} active Super Admin account(s)).`
          : `Setup status: ${status.initialization.setupStatus}.`,
        remediation:
          status.initialization.firstRunSetupCompleted &&
          status.initialization.superAdminProvisioned
            ? null
            : 'Complete the First-Run Setup Wizard and provision an active Super Admin account.',
      },
      {
        id: 'criterion_config_no_blocking',
        label: 'Zero Blocking Configuration or Policy Errors',
        requiredFor: 'installation_ready',
        passed: validation.blockingErrorsCount === 0,
        blocking: true,
        state: validation.blockingErrorsCount === 0 ? 'ready' : 'misconfigured',
        evidence: `${validation.blockingErrorsCount} blocking error(s), ${validation.warningsCount} warning(s) across ${validation.domains.length} configuration domains.`,
        remediation:
          validation.blockingErrorsCount === 0
            ? null
            : 'Resolve all blocking configuration errors listed below and restart where required.',
      },
      {
        id: 'criterion_secret_vault',
        label: 'SecretVault Master Key Ready for Encrypted Credentials',
        requiredFor: 'operationally_ready',
        passed: status.secretVault.masterKeyAvailable,
        blocking: status.secretVault.state === 'misconfigured',
        state: status.secretVault.state,
        evidence: status.secretVault.masterKeyAvailable
          ? `AES-256-GCM active (${status.secretVault.encryptedConsumersCount} encrypted consumer(s)).`
          : `SecretVault status: ${status.secretVault.encryptionValidationStatus}.`,
        remediation: status.secretVault.issues[0]?.remediation ?? null,
      },
      {
        id: 'criterion_verified_backup',
        label: 'At Least One Verified Local Backup Available',
        requiredFor: 'operationally_ready',
        passed: status.backupAndRecovery.verifiedBackupCount > 0,
        blocking: false,
        state:
          status.backupAndRecovery.verifiedBackupCount > 0
            ? 'ready'
            : 'requires_attention',
        evidence: `${status.backupAndRecovery.verifiedBackupCount} verified local backup(s) (${status.backupAndRecovery.localBackupCount} total).`,
        remediation:
          status.backupAndRecovery.verifiedBackupCount > 0
            ? null
            : 'Create and verify an initial baseline backup in Administration → Backup & Recovery.',
      },
      {
        id: 'criterion_workers_healthy',
        label: 'Background Workers & Schedulers Active',
        requiredFor: 'operationally_ready',
        passed: status.backgroundWorkers.state === 'ready',
        blocking: false,
        state: status.backgroundWorkers.state,
        evidence: `${status.backgroundWorkers.runningWorkers}/${status.backgroundWorkers.totalWorkers} background worker loops active.`,
        remediation:
          status.backgroundWorkers.state === 'ready'
            ? null
            : 'Verify worker configuration and runtime health in Administration → System Ops.',
      },
    ];

    const isInstallationReady =
      blockingIssues.length === 0 &&
      criteria
        .filter((c) => c.requiredFor === 'installation_ready')
        .every((c) => c.passed);

    const isOperationallyReady =
      isInstallationReady &&
      warnings.length === 0 &&
      criteria
        .filter((c) => c.requiredFor === 'operationally_ready')
        .every((c) => c.passed);

    let classification: InstallationReadinessClassification;
    let classificationLabel: string;
    let summary: string;

    if (!isInstallationReady) {
      classification = 'blocked';
      classificationLabel = 'Blocked';
      summary = `Installation readiness is blocked by ${blockingIssues.length} critical issue(s) that must be resolved before operational use.`;
    } else if (isOperationallyReady) {
      classification = 'operationally_ready';
      classificationLabel = 'Operationally Ready';
      summary =
        'All installation prerequisites, storage integrity checks, SecretVault encryption, verified baseline backups, and configuration validations passed with zero warnings.';
    } else if (warnings.length > 0) {
      classification = 'ready_with_warnings';
      classificationLabel = 'Ready with Warnings';
      summary = `Core installation prerequisites passed with ${warnings.length} non-blocking warning(s) to address prior to full operational hardening.`;
    } else {
      classification = 'installation_ready';
      classificationLabel = 'Installation Ready';
      summary =
        'Core installation prerequisites passed; optional operational readiness steps remain pending.';
    }

    return {
      assessedAt: nowIso,
      classification,
      classificationLabel,
      summary,
      isInstallationReady,
      isOperationallyReady,
      blockingIssuesCount: blockingIssues.length,
      warningsCount: warnings.length,
      blockingIssues,
      warnings,
      criteria,
      vendorVerificationDisclosure:
        'External vendor validation status: 0/11 infrastructure adapters verified against live enterprise tenants (Splunk ES live validation pending). SoVaEye remains classified as Enterprise Pilot-Ready; unverified external vendor integrations do not block installation readiness.',
    };
  }

  /**
   * Executes a safe, local-only validation pass (no outbound network calls)
   * and records an immutable sanitized audit event.
   */
  runLocalValidation(
    actorId: string,
    correlationId = `install-val-${Date.now()}`
  ): {
    readonly status: InstallationStatusSnapshot;
    readonly validation: ConfigValidationReport;
    readonly readiness: InstallationReadinessAssessment;
  } {
    const nowIso = this.nowProvider().toISOString();
    this.lastLocalValidationAt = nowIso;

    const status = this.getInstallationStatus();
    const validation = this.getConfigurationValidation();
    const readiness = this.assessReadiness();

    if (this.deps.db.isOpen()) {
      this.deps.auditLog.record({
        actorId,
        action: 'ops.installation_validation_executed',
        targetResource: 'sovaeye:installation',
        outcome: readiness.classification === 'blocked' ? 'failure' : 'success',
        correlationId,
        metadata: {
          classification: readiness.classification,
          isInstallationReady: readiness.isInstallationReady,
          isOperationallyReady: readiness.isOperationallyReady,
          blockingIssuesCount: readiness.blockingIssuesCount,
          warningsCount: readiness.warningsCount,
          databaseState: status.databaseAndStorage.state,
          secretVaultState: status.secretVault.state,
          schemaVersion: status.schemaVersion,
          externalNetworkCallsExecuted: 0,
        },
      });
    }

    return { status, validation, readiness };
  }

  /**
   * Executes an explicit administrator-triggered connectivity check for a single integration.
   * Delegates strictly to each integration's existing hardened SSRF/TLS/auth test method.
   * Never mutates credentials or exposes secrets in responses or audit logs.
   */
  async runIntegrationConnectivityCheck(
    req: IntegrationConnectivityTestRequest,
    actorId: string,
    correlationId = `install-test-${Date.now()}`
  ): Promise<IntegrationConnectivityTestResponse> {
    const testedAt = this.nowProvider().toISOString();
    const { integrationType, targetId } = req;

    let response: IntegrationConnectivityTestResponse;

    try {
      switch (integrationType) {
        case 'ai_providers': {
          const providers = this.deps.aiProviders.listProviders();
          const chosen = targetId
            ? providers.find((p) => p.id === targetId)
            : providers.find((p) => p.enabled && p.isDefault) ??
              providers.find((p) => p.enabled) ??
              providers[0];
          if (!chosen) {
            throw new InstallationOperationError(
              'INTEGRATION_TARGET_NOT_FOUND',
              404,
              'No configured AI provider was found to test.'
            );
          }
          const { result } = await this.deps.aiProviders.testConnection(
            chosen.id,
            actorId,
            correlationId
          );
          const reachable = Boolean(result.checks?.providerReachable);
          const authenticated = Boolean(result.checks?.authenticationSuccessful);
          const operational = result.status === 'test_successful';
          response = {
            testedAt: result.testedAt || testedAt,
            integrationType,
            targetId: chosen.id,
            targetName: chosen.name,
            executedExternalCheck: true,
            reachable,
            authenticated,
            stage: operational
              ? 'operational'
              : authenticated
                ? 'authentication_validated'
                : 'connectivity_tested',
            state: operational ? 'ready' : 'requires_attention',
            summary: sanitizeShortError(result.message) ?? 'AI provider connectivity test completed.',
            errorCode: result.errorCode ?? null,
            remediation: operational
              ? null
              : 'Verify the AI provider endpoint URL, model identifier, and API key in Administration → AI Providers.',
          };
          break;
        }

        case 'slack_webhooks': {
          const list = this.deps.slackIntegrations.listIntegrations();
          const chosen = targetId
            ? list.find((s) => s.id === targetId)
            : list.find((s) => s.enabled) ?? list[0];
          if (!chosen) {
            throw new InstallationOperationError(
              'INTEGRATION_TARGET_NOT_FOUND',
              404,
              'No configured Slack webhook integration was found to test.'
            );
          }
          const result = await this.deps.slackIntegrations.testConnection(chosen.id, actorId);
          response = {
            testedAt: result.testedAt || testedAt,
            integrationType,
            targetId: chosen.id,
            targetName: chosen.name,
            executedExternalCheck: true,
            reachable: result.success || (result.httpStatus !== null && result.httpStatus > 0),
            authenticated: result.success,
            stage: result.success
              ? chosen.enabled
                ? 'operational'
                : 'authentication_validated'
              : 'connectivity_tested',
            state: result.success ? 'ready' : 'requires_attention',
            summary: sanitizeShortError(result.message) ?? 'Slack webhook test completed.',
            errorCode: result.failureCategory ?? null,
            remediation: result.success
              ? null
              : 'Verify the Slack incoming webhook URL and outbound HTTPS access in Integrations & CLI → Slack.',
          };
          break;
        }

        case 'webhook_delivery': {
          const cfg = this.deps.deliveryEngine.getSanitizedConfig();
          const health = this.deps.deliveryEngine.getHealth();
          const running = cfg.workerEnabled && health.workerRunning;
          response = {
            testedAt,
            integrationType,
            targetId: 'delivery-engine',
            targetName: 'Webhook Delivery Engine',
            executedExternalCheck: false,
            reachable: false,
            authenticated: false,
            stage: !cfg.workerEnabled
              ? 'not_configured'
              : running
                ? 'validated_locally'
                : 'configuration_present',
            state: !cfg.workerEnabled
              ? 'not_configured'
              : running
                ? health.deadLetterCount > 0
                  ? 'requires_attention'
                  : 'ready'
                : 'unavailable',
            summary: running
              ? 'Webhook Delivery Engine validated locally (no generic external endpoint exists to probe; test individual Slack or Splunk HEC targets).'
              : 'Webhook Delivery Engine worker is disabled or not running.',
            errorCode: null,
            remediation: running
              ? null
              : 'Enable SOVAEYE_DELIVERY_WORKER_ENABLED=true and restart to activate webhook delivery.',
          };
          break;
        }

        case 'splunk_hec': {
          const list = this.deps.splunkIntegrations.listIntegrations();
          const chosen = targetId
            ? list.find((s) => s.id === targetId)
            : list.find((s) => s.enabled) ?? list[0];
          if (!chosen) {
            throw new InstallationOperationError(
              'INTEGRATION_TARGET_NOT_FOUND',
              404,
              'No configured Splunk HEC integration was found to test.'
            );
          }
          const result = await this.deps.splunkIntegrations.testConnection(chosen.id, actorId);
          response = {
            testedAt: result.testedAt || testedAt,
            integrationType,
            targetId: chosen.id,
            targetName: chosen.name,
            executedExternalCheck: true,
            reachable: result.success || (result.httpStatus !== null && result.httpStatus > 0),
            authenticated: result.success,
            stage: result.success
              ? chosen.enabled
                ? 'operational'
                : 'authentication_validated'
              : 'connectivity_tested',
            state: result.success ? 'ready' : 'requires_attention',
            summary: sanitizeShortError(result.message) ?? 'Splunk HEC connectivity test completed.',
            errorCode: result.failureCategory ?? null,
            remediation: result.success
              ? null
              : 'Check the Splunk HEC endpoint, token, custom CA bundle, and SSRF allowlist in Integrations & CLI → Splunk HEC.',
          };
          break;
        }

        case 'splunk_es_rest': {
          const list = this.deps.splunkEsIntegrations.listIntegrations();
          const chosen = targetId
            ? list.find((s) => s.id === targetId)
            : list.find((s) => s.enabled) ?? list[0];
          if (!chosen) {
            throw new InstallationOperationError(
              'INTEGRATION_TARGET_NOT_FOUND',
              404,
              'No configured Splunk ES REST integration was found to test.'
            );
          }
          const result = await this.deps.splunkEsIntegrations.testConnection(
            chosen.id,
            actorId,
            correlationId
          );
          const connected = result.connected;
          response = {
            testedAt: result.testedAt || testedAt,
            integrationType,
            targetId: chosen.id,
            targetName: chosen.name,
            executedExternalCheck: true,
            reachable:
              connected ||
              (result.outcome !== 'dns_failed' &&
                result.outcome !== 'tls_failed' &&
                result.outcome !== 'timeout' &&
                result.outcome !== 'unavailable' &&
                result.outcome !== 'endpoint_blocked'),
            authenticated: connected,
            stage: connected
              ? chosen.enabled
                ? 'operational'
                : 'authentication_validated'
              : 'connectivity_tested',
            state: connected ? 'ready' : 'requires_attention',
            summary: connected
              ? `Read-only Splunk ES REST connectivity validated (${result.adapter}).`
              : sanitizeShortError(result.errorMessage) ??
                `Splunk ES REST test failed (${result.outcome}).`,
            errorCode: result.errorCode ?? null,
            remediation: connected
              ? null
              : 'Verify Splunk ES REST endpoint, read-only token, custom CA bundle, and SSRF policy in Integrations & CLI → Splunk ES.',
          };
          break;
        }

        case 's3_backup_storage': {
          const remoteStatus = this.deps.backupReplicationManager.getSanitizedRemoteStatus();
          if (!remoteStatus.endpointUrl || !remoteStatus.bucket) {
            throw new InstallationOperationError(
              'INTEGRATION_NOT_CONFIGURED',
              400,
              'S3-compatible off-site backup storage endpoint and bucket must be configured before testing.'
            );
          }
          const caps = await this.deps.backupReplicationManager.testConnectionAndCapabilities(
            actorId,
            correlationId
          );
          const ok = caps.reachable && caps.bucketAccessible;
          response = {
            testedAt: caps.checkedAt || testedAt,
            integrationType,
            targetId: 's3-remote-backup',
            targetName: remoteStatus.bucket,
            executedExternalCheck: true,
            reachable: caps.reachable,
            authenticated: ok,
            stage: ok
              ? remoteStatus.enabled
                ? 'operational'
                : 'authentication_validated'
              : 'connectivity_tested',
            state: ok ? 'ready' : 'requires_attention',
            summary: ok
              ? `S3 bucket ${remoteStatus.bucket} reachable and accessible (TLS verified: ${caps.tlsVerified ? 'yes' : 'no'}).`
              : sanitizeShortError(caps.errorMessage) ??
                `S3 connectivity test failed (${caps.errorCode ?? 'UNREACHABLE'}).`,
            errorCode: caps.errorCode ?? null,
            remediation: ok
              ? null
              : 'Verify S3 endpoint, bucket permissions, credentials, CA bundle, and SSRF allowlist in Administration → Backup & Recovery.',
          };
          break;
        }

        default: {
          throw new InstallationOperationError(
            'UNSUPPORTED_INTEGRATION_TYPE',
            400,
            'Unsupported integration type for connectivity validation.'
          );
        }
      }
    } catch (err) {
      if (err instanceof InstallationOperationError) {
        throw err;
      }
      const message =
        sanitizeShortError(err instanceof Error ? err.message : 'Integration connectivity test failed.') ??
        'Integration connectivity test failed.';
      const code =
        err && typeof err === 'object' && 'code' in err && typeof (err as { code?: unknown }).code === 'string'
          ? (err as { code: string }).code
          : 'INTEGRATION_TEST_FAILED';

      response = {
        testedAt,
        integrationType,
        targetId: targetId ?? null,
        targetName: targetId ?? integrationType,
        executedExternalCheck: true,
        reachable: false,
        authenticated: false,
        stage: 'connectivity_tested',
        state: 'requires_attention',
        summary: message,
        errorCode: code,
        remediation: 'Verify integration configuration, credentials, TLS trust, and network reachability.',
      };
    }

    if (this.deps.db.isOpen()) {
      this.deps.auditLog.record({
        actorId,
        action: 'ops.installation_integration_test_executed',
        targetResource: `integration:${integrationType}:${response.targetId ?? 'default'}`,
        outcome: response.authenticated || !response.executedExternalCheck ? 'success' : 'failure',
        correlationId,
        metadata: {
          integrationType,
          targetId: response.targetId,
          executedExternalCheck: response.executedExternalCheck,
          reachable: response.reachable,
          authenticated: response.authenticated,
          stage: response.stage,
          state: response.state,
          errorCode: response.errorCode,
        },
      });
    }

    return response;
  }
}
