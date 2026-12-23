import { scrubSplunkSecrets } from '../splunkSecurity.ts';
import { SplunkEs7Adapter } from './adapters/splunkEs7Adapter.ts';
import { SplunkEs8Adapter } from './adapters/splunkEs8Adapter.ts';
import { SplunkEsDiscoveryOnlyAdapter } from './adapters/splunkEsDiscoveryOnlyAdapter.ts';
import {
  parseSplunkCurrentContext,
  type SplunkCurrentContextSummary,
  type SplunkEsAdapter,
} from './adapters/types.ts';
import {
  applySplunkCloudRestrictionsToCapabilities,
  buildCapabilityResult,
  finalizeCapabilitySet,
  selectSplunkEsAdapterId,
} from './splunkEsCapabilityRegistry.ts';
import { detectSplunkEsDeploymentFromEvidence } from './splunkEsDeploymentDetector.ts';
import type { SplunkEsRepository } from './splunkEsRepository.ts';
import type { SplunkEsRestClient, SplunkEsRestResponse } from './splunkEsRestClient.ts';
import { detectSplunkEsVersionFromEvidence } from './splunkEsVersionDetector.ts';
import {
  SplunkEsError,
  type SplunkEsAdapterId,
  type SplunkEsCapabilityResult,
  type SplunkEsConnectionOutcome,
  type SplunkEsConnectionTestResult,
  type SplunkEsDeploymentDetectionResult,
  type SplunkEsVersionDetectionResult,
} from './types.ts';

export const LIVE_SPLUNK_VALIDATION_DISCLAIMER =
  'Connection tests verify live/simulated REST connectivity and read-only metadata discovery only. They never create notables, modify Incident Review, deploy correlation searches, or run arbitrary SPL.';

export interface SplunkEsConnectionTestServiceOptions {
  readonly repository: SplunkEsRepository;
  readonly restClient: SplunkEsRestClient;
}

function mapRestErrorCategoryToOutcome(err: SplunkEsError): SplunkEsConnectionOutcome {
  switch (err.category) {
    case 'authentication_failed':
      return 'authentication_failed';
    case 'permission_denied':
      return 'permission_denied';
    case 'tls_failed':
      return 'tls_failed';
    case 'dns_failed':
      return 'dns_failed';
    case 'endpoint_blocked':
      return 'endpoint_blocked';
    case 'timeout':
      return 'timeout';
    default:
      return 'unavailable';
  }
}

function buildFailedCapabilities(
  outcome: SplunkEsConnectionOutcome,
  errorMessage: string,
  customCaEnabled: boolean,
  checkedAt: string
): readonly SplunkEsCapabilityResult[] {
  const adapter: SplunkEsAdapterId = 'discovery_only';
  const base: SplunkEsCapabilityResult[] = [
    buildCapabilityResult({
      capability: 'rest_connectivity',
      status:
        outcome === 'permission_denied' ? 'requires_permission' : 'unsupported',
      evidence: [`Connection test failed with outcome "${outcome}": ${errorMessage}`],
      checkedAt,
      adapter,
    }),
    buildCapabilityResult({
      capability: 'version_detection',
      status: 'not_tested',
      evidence: ['Skipped because authenticated REST connectivity was not established.'],
      checkedAt,
      adapter,
    }),
    buildCapabilityResult({
      capability: 'es_version_detection',
      status: 'not_tested',
      evidence: ['Skipped because authenticated REST connectivity was not established.'],
      checkedAt,
      adapter,
    }),
    buildCapabilityResult({
      capability: 'custom_ca_support',
      status:
        customCaEnabled && outcome === 'tls_failed'
          ? 'unsupported'
          : 'not_tested',
      evidence: [
        customCaEnabled && outcome === 'tls_failed'
          ? `Custom CA TLS handshake failed: ${errorMessage}`
          : 'Custom CA verification not completed due to connection test failure.',
      ],
      checkedAt,
      adapter,
    }),
  ];
  return finalizeCapabilitySet(base, adapter, checkedAt);
}

/**
 * Stage E3-C Read-Only Splunk ES Connection Test & Capability Discovery Workflow.
 *
 * Workflow guarantees:
 * 1. Strictly read-only (`GET` / `HEAD` discovery endpoints only).
 * 2. Never creates Notables, modifies Incident Review, deploys Correlation Searches,
 *    emits Risk Events, modifies Splunk configuration, or executes SPL.
 * 3. Persists only sanitized metadata (never plaintext tokens, headers, or raw error bodies).
 */
export class SplunkEsConnectionTestService {
  private readonly repository: SplunkEsRepository;
  private readonly restClient: SplunkEsRestClient;
  private readonly es7Adapter = new SplunkEs7Adapter();
  private readonly es8Adapter = new SplunkEs8Adapter();
  private readonly discoveryOnlyAdapter = new SplunkEsDiscoveryOnlyAdapter();

  constructor(options: SplunkEsConnectionTestServiceOptions) {
    this.repository = options.repository;
    this.restClient = options.restClient;
  }

  private pickAdapterInstance(adapterId: SplunkEsAdapterId): SplunkEsAdapter {
    if (adapterId === 'es7_adapter' || adapterId === 'es7_cloud_restricted') {
      return this.es7Adapter;
    }
    if (adapterId === 'es8_adapter' || adapterId === 'es8_cloud_restricted') {
      return this.es8Adapter;
    }
    return this.discoveryOnlyAdapter;
  }

  async runConnectionTest(
    integrationId: string,
    options: { readonly signal?: AbortSignal } = {}
  ): Promise<SplunkEsConnectionTestResult> {
    const record = this.repository.getById(integrationId);
    if (!record) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${integrationId}" was not found.`,
        { category: 'not_found' }
      );
    }

    const startMs = Date.now();
    const testedAt = new Date(startMs).toISOString();

    const makeEmptyVersion = (reason: string): SplunkEsVersionDetectionResult => ({
      detectedProduct: null,
      detectedSplunkVersion: null,
      detectedEsVersion: null,
      versionFamily: 'unknown',
      unsupportedVersion: false,
      detectionConfidence: 'none',
      detectionEvidence: Object.freeze([reason]),
      detectionTimestamp: testedAt,
    });

    const makeEmptyDeployment = (reason: string): SplunkEsDeploymentDetectionResult => ({
      configuredDeploymentType: record.deploymentType,
      detectedDeploymentType: 'unknown',
      unsupportedDeployment: false,
      detectionConfidence: 'none',
      detectionEvidence: Object.freeze([reason]),
      cloudRestrictionsApplied: record.deploymentType === 'cloud',
      detectionTimestamp: testedAt,
    });

    // Step 1: Probe /services/server/info?output_mode=json (validates endpoint, DNS, TLS, CA, auth)
    let serverInfoRes: SplunkEsRestResponse;
    try {
      serverInfoRes = await this.restClient.executeReadOnlyRequest({
        integrationId: record.id,
        operationId: 'es_server_info',
        apiPath: '/services/server/info',
        method: 'GET',
        queryParams: { output_mode: 'json' },
        signal: options.signal,
      });
    } catch (err) {
      const latencyMs = Math.max(0, Date.now() - startMs);
      const esErr =
        err instanceof SplunkEsError
          ? err
          : new SplunkEsError(
              'SPLUNK_ES_UNAVAILABLE',
              502,
              'Unable to complete Splunk ES connection test.',
              { category: 'remote_unavailable' }
            );
      const outcome = mapRestErrorCategoryToOutcome(esErr);
      const safeErrorMsg = scrubSplunkSecrets(esErr.message).slice(0, 300);
      const versionDetection = makeEmptyVersion(
        `Connection failed before version detection (${outcome}).`
      );
      const deploymentDetection = makeEmptyDeployment(
        `Connection failed before deployment detection (${outcome}).`
      );
      const capabilities = buildFailedCapabilities(
        outcome,
        safeErrorMsg,
        record.customCaEnabled,
        testedAt
      );

      this.repository.recordConnectionTestResult(record.id, {
        connectionStatus: outcome,
        detectedProduct: null,
        detectedSplunkVersion: null,
        detectedVersion: null,
        detectedVersionFamily: 'unknown',
        detectionConfidence: 'none',
        detectedDeploymentType: 'unknown',
        detectedAdapter: 'discovery_only',
        detectedCapabilities: capabilities,
        detectionEvidence: [safeErrorMsg],
        testedAt,
        latencyMs,
        errorCode: esErr.code,
        errorMessage: safeErrorMsg,
      });

      return {
        integrationId: record.id,
        outcome,
        connected: false,
        testedAt,
        latencyMs,
        adapter: 'discovery_only',
        cloudRestrictionsApplied: deploymentDetection.cloudRestrictionsApplied,
        versionDetection,
        deploymentDetection,
        capabilities,
        errorCode: esErr.code,
        errorMessage: safeErrorMsg,
        readOnlyVerified: true,
        liveSplunkValidationNote: LIVE_SPLUNK_VALIDATION_DISCLAIMER,
      };
    }

    // Handle non-200 HTTP failures on /services/server/info
    if (serverInfoRes.status !== 200) {
      const latencyMs = Math.max(0, Date.now() - startMs);
      let outcome: SplunkEsConnectionOutcome = 'unavailable';
      if (serverInfoRes.status === 401) {
        outcome = 'authentication_failed';
      } else if (serverInfoRes.status === 403) {
        outcome = 'permission_denied';
      } else if (serverInfoRes.status >= 300 && serverInfoRes.status < 400) {
        outcome = 'endpoint_blocked';
      }

      const errorCode = serverInfoRes.errorCode ?? `SPLUNK_ES_HTTP_${serverInfoRes.status}`;
      const errorMessage = scrubSplunkSecrets(
        serverInfoRes.errorMessage ??
          `Splunk ES /services/server/info failed with HTTP ${serverInfoRes.status}.`
      ).slice(0, 300);

      const versionDetection = makeEmptyVersion(errorMessage);
      const deploymentDetection = makeEmptyDeployment(errorMessage);
      const capabilities = buildFailedCapabilities(
        outcome,
        errorMessage,
        record.customCaEnabled,
        testedAt
      );

      this.repository.recordConnectionTestResult(record.id, {
        connectionStatus: outcome,
        detectedProduct: null,
        detectedSplunkVersion: null,
        detectedVersion: null,
        detectedVersionFamily: 'unknown',
        detectionConfidence: 'none',
        detectedDeploymentType: 'unknown',
        detectedAdapter: 'discovery_only',
        detectedCapabilities: capabilities,
        detectionEvidence: [errorMessage],
        testedAt,
        latencyMs,
        errorCode,
        errorMessage,
      });

      return {
        integrationId: record.id,
        outcome,
        connected: false,
        testedAt,
        latencyMs,
        adapter: 'discovery_only',
        cloudRestrictionsApplied: deploymentDetection.cloudRestrictionsApplied,
        versionDetection,
        deploymentDetection,
        capabilities,
        errorCode,
        errorMessage,
        readOnlyVerified: true,
        liveSplunkValidationNote: LIVE_SPLUNK_VALIDATION_DISCLAIMER,
      };
    }

    // Step 2: Safe read-only probes for current-context, ES app, and Mission Control app
    const safeProbe = async (
      operationId:
        | 'es_current_context'
        | 'es_app_inspect_es_suite'
        | 'es_app_inspect_missioncontrol',
      apiPath: string
    ): Promise<SplunkEsRestResponse | null> => {
      try {
        return await this.restClient.executeReadOnlyRequest({
          integrationId: record.id,
          operationId,
          apiPath,
          method: 'GET',
          queryParams: { output_mode: 'json' },
          signal: options.signal,
        });
      } catch {
        return null;
      }
    };

    const currentContextRes = await safeProbe(
      'es_current_context',
      '/services/authentication/current-context'
    );
    const esAppRes = await safeProbe(
      'es_app_inspect_es_suite',
      '/services/apps/local/SplunkEnterpriseSecuritySuite'
    );
    const mcAppRes = await safeProbe(
      'es_app_inspect_missioncontrol',
      '/services/apps/local/missioncontrol'
    );

    const currentContext: SplunkCurrentContextSummary =
      parseSplunkCurrentContext(currentContextRes);

    // Step 3: Evidence-based Version & Deployment detection
    const versionDetection = detectSplunkEsVersionFromEvidence({
      serverInfo: { status: serverInfoRes.status, json: serverInfoRes.json },
      esAppInspect: esAppRes
        ? { status: esAppRes.status, json: esAppRes.json }
        : null,
      missionControlAppInspect: mcAppRes
        ? { status: mcAppRes.status, json: mcAppRes.json }
        : null,
      checkedAt: testedAt,
    });

    const deploymentDetection = detectSplunkEsDeploymentFromEvidence({
      configuredDeploymentType: record.deploymentType,
      endpointHost: record.endpointHost,
      endpointPort: record.endpointPort,
      destinationScope: record.destinationScope,
      customCaEnabled: record.customCaEnabled,
      serverInfoStatus: serverInfoRes.status,
      serverInfoJson: serverInfoRes.json,
      serverResponseHeaders: serverInfoRes.headers,
      appInspectStatus: esAppRes?.status ?? null,
      checkedAt: testedAt,
    });

    // Step 4: Select adapter via Compatibility Matrix (Cloud restrictions never bypassable)
    const adapterId = selectSplunkEsAdapterId(
      versionDetection.versionFamily,
      deploymentDetection.cloudRestrictionsApplied
    );
    const adapterInstance = this.pickAdapterInstance(adapterId);

    // Step 5: Execute adapter-specific read-only capability discovery
    const rawCapabilities = await adapterInstance.discoverCapabilities({
      integrationId: record.id,
      adapterId,
      restClient: this.restClient,
      versionDetection,
      deploymentDetection,
      currentContext,
      customCaEnabled: record.customCaEnabled,
      customCaUsed: serverInfoRes.customCaUsed,
      checkedAt: testedAt,
      signal: options.signal,
    });

    // Step 6: Apply non-bypassable Cloud restriction layer and finalize all 12 capabilities
    const restrictedCapabilities = applySplunkCloudRestrictionsToCapabilities(
      rawCapabilities,
      {
        cloudRestrictionsApplied: deploymentDetection.cloudRestrictionsApplied,
        detectedDeploymentType: deploymentDetection.detectedDeploymentType,
      }
    );
    const capabilities = finalizeCapabilitySet(
      restrictedCapabilities,
      adapterId,
      testedAt
    );

    // Step 7: Determine overall connection outcome honestly from evidence
    let outcome: SplunkEsConnectionOutcome = 'connected';
    let errorCode: string | null = null;
    let errorMessage: string | null = null;

    if (deploymentDetection.unsupportedDeployment) {
      outcome = 'unsupported_deployment';
      errorCode = 'SPLUNK_ES_UNSUPPORTED_DEPLOYMENT';
      errorMessage =
        'Connected to Splunk, but the target Splunk edition/deployment does not support Splunk Enterprise Security.';
    } else if (versionDetection.unsupportedVersion) {
      outcome = 'unsupported_version';
      errorCode = 'SPLUNK_ES_UNSUPPORTED_VERSION';
      errorMessage = `Detected Splunk Enterprise Security version (${versionDetection.detectedEsVersion ?? 'unknown'}) is outside supported 7.x and 8.x families.`;
    } else if (
      versionDetection.versionFamily === 'unknown' ||
      deploymentDetection.detectedDeploymentType === 'unknown'
    ) {
      outcome = 'partially_detected';
      errorCode = null;
      errorMessage =
        versionDetection.versionFamily === 'unknown'
          ? 'Authenticated REST connection succeeded, but Splunk ES version could not be conclusively verified; running in discovery-only mode.'
          : 'Authenticated REST connection succeeded and ES version was detected, but deployment type remains unknown.';
    }

    const combinedEvidence = Array.from(
      new Set([
        ...versionDetection.detectionEvidence,
        ...deploymentDetection.detectionEvidence,
      ])
    );

    const latencyMs = Math.max(0, Date.now() - startMs);

    // Step 8: Persist sanitized discovery & capability metadata
    this.repository.recordConnectionTestResult(record.id, {
      connectionStatus: outcome,
      detectedProduct: versionDetection.detectedProduct,
      detectedSplunkVersion: versionDetection.detectedSplunkVersion,
      detectedVersion: versionDetection.detectedEsVersion,
      detectedVersionFamily: versionDetection.versionFamily,
      detectionConfidence: versionDetection.detectionConfidence,
      detectedDeploymentType: deploymentDetection.detectedDeploymentType,
      detectedAdapter: adapterId,
      detectedCapabilities: capabilities,
      detectionEvidence: combinedEvidence,
      testedAt,
      latencyMs,
      errorCode,
      errorMessage,
    });

    return {
      integrationId: record.id,
      outcome,
      connected: outcome === 'connected' || outcome === 'partially_detected',
      testedAt,
      latencyMs,
      adapter: adapterId,
      cloudRestrictionsApplied: deploymentDetection.cloudRestrictionsApplied,
      versionDetection,
      deploymentDetection,
      capabilities,
      errorCode,
      errorMessage,
      readOnlyVerified: true,
      liveSplunkValidationNote: LIVE_SPLUNK_VALIDATION_DISCLAIMER,
    };
  }
}
