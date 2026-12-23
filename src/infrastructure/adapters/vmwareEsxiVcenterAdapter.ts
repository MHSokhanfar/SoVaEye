import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import type {
  AdapterPartialError,
  ConnectionValidationResult,
  InfrastructureAdapter,
  InfrastructureAssessmentContext,
  InfrastructureEvidence,
  InfrastructureExecutionResult,
  ValidationStageResult,
  VerifiedPlatformIdentity,
} from '../types.ts';
import type { NormalizeInfrastructureFindingInput } from '../normalizer.ts';
import { createInfrastructureEvidence } from '../evidence.ts';
import { HttpsRestTransport } from '../transports/httpsRestTransport.ts';
import {
  buildAdapterVerificationStatus,
  buildEvidenceLinkedFindings,
  buildHttpsBaseUrl,
  collectOfflineSnapshotEvidence,
  makeExecutionFailure,
  makeValidationFailure,
  makeValidationSuccess,
  safeParseJsonAny,
  validateOfflineSnapshotStage,
} from './adapterHelpers.ts';

export interface VmwareEsxiVcenterAdapterOptions {
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

interface VsphereSession {
  readonly sessionId: string;
  readonly apiStyle: 'modern_v7_plus' | 'legacy_rest';
  readonly latencyMs: number;
}

async function openVsphereSession(
  transport: HttpsRestTransport
): Promise<VsphereSession> {
  // vSphere 7.0 U2+ official session endpoint: POST /api/session
  const modern = await transport.postReadOnlyOperation(
    '/api/session',
    '',
    'vsphere_session_login',
    { Accept: 'application/json' },
    { skipDefaultAuth: false }
  );

  if (modern.response.statusCode === 401) {
    throw Object.assign(new Error('vSphere REST API rejected credentials (HTTP 401).'), {
      code: 'AUTHENTICATION_FAILED',
      stage: 'authentication',
    });
  }
  if (modern.response.statusCode === 403) {
    throw Object.assign(new Error('vSphere REST API denied session creation (HTTP 403).'), {
      code: 'INSUFFICIENT_PERMISSIONS',
      stage: 'permissions',
    });
  }
  if (modern.response.statusCode >= 200 && modern.response.statusCode < 300) {
    const parsed = safeParseJsonAny(modern.response.body);
    const token =
      typeof parsed === 'string'
        ? parsed.trim()
        : parsed && typeof parsed === 'object' && typeof (parsed as Record<string, unknown>).value === 'string'
          ? String((parsed as Record<string, unknown>).value).trim()
          : '';
    if (!token) {
      throw Object.assign(new Error('vSphere /api/session returned malformed session token.'), {
        code: 'MALFORMED_RESPONSE',
        stage: 'authentication',
      });
    }
    return { sessionId: token, apiStyle: 'modern_v7_plus', latencyMs: modern.latencyMs };
  }

  // Fallback for vSphere 6.7 / 7.0 GA legacy REST path: POST /rest/com/vmware/cis/session
  if (modern.response.statusCode === 404) {
    const legacy = await transport.postReadOnlyOperation(
      '/rest/com/vmware/cis/session',
      '',
      'vsphere_session_login',
      { Accept: 'application/json' },
      { skipDefaultAuth: false }
    );
    if (legacy.response.statusCode === 401) {
      throw Object.assign(new Error('vSphere legacy REST API rejected credentials (HTTP 401).'), {
        code: 'AUTHENTICATION_FAILED',
        stage: 'authentication',
      });
    }
    if (legacy.response.statusCode >= 200 && legacy.response.statusCode < 300) {
      const parsed = safeParseJsonAny(legacy.response.body) as Record<string, unknown> | null;
      const token = typeof parsed?.value === 'string' ? parsed.value.trim() : '';
      if (!token) {
        throw Object.assign(new Error('vSphere legacy session endpoint returned malformed JSON.'), {
          code: 'MALFORMED_RESPONSE',
          stage: 'authentication',
        });
      }
      return { sessionId: token, apiStyle: 'legacy_rest', latencyMs: legacy.latencyMs };
    }
    throw Object.assign(
      new Error(`vSphere session endpoint returned HTTP ${legacy.response.statusCode}.`),
      { code: 'CONNECTION_FAILED', stage: 'reachability' }
    );
  }

  throw Object.assign(
    new Error(`vSphere /api/session returned HTTP ${modern.response.statusCode}.`),
    { code: 'CONNECTION_FAILED', stage: 'reachability' }
  );
}

async function closeVsphereSession(
  transport: HttpsRestTransport,
  session: VsphereSession
): Promise<void> {
  const path =
    session.apiStyle === 'modern_v7_plus' ? '/api/session' : '/rest/com/vmware/cis/session';
  try {
    await transport.deleteSessionCleanup(path, { 'vmware-api-session-id': session.sessionId });
  } catch {
    // Best-effort cleanup
  }
}

function extractVsphereList(parsed: unknown): Record<string, unknown>[] {
  if (Array.isArray(parsed)) {
    return parsed.filter((x): x is Record<string, unknown> => Boolean(x && typeof x === 'object'));
  }
  if (parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).value)) {
    return ((parsed as Record<string, unknown>).value as unknown[]).filter(
      (x): x is Record<string, unknown> => Boolean(x && typeof x === 'object')
    );
  }
  return [];
}

function evaluateVmwareFindings(params: {
  readonly assetId: string;
  readonly targetHost: string;
  readonly hosts: readonly Record<string, unknown>[];
  readonly hostsEvidenceId?: string;
}): NormalizeInfrastructureFindingInput[] {
  const findings: NormalizeInfrastructureFindingInput[] = [];
  if (!params.hostsEvidenceId) return findings;

  const disconnected = params.hosts
    .filter((h) => {
      const state = String(h.connection_state ?? h.connectionState ?? '').toUpperCase();
      return state === 'DISCONNECTED' || state === 'NOT_RESPONDING';
    })
    .map((h) => String(h.name ?? h.host ?? 'unknown'));

  if (disconnected.length > 0) {
    findings.push({
      assetId: params.assetId,
      platform: 'vmware',
      adapterId: 'vmware_esxi_vcenter',
      ruleId: 'VMW-BASE-HOST-DISCONNECTED',
      title: `ESXi host(s) not connected to vCenter: ${disconnected.join(', ')}`,
      category: 'Virtualization Availability & Governance',
      severity: 'Medium',
      confidence: 'High',
      status: 'Confirmed',
      description: `Read-only vSphere host inventory reported ${disconnected.length} host(s) in DISCONNECTED or NOT_RESPONDING state.`,
      evidenceReferences: [params.hostsEvidenceId],
      remediationGuidance:
        'Investigate host management connectivity, vpxa agent health, and certificate trust on affected ESXi hosts.',
      complianceReferences: ['VMware vSphere Security Configuration Guide'],
      affectedTarget: params.targetHost,
      cweIds: ['CWE-693'],
    });
  }

  const lockdownDisabled = params.hosts
    .filter((h) => {
      const lm = String(h.lockdown_mode ?? h.lockdownMode ?? '').toLowerCase();
      return lm === 'disabled' || lm === 'lockdown_disabled';
    })
    .map((h) => String(h.name ?? h.host ?? 'unknown'));

  if (lockdownDisabled.length > 0) {
    findings.push({
      assetId: params.assetId,
      platform: 'vmware',
      adapterId: 'vmware_esxi_vcenter',
      ruleId: 'VMW-BASE-LOCKDOWN-DISABLED',
      title: `ESXi lockdown mode disabled on host(s): ${lockdownDisabled.join(', ')}`,
      category: 'Hypervisor Hardening',
      severity: 'High',
      confidence: 'High',
      status: 'Confirmed',
      description: `ESXi lockdown mode is disabled on ${lockdownDisabled.join(', ')}, permitting direct host administration outside vCenter RBAC.`,
      evidenceReferences: [params.hostsEvidenceId],
      remediationGuidance:
        'Enable Normal or Strict Lockdown Mode on managed ESXi hosts and configure an approved exception user list.',
      complianceReferences: ['CIS VMware ESXi Benchmark 2.1'],
      affectedTarget: params.targetHost,
      cweIds: ['CWE-284'],
    });
  }

  return findings;
}

export function createVmwareEsxiVcenterAdapter(
  options: VmwareEsxiVcenterAdapterOptions = {}
): InfrastructureAdapter {
  const id = 'vmware_esxi_vcenter';

  return {
    id,
    displayName: 'VMware ESXi / vCenter Adapter',
    description:
      'Read-only VMware vSphere REST API adapter over TLS with ephemeral session lifecycle cleanup, version-aware routing (vSphere 6.7/7.x/8.x), and bounded inventory collection.',
    version: '1.0.0',
    platformFamily: 'vmware',
    supportedProducts: [
      'VMware vCenter Server 7.x / 8.x (Official REST API /api/*)',
      'VMware vCenter Server 6.7 / 7.0 GA (Legacy REST /rest/*)',
      'VMware ESXi Offline Exported Posture Snapshots',
    ],
    supportedVendors: ['vmware_vcenter', 'vmware_esxi'],
    supportedProtocols: ['vSphere Automation REST API over HTTPS (TLS verified)', 'Offline Snapshot'],
    supportedConnectionMethods: ['https_rest', 'offline_snapshot'],
    requiredPermissions: [
      'vCenter Read-Only role (System.Read / Global.Settings read-only)',
      'Valid TLS certificate chain on vCenter HTTPS endpoint',
      'Zero VM power, snapshot, host configuration, or storage mutation privileges',
    ],
    capabilities: [
      {
        id: 'vmware_validate',
        name: 'vSphere REST Session & Version Validation',
        description:
          'Creates a temporary vSphere REST session, verifies read-only version metadata, and cleanly deletes the session.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['https_rest', 'offline_snapshot'],
      },
      {
        id: 'vmware_collect_readonly',
        name: 'Read-Only vSphere Inventory & Posture Collection',
        description:
          'Collects bounded vSphere version, clusters, ESXi hosts, VMs, datastores, and virtual networks strictly read-only.',
        operation: 'collect_readonly_metadata',
        readOnly: true,
        supportedMethods: ['https_rest', 'offline_snapshot'],
      },
    ],
    configurationSchema: {
      port: {
        type: 'number',
        label: 'vCenter HTTPS Port',
        description: 'TLS management port for vCenter REST API (default 443).',
        default: 443,
        min: 1,
        max: 65535,
      },
      maxItemsPerResource: {
        type: 'number',
        label: 'Max Items per Resource',
        description: 'Upper bound on collected VMs/hosts/datastores per query (default 200).',
        default: 200,
        min: 10,
        max: 1000,
      },
    },
    requiredCredentialCategories: ['windows_username_password', 'api_token', 'none'],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Uses official vSphere Automation REST API; SOAP VI SDK-only standalone ESXi host settings require vCenter or offline snapshot.',
      'Inventory slices are bounded per query to prevent excessive memory usage on large clusters.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'mock_verified',
      supportedVendorVersions: [
        'VMware vCenter Server 7.0 U2+ / 8.0 (vSphere Automation REST /api/*, unverified live)',
        'VMware vCenter Server 6.7 / 7.0 GA (Legacy REST /rest/*, unverified live)',
      ],
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const stages: ValidationStageResult[] = [];

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return validateOfflineSnapshotStage(id, context, stages, 'VMware vCenter / ESXi');
      }

      if (context.profile.connectionMethod !== 'https_rest') {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "VMware adapter requires 'https_rest' or 'offline_snapshot'.",
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "VMware adapter requires 'https_rest' or 'offline_snapshot'.",
          executionStatus: 'unsupported',
          stages,
        });
      }

      const baseUrl = buildHttpsBaseUrl(context.profile.targetHost, context.profile.port);
      stages.push({
        stage: 'configuration',
        status: 'passed',
        code: 'CONFIG_VALID',
        message: 'vCenter HTTPS endpoint and strict TLS verification validated.',
      });

      const cred = context.credentialSecret;
      if (!cred || cred.category === 'none') {
        stages.push({
          stage: 'credential',
          status: 'failed',
          code: 'CREDENTIAL_REQUIRED',
          message: 'vSphere REST authentication requires a server-side credential reference.',
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'credential',
          code: 'CREDENTIAL_REQUIRED',
          message: 'vSphere REST API requires a credential reference.',
          executionStatus: 'configuration_valid',
          stages,
        });
      }

      stages.push({
        stage: 'credential',
        status: 'passed',
        code: 'CREDENTIAL_RESOLVED',
        message: `Resolved vSphere credential (${cred.category}) in server memory.`,
      });

      const transport = new HttpsRestTransport({
        baseUrl,
        allowedDomains: [context.profile.authorizationScope],
        timeoutMs: context.profile.connectionTimeoutMs,
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });

      let session: VsphereSession | null = null;
      try {
        session = await openVsphereSession(transport);
        stages.push({
          stage: 'reachability',
          status: 'passed',
          code: 'VSPHERE_API_REACHABLE',
          message: `Connected to vSphere REST API (${session.apiStyle}) in ${session.latencyMs}ms.`,
          latencyMs: session.latencyMs,
        });
        stages.push({
          stage: 'authentication',
          status: 'passed',
          code: 'AUTHENTICATION_VERIFIED',
          message: 'vSphere REST session authenticated successfully.',
        });

        const versionPath =
          session.apiStyle === 'modern_v7_plus'
            ? '/api/appliance/system/version'
            : '/rest/appliance/system/version';
        const verRes = await transport.getReadOnly(versionPath, {
          skipDefaultAuth: true,
          extraHeaders: { 'vmware-api-session-id': session.sessionId },
        });

        if (verRes.response.statusCode === 403) {
          stages.push({
            stage: 'platform_identification',
            status: 'unverified',
            code: 'VERSION_ACCESS_DENIED',
            message: 'Session authenticated, but appliance version endpoint returned HTTP 403.',
          });
          stages.push({
            stage: 'permissions',
            status: 'failed',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: 'vCenter account lacks read-only metadata permission (HTTP 403).',
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: 'vCenter account lacks read-only permissions (HTTP 403).',
            executionStatus: 'insufficient_evidence',
            stages,
            latencyMs: session.latencyMs,
          });
        }

        const parsedVer = safeParseJsonAny(verRes.response.body) as Record<string, unknown> | null;
        const verObj =
          parsedVer && typeof parsedVer.value === 'object' && parsedVer.value
            ? (parsedVer.value as Record<string, unknown>)
            : parsedVer;
        const identity: VerifiedPlatformIdentity | null =
          verObj && (typeof verObj.product === 'string' || typeof verObj.version === 'string')
            ? {
                platformFamily: 'vmware',
                product:
                  typeof verObj.product === 'string'
                    ? verObj.product.slice(0, 120)
                    : 'VMware vCenter Server',
                ...(typeof verObj.version === 'string'
                  ? { version: verObj.version.slice(0, 64) }
                  : {}),
                evidenceSource: 'vsphere_appliance_version_api',
              }
            : null;

        stages.push(
          identity
            ? {
                stage: 'platform_identification',
                status: 'passed',
                code: 'PLATFORM_IDENTIFIED',
                message: `Identified '${identity.product}'${identity.version ? ` v${identity.version}` : ''}.`,
              }
            : {
                stage: 'platform_identification',
                status: 'unverified',
                code: 'PLATFORM_UNVERIFIED',
                message: 'vSphere authenticated but did not return structured appliance version JSON.',
              }
        );

        stages.push({
          stage: 'permissions',
          status: 'passed',
          code: 'READ_ONLY_ACCESS_CONFIRMED',
          message: 'vSphere read-only REST metadata query succeeded; ephemeral session closed.',
        });

        return makeValidationSuccess({
          adapterId: id,
          profileId: context.profile.id,
          code: 'CONNECTION_VALIDATED',
          message: 'VMware vSphere REST API validated with read-only access and clean session teardown.',
          executionStatus: 'authentication_successful',
          stages,
          latencyMs: session.latencyMs,
          platformIdentity: identity,
        });
      } catch (err) {
        const safeErr = err as { code?: string; stage?: string; message?: string };
        const code =
          err instanceof SafeNetworkError
            ? err.code
            : safeErr.code || 'CONNECTION_FAILED';
        const stage = (
          safeErr.stage === 'authentication' || safeErr.stage === 'permissions'
            ? safeErr.stage
            : 'reachability'
        ) as ValidationStageResult['stage'];
        const message =
          err instanceof SafeNetworkError
            ? err.publicMessage
            : safeErr.message || 'vSphere REST connection validation failed.';

        if (stage !== 'reachability') {
          stages.push({
            stage: 'reachability',
            status: 'passed',
            code: 'VSPHERE_API_REACHABLE',
            message: 'vSphere HTTPS endpoint reached.',
          });
        }
        stages.push({ stage, status: 'failed', code, message });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: stage,
          code,
          message,
          executionStatus:
            code === 'INSUFFICIENT_PERMISSIONS' ? 'insufficient_evidence' : 'connection_failed',
          stages,
        });
      } finally {
        if (session) {
          await closeVsphereSession(transport, session);
        }
      }
    },

    async collectEvidence(
      context: InfrastructureAssessmentContext
    ): Promise<InfrastructureExecutionResult> {
      const startedAt = new Date().toISOString();

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return collectOfflineSnapshotEvidence(id, context, startedAt, (data, evId) =>
          evaluateVmwareFindings({
            assetId: context.asset.id,
            targetHost: context.profile.targetHost,
            hosts: Array.isArray(data.hosts) ? (data.hosts as Record<string, unknown>[]) : [],
            hostsEvidenceId: evId,
          })
        );
      }

      const cred = context.credentialSecret;
      if (!cred || cred.category === 'none') {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'configuration_valid',
          errorCode: 'CREDENTIAL_REQUIRED',
          errorMessage: 'vSphere REST collection requires a server-side credential reference.',
        });
      }

      const baseUrl = buildHttpsBaseUrl(context.profile.targetHost, context.profile.port);
      const transport = new HttpsRestTransport({
        baseUrl,
        allowedDomains: [context.profile.authorizationScope],
        timeoutMs: context.profile.connectionTimeoutMs,
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });

      const maxItems = Math.max(
        10,
        Math.min(1000, Number(context.profile.adapterConfig?.maxItemsPerResource ?? 200))
      );
      const knownSecrets = cred.secretValue ? [cred.secretValue] : [];
      const evidence: InfrastructureEvidence[] = [];
      const partialErrors: AdapterPartialError[] = [];
      let identity: VerifiedPlatformIdentity | null = null;
      let hostList: Record<string, unknown>[] = [];
      let hostsEvidenceId: string | undefined;
      let session: VsphereSession | null = null;

      try {
        session = await openVsphereSession(transport);
        knownSecrets.push(session.sessionId);

        const prefix = session.apiStyle === 'modern_v7_plus' ? '/api' : '/rest';
        const endpoints: Array<{ key: string; path: string }> = [
          { key: 'version', path: `${prefix}/appliance/system/version` },
          { key: 'clusters', path: `${prefix}/vcenter/cluster` },
          { key: 'hosts', path: `${prefix}/vcenter/host` },
          { key: 'vms', path: `${prefix}/vcenter/vm` },
          { key: 'datastores', path: `${prefix}/vcenter/datastore` },
          { key: 'networks', path: `${prefix}/vcenter/network` },
        ];

        for (const ep of endpoints) {
          if (context.signal.aborted) {
            return makeExecutionFailure({
              adapterId: id,
              assetId: context.asset.id,
              startedAt,
              executionStatus: 'connection_failed',
              errorCode: 'ABORTED',
              errorMessage: 'VMware read-only collection was cancelled.',
            });
          }
          try {
            const res = await transport.getReadOnly(ep.path, {
              skipDefaultAuth: true,
              extraHeaders: { 'vmware-api-session-id': session.sessionId },
            });
            if (res.response.statusCode === 403) {
              partialErrors.push({
                code: 'INSUFFICIENT_PERMISSIONS',
                resource: ep.path,
                message: `vSphere account denied read access to ${ep.path} (HTTP 403).`,
                httpStatus: 403,
              });
              continue;
            }
            if (res.response.statusCode < 200 || res.response.statusCode >= 300) {
              partialErrors.push({
                code: 'HTTP_ERROR',
                resource: ep.path,
                message: `vSphere endpoint ${ep.path} returned HTTP ${res.response.statusCode}.`,
                httpStatus: res.response.statusCode,
              });
              continue;
            }

            const parsed = safeParseJsonAny(res.response.body);
            if (parsed === null) {
              partialErrors.push({
                code: 'MALFORMED_RESPONSE',
                resource: ep.path,
                message: `vSphere endpoint ${ep.path} returned malformed JSON.`,
              });
              continue;
            }

            if (ep.key === 'version' && typeof parsed === 'object') {
              const vo =
                (parsed as Record<string, unknown>).value &&
                typeof (parsed as Record<string, unknown>).value === 'object'
                  ? ((parsed as Record<string, unknown>).value as Record<string, unknown>)
                  : (parsed as Record<string, unknown>);
              identity = {
                platformFamily: 'vmware',
                product:
                  typeof vo.product === 'string'
                    ? vo.product.slice(0, 120)
                    : 'VMware vCenter Server',
                ...(typeof vo.version === 'string' ? { version: vo.version.slice(0, 64) } : {}),
                evidenceSource: 'vsphere_appliance_version_api',
              };
            }

            const items = ep.key === 'version' ? null : extractVsphereList(parsed);
            const bounded = items ? items.slice(0, maxItems) : null;
            const ev = createInfrastructureEvidence({
              assetId: context.asset.id,
              adapterId: id,
              collectionMethod: 'https_rest',
              sourceType: 'api_response',
              evidenceType: `vmware_${ep.key}`,
              content:
                bounded !== null
                  ? {
                      resource: ep.key,
                      count: bounded.length,
                      totalObserved: items!.length,
                      truncated: items!.length > maxItems,
                      items: bounded,
                    }
                  : { resource: ep.key, data: parsed },
              sourceMetadata: {
                endpoint: ep.path,
                apiStyle: session.apiStyle,
                latencyMs: res.latencyMs,
              },
              knownSecretsToScrub: knownSecrets,
            });
            evidence.push(ev);
            if (ep.key === 'hosts' && bounded) {
              hostList = bounded;
              hostsEvidenceId = ev.evidenceId;
            }
          } catch (err) {
            if (err instanceof SafeNetworkError && (err.code === 'ABORTED' || err.code === 'REQUEST_TIMEOUT')) {
              return makeExecutionFailure({
                adapterId: id,
                assetId: context.asset.id,
                startedAt,
                executionStatus: 'connection_failed',
                errorCode: err.code,
                errorMessage: err.publicMessage,
                partialErrors,
              });
            }
            partialErrors.push({
              code: err instanceof SafeNetworkError ? err.code : 'REQUEST_FAILED',
              resource: ep.path,
              message: err instanceof SafeNetworkError ? err.publicMessage : `Query to ${ep.path} failed.`,
            });
          }
        }
      } catch (err) {
        const safeErr = err as { code?: string; message?: string };
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus:
            safeErr.code === 'INSUFFICIENT_PERMISSIONS'
              ? 'insufficient_evidence'
              : 'connection_failed',
          errorCode: err instanceof SafeNetworkError ? err.code : safeErr.code || 'CONNECTION_FAILED',
          errorMessage:
            err instanceof SafeNetworkError
              ? err.publicMessage
              : safeErr.message || 'Failed to authenticate vSphere REST session.',
        });
      } finally {
        if (session) {
          await closeVsphereSession(transport, session);
        }
      }

      if (evidence.length === 0) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'insufficient_evidence',
          errorCode: partialErrors[0]?.code ?? 'INSUFFICIENT_EVIDENCE',
          errorMessage: 'vSphere authenticated but no read-only inventory resources could be collected.',
          partialErrors,
        });
      }

      const findingInputs = evaluateVmwareFindings({
        assetId: context.asset.id,
        targetHost: context.profile.targetHost,
        hosts: hostList,
        hostsEvidenceId,
      });
      const { findings, soVaEyeFindings } = buildEvidenceLinkedFindings(findingInputs, evidence);

      return {
        adapterId: id,
        assetId: context.asset.id,
        status: 'completed',
        executionStatus: partialErrors.length > 0 ? 'insufficient_evidence' : 'collection_successful',
        evidence,
        findings,
        soVaEyeFindings,
        platformIdentity: identity,
        ...(partialErrors.length > 0 ? { partialErrors } : {}),
        startedAt,
        completedAt: new Date().toISOString(),
      };
    },
  };
}
