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
import { HttpsRestTransport, paginateReadOnlyJson } from '../transports/httpsRestTransport.ts';
import {
  buildAdapterVerificationStatus,
  buildEvidenceLinkedFindings,
  buildHttpsBaseUrl,
  collectOfflineSnapshotEvidence,
  makeExecutionFailure,
  makeValidationFailure,
  makeValidationSuccess,
  safeParseJsonObject,
  validateOfflineSnapshotStage,
} from './adapterHelpers.ts';

export interface ContainerOrchestrationAdapterOptions {
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

/**
 * Runtime defense-in-depth guard guaranteeing this adapter NEVER queries
 * Kubernetes Secret values, exec/attach subresources, or mutating paths.
 */
export function assertSafeKubernetesReadOnlyPath(path: string): void {
  const lower = path.toLowerCase();
  if (
    /\/secrets(\/|\?|$)/.test(lower) ||
    /\/(exec|attach|portforward|proxy|token)(\/|\?|$)/.test(lower)
  ) {
    throw Object.assign(
      new Error(`Kubernetes path '${path}' is strictly prohibited by read-only non-secret collection policy.`),
      { code: 'READ_ONLY_VIOLATION' }
    );
  }
}

function sanitizePodMetadata(pod: Record<string, unknown>): Record<string, unknown> {
  const meta = (pod.metadata && typeof pod.metadata === 'object'
    ? pod.metadata
    : {}) as Record<string, unknown>;
  const spec = (pod.spec && typeof pod.spec === 'object'
    ? pod.spec
    : {}) as Record<string, unknown>;
  const containersRaw = Array.isArray(spec.containers) ? spec.containers : [];
  const containers = containersRaw
    .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === 'object'))
    .map((c) => {
      const sc = (c.securityContext && typeof c.securityContext === 'object'
        ? c.securityContext
        : {}) as Record<string, unknown>;
      return {
        name: String(c.name ?? ''),
        image: String(c.image ?? ''),
        privileged: Boolean(sc.privileged),
        allowPrivilegeEscalation:
          typeof sc.allowPrivilegeEscalation === 'boolean' ? sc.allowPrivilegeEscalation : null,
        runAsNonRoot: typeof sc.runAsNonRoot === 'boolean' ? sc.runAsNonRoot : null,
        readOnlyRootFilesystem:
          typeof sc.readOnlyRootFilesystem === 'boolean' ? sc.readOnlyRootFilesystem : null,
      };
    });

  return {
    name: String(meta.name ?? ''),
    namespace: String(meta.namespace ?? 'default'),
    hostNetwork: Boolean(spec.hostNetwork),
    hostPID: Boolean(spec.hostPID),
    hostIPC: Boolean(spec.hostIPC),
    serviceAccountName: String(spec.serviceAccountName ?? 'default'),
    containers,
  };
}

function evaluateKubernetesFindings(params: {
  readonly assetId: string;
  readonly targetHost: string;
  readonly sanitizedPods: readonly Record<string, unknown>[];
  readonly clusterRoleBindings: readonly Record<string, unknown>[];
  readonly namespaces: readonly Record<string, unknown>[];
  readonly networkPolicies: readonly Record<string, unknown>[];
  readonly evidenceByKey: Readonly<Record<string, string>>;
}): NormalizeInfrastructureFindingInput[] {
  const findings: NormalizeInfrastructureFindingInput[] = [];

  if (params.evidenceByKey.pods && params.sanitizedPods.length > 0) {
    const privilegedPods = params.sanitizedPods.filter((p) => {
      const containers = Array.isArray(p.containers) ? p.containers : [];
      return containers.some(
        (c) => c && typeof c === 'object' && (c as Record<string, unknown>).privileged === true
      );
    });
    if (privilegedPods.length > 0) {
      findings.push({
        assetId: params.assetId,
        platform: 'containers_orchestration',
        adapterId: 'container_orchestration_audit',
        ruleId: 'K8S-BASE-PRIVILEGED-WORKLOAD',
        title: `Privileged Kubernetes container(s) detected across ${privilegedPods.length} pod(s)`,
        category: 'Container Security Posture',
        severity: 'High',
        confidence: 'High',
        status: 'Confirmed',
        description: `Read-only Kubernetes pod metadata inspection found ${privilegedPods.length} pod(s) running with securityContext.privileged=true.`,
        evidenceReferences: [params.evidenceByKey.pods],
        remediationGuidance:
          'Remove privileged: true from container security contexts and enforce Kubernetes Pod Security Standards (Restricted/Baseline).',
        complianceReferences: ['CIS Kubernetes Benchmark 5.2.1'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-250'],
      });
    }
  }

  if (params.evidenceByKey.clusterrolebindings && params.clusterRoleBindings.length > 0) {
    const riskyBindings = params.clusterRoleBindings.filter((b) => {
      const roleRef = (b.roleRef && typeof b.roleRef === 'object'
        ? b.roleRef
        : {}) as Record<string, unknown>;
      if (roleRef.name !== 'cluster-admin') return false;
      const subjects = Array.isArray(b.subjects) ? b.subjects : [];
      return subjects.some((s) => {
        if (!s || typeof s !== 'object') return false;
        const name = String((s as Record<string, unknown>).name ?? '');
        return (
          name === 'system:unauthenticated' ||
          name === 'system:anonymous' ||
          name === 'system:authenticated' ||
          name === 'default'
        );
      });
    });

    if (riskyBindings.length > 0) {
      findings.push({
        assetId: params.assetId,
        platform: 'containers_orchestration',
        adapterId: 'container_orchestration_audit',
        ruleId: 'K8S-BASE-BROAD-CLUSTER-ADMIN',
        title: 'Broad or default subject bound to cluster-admin ClusterRole',
        category: 'Kubernetes RBAC',
        severity: 'Critical',
        confidence: 'High',
        status: 'Confirmed',
        description: `Read-only RBAC inspection found ${riskyBindings.length} ClusterRoleBinding(s) granting cluster-admin to broad or default subjects.`,
        evidenceReferences: [params.evidenceByKey.clusterrolebindings],
        remediationGuidance:
          'Remove cluster-admin bindings from default service accounts and broad system groups; enforce least-privilege namespace-scoped Roles.',
        complianceReferences: ['CIS Kubernetes Benchmark 5.1.1'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-269'],
      });
    }
  }

  if (
    params.evidenceByKey.namespaces &&
    params.evidenceByKey.networkpolicies &&
    params.namespaces.length > 0 &&
    params.networkPolicies.length === 0
  ) {
    findings.push({
      assetId: params.assetId,
      platform: 'containers_orchestration',
      adapterId: 'container_orchestration_audit',
      ruleId: 'K8S-BASE-NO-NETWORK-POLICIES',
      title: 'No Kubernetes NetworkPolicies detected in cluster',
      category: 'Kubernetes Network Segmentation',
      severity: 'Medium',
      confidence: 'High',
      status: 'Confirmed',
      description: `Read-only inspection enumerated ${params.namespaces.length} namespace(s) with 0 NetworkPolicy objects configured.`,
      evidenceReferences: [params.evidenceByKey.networkpolicies, params.evidenceByKey.namespaces],
      remediationGuidance:
        'Define default-deny ingress/egress NetworkPolicies per workload namespace with explicit allow rules.',
      complianceReferences: ['CIS Kubernetes Benchmark 5.3.2'],
      affectedTarget: params.targetHost,
      cweIds: ['CWE-284'],
    });
  }

  return findings;
}

export function createContainerOrchestrationAdapter(
  options: ContainerOrchestrationAdapterOptions = {}
): InfrastructureAdapter {
  const id = 'container_orchestration_audit';

  return {
    id,
    displayName: 'Kubernetes & Container Orchestration Adapter',
    description:
      'Read-only Kubernetes API server collector over TLS using least-privilege RBAC and bounded pagination. Explicitly never reads Kubernetes Secret values or executes inside containers.',
    version: '1.0.0',
    platformFamily: 'containers_orchestration',
    supportedProducts: [
      'Upstream Kubernetes API Server (v1.24+)',
      'Amazon EKS / Azure AKS / Google GKE Control Plane APIs',
      'Red Hat OpenShift (Kubernetes Core APIs)',
    ],
    supportedVendors: ['kubernetes', 'amazon_eks', 'azure_aks', 'google_gke', 'openshift'],
    supportedProtocols: ['Kubernetes HTTPS REST API (TLS verified, bounded pagination)', 'Offline Snapshot'],
    supportedConnectionMethods: ['https_rest', 'offline_snapshot'],
    requiredPermissions: [
      'Read-only ClusterRole / Role granting GET/LIST on nodes, namespaces, pods, deployments, clusterrolebindings, networkpolicies',
      'MUST NOT grant GET/LIST on /api/v1/secrets or pods/exec subresources',
      'Valid TLS certificate chain on Kubernetes API server',
    ],
    capabilities: [
      {
        id: 'k8s_validate',
        name: 'Kubernetes API Connectivity & Auth Validation',
        description:
          'Validates TLS endpoint, authenticates read-only token, queries /version and /api/v1/namespaces?limit=1.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['https_rest', 'offline_snapshot'],
      },
      {
        id: 'k8s_collect_readonly',
        name: 'Bounded Read-Only Cluster Metadata Collection',
        description:
          'Collects cluster version, nodes, namespaces, deployments, sanitized pod security contexts, RBAC bindings, and network policies without reading Secrets.',
        operation: 'collect_readonly_metadata',
        readOnly: true,
        supportedMethods: ['https_rest', 'offline_snapshot'],
      },
    ],
    configurationSchema: {
      port: {
        type: 'number',
        label: 'Kubernetes API Port',
        description: 'HTTPS API server port (default 443 or 6443).',
        default: 6443,
        min: 1,
        max: 65535,
      },
      namespace: {
        type: 'string',
        label: 'Target Namespace (Optional)',
        description: 'Restrict pod/deployment/networkpolicy queries to a single namespace if desired.',
        maxLength: 63,
        placeholder: 'default',
      },
      pageSize: {
        type: 'number',
        label: 'Pagination Limit per Request',
        description: 'Bounded Kubernetes API list limit (10–200, default 50).',
        default: 50,
        min: 10,
        max: 200,
      },
    },
    requiredCredentialCategories: ['api_token', 'certificate', 'none'],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Explicitly blocks /api/v1/secrets and /exec, /attach, /portforward subresources by design.',
      'Strips container environment variable values when normalizing pod metadata so secrets in env vars are never collected.',
      'Pagination is hard-capped (max 5 pages / 500 items per resource) to protect API server stability.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'mock_verified',
      supportedVendorVersions: [
        'Kubernetes API Server v1.24+ (EKS / AKS / GKE / OpenShift Core REST APIs, unverified live)',
      ],
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const stages: ValidationStageResult[] = [];

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return validateOfflineSnapshotStage(id, context, stages, 'Kubernetes Cluster');
      }

      if (context.profile.connectionMethod !== 'https_rest') {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Kubernetes adapter requires 'https_rest' or 'offline_snapshot'.",
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Kubernetes adapter requires 'https_rest' or 'offline_snapshot'.",
          executionStatus: 'unsupported',
          stages,
        });
      }

      const baseUrl = buildHttpsBaseUrl(context.profile.targetHost, context.profile.port);
      stages.push({
        stage: 'configuration',
        status: 'passed',
        code: 'CONFIG_VALID',
        message: 'Kubernetes API HTTPS endpoint and strict TLS verification validated.',
      });

      const cred = context.credentialSecret;
      if (!cred || cred.category === 'none') {
        stages.push({
          stage: 'credential',
          status: 'failed',
          code: 'CREDENTIAL_REQUIRED',
          message: 'Kubernetes API authentication requires a read-only Bearer token credential reference.',
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'credential',
          code: 'CREDENTIAL_REQUIRED',
          message: 'Kubernetes read-only Bearer token credential reference is required.',
          executionStatus: 'configuration_valid',
          stages,
        });
      }
      stages.push({
        stage: 'credential',
        status: 'passed',
        code: 'CREDENTIAL_RESOLVED',
        message: `Resolved Kubernetes credential (${cred.category}) in server memory.`,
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

      try {
        assertSafeKubernetesReadOnlyPath('/version');
        const verRes = await transport.getReadOnly('/version');
        stages.push({
          stage: 'reachability',
          status: 'passed',
          code: 'K8S_API_REACHABLE',
          message: `Kubernetes API /version responded with HTTP ${verRes.response.statusCode} (${verRes.latencyMs}ms).`,
          latencyMs: verRes.latencyMs,
        });

        if (verRes.response.statusCode === 401) {
          stages.push({
            stage: 'authentication',
            status: 'failed',
            code: 'AUTHENTICATION_FAILED',
            message: 'Kubernetes API rejected service account / Bearer token (HTTP 401).',
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'authentication',
            code: 'AUTHENTICATION_FAILED',
            message: 'Kubernetes API authentication failed (HTTP 401).',
            executionStatus: 'connection_failed',
            stages,
            latencyMs: verRes.latencyMs,
          });
        }

        const verJson = safeParseJsonObject(verRes.response.body);
        const gitVersion = typeof verJson?.gitVersion === 'string' ? verJson.gitVersion : undefined;
        const identity: VerifiedPlatformIdentity | null = gitVersion
          ? {
              platformFamily: 'containers_orchestration',
              product: 'Kubernetes API Server',
              version: gitVersion.slice(0, 64),
              evidenceSource: 'kubernetes_version_api',
            }
          : null;

        // Verify read-only RBAC permission on namespaces
        assertSafeKubernetesReadOnlyPath('/api/v1/namespaces?limit=1');
        const nsRes = await transport.getReadOnly('/api/v1/namespaces?limit=1');
        if (nsRes.response.statusCode === 401) {
          stages.push({
            stage: 'authentication',
            status: 'failed',
            code: 'AUTHENTICATION_FAILED',
            message: 'Kubernetes API rejected token on /api/v1/namespaces (HTTP 401).',
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'authentication',
            code: 'AUTHENTICATION_FAILED',
            message: 'Kubernetes API authentication failed (HTTP 401).',
            executionStatus: 'connection_failed',
            stages,
            latencyMs: verRes.latencyMs,
            platformIdentity: identity,
          });
        }

        stages.push({
          stage: 'authentication',
          status: 'passed',
          code: 'AUTHENTICATION_VERIFIED',
          message: 'Kubernetes API Bearer token authenticated successfully.',
        });

        stages.push(
          identity
            ? {
                stage: 'platform_identification',
                status: 'passed',
                code: 'PLATFORM_IDENTIFIED',
                message: `Identified '${identity.product}' ${identity.version}.`,
              }
            : {
                stage: 'platform_identification',
                status: 'unverified',
                code: 'PLATFORM_UNVERIFIED',
                message: 'Kubernetes /version did not return gitVersion metadata.',
              }
        );

        if (nsRes.response.statusCode === 403) {
          stages.push({
            stage: 'permissions',
            status: 'failed',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: 'Authenticated principal lacks RBAC list permission on /api/v1/namespaces (HTTP 403).',
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: 'Insufficient Kubernetes read-only RBAC permissions (HTTP 403).',
            executionStatus: 'insufficient_evidence',
            stages,
            latencyMs: verRes.latencyMs,
            platformIdentity: identity,
          });
        }

        const ok = nsRes.response.statusCode >= 200 && nsRes.response.statusCode < 300;
        const nsJson = ok ? safeParseJsonObject(nsRes.response.body) : null;
        if (ok && !nsJson) {
          stages.push({
            stage: 'permissions',
            status: 'failed',
            code: 'MALFORMED_RESPONSE',
            message: 'Kubernetes /api/v1/namespaces returned malformed JSON.',
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'MALFORMED_RESPONSE',
            message: 'Kubernetes API returned malformed JSON response.',
            executionStatus: 'connection_failed',
            stages,
            latencyMs: verRes.latencyMs,
            platformIdentity: identity,
          });
        }

        stages.push({
          stage: 'permissions',
          status: ok ? 'passed' : 'failed',
          code: ok ? 'READ_ONLY_ACCESS_CONFIRMED' : 'UNEXPECTED_HTTP_STATUS',
          message: ok
            ? 'Read-only Kubernetes RBAC metadata access verified (Secrets never queried).'
            : `Kubernetes /api/v1/namespaces returned HTTP ${nsRes.response.statusCode}.`,
        });

        return ok
          ? makeValidationSuccess({
              adapterId: id,
              profileId: context.profile.id,
              code: 'CONNECTION_VALIDATED',
              message: 'Kubernetes API server validated with read-only RBAC access.',
              executionStatus: 'authentication_successful',
              stages,
              latencyMs: verRes.latencyMs,
              platformIdentity: identity,
            })
          : makeValidationFailure({
              adapterId: id,
              profileId: context.profile.id,
              failedStage: 'permissions',
              code: 'UNEXPECTED_HTTP_STATUS',
              message: `Kubernetes API returned HTTP ${nsRes.response.statusCode}.`,
              executionStatus: 'connection_failed',
              stages,
              latencyMs: verRes.latencyMs,
              platformIdentity: identity,
            });
      } catch (err) {
        const code = err instanceof SafeNetworkError ? err.code : 'CONNECTION_FAILED';
        const message =
          err instanceof SafeNetworkError
            ? err.publicMessage
            : 'Unable to reach Kubernetes API server.';
        stages.push({ stage: 'reachability', status: 'failed', code, message });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'reachability',
          code,
          message,
          executionStatus: 'connection_failed',
          stages,
        });
      }
    },

    async collectEvidence(
      context: InfrastructureAssessmentContext
    ): Promise<InfrastructureExecutionResult> {
      const startedAt = new Date().toISOString();

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return collectOfflineSnapshotEvidence(id, context, startedAt, (data, evId) =>
          evaluateKubernetesFindings({
            assetId: context.asset.id,
            targetHost: context.profile.targetHost,
            sanitizedPods: Array.isArray(data.pods)
              ? (data.pods as Record<string, unknown>[]).map(sanitizePodMetadata)
              : [],
            clusterRoleBindings: Array.isArray(data.clusterRoleBindings)
              ? (data.clusterRoleBindings as Record<string, unknown>[])
              : [],
            namespaces: Array.isArray(data.namespaces)
              ? (data.namespaces as Record<string, unknown>[])
              : [],
            networkPolicies: Array.isArray(data.networkPolicies)
              ? (data.networkPolicies as Record<string, unknown>[])
              : [],
            evidenceByKey: {
              pods: evId,
              clusterrolebindings: evId,
              namespaces: evId,
              networkpolicies: evId,
            },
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
          errorMessage: 'Kubernetes API collection requires a read-only Bearer token credential.',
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

      const pageSize = Math.max(
        10,
        Math.min(200, Number(context.profile.adapterConfig?.pageSize ?? 50))
      );
      const nsFilter =
        typeof context.profile.adapterConfig?.namespace === 'string' &&
        /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(context.profile.adapterConfig.namespace.trim())
          ? context.profile.adapterConfig.namespace.trim()
          : null;

      const knownSecrets = cred.secretValue ? [cred.secretValue] : [];
      const evidence: InfrastructureEvidence[] = [];
      const partialErrors: AdapterPartialError[] = [];
      const evidenceByKey: Record<string, string> = {};
      let identity: VerifiedPlatformIdentity | null = null;
      let sanitizedPods: Record<string, unknown>[] = [];
      let clusterRoleBindings: Record<string, unknown>[] = [];
      let namespaces: Record<string, unknown>[] = [];
      let networkPolicies: Record<string, unknown>[] = [];

      // 1. Version endpoint
      try {
        assertSafeKubernetesReadOnlyPath('/version');
        const verRes = await transport.getReadOnly('/version');
        if (verRes.response.statusCode === 401) {
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'connection_failed',
            errorCode: 'AUTHENTICATION_FAILED',
            errorMessage: 'Kubernetes API rejected authentication (HTTP 401).',
          });
        }
        const verObj = safeParseJsonObject(verRes.response.body);
        if (verRes.response.statusCode >= 200 && verRes.response.statusCode < 300 && verObj) {
          if (typeof verObj.gitVersion === 'string') {
            identity = {
              platformFamily: 'containers_orchestration',
              product: 'Kubernetes API Server',
              version: verObj.gitVersion.slice(0, 64),
              evidenceSource: 'kubernetes_version_api',
            };
          }
          const ev = createInfrastructureEvidence({
            assetId: context.asset.id,
            adapterId: id,
            collectionMethod: 'https_rest',
            sourceType: 'api_response',
            evidenceType: 'kubernetes_version',
            content: verObj,
            sourceMetadata: { endpoint: '/version', latencyMs: verRes.latencyMs },
            knownSecretsToScrub: knownSecrets,
          });
          evidence.push(ev);
          evidenceByKey.version = ev.evidenceId;
        }
      } catch (err) {
        if (err instanceof SafeNetworkError) {
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'connection_failed',
            errorCode: err.code,
            errorMessage: err.publicMessage,
          });
        }
      }

      // 2. Bounded paginated read-only list endpoints (STRICTLY NO /api/v1/secrets!)
      const resourcePaths: Array<{ key: string; basePath: string }> = [
        { key: 'nodes', basePath: '/api/v1/nodes' },
        { key: 'namespaces', basePath: '/api/v1/namespaces' },
        {
          key: 'deployments',
          basePath: nsFilter
            ? `/apis/apps/v1/namespaces/${nsFilter}/deployments`
            : '/apis/apps/v1/deployments',
        },
        {
          key: 'clusterrolebindings',
          basePath: '/apis/rbac.authorization.k8s.io/v1/clusterrolebindings',
        },
        {
          key: 'networkpolicies',
          basePath: nsFilter
            ? `/apis/networking.k8s.io/v1/namespaces/${nsFilter}/networkpolicies`
            : '/apis/networking.k8s.io/v1/networkpolicies',
        },
        {
          key: 'pods',
          basePath: nsFilter ? `/api/v1/namespaces/${nsFilter}/pods` : '/api/v1/pods',
        },
      ];

      for (const resSpec of resourcePaths) {
        if (context.signal.aborted) {
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'connection_failed',
            errorCode: 'ABORTED',
            errorMessage: 'Kubernetes read-only collection was cancelled.',
          });
        }
        assertSafeKubernetesReadOnlyPath(resSpec.basePath);
        try {
          const paged = await paginateReadOnlyJson<Record<string, unknown>>({
            initialPath: `${resSpec.basePath}?limit=${pageSize}`,
            maxPages: 5,
            maxItems: 300,
            fetchPage: async (path) => {
              assertSafeKubernetesReadOnlyPath(path);
              const r = await transport.getReadOnly(path);
              return { statusCode: r.response.statusCode, body: r.response.body };
            },
            extractPage: (parsed) => {
              const items = Array.isArray(parsed.items)
                ? (parsed.items as Record<string, unknown>[]).filter(
                    (x) => x && typeof x === 'object'
                  )
                : [];
              const meta =
                parsed.metadata && typeof parsed.metadata === 'object'
                  ? (parsed.metadata as Record<string, unknown>)
                  : null;
              const cont = typeof meta?.continue === 'string' && meta.continue.trim()
                ? meta.continue.trim()
                : null;
              return {
                items,
                nextPath: cont
                  ? `${resSpec.basePath}?limit=${pageSize}&continue=${encodeURIComponent(cont)}`
                  : null,
              };
            },
          });

          if (paged.lastStatusCode === 401) {
            return makeExecutionFailure({
              adapterId: id,
              assetId: context.asset.id,
              startedAt,
              executionStatus: 'connection_failed',
              errorCode: 'AUTHENTICATION_FAILED',
              errorMessage: 'Kubernetes API rejected authentication (HTTP 401).',
            });
          }
          if (paged.lastStatusCode === 403) {
            partialErrors.push({
              code: 'INSUFFICIENT_PERMISSIONS',
              resource: resSpec.basePath,
              message: `RBAC denied read-only access to ${resSpec.basePath} (HTTP 403).`,
              httpStatus: 403,
            });
            continue;
          }
          if (paged.malformed) {
            partialErrors.push({
              code: 'MALFORMED_RESPONSE',
              resource: resSpec.basePath,
              message: `Kubernetes endpoint ${resSpec.basePath} returned malformed JSON.`,
            });
            continue;
          }
          if (paged.lastStatusCode < 200 || paged.lastStatusCode >= 300) {
            partialErrors.push({
              code: 'HTTP_ERROR',
              resource: resSpec.basePath,
              message: `Kubernetes endpoint ${resSpec.basePath} returned HTTP ${paged.lastStatusCode}.`,
              httpStatus: paged.lastStatusCode,
            });
            continue;
          }

          const normalizedItems =
            resSpec.key === 'pods' ? paged.items.map(sanitizePodMetadata) : paged.items;
          if (resSpec.key === 'pods') sanitizedPods = normalizedItems;
          if (resSpec.key === 'clusterrolebindings') clusterRoleBindings = normalizedItems;
          if (resSpec.key === 'namespaces') namespaces = normalizedItems;
          if (resSpec.key === 'networkpolicies') networkPolicies = normalizedItems;

          const ev = createInfrastructureEvidence({
            assetId: context.asset.id,
            adapterId: id,
            collectionMethod: 'https_rest',
            sourceType: 'api_response',
            evidenceType: `kubernetes_${resSpec.key}`,
            content: {
              resource: resSpec.key,
              count: normalizedItems.length,
              pagesFetched: paged.pagesFetched,
              truncated: paged.truncated,
              secretsExcluded: true,
              items: normalizedItems,
            },
            sourceMetadata: {
              endpoint: resSpec.basePath,
              pagesFetched: paged.pagesFetched,
              truncated: paged.truncated,
            },
            knownSecretsToScrub: knownSecrets,
          });
          evidence.push(ev);
          evidenceByKey[resSpec.key] = ev.evidenceId;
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
            resource: resSpec.basePath,
            message:
              err instanceof SafeNetworkError
                ? err.publicMessage
                : `Failed querying ${resSpec.basePath}.`,
          });
        }
      }

      if (evidence.length === 0) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'insufficient_evidence',
          errorCode: partialErrors[0]?.code ?? 'INSUFFICIENT_EVIDENCE',
          errorMessage: 'No Kubernetes read-only metadata could be collected.',
          partialErrors,
        });
      }

      const findingInputs = evaluateKubernetesFindings({
        assetId: context.asset.id,
        targetHost: context.profile.targetHost,
        sanitizedPods,
        clusterRoleBindings,
        namespaces,
        networkPolicies,
        evidenceByKey,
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
