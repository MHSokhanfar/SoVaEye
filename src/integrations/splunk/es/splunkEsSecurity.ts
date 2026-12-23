import net from 'node:net';
import type { PermissionKey } from '../../../iam/types.ts';
import {
  SPLUNK_ES_CA_CERT_PATH_ENV_VAR,
  SafeNetworkError,
  isVerifiedTlsCaTrustHandle,
  loadServerManagedSplunkEsCaBundle,
  parseAndValidateRfc1918Ipv4Cidr,
  resolveAndValidateTarget,
  stripIpBracketsAndZone,
  validateScopedPrivateNetworkPolicy,
  type DnsResolverAdapter,
  type ParsedPrivateIpv4Cidr,
  type SafeHttpMethod,
  type SafeHttpMethodAuthorization,
  type SafeHttpRequestOptions,
  type ScopedPrivateNetworkPolicy,
  type ScopedTlsCaTrustHandle,
  type ValidatedTargetResolution,
} from '../../../network/safeHttpClient.ts';
import {
  SplunkIntegrationError,
  type SplunkDestinationClassification,
  type SplunkDestinationScope,
} from '../types.ts';

export const SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR =
  'SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS' as const;
export const SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR =
  'SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS' as const;
export const SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR =
  'SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS' as const;
export const SPLUNK_ES_ALLOWED_PORTS_ENV_VAR =
  'SOVAEYE_SPLUNK_ES_ALLOWED_PORTS' as const;
export { SPLUNK_ES_CA_CERT_PATH_ENV_VAR };

export const SPLUNK_ES_DEFAULT_ALLOWED_PORTS: readonly number[] = [8089, 443] as const;

export const SPLUNK_ES_LOGICAL_DEST_PREFIXES = [
  'splunk-es://',
  'splunk-es-notable://',
  'splunk-es-risk://',
] as const;

export type SplunkEsDestinationScope = SplunkDestinationScope;

export type SplunkEsDeploymentTarget = 'on_premises' | 'splunk_cloud';

export type SplunkEsApiCapability =
  | 'connectivity_discovery'
  | 'notable_read_search'
  | 'notable_incident_review'
  | 'correlation_search_admin'
  | 'mission_control_findings_investigations';

export type SplunkEsApiOperationId =
  // 1. Connectivity & capability discovery
  | 'es_server_info'
  | 'es_current_context'
  | 'es_app_inspect_es_suite'
  | 'es_app_inspect_missioncontrol'
  // 2. Read-only search, notable retrieval & review-status discovery
  | 'es_search_job_create_readonly'
  | 'es_search_job_status'
  | 'es_search_job_results'
  | 'es_search_job_cancel_readonly'
  | 'es_review_statuses_read'
  // 3. Legacy ES 7.x Notable / Incident Review operations
  | 'es_legacy_notable_update'
  // 4. Correlation Search administration
  | 'es_correlation_searches_list'
  | 'es_correlation_search_get'
  | 'es_correlation_search_upsert'
  | 'es_correlation_search_delete'
  // 5. ES 8.x Mission Control Findings & Investigations
  | 'es_mc_findings_list'
  | 'es_mc_finding_get'
  | 'es_mc_finding_create'
  | 'es_mc_finding_update'
  | 'es_mc_finding_update_post'
  | 'es_mc_investigations_list'
  | 'es_mc_investigation_get'
  | 'es_mc_investigation_notes_list'
  | 'es_mc_investigation_update'
  | 'es_mc_investigation_update_post';

export interface SplunkEsTrustedNetworkPolicy {
  readonly allowedPublicHosts: readonly string[];
  readonly allowedInternalHosts: readonly string[];
  readonly allowedPrivateIpv4Cidrs: readonly ParsedPrivateIpv4Cidr[];
  readonly allowedPorts: readonly number[];
  readonly caBundleConfigured: boolean;
  readonly caCertificateCount: number;
  readonly caBundleFingerprintSha256: string | null;
  readonly tlsCaTrust: ScopedTlsCaTrustHandle | null;
}

export interface SplunkEsNetworkPolicySummary {
  readonly tlsVerificationRequired: true;
  readonly redirectsAllowed: false;
  readonly allowedPublicHosts: readonly string[];
  readonly allowedInternalHosts: readonly string[];
  readonly allowedPrivateIpv4Cidrs: readonly string[];
  readonly allowedPorts: readonly number[];
  readonly privateDestinationsEnabled: boolean;
  readonly customCaConfigured: boolean;
  readonly customCaCertificateCount: number;
  readonly customCaFingerprintSha256: string | null;
}

export interface ValidatedSplunkEsEndpoint {
  readonly baseUrl: string;
  readonly hostname: string;
  readonly port: number;
  readonly destinationScope: SplunkDestinationScope;
  readonly deploymentTarget: SplunkEsDeploymentTarget;
  readonly destinationRef: string;
}

export interface SplunkEsDestinationClassificationResult {
  readonly classification: SplunkDestinationClassification;
  readonly validated: ValidatedSplunkEsEndpoint | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
}

export interface SplunkEsQueryParamRule {
  readonly kind: 'literal' | 'integer' | 'enum' | 'safe_token' | 'time_spec' | 'id_list';
  readonly literalValue?: string;
  readonly min?: number;
  readonly max?: number;
  readonly enumValues?: readonly string[];
  readonly maxLength?: number;
}

export interface SplunkEsOperationPolicy {
  readonly operationId: SplunkEsApiOperationId;
  readonly capability: SplunkEsApiCapability;
  readonly description: string;
  readonly pathPattern: RegExp;
  readonly allowedMethods: readonly SafeHttpMethod[];
  readonly requiredPermission: PermissionKey;
  readonly allowedQueryParams: Readonly<Record<string, SplunkEsQueryParamRule>>;
  readonly requiresJsonOutputMode: boolean;
  readonly enabledInStageE3B: false;
}

export interface ValidatedSplunkEsApiPath {
  readonly normalizedPath: string;
  readonly operation: SplunkEsOperationPolicy;
}

export interface ValidatedSplunkEsRequestPolicy {
  readonly endpoint: ValidatedSplunkEsEndpoint;
  readonly operation: SplunkEsOperationPolicy;
  readonly method: SafeHttpMethod;
  readonly normalizedPath: string;
  readonly validatedQueryParams: Readonly<Record<string, string>>;
  readonly fullCanonicalUrl: string;
  readonly requiredPermission: PermissionKey;
  readonly methodAuthorization: SafeHttpMethodAuthorization;
}

const UNCONDITIONALLY_BLOCKED_EXACT_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.goog',
  'metadata.google.internal',
  'metadata.azure.internal',
  'instance-data',
  'instance-data.ec2.internal',
]);

const UNCONDITIONALLY_BLOCKED_SUFFIXES = [
  '.localhost',
  '.arpa',
  '.home.arpa',
  '.google.internal',
  '.azure.internal',
  '.ec2.internal',
  '.compute.internal',
  '.metadata.internal',
];

const INTERNAL_ONLY_DNS_SUFFIXES = ['.internal', '.local', '.localdomain'];

const ALLOWED_HOST_RULE_EXACT_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const ALLOWED_HOST_RULE_SUFFIX_PATTERN =
  /^\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/**
 * Explicitly forbidden query parameter keys that could permit raw SPL execution,
 * command injection, or prototype pollution.
 */
const PROHIBITED_QUERY_PARAM_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  'search',
  'spl',
  'q',
  'query',
  'eval',
  'command',
  'cmd',
  'exec',
  'script',
  'dispatch',
]);

/**
 * Strictly bounded identifier segments for dynamic Splunk ES REST path parameters.
 * No path separators, traversal dots, percent-encoding, whitespace, or control chars.
 */
const SAFE_SPLUNK_SID_SEGMENT = '[A-Za-z0-9][A-Za-z0-9._-]{2,127}';
const SAFE_SPLUNK_RESOURCE_SEGMENT = '[A-Za-z0-9][A-Za-z0-9._:-]{0,127}';
/**
 * Narrowly scoped identifier pattern for Splunk ES composite notable/finding IDs
 * (e.g., `<rule_id>@@notable@@<guid>` or UUID/alphanumeric identifiers).
 * Strictly rejects quotes, pipes, backticks, slashes, whitespace, `%`, `..`, and control chars.
 */
const SAFE_SPLUNK_NOTABLE_ID_SEGMENT =
  '[A-Za-z0-9][A-Za-z0-9._:-]{0,95}(?:@@notable@@[A-Za-z0-9._-]{2,80})?';

const SAFE_SPLUNK_SID_REGEX = new RegExp(`^${SAFE_SPLUNK_SID_SEGMENT}$`);
const SAFE_SPLUNK_NOTABLE_ID_REGEX = new RegExp(`^${SAFE_SPLUNK_NOTABLE_ID_SEGMENT}$`);
const SAFE_SPLUNK_RESOURCE_ID_REGEX = new RegExp(`^${SAFE_SPLUNK_RESOURCE_SEGMENT}$`);

/**
 * Reserved Splunk REST sub-paths under `/services/search/jobs/<segment>` that
 * execute arbitrary SPL or administrative job actions rather than referencing
 * a concrete search job SID.
 */
const RESERVED_SPLUNK_SEARCH_JOB_SUBPATHS = new Set([
  'export',
  'oneshot',
  'summary',
  'control',
  'events',
  'results',
  'results_preview',
  'search.log',
  'timeline',
  'v2',
  'new',
  'acl',
  '_acl',
  '_new',
  '_reload',
]);

/**
 * Reserved Splunk REST administrative sub-paths under saved searches / findings / investigations
 * that must never match a dynamic resource identifier segment.
 */
const RESERVED_SPLUNK_RESOURCE_SUBPATHS = new Set([
  '_new',
  '_reload',
  '_acl',
  'acl',
  'move',
  'dispatch',
  'acknowledge',
  'suppress',
  'history',
  'export',
  'bulk',
  'query',
  'notes',
  'attachments',
  'unarchive',
]);

const SAFE_TOKEN_VALUE_PATTERN = /^[A-Za-z0-9._:@-]{1,128}$/;
const SAFE_TIME_SPEC_PATTERN = /^(?:[+-]?\d{1,10}(?:s|m|h|d|w|mon|y)?(?:@[a-z0-9]+)?|now|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z)$/i;
const SAFE_ID_LIST_PATTERN = /^[A-Za-z0-9._:@-]{1,64}(?:,[A-Za-z0-9._:@-]{1,64}){0,49}$/;

const JSON_OUTPUT_MODE_RULE: SplunkEsQueryParamRule = {
  kind: 'literal',
  literalValue: 'json',
};

const COUNT_RULE: SplunkEsQueryParamRule = {
  kind: 'integer',
  min: 1,
  max: 1000,
};

const OFFSET_RULE: SplunkEsQueryParamRule = {
  kind: 'integer',
  min: 0,
  max: 100_000,
};

const SORT_DIR_RULE: SplunkEsQueryParamRule = {
  kind: 'enum',
  enumValues: ['asc', 'desc'],
};

const TIME_SPEC_RULE: SplunkEsQueryParamRule = {
  kind: 'time_spec',
  maxLength: 40,
};

/**
 * Canonical capability-based Splunk ES REST operation allowlist.
 *
 * Security design:
 * - Paths are NEVER permitted merely because they begin with `/services/` or `/servicesNS/`.
 * - Every allowed endpoint is explicitly categorized by capability, HTTP method set,
 *   required RBAC permission, and allowed query parameters.
 * - All operations are marked `enabledInStageE3B: false` because Stage E3-B establishes
 *   the security policy foundation only; concrete REST client execution is deferred to E3-C+.
 */
export const SPLUNK_ES_OPERATION_POLICIES: Readonly<
  Record<SplunkEsApiOperationId, SplunkEsOperationPolicy>
> = Object.freeze({
  // --- 1. Connectivity & Capability Discovery ---
  es_server_info: {
    operationId: 'es_server_info',
    capability: 'connectivity_discovery',
    description: 'Inspect Splunk server version and instance metadata.',
    pathPattern: /^\/services\/server\/info$/,
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },
  es_current_context: {
    operationId: 'es_current_context',
    capability: 'connectivity_discovery',
    description: 'Inspect authenticated Splunk service account roles and capabilities.',
    pathPattern: /^\/services\/authentication\/current-context$/,
    allowedMethods: ['GET'],
    requiredPermission: 'splunk_es.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },
  es_app_inspect_es_suite: {
    operationId: 'es_app_inspect_es_suite',
    capability: 'connectivity_discovery',
    description: 'Detect installed Splunk Enterprise Security app version.',
    pathPattern: /^\/services\/apps\/local\/SplunkEnterpriseSecuritySuite$/,
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },
  es_app_inspect_missioncontrol: {
    operationId: 'es_app_inspect_missioncontrol',
    capability: 'connectivity_discovery',
    description: 'Detect Splunk ES 8.x Mission Control app availability.',
    pathPattern: /^\/services\/apps\/local\/missioncontrol$/,
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },

  // --- 2. Read-Only Search, Notable Retrieval & Review Status Discovery ---
  es_search_job_create_readonly: {
    operationId: 'es_search_job_create_readonly',
    capability: 'notable_read_search',
    description: 'Dispatch bounded server-authored read-only notable retrieval search job.',
    pathPattern:
      /^\/services(?:NS\/nobody\/SplunkEnterpriseSecuritySuite)?\/search\/jobs$/,
    allowedMethods: ['POST'],
    requiredPermission: 'splunk_es.notables.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },
  es_search_job_status: {
    operationId: 'es_search_job_status',
    capability: 'notable_read_search',
    description: 'Poll read-only Splunk search job lifecycle status by SID.',
    pathPattern: new RegExp(
      `^\\/services(?:NS\\/nobody\\/SplunkEnterpriseSecuritySuite)?\\/search\\/jobs\\/${SAFE_SPLUNK_SID_SEGMENT}$`
    ),
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.notables.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },
  es_search_job_results: {
    operationId: 'es_search_job_results',
    capability: 'notable_read_search',
    description: 'Fetch paginated results of a completed read-only notable search job.',
    pathPattern: new RegExp(
      `^\\/services(?:NS\\/nobody\\/SplunkEnterpriseSecuritySuite)?\\/search\\/jobs\\/${SAFE_SPLUNK_SID_SEGMENT}\\/results$`
    ),
    allowedMethods: ['GET'],
    requiredPermission: 'splunk_es.notables.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
      count: COUNT_RULE,
      offset: OFFSET_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },
  es_search_job_cancel_readonly: {
    operationId: 'es_search_job_cancel_readonly',
    capability: 'notable_read_search',
    description:
      'Cancel and clean up an incomplete temporary read-only search job created by SoVaEye.',
    pathPattern: new RegExp(
      `^\\/services(?:NS\\/nobody\\/SplunkEnterpriseSecuritySuite)?\\/search\\/jobs\\/${SAFE_SPLUNK_SID_SEGMENT}$`
    ),
    allowedMethods: ['DELETE'],
    requiredPermission: 'splunk_es.notables.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },
  es_review_statuses_read: {
    operationId: 'es_review_statuses_read',
    capability: 'notable_read_search',
    description:
      'Read Splunk ES Incident Review status definitions from conf-reviewstatuses.',
    pathPattern:
      /^\/services(?:NS\/nobody\/SA-ThreatIntelligence)?\/configs\/conf-reviewstatuses$/,
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.notables.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
      count: COUNT_RULE,
      offset: OFFSET_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },

  // --- 3. Legacy ES 7.x Notable / Incident Review Operations ---
  es_legacy_notable_update: {
    operationId: 'es_legacy_notable_update',
    capability: 'notable_incident_review',
    description: 'Update Splunk ES 7.x Incident Review status, disposition, owner, or comment.',
    pathPattern: /^\/services\/notable_update$/,
    allowedMethods: ['POST'],
    requiredPermission: 'splunk_es.notables.manage',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },

  // --- 4. Correlation Search Administration ---
  es_correlation_searches_list: {
    operationId: 'es_correlation_searches_list',
    capability: 'correlation_search_admin',
    description: 'List Splunk ES correlation searches in read-only mode.',
    pathPattern: /^\/servicesNS\/nobody\/SplunkEnterpriseSecuritySuite\/saved\/searches$/,
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.correlation_searches.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
      count: COUNT_RULE,
      offset: OFFSET_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },
  es_correlation_search_get: {
    operationId: 'es_correlation_search_get',
    capability: 'correlation_search_admin',
    description: 'Inspect a specific Splunk ES correlation search definition.',
    pathPattern: new RegExp(
      `^\\/servicesNS\\/nobody\\/SplunkEnterpriseSecuritySuite\\/saved\\/searches\\/${SAFE_SPLUNK_RESOURCE_SEGMENT}$`
    ),
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.correlation_searches.view',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },
  es_correlation_search_upsert: {
    operationId: 'es_correlation_search_upsert',
    capability: 'correlation_search_admin',
    description: 'Privileged creation or update of a Splunk ES correlation search.',
    pathPattern: new RegExp(
      `^\\/servicesNS\\/nobody\\/SplunkEnterpriseSecuritySuite\\/saved\\/searches(?:\\/${SAFE_SPLUNK_RESOURCE_SEGMENT})?$`
    ),
    allowedMethods: ['POST'],
    requiredPermission: 'splunk_es.correlation_searches.deploy',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },
  es_correlation_search_delete: {
    operationId: 'es_correlation_search_delete',
    capability: 'correlation_search_admin',
    description: 'Privileged deletion of a SoVaEye-managed Splunk ES correlation search.',
    pathPattern: new RegExp(
      `^\\/servicesNS\\/nobody\\/SplunkEnterpriseSecuritySuite\\/saved\\/searches\\/${SAFE_SPLUNK_RESOURCE_SEGMENT}$`
    ),
    allowedMethods: ['DELETE'],
    requiredPermission: 'splunk_es.correlation_searches.deploy',
    allowedQueryParams: {
      output_mode: JSON_OUTPUT_MODE_RULE,
    },
    requiresJsonOutputMode: true,
    enabledInStageE3B: false,
  },

  // --- 5. ES 8.x Mission Control Findings & Investigations ---
  es_mc_findings_list: {
    operationId: 'es_mc_findings_list',
    capability: 'mission_control_findings_investigations',
    description: 'List Splunk ES 8.x Mission Control findings in read-only mode.',
    pathPattern: /^\/servicesNS\/nobody\/missioncontrol\/public\/v2\/findings$/,
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.notables.view',
    allowedQueryParams: {
      count: COUNT_RULE,
      limit: COUNT_RULE,
      offset: OFFSET_RULE,
      earliest: TIME_SPEC_RULE,
      latest: TIME_SPEC_RULE,
      sort_dir: SORT_DIR_RULE,
      ids: { kind: 'id_list', maxLength: 1024 },
      status: { kind: 'safe_token', maxLength: 64 },
      urgency: { kind: 'safe_token', maxLength: 64 },
      owner: { kind: 'safe_token', maxLength: 128 },
    },
    requiresJsonOutputMode: false,
    enabledInStageE3B: false,
  },
  es_mc_finding_get: {
    operationId: 'es_mc_finding_get',
    capability: 'mission_control_findings_investigations',
    description: 'Fetch a single Splunk ES 8.x Mission Control finding by ID.',
    pathPattern: new RegExp(
      `^\\/servicesNS\\/nobody\\/missioncontrol\\/public\\/v2\\/findings\\/${SAFE_SPLUNK_NOTABLE_ID_SEGMENT}$`
    ),
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.notables.view',
    allowedQueryParams: {},
    requiresJsonOutputMode: false,
    enabledInStageE3B: false,
  },
  es_mc_finding_create: {
    operationId: 'es_mc_finding_create',
    capability: 'mission_control_findings_investigations',
    description: 'Create a Splunk ES 8.x Mission Control finding.',
    pathPattern: /^\/servicesNS\/nobody\/missioncontrol\/public\/v2\/findings$/,
    allowedMethods: ['POST'],
    requiredPermission: 'splunk_es.notables.manage',
    allowedQueryParams: {},
    requiresJsonOutputMode: false,
    enabledInStageE3B: false,
  },
  es_mc_finding_update: {
    operationId: 'es_mc_finding_update',
    capability: 'mission_control_findings_investigations',
    description: 'Update an existing Splunk ES 8.x Mission Control finding via PUT or PATCH.',
    pathPattern: new RegExp(
      `^\\/servicesNS\\/nobody\\/missioncontrol\\/public\\/v2\\/findings\\/${SAFE_SPLUNK_RESOURCE_SEGMENT}$`
    ),
    allowedMethods: ['PUT', 'PATCH'],
    requiredPermission: 'splunk_es.notables.manage',
    allowedQueryParams: {},
    requiresJsonOutputMode: false,
    enabledInStageE3B: false,
  },
  es_mc_finding_update_post: {
    operationId: 'es_mc_finding_update_post',
    capability: 'mission_control_findings_investigations',
    description:
      'Controlled single-finding triage update for Splunk ES 8.x Mission Control public v2 via POST.',
    pathPattern: new RegExp(
      `^\\/servicesNS\\/nobody\\/missioncontrol\\/public\\/v2\\/findings\\/${SAFE_SPLUNK_NOTABLE_ID_SEGMENT}$`
    ),
    allowedMethods: ['POST'],
    requiredPermission: 'splunk_es.notables.manage',
    allowedQueryParams: {},
    requiresJsonOutputMode: false,
    enabledInStageE3B: false,
  },
  es_mc_investigations_list: {
    operationId: 'es_mc_investigations_list',
    capability: 'mission_control_findings_investigations',
    description: 'List Splunk ES 8.x Mission Control investigations in read-only mode.',
    pathPattern: /^\/servicesNS\/nobody\/missioncontrol\/public\/v2\/investigations$/,
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.notables.view',
    allowedQueryParams: {
      count: COUNT_RULE,
      limit: COUNT_RULE,
      offset: OFFSET_RULE,
      earliest: TIME_SPEC_RULE,
      latest: TIME_SPEC_RULE,
      sort_dir: SORT_DIR_RULE,
      ids: { kind: 'id_list', maxLength: 1024 },
      status: { kind: 'safe_token', maxLength: 64 },
      urgency: { kind: 'safe_token', maxLength: 64 },
      owner: { kind: 'safe_token', maxLength: 128 },
    },
    requiresJsonOutputMode: false,
    enabledInStageE3B: false,
  },
  es_mc_investigation_get: {
    operationId: 'es_mc_investigation_get',
    capability: 'mission_control_findings_investigations',
    description: 'Inspect a single Splunk ES 8.x Mission Control investigation by ID.',
    pathPattern: new RegExp(
      `^\\/servicesNS\\/nobody\\/missioncontrol\\/public\\/v2\\/investigations\\/${SAFE_SPLUNK_RESOURCE_SEGMENT}$`
    ),
    allowedMethods: ['GET', 'HEAD'],
    requiredPermission: 'splunk_es.notables.view',
    allowedQueryParams: {},
    requiresJsonOutputMode: false,
    enabledInStageE3B: false,
  },
  es_mc_investigation_notes_list: {
    operationId: 'es_mc_investigation_notes_list',
    capability: 'mission_control_findings_investigations',
    description:
      'Retrieve read-only notes for a single Splunk ES 8.x Mission Control investigation via GET /investigations/{id}/notes.',
    pathPattern: new RegExp(
      `^\\/servicesNS\\/nobody\\/missioncontrol\\/public\\/v2\\/investigations\\/${SAFE_SPLUNK_RESOURCE_SEGMENT}\\/notes$`
    ),
    allowedMethods: ['GET'],
    requiredPermission: 'splunk_es.notables.view',
    allowedQueryParams: {
      count: COUNT_RULE,
      limit: COUNT_RULE,
      offset: OFFSET_RULE,
    },
    requiresJsonOutputMode: false,
    enabledInStageE3B: false,
  },
  es_mc_investigation_update: {
    operationId: 'es_mc_investigation_update',
    capability: 'mission_control_findings_investigations',
    description: 'Update a Splunk ES 8.x Mission Control investigation via PUT or PATCH.',
    pathPattern: new RegExp(
      `^\\/servicesNS\\/nobody\\/missioncontrol\\/public\\/v2\\/investigations\\/${SAFE_SPLUNK_RESOURCE_SEGMENT}$`
    ),
    allowedMethods: ['PUT', 'PATCH'],
    requiredPermission: 'splunk_es.investigations.manage',
    allowedQueryParams: {},
    requiresJsonOutputMode: false,
    enabledInStageE3B: false,
  },
  es_mc_investigation_update_post: {
    operationId: 'es_mc_investigation_update_post',
    capability: 'mission_control_findings_investigations',
    description:
      'Stage E3-D5C controlled single-investigation triage update for Splunk ES 8.x Mission Control public v2 via POST /investigations/{id} (deferred/disabled until live tenant verification).',
    pathPattern: new RegExp(
      `^\\/servicesNS\\/nobody\\/missioncontrol\\/public\\/v2\\/investigations\\/${SAFE_SPLUNK_RESOURCE_SEGMENT}$`
    ),
    allowedMethods: ['POST'],
    requiredPermission: 'splunk_es.investigations.manage',
    allowedQueryParams: {},
    requiresJsonOutputMode: false,
    enabledInStageE3B: false,
  },
});

const ORDERED_OPERATION_POLICIES: readonly SplunkEsOperationPolicy[] = Object.values(
  SPLUNK_ES_OPERATION_POLICIES
);

function isUnconditionallyBlockedHost(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  if (!clean) return true;
  if (UNCONDITIONALLY_BLOCKED_EXACT_HOSTS.has(clean)) return true;
  for (const suffix of UNCONDITIONALLY_BLOCKED_SUFFIXES) {
    if (clean.endsWith(suffix)) return true;
  }
  return false;
}

function isInternalOnlyDnsSuffix(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  return INTERNAL_ONLY_DNS_SUFFIXES.some((suffix) => clean.endsWith(suffix));
}

function matchesHostAllowlist(
  hostname: string,
  rules: readonly string[]
): boolean {
  const clean = stripIpBracketsAndZone(hostname).replace(/\.+$/, '');
  if (!clean || net.isIP(clean) !== 0) return false;
  for (const rule of rules) {
    if (rule.startsWith('.')) {
      if (clean.length > rule.length && clean.endsWith(rule)) {
        return true;
      }
    } else if (clean === rule) {
      return true;
    }
  }
  return false;
}

function parseEsHostRulesList(
  rawValue: string | undefined,
  envVarName: string,
  allowInternalSuffixes: boolean
): readonly string[] {
  if (!rawValue || !rawValue.trim()) return [];

  const seen = new Set<string>();
  const out: string[] = [];

  for (const rawPart of rawValue.split(',')) {
    const clean = rawPart.trim().toLowerCase().replace(/\.+$/, '');
    if (!clean) continue;

    if (net.isIP(stripIpBracketsAndZone(clean)) !== 0) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_INVALID_NETWORK_POLICY',
        400,
        `${envVarName} must contain hostnames or dot-prefixed domain suffixes, not raw IP literal "${rawPart.trim()}".`
      );
    }

    const isSuffix = clean.startsWith('.');
    const validSyntax = isSuffix
      ? ALLOWED_HOST_RULE_SUFFIX_PATTERN.test(clean)
      : ALLOWED_HOST_RULE_EXACT_PATTERN.test(clean);
    if (!validSyntax) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_INVALID_NETWORK_POLICY',
        400,
        `${envVarName} contains an invalid hostname rule "${rawPart.trim()}".`
      );
    }

    const probeHost = isSuffix ? `probe${clean}` : clean;
    if (isUnconditionallyBlockedHost(probeHost)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_INVALID_NETWORK_POLICY',
        400,
        `${envVarName} rule "${rawPart.trim()}" targets a prohibited loopback or cloud metadata namespace.`
      );
    }

    if (!allowInternalSuffixes && isInternalOnlyDnsSuffix(probeHost)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_INVALID_NETWORK_POLICY',
        400,
        `${envVarName} rule "${rawPart.trim()}" uses an internal-only DNS suffix; configure internal Splunk ES hosts via ${SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR} paired with ${SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR}.`
      );
    }

    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }

  return out;
}

function parseEsPrivateCidrsList(
  rawValue: string | undefined
): readonly ParsedPrivateIpv4Cidr[] {
  if (!rawValue || !rawValue.trim()) return [];
  const seen = new Set<string>();
  const out: ParsedPrivateIpv4Cidr[] = [];

  for (const rawPart of rawValue.split(',')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    try {
      const parsed = parseAndValidateRfc1918Ipv4Cidr(trimmed);
      if (!seen.has(parsed.raw)) {
        seen.add(parsed.raw);
        out.push(parsed);
      }
    } catch (err) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_INVALID_NETWORK_POLICY',
        400,
        err instanceof SafeNetworkError
          ? err.publicMessage
          : `Invalid RFC1918 CIDR "${trimmed}" in ${SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR}.`
      );
    }
  }

  return out;
}

function parseEsAllowedPorts(rawValue: string | undefined): readonly number[] {
  if (!rawValue || !rawValue.trim()) {
    return [...SPLUNK_ES_DEFAULT_ALLOWED_PORTS];
  }
  const seen = new Set<number>();
  const ports: number[] = [];
  for (const rawPart of rawValue.split(',')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    if (!/^\d{1,5}$/.test(trimmed)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_INVALID_NETWORK_POLICY',
        400,
        `${SPLUNK_ES_ALLOWED_PORTS_ENV_VAR} contains an invalid TCP port "${trimmed}".`
      );
    }
    const port = Number(trimmed);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_INVALID_NETWORK_POLICY',
        400,
        `${SPLUNK_ES_ALLOWED_PORTS_ENV_VAR} port "${trimmed}" must be between 1 and 65535.`
      );
    }
    if (!seen.has(port)) {
      seen.add(port);
      ports.push(port);
    }
  }
  if (ports.length === 0) {
    return [...SPLUNK_ES_DEFAULT_ALLOWED_PORTS];
  }
  return ports;
}

/**
 * Loads and strictly validates the separate server-managed Splunk ES network
 * and CA trust policy from server environment variables.
 *
 * Security guarantees:
 * - Completely isolated from Splunk HEC allowlist variables.
 * - Never accepts host rules, CIDR blocks, ports, or CA file paths from untrusted API inputs.
 * - Fails closed if `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` is set to a missing, unreadable,
 *   or invalid PEM file.
 */
export function loadSplunkEsTrustedNetworkPolicy(
  env: Record<string, string | undefined> = process.env
): SplunkEsTrustedNetworkPolicy {
  const allowedPublicHosts = parseEsHostRulesList(
    env[SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR],
    SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR,
    false
  );
  const allowedInternalHosts = parseEsHostRulesList(
    env[SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR],
    SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR,
    true
  );
  const allowedPrivateIpv4Cidrs = parseEsPrivateCidrsList(
    env[SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR]
  );
  const allowedPorts = parseEsAllowedPorts(env[SPLUNK_ES_ALLOWED_PORTS_ENV_VAR]);

  if (allowedInternalHosts.length > 0 && allowedPrivateIpv4Cidrs.length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_NETWORK_POLICY',
      400,
      `${SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR} requires at least one approved RFC1918 CIDR in ${SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR}.`
    );
  }

  if (allowedInternalHosts.length > 0) {
    validateScopedPrivateNetworkPolicy({
      allowedInternalHosts,
      allowedPrivateIpv4Cidrs: allowedPrivateIpv4Cidrs.map((c) => c.raw),
      allowApprovedPrivateIpLiterals: false,
    });
  }

  let caResult;
  try {
    caResult = loadServerManagedSplunkEsCaBundle(env);
  } catch (err) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_CA_CONFIG',
      500,
      err instanceof SafeNetworkError
        ? err.publicMessage
        : 'Server-managed Splunk ES CA certificate configuration failed validation.'
    );
  }

  return {
    allowedPublicHosts,
    allowedInternalHosts,
    allowedPrivateIpv4Cidrs,
    allowedPorts,
    caBundleConfigured: caResult.configured,
    caCertificateCount: caResult.certificateCount,
    caBundleFingerprintSha256: caResult.bundleFingerprintSha256,
    tlsCaTrust: caResult.handle,
  };
}

export function summarizeSplunkEsNetworkPolicy(
  policy: SplunkEsTrustedNetworkPolicy
): SplunkEsNetworkPolicySummary {
  return {
    tlsVerificationRequired: true,
    redirectsAllowed: false,
    allowedPublicHosts: [...policy.allowedPublicHosts],
    allowedInternalHosts: [...policy.allowedInternalHosts],
    allowedPrivateIpv4Cidrs: policy.allowedPrivateIpv4Cidrs.map((c) => c.raw),
    allowedPorts: [...policy.allowedPorts],
    privateDestinationsEnabled:
      policy.allowedInternalHosts.length > 0 &&
      policy.allowedPrivateIpv4Cidrs.length > 0,
    customCaConfigured: policy.caBundleConfigured,
    customCaCertificateCount: policy.caCertificateCount,
    customCaFingerprintSha256: policy.caBundleFingerprintSha256,
  };
}

/**
 * Builds the opt-in ScopedPrivateNetworkPolicy to pass explicitly into Stage 7C
 * `safeHttpRequest` ONLY for `approved_internal_https` Splunk ES destinations.
 */
export function buildSafeHttpPrivatePolicyForSplunkEsDestination(
  destinationScope: SplunkDestinationScope,
  policy: SplunkEsTrustedNetworkPolicy
): ScopedPrivateNetworkPolicy | undefined {
  if (destinationScope !== 'approved_internal_https') {
    return undefined;
  }
  if (
    policy.allowedInternalHosts.length === 0 ||
    policy.allowedPrivateIpv4Cidrs.length === 0
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INTERNAL_POLICY_NOT_CONFIGURED',
      403,
      'Approved internal Splunk ES destination policy is not configured on the server.'
    );
  }
  return {
    allowedInternalHosts: [...policy.allowedInternalHosts],
    allowedPrivateIpv4Cidrs: policy.allowedPrivateIpv4Cidrs.map((c) => c.raw),
    allowApprovedPrivateIpLiterals: false,
  };
}

/**
 * Strictly validates and canonicalizes a Splunk ES Management API base URL
 * against the server-managed Splunk ES network policy.
 *
 * Requirements enforced:
 * - HTTPS only (rejects http:// and non-HTTPS schemes)
 * - No control chars, whitespace, embedded credentials, query string, or fragments
 * - No raw IP literals (IPv4 or IPv6)
 * - No loopback, link-local, cloud metadata, or single-label hostnames
 * - Hostname must match server-approved ES allowlist (fail closed when empty)
 * - TCP port must be in server-approved `policy.allowedPorts` (defaults to 8089, 443)
 * - Base URL path must be empty or `/` (operation paths are validated separately)
 */
export function validateSplunkEsBaseEndpointUrl(
  rawUrl: unknown,
  policy: SplunkEsTrustedNetworkPolicy
): ValidatedSplunkEsEndpoint {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_ENDPOINT_REQUIRED',
      400,
      'A Splunk ES HTTPS management endpoint URL is required.'
    );
  }

  const trimmed = rawUrl.trim();
  if (trimmed.length > 512) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_ENDPOINT_INVALID',
      400,
      'Splunk ES endpoint URL exceeds maximum allowed length (512 characters).'
    );
  }

  if (/[\r\n\0\s]/.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_ENDPOINT_INVALID',
      400,
      'Splunk ES endpoint URL must not contain whitespace or control characters.'
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_ENDPOINT_INVALID',
      400,
      'Splunk ES endpoint URL is malformed.'
    );
  }

  if (parsed.protocol !== 'https:') {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_HTTPS_REQUIRED',
      400,
      'Splunk ES endpoints must use https:// with mandatory TLS verification.'
    );
  }

  if (parsed.username || parsed.password) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_EMBEDDED_CREDENTIALS_FORBIDDEN',
      400,
      'Embedded URL credentials are prohibited in Splunk ES endpoint URLs.'
    );
  }

  if (parsed.hash) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_FRAGMENT_FORBIDDEN',
      400,
      'URL fragments are prohibited in Splunk ES endpoint URLs.'
    );
  }

  if (parsed.search) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_QUERY_FORBIDDEN_IN_BASE_URL',
      400,
      'Base Splunk ES endpoint URLs must not contain query parameters.'
    );
  }

  const rawPath = parsed.pathname || '/';
  if (rawPath !== '/' && rawPath !== '') {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_BASE_PATH',
      400,
      'Base Splunk ES endpoint URL must not contain an embedded API path; configure origin only (e.g., https://es.example.com:8089).'
    );
  }

  const port = parsed.port ? Number(parsed.port) : 443;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_PORT',
      400,
      'Splunk ES endpoint URL specifies an invalid TCP port.'
    );
  }

  if (!policy.allowedPorts.includes(port)) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_PORT_NOT_APPROVED',
      403,
      `TCP port ${port} is not in the server-approved Splunk ES port policy.`
    );
  }

  const hostname = stripIpBracketsAndZone(parsed.hostname).replace(/\.+$/, '');
  if (!hostname) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_ENDPOINT_INVALID',
      400,
      'Splunk ES endpoint URL must specify a valid hostname.'
    );
  }

  if (net.isIP(hostname) !== 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_IP_LITERAL_FORBIDDEN',
      403,
      'Raw IP literal destinations are prohibited for Splunk ES endpoints; use an approved HTTPS hostname.'
    );
  }

  if (isUnconditionallyBlockedHost(hostname)) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_DESTINATION_REJECTED',
      403,
      'Splunk ES destination hostname is blocked by outbound network safety policy.'
    );
  }

  if (!hostname.includes('.')) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_DESTINATION_REJECTED',
      403,
      'Single-label internal hostnames are prohibited for Splunk ES destinations.'
    );
  }

  const matchesInternal =
    policy.allowedInternalHosts.length > 0 &&
    policy.allowedPrivateIpv4Cidrs.length > 0 &&
    matchesHostAllowlist(hostname, policy.allowedInternalHosts);

  const matchesPublic =
    !isInternalOnlyDnsSuffix(hostname) &&
    policy.allowedPublicHosts.length > 0 &&
    matchesHostAllowlist(hostname, policy.allowedPublicHosts);

  if (!matchesPublic && !matchesInternal) {
    if (
      policy.allowedPublicHosts.length === 0 &&
      policy.allowedInternalHosts.length === 0
    ) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_HOST_NOT_ALLOWLISTED',
        403,
        `Splunk ES connectivity is fail-closed because no approved ES hosts are configured (${SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR} or ${SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR}).`
      );
    }
    throw new SplunkIntegrationError(
      'SPLUNK_ES_HOST_NOT_ALLOWLISTED',
      403,
      `Splunk ES destination host "${hostname}" is not in the server-approved Splunk ES host allowlist.`
    );
  }

  const destinationScope: SplunkDestinationScope = matchesInternal
    ? 'approved_internal_https'
    : 'public_https';
  const deploymentTarget: SplunkEsDeploymentTarget =
    destinationScope === 'approved_internal_https'
      ? 'on_premises'
      : hostname.endsWith('.splunkcloud.com')
        ? 'splunk_cloud'
        : 'on_premises';

  const portSuffix = port === 443 ? '' : `:${port}`;
  const baseUrl = `https://${hostname}${portSuffix}`;

  return {
    baseUrl,
    hostname,
    port,
    destinationScope,
    deploymentTarget,
    destinationRef: baseUrl,
  };
}

export function classifySplunkEsDestination(
  rawUrl: unknown,
  policy: SplunkEsTrustedNetworkPolicy
): SplunkEsDestinationClassificationResult {
  try {
    const validated = validateSplunkEsBaseEndpointUrl(rawUrl, policy);
    return {
      classification: validated.destinationScope,
      validated,
      errorCode: null,
      errorMessage: null,
    };
  } catch (err) {
    if (err instanceof SplunkIntegrationError) {
      return {
        classification: 'rejected',
        validated: null,
        errorCode: err.code,
        errorMessage: err.message,
      };
    }
    return {
      classification: 'rejected',
      validated: null,
      errorCode: 'SPLUNK_ES_DESTINATION_REJECTED',
      errorMessage: 'Splunk ES destination was rejected by security policy.',
    };
  }
}

/**
 * Validates the Splunk ES base endpoint AND resolves all DNS A and AAAA records
 * through Stage 7C `resolveAndValidateTarget`, guaranteeing:
 * - Mixed permitted/prohibited DNS answers are rejected
 * - Private IPv6 ULA, loopback, link-local, metadata, and CGNAT records are rejected
 * - Private IPv4 RFC1918 answers are permitted ONLY for `approved_internal_https`
 *   destinations matching `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`
 * - Zero-TOCTOU DNS pinning for outbound requests
 */
export async function resolveAndValidateSplunkEsEndpoint(
  rawUrl: unknown,
  policy: SplunkEsTrustedNetworkPolicy,
  options: {
    readonly dnsResolver?: DnsResolverAdapter;
    readonly dnsTimeoutMs?: number;
  } = {}
): Promise<{
  readonly endpoint: ValidatedSplunkEsEndpoint;
  readonly resolution: ValidatedTargetResolution;
}> {
  const endpoint = validateSplunkEsBaseEndpointUrl(rawUrl, policy);
  const privateNetworkPolicy = buildSafeHttpPrivatePolicyForSplunkEsDestination(
    endpoint.destinationScope,
    policy
  );

  const resolution = await resolveAndValidateTarget(endpoint.baseUrl, {
    dnsResolver: options.dnsResolver,
    dnsTimeoutMs: options.dnsTimeoutMs,
    allowedDomains: [endpoint.hostname],
    privateNetworkPolicy,
    isRedirect: false,
  });

  return { endpoint, resolution };
}

/**
 * Validates and classifies a candidate Splunk ES REST API path against the strict
 * capability-based allowlist.
 *
 * Paths are NEVER allowed simply because they start with `/services/` or `/servicesNS/`.
 * Path traversal, encoded slashes/dots, double slashes, control characters, query strings,
 * and fragments embedded in paths are rejected fail-closed.
 */
export function validateSplunkEsApiPath(
  rawPath: unknown,
  options: {
    readonly expectedOperationId?: SplunkEsApiOperationId;
    readonly expectedCapability?: SplunkEsApiCapability;
    readonly method?: SafeHttpMethod;
  } = {}
): ValidatedSplunkEsApiPath {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_API_PATH_INVALID',
      400,
      'A Splunk ES REST API path is required.'
    );
  }

  const trimmed = rawPath.trim();
  if (trimmed.length > 256) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_API_PATH_INVALID',
      400,
      'Splunk ES REST API path exceeds maximum allowed length.'
    );
  }

  if (
    !trimmed.startsWith('/') ||
    /[\r\n\0\s?#\\]/.test(trimmed) ||
    trimmed.includes('..') ||
    trimmed.includes('//') ||
    /%2e|%2f|%5c|%00|%0a|%0d/i.test(trimmed)
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_API_PATH_REJECTED',
      403,
      'Splunk ES REST API path contains prohibited traversal, whitespace, query, fragment, or encoding sequences.'
    );
  }

  const normalizedPath =
    trimmed.length > 1 ? trimmed.replace(/\/+$/, '') : trimmed;

  // Reject reserved Splunk REST sub-endpoints that could collide with dynamic SID or resource segments
  const searchJobSegMatch =
    /^\/services(?:NS\/nobody\/SplunkEnterpriseSecuritySuite)?\/search\/jobs\/([^/]+)(?:\/|$)/.exec(
      normalizedPath
    );
  if (
    searchJobSegMatch &&
    RESERVED_SPLUNK_SEARCH_JOB_SUBPATHS.has(searchJobSegMatch[1].toLowerCase())
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_API_PATH_REJECTED',
      403,
      `Splunk ES REST path "${normalizedPath}" targets a reserved Splunk search sub-endpoint that is prohibited by policy.`
    );
  }

  const savedSearchSegMatch =
    /^\/servicesNS\/nobody\/SplunkEnterpriseSecuritySuite\/saved\/searches\/([^/]+)$/.exec(
      normalizedPath
    );
  if (
    savedSearchSegMatch &&
    RESERVED_SPLUNK_RESOURCE_SUBPATHS.has(savedSearchSegMatch[1].toLowerCase())
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_API_PATH_REJECTED',
      403,
      `Splunk ES REST path "${normalizedPath}" targets a reserved saved-search control endpoint that is prohibited by policy.`
    );
  }

  const mcResourceSegMatch =
    /^\/servicesNS\/nobody\/missioncontrol\/public\/v2\/(?:findings|investigations)\/([^/]+)(?:\/notes)?$/.exec(
      normalizedPath
    );
  if (
    mcResourceSegMatch &&
    RESERVED_SPLUNK_RESOURCE_SUBPATHS.has(mcResourceSegMatch[1].toLowerCase())
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_API_PATH_REJECTED',
      403,
      `Splunk ES REST path "${normalizedPath}" targets a reserved Mission Control control sub-path that is prohibited by policy.`
    );
  }

  if (options.expectedOperationId) {
    const policy = SPLUNK_ES_OPERATION_POLICIES[options.expectedOperationId];
    if (!policy) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_OPERATION_UNKNOWN',
        403,
        'Requested Splunk ES API operation is not recognized.'
      );
    }
    if (
      options.expectedCapability &&
      policy.capability !== options.expectedCapability
    ) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_CAPABILITY_MISMATCH',
        403,
        'Requested Splunk ES API operation does not belong to the authorized capability.'
      );
    }
    if (!policy.pathPattern.test(normalizedPath)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_API_PATH_REJECTED',
        403,
        `Splunk ES REST path "${normalizedPath}" is not permitted for operation "${policy.operationId}".`
      );
    }
    if (options.method && !policy.allowedMethods.includes(options.method)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_METHOD_NOT_PERMITTED',
        403,
        `HTTP method ${options.method} is not authorized for Splunk ES operation "${policy.operationId}".`
      );
    }
    return { normalizedPath, operation: policy };
  }

  // Find matching allowlisted operations (optionally narrowed by capability and method)
  const matches = ORDERED_OPERATION_POLICIES.filter((candidate) => {
    if (!candidate.pathPattern.test(normalizedPath)) return false;
    if (
      options.expectedCapability &&
      candidate.capability !== options.expectedCapability
    ) {
      return false;
    }
    if (options.method && !candidate.allowedMethods.includes(options.method)) {
      return false;
    }
    return true;
  });

  if (matches.length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_API_PATH_REJECTED',
      403,
      `Splunk ES REST path "${normalizedPath}" is not in the approved capability allowlist.`
    );
  }

  return { normalizedPath, operation: matches[0] };
}

/**
 * Classifies a Splunk ES REST path and HTTP method into its capability, operation,
 * and required RBAC permission without executing any network call.
 */
export function classifySplunkEsApiOperation(
  rawPath: unknown,
  method: SafeHttpMethod
): {
  readonly allowed: boolean;
  readonly operationId: SplunkEsApiOperationId | null;
  readonly capability: SplunkEsApiCapability | null;
  readonly requiredPermission: PermissionKey | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
} {
  try {
    const validated = validateSplunkEsApiPath(rawPath, { method });
    return {
      allowed: true,
      operationId: validated.operation.operationId,
      capability: validated.operation.capability,
      requiredPermission: validated.operation.requiredPermission,
      errorCode: null,
      errorMessage: null,
    };
  } catch (err) {
    if (err instanceof SplunkIntegrationError) {
      return {
        allowed: false,
        operationId: null,
        capability: null,
        requiredPermission: null,
        errorCode: err.code,
        errorMessage: err.message,
      };
    }
    return {
      allowed: false,
      operationId: null,
      capability: null,
      requiredPermission: null,
      errorCode: 'SPLUNK_ES_API_PATH_REJECTED',
      errorMessage: 'Splunk ES REST API operation was rejected by security policy.',
    };
  }
}

/**
 * Explicitly enforces HTTP method policy for a given Splunk ES operation.
 * Note: HTTP method eligibility NEVER replaces RBAC permission checks; the returned
 * `requiredPermission` must still be enforced server-side for the acting user.
 */
export function validateSplunkEsHttpMethod(
  rawMethod: unknown,
  operationId: SplunkEsApiOperationId
): {
  readonly method: SafeHttpMethod;
  readonly requiredPermission: PermissionKey;
  readonly methodAuthorization: SafeHttpMethodAuthorization;
} {
  const policy = SPLUNK_ES_OPERATION_POLICIES[operationId];
  if (!policy) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_OPERATION_UNKNOWN',
      403,
      'Requested Splunk ES API operation is not recognized.'
    );
  }
  const normalized = String(rawMethod ?? '').trim().toUpperCase() as SafeHttpMethod;
  if (!policy.allowedMethods.includes(normalized)) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_METHOD_NOT_PERMITTED',
      403,
      `HTTP method "${normalized || '(empty)'}" is not authorized for Splunk ES operation "${operationId}".`
    );
  }
  return {
    method: normalized,
    requiredPermission: policy.requiredPermission,
    methodAuthorization: {
      scope: 'splunk_es_rest',
      allowedMethods: [...policy.allowedMethods],
    },
  };
}

/**
 * Validates query parameters strictly against the per-operation allowlist.
 * Rejects unexpected keys, prototype-pollution keys, raw SPL parameters,
 * control characters, and values outside allowed schema constraints.
 */
export function validateSplunkEsQueryParams(
  operationId: SplunkEsApiOperationId,
  rawParams: Record<string, string | number | undefined> = {}
): Readonly<Record<string, string>> {
  const policy = SPLUNK_ES_OPERATION_POLICIES[operationId];
  if (!policy) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_OPERATION_UNKNOWN',
      403,
      'Requested Splunk ES API operation is not recognized.'
    );
  }

  if (
    rawParams === null ||
    typeof rawParams !== 'object' ||
    Array.isArray(rawParams)
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_QUERY_INVALID',
      400,
      'Splunk ES query parameters must be a plain key-value object.'
    );
  }

  const out: Record<string, string> = {};

  for (const key of Object.keys(rawParams)) {
    const lowerKey = key.toLowerCase();
    if (PROHIBITED_QUERY_PARAM_KEYS.has(lowerKey)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_QUERY_PARAM_PROHIBITED',
        403,
        `Query parameter "${key}" is prohibited by Splunk ES security policy (raw SPL and unsafe keys are forbidden).`
      );
    }

    const rawVal = rawParams[key];
    if (rawVal === undefined) continue;

    const rule = policy.allowedQueryParams[key];
    if (!rule) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_QUERY_PARAM_NOT_ALLOWED',
        403,
        `Query parameter "${key}" is not allowed for Splunk ES operation "${operationId}".`
      );
    }

    const strVal = String(rawVal).trim();
    if (!strVal || /[\r\n\0]/.test(strVal)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_QUERY_PARAM_INVALID',
        400,
        `Query parameter "${key}" contains empty or prohibited control characters.`
      );
    }

    if (rule.maxLength && strVal.length > rule.maxLength) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_QUERY_PARAM_INVALID',
        400,
        `Query parameter "${key}" exceeds maximum allowed length.`
      );
    }

    if (rule.kind === 'literal') {
      if (strVal !== rule.literalValue) {
        throw new SplunkIntegrationError(
          'SPLUNK_ES_QUERY_PARAM_INVALID',
          400,
          `Query parameter "${key}" must strictly equal "${rule.literalValue}".`
        );
      }
      out[key] = strVal;
      continue;
    }

    if (rule.kind === 'integer') {
      if (!/^\d{1,7}$/.test(strVal)) {
        throw new SplunkIntegrationError(
          'SPLUNK_ES_QUERY_PARAM_INVALID',
          400,
          `Query parameter "${key}" must be a non-negative integer.`
        );
      }
      const num = Number(strVal);
      if (
        !Number.isInteger(num) ||
        (rule.min !== undefined && num < rule.min) ||
        (rule.max !== undefined && num > rule.max)
      ) {
        throw new SplunkIntegrationError(
          'SPLUNK_ES_QUERY_PARAM_INVALID',
          400,
          `Query parameter "${key}" is outside permitted bounds.`
        );
      }
      out[key] = String(num);
      continue;
    }

    if (rule.kind === 'enum') {
      if (!rule.enumValues || !rule.enumValues.includes(strVal)) {
        throw new SplunkIntegrationError(
          'SPLUNK_ES_QUERY_PARAM_INVALID',
          400,
          `Query parameter "${key}" has an unapproved value.`
        );
      }
      out[key] = strVal;
      continue;
    }

    if (rule.kind === 'safe_token') {
      if (!SAFE_TOKEN_VALUE_PATTERN.test(strVal)) {
        throw new SplunkIntegrationError(
          'SPLUNK_ES_QUERY_PARAM_INVALID',
          400,
          `Query parameter "${key}" contains unsupported characters.`
        );
      }
      out[key] = strVal;
      continue;
    }

    if (rule.kind === 'time_spec') {
      if (!SAFE_TIME_SPEC_PATTERN.test(strVal)) {
        throw new SplunkIntegrationError(
          'SPLUNK_ES_QUERY_PARAM_INVALID',
          400,
          `Query parameter "${key}" must be a valid bounded relative or ISO-8601 UTC timestamp.`
        );
      }
      out[key] = strVal;
      continue;
    }

    if (rule.kind === 'id_list') {
      if (!SAFE_ID_LIST_PATTERN.test(strVal)) {
        throw new SplunkIntegrationError(
          'SPLUNK_ES_QUERY_PARAM_INVALID',
          400,
          `Query parameter "${key}" must be a comma-separated list of valid identifiers.`
        );
      }
      out[key] = strVal;
      continue;
    }
  }

  if (policy.requiresJsonOutputMode) {
    if (out.output_mode && out.output_mode !== 'json') {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_QUERY_PARAM_INVALID',
        400,
        'Splunk ES REST operations requiring output_mode must specify output_mode=json.'
      );
    }
    out.output_mode = 'json';
  }

  return Object.freeze(out);
}

/**
 * End-to-end Splunk ES request policy validator combining:
 * 1. Base endpoint validation against server-managed ES host/port/CIDR allowlist.
 * 2. Capability-based API path allowlisting.
 * 3. Operation-specific HTTP method authorization.
 * 4. Strict query-parameter allowlist validation and canonical URL construction.
 */
export function validateSplunkEsRequestPolicy(params: {
  readonly baseUrl: unknown;
  readonly apiPath: unknown;
  readonly method: SafeHttpMethod;
  readonly operationId: SplunkEsApiOperationId;
  readonly queryParams?: Record<string, string | number | undefined>;
  readonly policy: SplunkEsTrustedNetworkPolicy;
}): ValidatedSplunkEsRequestPolicy {
  const endpoint = validateSplunkEsBaseEndpointUrl(params.baseUrl, params.policy);
  const { method, requiredPermission, methodAuthorization } =
    validateSplunkEsHttpMethod(params.method, params.operationId);
  const { normalizedPath, operation } = validateSplunkEsApiPath(params.apiPath, {
    expectedOperationId: params.operationId,
    method,
  });
  const validatedQueryParams = validateSplunkEsQueryParams(
    params.operationId,
    params.queryParams ?? {}
  );

  const searchParams = new URLSearchParams();
  for (const [k, v] of Object.entries(validatedQueryParams)) {
    searchParams.set(k, v);
  }
  const queryString = searchParams.toString();
  const fullCanonicalUrl = queryString
    ? `${endpoint.baseUrl}${normalizedPath}?${queryString}`
    : `${endpoint.baseUrl}${normalizedPath}`;

  return {
    endpoint,
    operation,
    method,
    normalizedPath,
    validatedQueryParams,
    fullCanonicalUrl,
    requiredPermission,
    methodAuthorization,
  };
}

/**
 * Builds strict Stage 7C `SafeHttpRequestOptions` for a validated Splunk ES operation.
 * Always enforces:
 * - `followRedirects: false`, `maxRedirects: 0`, `allowProtocolDowngrade: false`
 * - Operation-scoped `methodAuthorization`
 * - Host-pinned `allowedDomains: [validated.endpoint.hostname]`
 * - Scoped `privateNetworkPolicy` ONLY when `destinationScope === 'approved_internal_https'`
 * - Server-managed `tlsCaTrust` handle ONLY when verified and configured
 */
export function buildSafeHttpOptionsForSplunkEsRequest(
  validated: ValidatedSplunkEsRequestPolicy,
  policy: SplunkEsTrustedNetworkPolicy,
  extras: {
    readonly headers?: Record<string, string>;
    readonly body?: string;
    readonly timeoutMs?: number;
    readonly maxResponseBytes?: number;
    readonly signal?: AbortSignal;
    readonly dnsResolver?: DnsResolverAdapter;
  } = {}
): SafeHttpRequestOptions {
  if (policy.tlsCaTrust !== null && !isVerifiedTlsCaTrustHandle(policy.tlsCaTrust)) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_CA_CONFIG',
      403,
      'Splunk ES TLS CA trust handle failed server-managed verification.'
    );
  }

  const privateNetworkPolicy = buildSafeHttpPrivatePolicyForSplunkEsDestination(
    validated.endpoint.destinationScope,
    policy
  );

  return {
    method: validated.method,
    methodAuthorization: validated.methodAuthorization,
    headers: extras.headers,
    body: extras.body,
    timeoutMs: extras.timeoutMs ?? 10_000,
    maxResponseBytes: extras.maxResponseBytes ?? 200_000,
    truncateOnLimit: false,
    followRedirects: false,
    maxRedirects: 0,
    allowProtocolDowngrade: false,
    allowedDomains: [validated.endpoint.hostname],
    ...(privateNetworkPolicy ? { privateNetworkPolicy } : {}),
    ...(policy.tlsCaTrust ? { tlsCaTrust: policy.tlsCaTrust } : {}),
    signal: extras.signal,
    dnsResolver: extras.dnsResolver,
  };
}

/**
 * Strictly validates a Splunk search job SID returned by Splunk before using it
 * in subsequent `/search/jobs/{sid}` status, results, or cleanup paths.
 */
export function validateSplunkEsSearchSid(rawSid: unknown): string {
  if (typeof rawSid !== 'string') {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_SEARCH_SID',
      502,
      'Splunk ES returned an invalid or missing search job SID.'
    );
  }
  const trimmed = rawSid.trim();
  if (
    !trimmed ||
    trimmed.length > 128 ||
    trimmed.includes('..') ||
    !SAFE_SPLUNK_SID_REGEX.test(trimmed) ||
    RESERVED_SPLUNK_SEARCH_JOB_SUBPATHS.has(trimmed.toLowerCase())
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_SEARCH_SID',
      502,
      'Splunk ES returned a malformed or prohibited search job SID.'
    );
  }
  return trimmed;
}

/**
 * Strictly validates a Splunk ES composite notable ID or Mission Control finding ID
 * (e.g., `<rule_id>@@notable@@<guid>` or safe UUID/alphanumeric identifier).
 * Rejects quotes, pipes, backticks, backslashes, traversal sequences, whitespace,
 * percent-encoding, reserved subpaths, and control characters.
 */
export function validateSplunkEsNotableId(
  rawId: unknown,
  label = 'notableId'
): string {
  if (typeof rawId !== 'string' || rawId.trim().length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_IDENTIFIER',
      400,
      `A valid ${label} identifier is required.`
    );
  }
  const trimmed = rawId.trim();
  if (
    trimmed.length > 160 ||
    trimmed.includes('..') ||
    /[\r\n\0\s'"`|\\/?#%[\]();&<>]/.test(trimmed) ||
    !SAFE_SPLUNK_NOTABLE_ID_REGEX.test(trimmed) ||
    RESERVED_SPLUNK_RESOURCE_SUBPATHS.has(trimmed.toLowerCase())
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_IDENTIFIER',
      400,
      `Identifier "${label}" contains invalid or prohibited characters.`
    );
  }
  return trimmed;
}

/**
 * Strictly validates a Splunk ES Mission Control investigation ID (single safe resource segment).
 */
export function validateSplunkEsInvestigationId(rawId: unknown): string {
  if (typeof rawId !== 'string' || rawId.trim().length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_IDENTIFIER',
      400,
      'A valid investigationId identifier is required.'
    );
  }
  const trimmed = rawId.trim();
  if (
    trimmed.length > 128 ||
    trimmed.includes('..') ||
    /[\r\n\0\s'"`|\\/?#%[\]();&<>@]/.test(trimmed) ||
    !SAFE_SPLUNK_RESOURCE_ID_REGEX.test(trimmed) ||
    RESERVED_SPLUNK_RESOURCE_SUBPATHS.has(trimmed.toLowerCase())
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_INVALID_IDENTIFIER',
      400,
      'Identifier "investigationId" contains invalid or prohibited characters.'
    );
  }
  return trimmed;
}

const ALLOWED_READONLY_SEARCH_FORM_KEYS = new Set([
  'search',
  'earliest_time',
  'latest_time',
  'max_time',
  'auto_cancel',
  'max_count',
  'status_buckets',
  'adhoc_search_level',
  'output_mode',
  'exec_mode',
]);

/**
 * High-risk SPL commands that must NEVER appear inside SoVaEye's bounded read-only
 * notable retrieval search payload.
 */
const PROHIBITED_SPL_COMMAND_PATTERN =
  /(?:^|\|)\s*(?:outputlookup|outputcsv|collect|mcollect|meventcollect|sendalert|sendemail|delete|script|run|rest|map|multisearch|append|appendcols|appendpipe|join|dbxquery|dbxoutput|savedsearch|loadjob|makeresults|gentimes|eval|where)\b/i;

/**
 * Defense-in-depth transport validator for Stage E3-D2 `es_search_job_create_readonly`
 * form bodies. Ensures ONLY server-authored, bounded, strictly read-only notable
 * search templates can ever be transmitted via POST to `/search/jobs`.
 */
export function validateSplunkEsReadOnlySearchFormBody(rawBody: string): void {
  const byteLen = Buffer.byteLength(rawBody, 'utf8');
  if (byteLen === 0 || byteLen > 4_096) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_SEARCH_BODY_INVALID',
      400,
      'Read-only search job request body must be non-empty and <= 4096 bytes.'
    );
  }

  const params = new URLSearchParams(rawBody);
  const seenKeys = new Set<string>();
  for (const key of params.keys()) {
    if (!ALLOWED_READONLY_SEARCH_FORM_KEYS.has(key)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_SEARCH_PARAM_PROHIBITED',
        403,
        `Search job parameter "${key}" is not allowed in read-only notable retrieval.`
      );
    }
    if (seenKeys.has(key)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_SEARCH_BODY_INVALID',
        400,
        `Duplicate search job parameter "${key}" is prohibited.`
      );
    }
    seenKeys.add(key);
  }

  const search = (params.get('search') ?? '').trim();
  if (!search || search.length > 1_500 || /[\r\n\0]/.test(search)) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_SEARCH_SPL_REJECTED',
      403,
      'Search job payload must contain a bounded single-line server-authored search template.'
    );
  }

  // Must start strictly with the server-authored `notable` macro template
  if (!search.startsWith('search `notable`')) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_SEARCH_SPL_REJECTED',
      403,
      'Only server-authored read-only notable templates are permitted for search job creation.'
    );
  }

  // Reject any additional backticks beyond the single leading `notable` macro
  const remainderAfterMacro = search.slice('search `notable`'.length);
  if (
    remainderAfterMacro.includes('`') ||
    remainderAfterMacro.includes('[') ||
    remainderAfterMacro.includes(']') ||
    remainderAfterMacro.includes(';') ||
    PROHIBITED_SPL_COMMAND_PATTERN.test(remainderAfterMacro)
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_SEARCH_SPL_REJECTED',
      403,
      'Search job template contains prohibited SPL commands, macros, or subsearch syntax.'
    );
  }

  const execMode = params.get('exec_mode');
  if (execMode !== null && execMode !== 'normal') {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_SEARCH_PARAM_PROHIBITED',
      403,
      'Read-only notable retrieval must use asynchronous normal exec_mode.'
    );
  }

  const outputMode = params.get('output_mode');
  if (outputMode !== 'json') {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_SEARCH_BODY_INVALID',
      400,
      'Read-only search job payload must specify output_mode=json.'
    );
  }

  const maxTime = Number(params.get('max_time'));
  if (!Number.isInteger(maxTime) || maxTime < 1 || maxTime > 60) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_SEARCH_BODY_INVALID',
      400,
      'Read-only search job must specify bounded max_time between 1 and 60 seconds.'
    );
  }

  const autoCancel = Number(params.get('auto_cancel'));
  if (!Number.isInteger(autoCancel) || autoCancel < 5 || autoCancel > 120) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_SEARCH_BODY_INVALID',
      400,
      'Read-only search job must specify bounded auto_cancel between 5 and 120 seconds.'
    );
  }

  const maxCount = Number(params.get('max_count'));
  if (!Number.isInteger(maxCount) || maxCount < 1 || maxCount > 500) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_SEARCH_BODY_INVALID',
      400,
      'Read-only search job must specify bounded max_count between 1 and 500.'
    );
  }
}

const HARD_MAX_MUTATION_PAYLOAD_BYTES = 8_192;

const ALLOWED_ES7_NOTABLE_UPDATE_FORM_KEYS = new Set([
  'ruleUIDs',
  'status',
  'urgency',
  'newOwner',
  'comment',
  'disposition',
  'output_mode',
]);

const PROHIBITED_MUTATION_KEYS = new Set([
  'searchid',
  'search_id',
  'search',
  'spl',
  'q',
  'query',
  'eval',
  'command',
  'cmd',
  'exec',
  'script',
  'dispatch',
  'apipath',
  'api_path',
  'endpointurl',
  'endpoint_url',
  '__proto__',
  'constructor',
  'prototype',
]);

const ALLOWED_MUTATION_URGENCY_VALUES = new Set([
  'informational',
  'low',
  'medium',
  'high',
  'critical',
]);

const SAFE_MUTATION_STATUS_PATTERN = /^[A-Za-z0-9._: -]{1,64}$/;
const SAFE_MUTATION_OWNER_PATTERN = /^[A-Za-z0-9._@-]{1,64}$/;
const SAFE_MUTATION_DISPOSITION_PATTERN = /^[A-Za-z0-9._:@ -]{1,64}$/;

/**
 * Defense-in-depth transport validator for Stage E3-D3 ES 7.x `POST /services/notable_update`.
 *
 * Security invariants:
 * - Strictly requires a single validated `ruleUIDs` matching `validateSplunkEsNotableId()`.
 * - Strictly prohibits `searchID` (blocks mass/search-based bulk updates) and duplicate `ruleUIDs`.
 * - Enforces `output_mode=json` and at least one allowlisted triage field.
 * - Caps total payload size to 8 KB and comments to 2000 characters without control chars.
 */
export function validateSplunkEs7NotableUpdateFormBody(rawBody: string): void {
  const byteLen = Buffer.byteLength(rawBody, 'utf8');
  if (byteLen === 0 || byteLen > HARD_MAX_MUTATION_PAYLOAD_BYTES) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_BODY_INVALID',
      400,
      `ES 7.x notable update payload must be non-empty and <= ${HARD_MAX_MUTATION_PAYLOAD_BYTES} bytes.`
    );
  }

  const params = new URLSearchParams(rawBody);
  const seenKeys = new Set<string>();

  for (const key of params.keys()) {
    if (PROHIBITED_MUTATION_KEYS.has(key.toLowerCase())) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_PARAM_PROHIBITED',
        403,
        `Mutation parameter "${key}" is strictly prohibited by Stage E3-D3 safety policy (mass/search-based updates are forbidden).`
      );
    }
    if (!ALLOWED_ES7_NOTABLE_UPDATE_FORM_KEYS.has(key)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_PARAM_NOT_ALLOWED',
        400,
        `Mutation parameter "${key}" is not allowed for ES 7.x notable updates.`
      );
    }
    if (seenKeys.has(key)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_DUPLICATE_PARAM',
        400,
        `Duplicate mutation parameter "${key}" is prohibited (only a single explicitly identified notable may be updated).`
      );
    }
    seenKeys.add(key);
  }

  const ruleUid = params.get('ruleUIDs');
  if (!ruleUid || ruleUid.includes(',') || /\s/.test(ruleUid)) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_SINGLE_TARGET_REQUIRED',
      400,
      'ES 7.x notable update requires exactly one validated notable identifier in ruleUIDs.'
    );
  }
  validateSplunkEsNotableId(ruleUid, 'ruleUIDs');

  if (params.get('output_mode') !== 'json') {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_BODY_INVALID',
      400,
      'ES 7.x notable update payload must specify output_mode=json.'
    );
  }

  let mutationFieldCount = 0;

  const status = params.get('status');
  if (status !== null) {
    if (!SAFE_MUTATION_STATUS_PATTERN.test(status) || /[\r\n\0]/.test(status)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 7.x notable status contains invalid characters.'
      );
    }
    mutationFieldCount += 1;
  }

  const urgency = params.get('urgency');
  if (urgency !== null) {
    if (!ALLOWED_MUTATION_URGENCY_VALUES.has(urgency.toLowerCase())) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 7.x notable urgency must be one of: informational, low, medium, high, critical.'
      );
    }
    mutationFieldCount += 1;
  }

  const newOwner = params.get('newOwner');
  if (newOwner !== null) {
    if (!SAFE_MUTATION_OWNER_PATTERN.test(newOwner)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 7.x notable newOwner contains unsupported characters.'
      );
    }
    mutationFieldCount += 1;
  }

  const disposition = params.get('disposition');
  if (disposition !== null) {
    if (!SAFE_MUTATION_DISPOSITION_PATTERN.test(disposition) || /[\r\n\0]/.test(disposition)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 7.x notable disposition contains unsupported characters.'
      );
    }
    mutationFieldCount += 1;
  }

  const comment = params.get('comment');
  if (comment !== null) {
    if (comment.trim().length === 0 || comment.length > 2_000 || /\0/.test(comment)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 7.x notable comment must be non-empty, <= 2000 characters, and free of NUL bytes.'
      );
    }
    mutationFieldCount += 1;
  }

  if (mutationFieldCount === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_EMPTY_CHANGES',
      400,
      'ES 7.x notable update must include at least one allowlisted triage field.'
    );
  }
}

const ALLOWED_ES8_FINDING_UPDATE_JSON_KEYS = new Set([
  'status',
  'urgency',
  'owner',
  'disposition',
]);

/**
 * Defense-in-depth transport validator for Stage E3-D3 ES 8.x Mission Control Finding updates
 * (`POST /servicesNS/nobody/missioncontrol/public/v2/findings/{id}`).
 *
 * Security invariants:
 * - Strictly flat JSON object <= 8 KB with allowlisted fields (`status`, `urgency`, `owner`, `disposition`) ONLY.
 * - Rejects unknown keys, nested objects/arrays, client paths, investigation/note fields, and arbitrary expressions.
 */
export function validateSplunkEs8FindingUpdateJsonBody(rawBody: string): void {
  const byteLen = Buffer.byteLength(rawBody, 'utf8');
  if (byteLen === 0 || byteLen > HARD_MAX_MUTATION_PAYLOAD_BYTES) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_BODY_INVALID',
      400,
      `ES 8.x finding update payload must be non-empty and <= ${HARD_MAX_MUTATION_PAYLOAD_BYTES} bytes.`
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_BODY_INVALID',
      400,
      'ES 8.x finding update payload must be valid JSON.'
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_BODY_INVALID',
      400,
      'ES 8.x finding update payload must be a flat JSON object.'
    );
  }

  const obj = parsed as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_EMPTY_CHANGES',
      400,
      'ES 8.x finding update payload must specify at least one allowlisted triage field.'
    );
  }

  for (const key of keys) {
    if (PROHIBITED_MUTATION_KEYS.has(key.toLowerCase())) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_PARAM_PROHIBITED',
        403,
        `Field "${key}" is prohibited in ES 8.x Mission Control finding updates.`
      );
    }
    if (!ALLOWED_ES8_FINDING_UPDATE_JSON_KEYS.has(key)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_PARAM_NOT_ALLOWED',
        400,
        `Field "${key}" is not in the Stage E3-D3 ES 8.x finding writable field allowlist.`
      );
    }
    const val = obj[key];
    if (typeof val !== 'string' || val.trim().length === 0 || /[\r\n\0]/.test(val)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        `Field "${key}" must be a non-empty single-line string value (nested objects/arrays are rejected).`
      );
    }
    const trimmed = val.trim();
    if (key === 'urgency' && !ALLOWED_MUTATION_URGENCY_VALUES.has(trimmed.toLowerCase())) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 8.x finding urgency must be one of: informational, low, medium, high, critical.'
      );
    }
    if (key === 'status' && !SAFE_MUTATION_STATUS_PATTERN.test(trimmed)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 8.x finding status contains unsupported characters.'
      );
    }
    if (key === 'owner' && !SAFE_MUTATION_OWNER_PATTERN.test(trimmed)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 8.x finding owner contains unsupported characters.'
      );
    }
    if (key === 'disposition' && !SAFE_MUTATION_DISPOSITION_PATTERN.test(trimmed)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 8.x finding disposition contains unsupported characters.'
      );
    }
  }
}

const ALLOWED_ES8_INVESTIGATION_UPDATE_JSON_KEYS = new Set([
  'status',
  'owner',
  'urgency',
  'disposition',
  'sensitivity',
]);

const SAFE_MUTATION_SENSITIVITY_PATTERN = /^[A-Za-z0-9._: -]{1,64}$/;

const PROHIBITED_INVESTIGATION_MUTATION_KEYS = new Set([
  ...PROHIBITED_MUTATION_KEYS,
  'comment',
  'comments',
  'note',
  'notes',
  'title',
  'content',
  'name',
  'description',
  'files',
  'attachments',
  'finding_ids',
  'findingids',
  'findings',
  'ids',
  'bulk',
  'batch',
  'delete',
  'archive',
  'unarchive',
]);

/**
 * Defense-in-depth transport validator for Stage E3-D5C ES 8.x Mission Control Investigation
 * triage updates (`POST /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}`).
 *
 * Security invariants:
 * - Strictly flat JSON object <= 8 KB with allowlisted fields (`status`, `owner`, `urgency`,
 *   `disposition`, `sensitivity`) ONLY.
 * - Rejects unknown keys, nested objects/arrays, free-text fields (`name`, `description`),
 *   notes/comments/attachments, finding association lists, bulk keys, delete/archive keys,
 *   and control characters.
 */
export function validateSplunkEs8InvestigationUpdateJsonBody(rawBody: string): void {
  const byteLen = Buffer.byteLength(rawBody, 'utf8');
  if (byteLen === 0 || byteLen > HARD_MAX_MUTATION_PAYLOAD_BYTES) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_BODY_INVALID',
      400,
      `ES 8.x investigation update payload must be non-empty and <= ${HARD_MAX_MUTATION_PAYLOAD_BYTES} bytes.`
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_BODY_INVALID',
      400,
      'ES 8.x investigation update payload must be valid JSON.'
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_BODY_INVALID',
      400,
      'ES 8.x investigation update payload must be a flat JSON object.'
    );
  }

  const obj = parsed as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ES_MUTATION_EMPTY_CHANGES',
      400,
      'ES 8.x investigation update payload must specify at least one allowlisted triage field.'
    );
  }

  for (const key of keys) {
    if (PROHIBITED_INVESTIGATION_MUTATION_KEYS.has(key.toLowerCase())) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_PARAM_PROHIBITED',
        403,
        `Field "${key}" is prohibited in ES 8.x Mission Control investigation triage updates.`
      );
    }
    if (!ALLOWED_ES8_INVESTIGATION_UPDATE_JSON_KEYS.has(key)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_PARAM_NOT_ALLOWED',
        400,
        `Field "${key}" is not in the Stage E3-D5C ES 8.x investigation writable field allowlist.`
      );
    }
    const val = obj[key];
    if (typeof val !== 'string' || val.trim().length === 0 || /[\r\n\0]/.test(val)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        `Field "${key}" must be a non-empty single-line string value (nested objects/arrays are rejected).`
      );
    }
    const trimmed = val.trim();
    if (key === 'urgency' && !ALLOWED_MUTATION_URGENCY_VALUES.has(trimmed.toLowerCase())) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 8.x investigation urgency must be one of: informational, low, medium, high, critical.'
      );
    }
    if (key === 'status' && !SAFE_MUTATION_STATUS_PATTERN.test(trimmed)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 8.x investigation status contains unsupported characters.'
      );
    }
    if (key === 'owner' && !SAFE_MUTATION_OWNER_PATTERN.test(trimmed)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 8.x investigation owner contains unsupported characters.'
      );
    }
    if (key === 'disposition' && !SAFE_MUTATION_DISPOSITION_PATTERN.test(trimmed)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 8.x investigation disposition contains unsupported characters.'
      );
    }
    if (key === 'sensitivity' && !SAFE_MUTATION_SENSITIVITY_PATTERN.test(trimmed)) {
      throw new SplunkIntegrationError(
        'SPLUNK_ES_MUTATION_FIELD_INVALID',
        400,
        'ES 8.x investigation sensitivity contains unsupported characters.'
      );
    }
  }
}
