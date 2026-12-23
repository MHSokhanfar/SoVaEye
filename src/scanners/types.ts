import type { ValidatedTargetResolution } from '../network/safeHttpClient.ts';
import type {
  AssessmentProfile,
  ConfidenceLevel,
  Finding,
  FindingResultStatus,
  PluginDescriptor,
  ScannerAuditClassification,
  ScannerCompleteness,
  ScannerConfigurationSchema,
  ScannerExecutionMode,
  ScannerExecutionOutcome,
  ScannerImplementationStatus,
  ScannerRiskLevel,
  Severity,
  VerificationStatus,
} from '../types/sovaeye.ts';

export type {
  AssessmentProfile,
  FindingResultStatus,
  ScannerAuditClassification,
  ScannerCompleteness,
  ScannerConfigurationSchema,
  ScannerExecutionMode,
  ScannerExecutionOutcome,
  ScannerImplementationStatus,
  ScannerRiskLevel,
};

export interface AuthorizedTargetContext {
  readonly url: string;
  readonly parsedUrl: URL;
  readonly hostname: string;
  readonly protocol: 'http:' | 'https:';
  readonly allowedDomains: readonly string[];
  readonly authorizationConfirmed: true;
  readonly isSandbox: boolean;
  readonly pinnedResolution?: ValidatedTargetResolution;
}

export interface ValidatedRedirectHop {
  readonly url: string;
  readonly statusCode: number;
  readonly location: string | null;
  readonly headers: Readonly<Record<string, string>>;
  readonly headerValues?: Readonly<Record<string, readonly string[]>>;
}

export interface ValidatedHttpResponse {
  readonly url: string;
  readonly statusCode: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly headerValues?: Readonly<Record<string, readonly string[]>>;
  readonly setCookieHeaders?: readonly string[];
  readonly body: string;
  readonly contentType: string;
  readonly fetchedAt: string;
  readonly redirectResponses?: readonly ValidatedRedirectHop[];
}

export interface SecurityTxtSnapshot {
  readonly checkedUrls: readonly string[];
  readonly present: boolean;
  readonly url: string | null;
  readonly statusCode: number | null;
  readonly contentType?: string;
  readonly body: string;
  readonly fetchedAt: string;
}

export interface HttpMethodsSnapshot {
  readonly url: string;
  readonly optionsStatusCode: number | null;
  readonly allowHeader: string | null;
  readonly accessControlAllowMethods: string | null;
  readonly publicHeader?: string | null;
  readonly observedHeaders?: Readonly<Record<string, string>>;
  readonly fetchedAt: string;
}

export interface TlsCertificateSnapshot {
  readonly available: boolean;
  readonly unavailableReason?: string;
  readonly hostname: string;
  readonly protocol: string | null;
  readonly cipherName?: string | null;
  readonly authorized: boolean;
  readonly authorizationError?: string | null;
  readonly subject?: Readonly<Record<string, string>>;
  readonly issuer?: Readonly<Record<string, string>>;
  readonly subjectAltName?: string | null;
  readonly validFrom?: string | null;
  readonly validTo?: string | null;
  readonly signatureAlgorithm?: string | null;
  readonly serialNumber?: string | null;
  readonly fingerprint256?: string | null;
  readonly selfSigned?: boolean;
  readonly chainLength?: number;
  readonly inspectedAt: string;
}

export interface DnsSecuritySnapshot {
  readonly available: boolean;
  readonly unavailableReason?: string;
  readonly domain: string;
  readonly txtRecords: readonly string[];
  readonly dmarcRecords: readonly string[];
  readonly dkimRecords: Readonly<Record<string, readonly string[]>>;
  readonly caaRecords?: readonly string[];
  readonly caaStatus?: 'ok' | 'empty' | 'error' | 'timeout' | 'not_checked';
  readonly caaError?: string | null;
  readonly parentDomain?: string | null;
  readonly parentCaaRecords?: readonly string[];
  readonly parentCaaStatus?: 'ok' | 'empty' | 'error' | 'timeout' | 'not_checked';
  readonly mxRecords?: readonly string[];
  readonly inspectedAt: string;
}

export interface DiscoveredEndpoint {
  readonly url: string;
  readonly method?: string;
  readonly source: 'target' | 'html' | 'script' | 'crawl';
}

export interface CrawlFormSnapshot {
  readonly pageUrl: string;
  readonly action: string;
  readonly method: string;
  readonly hasFileUpload: boolean;
  readonly hasCsrfIndicator: boolean;
}

export interface CrawlCookieSnapshot {
  readonly name: string;
  readonly httpOnly: boolean;
  readonly secure: boolean;
  readonly sameSite: string | null;
  readonly sourceUrl: string;
}

export interface CrawlResultSnapshot {
  readonly pages: readonly ValidatedHttpResponse[];
  readonly endpoints: readonly string[];
  readonly forms: readonly CrawlFormSnapshot[];
  readonly cookies: readonly CrawlCookieSnapshot[];
  readonly websocketEndpoints: readonly string[];
}

export interface ScannerAssessmentConfig {
  readonly profile: AssessmentProfile;
  readonly passiveMode: boolean;
  readonly readOnly: boolean;
  readonly safeTestMode: boolean;
  readonly maxDepth: number;
  readonly maxRequests: number;
  readonly requestTimeoutMs: number;
  readonly moduleSettings: Readonly<Record<string, unknown>>;
}

export type ScannerLogLevel = 'info' | 'success' | 'warn' | 'error';

export type ScannerLogger = (
  level: ScannerLogLevel,
  stage: string,
  message: string,
  details?: Record<string, unknown>
) => void;

export interface ApiSpecEvidenceInput {
  readonly source: 'uploaded' | 'discovered' | 'inline';
  readonly url?: string;
  readonly format?: 'json' | 'yaml' | 'object';
  readonly rawContent?: string;
  readonly parsedDocument?: Record<string, unknown>;
}

export interface ApiDiscoverySnapshot {
  readonly checkedUrls: readonly string[];
  readonly discoveredSpecs: readonly {
    readonly url: string;
    readonly statusCode: number;
    readonly contentType: string;
    readonly body: string;
    readonly headers: Readonly<Record<string, string>>;
  }[];
  readonly discoveredDocsUrls: readonly string[];
  readonly observedApiResponses?: readonly ValidatedHttpResponse[];
  readonly fetchedAt: string;
}

export interface GraphqlGatewayConfigEvidence {
  readonly maxDepth?: number | null;
  readonly maxComplexity?: number | null;
  readonly introspectionEnabled?: boolean | null;
  readonly batchingEnabled?: boolean | null;
  readonly rateLimitConfigured?: boolean | null;
  readonly persistedQueriesOnly?: boolean | null;
}

export interface GraphqlEvidenceInput {
  readonly endpointUrl?: string;
  readonly source: 'uploaded' | 'discovered' | 'inline';
  readonly schemaSdl?: string;
  readonly introspectionJson?: string | Record<string, unknown>;
  readonly sampleQueries?: readonly string[];
  readonly observedResponses?: readonly ValidatedHttpResponse[];
  readonly gatewayConfig?: GraphqlGatewayConfigEvidence;
}

export interface GraphqlDiscoverySnapshot {
  readonly checkedUrls: readonly string[];
  readonly detectedEndpoints: readonly string[];
  readonly observedResponses: readonly ValidatedHttpResponse[];
  readonly introspectionProbeAttempted: boolean;
  readonly introspectionEnabled: boolean | null;
  readonly introspectionData?: Record<string, unknown> | null;
  readonly fetchedAt: string;
}

export interface ClientSourceEvidenceInput {
  readonly source: 'uploaded' | 'inline' | 'observed';
  readonly filename?: string;
  readonly content: string;
  readonly storedContentSamples?: readonly string[];
}

export interface XssCanaryProbeResult {
  readonly url: string;
  readonly parameterName: string;
  readonly marker: string;
  readonly statusCode: number;
  readonly contentType: string;
  readonly reflected: boolean;
  readonly responseBody?: string;
  readonly headers?: Readonly<Record<string, string>>;
}

export interface XssCanarySnapshot {
  readonly probed: boolean;
  readonly probes: readonly XssCanaryProbeResult[];
  readonly skippedReason?: string;
  readonly fetchedAt: string;
}

export interface ScannerExecutionContext {
  readonly target: AuthorizedTargetContext;
  readonly primaryResponse: ValidatedHttpResponse;
  readonly responses: readonly ValidatedHttpResponse[];
  readonly redirectResponses?: readonly ValidatedRedirectHop[];
  readonly discoveredEndpoints: readonly DiscoveredEndpoint[];
  readonly crawl: CrawlResultSnapshot | null;
  readonly securityTxt?: SecurityTxtSnapshot | null;
  readonly httpMethods?: HttpMethodsSnapshot | null;
  readonly tlsCertificate?: TlsCertificateSnapshot | null;
  readonly dnsSnapshot?: DnsSecuritySnapshot | null;
  readonly apiSpecification?: ApiSpecEvidenceInput | null;
  readonly apiDiscovery?: ApiDiscoverySnapshot | null;
  readonly graphqlEvidence?: GraphqlEvidenceInput | null;
  readonly graphqlDiscovery?: GraphqlDiscoverySnapshot | null;
  readonly clientSourceEvidence?: ClientSourceEvidenceInput | null;
  readonly xssCanarySnapshot?: XssCanarySnapshot | null;
  readonly activeScannerIds?: readonly string[];
  readonly config: ScannerAssessmentConfig;
  readonly signal: AbortSignal;
  readonly log: ScannerLogger;
}

export interface ScannerFindingDraft {
  id: string;
  rule_id?: string;
  title: string;
  category?: string;
  severity: Severity;
  status: VerificationStatus;
  confidence: ConfidenceLevel;
  affected_url: string;
  summary: string;
  evidence: Record<string, unknown>;
  business_impact: string;
  remediation: string;
  references: string[];
  cvss_score: number | null;
  detected_at?: string;
  cvss_vector?: string | null;
  cwe_ids?: string[];
  owasp_categories?: string[];
  result_status?: FindingResultStatus;
  limitations?: string;
  evidence_references?: string[];
  redacted_evidence_excerpt?: string;
}

export interface ScannerExecutionResult {
  findings: ScannerFindingDraft[];
  discoveredEndpoints?: DiscoveredEndpoint[];
  metadata?: Record<string, unknown>;
}

/**
 * Authoritative native TypeScript defensive scanner plugin contract.
 * Scanners operate strictly on validated responses and context provided by the
 * central orchestrator; they must never bypass central target-safety controls.
 */
export interface ScannerPlugin {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly category: string;
  readonly version: string;
  readonly enabledByDefault: boolean;
  readonly passiveOnly: boolean;
  readonly supportedProfiles: readonly AssessmentProfile[];
  readonly riskLevel: ScannerRiskLevel;
  readonly executionMode: ScannerExecutionMode;
  readonly completeness?: 'verified' | 'incomplete';
  readonly completenessNote?: string;
  readonly configurationSchema: ScannerConfigurationSchema;
  readonly source?: 'Built-in' | 'Custom';
  readonly aliases?: readonly string[];
  execute(
    context: ScannerExecutionContext
  ): Promise<ScannerExecutionResult> | ScannerExecutionResult;
}

/**
 * Non-executable catalog entry for modules that exist in the SoVaEye roadmap
 * or legacy Python CLI but have not yet been migrated to native TypeScript.
 */
export interface PlannedScannerDescriptor {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly category: string;
  readonly version: string;
  readonly enabledByDefault: boolean;
  readonly passiveOnly: boolean;
  readonly supportedProfiles: readonly AssessmentProfile[];
  readonly riskLevel: ScannerRiskLevel;
  readonly executionMode: ScannerExecutionMode;
  readonly configurationSchema: ScannerConfigurationSchema;
  readonly implementationStatus: 'planned' | 'unavailable';
  readonly unavailableReason?: string;
  readonly source: 'Built-in' | 'Custom';
}

/**
 * Authoritative module metadata returned by ScannerRegistry.listModules().
 */
export interface RegisteredModuleMetadata {
  readonly id: string;
  readonly name: string;
  readonly category: string;
  readonly description: string;
  readonly version: string;
  readonly enabledByDefault: boolean;
  readonly passiveOnly: boolean;
  readonly supportedProfiles: AssessmentProfile[];
  readonly riskLevel: ScannerRiskLevel;
  readonly executionMode: ScannerExecutionMode;
  readonly executable: boolean;
  readonly implementationStatus: ScannerImplementationStatus;
  readonly completeness: ScannerCompleteness;
  readonly completenessNote?: string;
  readonly auditClassification: ScannerAuditClassification;
  readonly aliases?: string[];
  readonly unavailableReason?: string;
  readonly configurationSchema: ScannerConfigurationSchema;
  readonly source: 'Built-in' | 'Custom';
  readonly mode: string;
}

/**
 * Backward-compatible /api/plugins response item preserving legacy GUI fields
 * (`name` as canonical module ID, `mode`, `source`) alongside Stage 7A/7B fields.
 */
export interface PluginApiDescriptor extends PluginDescriptor {
  id: string;
  name: string;
  displayName: string;
  category: string;
  description: string;
  version: string;
  enabledByDefault: boolean;
  passiveOnly: boolean;
  supportedProfiles: AssessmentProfile[];
  riskLevel: ScannerRiskLevel;
  executionMode: ScannerExecutionMode;
  executable: boolean;
  implementationStatus: ScannerImplementationStatus;
  completeness: ScannerCompleteness;
  completenessNote?: string;
  auditClassification: ScannerAuditClassification;
  aliases?: string[];
  unavailableReason?: string;
  configurationSchema: ScannerConfigurationSchema;
  mode: string;
  source: 'Built-in' | 'Custom';
}

export interface ResolveEnabledModulesOptions {
  profile?: AssessmentProfile;
  disabledModuleIds?: readonly string[];
  enabledModuleIds?: readonly string[];
  requireAtLeastOne?: boolean;
}

export interface ResolvedModuleSelection {
  executableModules: ScannerPlugin[];
  disabledIds: string[];
  skippedForProfileIds: string[];
  unavailableIds: string[];
  unknownIds: string[];
}

export interface ModuleSettingsValidationResult {
  valid: boolean;
  errors: string[];
  fieldErrors: Record<string, string[]>;
  normalized: Record<string, unknown>;
}

export interface NormalizedAssessmentFinding extends Finding {
  fingerprint: string;
  module_id: string;
  module_version: string;
}
