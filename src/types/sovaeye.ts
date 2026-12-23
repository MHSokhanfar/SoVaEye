export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';

export type VerificationStatus =
  | 'Confirmed'
  | 'Potential Risk'
  | 'Informational Observation';

export type ConfidenceLevel = 'High' | 'Medium' | 'Low';

export type AIProviderId = 'ollama' | 'openai' | 'anthropic' | 'xai' | 'gemini' | 'none';

export type NavTab =
  | 'overview'
  | 'assessments'
  | 'web_api'
  | 'enterprise_modules'
  | 'infrastructure'
  | 'simulation'
  | 'findings'
  | 'reports'
  | 'audit'
  | 'integrations'
  | 'administration'
  | 'settings'
  // Legacy tab aliases retained for backward-compatible deep links
  | 'workbench'
  | 'history'
  | 'comparison'
  | 'plugins'
  | 'configuration'
  | 'source';

export type AssessmentProfile = 'passive' | 'standard';

export type ScannerImplementationStatus = 'implemented' | 'planned' | 'unavailable';

export type ScannerCompleteness = 'verified' | 'incomplete' | 'planned' | 'unavailable';

export type ScannerAuditClassification =
  | 'implemented_and_verified'
  | 'implemented_but_incomplete'
  | 'registered_but_not_executable'
  | 'planned'
  | 'missing_or_orphaned';

export type ScannerExecutionOutcome =
  | 'executed'
  | 'executed_incomplete'
  | 'insufficient_evidence'
  | 'failed'
  | 'disabled_by_operator'
  | 'disabled_by_profile'
  | 'planned'
  | 'unavailable';

export type ScannerRiskLevel = 'Low' | 'Medium' | 'High';

export type ScannerExecutionMode = 'passive' | 'active_safe' | 'static' | 'hybrid';

export interface ScannerConfigFieldSchema {
  type: 'boolean' | 'number' | 'string' | 'enum' | 'string_list';
  label?: string;
  description: string;
  default?: boolean | number | string | string[];
  min?: number;
  max?: number;
  maxLength?: number;
  maxItems?: number;
  pattern?: string;
  enum?: string[];
  required?: boolean;
  placeholder?: string;
}

export type ScannerConfigurationSchema = Record<string, ScannerConfigFieldSchema>;

export type ModuleSettingsMap = Record<string, Record<string, unknown>>;

export interface ScheduledAuthorizationRecord {
  id: string;
  targetScope: string;
  organizationOrProject: string;
  allowedProfile: AssessmentProfile;
  expiresAt: string;
  authorizingUser: string;
  permittedModules: string[];
  createdAt: string;
}

export interface PluginDescriptor {
  name: string;
  category: string;
  version: string;
  description: string;
  mode: string;
  source: 'Built-in' | 'Custom';
  // Stage 7A/7B authoritative TypeScript registry metadata (backward-compatible)
  id?: string;
  displayName?: string;
  enabledByDefault?: boolean;
  passiveOnly?: boolean;
  supportedProfiles?: AssessmentProfile[];
  riskLevel?: ScannerRiskLevel;
  executionMode?: ScannerExecutionMode;
  executable?: boolean;
  implementationStatus?: ScannerImplementationStatus;
  completeness?: ScannerCompleteness;
  completenessNote?: string;
  auditClassification?: ScannerAuditClassification;
  aliases?: string[];
  configurationSchema?: ScannerConfigurationSchema;
  unavailableReason?: string;
}

export type ScheduleIntervalUnit = 'minutes' | 'hours' | 'days' | 'weekly';

export interface ScheduleSettings {
  enabled: boolean;
  intervalValue: number;
  intervalUnit: ScheduleIntervalUnit;
  nextRunAt: string | null;
  lastRunAt: string | null;
  runsCompleted: number;
}

export interface ScanHistoryEntry {
  id: string;
  recordedAt: string;
  trigger: 'Manual' | 'Scheduled' | 'Baseline';
  report: ScanReport;
}

export interface ScanComparisonDiff {
  baselineId: string;
  currentId: string;
  resolvedFindings: Finding[];
  newFindings: Finding[];
  persistentFindings: Finding[];
  deltaCriticalHigh: number;
  deltaTotal: number;
}

export type DiffRowStatus = 'resolved' | 'new' | 'persistent';

export interface SideBySideDiffRow {
  key: string;
  status: DiffRowStatus;
  severity: Severity;
  findingId: string;
  title: string;
  category: string;
  affectedUrl: string;
  baselineFinding: Finding | null;
  currentFinding: Finding | null;
}

export interface TrendPoint {
  runId: string;
  label: string;
  fullTimestamp: string;
  target: string;
  criticalHigh: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  total: number;
}

export interface AssessmentLogEntry {
  id: string;
  timestamp: string;
  level: 'info' | 'success' | 'warn' | 'error';
  stage: string;
  message: string;
}

export type FindingResultStatus =
  | 'pass'
  | 'fail'
  | 'warning'
  | 'insufficient_evidence'
  | 'not_applicable';

export interface Finding {
  id: string;
  title: string;
  category: string;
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
  scanner_name: string;
  ai_analysis?: string | null;
  detected_at: string;
  // Backward-compatible Stage 7A / Stage 7D / Stage 8 extensions
  fingerprint?: string;
  rule_id?: string;
  module_id?: string;
  module_version?: string;
  cvss_vector?: string | null;
  cwe_ids?: string[];
  owasp_categories?: string[];
  result_status?: FindingResultStatus;
  limitations?: string;
  evidence_references?: string[];
  redacted_evidence_excerpt?: string;
  evidence_origin?: 'simulation' | 'live_target' | 'offline_import';
}

export interface SeverityCounts {
  Critical: number;
  High: number;
  Medium: number;
  Low: number;
  Informational: number;
}

export interface SimulationReportMetadata {
  readonly evidence_origin: 'simulation';
  readonly warning_banner: string;
  readonly simulation_run_id: string;
  readonly environment_id: string;
  readonly environment_name: string;
  readonly scenario_id: string;
  readonly scenario_name: string;
  readonly seed: number;
  readonly updates_real_vendor_verification: false;
  readonly protocol_simulation_modes: readonly string[];
}

export interface ScanReport {
  project: { name: string; version: string };
  executive_summary: string;
  assessment_scope: {
    target_url: string;
    allowed_domains: string[];
    passive_mode: boolean;
    scan_profile: string;
  };
  scan_configuration: Record<string, unknown>;
  methodology: string[];
  discovered_technologies: string[];
  discovered_endpoints: string[];
  recon: {
    target_url: string;
    hostname: string;
    scheme: string;
    http_status: number | null;
    server_header: string | null;
    technologies: string[];
    tls_info: Record<string, unknown>;
    dns_records: Record<string, string[]>;
    robots_txt: { present?: boolean; disallow?: string[]; sitemaps?: string[] };
    security_txt: { present?: boolean; url?: string | null; fields?: Record<string, string[]> };
  };
  findings: Finding[];
  scan_statistics: {
    started_at: string;
    completed_at: string;
    duration_seconds: number;
    requests_sent: number;
    pages_crawled: number;
    endpoints_discovered: number;
    scanners_executed: string[];
    scanners_skipped?: string[];
    scanners_unavailable?: string[];
    scanners_failed?: Array<{ id: string; error: string }>;
    scanners_insufficient_evidence?: string[];
    scanners_disabled?: string[];
    scanners_profile_skipped?: string[];
    scanner_outcomes?: Record<string, ScannerExecutionOutcome>;
    severity_counts: SeverityCounts;
    ai_provider_used: string | null;
    ai_tokens_used: number;
  };
  assessment_limitations: string[];
  evidence_origin?: 'simulation' | 'live_target' | 'offline_import';
  simulation_warning?: string;
  simulation_metadata?: SimulationReportMetadata;
}

export interface SourceFileNode {
  path: string;
  size: number;
  group: string;
}

export interface NotificationSettings {
  emailEnabled: boolean;
  slackEnabled: boolean;
  discordEnabled: boolean;
  notifyOnComplete: boolean;
  notifyOnHighSeverity: boolean;
  notifyOnFailure: boolean;
}
