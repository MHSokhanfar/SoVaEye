import type { Finding, ScanReport } from '../../types/sovaeye.ts';
import type {
  AdapterExecutionStatus,
  AdapterPartialError,
  ConnectionMethod,
  CredentialCategory,
  InfrastructureEvidence,
  InfrastructureFinding,
  PlatformFamilyId,
} from '../types.ts';

export const SIMULATION_WARNING_BANNER =
  'SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE' as const;

export const SIMULATION_EVIDENCE_ORIGIN = 'simulation' as const;

export type ProtocolSimulationMode =
  | 'local_protocol_server'
  | 'in_process_mock_transport'
  | 'static_response_fixture';

export type TargetPostureMode = 'vulnerable_baseline' | 'mixed_enterprise' | 'hardened_mature';

export interface SimulationTargetSpec {
  readonly targetId: string;
  readonly displayName: string;
  readonly role: string;
  readonly adapterId: string;
  readonly platformFamily: PlatformFamilyId;
  readonly connectionMethod: ConnectionMethod;
  readonly vendor?: string;
  readonly productLabel: string;
  readonly targetHost: string;
  readonly port: number;
  readonly basePath?: string;
  readonly adapterConfig?: Readonly<Record<string, string | number | boolean>>;
  readonly credentialCategory: CredentialCategory;
  readonly syntheticUsername?: string;
  readonly postureMode: TargetPostureMode;
  readonly protocolLabel: string;
  readonly simulationMode: ProtocolSimulationMode;
  readonly evidence_origin: typeof SIMULATION_EVIDENCE_ORIGIN;
  readonly expectedFindingsSummary: readonly string[];
  readonly expectedEvidenceTypes: readonly string[];
}

export interface SimulationWebTargetFixture {
  readonly targetUrl: string;
  readonly displayName: string;
  readonly hardened: boolean;
  readonly headers: Readonly<Record<string, string>>;
  readonly htmlBody: string;
  readonly openApiJson: string;
  readonly evidence_origin: typeof SIMULATION_EVIDENCE_ORIGIN;
}

export interface SimulationEnterpriseModuleTask {
  readonly moduleId: string;
  readonly filename: string;
  readonly rawContent: string;
  readonly targetLabel: string;
}

export interface SimulationEnvironmentProfile {
  readonly id: string;
  readonly code: 'A' | 'B' | 'C' | 'D' | 'E';
  readonly name: string;
  readonly organizationArchetype: string;
  readonly description: string;
  readonly syntheticDisclaimer: string;
  readonly evidence_origin: typeof SIMULATION_EVIDENCE_ORIGIN;
  readonly targets: readonly SimulationTargetSpec[];
  readonly webTarget?: SimulationWebTargetFixture;
  readonly enterpriseModuleTasks: readonly SimulationEnterpriseModuleTask[];
  readonly expectedFindings: readonly string[];
  readonly expectedEvidence: readonly string[];
  readonly expectedLimitations: readonly string[];
}

export type SimulationFaultType =
  | 'none'
  | 'invalid_credentials'
  | 'expired_credentials'
  | 'insufficient_permissions'
  | 'untrusted_tls_certificate'
  | 'ssh_host_key_mismatch'
  | 'unsupported_vendor_version'
  | 'network_unreachable'
  | 'dns_failure'
  | 'connection_timeout'
  | 'http_401'
  | 'http_403'
  | 'http_429'
  | 'http_500'
  | 'malformed_json'
  | 'malformed_xml'
  | 'malformed_ldap_response'
  | 'incomplete_pagination'
  | 'empty_inventory'
  | 'partial_evidence'
  | 'mid_collection_cancellation'
  | 'target_scope_mismatch'
  | 'session_expiration'
  | 'duplicate_evidence'
  | 'cross_target_evidence_isolation';

export type SimulationScenarioCategory =
  | 'baseline'
  | 'authentication'
  | 'authorization'
  | 'transport_security'
  | 'network_resilience'
  | 'protocol_parsing'
  | 'collection_integrity'
  | 'isolation_and_lifecycle';

export interface SimulationScenarioDefinition {
  readonly id: string;
  readonly name: string;
  readonly category: SimulationScenarioCategory;
  readonly faultType: SimulationFaultType;
  readonly description: string;
  readonly defaultSeed: number;
  readonly applicableTransports: readonly ConnectionMethod[];
  readonly expectedOutcome: string;
  readonly affectsRealTargets: false;
}

export type SimulatedOutcomeLabel = 'passed' | 'failed' | 'partial' | 'skipped' | 'cancelled' | 'unsupported';

export interface SimulatedAdapterExecutionRecord {
  readonly adapterId: string;
  readonly simulationEnvironmentId: string;
  readonly scenarioId: string;
  readonly syntheticTargetId: string;
  readonly targetDisplayName: string;
  readonly targetHost: string;
  readonly transportType: ConnectionMethod;
  readonly protocolLabel: string;
  readonly simulationMode: ProtocolSimulationMode;
  readonly authenticationOutcome: SimulatedOutcomeLabel;
  readonly connectionOutcome: SimulatedOutcomeLabel;
  readonly collectionOutcome: SimulatedOutcomeLabel;
  readonly evidenceCount: number;
  readonly findingCount: number;
  readonly resultStatus: AdapterExecutionStatus | 'cancelled' | 'failed';
  readonly errorClassification: string | null;
  readonly errorMessage: string | null;
  readonly durationMs: number;
  readonly evidence_origin: typeof SIMULATION_EVIDENCE_ORIGIN;
  readonly limitations: readonly string[];
  readonly partialErrors: readonly AdapterPartialError[];
}

export interface SimulatedEnterpriseModuleSummary {
  readonly moduleId: string;
  readonly targetLabel: string;
  readonly status: string;
  readonly findingCount: number;
  readonly evidenceCount: number;
  readonly evidence_origin: typeof SIMULATION_EVIDENCE_ORIGIN;
}

export interface SimulatedWebScannerSummary {
  readonly targetUrl: string;
  readonly scannersExecuted: readonly string[];
  readonly findingCount: number;
  readonly evidence_origin: typeof SIMULATION_EVIDENCE_ORIGIN;
}

export interface EvidenceIntegrityCheckItem {
  readonly id: string;
  readonly name: string;
  readonly passed: boolean;
  readonly details: string;
}

export interface EvidenceIntegrityValidationReport {
  readonly valid: boolean;
  readonly checkedAt: string;
  readonly evidenceCount: number;
  readonly findingCount: number;
  readonly duplicateEvidenceRemoved: number;
  readonly checks: readonly EvidenceIntegrityCheckItem[];
  readonly violations: readonly string[];
}

export type SimulationRunStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'completed_with_faults'
  | 'failed'
  | 'cancelled';

export interface SimulationRunSummary {
  readonly runId: string;
  readonly correlationId: string;
  readonly idempotencyKey: string | null;
  readonly environmentId: string;
  readonly environmentName: string;
  readonly scenarioId: string;
  readonly scenarioName: string;
  readonly seed: number;
  readonly status: SimulationRunStatus;
  readonly actorId: string;
  readonly warningBanner: typeof SIMULATION_WARNING_BANNER;
  readonly evidence_origin: typeof SIMULATION_EVIDENCE_ORIGIN;
  readonly updatesRealVendorVerification: false;
  readonly startedAt: string;
  readonly completedAt: string | null;
  readonly durationMs: number | null;
  readonly totalTargets: number;
  readonly totalEvidence: number;
  readonly totalFindings: number;
  readonly severityCounts: Record<string, number>;
  readonly adapterExecutions: readonly SimulatedAdapterExecutionRecord[];
  readonly enterpriseModuleSummaries: readonly SimulatedEnterpriseModuleSummary[];
  readonly webScannerSummary: SimulatedWebScannerSummary | null;
  readonly evidenceIntegrity: EvidenceIntegrityValidationReport | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
}

export interface SimulationRunDetail extends SimulationRunSummary {
  readonly evidence: readonly InfrastructureEvidence[];
  readonly infrastructureFindings: readonly InfrastructureFinding[];
  readonly soVaEyeFindings: readonly Finding[];
  readonly report: ScanReport | null;
}
