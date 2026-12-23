import type {
  AssessmentControlFindingDraft,
  AssessmentEvidenceQuality,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_CLOUD_ALERT_RULES,
  MAX_CLOUD_AUDIT_SCOPES,
  MAX_CLOUD_AUDIT_TRAILS,
  buildCloudM365SectionEvidence,
  checkCloudTenantScopeMatch,
  parseAndValidateCloudM365OfflineBundle,
  type CloudBundleScopeMetadata,
  type CloudTenantMetadata,
} from './bundleSchema.ts';

export const CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID = 'cloud_audit_logging_trails';
export const CLOUD_AUDIT_TRAIL_CONFIG_EVIDENCE_ID = 'cloud_audit_trail_config';

export type CloudAuditTrailProvider =
  | 'aws_cloudtrail'
  | 'azure_activity_log'
  | 'gcp_audit_logs'
  | 'm365_audit'
  | 'generic';

export type CloudAuditDestinationType =
  | 'object_storage'
  | 'siem'
  | 'log_analytics'
  | 'event_hub'
  | 'pubsub'
  | 'none'
  | 'unknown';

export type CloudAuditAlertCategory =
  | 'root_or_owner_usage'
  | 'iam_policy_change'
  | 'audit_config_change'
  | 'network_perimeter_change'
  | 'kms_or_key_change'
  | 'console_auth_failure'
  | 'other';

export interface NormalizedCloudAuditTrailRecord {
  readonly name: string;
  readonly provider: CloudAuditTrailProvider;
  readonly scopeId: string;
  readonly enabled: boolean;
  readonly isMultiRegion: boolean | null;
  readonly organizationWide: boolean | null;
  readonly includesGlobalServices: boolean | null;
  readonly capturesManagementEvents: boolean | null;
  readonly capturesAdminActivity: boolean | null;
  readonly capturesDataEvents: boolean | null;
  readonly destinationType: CloudAuditDestinationType;
  readonly destinationRef: string | null;
  readonly centralizedForwardingConfigured: boolean | null;
  readonly retentionDays: number | null;
  readonly logFileValidationEnabled: boolean | null;
  readonly encryptionAtRestEnabled: boolean | null;
  readonly kmsKeyEncryptionEnabled: boolean | null;
  readonly retentionLockConfigured: boolean | null;
  readonly destinationPublicAccessBlocked: boolean | null;
  readonly destinationAccessRestricted: boolean | null;
}

export interface NormalizedCloudAuditAlertRule {
  readonly name: string;
  readonly category: CloudAuditAlertCategory;
  readonly enabled: boolean;
  readonly notificationTargetConfigured: boolean | null;
}

export interface NormalizedCloudAuditTrailsEvidence {
  readonly status: string;
  readonly inventoryComplete: boolean | null;
  readonly trails: readonly NormalizedCloudAuditTrailRecord[] | null;
  readonly expectedScopes: readonly string[] | null;
  readonly coveredScopes: readonly string[] | null;
  readonly criticalAdminAlertRules: readonly NormalizedCloudAuditAlertRule[] | null;
  readonly runtimeIngestionVerified: boolean | null;
  readonly entriesTruncated: boolean;
}

const REQUIRED_CRITICAL_ALERT_CATEGORIES: readonly CloudAuditAlertCategory[] = [
  'root_or_owner_usage',
  'iam_policy_change',
  'audit_config_change',
  'network_perimeter_change',
];

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asNullableNonNegInt(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return null;
  return Math.floor(v);
}

function normalizeAuditProvider(raw: unknown): CloudAuditTrailProvider {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (v === 'aws_cloudtrail' || v === 'cloudtrail' || v === 'aws') return 'aws_cloudtrail';
  if (v === 'azure_activity_log' || v === 'azure_monitor' || v === 'azure') {
    return 'azure_activity_log';
  }
  if (v === 'gcp_audit_logs' || v === 'cloud_audit_logs' || v === 'gcp') return 'gcp_audit_logs';
  if (v === 'm365_audit' || v === 'purview' || v === 'unified_audit_log') return 'm365_audit';
  return 'generic';
}

function normalizeDestinationType(raw: unknown): CloudAuditDestinationType {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (v === 'object_storage' || v === 's3' || v === 'storage_account' || v === 'gcs') {
    return 'object_storage';
  }
  if (v === 'siem' || v === 'sentinel' || v === 'splunk' || v === 'chronicle') return 'siem';
  if (v === 'log_analytics' || v === 'cloudwatch' || v === 'cloud_logging') return 'log_analytics';
  if (v === 'event_hub' || v === 'kinesis') return 'event_hub';
  if (v === 'pubsub') return 'pubsub';
  if (v === 'none' || v === 'disabled') return 'none';
  return 'unknown';
}

function normalizeAlertCategory(raw: unknown): CloudAuditAlertCategory {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (v === 'root_or_owner_usage' || v === 'root_usage' || v === 'owner_usage') {
    return 'root_or_owner_usage';
  }
  if (v === 'iam_policy_change' || v === 'iam_change' || v === 'role_change') {
    return 'iam_policy_change';
  }
  if (v === 'audit_config_change' || v === 'cloudtrail_change' || v === 'logging_change') {
    return 'audit_config_change';
  }
  if (
    v === 'network_perimeter_change' ||
    v === 'sg_change' ||
    v === 'nsg_change' ||
    v === 'firewall_change'
  ) {
    return 'network_perimeter_change';
  }
  if (v === 'kms_or_key_change' || v === 'kms_change' || v === 'key_vault_change') {
    return 'kms_or_key_change';
  }
  if (v === 'console_auth_failure' || v === 'signin_failure') return 'console_auth_failure';
  return 'other';
}

function normalizeStringList(raw: unknown, maxItems: number): readonly string[] | null {
  if (!Array.isArray(raw)) return null;
  return raw
    .slice(0, maxItems)
    .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
    .map((s) => s.trim().slice(0, 128));
}

function normalizeAuditTrailsSection(
  raw: Record<string, unknown>
): NormalizedCloudAuditTrailsEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';
  const inventoryComplete = asNullableBool(raw.inventoryComplete);
  let truncated = raw.entriesTruncated === true;

  let trails: NormalizedCloudAuditTrailRecord[] | null = null;
  if (Array.isArray(raw.trails)) {
    if (raw.trails.length > MAX_CLOUD_AUDIT_TRAILS) truncated = true;
    trails = raw.trails
      .slice(0, MAX_CLOUD_AUDIT_TRAILS)
      .filter((t): t is Record<string, unknown> => Boolean(t && typeof t === 'object'))
      .map((t, idx) => ({
        name: asNullableStr(t.name, 128) ?? `audit-trail-${idx + 1}`,
        provider: normalizeAuditProvider(t.provider),
        scopeId: asNullableStr(t.scopeId, 128) ?? 'default-scope',
        enabled: t.enabled === true,
        isMultiRegion: asNullableBool(t.isMultiRegion),
        organizationWide: asNullableBool(t.organizationWide),
        includesGlobalServices: asNullableBool(t.includesGlobalServices),
        capturesManagementEvents: asNullableBool(t.capturesManagementEvents),
        capturesAdminActivity: asNullableBool(t.capturesAdminActivity),
        capturesDataEvents: asNullableBool(t.capturesDataEvents),
        destinationType: normalizeDestinationType(t.destinationType),
        destinationRef: asNullableStr(t.destinationRef, 160),
        centralizedForwardingConfigured: asNullableBool(t.centralizedForwardingConfigured),
        retentionDays: asNullableNonNegInt(t.retentionDays),
        logFileValidationEnabled: asNullableBool(t.logFileValidationEnabled),
        encryptionAtRestEnabled: asNullableBool(t.encryptionAtRestEnabled),
        kmsKeyEncryptionEnabled: asNullableBool(t.kmsKeyEncryptionEnabled),
        retentionLockConfigured: asNullableBool(t.retentionLockConfigured),
        destinationPublicAccessBlocked: asNullableBool(t.destinationPublicAccessBlocked),
        destinationAccessRestricted: asNullableBool(t.destinationAccessRestricted),
      }));
  }

  let criticalAdminAlertRules: NormalizedCloudAuditAlertRule[] | null = null;
  if (Array.isArray(raw.criticalAdminAlertRules)) {
    if (raw.criticalAdminAlertRules.length > MAX_CLOUD_ALERT_RULES) truncated = true;
    criticalAdminAlertRules = raw.criticalAdminAlertRules
      .slice(0, MAX_CLOUD_ALERT_RULES)
      .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object'))
      .map((r, idx) => ({
        name: asNullableStr(r.name, 128) ?? `alert-rule-${idx + 1}`,
        category: normalizeAlertCategory(r.category),
        enabled: r.enabled === true,
        notificationTargetConfigured: asNullableBool(r.notificationTargetConfigured),
      }));
  }

  return {
    status,
    inventoryComplete,
    trails,
    expectedScopes: normalizeStringList(raw.expectedScopes, MAX_CLOUD_AUDIT_SCOPES),
    coveredScopes: normalizeStringList(raw.coveredScopes, MAX_CLOUD_AUDIT_SCOPES),
    criticalAdminAlertRules,
    runtimeIngestionVerified: asNullableBool(raw.runtimeIngestionVerified),
    entriesTruncated: truncated,
  };
}

function resolveMinRetentionDays(settings: Readonly<Record<string, unknown>>): number {
  const raw = settings.minAuditRetentionDays;
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 30 && raw <= 3650) {
    return Math.floor(raw);
  }
  return 90;
}

export const cloudAuditLoggingTrailsModule: ExecutableAssessmentModule = {
  id: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateCloudM365OfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_validation',
            message: parsed.message,
            evidenceId: CLOUD_AUDIT_TRAIL_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const scopeMatch = checkCloudTenantScopeMatch(parsed.bundle, context.profile.targetHost);
    if (!scopeMatch.matches) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'TENANT_SCOPE_MISMATCH',
            stage: 'evidence_validation',
            message:
              scopeMatch.reason ||
              'Cloud offline evidence bundle tenant/account does not match authorized scope.',
            evidenceId: CLOUD_AUDIT_TRAIL_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = parsed.bundle.modules.auditTrails;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_CLOUD_AUDIT_TRAILS_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Cloud & Microsoft 365 bundle does not contain a modules.auditTrails section required for cloud_audit_logging_trails.',
            evidenceId: CLOUD_AUDIT_TRAIL_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const normalized = normalizeAuditTrailsSection(rawSection as Record<string, unknown>);
    const built = buildCloudM365SectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: CLOUD_AUDIT_TRAIL_CONFIG_EVIDENCE_ID,
      sectionName: 'auditTrails',
      sectionData: normalized as unknown as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [CLOUD_AUDIT_TRAIL_CONFIG_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    if (batch.evidence.length === 0) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [CLOUD_AUDIT_TRAIL_CONFIG_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_REQUIRED_EVIDENCE',
                  stage: 'evidence_validation',
                  message:
                    'Required Cloud control-plane audit trail metadata evidence (modules.auditTrails) is missing or invalid.',
                  evidenceId: CLOUD_AUDIT_TRAIL_CONFIG_EVIDENCE_ID,
                  recoverable: false,
                  timestamp: new Date().toISOString(),
                },
              ],
      };
    }

    return {
      valid: true,
      normalizedEvidence: batch.evidence,
      missingRequiredEvidenceIds: [],
      errors: batch.errors,
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const primary = validated.normalizedEvidence[0];
    if (!primary || !primary.content || typeof primary.content !== 'object') {
      return [];
    }

    const content = primary.content as {
      schemaId?: string;
      schemaVersion?: string;
      stale?: boolean;
      tenant?: CloudTenantMetadata;
      scope?: CloudBundleScopeMetadata;
      section?: NormalizedCloudAuditTrailsEvidence;
    };

    const audit = content.section;
    const tenant = content.tenant;
    const scope = content.scope;
    const evidenceId = primary.evidenceId;
    const schemaRef = `offline_bundle:${String(content.schemaId ?? 'sovaeye.cloud_m365.offline_bundle')}@${String(content.schemaVersion ?? '1.1.0')}`;
    const stale = content.stale === true;
    const minRetentionDays = resolveMinRetentionDays(context.moduleSettings);

    if (!audit || !tenant || !evidenceId) {
      return [];
    }

    const targetLabel = `${tenant.displayName} (${tenant.providerDisplayName})`;
    const evidenceRefs = [evidenceId];
    const quality: AssessmentEvidenceQuality = stale ? 'partial' : 'verified';
    const findings: AssessmentControlFindingDraft[] = [];

    if (audit.status === 'not_applicable') {
      findings.push({
        moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
        controlId: 'CLOUD-AUDIT-001',
        title: 'Cloud Audit Logging Trails Export Marked Not Applicable for Target Scope',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'not_applicable',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `The offline bundle explicitly marked modules.auditTrails as not_applicable for ${targetLabel}. No audit-logging compliance was inferred.`,
        riskAndImpact:
          'Control-plane audit trail checks were marked not applicable; verify this matches the target tenant/subscription scope.',
        remediationGuidance:
          'If this scope hosts AWS accounts, Azure subscriptions, or GCP projects, export read-only modules.auditTrails metadata and re-run.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
      return findings;
    }

    if (audit.status === 'unavailable' || audit.status === 'error') {
      findings.push({
        moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
        controlId: 'CLOUD-AUDIT-001',
        title: 'Cloud Control-Plane Audit Trail Metadata Unavailable in Offline Bundle',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'missing',
        technicalExplanation: `modules.auditTrails reported status '${audit.status}' for ${targetLabel}. Missing control-plane audit configuration metadata cannot produce PASS.`,
        riskAndImpact:
          'Without read-only audit trail configuration metadata, disabled control-plane logging, retention gaps, or exposed log sinks cannot be ruled out.',
        remediationGuidance:
          'Run collectors/cloud/sovaeye-cloud-m365-collector.ps1 with read-only SecurityAudit / Monitoring Reader permissions and re-import the bundle.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
      return findings;
    }

    const trails = audit.trails;
    const enabledTrails = trails ? trails.filter((t) => t.enabled) : [];

    // 1. CLOUD-AUDIT-001: Control-Plane Audit Logging Coverage & Multi-Scope / Multi-Region Gaps
    if (trails === null) {
      findings.push({
        moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
        controlId: 'CLOUD-AUDIT-001',
        title: 'Insufficient Evidence for Cloud Control-Plane Audit Trail Coverage',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.auditTrails.trails was omitted for ${targetLabel}. Missing trail/diagnostic-setting records cannot be treated as compliant.`,
        riskAndImpact:
          'Unverified control-plane audit coverage risks blind spots during incident response and unauthorized administrative changes.',
        remediationGuidance:
          'Export read-only CloudTrail trails, Azure Activity Log diagnostic settings, or GCP Cloud Audit Log sink metadata in modules.auditTrails.trails.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 3.1', 'CIS Azure Foundations Benchmark 5.1'],
      });
    } else if (trails.length === 0 && audit.inventoryComplete !== true) {
      findings.push({
        moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
        controlId: 'CLOUD-AUDIT-001',
        title: 'Empty Audit Trail Inventory Without Confirmed Collection Completeness',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.auditTrails.trails is empty for ${targetLabel} while inventoryComplete=${String(audit.inventoryComplete)}. SoVaEye does not assume trails exist or are absent without confirmed complete collection.`,
        riskAndImpact:
          'An incomplete collection could mask disabled audit trails across accounts, subscriptions, or regions.',
        remediationGuidance:
          'Confirm Monitoring Reader / SecurityAudit permissions and re-export complete audit trail metadata.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else if (enabledTrails.length === 0) {
      findings.push({
        moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
        controlId: 'CLOUD-AUDIT-001',
        title: 'No Enabled Cloud Control-Plane Audit Trails Configured',
        severity: 'Critical',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Evaluated ${trails.length} audit trail/diagnostic configuration record(s) for ${targetLabel}: 0 are enabled. Control-plane administrative API activity is not configured for audit logging.`,
        riskAndImpact:
          'Without enabled control-plane audit trails, IAM changes, storage exposure, key deletions, and lateral movement cannot be investigated or attributed.',
        remediationGuidance:
          'Enable multi-region/organization-wide CloudTrail, Azure Activity Log diagnostic exports, and GCP Admin Activity audit sinks across all production scopes.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 3.1', 'CIS Azure Foundations Benchmark 5.1', 'CIS GCP Benchmark 2.1'],
      });
    } else {
      const coveredSet = new Set<string>();
      for (const s of audit.coveredScopes ?? []) {
        coveredSet.add(s.toLowerCase());
      }
      for (const t of enabledTrails) {
        coveredSet.add(t.scopeId.toLowerCase());
      }
      const uncoveredScopes = (audit.expectedScopes ?? []).filter(
        (expected) => !coveredSet.has(expected.toLowerCase())
      );
      const hasMultiRegionOrOrg = enabledTrails.some(
        (t) => t.isMultiRegion === true || t.organizationWide === true
      );
      const explicitSingleRegionOnly =
        !hasMultiRegionOrOrg && enabledTrails.every((t) => t.isMultiRegion === false);

      if (uncoveredScopes.length > 0 || explicitSingleRegionOnly) {
        const reasons: string[] = [];
        if (uncoveredScopes.length > 0) {
          reasons.push(
            `${uncoveredScopes.length} expected scope(s) lack enabled audit trail coverage (${uncoveredScopes.slice(0, 5).join(', ')})`
          );
        }
        if (explicitSingleRegionOnly) {
          reasons.push('all enabled trails are single-region only (no multi-region or org-wide trail)');
        }
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-001',
          title: `Cloud Control-Plane Audit Trail Coverage Gaps Detected (${enabledTrails.length} Enabled)`,
          severity: 'High',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Control-plane audit trail metadata for ${targetLabel} reports: ${reasons.join('; ')}.`,
          riskAndImpact:
            'Attackers frequently abuse unmonitored regions, subscriptions, or accounts to provision persistence or exfiltrate data outside audit visibility.',
          remediationGuidance:
            'Configure multi-region / organization-level control-plane audit trails covering every active account, subscription, project, and region.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 3.1', 'CIS Azure Foundations Benchmark 5.1'],
        });
      } else if (audit.inventoryComplete !== true || audit.entriesTruncated) {
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-001',
          title: 'Control-Plane Audit Trails Enabled, but Inventory Completeness Is Partial',
          severity: 'Low',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `Detected ${enabledTrails.length} enabled control-plane audit trail(s) on ${targetLabel}, but inventoryComplete=${String(audit.inventoryComplete)} and entriesTruncated=${String(audit.entriesTruncated)}. Unlisted scopes or regions cannot be verified as covered.`,
          riskAndImpact:
            'Truncated or partial trail exports may omit secondary subscriptions, accounts, or regions lacking audit coverage.',
          remediationGuidance:
            'Re-export untruncated audit trail metadata across all in-scope accounts, subscriptions, and regions.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-001',
          title: `Control-Plane Audit Trails Configured Across Scoped Accounts/Regions (${enabledTrails.length} Active)`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Sanitized offline metadata for ${targetLabel} confirms ${enabledTrails.length} enabled control-plane audit trail(s) with multi-region/org coverage and zero uncovered expected scopes (configuration metadata only).`,
          riskAndImpact:
            'Broad control-plane trail coverage provides baseline visibility into administrative API activity across scoped regions and accounts.',
          remediationGuidance:
            'Periodically verify newly onboarded accounts, subscriptions, and regions automatically inherit organization-wide audit policies.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 3.1', 'CIS Azure Foundations Benchmark 5.1'],
        });
      }
    }

    // 2. CLOUD-AUDIT-002: Administrative & Privileged Activity Event Coverage
    if (enabledTrails.length === 0) {
      findings.push({
        moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
        controlId: 'CLOUD-AUDIT-002',
        title: 'Insufficient Evidence for Administrative Activity Logging (No Active Trails)',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `No enabled audit trails were available in modules.auditTrails for ${targetLabel} to verify administrative and management-event logging.`,
        riskAndImpact:
          'Administrative API mutations and privileged policy modifications are not confirmed as logged.',
        remediationGuidance:
          'Enable control-plane audit trails with management/admin-activity logging enabled and re-export the bundle.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else {
      const trailsWithAdminFlags = enabledTrails.filter(
        (t) => t.capturesManagementEvents !== null || t.capturesAdminActivity !== null
      );
      if (trailsWithAdminFlags.length === 0) {
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-002',
          title: 'Insufficient Evidence for Management & Privileged Admin Event Selection',
          severity: 'Medium',
          confidence: 'Low',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `Enabled trail records for ${targetLabel} omitted capturesManagementEvents and capturesAdminActivity. Event selector completeness cannot be assumed.`,
          riskAndImpact:
            'Trails configured without read/write management or administrative event selectors fail to capture privileged mutations.',
          remediationGuidance:
            'Include capturesManagementEvents and capturesAdminActivity flags in modules.auditTrails.trails exports.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 3.1', 'CIS GCP Benchmark 2.1'],
        });
      } else {
        const missingAdminCapture = enabledTrails.filter(
          (t) => t.capturesManagementEvents === false || t.capturesAdminActivity === false
        );
        const missingGlobalServices = enabledTrails.filter(
          (t) => t.provider === 'aws_cloudtrail' && t.includesGlobalServices === false
        );

        if (missingAdminCapture.length > 0 || missingGlobalServices.length > 0) {
          const details: string[] = [];
          if (missingAdminCapture.length > 0) {
            details.push(
              `admin/management event logging disabled on: ${missingAdminCapture.map((t) => t.name).slice(0, 5).join(', ')}`
            );
          }
          if (missingGlobalServices.length > 0) {
            details.push(
              `global IAM/STS service events excluded on: ${missingGlobalServices.map((t) => t.name).slice(0, 5).join(', ')}`
            );
          }
          findings.push({
            moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
            controlId: 'CLOUD-AUDIT-002',
            title: 'Administrative or Global Service Event Logging Gaps Detected',
            severity: 'High',
            confidence: 'High',
            resultStatus: 'fail',
            evidenceReferences: evidenceRefs,
            evidenceSource: schemaRef,
            evidenceQuality: quality,
            technicalExplanation: `Audit event-selector metadata for ${targetLabel} reports: ${details.join('; ')}.`,
            riskAndImpact:
              'Omitting management/admin or global IAM events creates critical blind spots for privilege escalation and role-assumption auditing.',
            remediationGuidance:
              'Enable all management/administrative write and read events and include global service events (IAM, STS, CloudFront) on control-plane audit trails.',
            benchmarkMapping: ['CIS AWS Foundations Benchmark 3.1', 'CIS GCP Benchmark 2.1'],
          });
        } else {
          const dataEventsCount = enabledTrails.filter((t) => t.capturesDataEvents === true).length;
          findings.push({
            moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
            controlId: 'CLOUD-AUDIT-002',
            title: 'Administrative & Management Control-Plane Activity Logging Configured',
            severity: 'Informational',
            confidence: 'High',
            resultStatus: 'pass',
            evidenceReferences: evidenceRefs,
            evidenceSource: schemaRef,
            evidenceQuality: quality,
            technicalExplanation: `All ${enabledTrails.length} enabled audit trail(s) on ${targetLabel} report management/administrative event logging enabled (${dataEventsCount}/${enabledTrails.length} also record data-plane events; configuration metadata only).`,
            riskAndImpact:
              'Capturing management and administrative API events supports attribution of control-plane configuration changes.',
            remediationGuidance:
              'Enable data-plane object/key-access logging for high-sensitivity storage buckets and KMS vaults where required by compliance.',
            benchmarkMapping: ['CIS AWS Foundations Benchmark 3.1', 'CIS GCP Benchmark 2.1'],
          });
        }
      }
    }

    // 3. CLOUD-AUDIT-003: Destinations, Centralized Forwarding & Retention Configuration
    if (enabledTrails.length === 0) {
      findings.push({
        moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
        controlId: 'CLOUD-AUDIT-003',
        title: 'Insufficient Evidence for Audit Log Destinations and Retention',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `No enabled audit trails were available for ${targetLabel} to assess log sink destinations, centralized forwarding, or retention periods.`,
        riskAndImpact:
          'Unverified log sinks and retention windows risk premature log deletion before incident detection.',
        remediationGuidance:
          'Configure centralized log sinks with retention of at least 90–365 days and re-export modules.auditTrails.',
        benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
      });
    } else {
      const noDestination = enabledTrails.filter((t) => t.destinationType === 'none');
      const shortRetention = enabledTrails.filter(
        (t) => t.retentionDays !== null && t.retentionDays < minRetentionDays
      );
      const unknownRetention = enabledTrails.filter((t) => t.retentionDays === null);
      const notCentralized = enabledTrails.filter(
        (t) => t.centralizedForwardingConfigured === false
      );
      const unknownCentralized = enabledTrails.filter(
        (t) => t.centralizedForwardingConfigured === null
      );

      if (
        noDestination.length === 0 &&
        shortRetention.length === 0 &&
        unknownRetention.length === enabledTrails.length &&
        enabledTrails.every((t) => t.destinationType === 'unknown')
      ) {
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-003',
          title: 'Insufficient Evidence for Audit Log Destination & Retention Settings',
          severity: 'Medium',
          confidence: 'Low',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `Enabled trail metadata for ${targetLabel} omitted destinationType and retentionDays. Log retention compliance cannot be inferred.`,
          riskAndImpact:
            'Default cloud retention periods (often 30–90 days in console views) may expire before forensic investigations conclude.',
          remediationGuidance:
            'Export destinationType, centralizedForwardingConfigured, and retentionDays for each audit log sink.',
          benchmarkMapping: ['CIS Azure Foundations Benchmark 5.1.2', 'CIS AWS Foundations Benchmark 3.x'],
        });
      } else if (noDestination.length > 0 || shortRetention.length > 0) {
        const issues: string[] = [];
        if (noDestination.length > 0) {
          issues.push(
            `${noDestination.length} trail(s) lack a configured log destination (${noDestination.map((t) => t.name).slice(0, 4).join(', ')})`
          );
        }
        if (shortRetention.length > 0) {
          issues.push(
            `${shortRetention.length} trail(s) retain logs below ${minRetentionDays} days (${shortRetention.map((t) => `${t.name}=${t.retentionDays}d`).slice(0, 4).join(', ')})`
          );
        }
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-003',
          title: 'Audit Log Destination or Retention Configuration Below Baseline',
          severity:
            noDestination.length > 0 || shortRetention.some((t) => (t.retentionDays ?? 0) < 30)
              ? 'High'
              : 'Medium',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Evaluated ${enabledTrails.length} enabled trail(s) on ${targetLabel} against minAuditRetentionDays=${minRetentionDays}: ${issues.join('; ')}.`,
          riskAndImpact:
            'Missing log destinations or short retention windows destroy forensic evidence needed for breach scoping and regulatory compliance.',
          remediationGuidance: `Configure durable centralized audit log sinks (isolated archive account/workspace + SIEM forwarding) with retention >= ${minRetentionDays} days.`,
          benchmarkMapping: ['CIS Azure Foundations Benchmark 5.1.2', 'CIS Cloud Foundations Benchmarks'],
        });
      } else if (
        notCentralized.length > 0 ||
        unknownRetention.length > 0 ||
        unknownCentralized.length > 0
      ) {
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-003',
          title: 'Centralized Audit Log Forwarding or Retention Verification Incomplete',
          severity: 'Medium',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: unknownRetention.length > 0 ? 'partial' : quality,
          technicalExplanation: `Enabled trails on ${targetLabel} have destinations configured, but ${notCentralized.length} trail(s) lack centralized forwarding/SIEM export (${notCentralized.map((t) => t.name).slice(0, 4).join(', ') || 'none'}), ${unknownCentralized.length} omitted forwarding status, and ${unknownRetention.length} omitted retentionDays.`,
          riskAndImpact:
            'Logs stored only locally inside a compromised account or subscription can be tampered with or missed by centralized SOC detections.',
          remediationGuidance:
            'Forward control-plane audit logs to a dedicated security/logging account or centralized SIEM workspace and explicitly record retention policies.',
          benchmarkMapping: ['CIS Cloud Foundations Benchmarks'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-003',
          title: `Centralized Audit Destinations & Retention (>= ${minRetentionDays} Days) Configured`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `All ${enabledTrails.length} enabled audit trail(s) on ${targetLabel} specify durable destinations, centralized forwarding, and configured retention >= ${minRetentionDays} days (metadata only; live log delivery is evaluated separately in CLOUD-AUDIT-005).`,
          riskAndImpact:
            'Centralized forwarding and adequate retention policies preserve investigative continuity across accounts and regions.',
          remediationGuidance:
            'Periodically test log ingestion pipelines and retention lifecycle policies to confirm logs are arriving as configured.',
          benchmarkMapping: ['CIS Azure Foundations Benchmark 5.1.2'],
        });
      }
    }

    // 4. CLOUD-AUDIT-004: Log Integrity Validation, Encryption, Retention Lock & Access Restrictions
    if (enabledTrails.length === 0) {
      findings.push({
        moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
        controlId: 'CLOUD-AUDIT-004',
        title: 'Insufficient Evidence for Audit Log Integrity & Sink Access Protection',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `No enabled audit trails were available for ${targetLabel} to verify log integrity validation, encryption, retention lock, or sink access restrictions.`,
        riskAndImpact:
          'Unprotected audit sinks risk unauthorized tampering, deletion, or disclosure of sensitive operational metadata.',
        remediationGuidance:
          'Enable audit trails with log-file integrity validation, KMS encryption, retention lock, and strict sink access controls.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 3.2–3.7'],
      });
    } else {
      const hasAnyIntegrityField = enabledTrails.some(
        (t) =>
          t.logFileValidationEnabled !== null ||
          t.encryptionAtRestEnabled !== null ||
          t.kmsKeyEncryptionEnabled !== null ||
          t.retentionLockConfigured !== null ||
          t.destinationPublicAccessBlocked !== null ||
          t.destinationAccessRestricted !== null
      );

      if (!hasAnyIntegrityField) {
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-004',
          title: 'Insufficient Evidence for Log Integrity, Encryption & Sink Access Controls',
          severity: 'Medium',
          confidence: 'Low',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `Enabled trail metadata for ${targetLabel} omitted logFileValidationEnabled, encryptionAtRestEnabled, retentionLockConfigured, and destination access flags.`,
          riskAndImpact:
            'Without sink protection metadata, public log buckets, disabled integrity digests, or mutable audit archives cannot be ruled out.',
          remediationGuidance:
            'Export logFileValidationEnabled, encryptionAtRestEnabled, kmsKeyEncryptionEnabled, retentionLockConfigured, and destinationPublicAccessBlocked metadata.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 3.2–3.7'],
        });
      } else {
        const publicSinks = enabledTrails.filter(
          (t) => t.destinationPublicAccessBlocked === false
        );
        const unrestrictedSinks = enabledTrails.filter(
          (t) => t.destinationAccessRestricted === false
        );
        const unencryptedSinks = enabledTrails.filter((t) => t.encryptionAtRestEnabled === false);
        const noValidation = enabledTrails.filter((t) => t.logFileValidationEnabled === false);
        const noRetentionLock = enabledTrails.filter((t) => t.retentionLockConfigured === false);
        const noKms = enabledTrails.filter((t) => t.kmsKeyEncryptionEnabled === false);
        const partialFields = enabledTrails.some(
          (t) =>
            t.logFileValidationEnabled === null ||
            t.encryptionAtRestEnabled === null ||
            t.retentionLockConfigured === null ||
            t.destinationPublicAccessBlocked === null
        );

        if (
          publicSinks.length > 0 ||
          unrestrictedSinks.length > 0 ||
          unencryptedSinks.length > 0 ||
          noValidation.length > 0
        ) {
          const issues: string[] = [];
          if (publicSinks.length > 0) {
            issues.push(
              `audit sink lacks public-access block (${publicSinks.map((t) => t.name).slice(0, 4).join(', ')})`
            );
          }
          if (unrestrictedSinks.length > 0) {
            issues.push(
              `audit sink access is overly broad (${unrestrictedSinks.map((t) => t.name).slice(0, 4).join(', ')})`
            );
          }
          if (unencryptedSinks.length > 0) {
            issues.push(
              `encryption-at-rest disabled (${unencryptedSinks.map((t) => t.name).slice(0, 4).join(', ')})`
            );
          }
          if (noValidation.length > 0) {
            issues.push(
              `log file integrity validation disabled (${noValidation.map((t) => t.name).slice(0, 4).join(', ')})`
            );
          }
          findings.push({
            moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
            controlId: 'CLOUD-AUDIT-004',
            title: 'Audit Log Integrity or Sink Access Protection Deficiencies Detected',
            severity: publicSinks.length > 0 ? 'Critical' : 'High',
            confidence: 'High',
            resultStatus: 'fail',
            evidenceReferences: evidenceRefs,
            evidenceSource: schemaRef,
            evidenceQuality: quality,
            technicalExplanation: `Audit sink metadata for ${targetLabel} reports: ${issues.join('; ')}.`,
            riskAndImpact:
              'Exposed or unvalidated audit sinks permit adversaries to expose sensitive telemetry or erase/modify logs after compromise.',
            remediationGuidance:
              'Block public access on audit log buckets/workspaces, restrict sink policies to dedicated logging principals, enable cryptographic log-file validation, KMS/CMEK encryption, and WORM retention locks.',
            benchmarkMapping: ['CIS AWS Foundations Benchmark 3.2, 3.3, 3.7', 'CIS Azure Foundations Benchmark 5.1.3'],
          });
        } else if (noRetentionLock.length > 0 || noKms.length > 0 || partialFields) {
          findings.push({
            moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
            controlId: 'CLOUD-AUDIT-004',
            title: 'Audit Log Retention Lock, KMS Encryption, or Protection Metadata Incomplete',
            severity: 'Medium',
            confidence: 'Medium',
            resultStatus: 'warning',
            evidenceReferences: evidenceRefs,
            evidenceSource: schemaRef,
            evidenceQuality: partialFields ? 'partial' : quality,
            technicalExplanation: `Audit trails on ${targetLabel} did not report public sinks or disabled integrity digests, but ${noRetentionLock.length} trail(s) lack WORM/retention lock (${noRetentionLock.map((t) => t.name).slice(0, 4).join(', ') || 'none'}), ${noKms.length} lack KMS/CMEK encryption, and some protection fields were omitted. Configuration metadata alone never proves tamper-proof storage.`,
            riskAndImpact:
              'Without immutable retention locks and customer-managed key isolation, privileged administrators or compromised roles could shorten retention or purge historical audit archives.',
            remediationGuidance:
              'Configure S3 Object Lock (Compliance mode) / Azure Immutable Blob Storage / GCP Bucket Lock on audit sinks and verify KMS/CMEK key policies.',
            benchmarkMapping: ['CIS AWS Foundations Benchmark 3.7', 'CIS GCP Benchmark 2.3'],
          });
        } else {
          findings.push({
            moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
            controlId: 'CLOUD-AUDIT-004',
            title: 'Audit Log Integrity Validation, KMS Encryption & Retention Lock Configured (Metadata)',
            severity: 'Informational',
            confidence: 'High',
            resultStatus: 'pass',
            evidenceReferences: evidenceRefs,
            evidenceSource: schemaRef,
            evidenceQuality: quality,
            technicalExplanation: `Sanitized configuration metadata for ${targetLabel} confirms log-file integrity validation, KMS encryption, retention lock policies, and restricted non-public audit sinks across ${enabledTrails.length} active trail(s). Note: offline configuration flags do not independently verify cryptographic digest chains or WORM deletion resistance.`,
            riskAndImpact:
              'Layered integrity, encryption, and access controls help protect audit logs against unauthorized tampering.',
            remediationGuidance:
              'Periodically validate CloudTrail digest chains and audit sink IAM/RBAC policies via independent compliance checks.',
            benchmarkMapping: ['CIS AWS Foundations Benchmark 3.2–3.7'],
          });
        }
      }
    }

    // 5. CLOUD-AUDIT-005: Critical Administrative Alerting & Configured-vs-Verified Runtime Ingestion Boundary
    const alertRules = audit.criticalAdminAlertRules;
    const runtimeVerified =
      audit.runtimeIngestionVerified === true && scope?.runtimeEnforcementVerified === true;

    if (alertRules === null) {
      findings.push({
        moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
        controlId: 'CLOUD-AUDIT-005',
        title: 'Insufficient Evidence for Critical Admin Alerting (and Unverified Runtime Ingestion)',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.auditTrails.criticalAdminAlertRules was omitted for ${targetLabel}, and runtimeIngestionVerified=${String(audit.runtimeIngestionVerified)}. Neither alerting coverage for critical administrative events nor live log delivery into a monitoring pipeline can be confirmed from this offline bundle.`,
        riskAndImpact:
          'Even when audit trails are enabled, missing metric/activity alerts or silent ingestion failures allow malicious IAM or logging modifications to go unnoticed.',
        remediationGuidance:
          'Export read-only alert rule definitions for root/owner sign-in, IAM policy changes, audit-trail modifications, and network perimeter edits, and independently verify live SIEM log ingestion.',
        benchmarkMapping: ['CIS AWS Foundations Benchmark 4.1–4.14', 'CIS Azure Foundations Benchmark 5.2'],
      });
    } else {
      const enabledRules = alertRules.filter((r) => r.enabled);
      const enabledWithTarget = enabledRules.filter(
        (r) => r.notificationTargetConfigured !== false
      );
      const coveredCategories = new Set(enabledWithTarget.map((r) => r.category));
      const missingCategories = REQUIRED_CRITICAL_ALERT_CATEGORIES.filter(
        (cat) => !coveredCategories.has(cat)
      );
      const rulesMissingTarget = enabledRules.filter(
        (r) => r.notificationTargetConfigured === false
      );

      if (enabledRules.length === 0 || missingCategories.length > 0 || rulesMissingTarget.length > 0) {
        const issues: string[] = [];
        if (enabledRules.length === 0) {
          issues.push('0 enabled critical administrative alert rules configured');
        }
        if (missingCategories.length > 0) {
          issues.push(`missing alert coverage for: ${missingCategories.join(', ')}`);
        }
        if (rulesMissingTarget.length > 0) {
          issues.push(
            `${rulesMissingTarget.length} enabled rule(s) lack a notification/action target (${rulesMissingTarget.map((r) => r.name).slice(0, 4).join(', ')})`
          );
        }
        const highRiskMissing =
          enabledRules.length === 0 ||
          missingCategories.includes('audit_config_change') ||
          missingCategories.includes('iam_policy_change');
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-005',
          title: 'Critical Administrative Event Alerting Gaps Detected (Offline Metadata Only)',
          severity: highRiskMissing ? 'High' : 'Medium',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Evaluated ${alertRules.length} alert rule(s) on ${targetLabel}: ${issues.join('; ')}. Additionally, offline configuration metadata does not independently verify live log delivery or real-time SOC alert processing (runtimeIngestionVerified=${String(audit.runtimeIngestionVerified)}).`,
          riskAndImpact:
            'Missing alerts for audit-trail tampering, IAM policy modifications, root usage, or firewall changes delay breach detection.',
          remediationGuidance:
            'Configure and enable alert rules with verified SNS/Action Group/SIEM notification targets for root/owner usage, IAM changes, audit configuration changes, and security-group/NSG edits, and verify live ingestion.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 4.1–4.14', 'CIS Azure Foundations Benchmark 5.2'],
        });
      } else if (!runtimeVerified) {
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-005',
          title: 'Critical Admin Alerts Configured — Offline Metadata Does Not Verify Live Log Ingestion',
          severity: 'Low',
          confidence: 'High',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `All required critical administrative alert categories (${REQUIRED_CRITICAL_ALERT_CATEGORIES.join(', ')}) are configured and enabled in offline metadata for ${targetLabel} (${enabledRules.length} enabled rule(s)). However, runtimeIngestionVerified=${String(audit.runtimeIngestionVerified)} and scope.runtimeEnforcementVerified=${String(scope?.runtimeEnforcementVerified ?? false)}: offline configuration exports cannot prove that logs are actively arriving, tamper-proof, or triggering real-time alerts.`,
          riskAndImpact:
            'Broken SIEM connectors, throttled queues, or expired sink credentials can silently halt real-time monitoring despite valid static alert configurations.',
          remediationGuidance:
            'Independently verify live log ingestion freshness, digest integrity validation, and end-to-end alert delivery tests in your SIEM / CloudWatch / Azure Monitor pipeline.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 4.1–4.14', 'CIS Azure Foundations Benchmark 5.2'],
        });
      } else {
        findings.push({
          moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
          controlId: 'CLOUD-AUDIT-005',
          title: 'Critical Admin Alerts Configured with Verified Runtime Ingestion Metadata',
          severity: 'Informational',
          confidence: 'Medium',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `All required critical administrative alert categories are configured (${enabledRules.length} enabled rule(s)) and bundle provenance reports independently verified runtime log ingestion for ${targetLabel}.`,
          riskAndImpact:
            'Verified alert rules paired with confirmed log ingestion strengthen timely detection of unauthorized control-plane activity.',
          remediationGuidance:
            'Maintain scheduled detection-engineering drills and continuous SIEM ingestion health checks.',
          benchmarkMapping: ['CIS AWS Foundations Benchmark 4.1–4.14', 'CIS Azure Foundations Benchmark 5.2'],
        });
      }
    }

    return findings;
  },
};
