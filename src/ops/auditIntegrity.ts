import crypto from 'node:crypto';

export const AUDIT_GENESIS_PREV_HASH = 'GENESIS';

export type AuditAuthorizationDecision = 'allowed' | 'denied' | 'not_applicable';

export type AuditOperationCategory =
  | 'iam'
  | 'rbac'
  | 'compliance'
  | 'compliance_governance'
  | 'compliance_scheduling'
  | 'remediation'
  | 'risk_acceptance'
  | 'governance_risk_acceptance'
  | 'audit'
  | 'audit_governance'
  | 'backup'
  | 'assessment'
  | 'simulation'
  | 'integration'
  | 'ai_provider'
  | 'system'
  | 'general';

export interface AuditHashPayload {
  readonly sequenceNumber: number;
  readonly eventId: string;
  readonly timestampUtc: string;
  readonly actorId: string;
  readonly action: string;
  readonly operationCategory: string;
  readonly targetResource: string;
  readonly targetType: string;
  readonly targetId: string;
  readonly outcome: string;
  readonly authorizationDecision: string;
  readonly sourceComponent: string;
  readonly correlationId: string;
  readonly beforeStateJson: string | null;
  readonly afterStateJson: string | null;
  readonly metadataJson: string;
  readonly prevHash: string;
}

/**
 * Deterministic canonical JSON serialization with sorted object keys so SHA-256
 * hashes remain stable across Node.js runs, restarts, and SQLite reads.
 */
export function canonicalJsonStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonStringify(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const entries = keys.map(
    (k) => `${JSON.stringify(k)}:${canonicalJsonStringify(obj[k])}`
  );
  return `{${entries.join(',')}}`;
}

/**
 * Computes a tamper-evident SHA-256 chain hash over all immutable fields of a
 * governance audit record linked to the previous record's hash (`prevHash`).
 */
export function computeAuditRecordHash(payload: AuditHashPayload): string {
  const canonical = canonicalJsonStringify({
    sequenceNumber: payload.sequenceNumber,
    eventId: payload.eventId,
    timestampUtc: payload.timestampUtc,
    actorId: payload.actorId,
    action: payload.action,
    operationCategory: payload.operationCategory,
    targetResource: payload.targetResource,
    targetType: payload.targetType,
    targetId: payload.targetId,
    outcome: payload.outcome,
    authorizationDecision: payload.authorizationDecision,
    sourceComponent: payload.sourceComponent,
    correlationId: payload.correlationId,
    beforeStateJson: payload.beforeStateJson ?? null,
    afterStateJson: payload.afterStateJson ?? null,
    metadataJson: payload.metadataJson,
    prevHash: payload.prevHash,
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function deriveOperationCategory(action: string): AuditOperationCategory {
  const normalized = action.trim().toLowerCase();
  if (normalized.startsWith('iam.') || normalized.startsWith('auth.')) return 'iam';
  if (normalized.startsWith('rbac.')) return 'rbac';
  if (normalized.startsWith('compliance.schedule')) return 'compliance_scheduling';
  if (normalized.startsWith('compliance.')) return 'compliance';
  if (normalized.startsWith('remediation.')) return 'remediation';
  if (normalized.startsWith('risk_acceptance.')) return 'risk_acceptance';
  if (normalized.startsWith('audit.')) return 'audit';
  if (
    normalized.startsWith('ops.backup') ||
    normalized.startsWith('backup.') ||
    normalized.startsWith('restore.')
  ) {
    return 'backup';
  }
  if (normalized.startsWith('assessment.')) return 'assessment';
  if (normalized.startsWith('simulation.')) return 'simulation';
  if (
    normalized.startsWith('slack_') ||
    normalized.startsWith('splunk') ||
    normalized.startsWith('delivery.') ||
    normalized.startsWith('integration')
  ) {
    return 'integration';
  }
  if (normalized.startsWith('ai_provider.')) return 'ai_provider';
  if (
    normalized.startsWith('server.') ||
    normalized.startsWith('ops.') ||
    normalized.startsWith('admin.') ||
    normalized.startsWith('settings.') ||
    normalized.startsWith('health.')
  ) {
    return 'system';
  }
  return 'general';
}

export function deriveTargetTypeAndId(targetResource: string): {
  readonly targetType: string;
  readonly targetId: string;
} {
  const trimmed = targetResource.trim();
  if (!trimmed) {
    return { targetType: 'resource', targetId: 'unknown' };
  }
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx > 0 && colonIdx < trimmed.length - 1) {
    return {
      targetType: trimmed.slice(0, colonIdx).slice(0, 64),
      targetId: trimmed.slice(colonIdx + 1).slice(0, 192),
    };
  }
  return {
    targetType: 'resource',
    targetId: trimmed.slice(0, 192),
  };
}

export function deriveAuthorizationDecision(
  action: string,
  outcome: string
): AuditAuthorizationDecision {
  if (outcome === 'denied' || action.startsWith('rbac.authorization.denied')) {
    return 'denied';
  }
  if (action.startsWith('server.')) {
    return 'not_applicable';
  }
  return 'allowed';
}
