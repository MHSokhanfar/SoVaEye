import type {
  ConnectionMethod,
  InfrastructureAuthorization,
  InfrastructureOperation,
  PlatformFamilyId,
} from './types.ts';
import { stripIpBracketsAndZone } from '../network/safeHttpClient.ts';

export const ALLOWED_READONLY_OPERATIONS = new Set<InfrastructureOperation>([
  'validate_connection',
  'identify_platform',
  'collect_readonly_metadata',
  'collect_readonly_config',
  'ingest_offline_snapshot',
]);

const FORBIDDEN_OPERATION_KEYWORDS = [
  'write',
  'modify',
  'mutate',
  'delete',
  'create_account',
  'modify_account',
  'firewall',
  'install',
  'reconfigure',
  'remediate',
  'remediation',
  'exec',
  'shell',
  'powershell',
  'restart_service',
  'stop_service',
  'patch',
];

export type InfrastructureAuthErrorCode =
  | 'AUTHORIZATION_REQUIRED'
  | 'INVALID_AUTHORIZATION_RECORD'
  | 'AUTHORIZATION_EXPIRED'
  | 'AUTHORIZATION_TARGET_MISMATCH'
  | 'AUTHORIZATION_PLATFORM_MISMATCH'
  | 'AUTHORIZATION_METHOD_MISMATCH'
  | 'AUTHORIZATION_OPERATION_MISMATCH'
  | 'READ_ONLY_VIOLATION';

export interface InfrastructureAuthorizationCheckResult {
  readonly valid: boolean;
  readonly code?: InfrastructureAuthErrorCode;
  readonly errors: readonly string[];
}

function normalizeScopeHost(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const parsed = new URL(withScheme);
    const host = stripIpBracketsAndZone(parsed.hostname).replace(/\.+$/, '');
    return host || null;
  } catch {
    const clean = stripIpBracketsAndZone(trimmed).replace(/\.+$/, '');
    return clean && /^[a-z0-9._:-]+$/i.test(clean) ? clean : null;
  }
}

export function isMutatingOrForbiddenOperation(operation: string): boolean {
  const lower = String(operation ?? '').trim().toLowerCase();
  if (!lower) return true;
  if (!ALLOWED_READONLY_OPERATIONS.has(lower as InfrastructureOperation)) {
    return true;
  }
  return FORBIDDEN_OPERATION_KEYWORDS.some((kw) => lower.includes(kw));
}

/**
 * Enforces explicit infrastructure authorization and strict read-only operation
 * boundaries immediately prior to connection validation or evidence collection.
 */
export function validateInfrastructureAuthorization(
  record: unknown,
  request: {
    readonly targetHost: string;
    readonly platformFamily: PlatformFamilyId;
    readonly connectionMethod: ConnectionMethod;
    readonly operation: string;
    readonly now?: Date;
  }
): InfrastructureAuthorizationCheckResult {
  // Always enforce read-only boundary regardless of authorization contents
  if (isMutatingOrForbiddenOperation(request.operation)) {
    return {
      valid: false,
      code: 'READ_ONLY_VIOLATION',
      errors: [
        `Operation '${String(request.operation)}' is prohibited. Infrastructure adapters strictly enforce read-only assessment operations.`,
      ],
    };
  }

  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    return {
      valid: false,
      code: 'AUTHORIZATION_REQUIRED',
      errors: ['Explicit infrastructure authorization record is required before any connection or assessment operation.'],
    };
  }

  const candidate = record as Partial<InfrastructureAuthorization>;
  const errors: string[] = [];

  if (candidate.operationMode !== 'read_only') {
    return {
      valid: false,
      code: 'READ_ONLY_VIOLATION',
      errors: [
        "Infrastructure authorization must specify operationMode 'read_only'. Mutating or remediation modes are not permitted in this workflow.",
      ],
    };
  }

  const targetScope = String(candidate.targetScope ?? '').trim();
  const authorizingIdentity = String(candidate.authorizingIdentity ?? '').trim();
  const expiresAt = String(candidate.expiresAt ?? '').trim();
  const platformScope = Array.isArray(candidate.platformScope)
    ? candidate.platformScope.map((p) => String(p).trim()).filter(Boolean)
    : [];
  const allowedMethods = Array.isArray(candidate.allowedConnectionMethods)
    ? candidate.allowedConnectionMethods.map((m) => String(m).trim()).filter(Boolean)
    : [];
  const permittedOperations = Array.isArray(candidate.permittedOperations)
    ? candidate.permittedOperations.map((o) => String(o).trim()).filter(Boolean)
    : [];

  if (!targetScope) errors.push('Authorization record must specify targetScope.');
  if (!authorizingIdentity) errors.push('Authorization record must specify authorizingIdentity.');
  if (!expiresAt) errors.push('Authorization record must specify an expiration timestamp.');
  if (platformScope.length === 0) errors.push('Authorization record must specify at least one platform family.');
  if (allowedMethods.length === 0) errors.push('Authorization record must specify at least one allowed connection method.');
  if (permittedOperations.length === 0) errors.push('Authorization record must specify at least one permitted operation.');

  // Reject any authorization record attempting to authorize prohibited mutating ops
  for (const op of permittedOperations) {
    if (isMutatingOrForbiddenOperation(op)) {
      return {
        valid: false,
        code: 'READ_ONLY_VIOLATION',
        errors: [
          `Authorization record lists prohibited operation '${op}'. Only read-only assessment operations are allowed.`,
        ],
      };
    }
  }

  if (errors.length > 0) {
    return {
      valid: false,
      code: 'INVALID_AUTHORIZATION_RECORD',
      errors,
    };
  }

  const now = request.now ?? new Date();
  const expiry = new Date(expiresAt);
  if (Number.isNaN(expiry.getTime())) {
    return {
      valid: false,
      code: 'INVALID_AUTHORIZATION_RECORD',
      errors: ['Authorization expiration timestamp is not a valid ISO-8601 date.'],
    };
  }
  if (expiry.getTime() <= now.getTime()) {
    return {
      valid: false,
      code: 'AUTHORIZATION_EXPIRED',
      errors: [`Infrastructure authorization expired at ${expiry.toISOString()}.`],
    };
  }

  const normalizedScope = normalizeScopeHost(targetScope);
  const normalizedTarget = normalizeScopeHost(request.targetHost);
  if (!normalizedScope || !normalizedTarget || normalizedScope !== normalizedTarget) {
    return {
      valid: false,
      code: 'AUTHORIZATION_TARGET_MISMATCH',
      errors: [
        `Target host does not match authorized scope '${targetScope}'. Silent scope expansion is prohibited.`,
      ],
    };
  }

  if (!platformScope.includes(request.platformFamily)) {
    return {
      valid: false,
      code: 'AUTHORIZATION_PLATFORM_MISMATCH',
      errors: [`Platform '${request.platformFamily}' is not authorized by this record.`],
    };
  }

  if (!allowedMethods.includes(request.connectionMethod)) {
    return {
      valid: false,
      code: 'AUTHORIZATION_METHOD_MISMATCH',
      errors: [`Connection method '${request.connectionMethod}' is not authorized by this record.`],
    };
  }

  if (!permittedOperations.includes(request.operation)) {
    return {
      valid: false,
      code: 'AUTHORIZATION_OPERATION_MISMATCH',
      errors: [`Operation '${request.operation}' is not permitted by this authorization record.`],
    };
  }

  return { valid: true, errors: [] };
}
