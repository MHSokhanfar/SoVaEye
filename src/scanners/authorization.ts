import type { AssessmentProfile, ScheduledAuthorizationRecord } from '../types/sovaeye.ts';

export interface ScheduledAuthorizationValidationResult {
  valid: boolean;
  code?:
    | 'SCHEDULED_AUTHORIZATION_REQUIRED'
    | 'INVALID_AUTHORIZATION_RECORD'
    | 'AUTHORIZATION_EXPIRED'
    | 'AUTHORIZATION_SCOPE_MISMATCH'
    | 'AUTHORIZATION_PROFILE_MISMATCH'
    | 'AUTHORIZATION_MODULE_MISMATCH';
  errors: string[];
}

function normalizeScopeTarget(raw: string): { hostname: string; pathPrefix: string } | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const parsed = new URL(withScheme);
    if (!parsed.hostname) return null;
    const pathPrefix =
      parsed.pathname && parsed.pathname !== '/'
        ? parsed.pathname.replace(/\/+$/, '')
        : '';
    return {
      hostname: parsed.hostname.toLowerCase(),
      pathPrefix,
    };
  } catch {
    return null;
  }
}

/**
 * Validates an explicit ScheduledAuthorizationRecord against the requested
 * target URL, assessment profile, resolved executable modules, and current time.
 * Missing, expired, malformed, or mismatched records always block execution.
 */
export function validateScheduledAuthorization(
  record: unknown,
  request: {
    targetUrl: string;
    profile: AssessmentProfile;
    requestedModuleIds: readonly string[];
    now?: Date;
  }
): ScheduledAuthorizationValidationResult {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    return {
      valid: false,
      code: 'SCHEDULED_AUTHORIZATION_REQUIRED',
      errors: [
        'Scheduled execution requires an explicit authorization record created by an authorized user.',
      ],
    };
  }

  const candidate = record as Partial<ScheduledAuthorizationRecord>;
  const errors: string[] = [];

  const targetScope = String(candidate.targetScope ?? '').trim();
  const organizationOrProject = String(candidate.organizationOrProject ?? '').trim();
  const authorizingUser = String(candidate.authorizingUser ?? '').trim();
  const expiresAt = String(candidate.expiresAt ?? '').trim();
  const allowedProfile = candidate.allowedProfile;
  const permittedModules = Array.isArray(candidate.permittedModules)
    ? candidate.permittedModules.map((m) => String(m).trim()).filter(Boolean)
    : [];

  if (!targetScope) errors.push('Authorization record must specify target scope.');
  if (!organizationOrProject) {
    errors.push('Authorization record must identify an authorized organization or project.');
  }
  if (!authorizingUser) {
    errors.push('Authorization record must identify the authorizing user.');
  }
  if (allowedProfile !== 'passive' && allowedProfile !== 'standard') {
    errors.push("Authorization record must specify an allowed profile ('passive' or 'standard').");
  }
  if (!expiresAt) {
    errors.push('Authorization record must specify an expiration timestamp.');
  }
  if (permittedModules.length === 0) {
    errors.push('Authorization record must list at least one permitted assessment module.');
  }

  if (errors.length > 0) {
    return {
      valid: false,
      code: 'INVALID_AUTHORIZATION_RECORD',
      errors,
    };
  }

  const now = request.now ?? new Date();
  const expiryDate = new Date(expiresAt);
  if (Number.isNaN(expiryDate.getTime())) {
    return {
      valid: false,
      code: 'INVALID_AUTHORIZATION_RECORD',
      errors: ['Authorization record expiration timestamp is not a valid ISO-8601 date.'],
    };
  }
  if (expiryDate.getTime() <= now.getTime()) {
    return {
      valid: false,
      code: 'AUTHORIZATION_EXPIRED',
      errors: [
        `Scheduled authorization record expired at ${expiryDate.toISOString()}. Create or renew an explicit authorization record before running scheduled assessments.`,
      ],
    };
  }

  const parsedScope = normalizeScopeTarget(targetScope);
  const parsedTarget = normalizeScopeTarget(request.targetUrl);
  if (!parsedScope || !parsedTarget) {
    return {
      valid: false,
      code: 'AUTHORIZATION_SCOPE_MISMATCH',
      errors: ['Unable to verify target URL against authorization record target scope.'],
    };
  }

  const hostnameMatches = parsedTarget.hostname === parsedScope.hostname;
  const pathMatches =
    !parsedScope.pathPrefix ||
    parsedTarget.pathPrefix === parsedScope.pathPrefix ||
    parsedTarget.pathPrefix.startsWith(`${parsedScope.pathPrefix}/`);

  if (!hostnameMatches || !pathMatches) {
    return {
      valid: false,
      code: 'AUTHORIZATION_SCOPE_MISMATCH',
      errors: [
        `Target '${request.targetUrl}' does not match authorized scope '${targetScope}'.`,
      ],
    };
  }

  if (request.profile !== allowedProfile) {
    return {
      valid: false,
      code: 'AUTHORIZATION_PROFILE_MISMATCH',
      errors: [
        `Requested assessment profile '${request.profile}' does not match authorized profile '${allowedProfile}'.`,
      ],
    };
  }

  const permittedSet = new Set(permittedModules);
  const unpermitted = request.requestedModuleIds.filter((id) => !permittedSet.has(id));
  if (unpermitted.length > 0) {
    return {
      valid: false,
      code: 'AUTHORIZATION_MODULE_MISMATCH',
      errors: [
        `Enabled module(s) [${unpermitted.join(', ')}] are not permitted by the scheduled authorization record.`,
      ],
    };
  }

  if (request.requestedModuleIds.length === 0) {
    return {
      valid: false,
      code: 'AUTHORIZATION_MODULE_MISMATCH',
      errors: ['No permitted executable modules are enabled for this scheduled assessment.'],
    };
  }

  return { valid: true, errors: [] };
}
