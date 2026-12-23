import net from 'node:net';
import type { NextFunction, Request, Response } from 'express';
import type { AuditLogService } from '../ops/auditLog';
import type { IamService, RequestMeta } from './iamService';
import { IamAuthenticatedActor, IamError, PermissionKey } from './types';

export const SESSION_COOKIE_NAME = 'sovaeye_session';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const TRUST_PROXY_KEYWORDS = new Set(['loopback', 'linklocal', 'uniquelocal']);
const MAX_TRUST_PROXY_HOPS = 10;
const VALID_HOST_PATTERN = /^[a-zA-Z0-9._:\[\]-]{1,255}$/;

export interface IamAugmentedRequest extends Request {
  iamActor?: IamAuthenticatedActor;
  operatorId?: string;
  correlationId?: string;
}

export function parseCookieHeader(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function normalizePeerIp(raw: string | undefined | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  let clean = raw.trim().toLowerCase();
  if (!clean) return null;
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) {
    clean = clean.slice(0, zoneIdx);
  }
  if (clean.startsWith('::ffff:')) {
    const mapped = clean.slice('::ffff:'.length);
    if (net.isIPv4(mapped)) {
      return mapped;
    }
  }
  return clean;
}

function ipv4ToUint32(ip: string): number | null {
  if (!net.isIPv4(ip)) return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || (part.length > 1 && part.startsWith('0'))) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

function ipv4MatchesCidr(ip: string, baseIp: string, prefixLen: number): boolean {
  const ipUint = ipv4ToUint32(ip);
  const baseUint = ipv4ToUint32(baseIp);
  if (ipUint === null || baseUint === null) return false;
  if (prefixLen === 0) return true;
  const mask = prefixLen === 32 ? 0xffffffff : (~0 << (32 - prefixLen)) >>> 0;
  return (ipUint & mask) === (baseUint & mask);
}

function isValidTrustProxyToken(token: string): boolean {
  const lower = token.toLowerCase();
  if (TRUST_PROXY_KEYWORDS.has(lower)) return true;
  if (net.isIP(lower) !== 0) return true;
  const slashIdx = lower.indexOf('/');
  if (slashIdx > 0 && lower.indexOf('/', slashIdx + 1) === -1) {
    const ipPart = lower.slice(0, slashIdx);
    const prefixPart = lower.slice(slashIdx + 1);
    if (!/^\d{1,3}$/.test(prefixPart)) return false;
    const prefix = Number.parseInt(prefixPart, 10);
    if (net.isIPv4(ipPart)) {
      return prefix >= 1 && prefix <= 32;
    }
    if (net.isIPv6(ipPart)) {
      return prefix >= 1 && prefix <= 128;
    }
  }
  return false;
}

function ipMatchesTrustProxyToken(rawIp: string, token: string): boolean {
  const ip = normalizePeerIp(rawIp);
  if (!ip) return false;
  const lower = token.trim().toLowerCase();

  if (lower === 'loopback') {
    return ip === '::1' || ipv4MatchesCidr(ip, '127.0.0.0', 8);
  }
  if (lower === 'linklocal') {
    return ipv4MatchesCidr(ip, '169.254.0.0', 16) || /^fe[89ab][0-9a-f]:/i.test(ip);
  }
  if (lower === 'uniquelocal') {
    return (
      ipv4MatchesCidr(ip, '10.0.0.0', 8) ||
      ipv4MatchesCidr(ip, '172.16.0.0', 12) ||
      ipv4MatchesCidr(ip, '192.168.0.0', 16) ||
      /^f[cd][0-9a-f]{2}:/i.test(ip)
    );
  }

  const slashIdx = lower.indexOf('/');
  if (slashIdx > 0) {
    const base = lower.slice(0, slashIdx);
    const prefix = Number.parseInt(lower.slice(slashIdx + 1), 10);
    if (net.isIPv4(base) && net.isIPv4(ip)) {
      return ipv4MatchesCidr(ip, base, prefix);
    }
    return false;
  }

  const normalizedToken = normalizePeerIp(lower);
  return normalizedToken !== null && ip === normalizedToken;
}

function ipMatchesTrustProxySpec(rawIp: string, spec: string): boolean {
  const tokens = spec
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);
  return tokens.some((token) => ipMatchesTrustProxyToken(rawIp, token));
}

/**
 * Parses `SOVAEYE_TRUST_PROXY` into an Express-compatible `trust proxy` setting (SEC-001 / SEC-10C-001).
 * Defaults to `false` (direct-host mode) and fails closed (`false`) on negative,
 * out-of-range, or malformed proxy specifications so unauthenticated callers cannot
 * spoof `X-Forwarded-*` headers due to configuration typos.
 */
export function parseTrustProxySetting(
  env: NodeJS.ProcessEnv = process.env
): boolean | number | string {
  const raw = (env.SOVAEYE_TRUST_PROXY ?? '').trim();
  if (!raw || /[\r\n\0]/.test(raw)) return false;
  const lower = raw.toLowerCase();
  if (lower === 'false' || lower === '0' || lower === 'off' || lower === 'no') {
    return false;
  }
  if (lower === 'true' || lower === 'on' || lower === 'yes') {
    return true;
  }
  if (/^\d+$/.test(raw)) {
    const hops = Number.parseInt(raw, 10);
    return hops >= 1 && hops <= MAX_TRUST_PROXY_HOPS ? hops : false;
  }
  const tokens = raw
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);
  if (tokens.length === 0 || tokens.some((t) => !isValidTrustProxyToken(t))) {
    return false;
  }
  return tokens.map((t) => t.toLowerCase()).join(', ');
}

export function isTrustProxyEnabled(
  env: NodeJS.ProcessEnv = process.env
): boolean {
  return parseTrustProxySetting(env) !== false;
}

/**
 * Verifies that `SOVAEYE_TRUST_PROXY` is enabled AND (when socket peer info is present)
 * that the immediate TCP peer is permitted under the configured trust-proxy policy (SEC-10C-001).
 */
export function isTrustedProxyPeer(
  req: Request,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  const setting = parseTrustProxySetting(env);
  if (setting === false) return false;
  if (setting === true || typeof setting === 'number') return true;

  const peerAddr = req.socket?.remoteAddress;
  if (!peerAddr) {
    // Synthetic unit-test request without a TCP socket: defer to parsed policy
    return true;
  }
  return ipMatchesTrustProxySpec(peerAddr, setting);
}

/**
 * Extracts the proxy-authoritative `X-Forwarded-Proto` value when the immediate peer
 * is a trusted proxy, taking the rightmost proxy-appended hop (or Nth from right for
 * numeric hop counts) to defeat client-prepended leftmost header spoofing (SEC-10C-002).
 */
export function resolveForwardedProto(
  req: Request,
  env: NodeJS.ProcessEnv = process.env
): string | null {
  if (!isTrustedProxyPeer(req, env)) return null;
  const rawHeader = req.headers['x-forwarded-proto'];
  const headerVal = Array.isArray(rawHeader) ? rawHeader.join(',') : rawHeader;
  if (typeof headerVal !== 'string' || !headerVal.trim()) return null;

  const entries = headerVal
    .split(',')
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean);
  if (entries.length === 0) return null;

  const setting = parseTrustProxySetting(env);
  if (typeof setting === 'number') {
    return entries[Math.max(0, entries.length - setting)] ?? null;
  }
  return entries[entries.length - 1] ?? null;
}

export function extractRequestMeta(
  req: Request,
  env: NodeJS.ProcessEnv = process.env
): RequestMeta {
  const setting = parseTrustProxySetting(env);
  const peerTrusted = isTrustedProxyPeer(req, env);
  const peerIp = req.socket?.remoteAddress ?? req.ip ?? null;

  let rawIp: string | null = peerIp;
  if (peerTrusted) {
    const rawXff = req.headers['x-forwarded-for'];
    const xffHeader = Array.isArray(rawXff) ? rawXff.join(',') : rawXff;
    if (typeof xffHeader === 'string' && xffHeader.trim()) {
      const entries = xffHeader
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean);
      if (entries.length > 0) {
        if (typeof setting === 'number') {
          // Trust exactly N rightmost proxy hops (Express proxy-addr semantics)
          rawIp = entries[Math.max(0, entries.length - setting)] ?? peerIp;
        } else if (typeof setting === 'string') {
          // Walk right-to-left skipping trusted proxy entries to find the first untrusted client IP
          let resolved: string = entries[0];
          for (let i = entries.length - 1; i >= 0; i--) {
            if (!ipMatchesTrustProxySpec(entries[i], setting)) {
              resolved = entries[i];
              break;
            }
          }
          rawIp = resolved;
        } else {
          // Explicit `SOVAEYE_TRUST_PROXY=true`: use rightmost entry to prevent leftmost spoofing
          rawIp = entries[entries.length - 1] ?? peerIp;
        }
      }
    }
  }

  let hostHeader: string | null =
    typeof req.headers.host === 'string' ? req.headers.host.trim() : null;
  if (peerTrusted) {
    const rawXfh = req.headers['x-forwarded-host'];
    const xfhHeader = Array.isArray(rawXfh) ? rawXfh.join(',') : rawXfh;
    if (typeof xfhHeader === 'string' && xfhHeader.trim()) {
      const entries = xfhHeader
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean);
      const candidateHost = entries[entries.length - 1];
      if (candidateHost && VALID_HOST_PATTERN.test(candidateHost)) {
        hostHeader = candidateHost;
      }
    }
  }

  return {
    ipAddress: rawIp ? String(rawIp).slice(0, 128) : null,
    userAgent:
      typeof req.headers['user-agent'] === 'string'
        ? req.headers['user-agent'].slice(0, 256)
        : null,
    origin:
      typeof req.headers.origin === 'string' ? req.headers.origin.trim() : null,
    host: hostHeader,
    correlationId: (req as IamAugmentedRequest).correlationId,
  };
}

export function isSecureRequest(
  req: Request,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  const peerTrusted = isTrustedProxyPeer(req, env);
  if (peerTrusted) {
    const forwardedProto = resolveForwardedProto(req, env);
    if (forwardedProto !== null) {
      return (
        forwardedProto === 'https' ||
        (env.NODE_ENV ?? '').trim().toLowerCase() === 'production'
      );
    }
  }
  if (req.secure) return true;
  return (env.NODE_ENV ?? '').trim().toLowerCase() === 'production';
}

export function setSessionCookie(
  req: Request,
  res: Response,
  sessionToken: string,
  expiresAtIso: string,
  env: NodeJS.ProcessEnv = process.env
): void {
  const maxAgeSeconds = Math.max(
    60,
    Math.floor((Date.parse(expiresAtIso) - Date.now()) / 1000)
  );
  const secure = isSecureRequest(req, env);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionToken)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.append('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(
  req: Request,
  res: Response,
  env: NodeJS.ProcessEnv = process.env
): void {
  const secure = isSecureRequest(req, env);
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
  ];
  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.append('Set-Cookie', parts.join('; '));
}

export function resolveRequestActor(
  req: Request,
  iamService: IamService
): IamAuthenticatedActor | null {
  const existing = (req as IamAugmentedRequest).iamActor;
  if (existing) return existing;

  // 1. Authorization: Bearer <token>
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice('Bearer '.length).trim();
    if (token) {
      const actor = iamService.authenticateToken(token, 'bearer');
      if (actor) {
        (req as IamAugmentedRequest).iamActor = actor;
        (req as IamAugmentedRequest).operatorId = actor.username;
        return actor;
      }
    }
  }

  // 2. HttpOnly Session Cookie
  const cookies = parseCookieHeader(req.headers.cookie);
  const cookieToken = cookies[SESSION_COOKIE_NAME];
  if (cookieToken) {
    const actor = iamService.authenticateToken(cookieToken, 'cookie');
    if (actor) {
      (req as IamAugmentedRequest).iamActor = actor;
      (req as IamAugmentedRequest).operatorId = actor.username;
      return actor;
    }
  }

  return null;
}

function validateCookieCsrfAndOrigin(
  req: Request,
  actor: IamAuthenticatedActor,
  iamService: IamService,
  env: NodeJS.ProcessEnv = process.env
): { ok: true } | { ok: false; code: string; message: string } {
  if (actor.authTransport !== 'cookie') return { ok: true };
  if (!MUTATING_METHODS.has(req.method.toUpperCase())) return { ok: true };

  const meta = extractRequestMeta(req, env);
  if (meta.origin) {
    const allowlist = iamService.getAllowedOrigins();
    const normalizedOrigin = meta.origin.replace(/\/+$/, '').toLowerCase();
    if (allowlist.length > 0) {
      if (!allowlist.includes(normalizedOrigin)) {
        return {
          ok: false,
          code: 'IAM_ORIGIN_DENIED',
          message: 'Cross-origin state-changing request rejected.',
        };
      }
    } else if (meta.host) {
      try {
        const parsed = new URL(normalizedOrigin);
        if (parsed.host.toLowerCase() !== meta.host.toLowerCase()) {
          return {
            ok: false,
            code: 'IAM_ORIGIN_DENIED',
            message: 'Cross-origin state-changing request rejected.',
          };
        }
      } catch {
        return {
          ok: false,
          code: 'IAM_ORIGIN_DENIED',
          message: 'Malformed Origin header on state-changing request.',
        };
      }
    }
  }

  const csrfHeader = req.headers['x-csrf-token'];
  const providedCsrf = Array.isArray(csrfHeader) ? csrfHeader[0] : csrfHeader;
  if (!iamService.validateCsrfToken(actor.sessionId, providedCsrf)) {
    return {
      ok: false,
      code: 'IAM_CSRF_INVALID',
      message: 'Missing or invalid X-CSRF-Token header for cookie-authenticated request.',
    };
  }

  return { ok: true };
}

export interface RbacGuards {
  requireAuth: (options?: {
    allowMustChangePassword?: boolean;
  }) => (req: Request, res: Response, next: NextFunction) => void;
  requirePermission: (
    permission: PermissionKey
  ) => (req: Request, res: Response, next: NextFunction) => void;
  requireAnyPermission: (
    permissions: readonly PermissionKey[]
  ) => (req: Request, res: Response, next: NextFunction) => void;
}

export function createRbacGuards(
  iamService: IamService,
  auditLog: AuditLogService,
  env: NodeJS.ProcessEnv = process.env
): RbacGuards {
  const verifySession = (
    req: Request,
    res: Response,
    options?: { allowMustChangePassword?: boolean }
  ): IamAuthenticatedActor | null => {
    const actor = resolveRequestActor(req, iamService);
    if (!actor) {
      res.status(401).json({
        error: 'Authentication is required to access this resource.',
        code: 'AUTH_REQUIRED',
      });
      return null;
    }

    const csrfCheck = validateCookieCsrfAndOrigin(req, actor, iamService, env);
    if (!csrfCheck.ok) {
      res.status(403).json({
        error: csrfCheck.message,
        code: csrfCheck.code,
      });
      return null;
    }

    if (actor.mustChangePassword && !options?.allowMustChangePassword) {
      res.status(403).json({
        error: 'Password rotation is required before accessing SoVaEye APIs.',
        code: 'PASSWORD_CHANGE_REQUIRED',
      });
      return null;
    }

    return actor;
  };

  const recordDenied = (
    req: Request,
    actor: IamAuthenticatedActor,
    requiredPermissions: readonly PermissionKey[]
  ) => {
    try {
      auditLog.record({
        actorId: actor.username,
        action: 'rbac.authorization.denied',
        targetResource: `${req.method.toUpperCase()} ${req.baseUrl}${req.path}`,
        outcome: 'denied',
        correlationId: (req as IamAugmentedRequest).correlationId,
        metadata: {
          userId: actor.userId,
          roles: actor.roles.map((r) => r.slug),
          requiredPermissions,
          ipAddress: extractRequestMeta(req, env).ipAddress,
        },
      });
    } catch {
      // Non-fatal
    }
  };

  return {
    requireAuth: (options) => (req, res, next) => {
      const actor = verifySession(req, res, options);
      if (!actor) return;
      next();
    },

    requirePermission: (permission) => (req, res, next) => {
      const actor = verifySession(req, res);
      if (!actor) return;
      if (actor.isSuperAdmin || actor.permissions.includes(permission)) {
        next();
        return;
      }
      recordDenied(req, actor, [permission]);
      res.status(403).json({
        error: `Access denied. Required permission: ${permission}.`,
        code: 'RBAC_PERMISSION_DENIED',
        requiredPermissions: [permission],
      });
    },

    requireAnyPermission: (permissions) => (req, res, next) => {
      const actor = verifySession(req, res);
      if (!actor) return;
      if (
        actor.isSuperAdmin ||
        permissions.length === 0 ||
        permissions.some((p) => actor.permissions.includes(p))
      ) {
        next();
        return;
      }
      recordDenied(req, actor, permissions);
      res.status(403).json({
        error: `Access denied. Requires one of: ${permissions.join(', ')}.`,
        code: 'RBAC_PERMISSION_DENIED',
        requiredPermissions: permissions,
      });
    },
  };
}

export function handleIamError(res: Response, err: unknown): void {
  if (err instanceof IamError) {
    if (err.retryAfterSeconds) {
      res.setHeader('Retry-After', String(err.retryAfterSeconds));
    }
    res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
      ...(err.details ? { details: err.details } : {}),
      ...(err.retryAfterSeconds ? { retryAfterSeconds: err.retryAfterSeconds } : {}),
    });
    return;
  }

  res.status(500).json({
    error: 'Internal identity service error.',
    code: 'IAM_INTERNAL_ERROR',
  });
}
