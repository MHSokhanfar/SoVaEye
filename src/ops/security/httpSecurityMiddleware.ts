/**
 * Stage 9K — Enterprise HTTP Security Middleware, Safe Source Path Resolution,
 * and Sanitized Global Error Handler.
 *
 * Security controls implemented:
 * - SEC-001: Express `trust proxy` configuration strictly driven by `SOVAEYE_TRUST_PROXY`.
 * - SEC-002: Global 4-argument Express error middleware preventing stack-trace,
 *   internal path, and raw HTML error disclosure on malformed JSON / payload errors / crashes.
 * - SEC-003: Symlink-resistant, realpath-confined source file path resolver for `/api/source/*`.
 * - SEC-004: Defense-in-depth HTTP security response headers (CSP, HSTS on HTTPS,
 *   X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CORP, X-Permitted-Cross-Domain-Policies).
 */

import fs from 'node:fs';
import path from 'node:path';
import type { ErrorRequestHandler, NextFunction, Request, Response } from 'express';
import {
  isTrustedProxyPeer,
  resolveForwardedProto,
} from '../../iam/rbacMiddleware';

export interface SecurityHeadersOptions {
  readonly isProduction: boolean;
  readonly env?: NodeJS.ProcessEnv;
}

export function buildDocumentContentSecurityPolicy(isProduction: boolean): string {
  const scriptSrc = isProduction ? "'self'" : "'self' 'unsafe-inline'";
  const connectSrc = isProduction ? "'self'" : "'self' ws: wss:";
  return [
    "default-src 'self'",
    `script-src ${scriptSrc}`,
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' data: https://fonts.gstatic.com",
    "img-src 'self' data: blob:",
    `connect-src ${connectSrc}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; ');
}

export const API_CONTENT_SECURITY_POLICY = "default-src 'none'; frame-ancestors 'none'";

export function isHttpsRequest(
  req: Request,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  const peerTrusted = isTrustedProxyPeer(req, env);
  if (peerTrusted) {
    const forwardedProto = resolveForwardedProto(req, env);
    if (forwardedProto !== null) {
      return forwardedProto === 'https';
    }
  }
  return Boolean(req.secure);
}

export function applySecurityResponseHeaders(
  req: Request,
  res: Response,
  options: SecurityHeadersOptions
): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');

  if (isHttpsRequest(req, options.env)) {
    res.setHeader(
      'Strict-Transport-Security',
      'max-age=31536000; includeSubDomains'
    );
  }

  if (req.path.startsWith('/api/')) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Content-Security-Policy', API_CONTENT_SECURITY_POLICY);
  } else {
    res.setHeader(
      'Content-Security-Policy',
      buildDocumentContentSecurityPolicy(options.isProduction)
    );
  }
}

export function createSecurityHeadersMiddleware(
  options: SecurityHeadersOptions
): (req: Request, res: Response, next: NextFunction) => void {
  return (req, res, next) => {
    applySecurityResponseHeaders(req, res, options);
    next();
  };
}

export interface SafeSourcePathResult {
  readonly ok: boolean;
  readonly resolvedPath?: string;
  readonly statusCode?: 400 | 403 | 404;
  readonly code?: string;
  readonly error?: string;
}

/**
 * Resolves a relative file path inside `rootDir` with strict traversal, null-byte,
 * symlink (`lstatSync`), and canonical `realpathSync` containment checks (SEC-003).
 */
export function resolveSafeSourcePath(
  rootDir: string,
  relativePath: string
): SafeSourcePathResult {
  if (!relativePath || relativePath.includes('\0')) {
    return {
      ok: false,
      statusCode: 400,
      code: 'SOURCE_PATH_REQUIRED',
      error: 'A valid relative file path is required.',
    };
  }

  let canonicalRoot: string;
  try {
    canonicalRoot = fs.realpathSync(path.resolve(rootDir));
  } catch {
    return {
      ok: false,
      statusCode: 404,
      code: 'SOURCE_ROOT_UNAVAILABLE',
      error: 'Source directory is unavailable.',
    };
  }

  const candidate = path.resolve(canonicalRoot, relativePath);
  if (candidate !== canonicalRoot && !candidate.startsWith(canonicalRoot + path.sep)) {
    return {
      ok: false,
      statusCode: 403,
      code: 'SOURCE_PATH_FORBIDDEN',
      error: 'Access outside SoVaEye project directory is forbidden.',
    };
  }

  let lstat: fs.Stats;
  try {
    lstat = fs.lstatSync(candidate);
  } catch {
    return {
      ok: false,
      statusCode: 404,
      code: 'SOURCE_FILE_NOT_FOUND',
      error: 'File not found.',
    };
  }

  if (lstat.isSymbolicLink()) {
    return {
      ok: false,
      statusCode: 403,
      code: 'SOURCE_SYMLINK_FORBIDDEN',
      error: 'Symbolic links are not permitted in source file access.',
    };
  }

  if (!lstat.isFile()) {
    return {
      ok: false,
      statusCode: 404,
      code: 'SOURCE_FILE_NOT_FOUND',
      error: 'File not found.',
    };
  }

  let canonicalTarget: string;
  try {
    canonicalTarget = fs.realpathSync(candidate);
  } catch {
    return {
      ok: false,
      statusCode: 404,
      code: 'SOURCE_FILE_NOT_FOUND',
      error: 'File not found.',
    };
  }

  if (!canonicalTarget.startsWith(canonicalRoot + path.sep)) {
    return {
      ok: false,
      statusCode: 403,
      code: 'SOURCE_PATH_ESCAPE',
      error: 'Resolved file path escapes SoVaEye project directory.',
    };
  }

  return {
    ok: true,
    resolvedPath: canonicalTarget,
  };
}

/**
 * Global 4-argument Express error middleware (SEC-002).
 * Prevents Express default HTML stack-trace and internal file-path disclosure
 * on malformed JSON bodies, payload-too-large errors, and unexpected exceptions.
 */
export function createGlobalErrorHandler(): ErrorRequestHandler {
  return (err: unknown, req: Request, res: Response, next: NextFunction): void => {
    if (res.headersSent) {
      next(err);
      return;
    }

    const correlationId =
      typeof res.locals?.correlationId === 'string' && res.locals.correlationId
        ? res.locals.correlationId
        : undefined;

    const record = (err && typeof err === 'object' ? err : {}) as {
      type?: string;
      status?: number;
      statusCode?: number;
    };

    const status = Number(record.status ?? record.statusCode ?? 0);
    const isJsonSyntaxError =
      record.type === 'entity.parse.failed' ||
      (err instanceof SyntaxError && status === 400);
    const isPayloadTooLarge =
      record.type === 'entity.too.large' || status === 413;

    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Security-Policy', API_CONTENT_SECURITY_POLICY);
    }

    if (isJsonSyntaxError) {
      res.status(400).json({
        error: 'Malformed JSON request payload.',
        code: 'INVALID_JSON_BODY',
        ...(correlationId ? { correlationId } : {}),
      });
      return;
    }

    if (isPayloadTooLarge) {
      res.status(413).json({
        error: 'Request payload exceeds the maximum allowed size.',
        code: 'PAYLOAD_TOO_LARGE',
        ...(correlationId ? { correlationId } : {}),
      });
      return;
    }

    res.status(500).json({
      error: 'An internal server error occurred.',
      code: 'INTERNAL_SERVER_ERROR',
      ...(correlationId ? { correlationId } : {}),
    });
  };
}
