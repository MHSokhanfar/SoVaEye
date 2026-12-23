import type { ValidatedHttpResponse } from '../types.ts';

export interface ParsedSetCookie {
  readonly raw: string;
  readonly name: string;
  readonly hasValue: boolean;
  readonly secure: boolean;
  readonly httpOnly: boolean;
  readonly sameSite: string | null;
  readonly domain: string | null;
  readonly path: string | null;
  readonly maxAge: number | null;
  readonly expires: string | null;
  readonly isSessionLike: boolean;
}

const SESSION_COOKIE_NAME_PATTERN =
  /(^|[._-])(sess(ion)?(id)?|sid|jsessionid|phpsessid|aspsessionid|asp\.net_sessionid|auth|token|jwt|access|refresh|id_token|connect\.sid|laravel_session|csrf|xsrf|remember)([._-]|$)/i;

/**
 * Splits a combined Set-Cookie header string safely without breaking on commas
 * inside Expires=Day, DD Mon YYYY HH:MM:SS GMT date attributes.
 */
export function splitSetCookieHeader(combined: string): string[] {
  const result: string[] = [];
  let start = 0;
  let inExpires = false;

  for (let i = 0; i < combined.length; i++) {
    const ch = combined[i];
    if (!inExpires && combined.slice(i, i + 8).toLowerCase() === 'expires=') {
      inExpires = true;
      i += 7;
      continue;
    }
    if (inExpires && ch === ';') {
      inExpires = false;
      continue;
    }
    if (!inExpires && ch === ',') {
      // Only split if the next segment looks like a cookie name=value pair
      const rest = combined.slice(i + 1);
      if (/^\s*[^=;\s]+=/.test(rest)) {
        const piece = combined.slice(start, i).trim();
        if (piece) result.push(piece);
        start = i + 1;
      }
    }
  }
  const tail = combined.slice(start).trim();
  if (tail) result.push(tail);
  return result;
}

export function extractRawSetCookieHeaders(response: ValidatedHttpResponse): string[] {
  if (Array.isArray(response.setCookieHeaders) && response.setCookieHeaders.length > 0) {
    return response.setCookieHeaders.map((h) => String(h).trim()).filter(Boolean);
  }
  const combined = response.headers['set-cookie'];
  if (!combined || !combined.trim()) return [];
  return splitSetCookieHeader(combined);
}

export function parseSetCookie(rawHeader: string): ParsedSetCookie | null {
  const trimmed = rawHeader.trim();
  if (!trimmed) return null;

  const parts = trimmed.split(';').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return null;

  const first = parts[0];
  const eqIdx = first.indexOf('=');
  if (eqIdx <= 0) return null;

  const name = first.slice(0, eqIdx).trim();
  const value = first.slice(eqIdx + 1).trim();
  if (!name) return null;

  let secure = false;
  let httpOnly = false;
  let sameSite: string | null = null;
  let domain: string | null = null;
  let path: string | null = null;
  let maxAge: number | null = null;
  let expires: string | null = null;

  for (const attr of parts.slice(1)) {
    const aEq = attr.indexOf('=');
    const attrName = (aEq === -1 ? attr : attr.slice(0, aEq)).trim().toLowerCase();
    const attrVal = aEq === -1 ? '' : attr.slice(aEq + 1).trim();

    if (attrName === 'secure') secure = true;
    else if (attrName === 'httponly') httpOnly = true;
    else if (attrName === 'samesite') sameSite = attrVal || null;
    else if (attrName === 'domain') domain = attrVal || null;
    else if (attrName === 'path') path = attrVal || null;
    else if (attrName === 'expires') expires = attrVal || null;
    else if (attrName === 'max-age') {
      const n = Number(attrVal);
      if (Number.isFinite(n)) maxAge = n;
    }
  }

  return {
    raw: trimmed,
    name,
    hasValue: value.length > 0,
    secure,
    httpOnly,
    sameSite,
    domain,
    path,
    maxAge,
    expires,
    isSessionLike: SESSION_COOKIE_NAME_PATTERN.test(name),
  };
}
