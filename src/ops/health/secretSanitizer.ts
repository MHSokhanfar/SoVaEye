/**
 * Stage 9J — Deep Secret & Sensitive Material Sanitizer for Self-Health Diagnostics.
 *
 * Guarantees that no API keys, Bearer tokens, Slack/Splunk tokens, master keys,
 * passwords, session cookies, private keys, or sensitive HTTP headers ever appear
 * in diagnostic findings, measured values, API responses, or SQLite persistence.
 */

const SENSITIVE_KEY_PATTERN =
  /(secret|password|passwd|pwd|token|api[_-]?key|master[_-]?key|private[_-]?key|authorization|cookie|credential|webhook[_-]?url|passphrase|salt|hash|ciphertext|auth[_-]?tag|nonce|iv)/i;

const SECRET_VALUE_PATTERNS: readonly RegExp[] = [
  /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{12,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{16,}\b/g,
  /https?:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{12,}/gi,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /\b[a-z]+:\/\/[^/\s:@]+:[^/\s@]+@[^\s]+/gi,
  /\b(?:api[_-]?key|token|password|secret|auth)\s*[:=]\s*['"]?[A-Za-z0-9._~+/=-]{8,}['"]?/gi,
  /\b[0-9a-f]{64}\b/gi,
];

export function redactDiagnosticString(raw: string, maxLength = 400): string {
  if (typeof raw !== 'string') return '';
  let out = raw;
  for (const pattern of SECRET_VALUE_PATTERNS) {
    out = out.replace(pattern, '[REDACTED]');
  }
  out = out.replace(/[\r\n\t]+/g, ' ').trim();
  if (out.length > maxLength) {
    return `${out.slice(0, maxLength - 1)}…`;
  }
  return out;
}

export function sanitizeDiagnosticObject(
  value: unknown,
  depth = 0,
  maxDepth = 4
): unknown {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean' || typeof value === 'number') {
    return Number.isFinite(value as number) || typeof value === 'boolean' ? value : null;
  }
  if (typeof value === 'string') {
    return redactDiagnosticString(value, 320);
  }
  if (depth >= maxDepth) {
    return '[TRUNCATED]';
  }
  if (Array.isArray(value)) {
    return value.slice(0, 25).map((item) => sanitizeDiagnosticObject(item, depth + 1, maxDepth));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    const entries = Object.entries(value as Record<string, unknown>).slice(0, 40);
    for (const [k, v] of entries) {
      if (SENSITIVE_KEY_PATTERN.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeDiagnosticObject(v, depth + 1, maxDepth);
      }
    }
    return out;
  }
  return redactDiagnosticString(String(value), 160);
}

export function sanitizeMeasuredValues(
  values: Record<string, string | number | boolean | null | undefined> | undefined
): Record<string, string | number | boolean | null> {
  if (!values || typeof values !== 'object') return {};
  const out: Record<string, string | number | boolean | null> = {};
  for (const [k, v] of Object.entries(values).slice(0, 32)) {
    if (v === undefined) continue;
    if (SENSITIVE_KEY_PATTERN.test(k)) {
      out[k] = '[REDACTED]';
    } else if (typeof v === 'string') {
      out[k] = redactDiagnosticString(v, 180);
    } else if (typeof v === 'number') {
      out[k] = Number.isFinite(v) ? v : null;
    } else if (typeof v === 'boolean' || v === null) {
      out[k] = v;
    } else {
      out[k] = null;
    }
  }
  return out;
}

export function sanitizeErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err ?? 'Unknown error');
  return redactDiagnosticString(raw, 220) || 'Unexpected health check failure';
}
