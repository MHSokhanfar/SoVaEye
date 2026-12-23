import net from 'node:net';
import { redactSecretString } from '../../infrastructure/credentialManager.ts';
import { stripIpBracketsAndZone } from '../../network/safeHttpClient.ts';
import { SlackIntegrationError } from './types.ts';

/**
 * Authorized Slack Incoming Webhook hostnames.
 * Arbitrary third-party hosts, IP literals, loopback, and private/metadata hosts are strictly prohibited.
 */
export const ALLOWED_SLACK_WEBHOOK_HOSTS: ReadonlySet<string> = new Set([
  'hooks.slack.com',
]);

/**
 * Official Slack Incoming Webhook path structure:
 * `/services/T<workspace>/B<app_or_bot>/<secret_token>`
 */
const SLACK_WEBHOOK_PATH_PATTERN =
  /^\/services\/T[A-Z0-9]{6,32}\/B[A-Z0-9]{6,32}\/[A-Za-z0-9]{16,128}$/;

export const SLACK_LOGICAL_DEST_PREFIX = 'slack-integration://' as const;

export interface ValidatedSlackWebhookUrl {
  readonly canonicalUrl: string;
  readonly hostname: string;
  readonly maskedHint: string;
}

export function buildSlackLogicalDestination(integrationId: string): string {
  return `${SLACK_LOGICAL_DEST_PREFIX}${integrationId}`;
}

export function parseSlackLogicalDestination(destinationUrl: string): string | null {
  if (typeof destinationUrl !== 'string') return null;
  if (!destinationUrl.startsWith(SLACK_LOGICAL_DEST_PREFIX)) return null;
  const id = destinationUrl.slice(SLACK_LOGICAL_DEST_PREFIX.length).trim();
  if (!/^slk_[a-f0-9]{16,64}$/i.test(id)) return null;
  return id;
}

export function buildSlackSecretAad(integrationId: string): string {
  return `slack_integration:${integrationId}:slack_incoming_webhook`;
}

/**
 * Produces a non-reversible masked display hint for a Slack Incoming Webhook URL.
 * Hides workspace ID, bot/channel segment, and full secret token — retaining only
 * the last 4 characters of the final secret path segment for operator identification.
 */
export function maskSlackWebhookUrl(rawUrl: string): string {
  const trimmed = (rawUrl ?? '').trim();
  try {
    const parsed = new URL(trimmed);
    const segments = parsed.pathname.split('/').filter(Boolean);
    const lastSegment = segments[segments.length - 1] ?? '';
    const tail = lastSegment.length >= 4 ? lastSegment.slice(-4) : '••••';
    return `https://${parsed.hostname.toLowerCase()}/services/••••${tail}`;
  } catch {
    return 'https://hooks.slack.com/services/••••••••';
  }
}

/**
 * Scrubs any known or pattern-matched Slack webhook URL from error strings or logs.
 */
export function scrubSlackSecrets(
  rawMessage: string,
  knownWebhookUrl?: string | null
): string {
  const secrets = knownWebhookUrl ? [knownWebhookUrl] : [];
  let cleaned = redactSecretString(rawMessage, secrets);
  cleaned = cleaned.replace(
    /https?:\/\/hooks\.slack(?:-gov)?\.com\/services\/[^\s'"`<>)]+/gi,
    '[REDACTED_SLACK_WEBHOOK_URL]'
  );
  return cleaned;
}

/**
 * Strictly validates a Slack Incoming Webhook URL:
 * - HTTPS only (plaintext HTTP and non-HTTP schemes rejected)
 * - No control characters, max length 512
 * - No embedded username/password, no URL fragments, no query strings
 * - No custom TCP port (standard HTTPS 443 only)
 * - No IP literals
 * - Host must be strictly `hooks.slack.com`
 * - Path must match `/services/T.../B.../<token>`
 */
export function validateSlackWebhookUrl(
  rawUrl: unknown
): ValidatedSlackWebhookUrl {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_URL_REQUIRED',
      400,
      'A Slack Incoming Webhook URL is required.'
    );
  }

  const trimmed = rawUrl.trim();
  if (trimmed.length > 512) {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_URL_INVALID',
      400,
      'Slack webhook URL exceeds maximum allowed length (512 characters).'
    );
  }

  if (/[\r\n\0\s]/.test(trimmed)) {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_URL_INVALID',
      400,
      'Slack webhook URL must not contain whitespace or control characters.'
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_URL_INVALID',
      400,
      'Slack webhook URL is malformed.'
    );
  }

  if (parsed.protocol !== 'https:') {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_HTTPS_REQUIRED',
      400,
      'Slack Incoming Webhook URLs must use https://.'
    );
  }

  if (parsed.username || parsed.password) {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_URL_INVALID',
      400,
      'Embedded URL credentials are prohibited in Slack webhook URLs.'
    );
  }

  if (parsed.hash || parsed.search) {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_URL_INVALID',
      400,
      'Slack Incoming Webhook URLs must not contain query parameters or fragments.'
    );
  }

  if (parsed.port && parsed.port !== '443') {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_DESTINATION_REJECTED',
      403,
      'Custom ports are not permitted for Slack Incoming Webhook destinations.'
    );
  }

  const hostname = stripIpBracketsAndZone(parsed.hostname).replace(/\.+$/, '');
  if (!hostname || net.isIP(hostname) !== 0) {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_DESTINATION_REJECTED',
      403,
      'Raw IP addresses are prohibited for Slack Incoming Webhook destinations.'
    );
  }

  if (!ALLOWED_SLACK_WEBHOOK_HOSTS.has(hostname)) {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_DESTINATION_REJECTED',
      403,
      'Webhook destination host is not an authorized Slack Incoming Webhook endpoint (only hooks.slack.com is permitted).'
    );
  }

  if (!SLACK_WEBHOOK_PATH_PATTERN.test(parsed.pathname)) {
    throw new SlackIntegrationError(
      'SLACK_WEBHOOK_URL_INVALID',
      400,
      'Slack webhook URL path must match the Incoming Webhook format: https://hooks.slack.com/services/T.../B.../...'
    );
  }

  const canonicalUrl = `https://${hostname}${parsed.pathname}`;
  return {
    canonicalUrl,
    hostname,
    maskedHint: maskSlackWebhookUrl(canonicalUrl),
  };
}

/**
 * Validates an optional SoVaEye application base URL used strictly for generating
 * deep-links inside Slack messages. Rejects javascript:, data:, embedded creds,
 * and placeholder values like "MY_APP_URL".
 */
export function validateOptionalAppBaseUrl(
  rawUrl: unknown
): string | null {
  if (rawUrl === undefined || rawUrl === null) return null;
  if (typeof rawUrl !== 'string') {
    throw new SlackIntegrationError(
      'SLACK_INVALID_APP_URL',
      400,
      'Application base URL must be a valid https:// URL.'
    );
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed === 'MY_APP_URL') return null;

  if (trimmed.length > 512 || /[\r\n\0\s]/.test(trimmed)) {
    throw new SlackIntegrationError(
      'SLACK_INVALID_APP_URL',
      400,
      'Application base URL contains invalid characters or exceeds 512 characters.'
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SlackIntegrationError(
      'SLACK_INVALID_APP_URL',
      400,
      'Application base URL must be a valid URL (e.g. https://sovaeye.example.com).'
    );
  }

  if (parsed.username || parsed.password || parsed.hash || parsed.search) {
    throw new SlackIntegrationError(
      'SLACK_INVALID_APP_URL',
      400,
      'Application base URL must not include credentials, query strings, or fragments.'
    );
  }

  const host = parsed.hostname.toLowerCase();
  const isLocalDevHttp =
    parsed.protocol === 'http:' &&
    (host === 'localhost' || host === '127.0.0.1');

  if (parsed.protocol !== 'https:' && !isLocalDevHttp) {
    throw new SlackIntegrationError(
      'SLACK_INVALID_APP_URL',
      400,
      'Application base URL must use https:// (http:// is allowed only for localhost).'
    );
  }

  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}
