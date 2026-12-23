import net from 'node:net';
import {
  classifyIpAddress,
  stripIpBracketsAndZone,
} from '../../network/safeHttpClient.ts';
import { DeliveryError } from './types.ts';

const PROHIBITED_EXACT_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.goog',
  'metadata.google.internal',
  'metadata.azure.internal',
  'instance-data',
  'instance-data.ec2.internal',
]);

const PROHIBITED_HOSTNAME_SUFFIXES = [
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.arpa',
  '.home.arpa',
];

const SENSITIVE_QUERY_PARAM_PATTERN =
  /(^|[_-])(api[_-]?key|apikey|token|access[_-]?token|secret|password|passwd|auth|authorization|signature|sig|credential|bearer|private[_-]?key)($|[_-])/i;

export interface ValidatedDeliveryDestination {
  readonly canonicalUrl: string;
  readonly hostname: string;
  readonly port: number;
  readonly destinationRef: string;
}

/**
 * Enforces strict destination security for outbound webhook deliveries:
 * - HTTPS only (plaintext HTTP and non-HTTP schemes rejected)
 * - No embedded URL credentials or fragments
 * - No IP literals (IPv4 or IPv6)
 * - No loopback, private, link-local, metadata, or prohibited internal hostnames
 * - Fail-closed explicit host allowlisting (`allowedHosts`)
 * - Rejects sensitive secret-bearing query parameter names so credentials never land in SQLite
 * - Produces sanitized `destinationRef` scrubbing query strings for logs/audit/UI
 */
export class DeliveryEndpointSecurity {
  private readonly allowedHosts: readonly string[];

  constructor(allowedHosts: readonly string[] = []) {
    this.allowedHosts = allowedHosts
      .map((h) => h.trim().toLowerCase().replace(/\.+$/, ''))
      .filter(Boolean);
  }

  getAllowedHosts(): readonly string[] {
    return this.allowedHosts;
  }

  isHostAllowlisted(hostname: string): boolean {
    if (this.allowedHosts.length === 0) return false;
    const clean = stripIpBracketsAndZone(hostname).replace(/\.+$/, '');
    if (!clean) return false;

    for (const rule of this.allowedHosts) {
      if (rule.startsWith('.')) {
        // Explicit subdomain suffix rule (e.g. `.example.com` matches `hooks.example.com`, not `evil-example.com` or `example.com`)
        if (clean.length > rule.length && clean.endsWith(rule)) {
          return true;
        }
      } else if (clean === rule) {
        return true;
      }
    }
    return false;
  }

  validateDestination(rawUrl: string): ValidatedDeliveryDestination {
    if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
      throw new DeliveryError(
        'DELIVERY_INVALID_DESTINATION',
        400,
        'Destination URL is required.',
        'invalid_destination'
      );
    }

    const trimmed = rawUrl.trim();
    if (trimmed.length > 2048) {
      throw new DeliveryError(
        'DELIVERY_INVALID_DESTINATION',
        400,
        'Destination URL exceeds maximum safe length (2048 characters).',
        'invalid_destination'
      );
    }

    if (/[\r\n\0]/.test(trimmed)) {
      throw new DeliveryError(
        'DELIVERY_INVALID_DESTINATION',
        400,
        'Destination URL contains invalid control characters.',
        'invalid_destination'
      );
    }

    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new DeliveryError(
        'DELIVERY_INVALID_DESTINATION',
        400,
        'Destination URL is malformed.',
        'invalid_destination'
      );
    }

    if (parsed.protocol !== 'https:') {
      throw new DeliveryError(
        'DELIVERY_HTTPS_REQUIRED',
        400,
        'Outbound webhook delivery requires an https:// destination URL.',
        'ssrf_policy_rejected'
      );
    }

    if (parsed.username || parsed.password) {
      throw new DeliveryError(
        'DELIVERY_EMBEDDED_CREDENTIALS_FORBIDDEN',
        400,
        'Embedded URL credentials are prohibited in webhook destinations.',
        'invalid_destination'
      );
    }

    if (parsed.hash) {
      throw new DeliveryError(
        'DELIVERY_FRAGMENT_FORBIDDEN',
        400,
        'URL fragments are not permitted in webhook destinations.',
        'invalid_destination'
      );
    }

    const port = parsed.port ? Number(parsed.port) : 443;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new DeliveryError(
        'DELIVERY_INVALID_PORT',
        400,
        'Destination URL specifies an invalid TCP port.',
        'invalid_destination'
      );
    }

    const hostname = stripIpBracketsAndZone(parsed.hostname).replace(/\.+$/, '');
    if (!hostname) {
      throw new DeliveryError(
        'DELIVERY_INVALID_DESTINATION',
        400,
        'Destination URL must include a valid hostname.',
        'invalid_destination'
      );
    }

    // Reject all IP literals (private, loopback, metadata, or raw public IP)
    if (net.isIP(hostname) !== 0) {
      const classification = classifyIpAddress(hostname);
      throw new DeliveryError(
        'DELIVERY_SSRF_BLOCKED',
        403,
        classification.allowed
          ? 'Raw IP literal webhook destinations are prohibited; use an allowlisted HTTPS hostname.'
          : 'Destination IP address is blocked by outbound network safety policy.',
        'ssrf_policy_rejected'
      );
    }

    // Reject prohibited internal/loopback/metadata hostnames
    if (
      PROHIBITED_EXACT_HOSTNAMES.has(hostname) ||
      PROHIBITED_HOSTNAME_SUFFIXES.some((suffix) => hostname.endsWith(suffix))
    ) {
      throw new DeliveryError(
        'DELIVERY_SSRF_BLOCKED',
        403,
        'Destination hostname is blocked by outbound network safety policy.',
        'ssrf_policy_rejected'
      );
    }

    // Reject single-label hostnames (e.g. `redis`, `intranet`)
    if (!hostname.includes('.')) {
      throw new DeliveryError(
        'DELIVERY_SSRF_BLOCKED',
        403,
        'Single-label internal hostnames are blocked by outbound network safety policy.',
        'ssrf_policy_rejected'
      );
    }

    // Reject secret-bearing query parameter names so credentials never get persisted in SQLite
    for (const [paramKey] of parsed.searchParams.entries()) {
      if (SENSITIVE_QUERY_PARAM_PATTERN.test(paramKey)) {
        throw new DeliveryError(
          'DELIVERY_CREDENTIAL_IN_URL_FORBIDDEN',
          400,
          'Credential-bearing query parameters are prohibited in webhook destination URLs.',
          'invalid_destination'
        );
      }
    }

    // Fail-closed explicit host allowlisting
    if (this.allowedHosts.length === 0) {
      throw new DeliveryError(
        'DELIVERY_HOST_NOT_ALLOWLISTED',
        403,
        'Outbound webhook delivery is fail-closed because no allowed destination hosts are configured (SOVAEYE_DELIVERY_ALLOWED_HOSTS).',
        'ssrf_policy_rejected'
      );
    }

    if (!this.isHostAllowlisted(hostname)) {
      throw new DeliveryError(
        'DELIVERY_HOST_NOT_ALLOWLISTED',
        403,
        `Destination host "${hostname}" is not in the configured webhook host allowlist (SOVAEYE_DELIVERY_ALLOWED_HOSTS).`,
        'ssrf_policy_rejected'
      );
    }

    const portSuffix = port === 443 ? '' : `:${port}`;
    const safePath = parsed.pathname || '/';
    const destinationRef = `https://${hostname}${portSuffix}${safePath}`;

    return {
      canonicalUrl: parsed.toString(),
      hostname,
      port,
      destinationRef,
    };
  }
}
