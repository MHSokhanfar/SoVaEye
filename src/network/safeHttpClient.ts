import crypto from 'node:crypto';
import dns from 'dns/promises';
import fs from 'node:fs';
import http from 'http';
import https from 'https';
import net from 'net';
import path from 'node:path';
import tls from 'tls';
import type { TlsCertificateSnapshot } from '../scanners/types.ts';

export const SPLUNK_ES_CA_CERT_PATH_ENV_VAR = 'SOVAEYE_SPLUNK_ES_CA_CERT_PATH' as const;

export type SafeHttpDefaultMethod = 'GET' | 'HEAD' | 'OPTIONS' | 'POST' | 'DELETE';
export type SafeHttpExtendedMethod = 'PUT' | 'PATCH';
export type SafeHttpMethod = SafeHttpDefaultMethod | SafeHttpExtendedMethod;
export type SafeHttpMethodAuthorizationScope = 'splunk_es_rest';

export interface SafeHttpMethodAuthorization {
  readonly allowedMethods: readonly SafeHttpMethod[];
  readonly scope: SafeHttpMethodAuthorizationScope;
}

export interface ScopedTlsCaTrustHandle {
  readonly scope: SafeHttpMethodAuthorizationScope;
  readonly certificateCount: number;
  readonly bundleFingerprintSha256: string;
}

export interface ServerManagedCaBundleResult {
  readonly configured: boolean;
  readonly scope: SafeHttpMethodAuthorizationScope;
  readonly certificateCount: number;
  readonly bundleFingerprintSha256: string | null;
  readonly handle: ScopedTlsCaTrustHandle | null;
}

export type SafeNetworkErrorCode =
  | 'INVALID_URL'
  | 'UNSUPPORTED_PROTOCOL'
  | 'PROHIBITED_HOSTNAME'
  | 'PROHIBITED_DESTINATION'
  | 'INVALID_PRIVATE_NETWORK_POLICY'
  | 'UNSUPPORTED_PRIVATE_IPV6_POLICY'
  | 'METHOD_NOT_AUTHORIZED'
  | 'INVALID_TLS_CA_CONFIG'
  | 'TLS_CA_NOT_AUTHORIZED'
  | 'DNS_RESOLUTION_FAILED'
  | 'REDIRECT_LIMIT_EXCEEDED'
  | 'REDIRECT_LOOP'
  | 'REDIRECT_PROTOCOL_DOWNGRADE'
  | 'UNAUTHORIZED_REDIRECT_SCOPE'
  | 'INVALID_REDIRECT_LOCATION'
  | 'REQUEST_TIMEOUT'
  | 'CONNECTION_FAILED'
  | 'CONNECTION_LIMIT_EXCEEDED'
  | 'PINNED_IP_MISMATCH'
  | 'RESPONSE_TOO_LARGE'
  | 'ABORTED';

export class SafeNetworkError extends Error {
  readonly code: SafeNetworkErrorCode;
  readonly statusCode: number;
  readonly publicMessage: string;

  constructor(
    code: SafeNetworkErrorCode,
    statusCode: number,
    publicMessage: string,
    internalDetail?: string
  ) {
    super(internalDetail || publicMessage);
    this.name = 'SafeNetworkError';
    this.code = code;
    this.statusCode = statusCode;
    this.publicMessage = publicMessage;
  }
}

export interface ResolvedAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

export interface ParsedPrivateIpv4Cidr {
  readonly raw: string;
  readonly baseIp: string;
  readonly networkUint: number;
  readonly prefixLength: number;
}

/**
 * Explicitly opt-in, narrowly scoped private-network policy for administrator-approved
 * enterprise destinations (e.g., on-premises Splunk HEC).
 *
 * When omitted, safeHttpClient enforces 100% default-deny public-only behavior.
 * Loopback, link-local, cloud metadata, CGNAT, multicast, unspecified, IPv4-mapped IPv6,
 * and private IPv6 ULA remain blocked even when this policy is supplied.
 */
export interface ScopedPrivateNetworkPolicy {
  readonly allowedInternalHosts: readonly string[];
  readonly allowedPrivateIpv4Cidrs: readonly string[];
  readonly allowApprovedPrivateIpLiterals?: boolean;
}

export interface ValidatedTargetResolution {
  readonly url: URL;
  readonly originalHostname: string;
  readonly port: number;
  readonly protocol: 'http:' | 'https:';
  readonly isIpLiteral: boolean;
  readonly pinnedAddress: ResolvedAddress;
  readonly allValidatedAddresses: readonly ResolvedAddress[];
  readonly resolvedScope?: 'public' | 'approved_private_rfc1918';
}

export interface DnsResolverAdapter {
  resolve4(hostname: string): Promise<string[]>;
  resolve6(hostname: string): Promise<string[]>;
}

export interface PinnedTransportRequestOptions {
  readonly url: URL;
  readonly method: SafeHttpMethod;
  readonly headers: Record<string, string>;
  readonly body?: string;
  readonly originalHostname: string;
  readonly port: number;
  readonly protocol: 'http:' | 'https:';
  readonly isIpLiteral: boolean;
  readonly pinnedAddress: ResolvedAddress;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  readonly truncateOnLimit: boolean;
  readonly tlsCaTrust?: ScopedTlsCaTrustHandle;
  readonly signal?: AbortSignal;
}

export interface PinnedTransportResponse {
  readonly statusCode: number;
  readonly headers: Record<string, string>;
  readonly headerValues?: Record<string, string[]>;
  readonly setCookieHeaders: string[];
  readonly body: string;
  readonly truncated: boolean;
  readonly connectedAddress: string;
}

export interface PinnedTransportAdapter {
  request(options: PinnedTransportRequestOptions): Promise<PinnedTransportResponse>;
}

export interface SafeHttpRequestOptions {
  readonly method?: SafeHttpMethod;
  readonly methodAuthorization?: SafeHttpMethodAuthorization;
  readonly headers?: Record<string, string>;
  readonly body?: string;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly truncateOnLimit?: boolean;
  readonly followRedirects?: boolean;
  readonly maxRedirects?: number;
  readonly allowProtocolDowngrade?: boolean;
  readonly allowedDomains?: readonly string[];
  readonly privateNetworkPolicy?: ScopedPrivateNetworkPolicy;
  readonly tlsCaTrust?: ScopedTlsCaTrustHandle;
  readonly prevalidatedResolution?: ValidatedTargetResolution;
  readonly signal?: AbortSignal;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  readonly dnsTimeoutMs?: number;
}

export interface SafeHttpRedirectHop {
  readonly url: string;
  readonly statusCode: number;
  readonly location: string | null;
  readonly headers: Record<string, string>;
  readonly headerValues: Record<string, string[]>;
}

export interface SafeHttpResponse {
  readonly url: string;
  readonly statusCode: number;
  readonly headers: Record<string, string>;
  readonly headerValues?: Record<string, string[]>;
  readonly setCookieHeaders: string[];
  readonly body: string;
  readonly contentType: string;
  readonly truncated: boolean;
  readonly redirectChain: string[];
  readonly redirectResponses?: SafeHttpRedirectHop[];
  readonly connectedAddress: string;
  readonly pinnedAddress: ResolvedAddress;
  readonly fetchedAt: string;
}

export interface SafeTlsInspectOptions {
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
  readonly prevalidatedResolution?: ValidatedTargetResolution;
  readonly dnsResolver?: DnsResolverAdapter;
}

const DEFAULT_TIMEOUT_MS = 9000;
const DEFAULT_DNS_TIMEOUT_MS = 4000;
const DEFAULT_MAX_RESPONSE_BYTES = 200_000;
const DEFAULT_MAX_REDIRECTS = 5;
const HARD_MAX_REDIRECTS = 5;
const MAX_CONCURRENT_CONNECTIONS = 12;
const MAX_CA_BUNDLE_BYTES = 2 * 1024 * 1024; // 2 MB hard safety cap for CA PEM bundles

const DEFAULT_ALLOWED_HTTP_METHODS: ReadonlySet<string> = new Set<SafeHttpDefaultMethod>([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'DELETE',
]);

const EXTENDED_HTTP_METHODS: ReadonlySet<string> = new Set<SafeHttpExtendedMethod>([
  'PUT',
  'PATCH',
]);

const APPROVED_METHOD_AUTH_SCOPES: ReadonlySet<string> = new Set<SafeHttpMethodAuthorizationScope>([
  'splunk_es_rest',
]);

/**
 * Unforgeable module-private registry binding server-loaded CA trust handles
 * to their validated PEM certificates. Untrusted callers or JSON API payloads
 * can never synthesize a valid handle or inject arbitrary TLS options.
 */
const VERIFIED_TLS_CA_TRUST_REGISTRY = new WeakMap<
  ScopedTlsCaTrustHandle,
  {
    readonly scope: SafeHttpMethodAuthorizationScope;
    readonly certificates: readonly string[];
  }
>();

let activeOutboundConnections = 0;

/**
 * Checks whether an object is a genuine server-managed TLS CA trust handle
 * created by `loadServerManagedSplunkEsCaBundle`.
 */
export function isVerifiedTlsCaTrustHandle(
  handle: unknown
): handle is ScopedTlsCaTrustHandle {
  return (
    typeof handle === 'object' &&
    handle !== null &&
    VERIFIED_TLS_CA_TRUST_REGISTRY.has(handle as ScopedTlsCaTrustHandle)
  );
}

/**
 * Validates and loads an optional server-managed internal CA certificate bundle
 * exclusively from the server environment variable `SOVAEYE_SPLUNK_ES_CA_CERT_PATH`.
 *
 * Security guarantees:
 * - Never accepts CA file paths or PEM material from browser/API requests.
 * - Fails closed if the configured file is missing, unreadable, empty, oversized,
 *   contains private key material, or contains malformed/invalid X.509 PEM data.
 * - Never logs certificate contents or private key material.
 * - Augments (never globally replaces) Node's default root CA store strictly for
 *   narrowly scoped, explicitly authorized Splunk ES HTTPS requests while keeping
 *   `rejectUnauthorized: true` unconditionally enforced.
 */
export function loadServerManagedSplunkEsCaBundle(
  env: Record<string, string | undefined> = process.env
): ServerManagedCaBundleResult {
  const rawPath = env[SPLUNK_ES_CA_CERT_PATH_ENV_VAR];
  if (rawPath === undefined || rawPath === null || rawPath.trim().length === 0) {
    return {
      configured: false,
      scope: 'splunk_es_rest',
      certificateCount: 0,
      bundleFingerprintSha256: null,
      handle: null,
    };
  }

  const trimmedPath = rawPath.trim();
  if (/[\r\n\0]/.test(trimmedPath)) {
    throw new SafeNetworkError(
      'INVALID_TLS_CA_CONFIG',
      500,
      `Server CA configuration (${SPLUNK_ES_CA_CERT_PATH_ENV_VAR}) contains invalid control characters.`
    );
  }

  const resolvedPath = path.resolve(trimmedPath);
  let stats: fs.Stats;
  try {
    stats = fs.statSync(resolvedPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    throw new SafeNetworkError(
      'INVALID_TLS_CA_CONFIG',
      500,
      `Configured Splunk ES CA certificate bundle (${SPLUNK_ES_CA_CERT_PATH_ENV_VAR}) is missing or inaccessible.`,
      code ? `CA stat failed (${code})` : 'CA stat failed'
    );
  }

  if (!stats.isFile()) {
    throw new SafeNetworkError(
      'INVALID_TLS_CA_CONFIG',
      500,
      `Configured Splunk ES CA certificate path (${SPLUNK_ES_CA_CERT_PATH_ENV_VAR}) must reference a regular PEM file.`
    );
  }

  if (stats.size <= 0 || stats.size > MAX_CA_BUNDLE_BYTES) {
    throw new SafeNetworkError(
      'INVALID_TLS_CA_CONFIG',
      500,
      `Configured Splunk ES CA certificate bundle (${SPLUNK_ES_CA_CERT_PATH_ENV_VAR}) size is invalid (must be 1 byte to 2 MB).`
    );
  }

  let rawPem: string;
  try {
    rawPem = fs.readFileSync(resolvedPath, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    throw new SafeNetworkError(
      'INVALID_TLS_CA_CONFIG',
      500,
      `Configured Splunk ES CA certificate bundle (${SPLUNK_ES_CA_CERT_PATH_ENV_VAR}) could not be read.`,
      code ? `CA read failed (${code})` : 'CA read failed'
    );
  }

  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i.test(rawPem)) {
    throw new SafeNetworkError(
      'INVALID_TLS_CA_CONFIG',
      500,
      `Configured Splunk ES CA certificate bundle (${SPLUNK_ES_CA_CERT_PATH_ENV_VAR}) must not contain private key material.`
    );
  }

  const certRegex = /-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g;
  const extractedBlocks = rawPem.match(certRegex) ?? [];
  if (extractedBlocks.length === 0) {
    throw new SafeNetworkError(
      'INVALID_TLS_CA_CONFIG',
      500,
      `Configured Splunk ES CA certificate bundle (${SPLUNK_ES_CA_CERT_PATH_ENV_VAR}) does not contain valid PEM certificates.`
    );
  }

  // Reject malformed trailing/interleaved PEM blocks or non-comment garbage
  const residual = rawPem
    .replace(certRegex, '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
  if (residual.length > 0) {
    throw new SafeNetworkError(
      'INVALID_TLS_CA_CONFIG',
      500,
      `Configured Splunk ES CA certificate bundle (${SPLUNK_ES_CA_CERT_PATH_ENV_VAR}) contains malformed or non-certificate PEM content.`
    );
  }

  const validatedCerts: string[] = [];
  const bundleHasher = crypto.createHash('sha256');
  for (const block of extractedBlocks) {
    try {
      const parsed = new crypto.X509Certificate(block);
      bundleHasher.update(parsed.fingerprint256);
      bundleHasher.update('\0');
      validatedCerts.push(block);
    } catch {
      throw new SafeNetworkError(
        'INVALID_TLS_CA_CONFIG',
        500,
        `Configured Splunk ES CA certificate bundle (${SPLUNK_ES_CA_CERT_PATH_ENV_VAR}) contains an invalid X.509 certificate.`
      );
    }
  }

  const bundleFingerprintSha256 = bundleHasher.digest('hex');
  const handle: ScopedTlsCaTrustHandle = Object.freeze({
    scope: 'splunk_es_rest',
    certificateCount: validatedCerts.length,
    bundleFingerprintSha256,
  });

  VERIFIED_TLS_CA_TRUST_REGISTRY.set(handle, {
    scope: 'splunk_es_rest',
    certificates: Object.freeze([...validatedCerts]),
  });

  return {
    configured: true,
    scope: 'splunk_es_rest',
    certificateCount: validatedCerts.length,
    bundleFingerprintSha256,
    handle,
  };
}

function assertAuthorizedHttpMethod(
  rawMethod: unknown,
  methodAuthorization?: SafeHttpMethodAuthorization
): SafeHttpMethod {
  const normalized = String(rawMethod ?? 'GET').trim().toUpperCase();
  const isDefault = DEFAULT_ALLOWED_HTTP_METHODS.has(normalized);
  const isExtended = EXTENDED_HTTP_METHODS.has(normalized);

  if (!isDefault && !isExtended) {
    throw new SafeNetworkError(
      'METHOD_NOT_AUTHORIZED',
      403,
      'Requested HTTP method is not permitted by outbound network safety policy.'
    );
  }

  if (methodAuthorization !== undefined) {
    if (
      typeof methodAuthorization !== 'object' ||
      methodAuthorization === null ||
      !APPROVED_METHOD_AUTH_SCOPES.has(String(methodAuthorization.scope)) ||
      !Array.isArray(methodAuthorization.allowedMethods) ||
      methodAuthorization.allowedMethods.length === 0
    ) {
      throw new SafeNetworkError(
        'METHOD_NOT_AUTHORIZED',
        403,
        'Outbound HTTP method authorization policy is invalid.'
      );
    }
    const explicitlyPermitted = methodAuthorization.allowedMethods.some(
      (m) => String(m).trim().toUpperCase() === normalized
    );
    if (!explicitlyPermitted) {
      throw new SafeNetworkError(
        'METHOD_NOT_AUTHORIZED',
        403,
        `HTTP method ${normalized} is not authorized by the active request policy.`
      );
    }
    return normalized as SafeHttpMethod;
  }

  if (isExtended) {
    throw new SafeNetworkError(
      'METHOD_NOT_AUTHORIZED',
      403,
      `HTTP method ${normalized} requires explicit server-side method authorization.`
    );
  }

  return normalized as SafeHttpMethod;
}

function sanitizeOutboundHeaders(
  rawHeaders?: Record<string, string>
): Record<string, string> {
  const sanitized: Record<string, string> = {};
  if (!rawHeaders) return sanitized;
  for (const [k, v] of Object.entries(rawHeaders)) {
    const key = String(k ?? '').trim();
    const val = String(v ?? '');
    if (!key || /[\r\n\0]/.test(key) || /[\r\n\0]/.test(val)) {
      throw new SafeNetworkError(
        'INVALID_URL',
        400,
        'Outbound request headers contain prohibited control characters.'
      );
    }
    sanitized[key] = val;
  }
  return sanitized;
}

const BLOCKED_EXACT_HOSTNAMES = new Set([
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

const BLOCKED_HOSTNAME_SUFFIXES = [
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.arpa',
  '.home.arpa',
];

const UNCONDITIONALLY_BLOCKED_HOSTNAME_SUFFIXES = [
  '.localhost',
  '.arpa',
  '.home.arpa',
  '.google.internal',
  '.azure.internal',
  '.ec2.internal',
  '.compute.internal',
  '.metadata.internal',
];

const RFC1918_PARENT_BLOCKS: ReadonlyArray<readonly [string, number]> = [
  ['10.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
];

const ALLOWED_HOST_RULE_EXACT_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const ALLOWED_HOST_RULE_SUFFIX_PATTERN =
  /^\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

export const defaultDnsResolver: DnsResolverAdapter = {
  resolve4: (hostname: string) => dns.resolve4(hostname),
  resolve6: (hostname: string) => dns.resolve6(hostname),
};

export function stripIpBracketsAndZone(raw: string): string {
  let clean = raw.trim();
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) {
    clean = clean.slice(0, zoneIdx);
  }
  return clean.toLowerCase();
}

function parseIpv4ToUint32(ip: string): number | null {
  if (!net.isIPv4(ip)) return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

function ipv4InCidr(ipUint: number, baseIp: string, prefixLen: number): boolean {
  const baseUint = parseIpv4ToUint32(baseIp);
  if (baseUint === null) return false;
  if (prefixLen === 0) return true;
  const mask = (~0 << (32 - prefixLen)) >>> 0;
  return (ipUint & mask) === (baseUint & mask);
}

/**
 * Expands any valid IPv6 string (including compressed `::` and dotted-quad
 * IPv4-embedded forms like `::ffff:127.0.0.1` or `0:0:0:0:0:ffff:7f00:1`)
 * into exactly 8 16-bit unsigned integer hextets.
 */
function parseIpv6ToHextets(rawIp: string): number[] | null {
  const ip = stripIpBracketsAndZone(rawIp);
  if (!net.isIPv6(ip)) return null;

  // Handle dotted-quad IPv4 tail if present
  let working = ip;
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const ipv4Tail = working.slice(lastColon + 1);
    const v4Uint = parseIpv4ToUint32(ipv4Tail);
    if (v4Uint === null) return null;
    const hi = ((v4Uint >>> 16) & 0xffff).toString(16);
    const lo = (v4Uint & 0xffff).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
      out.push(parseInt(tok, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parseSide(halves[0]);
    if (!groups || groups.length !== 8) return null;
    return groups;
  }

  const left = parseSide(halves[0]);
  const right = parseSide(halves[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export interface IpClassification {
  readonly allowed: boolean;
  readonly family: 4 | 6 | 0;
  readonly normalized: string;
  readonly reason?: string;
}

/**
 * Default-deny IP classifier covering IPv4, IPv6, IPv4-mapped IPv6 (both dotted
 * and hex encodings), loopback, private, link-local, cloud metadata, multicast,
 * unspecified, NAT64, Teredo, 6to4, documentation, and reserved ranges.
 */
export function classifyIpAddress(rawIp: string): IpClassification {
  const clean = stripIpBracketsAndZone(rawIp);

  if (net.isIPv4(clean)) {
    const v4 = parseIpv4ToUint32(clean);
    if (v4 === null) {
      return { allowed: false, family: 0, normalized: clean, reason: 'invalid_ipv4' };
    }
    const blockedRanges: ReadonlyArray<readonly [string, number, string]> = [
      ['0.0.0.0', 8, 'unspecified_ipv4'],
      ['10.0.0.0', 8, 'private_rfc1918'],
      ['100.64.0.0', 10, 'cgnat_shared'],
      ['127.0.0.0', 8, 'loopback_ipv4'],
      ['169.254.0.0', 16, 'link_local_or_cloud_metadata'],
      ['172.16.0.0', 12, 'private_rfc1918'],
      ['192.0.0.0', 24, 'ietf_protocol_reserved'],
      ['192.0.2.0', 24, 'documentation_test_net_1'],
      ['192.88.99.0', 24, '6to4_relay_anycast'],
      ['192.168.0.0', 16, 'private_rfc1918'],
      ['198.18.0.0', 15, 'benchmark_reserved'],
      ['198.51.100.0', 24, 'documentation_test_net_2'],
      ['203.0.113.0', 24, 'documentation_test_net_3'],
      ['224.0.0.0', 4, 'multicast_ipv4'],
      ['240.0.0.0', 4, 'reserved_or_broadcast_ipv4'],
    ];

    for (const [base, prefix, reason] of blockedRanges) {
      if (ipv4InCidr(v4, base, prefix)) {
        return { allowed: false, family: 4, normalized: clean, reason };
      }
    }
    return { allowed: true, family: 4, normalized: clean };
  }

  if (net.isIPv6(clean)) {
    const h = parseIpv6ToHextets(clean);
    if (!h) {
      return { allowed: false, family: 0, normalized: clean, reason: 'invalid_ipv6' };
    }

    const isAllZeroPrefix = (count: number) => {
      for (let i = 0; i < count; i++) {
        if (h[i] !== 0) return false;
      }
      return true;
    };

    // Unspecified ::/128
    if (isAllZeroPrefix(8)) {
      return { allowed: false, family: 6, normalized: clean, reason: 'unspecified_ipv6' };
    }
    // Loopback ::1/128
    if (isAllZeroPrefix(7) && h[7] === 1) {
      return { allowed: false, family: 6, normalized: clean, reason: 'loopback_ipv6' };
    }
    // IPv4-mapped IPv6 ::ffff:0:0/96 (both dotted and hex forms)
    if (isAllZeroPrefix(5) && h[5] === 0xffff) {
      return { allowed: false, family: 6, normalized: clean, reason: 'ipv4_mapped_ipv6' };
    }
    // IPv4-translated ::ffff:0:0:0/96
    if (isAllZeroPrefix(4) && h[4] === 0xffff && h[5] === 0) {
      return { allowed: false, family: 6, normalized: clean, reason: 'ipv4_translated_ipv6' };
    }
    // Deprecated IPv4-compatible ::/96
    if (isAllZeroPrefix(6)) {
      return { allowed: false, family: 6, normalized: clean, reason: 'ipv4_compatible_ipv6' };
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (
      h[0] === 0x0064 &&
      h[1] === 0xff9b &&
      ((h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) || h[2] === 1)
    ) {
      return { allowed: false, family: 6, normalized: clean, reason: 'nat64_ipv6' };
    }
    // Discard-only 100::/64
    if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) {
      return { allowed: false, family: 6, normalized: clean, reason: 'discard_ipv6' };
    }
    // Unique Local Address fc00::/7 (includes fd00:ec2::254 AWS IPv6 metadata)
    if ((h[0] & 0xfe00) === 0xfc00) {
      return { allowed: false, family: 6, normalized: clean, reason: 'private_ula_ipv6' };
    }
    // Link-Local fe80::/10 (fe80..febf)
    if ((h[0] & 0xffc0) === 0xfe80) {
      return { allowed: false, family: 6, normalized: clean, reason: 'link_local_ipv6' };
    }
    // Deprecated Site-Local fec0::/10
    if ((h[0] & 0xffc0) === 0xfec0) {
      return { allowed: false, family: 6, normalized: clean, reason: 'site_local_ipv6' };
    }
    // Multicast ff00::/8
    if ((h[0] & 0xff00) === 0xff00) {
      return { allowed: false, family: 6, normalized: clean, reason: 'multicast_ipv6' };
    }
    // Only allow Global Unicast 2000::/3 (0x2000..0x3fff)
    if ((h[0] & 0xe000) !== 0x2000) {
      return { allowed: false, family: 6, normalized: clean, reason: 'reserved_ipv6' };
    }
    // Sub-ranges inside 2000::/3 that are reserved/special-purpose:
    // Teredo 2001::/32
    if (h[0] === 0x2001 && h[1] === 0x0000) {
      return { allowed: false, family: 6, normalized: clean, reason: 'teredo_ipv6' };
    }
    // Benchmarking 2001:2::/48
    if (h[0] === 0x2001 && h[1] === 0x0002 && h[2] === 0x0000) {
      return { allowed: false, family: 6, normalized: clean, reason: 'benchmark_ipv6' };
    }
    // ORCHID / ORCHIDv2 2001:10::/28 and 2001:20::/28
    if (h[0] === 0x2001 && ((h[1] & 0xfff0) === 0x0010 || (h[1] & 0xfff0) === 0x0020)) {
      return { allowed: false, family: 6, normalized: clean, reason: 'orchid_ipv6' };
    }
    // Documentation 2001:db8::/32
    if (h[0] === 0x2001 && h[1] === 0x0db8) {
      return { allowed: false, family: 6, normalized: clean, reason: 'documentation_ipv6' };
    }
    // 6to4 2002::/16
    if (h[0] === 0x2002) {
      return { allowed: false, family: 6, normalized: clean, reason: '6to4_ipv6' };
    }

    return { allowed: true, family: 6, normalized: clean };
  }

  return { allowed: false, family: 0, normalized: clean, reason: 'unrecognized_ip' };
}

export function isPrivateOrReservedIp(ip: string): boolean {
  return !classifyIpAddress(ip).allowed;
}

function isUnconditionallyBlockedHostname(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  if (!clean) return true;
  if (BLOCKED_EXACT_HOSTNAMES.has(clean)) return true;
  for (const suffix of UNCONDITIONALLY_BLOCKED_HOSTNAME_SUFFIXES) {
    if (clean.endsWith(suffix)) return true;
  }
  return false;
}

function isProhibitedHostname(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  if (!clean) return true;
  if (BLOCKED_EXACT_HOSTNAMES.has(clean)) return true;
  for (const suffix of BLOCKED_HOSTNAME_SUFFIXES) {
    if (clean.endsWith(suffix)) return true;
  }
  return false;
}

function isHostWithinAllowedDomains(
  hostname: string,
  allowedDomains: readonly string[]
): boolean {
  const clean = stripIpBracketsAndZone(hostname).replace(/\.+$/, '');
  for (const rawAllowed of allowedDomains) {
    const allowed = stripIpBracketsAndZone(rawAllowed).replace(/\.+$/, '');
    if (!allowed) continue;
    if (clean === allowed) return true;
  }
  return false;
}

function matchScopedHostRule(hostname: string, normalizedRules: readonly string[]): boolean {
  const clean = stripIpBracketsAndZone(hostname).replace(/\.+$/, '');
  if (!clean || net.isIP(clean) !== 0) return false;
  for (const rule of normalizedRules) {
    if (rule.startsWith('.')) {
      if (clean.length > rule.length && clean.endsWith(rule)) {
        return true;
      }
    } else if (clean === rule) {
      return true;
    }
  }
  return false;
}

/**
 * Strictly parses and validates an IPv4 CIDR block, guaranteeing that the ENTIRE
 * range (from network address through broadcast address) lies strictly within a
 * single RFC1918 private block (10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16).
 *
 * Rejects loopback (127.0.0.0/8), link-local/metadata (169.254.0.0/16),
 * unspecified (0.0.0.0/0), CGNAT, public ranges, overly broad masks, and malformed syntax.
 */
export function parseAndValidateRfc1918Ipv4Cidr(rawCidr: string): ParsedPrivateIpv4Cidr {
  if (typeof rawCidr !== 'string') {
    throw new SafeNetworkError(
      'INVALID_PRIVATE_NETWORK_POLICY',
      400,
      'Invalid private IPv4 CIDR entry in network policy.'
    );
  }
  const trimmed = rawCidr.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx <= 0 || trimmed.indexOf('/', slashIdx + 1) !== -1) {
    throw new SafeNetworkError(
      'INVALID_PRIVATE_NETWORK_POLICY',
      400,
      `Private IPv4 CIDR "${trimmed}" must use IPv4/prefix notation.`
    );
  }

  const ipPart = trimmed.slice(0, slashIdx);
  const prefixPart = trimmed.slice(slashIdx + 1);
  if (!/^\d{1,2}$/.test(prefixPart) || (prefixPart.length > 1 && prefixPart.startsWith('0'))) {
    throw new SafeNetworkError(
      'INVALID_PRIVATE_NETWORK_POLICY',
      400,
      `Private IPv4 CIDR "${trimmed}" has an invalid prefix length.`
    );
  }

  const ipUint = parseIpv4ToUint32(ipPart);
  const prefixLength = Number(prefixPart);
  if (ipUint === null || !Number.isInteger(prefixLength) || prefixLength < 8 || prefixLength > 32) {
    throw new SafeNetworkError(
      'INVALID_PRIVATE_NETWORK_POLICY',
      400,
      `Private IPv4 CIDR "${trimmed}" must specify a valid IPv4 address with prefix /8 through /32.`
    );
  }

  const mask = prefixLength === 32 ? 0xffffffff : (~0 << (32 - prefixLength)) >>> 0;
  const networkUint = (ipUint & mask) >>> 0;
  const broadcastUint = (networkUint | (~mask >>> 0)) >>> 0;

  let insideSingleRfc1918Block = false;
  for (const [parentBase, parentPrefix] of RFC1918_PARENT_BLOCKS) {
    if (
      prefixLength >= parentPrefix &&
      ipv4InCidr(networkUint, parentBase, parentPrefix) &&
      ipv4InCidr(broadcastUint, parentBase, parentPrefix)
    ) {
      insideSingleRfc1918Block = true;
      break;
    }
  }

  if (!insideSingleRfc1918Block) {
    throw new SafeNetworkError(
      'INVALID_PRIVATE_NETWORK_POLICY',
      400,
      `CIDR "${trimmed}" is outside permitted RFC1918 private IPv4 space (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).`
    );
  }

  const baseIp = `${(networkUint >>> 24) & 255}.${(networkUint >>> 16) & 255}.${(networkUint >>> 8) & 255}.${networkUint & 255}`;
  return {
    raw: `${baseIp}/${prefixLength}`,
    baseIp,
    networkUint,
    prefixLength,
  };
}

export interface ValidatedScopedPrivateNetworkPolicy {
  readonly allowedInternalHosts: readonly string[];
  readonly allowedPrivateIpv4Cidrs: readonly ParsedPrivateIpv4Cidr[];
  readonly allowApprovedPrivateIpLiterals: boolean;
}

/**
 * Validates a caller-supplied ScopedPrivateNetworkPolicy strictly before DNS resolution.
 */
export function validateScopedPrivateNetworkPolicy(
  policy: ScopedPrivateNetworkPolicy
): ValidatedScopedPrivateNetworkPolicy {
  if (!policy || typeof policy !== 'object') {
    throw new SafeNetworkError(
      'INVALID_PRIVATE_NETWORK_POLICY',
      400,
      'Scoped private network policy must be an object.'
    );
  }

  const normalizedHosts: string[] = [];
  const seenHosts = new Set<string>();
  for (const rawRule of policy.allowedInternalHosts ?? []) {
    if (typeof rawRule !== 'string') {
      throw new SafeNetworkError(
        'INVALID_PRIVATE_NETWORK_POLICY',
        400,
        'Private network host allowlist entries must be strings.'
      );
    }
    const clean = rawRule.trim().toLowerCase().replace(/\.+$/, '');
    if (!clean) continue;

    if (net.isIP(stripIpBracketsAndZone(clean)) !== 0) {
      throw new SafeNetworkError(
        'INVALID_PRIVATE_NETWORK_POLICY',
        400,
        'IP literals are not permitted in allowedInternalHosts; use domain names or RFC1918 CIDRs.'
      );
    }

    const isSuffix = clean.startsWith('.');
    const validSyntax = isSuffix
      ? ALLOWED_HOST_RULE_SUFFIX_PATTERN.test(clean)
      : ALLOWED_HOST_RULE_EXACT_PATTERN.test(clean);
    if (!validSyntax) {
      throw new SafeNetworkError(
        'INVALID_PRIVATE_NETWORK_POLICY',
        400,
        `Invalid internal hostname allowlist rule "${rawRule}".`
      );
    }

    const candidateHost = isSuffix ? `probe${clean}` : clean;
    if (isUnconditionallyBlockedHostname(candidateHost)) {
      throw new SafeNetworkError(
        'INVALID_PRIVATE_NETWORK_POLICY',
        400,
        `Hostname rule "${rawRule}" targets a prohibited loopback or cloud metadata namespace.`
      );
    }

    if (!seenHosts.has(clean)) {
      seenHosts.add(clean);
      normalizedHosts.push(clean);
    }
  }

  const parsedCidrs: ParsedPrivateIpv4Cidr[] = [];
  const seenCidrs = new Set<string>();
  for (const rawCidr of policy.allowedPrivateIpv4Cidrs ?? []) {
    const parsed = parseAndValidateRfc1918Ipv4Cidr(rawCidr);
    if (!seenCidrs.has(parsed.raw)) {
      seenCidrs.add(parsed.raw);
      parsedCidrs.push(parsed);
    }
  }

  return {
    allowedInternalHosts: normalizedHosts,
    allowedPrivateIpv4Cidrs: parsedCidrs,
    allowApprovedPrivateIpLiterals: Boolean(policy.allowApprovedPrivateIpLiterals),
  };
}

function isIpv4InParsedCidrs(
  ip: string,
  cidrs: readonly ParsedPrivateIpv4Cidr[]
): boolean {
  const ipUint = parseIpv4ToUint32(ip);
  if (ipUint === null) return false;
  for (const cidr of cidrs) {
    if (ipv4InCidr(ipUint, cidr.baseIp, cidr.prefixLength)) {
      return true;
    }
  }
  return false;
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  onTimeoutError: () => Error
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(onTimeoutError()), timeoutMs);
  });
  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Validates URL syntax, scheme, hostname policy, resolves ALL A and AAAA DNS
 * records, rejects the target if ANY resolved address violates the IP policy,
 * and returns a pinned address record for zero-TOCTOU outbound dialing.
 */
export async function resolveAndValidateTarget(
  rawUrl: string,
  options: {
    dnsResolver?: DnsResolverAdapter;
    dnsTimeoutMs?: number;
    allowedDomains?: readonly string[];
    privateNetworkPolicy?: ScopedPrivateNetworkPolicy;
    isRedirect?: boolean;
  } = {}
): Promise<ValidatedTargetResolution> {
  // Never inherit private-network exceptions across redirect hops
  const validatedPrivatePolicy =
    options.privateNetworkPolicy && !options.isRedirect
      ? validateScopedPrivateNetworkPolicy(options.privateNetworkPolicy)
      : null;

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SafeNetworkError(
      'INVALID_URL',
      400,
      'Invalid target URL format.'
    );
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SafeNetworkError(
      'UNSUPPORTED_PROTOCOL',
      400,
      'Only http:// and https:// URLs are permitted.'
    );
  }

  if (parsed.username || parsed.password) {
    throw new SafeNetworkError(
      'INVALID_URL',
      400,
      'Embedded URL credentials are not permitted for security assessments.'
    );
  }

  const rawHostname = parsed.hostname;
  const cleanHostname = stripIpBracketsAndZone(rawHostname).replace(/\.+$/, '');
  if (!cleanHostname) {
    throw new SafeNetworkError('INVALID_URL', 400, 'Target URL must specify a valid hostname.');
  }

  const protocol: 'http:' | 'https:' = parsed.protocol === 'https:' ? 'https:' : 'http:';
  const defaultPort = protocol === 'https:' ? 443 : 80;
  const port = parsed.port ? Number(parsed.port) : defaultPort;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new SafeNetworkError('INVALID_URL', 400, 'Target URL specifies an invalid network port.');
  }

  const ipVersion = net.isIP(cleanHostname);
  if (ipVersion === 4 || ipVersion === 6) {
    const check = classifyIpAddress(cleanHostname);
    let resolvedScope: 'public' | 'approved_private_rfc1918' = 'public';

    if (!check.allowed || (check.family !== 4 && check.family !== 6)) {
      if (
        validatedPrivatePolicy &&
        check.family === 6 &&
        check.reason === 'private_ula_ipv6'
      ) {
        throw new SafeNetworkError(
          'UNSUPPORTED_PRIVATE_IPV6_POLICY',
          403,
          'Private IPv6 (ULA) destinations are not supported by the scoped private IPv4 network policy.',
          'Blocked private_ula_ipv6 literal under IPv4-only scoped private network policy.'
        );
      }

      const approvedPrivateLiteral =
        validatedPrivatePolicy !== null &&
        validatedPrivatePolicy.allowApprovedPrivateIpLiterals &&
        check.family === 4 &&
        check.reason === 'private_rfc1918' &&
        isIpv4InParsedCidrs(
          check.normalized,
          validatedPrivatePolicy.allowedPrivateIpv4Cidrs
        );

      if (!approvedPrivateLiteral) {
        throw new SafeNetworkError(
          'PROHIBITED_DESTINATION',
          403,
          options.isRedirect
            ? 'Redirect destination is blocked by network safety policy.'
            : 'Target destination is blocked by network safety policy.',
          `Blocked IP literal destination (${check.reason || 'prohibited'}).`
        );
      }
      resolvedScope = 'approved_private_rfc1918';
    }

    if (
      options.allowedDomains &&
      options.allowedDomains.length > 0 &&
      !isHostWithinAllowedDomains(cleanHostname, options.allowedDomains)
    ) {
      throw new SafeNetworkError(
        'UNAUTHORIZED_REDIRECT_SCOPE',
        403,
        'Destination host is outside the authorized assessment scope.'
      );
    }

    const pinned: ResolvedAddress = {
      address: check.normalized,
      family: check.family as 4 | 6,
    };
    return {
      url: parsed,
      originalHostname: cleanHostname,
      port,
      protocol,
      isIpLiteral: true,
      pinnedAddress: pinned,
      allValidatedAddresses: [pinned],
      resolvedScope,
    };
  }

  if (isUnconditionallyBlockedHostname(cleanHostname)) {
    throw new SafeNetworkError(
      'PROHIBITED_HOSTNAME',
      403,
      options.isRedirect
        ? 'Redirect hostname is blocked by network safety policy.'
        : 'Target hostname is blocked by network safety policy.'
    );
  }

  const hostnameApprovedByPrivatePolicy =
    validatedPrivatePolicy !== null &&
    matchScopedHostRule(cleanHostname, validatedPrivatePolicy.allowedInternalHosts);

  if (isProhibitedHostname(cleanHostname) && !hostnameApprovedByPrivatePolicy) {
    throw new SafeNetworkError(
      'PROHIBITED_HOSTNAME',
      403,
      options.isRedirect
        ? 'Redirect hostname is blocked by network safety policy.'
        : 'Target hostname is blocked by network safety policy.'
    );
  }

  const resolver = options.dnsResolver ?? defaultDnsResolver;
  const dnsTimeoutMs = options.dnsTimeoutMs ?? DEFAULT_DNS_TIMEOUT_MS;

  const [v4Settled, v6Settled] = await withTimeout(
    Promise.allSettled([resolver.resolve4(cleanHostname), resolver.resolve6(cleanHostname)]),
    dnsTimeoutMs,
    () =>
      new SafeNetworkError(
        'DNS_RESOLUTION_FAILED',
        502,
        'Target hostname DNS resolution timed out.'
      )
  );

  const rawAddresses: string[] = [];
  if (v4Settled.status === 'fulfilled' && Array.isArray(v4Settled.value)) {
    rawAddresses.push(...v4Settled.value);
  }
  if (v6Settled.status === 'fulfilled' && Array.isArray(v6Settled.value)) {
    rawAddresses.push(...v6Settled.value);
  }

  // Deduplicate while preserving deterministic order (A records then AAAA records)
  const uniqueRaw = Array.from(new Set(rawAddresses.map((a) => String(a).trim()).filter(Boolean)));
  if (uniqueRaw.length === 0) {
    throw new SafeNetworkError(
      'DNS_RESOLUTION_FAILED',
      502,
      options.isRedirect
        ? 'Redirect hostname could not be resolved.'
        : 'Target hostname could not be resolved.'
    );
  }

  // Reject the ENTIRE hostname if ANY resolved A or AAAA address violates policy
  const validatedAddresses: ResolvedAddress[] = [];
  let usedApprovedPrivateRfc1918 = false;

  for (const addr of uniqueRaw) {
    const check = classifyIpAddress(addr);
    if (!check.allowed || (check.family !== 4 && check.family !== 6)) {
      if (
        validatedPrivatePolicy &&
        check.family === 6 &&
        check.reason === 'private_ula_ipv6'
      ) {
        throw new SafeNetworkError(
          'UNSUPPORTED_PRIVATE_IPV6_POLICY',
          403,
          'Private IPv6 (ULA) destinations are not supported by the scoped private IPv4 network policy.',
          'Blocked resolved private_ula_ipv6 destination under IPv4-only scoped private network policy.'
        );
      }

      const approvedPrivateAddress =
        validatedPrivatePolicy !== null &&
        hostnameApprovedByPrivatePolicy &&
        check.family === 4 &&
        check.reason === 'private_rfc1918' &&
        isIpv4InParsedCidrs(
          check.normalized,
          validatedPrivatePolicy.allowedPrivateIpv4Cidrs
        );

      if (!approvedPrivateAddress) {
        throw new SafeNetworkError(
          'PROHIBITED_DESTINATION',
          403,
          options.isRedirect
            ? 'Redirect destination resolved to a prohibited network range and was blocked.'
            : 'Target destination resolved to a prohibited network range and was blocked.',
          `Blocked resolved destination (${check.reason || 'prohibited'}).`
        );
      }

      usedApprovedPrivateRfc1918 = true;
      validatedAddresses.push({ address: check.normalized, family: 4 });
      continue;
    }
    validatedAddresses.push({ address: check.normalized, family: check.family });
  }

  if (
    options.allowedDomains &&
    options.allowedDomains.length > 0 &&
    !isHostWithinAllowedDomains(cleanHostname, options.allowedDomains)
  ) {
    throw new SafeNetworkError(
      'UNAUTHORIZED_REDIRECT_SCOPE',
      403,
      'Destination host is outside the authorized assessment scope.'
    );
  }

  // Prefer first validated IPv4 address if available, otherwise first validated IPv6
  const pinnedAddress =
    validatedAddresses.find((a) => a.family === 4) ?? validatedAddresses[0];

  return {
    url: parsed,
    originalHostname: cleanHostname,
    port,
    protocol,
    isIpLiteral: false,
    pinnedAddress,
    allValidatedAddresses: validatedAddresses,
    resolvedScope: usedApprovedPrivateRfc1918 ? 'approved_private_rfc1918' : 'public',
  };
}

function buildHostHeader(originalHostname: string, port: number, protocol: 'http:' | 'https:'): string {
  const formattedHost =
    net.isIPv6(originalHostname) && !originalHostname.startsWith('[')
      ? `[${originalHostname}]`
      : originalHostname;
  const isDefaultPort =
    (protocol === 'https:' && port === 443) || (protocol === 'http:' && port === 80);
  return isDefaultPort ? formattedHost : `${formattedHost}:${port}`;
}

function canonicalizeIpForComparison(addr: string | undefined): string {
  if (!addr) return '';
  const clean = stripIpBracketsAndZone(addr);
  if (net.isIPv4(clean)) {
    const v4 = parseIpv4ToUint32(clean);
    if (v4 === null) return clean;
    return `${(v4 >>> 24) & 255}.${(v4 >>> 16) & 255}.${(v4 >>> 8) & 255}.${v4 & 255}`;
  }
  if (net.isIPv6(clean)) {
    const h = parseIpv6ToHextets(clean);
    if (!h) return clean;
    // Node.js may report IPv4 sockets on dual-stack listeners as ::ffff:a.b.c.d
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
      return `${(h[6] >>> 8) & 255}.${h[6] & 255}.${(h[7] >>> 8) & 255}.${h[7] & 255}`;
    }
    return h.map((part) => part.toString(16).padStart(4, '0')).join(':');
  }
  return clean;
}

function reusePinnedResolutionIfSameOrigin(
  rawUrl: string,
  prevalidated: ValidatedTargetResolution
): ValidatedTargetResolution | null {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password) return null;
  if (parsed.protocol !== prevalidated.protocol) return null;
  const cleanHost = stripIpBracketsAndZone(parsed.hostname).replace(/\.+$/, '');
  if (cleanHost !== prevalidated.originalHostname) return null;
  const defaultPort = prevalidated.protocol === 'https:' ? 443 : 80;
  const parsedPort = parsed.port ? Number(parsed.port) : defaultPort;
  if (parsedPort !== prevalidated.port) return null;

  return {
    ...prevalidated,
    url: parsed,
  };
}

/**
 * Default Node.js HTTP/HTTPS transport strictly pinned to the pre-validated IP
 * address via custom `lookup` (never repeating DNS), with `agent: false` (no
 * unvalidated socket reuse), original `Host` header, TLS SNI `servername`, and
 * full TLS certificate hostname verification (`rejectUnauthorized: true`).
 */
export const defaultPinnedTransport: PinnedTransportAdapter = {
  request(options: PinnedTransportRequestOptions): Promise<PinnedTransportResponse> {
    return new Promise<PinnedTransportResponse>((resolve, reject) => {
      if (options.signal?.aborted) {
        reject(new SafeNetworkError('ABORTED', 499, 'Outbound request was cancelled.'));
        return;
      }

      if (activeOutboundConnections >= MAX_CONCURRENT_CONNECTIONS) {
        reject(
          new SafeNetworkError(
            'CONNECTION_LIMIT_EXCEEDED',
            429,
            'Outbound assessment connection limit reached. Retry shortly.'
          )
        );
        return;
      }

      activeOutboundConnections += 1;
      let settled = false;
      let socketConnectedAddress = options.pinnedAddress.address;

      const hostHeader = buildHostHeader(
        options.originalHostname,
        options.port,
        options.protocol
      );

      const headers: Record<string, string> = {
        ...options.headers,
        Host: hostHeader,
      };

      // Custom pinned lookup guarantees zero OS/DNS re-resolution during TCP connect
      const pinnedLookup: http.ClientRequestArgs['lookup'] = (
        _hostname,
        lookupOpts,
        callback
      ) => {
        if (typeof lookupOpts === 'function') {
          (lookupOpts as any)(null, options.pinnedAddress.address, options.pinnedAddress.family);
          return;
        }
        if (lookupOpts && (lookupOpts as { all?: boolean }).all) {
          (callback as any)(null, [
            {
              address: options.pinnedAddress.address,
              family: options.pinnedAddress.family,
            },
          ]);
        } else {
          (callback as any)(null, options.pinnedAddress.address, options.pinnedAddress.family);
        }
      };

      const requestPath = `${options.url.pathname || '/'}${options.url.search || ''}`;

      const commonArgs: http.RequestOptions = {
        protocol: options.protocol,
        hostname: options.originalHostname,
        port: options.port,
        path: requestPath,
        method: options.method,
        headers,
        agent: false,
        lookup: pinnedLookup,
        timeout: options.timeoutMs,
      };

      let req: http.ClientRequest;

      const cleanup = () => {
        clearTimeout(overallTimer);
        options.signal?.removeEventListener('abort', onAbort);
        activeOutboundConnections = Math.max(0, activeOutboundConnections - 1);
      };

      const fail = (err: SafeNetworkError) => {
        if (settled) return;
        settled = true;
        cleanup();
        try {
          req.destroy();
        } catch {
          // Ignore destroy errors
        }
        reject(err);
      };

      const succeed = (resp: PinnedTransportResponse) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(resp);
      };

      const onResponse = (res: http.IncomingMessage) => {
        // Verify socket actually connected to the pinned address
        const actualRemote = canonicalizeIpForComparison(res.socket?.remoteAddress);
        const expectedPinned = canonicalizeIpForComparison(options.pinnedAddress.address);
        if (actualRemote && actualRemote !== expectedPinned) {
          res.destroy();
          fail(
            new SafeNetworkError(
              'PINNED_IP_MISMATCH',
              502,
              'Outbound connection failed pinned destination verification.'
            )
          );
          return;
        }
        if (res.socket?.remoteAddress) {
          socketConnectedAddress = stripIpBracketsAndZone(res.socket.remoteAddress);
        }

        const headersObj: Record<string, string> = {};
        const headerValues: Record<string, string[]> = {};
        const setCookieHeaders: string[] = [];

        if (Array.isArray(res.rawHeaders)) {
          for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) {
            const lowerKey = String(res.rawHeaders[i] || '').toLowerCase();
            if (!lowerKey) continue;
            const rawVal = String(res.rawHeaders[i + 1] ?? '');
            if (!headerValues[lowerKey]) headerValues[lowerKey] = [];
            headerValues[lowerKey].push(rawVal);
          }
        }

        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          const lowerKey = k.toLowerCase();
          if (lowerKey === 'set-cookie') {
            if (Array.isArray(v)) {
              setCookieHeaders.push(...v);
              headersObj[lowerKey] = v.join(', ');
              if (!headerValues[lowerKey]) headerValues[lowerKey] = [...v];
            } else {
              setCookieHeaders.push(v);
              headersObj[lowerKey] = v;
              if (!headerValues[lowerKey]) headerValues[lowerKey] = [v];
            }
          } else {
            const joined = Array.isArray(v) ? v.join(', ') : v;
            headersObj[lowerKey] = joined;
            if (!headerValues[lowerKey]) {
              headerValues[lowerKey] = Array.isArray(v) ? [...v] : [v];
            }
          }
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let truncated = false;

        res.on('data', (chunk: Buffer | string) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          if (totalBytes + buf.length > options.maxResponseBytes) {
            if (!options.truncateOnLimit) {
              res.destroy();
              fail(
                new SafeNetworkError(
                  'RESPONSE_TOO_LARGE',
                  502,
                  'Target response exceeded maximum safe inspection size.'
                )
              );
              return;
            }
            const remaining = Math.max(0, options.maxResponseBytes - totalBytes);
            if (remaining > 0) {
              chunks.push(buf.subarray(0, remaining));
              totalBytes += remaining;
            }
            truncated = true;
            // Immediately stop reading and close socket to protect memory
            res.destroy();
            succeed({
              statusCode: res.statusCode ?? 0,
              headers: headersObj,
              headerValues,
              setCookieHeaders,
              body: Buffer.concat(chunks).toString('utf8'),
              truncated,
              connectedAddress: socketConnectedAddress,
            });
            return;
          }
          chunks.push(buf);
          totalBytes += buf.length;
        });

        res.on('end', () => {
          succeed({
            statusCode: res.statusCode ?? 0,
            headers: headersObj,
            headerValues,
            setCookieHeaders,
            body: Buffer.concat(chunks).toString('utf8'),
            truncated,
            connectedAddress: socketConnectedAddress,
          });
        });

        res.on('error', () => {
          if (truncated && settled) return;
          fail(
            new SafeNetworkError(
              'CONNECTION_FAILED',
              502,
              'Error while reading response from authorized target.'
            )
          );
        });
      };

      if (options.protocol === 'https:') {
        let scopedCa: string[] | undefined;
        if (options.tlsCaTrust !== undefined) {
          const verifiedCa = VERIFIED_TLS_CA_TRUST_REGISTRY.get(options.tlsCaTrust);
          if (!verifiedCa) {
            fail(
              new SafeNetworkError(
                'TLS_CA_NOT_AUTHORIZED',
                403,
                'Custom TLS CA trust handle is not server-authorized.'
              )
            );
            return;
          }
          // Augment (never globally replace) Node's default root CAs strictly for this request
          scopedCa = [...tls.rootCertificates, ...verifiedCa.certificates];
        }

        const httpsArgs: https.RequestOptions = {
          ...commonArgs,
          servername: options.isIpLiteral ? undefined : options.originalHostname,
          ...(scopedCa ? { ca: scopedCa } : {}),
          // Always unconditionally enforce TLS certificate verification — never bypassable
          rejectUnauthorized: true,
        };
        req = https.request(httpsArgs, onResponse);
      } else {
        req = http.request(commonArgs, onResponse);
      }

      req.on('socket', (socket) => {
        socket.on('connect', () => {
          const actualRemote = canonicalizeIpForComparison(socket.remoteAddress);
          const expectedPinned = canonicalizeIpForComparison(options.pinnedAddress.address);
          if (actualRemote && actualRemote !== expectedPinned) {
            socket.destroy();
            fail(
              new SafeNetworkError(
                'PINNED_IP_MISMATCH',
                502,
                'Outbound connection failed pinned destination verification.'
              )
            );
          }
        });
      });

      req.on('timeout', () => {
        fail(
          new SafeNetworkError(
            'REQUEST_TIMEOUT',
            504,
            'Outbound request to authorized target timed out.'
          )
        );
      });

      req.on('error', (err: NodeJS.ErrnoException) => {
        // Never leak internal IP/socket details from err.message
        if (
          err.code === 'ERR_TLS_CERT_ALTNAME_INVALID' ||
          err.code === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
          err.code === 'SELF_SIGNED_CERT_IN_CHAIN' ||
          err.code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
          err.code === 'CERT_HAS_EXPIRED' ||
          err.code === 'CERT_NOT_YET_VALID'
        ) {
          fail(
            new SafeNetworkError(
              'CONNECTION_FAILED',
              502,
              'TLS certificate verification failed for the target host.',
              err.code
            )
          );
          return;
        }
        fail(
          new SafeNetworkError(
            'CONNECTION_FAILED',
            502,
            'Unable to establish a network connection to the authorized target.',
            err.code === 'ECONNREFUSED' ? 'ECONNREFUSED' : undefined
          )
        );
      });

      const onAbort = () => {
        fail(new SafeNetworkError('ABORTED', 499, 'Outbound request was cancelled.'));
      };
      options.signal?.addEventListener('abort', onAbort, { once: true });

      const overallTimer = setTimeout(() => {
        fail(
          new SafeNetworkError(
            'REQUEST_TIMEOUT',
            504,
            'Outbound request to authorized target timed out.'
          )
        );
      }, options.timeoutMs);

      if (options.body !== undefined) {
        const bodyBuf = Buffer.from(options.body, 'utf8');
        if (bodyBuf.byteLength > 65_536) {
          fail(
            new SafeNetworkError(
              'INVALID_URL',
              400,
              'Outbound request body exceeds maximum safe size of 64 KB.'
            )
          );
          return;
        }
        req.write(bodyBuf);
      }

      req.end();
    });
  },
};

/**
 * Centralized, zero-TOCTOU, IP-pinned outbound HTTP/HTTPS client with strict
 * per-hop redirect validation, loop detection, protocol downgrade prevention,
 * timeout enforcement, response size capping, and sanitized error reporting.
 */
export async function safeHttpRequest(
  rawUrl: string,
  options: SafeHttpRequestOptions = {}
): Promise<SafeHttpResponse> {
  const method = assertAuthorizedHttpMethod(
    options.method ?? 'GET',
    options.methodAuthorization
  );

  // Fail closed if an untrusted or forged CA trust handle is supplied
  if (options.tlsCaTrust !== undefined && !isVerifiedTlsCaTrustHandle(options.tlsCaTrust)) {
    throw new SafeNetworkError(
      'TLS_CA_NOT_AUTHORIZED',
      403,
      'Custom TLS CA trust configuration must be loaded via server-managed policy.'
    );
  }

  const timeoutMs = Math.max(500, Math.min(30_000, options.timeoutMs ?? DEFAULT_TIMEOUT_MS));
  const maxResponseBytes = Math.max(
    1024,
    Math.min(1_000_000, options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES)
  );
  const truncateOnLimit = options.truncateOnLimit ?? true;
  const followRedirects = options.followRedirects ?? true;
  const maxRedirects = Math.max(
    0,
    Math.min(HARD_MAX_REDIRECTS, options.maxRedirects ?? DEFAULT_MAX_REDIRECTS)
  );
  const allowProtocolDowngrade = options.allowProtocolDowngrade ?? false;
  const dnsResolver = options.dnsResolver ?? defaultDnsResolver;
  const transport = options.transport ?? defaultPinnedTransport;
  const headers: Record<string, string> = {
    'User-Agent': 'SoVaEye/1.0.1 (Authorized Defensive Security Assessment)',
    ...sanitizeOutboundHeaders(options.headers),
  };

  let currentUrl = rawUrl;
  let currentResolution: ValidatedTargetResolution | undefined = options.prevalidatedResolution;
  const visitedUrls = new Set<string>();
  const redirectChain: string[] = [];
  const redirectResponses: SafeHttpRedirectHop[] = [];

  for (let hop = 0; hop <= maxRedirects; hop++) {
    if (options.signal?.aborted) {
      throw new SafeNetworkError('ABORTED', 499, 'Outbound request was cancelled.');
    }

    const reusedResolution =
      hop === 0 && currentResolution
        ? reusePinnedResolutionIfSameOrigin(currentUrl, currentResolution)
        : null;

    const resolution =
      reusedResolution ??
      (await resolveAndValidateTarget(currentUrl, {
        dnsResolver,
        dnsTimeoutMs: options.dnsTimeoutMs,
        allowedDomains: options.allowedDomains,
        privateNetworkPolicy: hop === 0 ? options.privateNetworkPolicy : undefined,
        isRedirect: hop > 0,
      }));

    const canonicalUrl = resolution.url.toString();
    visitedUrls.add(canonicalUrl);

    const rawResp = await transport.request({
      url: resolution.url,
      method,
      headers,
      ...(hop === 0 && options.body !== undefined ? { body: options.body } : {}),
      originalHostname: resolution.originalHostname,
      port: resolution.port,
      protocol: resolution.protocol,
      isIpLiteral: resolution.isIpLiteral,
      pinnedAddress: resolution.pinnedAddress,
      timeoutMs,
      maxResponseBytes,
      truncateOnLimit,
      // Never inherit custom CA trust across redirect hops
      ...(hop === 0 && options.tlsCaTrust ? { tlsCaTrust: options.tlsCaTrust } : {}),
      signal: options.signal,
    });

    const resolvedHeaderValues: Record<string, string[]> = rawResp.headerValues
      ? { ...rawResp.headerValues }
      : Object.fromEntries(Object.entries(rawResp.headers).map(([k, v]) => [k.toLowerCase(), [v]]));

    const isRedirect = REDIRECT_STATUS_CODES.has(rawResp.statusCode);
    const locationHeader = rawResp.headers['location'];

    if (
      !followRedirects ||
      method === 'POST' ||
      method === 'PUT' ||
      method === 'PATCH' ||
      method === 'DELETE' ||
      !isRedirect ||
      !locationHeader
    ) {
      return {
        url: canonicalUrl,
        statusCode: rawResp.statusCode,
        headers: rawResp.headers,
        headerValues: resolvedHeaderValues,
        setCookieHeaders: rawResp.setCookieHeaders,
        body: rawResp.body,
        contentType: rawResp.headers['content-type'] || '',
        truncated: rawResp.truncated,
        redirectChain,
        redirectResponses,
        connectedAddress: rawResp.connectedAddress,
        pinnedAddress: resolution.pinnedAddress,
        fetchedAt: new Date().toISOString(),
      };
    }

    redirectResponses.push({
      url: canonicalUrl,
      statusCode: rawResp.statusCode,
      location: locationHeader || null,
      headers: { ...rawResp.headers },
      headerValues: resolvedHeaderValues,
    });

    if (hop >= maxRedirects) {
      throw new SafeNetworkError(
        'REDIRECT_LIMIT_EXCEEDED',
        502,
        `Target exceeded the maximum allowed redirect limit (${maxRedirects}).`
      );
    }

    let nextParsed: URL;
    try {
      nextParsed = new URL(locationHeader, resolution.url);
    } catch {
      throw new SafeNetworkError(
        'INVALID_REDIRECT_LOCATION',
        502,
        'Target returned a malformed redirect Location header.'
      );
    }

    if (nextParsed.protocol !== 'http:' && nextParsed.protocol !== 'https:') {
      throw new SafeNetworkError(
        'UNSUPPORTED_PROTOCOL',
        403,
        'Redirect to a non-HTTP/HTTPS protocol is blocked by network safety policy.'
      );
    }

    if (
      !allowProtocolDowngrade &&
      resolution.protocol === 'https:' &&
      nextParsed.protocol === 'http:'
    ) {
      throw new SafeNetworkError(
        'REDIRECT_PROTOCOL_DOWNGRADE',
        403,
        'Redirect downgrading from HTTPS to plaintext HTTP is blocked by network safety policy.'
      );
    }

    const nextCanonical = nextParsed.toString();
    if (visitedUrls.has(nextCanonical)) {
      throw new SafeNetworkError(
        'REDIRECT_LOOP',
        502,
        'Redirect loop detected while contacting the authorized target.'
      );
    }

    redirectChain.push(nextCanonical);
    currentUrl = nextCanonical;
    currentResolution = undefined; // Always re-validate and re-pin every redirect hop!
  }

  throw new SafeNetworkError(
    'REDIRECT_LIMIT_EXCEEDED',
    502,
    `Target exceeded the maximum allowed redirect limit (${maxRedirects}).`
  );
}

/**
 * Performs an IP-pinned TLS certificate handshake directly against the validated
 * destination IP while preserving original hostname SNI and certificate identity
 * verification (zero independent DNS lookup during TLS connection).
 */
export async function inspectPinnedTlsCertificate(
  rawUrl: string,
  options: SafeTlsInspectOptions = {}
): Promise<TlsCertificateSnapshot> {
  const inspectedAt = new Date().toISOString();

  if (options.signal?.aborted) {
    return {
      available: false,
      unavailableReason: 'TLS inspection aborted before handshake started.',
      hostname: '',
      protocol: null,
      authorized: false,
      inspectedAt,
    };
  }

  const resolution =
    options.prevalidatedResolution ??
    (await resolveAndValidateTarget(rawUrl, {
      dnsResolver: options.dnsResolver,
    }));

  if (resolution.protocol !== 'https:') {
    return {
      available: false,
      unavailableReason: 'TLS inspection applies only to active https:// targets.',
      hostname: resolution.originalHostname,
      protocol: null,
      authorized: false,
      inspectedAt,
    };
  }

  if (activeOutboundConnections >= MAX_CONCURRENT_CONNECTIONS) {
    return {
      available: false,
      unavailableReason: 'Outbound connection limit reached; TLS inspection skipped.',
      hostname: resolution.originalHostname,
      protocol: null,
      authorized: false,
      inspectedAt,
    };
  }

  const timeoutMs = Math.max(1000, Math.min(10_000, options.timeoutMs ?? 4000));
  activeOutboundConnections += 1;

  return new Promise<TlsCertificateSnapshot>((resolve) => {
    let settled = false;
    const finish = (snap: TlsCertificateSnapshot) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onAbort);
      activeOutboundConnections = Math.max(0, activeOutboundConnections - 1);
      resolve(snap);
    };

    // Connect TCP directly to the pinned IP address (zero DNS lookup), while
    // preserving SNI (`servername`) and hostname verification (`checkServerIdentity`)
    const tlsOptions: tls.ConnectionOptions = {
      host: resolution.pinnedAddress.address,
      port: resolution.port,
      servername: resolution.isIpLiteral ? undefined : resolution.originalHostname,
      rejectUnauthorized: false,
      checkServerIdentity: (_host, cert) =>
        tls.checkServerIdentity(resolution.originalHostname, cert),
      lookup: (_hostname, lookupOpts, callback) => {
        if (typeof lookupOpts === 'function') {
          (lookupOpts as any)(null, resolution.pinnedAddress.address, resolution.pinnedAddress.family);
          return;
        }
        if (lookupOpts && (lookupOpts as { all?: boolean }).all) {
          (callback as any)(null, [
            {
              address: resolution.pinnedAddress.address,
              family: resolution.pinnedAddress.family,
            },
          ]);
        } else {
          (callback as any)(null, resolution.pinnedAddress.address, resolution.pinnedAddress.family);
        }
      },
    };
    const socket = tls.connect(tlsOptions, () => {
        try {
          const actualRemote = canonicalizeIpForComparison(socket.remoteAddress);
          const expectedPinned = canonicalizeIpForComparison(resolution.pinnedAddress.address);
          if (actualRemote && actualRemote !== expectedPinned) {
            socket.destroy();
            finish({
              available: false,
              unavailableReason: 'TLS socket failed pinned destination verification.',
              hostname: resolution.originalHostname,
              protocol: null,
              authorized: false,
              inspectedAt,
            });
            return;
          }

          const peer = socket.getPeerCertificate(true);
          const protocol = socket.getProtocol() || null;
          const cipher = socket.getCipher();
          const authorized = socket.authorized;
          const authErr = socket.authorizationError ? String(socket.authorizationError) : null;

          if (!peer || Object.keys(peer).length === 0) {
            socket.destroy();
            finish({
              available: false,
              unavailableReason: 'Remote TLS peer did not present a readable X.509 certificate.',
              hostname: resolution.originalHostname,
              protocol,
              authorized,
              authorizationError: authErr,
              inspectedAt,
            });
            return;
          }

          let chainLength = 1;
          let cursor: any = peer;
          const seenFp = new Set<string>();
          if (peer.fingerprint256) seenFp.add(peer.fingerprint256);
          while (cursor?.issuerCertificate && cursor.issuerCertificate !== cursor) {
            const nextFp = cursor.issuerCertificate.fingerprint256;
            if (nextFp && seenFp.has(nextFp)) break;
            if (nextFp) seenFp.add(nextFp);
            chainLength += 1;
            cursor = cursor.issuerCertificate;
            if (chainLength >= 10) break;
          }

          const subjRecord: Record<string, string> = {};
          for (const [k, v] of Object.entries(peer.subject || {})) {
            if (v !== undefined) subjRecord[k] = String(v);
          }
          const issRecord: Record<string, string> = {};
          for (const [k, v] of Object.entries(peer.issuer || {})) {
            if (v !== undefined) issRecord[k] = String(v);
          }
          const selfSigned =
            Object.keys(subjRecord).length > 0 &&
            JSON.stringify(subjRecord) === JSON.stringify(issRecord);

          socket.end();
          finish({
            available: true,
            hostname: resolution.originalHostname,
            protocol,
            cipherName: cipher?.name || null,
            authorized,
            authorizationError: authErr,
            subject: subjRecord,
            issuer: issRecord,
            subjectAltName: peer.subjectaltname || null,
            validFrom: peer.valid_from || null,
            validTo: peer.valid_to || null,
            signatureAlgorithm: (peer as any).sigalg || null,
            serialNumber: peer.serialNumber || null,
            fingerprint256: peer.fingerprint256 || null,
            selfSigned,
            chainLength,
            inspectedAt,
          });
        } catch {
          socket.destroy();
          finish({
            available: false,
            unavailableReason: 'Unable to parse peer TLS certificate metadata.',
            hostname: resolution.originalHostname,
            protocol: null,
            authorized: false,
            inspectedAt,
          });
        }
      }
    );

    const onAbort = () => {
      socket.destroy();
      finish({
        available: false,
        unavailableReason: 'TLS inspection aborted before handshake completed.',
        hostname: resolution.originalHostname,
        protocol: null,
        authorized: false,
        inspectedAt,
      });
    };

    options.signal?.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      socket.destroy();
      finish({
        available: false,
        unavailableReason: 'TLS certificate inspection timed out.',
        hostname: resolution.originalHostname,
        protocol: null,
        authorized: false,
        inspectedAt,
      });
    }, timeoutMs);

    socket.on('error', () => {
      socket.destroy();
      finish({
        available: false,
        unavailableReason: 'Unable to complete TLS handshake with authorized target.',
        hostname: resolution.originalHostname,
        protocol: null,
        authorized: false,
        inspectedAt,
      });
    });
  });
}
