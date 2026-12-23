import net from 'node:net';
import {
  redactSecretString,
  redactSecretsInObject,
} from '../../infrastructure/credentialManager.ts';
import {
  SafeNetworkError,
  parseAndValidateRfc1918Ipv4Cidr,
  stripIpBracketsAndZone,
  validateScopedPrivateNetworkPolicy,
  type ParsedPrivateIpv4Cidr,
  type ScopedPrivateNetworkPolicy,
} from '../../network/safeHttpClient.ts';
import {
  SPLUNK_HEC_PROVIDER_TYPE,
  SplunkIntegrationError,
  type SplunkDestinationClassification,
  type SplunkDestinationScope,
  type SplunkNetworkPolicySummary,
} from './types.ts';

export const SPLUNK_HEC_EVENT_PATH = '/services/collector/event' as const;
export const SPLUNK_LOGICAL_DEST_PREFIX = 'splunk-hec://' as const;

/**
 * Reserved future Splunk ES DeliveryProviderType identifiers (Stage E3-B).
 * Reserved strictly for security policy and dead-letter loop protection;
 * concrete ES delivery providers are NOT implemented in Stage E3-B.
 */
export const SPLUNK_ES_NOTABLE_PROVIDER_TYPE = 'splunk_es_notable' as const;
export const SPLUNK_ES_RISK_HEC_PROVIDER_TYPE = 'splunk_es_risk_hec' as const;
export const SPLUNK_ES_RESERVED_PROVIDER_TYPES = [
  SPLUNK_ES_NOTABLE_PROVIDER_TYPE,
  SPLUNK_ES_RISK_HEC_PROVIDER_TYPE,
] as const;
export type ReservedSplunkEsProviderType =
  (typeof SPLUNK_ES_RESERVED_PROVIDER_TYPES)[number];

export type SplunkDeadLetterTargetChannel =
  | typeof SPLUNK_HEC_PROVIDER_TYPE
  | ReservedSplunkEsProviderType;

export type SplunkDeadLetterLoopGuardReason =
  | 'loop_guard_splunk_dead_letter'
  | 'loop_guard_splunk_es_dead_letter'
  | 'loop_guard_nested_dead_letter'
  | 'loop_guard_unknown_provider_dead_letter';

const SPLUNK_AND_ES_DEAD_LETTER_DEST_PREFIXES = [
  'splunk-hec://',
  'splunk-es://',
  'splunk-es-notable://',
  'splunk-es-risk://',
] as const;

const KNOWN_SPLUNK_AND_ES_PROVIDER_TYPES: ReadonlySet<string> = new Set([
  SPLUNK_HEC_PROVIDER_TYPE,
  SPLUNK_ES_NOTABLE_PROVIDER_TYPE,
  SPLUNK_ES_RISK_HEC_PROVIDER_TYPE,
]);

/**
 * Explicit allowlist of non-Splunk delivery providers whose `delivery.dead_lettered`
 * events are safe to forward to subscribed Splunk HEC integrations (never to ES
 * Notable or ES Risk channels). Unknown or missing provider types fail closed.
 */
const KNOWN_NON_SPLUNK_DEAD_LETTER_PROVIDERS: ReadonlySet<string> = new Set([
  'generic_https_webhook',
  'slack_incoming_webhook',
]);

export const SPLUNK_ALLOWED_HOSTS_ENV_VAR = 'SOVAEYE_SPLUNK_ALLOWED_HOSTS' as const;
export const SPLUNK_ALLOWED_INTERNAL_HOSTS_ENV_VAR =
  'SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS' as const;
export const SPLUNK_ALLOWED_PRIVATE_CIDRS_ENV_VAR =
  'SOVAEYE_SPLUNK_ALLOWED_PRIVATE_CIDRS' as const;

const UNCONDITIONALLY_BLOCKED_EXACT_HOSTS = new Set([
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

const UNCONDITIONALLY_BLOCKED_SUFFIXES = [
  '.localhost',
  '.arpa',
  '.home.arpa',
  '.google.internal',
  '.azure.internal',
  '.ec2.internal',
  '.compute.internal',
  '.metadata.internal',
];

const INTERNAL_ONLY_DNS_SUFFIXES = ['.internal', '.local', '.localdomain'];

const ALLOWED_HOST_RULE_EXACT_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const ALLOWED_HOST_RULE_SUFFIX_PATTERN =
  /^\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/**
 * Valid HEC token printable ASCII characters (no whitespace, control chars, or header injection).
 */
const SPLUNK_HEC_TOKEN_PATTERN = /^[\x21-\x7e]{16,256}$/;

export interface SplunkTrustedNetworkPolicy {
  readonly allowedPublicHosts: readonly string[];
  readonly allowedInternalHosts: readonly string[];
  readonly allowedPrivateIpv4Cidrs: readonly ParsedPrivateIpv4Cidr[];
}

export interface ValidatedSplunkHecEndpoint {
  readonly canonicalUrl: string;
  readonly hostname: string;
  readonly port: number;
  readonly destinationScope: SplunkDestinationScope;
  readonly destinationRef: string;
}

export interface SplunkDestinationClassificationResult {
  readonly classification: SplunkDestinationClassification;
  readonly validated: ValidatedSplunkHecEndpoint | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
}

export function buildSplunkLogicalDestination(integrationId: string): string {
  return `${SPLUNK_LOGICAL_DEST_PREFIX}${integrationId}`;
}

export function parseSplunkLogicalDestination(
  destinationUrl: string
): string | null {
  if (typeof destinationUrl !== 'string') return null;
  if (!destinationUrl.startsWith(SPLUNK_LOGICAL_DEST_PREFIX)) return null;
  const id = destinationUrl.slice(SPLUNK_LOGICAL_DEST_PREFIX.length).trim();
  if (!/^splk_[a-f0-9]{16,64}$/i.test(id)) return null;
  return id;
}

export function buildSplunkSecretAad(integrationId: string): string {
  return `splunk_integration:${integrationId}:hec_token`;
}

function isUnconditionallyBlockedHost(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  if (!clean) return true;
  if (UNCONDITIONALLY_BLOCKED_EXACT_HOSTS.has(clean)) return true;
  for (const suffix of UNCONDITIONALLY_BLOCKED_SUFFIXES) {
    if (clean.endsWith(suffix)) return true;
  }
  return false;
}

function isInternalOnlyDnsSuffix(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  return INTERNAL_ONLY_DNS_SUFFIXES.some((suffix) => clean.endsWith(suffix));
}

function matchesHostAllowlist(
  hostname: string,
  rules: readonly string[]
): boolean {
  const clean = stripIpBracketsAndZone(hostname).replace(/\.+$/, '');
  if (!clean || net.isIP(clean) !== 0) return false;
  for (const rule of rules) {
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

function parseHostRulesList(
  rawValue: string | undefined,
  envVarName: string,
  allowInternalSuffixes: boolean
): readonly string[] {
  if (!rawValue || !rawValue.trim()) return [];

  const seen = new Set<string>();
  const out: string[] = [];

  for (const rawPart of rawValue.split(',')) {
    const clean = rawPart.trim().toLowerCase().replace(/\.+$/, '');
    if (!clean) continue;

    if (net.isIP(stripIpBracketsAndZone(clean)) !== 0) {
      throw new SplunkIntegrationError(
        'SPLUNK_INVALID_NETWORK_POLICY',
        400,
        `${envVarName} must contain hostnames or dot-prefixed domain suffixes, not raw IP literal "${rawPart.trim()}".`
      );
    }

    const isSuffix = clean.startsWith('.');
    const validSyntax = isSuffix
      ? ALLOWED_HOST_RULE_SUFFIX_PATTERN.test(clean)
      : ALLOWED_HOST_RULE_EXACT_PATTERN.test(clean);
    if (!validSyntax) {
      throw new SplunkIntegrationError(
        'SPLUNK_INVALID_NETWORK_POLICY',
        400,
        `${envVarName} contains an invalid hostname rule "${rawPart.trim()}".`
      );
    }

    const probeHost = isSuffix ? `probe${clean}` : clean;
    if (isUnconditionallyBlockedHost(probeHost)) {
      throw new SplunkIntegrationError(
        'SPLUNK_INVALID_NETWORK_POLICY',
        400,
        `${envVarName} rule "${rawPart.trim()}" targets a prohibited loopback or cloud metadata namespace.`
      );
    }

    if (!allowInternalSuffixes && isInternalOnlyDnsSuffix(probeHost)) {
      throw new SplunkIntegrationError(
        'SPLUNK_INVALID_NETWORK_POLICY',
        400,
        `${envVarName} rule "${rawPart.trim()}" uses an internal-only DNS suffix; configure internal enterprise Splunk hosts via ${SPLUNK_ALLOWED_INTERNAL_HOSTS_ENV_VAR} paired with ${SPLUNK_ALLOWED_PRIVATE_CIDRS_ENV_VAR}.`
      );
    }

    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }

  return out;
}

function parsePrivateCidrsList(
  rawValue: string | undefined
): readonly ParsedPrivateIpv4Cidr[] {
  if (!rawValue || !rawValue.trim()) return [];
  const seen = new Set<string>();
  const out: ParsedPrivateIpv4Cidr[] = [];

  for (const rawPart of rawValue.split(',')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    try {
      const parsed = parseAndValidateRfc1918Ipv4Cidr(trimmed);
      if (!seen.has(parsed.raw)) {
        seen.add(parsed.raw);
        out.push(parsed);
      }
    } catch (err) {
      throw new SplunkIntegrationError(
        'SPLUNK_INVALID_NETWORK_POLICY',
        400,
        err instanceof SafeNetworkError
          ? err.publicMessage
          : `Invalid RFC1918 CIDR "${trimmed}" in ${SPLUNK_ALLOWED_PRIVATE_CIDRS_ENV_VAR}.`
      );
    }
  }

  return out;
}

/**
 * Loads and strictly validates the trusted server-side Splunk destination policy
 * from server environment variables. Never derived from browser/API user input.
 */
export function loadSplunkTrustedNetworkPolicy(
  env: Record<string, string | undefined> = process.env
): SplunkTrustedNetworkPolicy {
  const allowedPublicHosts = parseHostRulesList(
    env[SPLUNK_ALLOWED_HOSTS_ENV_VAR],
    SPLUNK_ALLOWED_HOSTS_ENV_VAR,
    false
  );
  const allowedInternalHosts = parseHostRulesList(
    env[SPLUNK_ALLOWED_INTERNAL_HOSTS_ENV_VAR],
    SPLUNK_ALLOWED_INTERNAL_HOSTS_ENV_VAR,
    true
  );
  const allowedPrivateIpv4Cidrs = parsePrivateCidrsList(
    env[SPLUNK_ALLOWED_PRIVATE_CIDRS_ENV_VAR]
  );

  if (allowedInternalHosts.length > 0 && allowedPrivateIpv4Cidrs.length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_NETWORK_POLICY',
      400,
      `${SPLUNK_ALLOWED_INTERNAL_HOSTS_ENV_VAR} requires at least one approved RFC1918 CIDR in ${SPLUNK_ALLOWED_PRIVATE_CIDRS_ENV_VAR}.`
    );
  }

  if (allowedInternalHosts.length > 0) {
    // Double-check compatibility with safeHttpClient validator
    validateScopedPrivateNetworkPolicy({
      allowedInternalHosts,
      allowedPrivateIpv4Cidrs: allowedPrivateIpv4Cidrs.map((c) => c.raw),
      allowApprovedPrivateIpLiterals: false,
    });
  }

  return {
    allowedPublicHosts,
    allowedInternalHosts,
    allowedPrivateIpv4Cidrs,
  };
}

export function summarizeSplunkNetworkPolicy(
  policy: SplunkTrustedNetworkPolicy
): SplunkNetworkPolicySummary {
  return {
    tlsVerificationRequired: true,
    redirectsAllowed: false,
    allowedPublicHosts: [...policy.allowedPublicHosts],
    allowedInternalHosts: [...policy.allowedInternalHosts],
    allowedPrivateIpv4Cidrs: policy.allowedPrivateIpv4Cidrs.map((c) => c.raw),
    privateDestinationsEnabled:
      policy.allowedInternalHosts.length > 0 &&
      policy.allowedPrivateIpv4Cidrs.length > 0,
  };
}

/**
 * Builds the opt-in ScopedPrivateNetworkPolicy to pass explicitly into Stage 7C
 * `safeHttpRequest` ONLY when dispatching to an `approved_internal_https` Splunk destination.
 * Returns `undefined` for `public_https` destinations so public Splunk endpoints can never
 * resolve to private RFC1918 addresses.
 */
export function buildSafeHttpPrivatePolicyForSplunkDestination(
  destinationScope: SplunkDestinationScope,
  policy: SplunkTrustedNetworkPolicy
): ScopedPrivateNetworkPolicy | undefined {
  if (destinationScope !== 'approved_internal_https') {
    return undefined;
  }
  if (
    policy.allowedInternalHosts.length === 0 ||
    policy.allowedPrivateIpv4Cidrs.length === 0
  ) {
    throw new SplunkIntegrationError(
      'SPLUNK_INTERNAL_POLICY_NOT_CONFIGURED',
      403,
      'Approved internal Splunk destination policy is not configured on the server.'
    );
  }
  return {
    allowedInternalHosts: [...policy.allowedInternalHosts],
    allowedPrivateIpv4Cidrs: policy.allowedPrivateIpv4Cidrs.map((c) => c.raw),
    allowApprovedPrivateIpLiterals: false,
  };
}

/**
 * Strictly validates and canonicalizes a Splunk HEC endpoint URL against the trusted
 * server-side network policy:
 * - HTTPS only (http:// and all other schemes rejected)
 * - No control chars or whitespace, max length 512
 * - No embedded URL credentials, no query parameters, no URL fragments
 * - No raw IP literals (IPv4 or IPv6)
 * - No single-label hostnames, loopback, link-local, or cloud metadata hosts
 * - Path MUST be empty, `/`, or `/services/collector/event` (canonicalized to `/services/collector/event`)
 * - Hostname MUST match trusted server allowlist (`allowedPublicHosts` or `allowedInternalHosts` + RFC1918 CIDRs)
 */
export function validateSplunkHecEndpointUrl(
  rawUrl: unknown,
  policy: SplunkTrustedNetworkPolicy
): ValidatedSplunkHecEndpoint {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_ENDPOINT_REQUIRED',
      400,
      'A Splunk HEC HTTPS endpoint URL is required.'
    );
  }

  const trimmed = rawUrl.trim();
  if (trimmed.length > 512) {
    throw new SplunkIntegrationError(
      'SPLUNK_ENDPOINT_INVALID',
      400,
      'Splunk HEC endpoint URL exceeds maximum allowed length (512 characters).'
    );
  }

  if (/[\r\n\0\s]/.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_ENDPOINT_INVALID',
      400,
      'Splunk HEC endpoint URL must not contain whitespace or control characters.'
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SplunkIntegrationError(
      'SPLUNK_ENDPOINT_INVALID',
      400,
      'Splunk HEC endpoint URL is malformed.'
    );
  }

  if (parsed.protocol !== 'https:') {
    throw new SplunkIntegrationError(
      'SPLUNK_HTTPS_REQUIRED',
      400,
      'Splunk HEC endpoints must use https:// with valid TLS certificates.'
    );
  }

  if (parsed.username || parsed.password) {
    throw new SplunkIntegrationError(
      'SPLUNK_EMBEDDED_CREDENTIALS_FORBIDDEN',
      400,
      'Embedded URL credentials are prohibited in Splunk HEC endpoint URLs.'
    );
  }

  if (parsed.search || parsed.hash) {
    throw new SplunkIntegrationError(
      'SPLUNK_QUERY_OR_FRAGMENT_FORBIDDEN',
      400,
      'Splunk HEC endpoint URLs must not contain query parameters or URL fragments.'
    );
  }

  const port = parsed.port ? Number(parsed.port) : 443;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_PORT',
      400,
      'Splunk HEC endpoint URL specifies an invalid TCP port.'
    );
  }

  const hostname = stripIpBracketsAndZone(parsed.hostname).replace(/\.+$/, '');
  if (!hostname) {
    throw new SplunkIntegrationError(
      'SPLUNK_ENDPOINT_INVALID',
      400,
      'Splunk HEC endpoint URL must specify a valid hostname.'
    );
  }

  if (net.isIP(hostname) !== 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_IP_LITERAL_FORBIDDEN',
      403,
      'Raw IP literal destinations are prohibited for Splunk HEC endpoints; use an approved HTTPS hostname.'
    );
  }

  if (isUnconditionallyBlockedHost(hostname)) {
    throw new SplunkIntegrationError(
      'SPLUNK_DESTINATION_REJECTED',
      403,
      'Splunk destination hostname is blocked by outbound network safety policy.'
    );
  }

  if (!hostname.includes('.')) {
    throw new SplunkIntegrationError(
      'SPLUNK_DESTINATION_REJECTED',
      403,
      'Single-label internal hostnames are prohibited for Splunk HEC destinations.'
    );
  }

  // Strictly validate and canonicalize HEC event collector path — reject arbitrary paths
  const rawPath = parsed.pathname || '/';
  if (rawPath.includes('..') || rawPath.includes('//') || /%2e|%2f|%5c/i.test(rawPath)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_HEC_PATH',
      400,
      'Splunk HEC endpoint path contains prohibited traversal or encoding sequences.'
    );
  }

  const normalizedPath = rawPath.replace(/\/+$/, '') || '/';
  if (normalizedPath !== '/' && normalizedPath !== SPLUNK_HEC_EVENT_PATH) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_HEC_PATH',
      400,
      `Splunk HEC endpoint path must be "/" or "${SPLUNK_HEC_EVENT_PATH}" (arbitrary paths are rejected).`
    );
  }

  const matchesInternal =
    policy.allowedInternalHosts.length > 0 &&
    policy.allowedPrivateIpv4Cidrs.length > 0 &&
    matchesHostAllowlist(hostname, policy.allowedInternalHosts);

  const matchesPublic =
    !isInternalOnlyDnsSuffix(hostname) &&
    policy.allowedPublicHosts.length > 0 &&
    matchesHostAllowlist(hostname, policy.allowedPublicHosts);

  if (!matchesPublic && !matchesInternal) {
    if (
      policy.allowedPublicHosts.length === 0 &&
      policy.allowedInternalHosts.length === 0
    ) {
      throw new SplunkIntegrationError(
        'SPLUNK_HOST_NOT_ALLOWLISTED',
        403,
        `Splunk HEC delivery is fail-closed because no approved Splunk hosts are configured (${SPLUNK_ALLOWED_HOSTS_ENV_VAR} or ${SPLUNK_ALLOWED_INTERNAL_HOSTS_ENV_VAR}).`
      );
    }
    throw new SplunkIntegrationError(
      'SPLUNK_HOST_NOT_ALLOWLISTED',
      403,
      `Splunk destination host "${hostname}" is not in the server-approved Splunk host allowlist.`
    );
  }

  // If a hostname matches internal allowlist (with approved RFC1918 CIDRs), classify as
  // approved_internal_https; otherwise public_https.
  const destinationScope: SplunkDestinationScope = matchesInternal
    ? 'approved_internal_https'
    : 'public_https';

  const portSuffix = port === 443 ? '' : `:${port}`;
  const canonicalUrl = `https://${hostname}${portSuffix}${SPLUNK_HEC_EVENT_PATH}`;

  return {
    canonicalUrl,
    hostname,
    port,
    destinationScope,
    destinationRef: canonicalUrl,
  };
}

/**
 * Classifies a candidate Splunk HEC URL into:
 * - `public_https`
 * - `approved_internal_https`
 * - `rejected` (with sanitized error code and message)
 */
export function classifySplunkDestination(
  rawUrl: unknown,
  policy: SplunkTrustedNetworkPolicy
): SplunkDestinationClassificationResult {
  try {
    const validated = validateSplunkHecEndpointUrl(rawUrl, policy);
    return {
      classification: validated.destinationScope,
      validated,
      errorCode: null,
      errorMessage: null,
    };
  } catch (err) {
    if (err instanceof SplunkIntegrationError) {
      return {
        classification: 'rejected',
        validated: null,
        errorCode: err.code,
        errorMessage: err.message,
      };
    }
    return {
      classification: 'rejected',
      validated: null,
      errorCode: 'SPLUNK_DESTINATION_REJECTED',
      errorMessage: 'Splunk HEC destination was rejected by security policy.',
    };
  }
}

/**
 * Validates a Splunk HEC token before encryption.
 * Rejects empty strings, overly short/long values, whitespace, and control characters.
 */
export function validateSplunkHecToken(rawToken: unknown): string {
  if (typeof rawToken !== 'string' || rawToken.trim().length === 0) {
    throw new SplunkIntegrationError(
      'SPLUNK_HEC_TOKEN_REQUIRED',
      400,
      'A Splunk HEC token is required.'
    );
  }
  const trimmed = rawToken.trim();
  if (/^splunk\s+/i.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_HEC_TOKEN_INVALID',
      400,
      'Provide the raw Splunk HEC token value without the "Splunk " authorization prefix.'
    );
  }
  if (!SPLUNK_HEC_TOKEN_PATTERN.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_HEC_TOKEN_INVALID',
      400,
      'Splunk HEC token must be 16–256 printable ASCII characters without spaces or control characters.'
    );
  }
  return trimmed;
}

/**
 * Produces a non-reversible masked display hint for a Splunk HEC token,
 * exposing only the last 4 characters for operator identification.
 */
export function maskSplunkHecToken(rawToken: string): string {
  const trimmed = (rawToken ?? '').trim();
  if (trimmed.length < 8) {
    return '••••••••';
  }
  return `••••-${trimmed.slice(-4)}`;
}

function normalizeKnownSecrets(
  knownSecrets?: string | readonly string[] | null
): string[] {
  if (!knownSecrets) return [];
  const rawList = Array.isArray(knownSecrets) ? knownSecrets : [knownSecrets];
  const out: string[] = [];
  for (const item of rawList) {
    if (typeof item === 'string' && item.trim().length >= 4) {
      out.push(item.trim());
    }
  }
  return out;
}

/**
 * Scrubs any known or pattern-matched Splunk HEC tokens, ES Bearer tokens,
 * Splunk session keys, API tokens, and PEM private keys from error messages,
 * diagnostic payloads, or logs.
 */
export function scrubSplunkSecrets(
  rawMessage: string,
  knownSecrets?: string | readonly string[] | null
): string {
  const secrets = normalizeKnownSecrets(knownSecrets);
  let cleaned = redactSecretString(rawMessage || '', secrets);
  cleaned = cleaned.replace(
    /(["']?\bAuthorization["']?\s*[:=]\s*["']?\s*Splunk\s+)([^\s,;'"`<>}\]]+)/gi,
    '$1[REDACTED_SPLUNK_HEC_TOKEN]'
  );
  cleaned = cleaned.replace(
    /(["']?\bAuthorization["']?\s*[:=]\s*["']?\s*Bearer\s+)([^\s,;'"`<>}\]]+)/gi,
    '$1[REDACTED_BEARER_TOKEN]'
  );
  return cleaned;
}

/**
 * Recursively scrubs Splunk HEC tokens, ES Bearer tokens, Splunk session keys,
 * PEM private keys, and sensitive credential fields from structured JSON payloads
 * (such as HTTP error responses or audit metadata) without corrupting non-secret diagnostics.
 */
export function scrubSplunkSecretsInObject<T>(
  input: T,
  knownSecrets?: string | readonly string[] | null
): T {
  const secrets = normalizeKnownSecrets(knownSecrets);
  return redactSecretsInObject(input, secrets);
}

/**
 * Produces a bounded, token-scrubbed diagnostic error message safe for API responses,
 * SQLite attempt records, and audit logs.
 */
export function sanitizeSplunkErrorMessage(
  err: unknown,
  knownSecrets?: string | readonly string[] | null,
  fallback = 'Splunk HEC operation failed.'
): string {
  const raw =
    err instanceof SafeNetworkError
      ? err.publicMessage
      : err instanceof Error
        ? err.message
        : typeof err === 'string'
          ? err
          : fallback;
  return scrubSplunkSecrets(raw || fallback, knownSecrets).slice(0, 320);
}

/**
 * Canonical dead-letter recursion prevention policy for Splunk HEC and future
 * Splunk Enterprise Security channels (Stages 8O-C E1 & E3-B):
 *
 * 1. When targeting a Splunk ES channel (`splunk_es_notable` or `splunk_es_risk_hec`),
 *    ANY `delivery.dead_lettered` event is unconditionally blocked so dead-lettered
 *    deliveries can NEVER generate an ES Notable Event or ES Risk Event.
 * 2. ANY `delivery.dead_lettered` event originating from `splunk_hec`, reserved ES
 *    providers (`splunk_es_notable`, `splunk_es_risk_hec`), any `splunk_*` provider,
 *    or logical Splunk/ES destinations (`splunk-hec://`, `splunk-es://`,
 *    `splunk-es-notable://`, `splunk-es-risk://`) is blocked from Splunk fan-out.
 * 3. Nested dead-letter events (`originalEventType === 'delivery.dead_lettered'`)
 *    are unconditionally blocked.
 * 4. Known non-Splunk providers (`generic_https_webhook`, `slack_incoming_webhook`)
 *    remain eligible for subscribed Splunk HEC integrations.
 * 5. Unknown, missing, or unrecognized provider types fail closed so new/unvetted
 *    delivery providers cannot silently introduce infinite dead-letter loops.
 */
export function evaluateSplunkDeadLetterLoopGuard(
  eventType: string,
  data: Record<string, unknown>,
  options: {
    readonly targetChannel?: SplunkDeadLetterTargetChannel;
  } = {}
): SplunkDeadLetterLoopGuardReason | null {
  if (eventType !== 'delivery.dead_lettered') {
    return null;
  }

  const targetChannel: SplunkDeadLetterTargetChannel =
    options.targetChannel ?? SPLUNK_HEC_PROVIDER_TYPE;

  if (
    targetChannel === SPLUNK_ES_NOTABLE_PROVIDER_TYPE ||
    targetChannel === SPLUNK_ES_RISK_HEC_PROVIDER_TYPE
  ) {
    return 'loop_guard_splunk_es_dead_letter';
  }

  const providerType = String(data?.providerType ?? '')
    .trim()
    .toLowerCase();
  const destUrl = String(data?.destinationUrl ?? '')
    .trim()
    .toLowerCase();
  const destRef = String(data?.destinationRef ?? '')
    .trim()
    .toLowerCase();
  const originalEventType = String(data?.originalEventType ?? '')
    .trim()
    .toLowerCase();

  const matchesSplunkDestPrefix = SPLUNK_AND_ES_DEAD_LETTER_DEST_PREFIXES.some(
    (prefix) => destUrl.startsWith(prefix) || destRef.startsWith(prefix)
  );

  if (
    KNOWN_SPLUNK_AND_ES_PROVIDER_TYPES.has(providerType) ||
    providerType.startsWith('splunk_') ||
    matchesSplunkDestPrefix
  ) {
    return 'loop_guard_splunk_dead_letter';
  }

  if (originalEventType === 'delivery.dead_lettered') {
    return 'loop_guard_nested_dead_letter';
  }

  if (!KNOWN_NON_SPLUNK_DEAD_LETTER_PROVIDERS.has(providerType)) {
    return 'loop_guard_unknown_provider_dead_letter';
  }

  return null;
}
