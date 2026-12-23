/**
 * Stage 9H — Integration Failure Isolation & Circuit-Breaker Registry.
 *
 * Isolates failures in optional external services (AI Providers, Slack, Generic
 * Webhook Delivery, Splunk HEC, Splunk ES REST, S3-compatible Backup Storage) so
 * external outages never cascade into core security assessment or IAM operations.
 *
 * Security & correctness invariants:
 * - Never initiates outbound network calls on its own.
 * - Never bypasses TLS, SSRF, DNS pinning, authentication, or allowlists.
 * - Never auto-retries non-idempotent operations; strictly tracks outcomes and
 *   suppresses retry storms when an external endpoint is degraded.
 * - All stored error summaries are strictly sanitized to strip credentials/tokens.
 */

import type {
  CircuitBreakerSnapshot,
  CircuitBreakerState,
  IntegrationFailureCategory,
  IsolatedIntegrationKey,
} from './types';

export interface CircuitBreakerConfig {
  readonly failureThreshold: number;
  readonly cooldownMs: number;
}

const DEFAULT_INTEGRATION_SPECS: ReadonlyArray<{
  readonly key: IsolatedIntegrationKey;
  readonly label: string;
  readonly failureThreshold: number;
  readonly cooldownMs: number;
}> = [
  {
    key: 'ai_providers',
    label: 'AI Providers',
    failureThreshold: 3,
    cooldownMs: 60_000,
  },
  {
    key: 'slack_webhooks',
    label: 'Slack Webhooks',
    failureThreshold: 5,
    cooldownMs: 60_000,
  },
  {
    key: 'webhook_delivery',
    label: 'Generic Webhook Delivery',
    failureThreshold: 5,
    cooldownMs: 60_000,
  },
  {
    key: 'splunk_hec',
    label: 'Splunk HEC',
    failureThreshold: 5,
    cooldownMs: 60_000,
  },
  {
    key: 'splunk_es_rest',
    label: 'Splunk ES REST (Read-Only)',
    failureThreshold: 3,
    cooldownMs: 90_000,
  },
  {
    key: 's3_backup_storage',
    label: 'S3-Compatible Backup Storage',
    failureThreshold: 3,
    cooldownMs: 120_000,
  },
];

export const VALID_ISOLATED_INTEGRATION_KEYS: ReadonlySet<IsolatedIntegrationKey> = new Set(
  DEFAULT_INTEGRATION_SPECS.map((s) => s.key)
);

export function sanitizeIntegrationErrorMessage(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const cleaned = raw
    .replace(/https?:\/\/hooks\.slack\.com\/services\/[^\s"']+/gi, 'https://hooks.slack.com/services/[REDACTED]')
    .replace(/(Bearer|Splunk|Basic|AWS4-HMAC-SHA256)\s+[^\s"',;]+/gi, '$1 [REDACTED]')
    .replace(/(api[_-]?key|token|secret|password|authorization|credential)\s*[:=]\s*[^\s"',;]+/gi, '$1=[REDACTED]')
    .replace(/sk-[a-zA-Z0-9_-]{8,}/g, '[REDACTED_KEY]')
    .replace(/AKIA[0-9A-Z]{12,}/g, '[REDACTED_ACCESS_KEY]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 220);
  return cleaned.length > 0 ? cleaned : null;
}

/**
 * Classifies an integration failure from HTTP status or error message into a
 * structured failure category.
 */
export function classifyIntegrationFailure(input: {
  readonly httpStatus?: number | null;
  readonly errorCode?: string | null;
  readonly errorMessage?: string | null;
}): IntegrationFailureCategory {
  const status = input.httpStatus ?? null;
  const combined = `${input.errorCode ?? ''} ${input.errorMessage ?? ''}`.toLowerCase();

  if (status === 429 || /rate.?limit|too many requests|429/.test(combined)) {
    return 'rate_limited_429';
  }
  if (status === 401 || status === 403 || /unauthorized|forbidden|invalid.?token|auth.?fail|signaturedoesnotmatch/.test(combined)) {
    return 'auth_failure';
  }
  if (status !== null && status >= 500 && status <= 599) {
    return 'server_error_5xx';
  }
  if (status === 404 || /nosuchkey|nosuchbucket|object.*unavailable|not found/.test(combined)) {
    return 'remote_unavailable';
  }
  if (status !== null && status >= 400 && status <= 499) {
    return 'client_error_4xx';
  }
  if (/ssrf|allowlist|private.?network|blocked.?host|redirect.?rejected/.test(combined)) {
    return 'ssrf_blocked';
  }
  if (/tls|cert|certificate|ssl|self.?signed|unable_to_verify/.test(combined)) {
    return 'tls_error';
  }
  if (/timeout|timed.?out|aborted|etimedout/.test(combined)) {
    return 'network_timeout';
  }
  if (/econnreset|socket hang up|connection reset/.test(combined)) {
    return 'connection_reset';
  }
  if (/econnrefused|connection refused/.test(combined)) {
    return 'connection_refused';
  }
  if (/enotfound|eai_again|dns/.test(combined)) {
    return 'dns_failure';
  }
  if (/sha-?256|hash.?mismatch|checksum|integrity/.test(combined)) {
    return 'integrity_mismatch';
  }
  if (/500|502|503|504|internal server error|bad gateway|service unavailable/.test(combined)) {
    return 'server_error_5xx';
  }
  return 'unknown_error';
}

interface InternalCircuitEntry {
  readonly key: IsolatedIntegrationKey;
  readonly label: string;
  failureThreshold: number;
  cooldownMs: number;
  state: CircuitBreakerState;
  consecutiveFailures: number;
  totalFailures: number;
  totalSuccesses: number;
  rejectedWhileOpenCount: number;
  lastFailureCategory: IntegrationFailureCategory;
  lastFailureAtMs: number | null;
  lastSuccessAtMs: number | null;
  openedAtMs: number | null;
  halfOpenProbeInFlight: boolean;
  lastErrorSummary: string | null;
}

export class CircuitBreakerOpenError extends Error {
  readonly code = 'CIRCUIT_BREAKER_OPEN';
  readonly integrationKey: IsolatedIntegrationKey;
  readonly nextProbeAt: string | null;

  constructor(integrationKey: IsolatedIntegrationKey, nextProbeAt: string | null) {
    super(
      `Integration "${integrationKey}" is temporarily isolated due to repeated upstream failures (circuit open${nextProbeAt ? `; next probe after ${nextProbeAt}` : ''}).`
    );
    this.name = 'CircuitBreakerOpenError';
    this.integrationKey = integrationKey;
    this.nextProbeAt = nextProbeAt;
  }
}

export interface CircuitBreakerRegistryOptions {
  readonly nowProvider?: () => number;
  readonly overrides?: Partial<Record<IsolatedIntegrationKey, Partial<CircuitBreakerConfig>>>;
}

/**
 * Deterministic in-process circuit-breaker registry for optional external integrations.
 * Transitions:
 * - `closed` -> `open` when consecutive transient/upstream failures >= `failureThreshold`.
 * - `open` -> `half_open` after `cooldownMs` has elapsed (allows one bounded probe).
 * - `half_open` -> `closed` on probe success, or immediately back to `open` on probe failure.
 */
export class CircuitBreakerRegistry {
  private readonly nowProvider: () => number;
  private readonly entries = new Map<IsolatedIntegrationKey, InternalCircuitEntry>();

  constructor(options: CircuitBreakerRegistryOptions = {}) {
    this.nowProvider = options.nowProvider ?? (() => Date.now());
    for (const spec of DEFAULT_INTEGRATION_SPECS) {
      const override = options.overrides?.[spec.key];
      this.entries.set(spec.key, {
        key: spec.key,
        label: spec.label,
        failureThreshold: Math.max(1, override?.failureThreshold ?? spec.failureThreshold),
        cooldownMs: Math.max(500, override?.cooldownMs ?? spec.cooldownMs),
        state: 'closed',
        consecutiveFailures: 0,
        totalFailures: 0,
        totalSuccesses: 0,
        rejectedWhileOpenCount: 0,
        lastFailureCategory: 'none',
        lastFailureAtMs: null,
        lastSuccessAtMs: null,
        openedAtMs: null,
        halfOpenProbeInFlight: false,
        lastErrorSummary: null,
      });
    }
  }

  private getEntry(key: IsolatedIntegrationKey): InternalCircuitEntry {
    const entry = this.entries.get(key);
    if (!entry) {
      throw new Error(`Unknown isolated integration key: ${key}`);
    }
    return entry;
  }

  private evaluateEffectiveState(entry: InternalCircuitEntry, nowMs: number): CircuitBreakerState {
    if (entry.state === 'open' && entry.openedAtMs !== null) {
      if (nowMs - entry.openedAtMs >= entry.cooldownMs) {
        entry.state = 'half_open';
        entry.halfOpenProbeInFlight = false;
      }
    }
    return entry.state;
  }

  /**
   * Checks whether an outbound call to the integration is currently permitted.
   * When `open`, suppresses retry storms without touching the network.
   * When `half_open`, allows exactly one concurrent recovery probe.
   */
  canExecute(key: IsolatedIntegrationKey): {
    readonly allowed: boolean;
    readonly state: CircuitBreakerState;
    readonly nextProbeAt: string | null;
  } {
    const entry = this.getEntry(key);
    const nowMs = this.nowProvider();
    const state = this.evaluateEffectiveState(entry, nowMs);

    if (state === 'open') {
      entry.rejectedWhileOpenCount += 1;
      const nextProbeAt =
        entry.openedAtMs !== null
          ? new Date(entry.openedAtMs + entry.cooldownMs).toISOString()
          : null;
      return { allowed: false, state: 'open', nextProbeAt };
    }

    if (state === 'half_open') {
      if (entry.halfOpenProbeInFlight) {
        entry.rejectedWhileOpenCount += 1;
        return {
          allowed: false,
          state: 'half_open',
          nextProbeAt: new Date(nowMs + 5000).toISOString(),
        };
      }
      entry.halfOpenProbeInFlight = true;
      return { allowed: true, state: 'half_open', nextProbeAt: null };
    }

    return { allowed: true, state: 'closed', nextProbeAt: null };
  }

  recordSuccess(key: IsolatedIntegrationKey): CircuitBreakerSnapshot {
    const entry = this.getEntry(key);
    const nowMs = this.nowProvider();
    entry.state = 'closed';
    entry.consecutiveFailures = 0;
    entry.totalSuccesses += 1;
    entry.lastSuccessAtMs = nowMs;
    entry.openedAtMs = null;
    entry.halfOpenProbeInFlight = false;
    entry.lastFailureCategory = 'none';
    entry.lastErrorSummary = null;
    return this.toSnapshot(entry, nowMs);
  }

  recordFailure(
    key: IsolatedIntegrationKey,
    input: {
      readonly category?: IntegrationFailureCategory;
      readonly httpStatus?: number | null;
      readonly errorCode?: string | null;
      readonly errorMessage?: string | null;
    }
  ): CircuitBreakerSnapshot {
    const entry = this.getEntry(key);
    const nowMs = this.nowProvider();
    const category =
      input.category ??
      classifyIntegrationFailure({
        httpStatus: input.httpStatus,
        errorCode: input.errorCode,
        errorMessage: input.errorMessage,
      });

    entry.totalFailures += 1;
    entry.consecutiveFailures += 1;
    entry.lastFailureCategory = category;
    entry.lastFailureAtMs = nowMs;
    entry.lastErrorSummary = sanitizeIntegrationErrorMessage(input.errorMessage);
    entry.halfOpenProbeInFlight = false;

    if (entry.state === 'half_open' || entry.consecutiveFailures >= entry.failureThreshold) {
      entry.state = 'open';
      entry.openedAtMs = nowMs;
    }

    return this.toSnapshot(entry, nowMs);
  }

  /**
   * Executes an async operation guarded by the integration's circuit breaker.
   * Never automatically retries the operation; simply isolates repeated upstream failures.
   */
  async executeGuarded<T>(
    key: IsolatedIntegrationKey,
    operation: () => Promise<T>,
    classifyError?: (err: unknown) => {
      readonly category?: IntegrationFailureCategory;
      readonly httpStatus?: number | null;
      readonly errorCode?: string | null;
      readonly errorMessage?: string | null;
    }
  ): Promise<T> {
    const gate = this.canExecute(key);
    if (!gate.allowed) {
      throw new CircuitBreakerOpenError(key, gate.nextProbeAt);
    }

    try {
      const result = await operation();
      this.recordSuccess(key);
      return result;
    } catch (err) {
      const details = classifyError
        ? classifyError(err)
        : {
            errorMessage: err instanceof Error ? err.message : String(err),
          };
      this.recordFailure(key, details);
      throw err;
    }
  }

  /**
   * Explicit authorized operator reset: returns a circuit breaker to `closed`
   * without initiating any outbound network traffic.
   */
  reset(key: IsolatedIntegrationKey): CircuitBreakerSnapshot {
    const entry = this.getEntry(key);
    const nowMs = this.nowProvider();
    entry.state = 'closed';
    entry.consecutiveFailures = 0;
    entry.openedAtMs = null;
    entry.halfOpenProbeInFlight = false;
    return this.toSnapshot(entry, nowMs);
  }

  getSnapshot(key: IsolatedIntegrationKey): CircuitBreakerSnapshot {
    const entry = this.getEntry(key);
    return this.toSnapshot(entry, this.nowProvider());
  }

  listSnapshots(): CircuitBreakerSnapshot[] {
    const nowMs = this.nowProvider();
    return Array.from(this.entries.values()).map((entry) => this.toSnapshot(entry, nowMs));
  }

  private toSnapshot(entry: InternalCircuitEntry, nowMs: number): CircuitBreakerSnapshot {
    const state = this.evaluateEffectiveState(entry, nowMs);
    const nextProbeAt =
      state === 'open' && entry.openedAtMs !== null
        ? new Date(entry.openedAtMs + entry.cooldownMs).toISOString()
        : null;

    return {
      integrationKey: entry.key,
      label: entry.label,
      state,
      failureThreshold: entry.failureThreshold,
      cooldownMs: entry.cooldownMs,
      consecutiveFailures: entry.consecutiveFailures,
      totalFailures: entry.totalFailures,
      totalSuccesses: entry.totalSuccesses,
      rejectedWhileOpenCount: entry.rejectedWhileOpenCount,
      lastFailureCategory: entry.lastFailureCategory,
      lastFailureAt:
        entry.lastFailureAtMs !== null ? new Date(entry.lastFailureAtMs).toISOString() : null,
      lastSuccessAt:
        entry.lastSuccessAtMs !== null ? new Date(entry.lastSuccessAtMs).toISOString() : null,
      openedAt: entry.openedAtMs !== null ? new Date(entry.openedAtMs).toISOString() : null,
      nextProbeAt,
      lastErrorSummary: entry.lastErrorSummary,
      retryStormSuppressed: state === 'open' || entry.rejectedWhileOpenCount > 0,
    };
  }
}
