import type { DeliveryEngineConfig } from './types.ts';

function parseBoundedInt(
  raw: string | undefined,
  defaultValue: number,
  min: number,
  max: number
): number {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  if (!/^\d+$/.test(raw.trim())) return defaultValue;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed)) return defaultValue;
  return Math.max(min, Math.min(max, parsed));
}

function parseBooleanFlag(
  raw: string | undefined,
  defaultValue: boolean
): boolean {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const lowered = raw.trim().toLowerCase();
  if (lowered === 'true' || lowered === '1' || lowered === 'yes') return true;
  if (lowered === 'false' || lowered === '0' || lowered === 'no') return false;
  return defaultValue;
}

function parseAllowedHosts(raw: string | undefined): readonly string[] {
  if (!raw || !raw.trim()) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(',')) {
    const cleaned = part.trim().toLowerCase();
    if (!cleaned) continue;
    // Allow exact hostnames (hooks.example.com) or explicit subdomain suffix (.example.com)
    if (
      /^\.?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
        cleaned
      ) &&
      !seen.has(cleaned)
    ) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  return out;
}

export const DEFAULT_DELIVERY_ENGINE_CONFIG: DeliveryEngineConfig = {
  workerEnabled: true,
  workerConcurrency: 2,
  pollIntervalMs: 2_000,
  requestTimeoutMs: 10_000,
  maxAttempts: 5,
  baseBackoffMs: 2_000,
  maxBackoffMs: 300_000,
  maxPayloadBytes: 65_536,
  maxResponseBytes: 32_768,
  retentionDays: 30,
  allowedHosts: [],
  redirectsEnabled: false,
  tlsVerifyEnabled: true,
};

/**
 * Loads and bounds environment-managed delivery engine configuration.
 * Never returns or logs secrets.
 */
export function loadDeliveryEngineConfig(
  env: Record<string, string | undefined> = process.env,
  overrides: Partial<DeliveryEngineConfig> = {}
): DeliveryEngineConfig {
  const baseBackoffMs =
    overrides.baseBackoffMs ??
    parseBoundedInt(
      env.SOVAEYE_DELIVERY_BASE_BACKOFF_MS,
      DEFAULT_DELIVERY_ENGINE_CONFIG.baseBackoffMs,
      100,
      60_000
    );
  const rawMaxBackoffMs =
    overrides.maxBackoffMs ??
    parseBoundedInt(
      env.SOVAEYE_DELIVERY_MAX_BACKOFF_MS,
      DEFAULT_DELIVERY_ENGINE_CONFIG.maxBackoffMs,
      1_000,
      3_600_000
    );

  return {
    workerEnabled:
      overrides.workerEnabled ??
      parseBooleanFlag(
        env.SOVAEYE_DELIVERY_WORKER_ENABLED,
        DEFAULT_DELIVERY_ENGINE_CONFIG.workerEnabled
      ),
    workerConcurrency:
      overrides.workerConcurrency ??
      parseBoundedInt(
        env.SOVAEYE_DELIVERY_WORKER_CONCURRENCY,
        DEFAULT_DELIVERY_ENGINE_CONFIG.workerConcurrency,
        1,
        10
      ),
    pollIntervalMs:
      overrides.pollIntervalMs ??
      parseBoundedInt(
        env.SOVAEYE_DELIVERY_POLL_INTERVAL_MS,
        DEFAULT_DELIVERY_ENGINE_CONFIG.pollIntervalMs,
        100,
        60_000
      ),
    requestTimeoutMs:
      overrides.requestTimeoutMs ??
      parseBoundedInt(
        env.SOVAEYE_DELIVERY_REQUEST_TIMEOUT_MS,
        DEFAULT_DELIVERY_ENGINE_CONFIG.requestTimeoutMs,
        500,
        30_000
      ),
    maxAttempts:
      overrides.maxAttempts ??
      parseBoundedInt(
        env.SOVAEYE_DELIVERY_MAX_ATTEMPTS,
        DEFAULT_DELIVERY_ENGINE_CONFIG.maxAttempts,
        1,
        10
      ),
    baseBackoffMs,
    maxBackoffMs: Math.max(baseBackoffMs, rawMaxBackoffMs),
    maxPayloadBytes:
      overrides.maxPayloadBytes ??
      parseBoundedInt(
        env.SOVAEYE_DELIVERY_MAX_PAYLOAD_BYTES,
        DEFAULT_DELIVERY_ENGINE_CONFIG.maxPayloadBytes,
        1_024,
        65_536
      ),
    maxResponseBytes:
      overrides.maxResponseBytes ??
      parseBoundedInt(
        env.SOVAEYE_DELIVERY_MAX_RESPONSE_BYTES,
        DEFAULT_DELIVERY_ENGINE_CONFIG.maxResponseBytes,
        1_024,
        65_536
      ),
    retentionDays:
      overrides.retentionDays ??
      parseBoundedInt(
        env.SOVAEYE_DELIVERY_RETENTION_DAYS,
        DEFAULT_DELIVERY_ENGINE_CONFIG.retentionDays,
        1,
        365
      ),
    allowedHosts:
      overrides.allowedHosts ??
      parseAllowedHosts(env.SOVAEYE_DELIVERY_ALLOWED_HOSTS),
    redirectsEnabled: false,
    tlsVerifyEnabled: true,
  };
}
