/**
 * Stage 9I — Bounded In-Process Performance Measurement Collector.
 *
 * Design guarantees:
 * - Strictly bounded circular buffers (no unbounded memory growth under sustained load).
 * - Route key normalization prevents cardinality explosion across dynamic IDs.
 * - Uses native Node.js `perf_hooks.monitorEventLoopDelay`, `performance.now()`,
 *   `process.cpuUsage()`, and `process.memoryUsage()` (zero extra npm dependencies).
 * - Clean `stop()` lifecycle disables event-loop histogram and interval timer cleanly.
 * - Explicitly reports `available: false` when no samples exist; never fabricates numbers.
 */

import { monitorEventLoopDelay, performance, type IntervalHistogram } from 'node:perf_hooks';
import type { NextFunction, Request, Response } from 'express';
import type {
  CpuMemoryTelemetry,
  EndpointPerformanceMetrics,
  EventLoopLagMetrics,
  LatencyPercentiles,
  MemoryTrendPoint,
  PerformanceHealthStatus,
  PerformanceMeasurementBounds,
  WorkloadCategory,
  WorkloadDurationSummary,
} from './types';

export const DEFAULT_MAX_GLOBAL_LATENCY_SAMPLES = 512;
export const DEFAULT_MAX_ROUTE_LATENCY_SAMPLES = 128;
export const DEFAULT_MAX_TRACKED_ROUTES = 64;
export const DEFAULT_MAX_MEMORY_HISTORY_POINTS = 120;
export const DEFAULT_MAX_WORKLOAD_SAMPLES = 100;
export const DEFAULT_RESOURCE_SAMPLE_INTERVAL_MS = 30_000;
export const DEFAULT_EVENT_LOOP_RESOLUTION_MS = 20;

const WORKLOAD_LABELS: Record<WorkloadCategory, string> = {
  assessment: 'Web & API Assessments',
  scanner: 'Scanner Modules',
  enterprise_module: 'Enterprise Assessment Modules',
  backup: 'SQLite Backups',
  replication: 'Off-Site Backup Replication',
  compliance: 'Compliance Evaluations',
  worker_tick: 'Background Worker Cycles',
};

const ALL_WORKLOAD_CATEGORIES: readonly WorkloadCategory[] = [
  'assessment',
  'scanner',
  'enterprise_module',
  'backup',
  'replication',
  'compliance',
  'worker_tick',
];

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

/**
 * Fixed-capacity circular numeric buffer with O(1) insertion and bounded memory.
 */
export class BoundedNumericRingBuffer {
  readonly capacity: number;
  private readonly buffer: Float64Array;
  private writeIndex = 0;
  private filled = 0;

  constructor(capacity: number) {
    this.capacity = Math.max(1, Math.floor(capacity));
    this.buffer = new Float64Array(this.capacity);
  }

  push(value: number): void {
    if (!Number.isFinite(value)) return;
    this.buffer[this.writeIndex] = Math.max(0, value);
    this.writeIndex = (this.writeIndex + 1) % this.capacity;
    if (this.filled < this.capacity) {
      this.filled += 1;
    }
  }

  size(): number {
    return this.filled;
  }

  toArray(): number[] {
    if (this.filled === 0) return [];
    const out = new Array<number>(this.filled);
    if (this.filled < this.capacity) {
      for (let i = 0; i < this.filled; i += 1) {
        out[i] = this.buffer[i];
      }
    } else {
      let idx = this.writeIndex;
      for (let i = 0; i < this.capacity; i += 1) {
        out[i] = this.buffer[idx];
        idx = (idx + 1) % this.capacity;
      }
    }
    return out;
  }

  clear(): void {
    this.writeIndex = 0;
    this.filled = 0;
  }
}

/**
 * Deterministic percentile calculation (nearest-rank on sorted samples).
 * Returns null when the input array is empty.
 */
export function computeLatencyPercentiles(
  samples: readonly number[]
): LatencyPercentiles | null {
  const valid = samples.filter((n) => Number.isFinite(n) && n >= 0);
  if (valid.length === 0) return null;
  const sorted = [...valid].sort((a, b) => a - b);
  const count = sorted.length;
  let sum = 0;
  for (let i = 0; i < count; i += 1) {
    sum += sorted[i];
  }
  const pick = (p: number): number => {
    const rank = Math.ceil((p / 100) * count) - 1;
    const clamped = Math.max(0, Math.min(count - 1, rank));
    return round2(sorted[clamped]);
  };
  return {
    count,
    minMs: round2(sorted[0]),
    avgMs: round2(sum / count),
    p50Ms: pick(50),
    p95Ms: pick(95),
    p99Ms: pick(99),
    maxMs: round2(sorted[count - 1]),
  };
}

/**
 * Normalizes dynamic API path segments into `:id` placeholders to prevent
 * unbounded route cardinality under high-volume traffic.
 */
export function normalizeApiRoutePath(rawPath: string): string {
  const withoutQuery = rawPath.split('?')[0] || '/';
  const segments = withoutQuery.split('/').filter(Boolean);
  if (segments.length === 0) return '/';

  const normalized = segments.map((seg, idx) => {
    if (idx <= 1) return seg;
    // UUID v4 or generic UUID
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) {
      return ':id';
    }
    // Prefixed entity IDs (e.g. aud_..., ass_..., dlv_..., usr_..., bak_..., rem_..., ra_...)
    if (
      /^(aud|ass|sim|dlv|rem|ra|eval|sched|usr|rol|ses|bak|rep|slk|spl|es|esmut|aip|prof|cred|alrt|inc|rec)_[A-Za-z0-9._-]+$/i.test(
        seg
      )
    ) {
      return ':id';
    }
    // Pure numeric IDs or long hex/base64url tokens
    if (/^\d+$/.test(seg) || /^[0-9a-f]{16,}$/i.test(seg) || seg.length >= 28) {
      return ':id';
    }
    return seg;
  });

  return `/${normalized.join('/')}`;
}

interface RouteBucket {
  readonly routeKey: string;
  readonly method: string;
  readonly pathPattern: string;
  requestCount: number;
  error4xxCount: number;
  error5xxCount: number;
  lastStatusCode: number;
  lastSeenAt: string;
  readonly latencies: BoundedNumericRingBuffer;
}

interface WorkloadBucket {
  readonly category: WorkloadCategory;
  totalRuns: number;
  succeededRuns: number;
  failedRuns: number;
  lastRunAt: string | null;
  lastDurationMs: number | null;
  readonly durations: BoundedNumericRingBuffer;
}

export interface PerformanceCollectorOptions {
  readonly startedAtMs?: number;
  readonly maxGlobalLatencySamples?: number;
  readonly maxRouteLatencySamples?: number;
  readonly maxTrackedRoutes?: number;
  readonly maxMemoryHistoryPoints?: number;
  readonly maxWorkloadSamplesPerCategory?: number;
  readonly resourceSampleIntervalMs?: number;
  readonly enableEventLoopMonitor?: boolean;
  readonly enablePeriodicSampling?: boolean;
  readonly nowProvider?: () => Date;
  readonly memoryUsageProvider?: () => {
    rss: number;
    heapUsed: number;
    heapTotal: number;
    external?: number;
  };
}

export class PerformanceCollector {
  readonly bounds: PerformanceMeasurementBounds;
  private readonly startedAtMs: number;
  private readonly nowProvider: () => Date;
  private readonly memoryUsageProvider: () => {
    rss: number;
    heapUsed: number;
    heapTotal: number;
    external?: number;
  };

  private readonly globalLatencies: BoundedNumericRingBuffer;
  private readonly routes = new Map<string, RouteBucket>();
  private readonly workloads = new Map<WorkloadCategory, WorkloadBucket>();
  private readonly memoryHistory: MemoryTrendPoint[] = [];

  private totalApiRequests = 0;
  private totalApiErrors4xx = 0;
  private totalApiErrors5xx = 0;
  private overflowRouteCount = 0;

  private lastCpuUsage: NodeJS.CpuUsage;
  private lastCpuHrTimeNs: bigint;
  private lastComputedCpuPercent: number | null = null;
  private totalCpuUserMs = 0;
  private totalCpuSystemMs = 0;

  private eventLoopHistogram: IntervalHistogram | null = null;
  private sampleTimer: ReturnType<typeof setInterval> | null = null;
  private stopped = false;

  constructor(options: PerformanceCollectorOptions = {}) {
    this.startedAtMs = options.startedAtMs ?? Date.now();
    this.nowProvider = options.nowProvider ?? (() => new Date());
    this.memoryUsageProvider = options.memoryUsageProvider ?? (() => process.memoryUsage());

    this.bounds = {
      maxGlobalLatencySamples: Math.max(
        16,
        options.maxGlobalLatencySamples ?? DEFAULT_MAX_GLOBAL_LATENCY_SAMPLES
      ),
      maxRouteLatencySamples: Math.max(
        16,
        options.maxRouteLatencySamples ?? DEFAULT_MAX_ROUTE_LATENCY_SAMPLES
      ),
      maxTrackedRoutes: Math.max(8, options.maxTrackedRoutes ?? DEFAULT_MAX_TRACKED_ROUTES),
      maxMemoryHistoryPoints: Math.max(
        10,
        options.maxMemoryHistoryPoints ?? DEFAULT_MAX_MEMORY_HISTORY_POINTS
      ),
      maxWorkloadSamplesPerCategory: Math.max(
        10,
        options.maxWorkloadSamplesPerCategory ?? DEFAULT_MAX_WORKLOAD_SAMPLES
      ),
      resourceSampleIntervalMs: Math.max(
        1000,
        options.resourceSampleIntervalMs ?? DEFAULT_RESOURCE_SAMPLE_INTERVAL_MS
      ),
    };

    this.globalLatencies = new BoundedNumericRingBuffer(this.bounds.maxGlobalLatencySamples);

    for (const category of ALL_WORKLOAD_CATEGORIES) {
      this.workloads.set(category, {
        category,
        totalRuns: 0,
        succeededRuns: 0,
        failedRuns: 0,
        lastRunAt: null,
        lastDurationMs: null,
        durations: new BoundedNumericRingBuffer(this.bounds.maxWorkloadSamplesPerCategory),
      });
    }

    this.lastCpuUsage = process.cpuUsage();
    this.lastCpuHrTimeNs = process.hrtime.bigint();

    if (options.enableEventLoopMonitor !== false) {
      try {
        this.eventLoopHistogram = monitorEventLoopDelay({
          resolution: DEFAULT_EVENT_LOOP_RESOLUTION_MS,
        });
        this.eventLoopHistogram.enable();
      } catch {
        this.eventLoopHistogram = null;
      }
    }

    // Record initial baseline resource point
    this.recordResourceSample();

    if (options.enablePeriodicSampling !== false) {
      this.sampleTimer = setInterval(() => {
        if (this.stopped) return;
        this.recordResourceSample();
      }, this.bounds.resourceSampleIntervalMs);
      this.sampleTimer.unref?.();
    }
  }

  /**
   * Records a single completed HTTP API request measurement.
   */
  recordApiRequest(input: {
    readonly method: string;
    readonly path: string;
    readonly statusCode: number;
    readonly durationMs: number;
  }): void {
    const method = String(input.method || 'GET').toUpperCase();
    const pathPattern = normalizeApiRoutePath(input.path || '/');
    const routeKey = `${method} ${pathPattern}`;
    const durationMs = Math.max(0, Number.isFinite(input.durationMs) ? input.durationMs : 0);
    const statusCode = Number.isFinite(input.statusCode) ? input.statusCode : 500;
    const nowIso = this.nowProvider().toISOString();

    this.totalApiRequests += 1;
    if (statusCode >= 500) {
      this.totalApiErrors5xx += 1;
    } else if (statusCode >= 400) {
      this.totalApiErrors4xx += 1;
    }
    this.globalLatencies.push(durationMs);

    let bucket = this.routes.get(routeKey);
    if (!bucket) {
      if (this.routes.size >= this.bounds.maxTrackedRoutes) {
        this.overflowRouteCount += 1;
        const overflowKey = `${method} /api/:other`;
        bucket = this.routes.get(overflowKey);
        if (!bucket) {
          bucket = {
            routeKey: overflowKey,
            method,
            pathPattern: '/api/:other',
            requestCount: 0,
            error4xxCount: 0,
            error5xxCount: 0,
            lastStatusCode: statusCode,
            lastSeenAt: nowIso,
            latencies: new BoundedNumericRingBuffer(this.bounds.maxRouteLatencySamples),
          };
          this.routes.set(overflowKey, bucket);
        }
      } else {
        bucket = {
          routeKey,
          method,
          pathPattern,
          requestCount: 0,
          error4xxCount: 0,
          error5xxCount: 0,
          lastStatusCode: statusCode,
          lastSeenAt: nowIso,
          latencies: new BoundedNumericRingBuffer(this.bounds.maxRouteLatencySamples),
        };
        this.routes.set(routeKey, bucket);
      }
    }

    bucket.requestCount += 1;
    if (statusCode >= 500) {
      bucket.error5xxCount += 1;
    } else if (statusCode >= 400) {
      bucket.error4xxCount += 1;
    }
    bucket.lastStatusCode = statusCode;
    bucket.lastSeenAt = nowIso;
    bucket.latencies.push(durationMs);
  }

  /**
   * Records execution duration for a backend operational workload
   * (assessments, scanners, enterprise modules, backups, compliance, workers).
   */
  recordWorkloadExecution(
    category: WorkloadCategory,
    durationMs: number,
    outcome: 'success' | 'failure' = 'success'
  ): void {
    const bucket = this.workloads.get(category);
    if (!bucket) return;
    const clampedMs = Math.max(0, Number.isFinite(durationMs) ? durationMs : 0);
    bucket.totalRuns += 1;
    if (outcome === 'success') {
      bucket.succeededRuns += 1;
    } else {
      bucket.failedRuns += 1;
    }
    bucket.lastRunAt = this.nowProvider().toISOString();
    bucket.lastDurationMs = round2(clampedMs);
    bucket.durations.push(clampedMs);
  }

  /**
   * Express middleware timing all `/api/*` requests with minimal overhead.
   */
  createRequestTimingMiddleware(): (req: Request, res: Response, next: NextFunction) => void {
    return (req: Request, res: Response, next: NextFunction) => {
      if (!req.path.startsWith('/api/')) {
        next();
        return;
      }
      const startNs = performance.now();
      const capturedPath = req.originalUrl || req.path;
      const capturedMethod = req.method;
      res.on('finish', () => {
        const durationMs = performance.now() - startNs;
        this.recordApiRequest({
          method: capturedMethod,
          path: capturedPath,
          statusCode: res.statusCode,
          durationMs,
        });
      });
      next();
    };
  }

  /**
   * Captures a bounded CPU + memory telemetry point.
   */
  recordResourceSample(): MemoryTrendPoint {
    const nowIso = this.nowProvider().toISOString();
    const mem = this.memoryUsageProvider();
    const rssMb = round1(mem.rss / (1024 * 1024));
    const heapUsedMb = round1(mem.heapUsed / (1024 * 1024));
    const heapTotalMb = round1(mem.heapTotal / (1024 * 1024));
    const externalMb = round1((mem.external ?? 0) / (1024 * 1024));

    const nowHrNs = process.hrtime.bigint();
    const elapsedUs = Number(nowHrNs - this.lastCpuHrTimeNs) / 1000;
    const cpuDelta = process.cpuUsage(this.lastCpuUsage);
    this.totalCpuUserMs += cpuDelta.user / 1000;
    this.totalCpuSystemMs += cpuDelta.system / 1000;

    let cpuPercent: number | null = this.lastComputedCpuPercent;
    if (elapsedUs >= 100_000) {
      // Only compute CPU % when >= 100ms elapsed since previous sample to avoid noisy spikes
      const totalCpuUs = cpuDelta.user + cpuDelta.system;
      cpuPercent = round1(Math.max(0, (totalCpuUs / elapsedUs) * 100));
      this.lastComputedCpuPercent = cpuPercent;
      this.lastCpuUsage = process.cpuUsage();
      this.lastCpuHrTimeNs = nowHrNs;
    }

    const point: MemoryTrendPoint = {
      timestamp: nowIso,
      rssMb,
      heapUsedMb,
      heapTotalMb,
      externalMb,
      cpuPercent,
    };

    this.memoryHistory.push(point);
    if (this.memoryHistory.length > this.bounds.maxMemoryHistoryPoints) {
      this.memoryHistory.splice(0, this.memoryHistory.length - this.bounds.maxMemoryHistoryPoints);
    }

    return point;
  }

  getEventLoopMetrics(): EventLoopLagMetrics {
    if (!this.eventLoopHistogram) {
      return {
        available: false,
        resolutionMs: DEFAULT_EVENT_LOOP_RESOLUTION_MS,
        minMs: null,
        meanMs: null,
        p50Ms: null,
        p95Ms: null,
        p99Ms: null,
        maxMs: null,
        status: 'healthy',
        note: 'Event-loop delay histogram is not active in this runtime configuration.',
      };
    }

    const count = this.eventLoopHistogram.count;
    if (!count || count <= 0) {
      return {
        available: false,
        resolutionMs: DEFAULT_EVENT_LOOP_RESOLUTION_MS,
        minMs: null,
        meanMs: null,
        p50Ms: null,
        p95Ms: null,
        p99Ms: null,
        maxMs: null,
        status: 'healthy',
        note: 'Event-loop monitor initialized; awaiting first interval tick.',
      };
    }

    const toMs = (ns: number): number | null => {
      if (!Number.isFinite(ns) || ns < 0) return null;
      return round2(ns / 1e6);
    };

    const minMs = toMs(this.eventLoopHistogram.min);
    const meanMs = toMs(this.eventLoopHistogram.mean);
    const p50Ms = toMs(this.eventLoopHistogram.percentile(50));
    const p95Ms = toMs(this.eventLoopHistogram.percentile(95));
    const p99Ms = toMs(this.eventLoopHistogram.percentile(99));
    const maxMs = toMs(this.eventLoopHistogram.max);

    let status: PerformanceHealthStatus = 'healthy';
    if (p95Ms !== null && p95Ms >= 250) {
      status = 'unhealthy';
    } else if (p95Ms !== null && p95Ms >= 100) {
      status = 'degraded';
    }

    return {
      available: true,
      resolutionMs: DEFAULT_EVENT_LOOP_RESOLUTION_MS,
      minMs,
      meanMs,
      p50Ms,
      p95Ms,
      p99Ms,
      maxMs,
      status,
      note: `Measured via Node.js perf_hooks.monitorEventLoopDelay (${count} ticks sampled).`,
    };
  }

  getCpuMemoryTelemetry(thresholds?: {
    readonly warnRssMb?: number;
    readonly criticalRssMb?: number;
  }): CpuMemoryTelemetry {
    const latest = this.recordResourceSample();
    const warnRssMb = thresholds?.warnRssMb ?? 768;
    const criticalRssMb = thresholds?.criticalRssMb ?? 1536;
    const heapUtilizationPercent =
      latest.heapTotalMb > 0 ? round1((latest.heapUsedMb / latest.heapTotalMb) * 100) : 0;

    let memoryGrowthMbPerHour: number | null = null;
    let memoryGrowthAvailable = false;
    let memoryGrowthNote =
      'Insufficient history (requires >= 2 resource samples spanning at least 10 seconds).';

    if (this.memoryHistory.length >= 2) {
      const first = this.memoryHistory[0];
      const last = this.memoryHistory[this.memoryHistory.length - 1];
      const deltaMs = Date.parse(last.timestamp) - Date.parse(first.timestamp);
      if (Number.isFinite(deltaMs) && deltaMs >= 10_000) {
        const deltaHours = deltaMs / 3_600_000;
        memoryGrowthMbPerHour = round2((last.rssMb - first.rssMb) / deltaHours);
        memoryGrowthAvailable = true;
        memoryGrowthNote = `Observed RSS delta over ${Math.round(deltaMs / 1000)}s (${this.memoryHistory.length} samples).`;
      }
    }

    const status: PerformanceHealthStatus =
      latest.rssMb >= criticalRssMb
        ? 'unhealthy'
        : latest.rssMb >= warnRssMb
          ? 'degraded'
          : 'healthy';

    return {
      rssMb: latest.rssMb,
      heapUsedMb: latest.heapUsedMb,
      heapTotalMb: latest.heapTotalMb,
      externalMb: latest.externalMb,
      heapUtilizationPercent,
      cpuPercent: latest.cpuPercent,
      cpuAvailable: latest.cpuPercent !== null,
      cpuUserMs: round1(this.totalCpuUserMs),
      cpuSystemMs: round1(this.totalCpuSystemMs),
      memoryGrowthMbPerHour,
      memoryGrowthAvailable,
      memoryGrowthNote,
      sampleCount: this.memoryHistory.length,
      maxHistoryPoints: this.bounds.maxMemoryHistoryPoints,
      history: [...this.memoryHistory],
      status,
    };
  }

  getApiMetrics(nowMs = this.nowProvider().getTime()): {
    readonly available: boolean;
    readonly totalRequests: number;
    readonly totalErrors4xx: number;
    readonly totalErrors5xx: number;
    readonly errorRatePercent: number;
    readonly requestsPerSecond: number;
    readonly latency: LatencyPercentiles | null;
    readonly trackedRouteCount: number;
    readonly overflowRouteCount: number;
    readonly endpoints: EndpointPerformanceMetrics[];
    readonly note: string;
  } {
    const uptimeSec = Math.max(1, (nowMs - this.startedAtMs) / 1000);
    const latency = computeLatencyPercentiles(this.globalLatencies.toArray());
    const totalErrors = this.totalApiErrors4xx + this.totalApiErrors5xx;
    const errorRatePercent =
      this.totalApiRequests > 0 ? round2((totalErrors / this.totalApiRequests) * 100) : 0;
    const requestsPerSecond = round2(this.totalApiRequests / uptimeSec);

    const endpoints: EndpointPerformanceMetrics[] = [];
    for (const bucket of this.routes.values()) {
      const bucketLatency = computeLatencyPercentiles(bucket.latencies.toArray());
      if (!bucketLatency) continue;
      const errCount = bucket.error4xxCount + bucket.error5xxCount;
      endpoints.push({
        routeKey: bucket.routeKey,
        method: bucket.method,
        pathPattern: bucket.pathPattern,
        requestCount: bucket.requestCount,
        error4xxCount: bucket.error4xxCount,
        error5xxCount: bucket.error5xxCount,
        errorRatePercent:
          bucket.requestCount > 0 ? round2((errCount / bucket.requestCount) * 100) : 0,
        requestsPerSecond: round2(bucket.requestCount / uptimeSec),
        latency: bucketLatency,
        lastStatusCode: bucket.lastStatusCode,
        lastSeenAt: bucket.lastSeenAt,
      });
    }

    endpoints.sort((a, b) => b.latency.p95Ms - a.latency.p95Ms || b.requestCount - a.requestCount);

    return {
      available: this.totalApiRequests > 0,
      totalRequests: this.totalApiRequests,
      totalErrors4xx: this.totalApiErrors4xx,
      totalErrors5xx: this.totalApiErrors5xx,
      errorRatePercent,
      requestsPerSecond,
      latency,
      trackedRouteCount: this.routes.size,
      overflowRouteCount: this.overflowRouteCount,
      endpoints,
      note:
        this.totalApiRequests > 0
          ? `Rolling window up to ${this.bounds.maxGlobalLatencySamples} global samples across ${this.routes.size} normalized route bucket(s) (cap ${this.bounds.maxTrackedRoutes}).`
          : 'No API requests recorded in current process session yet.',
    };
  }

  getWorkloadSummaries(): WorkloadDurationSummary[] {
    const out: WorkloadDurationSummary[] = [];
    for (const category of ALL_WORKLOAD_CATEGORIES) {
      const bucket = this.workloads.get(category);
      if (!bucket) continue;
      const latency = computeLatencyPercentiles(bucket.durations.toArray());
      const available = bucket.totalRuns > 0 && latency !== null;
      out.push({
        category,
        label: WORKLOAD_LABELS[category],
        available,
        totalRuns: bucket.totalRuns,
        succeededRuns: bucket.succeededRuns,
        failedRuns: bucket.failedRuns,
        latency,
        lastRunAt: bucket.lastRunAt,
        lastDurationMs: bucket.lastDurationMs,
        note: available
          ? `${bucket.totalRuns} execution(s) measured in current session (rolling cap ${this.bounds.maxWorkloadSamplesPerCategory}).`
          : 'No executions recorded in current process session (unavailable).',
      });
    }
    return out;
  }

  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    if (this.sampleTimer) {
      clearInterval(this.sampleTimer);
      this.sampleTimer = null;
    }
    if (this.eventLoopHistogram) {
      try {
        this.eventLoopHistogram.disable();
      } catch {
        // Non-fatal
      }
    }
  }
}
